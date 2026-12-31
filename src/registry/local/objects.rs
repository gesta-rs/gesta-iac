use super::{Error, File, PENDING, Path, PathBuf, State, entry, fs, require_file, write_new};
use crate::{
    dispatch::Error as Denied,
    identity::StageId,
    record::{MAX_FRAME, transport},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const JOURNAL: &str = "object-changes";

// The committed record authenticates membership and the edges needed to reclaim a
// page. Its bytes live in memory or in a stage file, never in both on reopen.
#[derive(Default, Serialize, Deserialize)]
#[serde(transparent)]
pub(in crate::registry) struct Objects {
    edges: BTreeMap<String, Vec<(String, bool)>>,
    #[serde(skip)]
    inline: BTreeMap<String, String>,
    #[serde(skip)]
    directory: Option<PathBuf>,
    #[serde(skip)]
    removed: Vec<String>,
}
impl Objects {
    pub(in crate::registry) fn attach(&mut self, dir: &Path, stage: StageId) {
        self.directory = Some(directory(dir, stage));
    }
    pub(in crate::registry) fn contains_key(&self, id: &str) -> bool {
        self.edges.contains_key(id)
    }
    pub(in crate::registry) fn keys(&self) -> impl Iterator<Item = &String> {
        self.edges.keys()
    }
    pub(in crate::registry) fn edges(&self, id: &str) -> &[(String, bool)] {
        self.edges.get(id).map_or(&[], Vec::as_slice)
    }
    pub(in crate::registry) fn insert(
        &mut self,
        id: String,
        encoded: String,
        edges: Vec<(String, bool)>,
    ) {
        self.inline.insert(id.clone(), encoded);
        self.edges.insert(id, edges);
    }
    pub(in crate::registry) fn remove(&mut self, id: &str) -> Vec<(String, bool)> {
        let Some((key, edges)) = self.edges.remove_entry(id) else { return Vec::new() };
        if self.inline.remove(id).is_none() {
            self.removed.push(key);
        }
        edges
    }
    // The path walker or frame reader checks the digest before exposing bytes.
    pub(in crate::registry) fn read(&self, id: &str) -> Result<Vec<u8>, Denied> {
        if let Some(encoded) = self.inline.get(id) {
            return Ok(transport::decode(encoded)?);
        }
        if !self.contains_key(id) {
            return Err(Denied::MissingObject);
        }
        let dir = self.directory.as_ref().ok_or(Denied::MissingObject)?;
        read_file(dir, id).map_err(|_| Denied::InvalidRecovery)
    }
}

fn directory(dir: &Path, stage: StageId) -> PathBuf {
    dir.join(format!("objects-{stage}"))
}
fn private_dir(path: &Path) -> Result<bool, Error> {
    let Some(meta) = entry(path)? else { return Ok(false) };
    if !meta.is_dir() {
        return Err(Error::Recovery);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o077 != 0 {
            return Err(Error::Recovery);
        }
    }
    Ok(true)
}
fn read_file(dir: &Path, id: &str) -> Result<Vec<u8>, Error> {
    if !transport::valid_hash(id) || !private_dir(dir)? {
        return Err(Error::Recovery);
    }
    let path = dir.join(id);
    require_file(&path)?;
    if fs::metadata(&path).map_err(|_| Error::Io)?.len() > MAX_FRAME as u64 {
        return Err(Error::Recovery);
    }
    fs::read(path).map_err(|_| Error::Io)
}
fn sync(path: &Path) -> Result<(), Error> {
    File::open(path).and_then(|d| d.sync_all()).map_err(|_| Error::Io)
}

// The same list handles rollback of newly created files and roll-forward of
// deletions. Only the synced current pointer decides which objects are live.
pub(super) type Changes = BTreeMap<StageId, Vec<String>>;

pub(super) fn open(dir: &Path, state: &mut State) -> Result<(), Error> {
    if let Some(book) = &mut state.ledger {
        book.attach_files(dir);
    }
    let journal = dir.join(JOURNAL);
    if entry(&journal)?.is_some() {
        require_file(&journal)?;
        let changes: Changes = serde_json::from_slice(&fs::read(journal).map_err(|_| Error::Io)?)
            .map_err(|_| Error::Recovery)?;
        sync(dir)?;
        finish(dir, state, &changes)?;
    }
    Ok(())
}

pub(super) fn prepare(dir: &Path, state: &State) -> Result<Option<Changes>, Error> {
    let Some(book) = &state.ledger else { return Ok(None) };
    let mut changes = Changes::new();
    for (stage, objects) in book.object_sets() {
        if objects.inline.is_empty() && objects.removed.is_empty() {
            continue;
        }
        let path = directory(dir, stage);
        if !private_dir(&path)? {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(&path).map_err(|_| Error::Io)?;
        }
        for id in objects.inline.keys() {
            if !transport::valid_hash(id) || entry(&path.join(id))?.is_some() {
                return Err(Error::Recovery);
            }
        }
        changes.insert(stage, objects.inline.keys().chain(&objects.removed).cloned().collect());
    }
    if changes.is_empty() {
        return Ok(None);
    }
    let pending = dir.join(PENDING);
    write_new(&pending, &serde_json::to_vec(&changes).map_err(|_| Error::Io)?)?;
    fs::rename(pending, dir.join(JOURNAL)).map_err(|_| Error::Io)?;
    sync(dir)?;
    for stage in changes.keys() {
        let objects = book.objects(*stage).ok_or(Error::Recovery)?;
        if objects.inline.is_empty() {
            continue;
        }
        let path = directory(dir, *stage);
        for (id, encoded) in &objects.inline {
            let bytes = transport::decode(encoded).map_err(|_| Error::Recovery)?;
            write_new(&path.join(id), &bytes)?;
        }
        sync(&path)?;
    }
    Ok(Some(changes))
}

pub(super) fn finish(dir: &Path, state: &State, changes: &Changes) -> Result<(), Error> {
    for (&stage, ids) in changes {
        let path = directory(dir, stage);
        if !state.stages.contains_key(&stage) || !private_dir(&path)? {
            return Err(Error::Recovery);
        }
        let live = state.ledger.as_ref().and_then(|book| book.objects(stage));
        let mut removing = false;
        for id in ids {
            if !transport::valid_hash(id) {
                return Err(Error::Recovery);
            }
            if live.is_some_and(|set| set.contains_key(id)) {
                continue;
            }
            removing = true;
            let file = path.join(id);
            if entry(&file)?.is_some() {
                require_file(&file)?;
                fs::remove_file(file).map_err(|_| Error::Io)?;
            }
        }
        if removing {
            sync(&path)?;
        }
    }
    fs::remove_file(dir.join(JOURNAL)).map_err(|_| Error::Io)?;
    sync(dir)
}
