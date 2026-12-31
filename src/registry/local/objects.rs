use super::{Error, File, PENDING, Path, PathBuf, State, entry, fs, require_file, write_new};
use crate::{
    dispatch::Error as Denied,
    identity::StageId,
    record::{MAX_FRAME, transport},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const JOURNAL: &str = "object-changes";
#[cfg(test)]
mod writes;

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
    // Count the committed catalog, not just the objects reachable from today's head.
    // A missing object must not turn into a credit on reopen.
    pub(in crate::registry) fn payload_bytes(&self, expected: usize) -> Result<u64, Error> {
        if self.edges.len() != expected {
            return Err(Error::Recovery);
        }
        let Some(dir) = &self.directory else {
            if self.inline.len() != expected {
                return Err(Error::Recovery);
            }
            // Unpadded base64url has exactly six bits per character before truncation.
            return Ok(self.inline.values().map(|s| s.len() as u64 * 6 / 8).sum());
        };
        if expected == 0 {
            return Ok(0);
        }
        if !private_dir(dir)? {
            return Err(Error::Recovery);
        }
        self.edges.keys().try_fold(0u64, |total, id| {
            let path = dir.join(id);
            require_file(&path)?;
            let len = File::open(path)
                .and_then(|file| file.metadata())
                .map_err(|_| Error::Recovery)?
                .len();
            if len == 0 || len > MAX_FRAME as u64 {
                return Err(Error::Recovery);
            }
            total.checked_add(len).ok_or(Error::Recovery)
        })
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
    pub(in crate::registry) fn promote(
        &mut self,
        mut staged: Self,
        edges: BTreeMap<String, Vec<(String, bool)>>,
    ) {
        for (id, links) in edges {
            staged.edges.remove(&id);
            if let Some(bytes) = staged.inline.remove(&id) {
                self.inline.insert(id.clone(), bytes);
            }
            self.edges.insert(id, links);
        }
        self.discard(staged);
    }
    pub(in crate::registry) fn discard(&mut self, staged: Self) {
        if staged.directory.is_some() {
            self.removed.extend(staged.edges.into_keys().filter(|id| !self.edges.contains_key(id)));
        }
    }
    pub(in crate::registry) fn checked(&self, id: &str) -> Result<Vec<u8>, Denied> {
        use sha2::{Digest, Sha256};
        let bytes = self.read(id)?;
        if !transport::matches_digest(id, &Sha256::digest(&bytes)) {
            return Err(Denied::InvalidIndex);
        }
        Ok(bytes)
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
    super::sync_file(&File::open(path).map_err(|_| Error::Io)?)
}

// The same list handles rollback of newly created files and roll-forward of
// deletions. Only the synced current pointer decides which objects are live.
pub(super) type Changes = BTreeMap<StageId, Vec<String>>;

pub(super) fn open(dir: &Path, state: &mut State) -> Result<(), Error> {
    if let Some(book) = &mut state.ledger {
        book.attach_files(dir)?;
    }
    if let Some(book) = &state.ledger {
        book.validate(state, state.discover(None)?.store).map_err(|_| Error::Recovery)?;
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
    prepare_sets(dir, book.object_sets(), |stage, id| {
        book.files(stage).any(|set| set.contains_key(id) && !set.inline.contains_key(id))
    })
}

fn prepare_sets<'a>(
    dir: &Path,
    sets: impl Iterator<Item = (StageId, &'a Objects)>,
    live: impl Fn(StageId, &str) -> bool,
) -> Result<Option<Changes>, Error> {
    let mut changes = Changes::new();
    let mut writes = Vec::new();
    for (stage, objects) in sets {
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
        for (id, encoded) in &objects.inline {
            if !transport::valid_hash(id) {
                return Err(Error::Recovery);
            }
            if entry(&path.join(id))?.is_some() {
                if !live(stage, id)
                    || read_file(&path, id)?
                        != transport::decode(encoded).map_err(|_| Error::Recovery)?
                {
                    return Err(Error::Recovery);
                }
                continue;
            }
            changes.entry(stage).or_default().push(id.clone());
            writes.push((stage, id, encoded));
        }
        if !objects.removed.is_empty() {
            changes.entry(stage).or_default().extend(objects.removed.iter().cloned());
        }
    }
    if changes.is_empty() {
        return Ok(None);
    }
    let pending = dir.join(PENDING);
    write_new(&pending, &serde_json::to_vec(&changes).map_err(|_| Error::Io)?)?;
    fs::rename(pending, dir.join(JOURNAL)).map_err(|_| Error::Io)?;
    sync(dir)?;
    for group in writes.chunk_by(|a, b| a.0 == b.0) {
        let Some((stage, _, _)) = group.first() else { continue };
        let path = directory(dir, *stage);
        for (_, id, encoded) in group {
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
        let mut removing = false;
        for id in ids {
            if !transport::valid_hash(id) {
                return Err(Error::Recovery);
            }
            if state
                .ledger
                .as_ref()
                .is_some_and(|book| book.files(stage).any(|set| set.contains_key(id)))
            {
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
