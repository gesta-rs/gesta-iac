//! The directory lock covers inspection, the conditional mutation and pointer publication.
//! Only `current` commits a record. Never infer a winner from the contents of the directory.

mod objects;
use super::{Error, State};
use crate::LocalFileStore;
pub(super) use objects::Objects;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

const ADMIN: &str = ".registry";
const CURRENT: &str = "current";
const PENDING: &str = "pending";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pointer {
    record: [u8; 16],
    sha256: [u8; 32],
}

impl Pointer {
    fn path(&self, dir: &Path) -> PathBuf {
        dir.join(format!("{:032x}.json", u128::from_be_bytes(self.record)))
    }
}

pub(super) fn same_root(a: &Path, b: &Path) -> Result<bool, Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let a = a.metadata().map_err(|_| Error::Io)?;
        let b = b.metadata().map_err(|_| Error::Io)?;
        Ok(a.dev() == b.dev() && a.ino() == b.ino())
    }
    #[cfg(not(unix))]
    {
        Ok(a.canonicalize().map_err(|_| Error::Io)? == b.canonicalize().map_err(|_| Error::Io)?)
    }
}

/// Lock the root itself, so discovery needs no writable file and aliases share a lock.
pub(super) fn lock_root(root: &Path) -> Result<File, Error> {
    let file = File::open(root).map_err(|_| Error::Io)?;
    file.lock().map_err(|_| Error::Io)?;
    Ok(file)
}

fn entry(path: &Path) -> Result<Option<fs::Metadata>, Error> {
    match path.symlink_metadata() {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::Io),
    }
}

/// Even a dangling link or an interrupted bootstrap must fence the legacy store.
pub(super) fn has_registry(root: &Path) -> Result<bool, Error> {
    Ok(entry(&root.join(ADMIN))?.is_some())
}

fn require_file(path: &Path) -> Result<fs::Metadata, Error> {
    let meta = entry(path)?.ok_or(Error::Recovery)?;
    if !meta.is_file() {
        return Err(Error::Recovery);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 || meta.mode() & 0o077 != 0 {
            return Err(Error::Recovery);
        }
    }
    Ok(meta)
}

fn load(root: &Path, dir: &Path) -> Result<(State, Option<PathBuf>), Error> {
    if entry(&root.join(".moved"))?.is_some() || entry(&root.join(".retired"))?.is_some() {
        return Err(Error::Recovery);
    }
    let Some(meta) = entry(dir)? else {
        let mut entries = fs::read_dir(root).map_err(|_| Error::Io)?;
        if entries.next().transpose().map_err(|_| Error::Io)?.is_some() {
            return Err(Error::UpgradeRequired);
        }
        return Ok((State::default(), None));
    };
    if !meta.is_dir() {
        return Err(Error::Recovery);
    }
    let current = dir.join(CURRENT);
    require_file(&current)?;
    let pointer: Pointer = serde_json::from_slice(&fs::read(current).map_err(|_| Error::Io)?)
        .map_err(|_| Error::Recovery)?;
    let path = pointer.path(dir);
    require_file(&path)?;
    let bytes = fs::read(&path).map_err(|_| Error::Io)?;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    if digest != pointer.sha256 {
        return Err(Error::Recovery);
    }
    let mut state: State = serde_json::from_slice(&bytes).map_err(|_| Error::Recovery)?;
    if state.generation() == 0 {
        return Err(Error::Recovery);
    }
    objects::open(dir, &mut state)?;
    Ok((state, Some(path)))
}

#[cfg(test)]
pub(super) mod interruptions;

fn sync_file(file: &File) -> Result<(), Error> {
    #[cfg(test)]
    interruptions::boundary()?;
    file.sync_all().map_err(|_| Error::Io)?;
    #[cfg(test)]
    interruptions::boundary()?;
    Ok(())
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut file = LocalFileStore::create_private(path).map_err(|e| match e.kind() {
        ErrorKind::AlreadyExists => Error::Recovery,
        _ => Error::Io,
    })?;
    file.write_all(bytes).map_err(|_| Error::Io)?;
    sync_file(&file)
}

// A write can stop between syncing a new record and publishing its pointer. The current
// pointer is authoritative under the root lock. Never touch files outside this namespace.
fn discard_unpublished(dir: &Path, current: &Path) -> Result<(), Error> {
    for entry in fs::read_dir(dir).map_err(|_| Error::Io)? {
        let path = entry.map_err(|_| Error::Io)?.path();
        if path == current {
            continue;
        }
        let Some(stem) =
            path.file_name().and_then(|s| s.to_str()).and_then(|s| s.strip_suffix(".json"))
        else {
            continue;
        };
        if stem.len() == 32
            && stem.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            require_file(&path)?;
            fs::remove_file(path).map_err(|_| Error::Io)?;
        }
    }
    Ok(())
}

fn publish(dir: &Path, state: &State, previous: Option<PathBuf>) -> Result<(), Error> {
    let directory = File::open(dir).map_err(|_| Error::Io)?;
    let pending = dir.join(PENDING);
    if entry(&pending)?.is_some() {
        // A previous update stopped before rename. The old pointer is still authoritative.
        require_file(&pending)?;
        fs::remove_file(&pending).map_err(|_| Error::Io)?;
    }
    if let Some(current) = &previous {
        discard_unpublished(dir, current)?;
    }
    let changes = objects::prepare(dir, state)?;
    let bytes = serde_json::to_vec(state).map_err(|_| Error::Io)?;
    let mut record = [0; 16];
    getrandom::fill(&mut record).map_err(|_| Error::Io)?;
    let pointer = Pointer { record, sha256: Sha256::digest(&bytes).into() };
    write_new(&pointer.path(dir), &bytes)?;
    sync_file(&directory)?;
    write_new(&pending, &serde_json::to_vec(&pointer).map_err(|_| Error::Io)?)?;
    fs::rename(pending, dir.join(CURRENT)).map_err(|_| Error::Io)?;
    sync_file(&directory)?;
    if let Some(changes) = changes {
        objects::finish(dir, state, &changes)?;
    }
    if let Some(old) = previous {
        // Readers hold the same lock. Cleanup failure cannot undo a durable commit.
        let _ = fs::remove_file(old);
    }
    Ok(())
}

pub(super) fn read<T>(root: &Path, f: impl FnOnce(&State) -> Result<T, Error>) -> Result<T, Error> {
    update(root, false, |state| f(state))
}

pub(super) fn update<T>(
    root: &Path,
    initialize: bool,
    f: impl FnOnce(&mut State) -> Result<T, Error>,
) -> Result<T, Error> {
    if initialize {
        LocalFileStore::ensure_dir(root).map_err(|_| Error::Io)?;
    } else if entry(root)?.is_none() {
        return f(&mut State::default());
    }
    let root = root.canonicalize().map_err(|_| Error::Io)?;
    let lock = lock_root(&root)?;
    let dir = root.join(ADMIN);
    let (mut state, previous) = load(&root, &dir)?;
    let before = state.generation();
    let result = f(&mut state)?;
    if state.generation() > before || state.writer_changed {
        if previous.is_none() {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(&dir).map_err(|_| Error::Io)?;
            sync_file(&lock)?;
            if let Some(parent) = root.parent() {
                sync_file(&File::open(parent).map_err(|_| Error::Io)?)?;
            }
        }
        publish(&dir, &state, previous)?;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{Initialize, Registry};

    pub(super) struct Root(pub(super) PathBuf);

    impl Root {
        pub(super) fn new() -> Self {
            let name = crate::names::new_instance_id("local-registry");
            let root = std::env::temp_dir().join(format!("gesta-registry-{name}"));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn request() -> Initialize {
        Initialize {
            request: "00000000000000000000000000000014".parse().unwrap(),
            store: "00000000000000000000000000000001".parse().unwrap(),
            default_project: "00000000000000000000000000000002".parse().unwrap(),
        }
    }

    #[test]
    fn interrupted_bootstrap_never_promotes_a_prepared_record() {
        let root = Root::new();
        let registry = Registry::local(&root.0);
        registry.initialize(request()).unwrap();
        let dir = root.0.join(ADMIN);
        fs::rename(dir.join(CURRENT), dir.join(PENDING)).unwrap();
        assert!(has_registry(&root.0).unwrap());
        assert_eq!(registry.discover(None), Err(Error::Recovery));
        assert_eq!(registry.initialize(request()), Err(Error::Recovery));
        assert!(dir.join(PENDING).exists());
        assert!(!dir.join(CURRENT).exists());
    }

    #[test]
    fn retired_root_cannot_be_reinitialized_even_if_its_record_is_gone() {
        let root = Root::new();
        fs::write(root.0.join(".retired"), b"").unwrap();
        let registry = Registry::local(&root.0);
        assert_eq!(registry.discover(None), Err(Error::Recovery));
        assert_eq!(registry.initialize(request()), Err(Error::Recovery));
        assert!(!has_registry(&root.0).unwrap());
    }

    #[test]
    fn interrupted_update_keeps_the_previous_commit_and_allows_retry() {
        let root = Root::new();
        let registry = Registry::local(&root.0);
        let metadata = registry.initialize(request()).unwrap();
        let dir = root.0.join(ADMIN);
        write_new(&dir.join(PENDING), b"{").unwrap();
        let abandoned = dir.join("abcdef0123456789abcdef0123456789.json");
        write_new(&abandoned, b"torn").unwrap();
        assert_eq!(registry.discover(None).unwrap(), metadata);
        let project = registry
            .create_project(crate::registry::CreateProject {
                request: "00000000000000000000000000000015".parse().unwrap(),
                store: metadata.store,
                project: "00000000000000000000000000000003".parse().unwrap(),
                name: "bank".into(),
                expected_membership_generation: metadata.membership_generation,
            })
            .unwrap();
        let reopened = registry.discover(None).unwrap();
        assert_eq!(reopened.membership_generation, project.membership_generation);
        assert!(!dir.join(PENDING).exists());
        assert!(!abandoned.exists());
    }

    #[test]
    fn valid_json_with_changed_bytes_cannot_replace_the_committed_record() {
        let root = Root::new();
        let registry = Registry::local(&root.0);
        registry.initialize(request()).unwrap();
        let dir = root.0.join(ADMIN);
        let pointer: Pointer =
            serde_json::from_slice(&fs::read(dir.join(CURRENT)).unwrap()).unwrap();
        let path = pointer.path(&dir);
        let mut file = fs::OpenOptions::new().append(true).open(&path).unwrap();
        file.write_all(b" ").unwrap();
        assert_eq!(registry.discover(None), Err(Error::Recovery));
        assert_eq!(registry.initialize(request()), Err(Error::Recovery));
    }

    #[cfg(unix)]
    #[test]
    fn root_aliases_are_allowed_but_administrative_links_are_not() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let root = Root::new();
        let path = root.0.join("store");
        let registry = Registry::local(&path);
        let metadata = registry.initialize(request()).unwrap();
        let moved = root.0.join("moved");
        fs::rename(&path, &moved).unwrap();
        symlink(&moved, &path).unwrap();
        assert!(same_root(&path, &moved).unwrap());
        assert_eq!(registry.discover(None), Ok(metadata));
        let dir = moved.join(ADMIN);
        for entry in fs::read_dir(&dir).unwrap() {
            let mode = entry.unwrap().metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
        let current = dir.join(CURRENT);
        let target = root.0.join("outside");
        fs::rename(&current, &target).unwrap();
        symlink(&target, current).unwrap();
        assert_eq!(registry.discover(None), Err(Error::Recovery));
        assert_eq!(registry.initialize(request()), Err(Error::Recovery));
        assert!(target.exists());
    }
}
