//! Client-side write-ahead record for one registry mutation. Keep each operation in its
//! own directory under a trusted client directory, separate from the registry root.
//! Never reuse a directory for another operation or remove it on a timeout.

use super::{CreateProject, Error, Initialize, Metadata, Project, Register, Registry, local};
use crate::{LocalFileStore, identity::StageBinding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

/// Only the canonical mutation arguments belong here, never transport credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Request {
    Initialize(Initialize),
    CreateProject(CreateProject),
    Register(Register),
}

/// Historical results. Resolve the current binding separately before acquiring a lease.
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Initialized(Metadata),
    ProjectCreated(Project),
    Registered(StageBinding),
}

#[derive(Debug)]
pub struct Intent(Request);

impl Intent {
    pub(super) fn store(&self) -> super::StoreId {
        match &self.0 {
            Request::Initialize(req) => req.store,
            Request::CreateProject(req) => req.store,
            Request::Register(req) => req.store,
        }
    }

    /// Start an approved operation, or check an exact retry. The parent must already exist.
    /// Choose a fresh directory for new candidates only after a definitive refusal.
    pub fn prepare(directory: impl AsRef<Path>, request: Request) -> Result<Self, Error> {
        Self::open(directory.as_ref(), Some(request))
    }

    /// Recover without generating new ids or refreshing preconditions. If the file is lost
    /// or damaged, rediscover the binding and replan. Never treat absence as a refusal.
    pub fn reopen(directory: impl AsRef<Path>) -> Result<Self, Error> {
        Self::open(directory.as_ref(), None)
    }

    /// Hand the durable request to a transport. A lost answer always leaves the file intact.
    pub fn into_request(self) -> Request {
        self.0
    }

    /// Send to a memory or local registry. No filesystem lock spans the call.
    pub fn send(self, registry: &Registry) -> Result<Reply, Error> {
        match self.0 {
            Request::Initialize(req) => registry.initialize(req).map(Reply::Initialized),
            Request::CreateProject(req) => registry.create_project(req).map(Reply::ProjectCreated),
            Request::Register(req) => registry.register(req).map(Reply::Registered),
        }
    }

    fn open(directory: &Path, proposed: Option<Request>) -> Result<Self, Error> {
        let parent = directory.parent().ok_or(Error::BadRequest)?;
        let parent = if parent.as_os_str().is_empty() { Path::new(".") } else { parent };
        let directory = parent.join(directory.file_name().ok_or(Error::BadRequest)?);
        let lock = local::lock_root(parent)?;
        let path = directory.join("request");
        let (request, file) = match directory.symlink_metadata() {
            Ok(meta) => {
                if !meta.is_dir() || !private(&meta) {
                    return Err(Error::Recovery);
                }
                let (saved, file) = load(&path)?;
                if proposed.as_ref().is_some_and(|req| req != &saved) {
                    return Err(Error::RequestConflict);
                }
                (saved, file)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let request = proposed.ok_or(Error::Recovery)?;
                let bytes = serde_json::to_vec(&request).map_err(|_| Error::BadRequest)?;
                if bytes.len() > MAX_REQUEST {
                    return Err(Error::BadRequest);
                }
                let mut builder = fs::DirBuilder::new();
                #[cfg(unix)]
                std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
                builder.create(&directory).map_err(|_| Error::Io)?;
                // Create once, never replace. A torn first write fails the checksum and cannot
                // be mistaken for either a different request or permission to start over.
                let mut file = LocalFileStore::create_private(&path).map_err(|_| Error::Io)?;
                file.write_all(&Sha256::digest(&bytes)).map_err(|_| Error::Io)?;
                file.write_all(&bytes).map_err(|_| Error::Io)?;
                (request, file)
            }
            Err(_) => return Err(Error::Io),
        };
        // A process may have exited after writing all bytes but before the last sync.
        file.sync_all().map_err(|_| Error::Io)?;
        File::open(directory).and_then(|dir| dir.sync_all()).map_err(|_| Error::Io)?;
        lock.sync_all().map_err(|_| Error::Io)?;
        Ok(Self(request))
    }
}

// The only variable-length fields are the project, stack and stage names.
const MAX_REQUEST: usize = 4096;

fn private(meta: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mode() & 0o077 == 0 && (meta.is_dir() || meta.nlink() == 1)
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        true
    }
}

fn load(path: &Path) -> Result<(Request, File), Error> {
    let meta = path.symlink_metadata().map_err(|_| Error::Recovery)?;
    if !meta.is_file() || !private(&meta) || meta.len() > (32 + MAX_REQUEST) as u64 {
        return Err(Error::Recovery);
    }
    let mut file = File::open(path).map_err(|_| Error::Io)?;
    let mut digest = [0; 32];
    file.read_exact(&mut digest).map_err(|_| Error::Recovery)?;
    let mut bytes = Vec::with_capacity((meta.len() as usize).saturating_sub(digest.len()));
    (&file).take(MAX_REQUEST as u64 + 1).read_to_end(&mut bytes).map_err(|_| Error::Io)?;
    if bytes.len() > MAX_REQUEST || Sha256::digest(&bytes)[..] != digest {
        return Err(Error::Recovery);
    }
    let request = serde_json::from_slice(&bytes).map_err(|_| Error::Recovery)?;
    Ok((request, file))
}
