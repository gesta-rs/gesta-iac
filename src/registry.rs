//! Store-local project and stage inventory. Only [`Registry::initialize`] creates a store.
//! Registration does not acquire a lease. A replay returns historical metadata, so resolve
//! the current binding and membership again before acquiring writer authority.

mod capacity;
pub use capacity::DispatchBasis;
pub mod catalog;
mod grant;
pub mod intent;
mod local;
mod references;
pub use references::{Producer, ReferenceBindings, RegisteredSession};
mod retention;
pub use retention::{EdgeRelease, ReadPin, ReleaseTicket, ResourceCursor, ResourcePage};
mod stage;
mod state;
pub mod verification;
mod writer;
use crate::identity::{
    OperationId, ProjectId, StackId, StageAddress, StageBinding, StageId, StoreId,
};
pub use grant::{Action, Grant, Mode};
use serde::{Deserialize, Serialize};
use state::State;
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
};
pub use writer::Lease;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("uninitialized")]
    Uninitialized,
    #[error("store_mismatch")]
    PinMismatch,
    #[error("already_ready")]
    AlreadyReady,
    #[error("upgrade_required")]
    UpgradeRequired,
    #[error("recovery_required")]
    Recovery,
    #[error("fenced")]
    Fenced,
    #[error("decision_mismatch")]
    DecisionMismatch,
    #[error("ack_mismatch")]
    AckMismatch,
    #[error("batch_conflict")]
    BatchConflict,
    #[error("stale_batch")]
    StaleBatch,
    #[error("wrong_leaf")]
    WrongLeaf,
    #[error("wrong_page")]
    WrongPage,
    #[error("incomplete")]
    Incomplete,
    #[error("superseded_operation")]
    SupersededOperation,
    #[error("registry_io")]
    Io,
    #[error("copied_root")]
    CopiedRoot,
    #[error("stale_membership")]
    StaleMembership,
    #[error("request_conflict")]
    RequestConflict,
    #[error("id_collision")]
    IdCollision,
    #[error("missing_project")]
    MissingProject,
    #[error("restart")]
    Restart,
    #[error("invalid_name")]
    InvalidName,
    #[error("already_registered")]
    AlreadyRegistered,
    #[error("stale_parent")]
    StaleParent,
    #[error("invalid_limit")]
    InvalidLimit,
    #[error("counter_exhausted")]
    CounterExhausted,
    #[error("lease_lost")]
    LeaseLost,
    #[error("lease_busy")]
    LeaseBusy,
    #[error("stale_writer")]
    StaleWriter,
    #[error("stale_permit")]
    StalePermit,
    #[error("stale_binding")]
    StaleBinding,
    #[error("wrong_store")]
    WrongStore,
    #[error("wrong_stage")]
    WrongStage,
    #[error("grant_mismatch")]
    GrantMismatch,
    #[error("wrong_operation")]
    WrongOperation,
    #[error("recovery_only")]
    RecoveryOnly,
    #[error("outside_scope")]
    OutsideScope,
    #[error("bad_request")]
    BadRequest,
    #[error("lease_mismatch")]
    LeaseMismatch,
    #[error("unknown_stage")]
    UnknownStage,
    #[error("key_reserved")]
    KeyReserved,
    #[error("invalid_parent")]
    InvalidParent,
    #[error("reservation_mismatch")]
    ReservationMismatch,
    #[error(transparent)]
    Capacity(#[from] crate::capacity::Error),
    #[error("reserved")]
    Reserved,
    #[error("duplicate_instance")]
    DuplicateInstance,
    #[error(transparent)]
    Dispatch(#[from] crate::dispatch::Error),
}

/// One conditional bootstrap. Retry with the original request and candidates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Initialize {
    pub request: OperationId,
    pub store: StoreId,
    pub default_project: ProjectId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub default_project: ProjectId,
    pub membership_generation: u64,
    pub store: StoreId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateProject {
    pub request: OperationId,
    pub store: StoreId,
    pub expected_membership_generation: u64,
    pub name: String,
    pub project: ProjectId,
}

/// The generation at creation, not necessarily the current membership generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    pub membership_generation: u64,
    pub name: String,
    pub project: ProjectId,
}

/// Register a stage under a project id. Supply the existing stack id for another stage
/// of a known stack, or a fresh candidate for a new stack.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Register {
    pub request: OperationId,
    pub store: StoreId,
    pub expected_membership_generation: u64,
    pub project: ProjectId,
    pub stack: StackId,
    pub stack_name: String,
    pub stage: StageId,
    pub stage_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub items: Vec<StageBinding>,
    pub next: Option<String>,
}

/// A single registry read for planning. Missing names stay absent. A registration
/// receipt cannot substitute for this snapshot after membership changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    pub metadata: Metadata,
    pub project: Option<ProjectId>,
    pub stack: Option<StackId>,
    pub binding: Option<StageBinding>,
}

enum Backend {
    Memory(Box<Mutex<State>>),
    Local(PathBuf),
}

/// The registry for one explicit root. Local access is authorized by the filesystem.
/// A memory registry belongs to its caller. Neither opens a remote transport.
pub struct Registry(Backend);

impl Registry {
    pub fn memory() -> Self {
        Self(Backend::Memory(Box::default()))
    }
    /// Open a local registry. The committed catalog selects stage-local immutable
    /// pages and frames. Under the root lock, the next access finishes interrupted
    /// file changes before serving a read or accepting a write.
    pub fn local(root: impl Into<PathBuf>) -> Self {
        Self(Backend::Local(root.into()))
    }

    fn read<T>(&self, f: impl FnOnce(&State) -> Result<T, Error>) -> Result<T, Error> {
        match &self.0 {
            Backend::Memory(state) => f(&*state.lock().map_err(|_| Error::Recovery)?),
            Backend::Local(root) => local::read(root, f),
        }
    }

    fn update<T>(
        &self,
        initialize: bool,
        f: impl FnOnce(&mut State) -> Result<T, Error>,
    ) -> Result<T, Error> {
        #[cfg(test)]
        local::interruptions::transaction()?;
        let value = match &self.0 {
            Backend::Memory(state) => f(&mut *state.lock().map_err(|_| Error::Recovery)?),
            Backend::Local(root) => local::update(root, initialize, f),
        }?;
        #[cfg(test)]
        local::interruptions::transaction()?;
        Ok(value)
    }

    /// Inspect the current store without creating anything. A pin must match an existing id.
    pub fn discover(&self, expected: Option<StoreId>) -> Result<Metadata, Error> {
        match self.read(|s| s.discover(expected).cloned()) {
            Err(Error::Uninitialized) if expected.is_some() => Err(Error::PinMismatch),
            result => result,
        }
    }

    /// Refuse a copied store when opening two roots together. Two filesystem aliases for
    /// one directory refer to the same authoritative store, not independent writers.
    pub fn check_distinct(&self, other: &Self) -> Result<(), Error> {
        if std::ptr::eq(self, other) || self.discover(None)?.store != other.discover(None)?.store {
            return Ok(());
        }
        match (&self.0, &other.0) {
            (Backend::Local(a), Backend::Local(b)) if local::same_root(a, b)? => Ok(()),
            _ => Err(Error::CopiedRoot),
        }
    }

    pub fn initialize(&self, request: Initialize) -> Result<Metadata, Error> {
        self.update(true, |s| s.initialize(request))
    }

    pub fn create_project(&self, request: CreateProject) -> Result<Project, Error> {
        self.update(false, |s| s.create_project(request))
    }

    /// Find a project even when it has no stacks. An absent name never creates a project.
    pub fn project(&self, store: StoreId, name: &str) -> Result<Option<Project>, Error> {
        self.read(|s| s.project(store, name))
    }

    pub fn register(&self, request: Register) -> Result<StageBinding, Error> {
        self.update(false, |s| s.register(request))
    }

    /// Resolve the project and stack, even when the stage has not been registered yet.
    pub fn lookup(&self, store: StoreId, address: &StageAddress) -> Result<Lookup, Error> {
        self.read(|s| s.lookup(store, address))
    }

    pub fn resolve(
        &self,
        store: StoreId,
        address: &StageAddress,
    ) -> Result<Option<StageBinding>, Error> {
        self.read(|s| s.resolve(store, address))
    }

    /// Return at most 256 stages in name order. A cursor cannot change filters or span
    /// a membership change. Restart from the beginning on [`Error::Restart`].
    pub fn list(
        &self,
        store: StoreId,
        project: Option<&str>,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Page, Error> {
        self.read(|s| s.list(store, project, limit, cursor))
    }
}

pub(crate) fn check_legacy(root: &Path) -> Result<(), crate::StoreError> {
    match local::has_registry(root) {
        Ok(false) => Ok(()),
        Ok(true) => Err(crate::StoreError::Corrupt {
            at: root.display().to_string(),
            message: "a registered root cannot be opened as legacy state".into(),
        }),
        Err(e) => {
            Err(crate::StoreError::Io { at: root.display().to_string(), message: e.to_string() })
        }
    }
}

pub(crate) fn legacy_lock(root: &Path) -> Result<std::fs::File, crate::StoreError> {
    let lock = local::lock_root(root).map_err(|e| crate::StoreError::Io {
        at: root.display().to_string(),
        message: e.to_string(),
    })?;
    check_legacy(root)?;
    Ok(lock)
}
