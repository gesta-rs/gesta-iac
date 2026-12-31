//! What the engine remembers between runs: one row per resource, written ahead of every
//! provider call, and the stores that keep rows.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::seal::{SealError, Sealer};
use crate::{StageAddress, StageBinding};

/// The row format this version writes. Rows from a newer format are refused, not misread.
///
/// Format 2 (M11) replaced `protected: bool` with [`Removal`], so that a binary that cannot read
/// `retain` refuses the row instead of dropping it. Format-1 rows still read: `protected: true`
/// is [`Removal::Protect`].
pub const STATE_FORMAT: u32 = 2;

/// What a plan does with a resource that is no longer declared, or destroyed: its removal
/// policy, set with [`Stack::retain`](crate::Stack::retain) and
/// [`Stack::protect`](crate::Stack::protect).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Removal {
    /// Delete it, and its old copies after a replace.
    #[default]
    Destroy,
    /// Forget it: remove its row and leave it in the cloud. A replace that creates the new copy
    /// first forgets the old one; one that deletes first is refused.
    Retain,
    /// Refuse every plan that would delete or replace it.
    Protect,
}

impl Removal {
    pub fn is_destroy(&self) -> bool {
        *self == Self::Destroy
    }
}

/// Reads `removal`, or format 1's `protected: bool` in its place.
impl<'de> Deserialize<'de> for Removal {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stored {
            Protected(bool),
            Policy(String),
        }
        match Stored::deserialize(deserializer)? {
            Stored::Protected(true) => Ok(Self::Protect),
            Stored::Protected(false) => Ok(Self::Destroy),
            Stored::Policy(policy) => match policy.as_str() {
                "destroy" => Ok(Self::Destroy),
                "retain" => Ok(Self::Retain),
                "protect" => Ok(Self::Protect),
                other => Err(serde::de::Error::custom(format!("unknown removal policy {other:?}"))),
            },
        }
    }
}

/// Where a resource is in its lifecycle. The `-ing` statuses are written *before* the provider
/// call they describe, so a row left in one after a crash says exactly what may be half done.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// About to be (or being) created; `attrs` is unknown.
    Creating,
    Created,
    /// About to be (or being) updated; `prior` holds what was applied before.
    Updating,
    Updated,
    /// A new copy is about to be (or being) created; `old` holds the copies it replaces.
    Replacing,
    /// The new copy exists; `old` copies are deleted once dependents have moved over.
    Replaced,
    /// About to be (or being) deleted.
    Deleting,
}

/// Props and attributes that were successfully applied.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Applied {
    pub props: Json,
    pub attrs: Json,
}

/// An older copy of a resource, left by a replace, still to be deleted.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Generation {
    pub instance_id: String,
    pub props: Json,
    /// `None` if the copy's creation was interrupted before its attributes were recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attrs: Option<Json>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream: Vec<String>,
    /// The copy was retained when it was replaced: it is forgotten, never deleted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub retained: bool,
}

/// The engine's record of one resource.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ResourceState {
    pub format: u32,
    pub fqn: String,
    pub resource_type: String,
    /// The current copy's instance id (see [`Cx::instance_id`](crate::Cx::instance_id)).
    pub instance_id: String,
    pub status: Status,
    /// Resolved props: applied, or being applied while the status is an `-ing` one.
    pub props: Json,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attrs: Option<Json>,
    /// The resources these props referenced, which must outlive this one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub upstream: Vec<String>,
    /// While [`Status::Updating`]: what was applied before the update began. Captured once, so a
    /// retried update starts from the same baseline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior: Option<Applied>,
    /// Older copies still to be deleted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub old: Vec<Generation>,
    /// While [`Status::Replacing`]: delete the old copies before creating the new one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delete_first: bool,
    /// What happens to it once it is no longer declared. Format 1 stored `protected: bool`.
    #[serde(default, alias = "protected", skip_serializing_if = "Removal::is_destroy")]
    pub removal: Removal,
}

impl ResourceState {
    /// Every resource this row's copies reference, current and old.
    pub(crate) fn all_upstream(&self) -> impl Iterator<Item = &String> {
        self.upstream.iter().chain(self.old.iter().flat_map(|g| g.upstream.iter()))
    }
}

/// A store failed. The engine stops at once: it cannot go on without recording progress.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error("the legacy state protocol cannot address {stage} outside the default project")]
    UnsupportedProject { stage: String },
    #[error("the store returned a binding for a different address than {stage}")]
    BindingMismatch { stage: String },
    #[error("{stage} is locked by {holder} (at {at}); if that run is no longer running, unlock it")]
    Locked { stage: String, holder: String, at: String },
    #[error("state I/O failed at {at}: {message}")]
    Io { at: String, message: String },
    #[error("unreadable state at {at}: {message}")]
    Corrupt { at: String, message: String },
    /// The stage is sealed and no key given opens it, or a row or the keyring failed
    /// authentication.
    #[error(transparent)]
    Seal(#[from] SealError),
    /// A remote store refused a write: another run took the stage's lease after this run's
    /// expired, or `unlock` broke it. The run stops where it is, as a crash would; the next run
    /// resumes from the rows written ahead.
    #[error("{stage}'s lease {}; this run stopped, and the next run resumes where it left off", lost_to(.holder))]
    LeaseLost { stage: String, holder: Option<String> },
    /// A remote store refused the token (`GESTA_STATE_TOKEN`).
    #[error("the state store refused the token: check GESTA_STATE_TOKEN")]
    Unauthorized,
    /// A remote store speaks another protocol.
    #[error("{}", protocol_message(*.ours, *.theirs))]
    Protocol { ours: u32, theirs: Option<u32> },
    /// The store keeps no version log (`LocalFileStore`).
    #[error("the state store of {stage} keeps no history; a remote store does")]
    NoHistory { stage: String },
    /// `state migrate` moved the stage to another store, `to` (`local`, `scheme:NAME`, or
    /// `a remote store` for a URL).
    #[error("{stage} moved to {to}; {}", moved_hint(.to))]
    Moved { stage: String, to: String },
}

impl StageAddress {
    /// Refuse to drop the project when calling a two-name store or provider.
    pub fn require_default(&self) -> Result<(), StoreError> {
        if self.project() == Self::DEFAULT_PROJECT {
            Ok(())
        } else {
            Err(StoreError::UnsupportedProject { stage: self.to_string() })
        }
    }
}

pub(crate) fn moved_hint(to: &str) -> String {
    if to.contains(' ') {
        "set GESTA_STATE to its URL".to_owned()
    } else {
        format!("set GESTA_STATE={to}")
    }
}

fn lost_to(holder: &Option<String>) -> String {
    match holder {
        Some(holder) => format!("was taken over by {holder}"),
        None => "was released or broken (unlock)".to_owned(),
    }
}

fn protocol_message(ours: u32, theirs: Option<u32>) -> String {
    match theirs {
        Some(theirs) if theirs > ours => format!(
            "the state store speaks protocol {theirs}, newer than this gesta's {ours}: upgrade gesta"
        ),
        Some(theirs) => format!(
            "the state store speaks protocol {theirs}, older than this gesta's {ours}: run `state init` to upgrade it"
        ),
        None => format!(
            "the state store does not speak protocol {ours}: run `state init` to upgrade it"
        ),
    }
}

/// What a version log entry recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Op {
    /// A row written.
    Put,
    /// A row removed.
    Delete,
    /// The outputs record written.
    Outputs,
    /// The outputs record removed.
    DeleteOutputs,
    /// The moved marker set or cleared.
    Moved,
    /// The keyring written; the entry holds only its active data key and wrapper ids.
    Keyring,
    /// The stage copied in from another store.
    Migrated,
}

impl Op {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Put => "put",
            Self::Delete => "delete",
            Self::Outputs => "outputs",
            Self::DeleteOutputs => "delete_outputs",
            Self::Moved => "moved",
            Self::Keyring => "keyring",
            Self::Migrated => "migrated",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        [
            Self::Put,
            Self::Delete,
            Self::Outputs,
            Self::DeleteOutputs,
            Self::Moved,
            Self::Keyring,
            Self::Migrated,
        ]
        .into_iter()
        .find(|op| op.as_str() == text)
    }
}

impl std::fmt::Display for Op {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The log's name for the keyring, which no resource id can take.
pub const KEYRING_NAME: &str = ".keyring";
/// The log's name for the moved marker.
pub const MOVED_NAME: &str = ".moved";
/// The name the outputs record is sealed and logged under, which no resource id can take.
pub const OUTPUTS_NAME: &str = ".outputs";

/// One write in a stage's version log, as the store applied it.
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    /// Per stage; only grows.
    pub seq: u64,
    /// When the store applied it, in ms since the Unix epoch, on the store's clock.
    pub at_ms: u64,
    /// The holder of the lock it was written under.
    pub holder: String,
    pub op: Op,
    /// The row's fqn, or the record's name (`.keyring`, `.outputs`, `.moved`).
    pub fqn: Option<String>,
    /// What was written, exactly as stored (sealed on a sealed stage); none for a delete.
    pub bytes: Option<Vec<u8>>,
}

impl std::fmt::Debug for Entry {
    // The bytes may be a plaintext row: only their length.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry")
            .field("seq", &self.seq)
            .field("at_ms", &self.at_ms)
            .field("holder", &self.holder)
            .field("op", &self.op)
            .field("fqn", &self.fqn)
            .field("bytes", &self.bytes.as_ref().map(Vec::len))
            .finish()
    }
}

/// A page of a stage's version log, newest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct History {
    pub entries: Vec<Entry>,
    /// Ask for entries `before` this for the next page.
    pub next: Option<u64>,
    /// The oldest seq the stage can be rebuilt at; none when no entry is inside the window.
    pub restorable_from: Option<u64>,
}

/// What a keyring entry holds: the active data key and its wrappers' ids, never a wrapped key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyringSummary {
    pub active: String,
    pub wrappers: Vec<String>,
}

impl KeyringSummary {
    /// The summary of a stored keyring; `None` if it is not one.
    pub fn of(keyring: &[u8]) -> Option<Self> {
        let keyring: Json = serde_json::from_slice(keyring).ok()?;
        let active = keyring.get("active")?.as_str()?;
        let data_key = keyring
            .get("data_keys")?
            .as_array()?
            .iter()
            .find(|key| key.get("id").and_then(Json::as_str) == Some(active))?;
        let wrappers = data_key
            .get("wrappings")?
            .as_array()?
            .iter()
            .filter_map(|w| w.get("wrapper").and_then(Json::as_str))
            .map(str::to_owned)
            .collect();
        Some(Self { active: active.to_owned(), wrappers })
    }
}

/// How [`Lock::close`] releases a lock: a request that may fail.
pub type Close<'a> =
    Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + 'a>> + 'a>;

/// Releases a stage's lock when dropped, or when [closed](Lock::close).
#[must_use = "the lock is released as soon as this is dropped"]
pub struct Lock<'a> {
    binding: Option<StageBinding>,
    release: Option<Box<dyn FnOnce() + 'a>>,
    close: Option<Close<'a>>,
}

impl<'a> Lock<'a> {
    /// A lock that `release` ends, when it is dropped or closed.
    pub fn new(release: impl FnOnce() + 'a) -> Self {
        Self { binding: None, release: Some(Box::new(release)), close: None }
    }

    /// Attach the store's authenticated resolution to this acquisition. A legacy lock
    /// has no binding; never derive one from names or the store URL.
    pub fn with_binding(mut self, binding: StageBinding) -> Self {
        self.binding = Some(binding);
        self
    }

    pub(crate) fn for_address(self, stage: &StageAddress) -> Result<Self, StoreError> {
        if self.binding.as_ref().is_some_and(|binding| binding.address() != stage) {
            return Err(StoreError::BindingMismatch { stage: stage.to_string() });
        }
        Ok(self)
    }

    pub(crate) fn binding(&self) -> Option<&StageBinding> {
        self.binding.as_ref()
    }

    /// A lock whose orderly release is a request (a remote lease): [`Lock::close`] runs `close`
    /// and reports whether it worked. Dropping the lock unclosed runs `release` instead.
    pub fn with_close(
        mut self,
        close: impl FnOnce() -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + 'a>> + 'a,
    ) -> Self {
        self.close = Some(Box::new(close));
        self
    }

    /// Release the lock now.
    pub async fn close(mut self) -> Result<(), StoreError> {
        match self.close.take() {
            Some(close) => {
                self.release = None;
                close().await
            }
            None => {
                if let Some(release) = self.release.take() {
                    release();
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
#[test]
fn a_misdirected_binding_releases_the_lock_before_any_state_access() {
    let released = std::cell::Cell::new(false);
    let binding = serde_json::from_str::<StageBinding>(
        r#"{
        "address":"default/payments/prod","binding_generation":2,
        "locator":"stage:00000000000000000000000000000005",
        "project":"00000000000000000000000000000003","registered_at":3,
        "stack":"00000000000000000000000000000004","stage":"00000000000000000000000000000005",
        "store":"00000000000000000000000000000001"
    }"#,
    )
    .unwrap();
    let lock = Lock::new(|| released.set(true)).with_binding(binding.clone());
    let lock = lock.for_address(binding.address()).unwrap();
    assert_eq!(lock.binding(), Some(&binding));
    assert!(!released.get());
    let wrong = StageAddress::in_default("archive", "prod").unwrap();
    assert!(matches!(lock.for_address(&wrong), Err(StoreError::BindingMismatch { .. })));
    assert!(released.get());
}

impl Drop for Lock<'_> {
    fn drop(&mut self) {
        if let Some(release) = self.release.take() {
            release();
        }
    }
}

impl std::fmt::Debug for Lock<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Lock")
    }
}

/// Keeps each stage's rows and its keyring, as bytes. The engine encodes rows before a store
/// sees them (as JSON, sealed when the stage is), so a store never holds a key and cannot read a
/// sealed row. Calls are async, so a store may be a request away (a remote store); the engine
/// awaits each write before going on, so it never races ahead of what it has recorded.
pub trait StateStore {
    /// Take the stage's lock, or fail with [`StoreError::Locked`] naming its holder.
    fn lock(
        &self,
        stage: &StageAddress,
        holder: &str,
    ) -> impl Future<Output = Result<Lock<'_>, StoreError>>;
    /// Every row of the stage, by fqn, as stored.
    fn list(
        &self,
        stage: &StageAddress,
    ) -> impl Future<Output = Result<BTreeMap<String, Vec<u8>>, StoreError>>;
    /// Write a row durably before returning.
    fn put(
        &self,
        stage: &StageAddress,
        fqn: &str,
        row: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>>;
    /// Remove a row; removing a missing row succeeds.
    fn delete(
        &self,
        stage: &StageAddress,
        fqn: &str,
    ) -> impl Future<Output = Result<(), StoreError>>;
    /// The stage's keyring, if its state is sealed (or being sealed).
    fn keyring(
        &self,
        stage: &StageAddress,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, StoreError>>;
    /// Write the stage's keyring durably before returning.
    fn put_keyring(
        &self,
        stage: &StageAddress,
        keyring: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>>;
    /// The stage's outputs record, as stored: written after a deploy whose every step
    /// succeeded, read by other stages' references.
    fn outputs(
        &self,
        stage: &StageAddress,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, StoreError>>;
    /// Write the stage's outputs record durably before returning.
    fn put_outputs(
        &self,
        stage: &StageAddress,
        record: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>>;
    /// Remove the stage's outputs record; removing a missing one succeeds.
    fn delete_outputs(&self, stage: &StageAddress) -> impl Future<Output = Result<(), StoreError>>;
    /// Remove a lock left by a run that is no longer running, or break a remote lease. Returns
    /// the holder it removed, if there was one.
    fn force_unlock(
        &self,
        stage: &StageAddress,
    ) -> impl Future<Output = Result<Option<String>, StoreError>>;
    /// The store the stage moved to (`state migrate`), if it moved. Sessions refuse a moved
    /// stage with [`StoreError::Moved`]; a lock can still be taken, so a migrate can move it back.
    fn moved(
        &self,
        stage: &StageAddress,
    ) -> impl Future<Output = Result<Option<String>, StoreError>>;
    /// Set the stage's moved marker, or clear it with `None`, under the lock.
    fn set_moved(
        &self,
        stage: &StageAddress,
        to: Option<&str>,
    ) -> impl Future<Output = Result<(), StoreError>>;
    /// Log that `state migrate` copied the stage in from `from`: its version log starts there,
    /// so a restore cannot reach back past it. A store that keeps no log does nothing.
    fn migrated(
        &self,
        stage: &StageAddress,
        from: &str,
    ) -> impl Future<Output = Result<(), StoreError>> {
        let _ = (stage, from);
        async { Ok(()) }
    }
    /// Up to `limit` entries of the stage's version log before seq `before` (or the newest),
    /// newest first. `Ok(None)` for a store that keeps no log.
    fn history(
        &self,
        stage: &StageAddress,
        before: Option<u64>,
        limit: usize,
    ) -> impl Future<Output = Result<Option<History>, StoreError>> {
        let _ = (stage, before, limit);
        async { Ok(None) }
    }
    /// Replace log entry `seq`'s bytes in place, under the lock, without logging: sealing and
    /// data-key rotation seal the log again too.
    fn reseal_entry(
        &self,
        stage: &StageAddress,
        seq: u64,
        bytes: &[u8],
    ) -> impl Future<Output = Result<(), StoreError>> {
        let _ = (seq, bytes);
        let stage = stage.to_string();
        async move { Err(StoreError::NoHistory { stage }) }
    }
}

impl<S: StateStore> StateStore for &S {
    async fn lock(&self, stage: &StageAddress, holder: &str) -> Result<Lock<'_>, StoreError> {
        (**self).lock(stage, holder).await
    }
    async fn list(&self, stage: &StageAddress) -> Result<BTreeMap<String, Vec<u8>>, StoreError> {
        (**self).list(stage).await
    }
    async fn put(&self, stage: &StageAddress, fqn: &str, row: &[u8]) -> Result<(), StoreError> {
        (**self).put(stage, fqn, row).await
    }
    async fn delete(&self, stage: &StageAddress, fqn: &str) -> Result<(), StoreError> {
        (**self).delete(stage, fqn).await
    }
    async fn keyring(&self, stage: &StageAddress) -> Result<Option<Vec<u8>>, StoreError> {
        (**self).keyring(stage).await
    }
    async fn put_keyring(&self, stage: &StageAddress, keyring: &[u8]) -> Result<(), StoreError> {
        (**self).put_keyring(stage, keyring).await
    }
    async fn outputs(&self, stage: &StageAddress) -> Result<Option<Vec<u8>>, StoreError> {
        (**self).outputs(stage).await
    }
    async fn put_outputs(&self, stage: &StageAddress, record: &[u8]) -> Result<(), StoreError> {
        (**self).put_outputs(stage, record).await
    }
    async fn delete_outputs(&self, stage: &StageAddress) -> Result<(), StoreError> {
        (**self).delete_outputs(stage).await
    }
    async fn force_unlock(&self, stage: &StageAddress) -> Result<Option<String>, StoreError> {
        (**self).force_unlock(stage).await
    }
    async fn moved(&self, stage: &StageAddress) -> Result<Option<String>, StoreError> {
        (**self).moved(stage).await
    }
    async fn set_moved(&self, stage: &StageAddress, to: Option<&str>) -> Result<(), StoreError> {
        (**self).set_moved(stage, to).await
    }
    async fn migrated(&self, stage: &StageAddress, from: &str) -> Result<(), StoreError> {
        (**self).migrated(stage, from).await
    }
    async fn history(
        &self,
        stage: &StageAddress,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Option<History>, StoreError> {
        (**self).history(stage, before, limit).await
    }
    async fn reseal_entry(
        &self,
        stage: &StageAddress,
        seq: u64,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        (**self).reseal_entry(stage, seq, bytes).await
    }
}

/// How a session turns rows into what a store keeps, and back: JSON, or JSON sealed with the
/// stage's data key.
pub(crate) struct Codec {
    stage: StageAddress,
    sealer: Option<Sealer>,
}

impl Codec {
    pub(crate) fn new(stage: &StageAddress, sealer: Option<Sealer>) -> Self {
        Self { stage: stage.clone(), sealer }
    }

    fn at(&self, fqn: &str) -> String {
        format!("{} row {fqn}", self.stage)
    }

    pub(crate) fn stage(&self) -> &StageAddress {
        &self.stage
    }

    /// A record kept beside the rows (the outputs record), as the store keeps it under `name`:
    /// sealed like a row, or plain JSON on a plaintext stage.
    pub(crate) fn seal_record(&self, name: &str, json: &[u8]) -> Result<Vec<u8>, StoreError> {
        match &self.sealer {
            None => Ok(json.to_vec()),
            Some(sealer) => Ok(sealer.seal(name, json)?),
        }
    }

    /// The JSON of a record [`Codec::seal_record`] made.
    pub(crate) fn open_record(&self, name: &str, stored: &[u8]) -> Result<Vec<u8>, StoreError> {
        match &self.sealer {
            Some(sealer) => Ok(sealer.open(name, stored)?),
            None if is_sealed(stored) => Err(StoreError::Corrupt {
                at: format!("{} {name}", self.stage),
                message: "it is sealed, but the stage has no keyring to open it with".into(),
            }),
            None => Ok(stored.to_vec()),
        }
    }

    pub(crate) fn encode(&self, row: &ResourceState) -> Result<Vec<u8>, StoreError> {
        let corrupt = |e: serde_json::Error| StoreError::Corrupt {
            at: self.at(&row.fqn),
            message: e.to_string(),
        };
        // Every row is written in the current format, whatever format it was read in: an older
        // binary must refuse a row it cannot fully read.
        let current;
        let row = if row.format == STATE_FORMAT {
            row
        } else {
            current = ResourceState { format: STATE_FORMAT, ..row.clone() };
            &current
        };
        match &self.sealer {
            // Plain rows stay readable in an editor.
            None => serde_json::to_vec_pretty(row).map_err(corrupt),
            Some(sealer) => Ok(sealer.seal(&row.fqn, &serde_json::to_vec(row).map_err(corrupt)?)?),
        }
    }

    pub(crate) fn decode(&self, fqn: &str, stored: &[u8]) -> Result<ResourceState, StoreError> {
        let corrupt = |message: String| StoreError::Corrupt { at: self.at(fqn), message };
        let opened;
        let json = match &self.sealer {
            Some(sealer) => {
                opened = sealer.open(fqn, stored)?;
                opened.as_slice()
            }
            None if is_sealed(stored) => {
                return Err(corrupt(
                    "it is sealed, but the stage has no keyring to open it with".into(),
                ));
            }
            None => stored,
        };
        let row: ResourceState =
            serde_json::from_slice(json).map_err(|e| corrupt(e.to_string()))?;
        if row.format > STATE_FORMAT {
            return Err(corrupt(format!(
                "written in state format {}, but this version reads up to {STATE_FORMAT}",
                row.format
            )));
        }
        if row.fqn != fqn {
            return Err(corrupt(format!("it holds the row for {}", row.fqn)));
        }
        Ok(row)
    }
}

/// Whether stored row bytes are a sealed envelope rather than a plain row.
fn is_sealed(stored: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Probe {
        sealed: Option<Json>,
    }
    serde_json::from_slice::<Probe>(stored).is_ok_and(|p| p.sealed.is_some())
}

/// Rows in memory, for tests. It keeps a version log like a remote store's, never pruned.
#[derive(Debug, Default)]
pub struct MemoryStore {
    rows: RefCell<BTreeMap<StageAddress, BTreeMap<String, Vec<u8>>>>,
    keyrings: RefCell<BTreeMap<StageAddress, Vec<u8>>>,
    outputs: RefCell<BTreeMap<StageAddress, Vec<u8>>>,
    locks: RefCell<BTreeMap<StageAddress, String>>,
    logs: RefCell<BTreeMap<StageAddress, Vec<Entry>>>,
    moved: RefCell<BTreeMap<StageAddress, String>>,
    /// The seq of each stage's latest `migrated` entry: a restore cannot reach back past it.
    floors: RefCell<BTreeMap<StageAddress, u64>>,
    /// The log's clock, which never steps back.
    log_at: Cell<u64>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn log(&self, stage: &StageAddress, op: Op, fqn: &str, bytes: Option<Vec<u8>>) -> u64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self.log_at.set(self.log_at.get().max(now));
        let holder = self.locks.borrow().get(stage).cloned().unwrap_or_default();
        let mut logs = self.logs.borrow_mut();
        let log = logs.entry(stage.clone()).or_default();
        let seq = log.last().map_or(1, |e| e.seq + 1);
        let fqn = (op != Op::Migrated).then(|| fqn.to_owned());
        log.push(Entry { seq, at_ms: self.log_at.get(), holder, op, fqn, bytes });
        seq
    }
}

impl StateStore for MemoryStore {
    async fn lock(&self, stage: &StageAddress, holder: &str) -> Result<Lock<'_>, StoreError> {
        if let Some(current) = self.locks.borrow().get(stage) {
            return Err(StoreError::Locked {
                stage: stage.to_string(),
                holder: current.clone(),
                at: "memory".into(),
            });
        }
        self.locks.borrow_mut().insert(stage.clone(), holder.to_owned());
        let stage = stage.clone();
        Ok(Lock::new(move || {
            self.locks.borrow_mut().remove(&stage);
        }))
    }

    async fn list(&self, stage: &StageAddress) -> Result<BTreeMap<String, Vec<u8>>, StoreError> {
        Ok(self.rows.borrow().get(stage).cloned().unwrap_or_default())
    }

    async fn put(&self, stage: &StageAddress, fqn: &str, row: &[u8]) -> Result<(), StoreError> {
        self.rows
            .borrow_mut()
            .entry(stage.clone())
            .or_default()
            .insert(fqn.to_owned(), row.to_vec());
        self.log(stage, Op::Put, fqn, Some(row.to_vec()));
        Ok(())
    }

    async fn delete(&self, stage: &StageAddress, fqn: &str) -> Result<(), StoreError> {
        if let Some(rows) = self.rows.borrow_mut().get_mut(stage) {
            rows.remove(fqn);
        }
        self.log(stage, Op::Delete, fqn, None);
        Ok(())
    }

    async fn keyring(&self, stage: &StageAddress) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.keyrings.borrow().get(stage).cloned())
    }

    async fn put_keyring(&self, stage: &StageAddress, keyring: &[u8]) -> Result<(), StoreError> {
        self.keyrings.borrow_mut().insert(stage.clone(), keyring.to_vec());
        let summary = KeyringSummary::of(keyring).and_then(|s| serde_json::to_vec(&s).ok());
        self.log(stage, Op::Keyring, KEYRING_NAME, summary);
        Ok(())
    }

    async fn outputs(&self, stage: &StageAddress) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.outputs.borrow().get(stage).cloned())
    }

    async fn put_outputs(&self, stage: &StageAddress, record: &[u8]) -> Result<(), StoreError> {
        self.outputs.borrow_mut().insert(stage.clone(), record.to_vec());
        self.log(stage, Op::Outputs, OUTPUTS_NAME, Some(record.to_vec()));
        Ok(())
    }

    async fn delete_outputs(&self, stage: &StageAddress) -> Result<(), StoreError> {
        self.outputs.borrow_mut().remove(stage);
        self.log(stage, Op::DeleteOutputs, OUTPUTS_NAME, None);
        Ok(())
    }

    async fn force_unlock(&self, stage: &StageAddress) -> Result<Option<String>, StoreError> {
        Ok(self.locks.borrow_mut().remove(stage))
    }

    async fn moved(&self, stage: &StageAddress) -> Result<Option<String>, StoreError> {
        Ok(self.moved.borrow().get(stage).cloned())
    }

    async fn set_moved(&self, stage: &StageAddress, to: Option<&str>) -> Result<(), StoreError> {
        match to {
            Some(to) => self.moved.borrow_mut().insert(stage.clone(), to.to_owned()),
            None => self.moved.borrow_mut().remove(stage),
        };
        self.log(stage, Op::Moved, MOVED_NAME, to.map(|to| to.as_bytes().to_vec()));
        Ok(())
    }

    async fn migrated(&self, stage: &StageAddress, from: &str) -> Result<(), StoreError> {
        let seq = self.log(stage, Op::Migrated, "", Some(from.as_bytes().to_vec()));
        self.floors.borrow_mut().insert(stage.clone(), seq);
        Ok(())
    }

    async fn history(
        &self,
        stage: &StageAddress,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Option<History>, StoreError> {
        let logs = self.logs.borrow();
        let log = logs.get(stage).map(Vec::as_slice).unwrap_or_default();
        let older = log.iter().rev().filter(|e| before.is_none_or(|before| e.seq < before));
        let mut entries: Vec<Entry> = older.take(limit.saturating_add(1)).cloned().collect();
        let more = entries.len() > limit;
        entries.truncate(limit);
        let next = if more { entries.last().map(|e| e.seq) } else { None };
        let floor = self.floors.borrow().get(stage).copied().unwrap_or(0);
        let restorable_from = log.iter().map(|e| e.seq).find(|seq| *seq >= floor);
        Ok(Some(History { entries, next, restorable_from }))
    }

    async fn reseal_entry(
        &self,
        stage: &StageAddress,
        seq: u64,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        let mut logs = self.logs.borrow_mut();
        let entry = logs.get_mut(stage).and_then(|log| log.iter_mut().find(|e| e.seq == seq));
        match entry {
            Some(entry) if matches!(entry.op, Op::Put | Op::Outputs) && entry.bytes.is_some() => {
                entry.bytes = Some(bytes.to_vec());
                Ok(())
            }
            _ => Err(StoreError::Corrupt {
                at: format!("{stage}'s log in memory"),
                message: format!("no sealed entry {seq}"),
            }),
        }
    }
}

/// Rows as files: `{root}/{stack}/{stage}/{fqn}.json`, with `/` in the fqn written as `.`
/// (ids cannot contain `.`). Writes go to a temporary file that is synced and then renamed over
/// the row, so a crash leaves the old row or the new one, never a torn one. On Unix, files are
/// readable only by their owner. Files whose names start with `.` are the stage's own, never
/// rows: the lock, `.lock`, created exclusively, the keyring, `.keyring.json`, the outputs
/// record, `.outputs.json`, and the moved marker, `.moved`.
#[derive(Clone, Debug)]
pub struct LocalFileStore {
    root: PathBuf,
}

const LOCK_FILE: &str = ".lock";
const KEYRING_FILE: &str = ".keyring.json";
const OUTPUTS_FILE: &str = ".outputs.json";
const MOVED_FILE: &str = ".moved";

fn io_error(at: &Path, e: &io::Error) -> StoreError {
    StoreError::Io { at: at.display().to_string(), message: e.to_string() }
}

impl LocalFileStore {
    /// A store under `root`, conventionally `.gesta/state` in the project.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Existing two-name layout. Refuse a different project before touching the filesystem.
    pub fn stage_dir(&self, stage: &StageAddress) -> Result<PathBuf, StoreError> {
        stage.require_default()?;
        crate::registry::check_legacy(&self.root)?;
        Ok(self.root.join(stage.stack_name()).join(stage.stage()))
    }

    fn row_file(dir: &Path, fqn: &str) -> PathBuf {
        dir.join(format!("{}.json", fqn.replace('/', ".")))
    }

    pub(crate) fn ensure_dir(dir: &Path) -> Result<(), StoreError> {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir).map_err(|e| io_error(dir, &e))
    }

    fn ensure_stage_dir(&self, dir: &Path) -> Result<(), StoreError> {
        if dir.is_dir() {
            return Ok(());
        }
        // Serialize the first legacy directory with bootstrap. Either makes the root
        // ineligible for the other layout before releasing the same lock.
        Self::ensure_dir(&self.root)?;
        let _lock = crate::registry::legacy_lock(&self.root)?;
        Self::ensure_dir(dir)
    }

    pub(crate) fn create_private(path: &Path) -> io::Result<fs::File> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        options.open(path)
    }

    /// The file at `path`, or `None` if there is none.
    fn read_optional(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
        match fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(path, &e)),
        }
    }

    /// Write `bytes` to `path` through a synced temporary file.
    fn replace(&self, stage_dir: &Path, path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
        self.ensure_stage_dir(stage_dir)?;
        let tmp = path.with_extension("json.tmp");
        // A leftover temporary file from a crashed write is safe to replace.
        let _ = fs::remove_file(&tmp);
        let mut file = Self::create_private(&tmp).map_err(|e| io_error(&tmp, &e))?;
        file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| io_error(&tmp, &e))?;
        fs::rename(&tmp, path).map_err(|e| io_error(path, &e))
    }
}

impl StateStore for LocalFileStore {
    async fn lock(&self, stage: &StageAddress, holder: &str) -> Result<Lock<'_>, StoreError> {
        let dir = self.stage_dir(stage)?;
        self.ensure_stage_dir(&dir)?;
        let path = dir.join(LOCK_FILE);
        match Self::create_private(&path) {
            Ok(mut file) => {
                file.write_all(holder.as_bytes())
                    .and_then(|()| file.sync_all())
                    .map_err(|e| io_error(&path, &e))?;
                Ok(Lock::new(move || {
                    // Best effort: a lock that cannot be removed is reported by the next run.
                    let _ = fs::remove_file(&path);
                }))
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(StoreError::Locked {
                stage: stage.to_string(),
                holder: fs::read_to_string(&path).unwrap_or_else(|_| "an unknown holder".into()),
                at: path.display().to_string(),
            }),
            Err(e) => Err(io_error(&path, &e)),
        }
    }

    async fn list(&self, stage: &StageAddress) -> Result<BTreeMap<String, Vec<u8>>, StoreError> {
        let dir = self.stage_dir(stage)?;
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
            Err(e) => return Err(io_error(&dir, &e)),
        };
        let mut rows = BTreeMap::new();
        for entry in entries {
            let path = entry.map_err(|e| io_error(&dir, &e))?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            let Some(stem) = name.strip_suffix(".json").filter(|_| !name.starts_with('.')) else {
                continue;
            };
            let fqn = stem.replace('.', "/");
            rows.insert(fqn, fs::read(&path).map_err(|e| io_error(&path, &e))?);
        }
        Ok(rows)
    }

    async fn put(&self, stage: &StageAddress, fqn: &str, row: &[u8]) -> Result<(), StoreError> {
        let dir = self.stage_dir(stage)?;
        self.replace(&dir, &Self::row_file(&dir, fqn), row)
    }

    async fn delete(&self, stage: &StageAddress, fqn: &str) -> Result<(), StoreError> {
        let path = Self::row_file(&self.stage_dir(stage)?, fqn);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_error(&path, &e)),
        }
    }

    async fn keyring(&self, stage: &StageAddress) -> Result<Option<Vec<u8>>, StoreError> {
        Self::read_optional(&self.stage_dir(stage)?.join(KEYRING_FILE))
    }

    async fn put_keyring(&self, stage: &StageAddress, keyring: &[u8]) -> Result<(), StoreError> {
        let dir = self.stage_dir(stage)?;
        self.replace(&dir, &dir.join(KEYRING_FILE), keyring)
    }

    async fn outputs(&self, stage: &StageAddress) -> Result<Option<Vec<u8>>, StoreError> {
        Self::read_optional(&self.stage_dir(stage)?.join(OUTPUTS_FILE))
    }

    async fn put_outputs(&self, stage: &StageAddress, record: &[u8]) -> Result<(), StoreError> {
        let dir = self.stage_dir(stage)?;
        self.replace(&dir, &dir.join(OUTPUTS_FILE), record)
    }

    async fn delete_outputs(&self, stage: &StageAddress) -> Result<(), StoreError> {
        let path = self.stage_dir(stage)?.join(OUTPUTS_FILE);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_error(&path, &e)),
        }
    }

    async fn moved(&self, stage: &StageAddress) -> Result<Option<String>, StoreError> {
        let path = self.stage_dir(stage)?.join(MOVED_FILE);
        let Some(bytes) = Self::read_optional(&path)? else {
            return Ok(None);
        };
        String::from_utf8(bytes).map(Some).map_err(|_| StoreError::Corrupt {
            at: path.display().to_string(),
            message: "the moved marker is not UTF-8".into(),
        })
    }

    async fn set_moved(&self, stage: &StageAddress, to: Option<&str>) -> Result<(), StoreError> {
        let dir = self.stage_dir(stage)?;
        let path = dir.join(MOVED_FILE);
        match to {
            Some(to) => self.replace(&dir, &path, to.as_bytes()),
            None => match fs::remove_file(&path) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(io_error(&path, &e)),
            },
        }
    }

    async fn force_unlock(&self, stage: &StageAddress) -> Result<Option<String>, StoreError> {
        let path = self.stage_dir(stage)?.join(LOCK_FILE);
        let holder = fs::read_to_string(&path).unwrap_or_else(|_| "an unknown holder".into());
        match fs::remove_file(&path) {
            Ok(()) => Ok(Some(holder)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_error(&path, &e)),
        }
    }
}
