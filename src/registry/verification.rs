//! Store-side verification of a pinned publication. The engine authenticates the
//! checkpoint and proposed changes. The store checks their public object graph.
//! Commit each successful step with its private scratch index and pins. Roll back
//! both on error. Only `VerifyInventory` comes from the caller, never this state.
mod admission;
mod walk;

use super::capacity::{InventoryPage, version};
use crate::{
    dispatch::{self, VerifyInventory, digest, fields},
    identity::{OperationId, ResourceId, StageId},
    ownership::Owner,
    record::{MAX_COUNTER, MAX_FRAME, transport},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub use admission::Admission;
pub use walk::Verification;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("incomplete")]
    Incomplete,
    #[error("immutable_conflict")]
    ImmutableConflict,
    #[error("wrong_kind")]
    WrongKind,
    #[error("stale_head")]
    StaleHead,
    #[error("decision_mismatch")]
    DecisionMismatch,
    #[error("checkpoint_mismatch")]
    CheckpointMismatch,
    #[error("stale_owner")]
    StaleOwner,
    #[error("evidence_mismatch")]
    EvidenceMismatch,
    #[error("inventory_mismatch")]
    InventoryMismatch,
    #[error("stale_cursor")]
    StaleCursor,
    #[error("recovery_required")]
    Recovery,
    #[error("too_large")]
    TooLarge,
    #[error("depth")]
    Depth,
    #[error("cycle")]
    Cycle,
    #[error("not_reachable")]
    NotReachable,
    #[error("wrong_stage")]
    WrongStage,
}

impl From<dispatch::Error> for Error {
    fn from(error: dispatch::Error) -> Self {
        match error {
            dispatch::Error::TooLarge => Self::TooLarge,
            dispatch::Error::InventoryMismatch => Self::InventoryMismatch,
            _ => Self::WrongKind,
        }
    }
}

/// Admission is keyed by stage and role, not just by content digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Head,
    Checkpoint,
    Affected,
    Resources,
    Ownership,
    Availability,
    Evidence,
    Delta,
    Inventory,
}

/// The snapshot must stay pinned through publication. `version_length` reads
/// the receipt made when the store hashed the exact bytes, not a caller's length.
/// The owner is the complete claim in the pinned predecessor generation.
pub trait Dictionary {
    fn object(&self, stage: StageId, role: Role, id: &str) -> Result<Vec<u8>, Error>;
    fn version_length(&self, stage: StageId, role: Role, id: &str) -> Result<usize, Error>;
    fn owner(&self, stage: StageId, key: ResourceId) -> Result<Option<Owner>, Error>;
}

/// A fresh ordered index per (stage, operation, manifest). A durable store can
/// keep these entries in separate rows instead of rewriting a growing cursor.
pub trait Scratch {
    fn get(&self, key: &str) -> Result<Option<Value>, Error>;
    fn insert(&mut self, key: String, value: Value) -> Result<(), Error>;
    fn take(&mut self, key: &str) -> Result<Option<Value>, Error>;
    fn first(&self, prefix: &str) -> Result<Option<String>, Error>;
}

impl Scratch for BTreeMap<String, Value> {
    fn get(&self, key: &str) -> Result<Option<Value>, Error> {
        Ok(self.get(key).cloned())
    }
    fn insert(&mut self, key: String, value: Value) -> Result<(), Error> {
        if self.insert(key, value).is_some() {
            return Err(Error::Recovery);
        }
        Ok(())
    }
    fn take(&mut self, key: &str) -> Result<Option<Value>, Error> {
        Ok(self.remove(key))
    }
    fn first(&self, prefix: &str) -> Result<Option<String>, Error> {
        Ok(self
            .range(prefix.to_owned()..)
            .next()
            .and_then(|(k, _)| k.starts_with(prefix).then(|| k.clone())))
    }
}

/// Commitments from authenticated operation state, independent of the submitted manifest.
pub struct Approved<'a> {
    pub checkpoint: &'a str,
    pub candidate_head: &'a str,
    pub delta_root: Option<&'a str>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    stage: StageId,
    operation: OperationId,
    manifest: String,
    inventory: String,
    checkpoint: String,
}

fn object(store: &impl Dictionary, stage: StageId, role: Role, id: &str) -> Result<Value, Error> {
    let bytes = store.object(stage, role, id)?;
    let limit = if matches!(role, Role::Head | Role::Checkpoint) { 4096 } else { 65536 };
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    if !transport::matches_digest(id, &Sha256::digest(&bytes)) {
        return Err(Error::ImmutableConflict);
    }
    transport::parse(&bytes).map_err(|_| Error::WrongKind)
}

fn counter(value: &Value) -> Result<u64, Error> {
    transport::counter(value).map_err(|_| Error::WrongKind)
}

fn root(value: &Value) -> Result<Option<&str>, Error> {
    if value.is_null() { Ok(None) } else { Ok(Some(digest(value)?)) }
}

struct Head<'a> {
    revision: u64,
    deployment: u64,
    epoch: u64,
    resources: Option<&'a str>,
    ownership: Option<&'a str>,
    availability: Option<&'a str>,
    evidence: Option<&'a str>,
}

impl<'a> Head<'a> {
    fn parse(value: &'a Value, stage: StageId) -> Result<Self, Error> {
        let [s, revision, deployment, epoch, roots] =
            fields(value, ["stage", "revision", "deployment", "ownership_epoch", "roots"])?;
        let [resources, ownership, availability, evidence] =
            fields(roots, ["resources", "ownership", "availability", "evidence"])?;
        if StageId::deserialize(s).ok() != Some(stage) {
            return Err(Error::WrongStage);
        }
        let head = Self {
            revision: counter(revision)?,
            deployment: counter(deployment)?,
            epoch: counter(epoch)?,
            resources: root(resources)?,
            ownership: root(ownership)?,
            availability: root(availability)?,
            evidence: root(evidence)?,
        };
        if head.deployment > head.revision
            || head.epoch > head.revision
            || head.resources.is_some() != head.ownership.is_some()
            || (head.resources.is_none() && head.evidence.is_some())
            || (head.revision == 0 && (head.resources.is_some() || head.availability.is_some()))
        {
            return Err(Error::StaleHead);
        }
        Ok(head)
    }
}

impl Admission {
    /// Use the live preparing header including the pinned predecessor and dirty
    /// generation. Both heads and the checkpoint are fetched by their commitments.
    pub fn begin(
        store: &impl Dictionary,
        header: &Value,
        approved: Approved<'_>,
        manifest: &Value,
    ) -> Result<Self, Error> {
        let bytes = transport::canonical(manifest).map_err(|_| Error::WrongKind)?;
        if bytes.len() > 4096 {
            return Err(Error::TooLarge);
        }
        let [
            s,
            op,
            predecessor,
            prior,
            revision,
            candidate,
            membership,
            epoch,
            cp,
            delta,
            inv,
            acks,
        ] = fields(
            manifest,
            [
                "stage",
                "operation",
                "predecessor",
                "predecessor_head",
                "revision",
                "candidate_head",
                "membership_generation",
                "ownership_epoch",
                "checkpoint",
                "delta_root",
                "inventory",
                "acks",
            ],
        )?;
        let stage = StageId::deserialize(s).map_err(|_| Error::WrongStage)?;
        let operation = OperationId::deserialize(op).map_err(|_| Error::DecisionMismatch)?;
        let delta = root(delta)?;
        let inventory = digest(inv)?;
        let prior = digest(prior)?;
        let candidate = digest(candidate)?;
        let cp = digest(cp)?;
        if cp != approved.checkpoint {
            return Err(Error::CheckpointMismatch);
        }
        if candidate != approved.candidate_head
            || delta != approved.delta_root
            || acks
                != &if delta.is_some() { json!(["stage", "registry"]) } else { json!(["stage"]) }
            || counter(membership)? == 0
        {
            return Err(Error::DecisionMismatch);
        }
        let header = header.as_object().ok_or(Error::CheckpointMismatch)?;
        if header.get("phase").and_then(Value::as_str) != Some("preparing")
            || header.get("stage") != Some(s)
            || header.get("operation") != Some(op)
            || header.get("membership_generation") != Some(membership)
            || header.get("ownership_epoch") != Some(epoch)
            || header.get("predecessor_head").and_then(Value::as_str) != Some(prior)
            || header.get("checkpoint").is_some_and(|id| id != cp)
        {
            return Err(Error::StaleHead);
        }
        let checkpoint = object(store, stage, Role::Checkpoint, cp)?;
        let sealed = checkpoint.as_object().ok_or(Error::CheckpointMismatch)?;
        const LIVE: [&str; 14] = [
            "store",
            "stage",
            "operation",
            "binding_generation",
            "membership_generation",
            "graph_generation",
            "ownership_epoch",
            "predecessor_head",
            "dirty",
            "capacity",
            "plan_root",
            "journal_root",
            "resolution_root",
            "obligations_root",
        ];
        if sealed.len() != LIVE.len() + 4
            || LIVE.iter().any(|&k| !sealed.contains_key(k) || header.get(k) != sealed.get(k))
        {
            return Err(Error::CheckpointMismatch);
        }
        let field = |name: &str| sealed.get(name).ok_or(Error::CheckpointMismatch);
        let affected = digest(field("affected")?)?;
        let evidence = root(field("evidence_root")?)?;
        let availability = root(field("availability")?)?;
        let result = field("result")?.as_str().ok_or(Error::CheckpointMismatch)?;
        if !matches!(result, "success" | "maintenance" | "partial")
            || (result == "partial") != root(field("obligations_root")?)?.is_some()
        {
            return Err(Error::CheckpointMismatch);
        }
        let old = object(store, stage, Role::Head, prior)?;
        let new = object(store, stage, Role::Head, candidate)?;
        let old = Head::parse(&old, stage)?;
        let new = Head::parse(&new, stage)?;
        if old.revision != counter(predecessor)?
            || old.epoch != counter(epoch)?
            || new.revision != counter(revision)?
            || new.revision != old.revision + 1
            || new.deployment != old.deployment + u64::from(result == "success")
            || new.availability != availability
            || !matches!(new.epoch.checked_sub(old.epoch), Some(0 | 1))
        {
            return Err(Error::StaleHead);
        }
        let binding = Binding {
            stage,
            operation,
            manifest: version(&bytes),
            inventory: inventory.into(),
            checkpoint: cp.into(),
        };
        Ok(Self::start(binding, old, new, affected, evidence, delta))
    }
}
