//! Dispatch preparation. A public plan proves membership, not consent. Authenticate
//! the exact sealed approval before comparing a provider's proposed action.
mod approval;
mod approvals;
pub(crate) mod candidate;
pub use approvals::Approvals;
mod evidence;
pub use evidence::*;
mod graph;
pub use graph::JournalGraph;
mod inventory;
pub use inventory::{InventoryBuilder, InventoryPlan};
mod index;
mod journal;
pub use journal::{JournalReader, Settlement, VerifiedJournal, check_transition};
pub(crate) use journal::{check_payload, seal_outcome};
mod pending;
mod prior;
pub(crate) enum CheckpointBasis<'a> {
    Journal(&'a JournalEntry, Option<&'a JournalEntry>, &'a crate::record::Map),
    Satisfied(&'a serde_json::Value),
    Retained,
}
pub use prior::{
    CheckpointProof, CopyObservation, PriorProof, RecoveredExisting, ResourceIndexPlan,
};
pub(crate) use prior::{
    availability_index, digest, evidence_index, fields, ownership_index, proof_path, read_path,
    replacement_pair, rows, visit_range, visit_unavailable,
};
mod provider;
use crate::{
    capacity::FrozenPlan,
    identity::{DispatchId, StageBinding},
    record::{Map, Record, RecordKey, Slot, transport},
};
pub use approval::*;
pub use index::*;
pub use provider::*;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("inventory_mismatch")]
    InventoryMismatch,
    #[error("stale_cursor")]
    StaleCursor,
    #[error("invalid_transition")]
    InvalidTransition,
    #[error("terminal_outcome")]
    TerminalOutcome,
    #[error("evidence_mismatch")]
    EvidenceMismatch,
    #[error("inconclusive")]
    Inconclusive,
    #[error("invalid_recovery")]
    InvalidRecovery,
    #[error("provider_preflight")]
    Preflight,
    #[error("invalid_props")]
    InvalidProps,
    #[error(transparent)]
    Record(#[from] crate::record::Error),
    #[error("plan_ceiling")]
    PlanCeiling,
    #[error("destructive_detail")]
    DestructiveDetail,
    #[error("scope_changed")]
    ScopeChanged,
    #[error("proposal_changed")]
    ProposalChanged,
    #[error("foreign_owner")]
    ForeignOwner,
    #[error("stale_owner")]
    StaleOwner,
    #[error("replacement_order")]
    ReplacementOrder,
    #[error("intent_mismatch")]
    IntentMismatch,
    #[error("missing_object")]
    MissingObject,
    #[error("stale_obligations")]
    StaleObligations,
    #[error("invalid_obligations")]
    InvalidObligations,
    #[error("stale_journal")]
    StaleJournal,
    #[error("journal_identity")]
    JournalIdentity,
    #[error("dispatch_conflict")]
    DispatchConflict,
    #[error("stale_dirty")]
    StaleDirty,
    #[error("missing_dirty")]
    MissingDirty,
    #[error("blocked")]
    Blocked,
    #[error("too_large")]
    TooLarge,
    #[error("invalid_index")]
    InvalidIndex,
    #[error("wrong_operation")]
    WrongOperation,
    #[error("wrong_stage")]
    WrongStage,
    #[error("capacity")]
    Capacity,
}

pub(crate) fn field<'a>(m: &'a Map, name: &str) -> Result<&'a crate::record::Value, Error> {
    m.get(name).ok_or(Error::IntentMismatch)
}

impl FrozenPlan {
    /// Open the exact frame committed by this dispatch. The key and binding come from
    /// trusted stage selection. An authenticated record in a different slot is not consent.
    pub fn open_intent(
        &self,
        binding: &StageBinding,
        key: &RecordKey<'_>,
        dispatch: DispatchId,
        frame: &[u8],
    ) -> Result<Record, Error> {
        if binding.stage() != self.stage() || !key.bound_to(binding.stack(), self.stage()) {
            return Err(Error::WrongStage);
        }
        let step = self.dispatch(dispatch).ok_or(Error::MissingObject)?;
        if frame.len() != step.length
            || !transport::matches_digest(&step.version, &Sha256::digest(frame))
        {
            return Err(Error::IntentMismatch);
        }
        let record = key.open(frame, &Slot::new("approved_intent", step.resource, None)?)?;
        let p = record.payload()?;
        if field(p, "operation")?.text()?.parse() != Ok(self.operation())
            || field(p, "dispatch")?.text()?.parse() != Ok(dispatch)
            || field(p, "instance")?.text()?.parse() != Ok(step.instance)
            || field(p, "action")?.text()? != step.action()
        {
            return Err(Error::IntentMismatch);
        }
        let dependencies = field(p, "dependencies")?.array()?;
        if let Some(id) = step.requires
            && !dependencies.iter().any(|v| v.text().is_ok_and(|v| v.parse() == Ok(id)))
        {
            return Err(Error::IntentMismatch);
        }
        for dependency in dependencies {
            if self
                .dispatch(dependency.text()?.parse().map_err(|_| Error::IntentMismatch)?)
                .is_none()
            {
                return Err(Error::IntentMismatch);
            }
        }
        Ok(record)
    }
}

/// Sealed recovery evidence, not a permit to repeat the call.
pub struct Snapshot {
    pub entry: JournalEntry,
    pub intent: Vec<u8>,
    pub frame: Vec<u8>,
    pub admitted: bool,
    /// Zero before admission. An explicit retry consumes the proof for this number.
    pub attempt: u64,
    pub not_applied_final: bool,
}

/// One resource in a successful stage preparation. The previous owner comes from
/// the pinned registry view. An update keeps that owner unchanged.
pub struct ObservedCandidate<'a> {
    pub before: Option<&'a crate::ownership::Owner>,
    pub after: &'a crate::ownership::Owner,
    pub proof: CheckpointProof<'a>,
}

/// A successful batch of logical deletions. Supply prior owners in resource
/// order and canonical paths for the old and new indexes and ownership delta.
/// The stage verifies the final copy against the bound dispatch and journal.
pub struct DeletionProof<'a> {
    pub before: &'a [crate::ownership::Owner],
    pub checkpoint: &'a [u8],
    pub head: &'a [u8],
    pub pages: &'a [&'a [u8]],
}

/// A single deployment with surviving and deleted resources. Each slice is
/// strictly ordered by resource id. Both commit to the same head and checkpoint.
pub struct MixedProof<'a> {
    pub observed: &'a [ObservedCandidate<'a>],
    pub deleted: DeletionProof<'a>,
}

/// Conditional progress request. Only the stage stores the frontier and visited set.
#[derive(serde::Deserialize, serde::Serialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct VerifyInventory {
    pub operation: crate::identity::OperationId,
    pub manifest: String,
    pub expected_version: u64,
    pub limit: u64,
}

/// Current commitments for a single operation. None denotes an empty index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roots {
    pub dirty: crate::capacity::Dirty,
    pub journal_root: Option<String>,
    pub resolution_root: Option<String>,
    pub obligations_root: Option<String>,
}

/// Pinned inputs for an update, delete or cleanup. The driver supplies authenticated
/// stage selection and the pages and sealed copies referenced by the predecessor.
pub struct Existing<'a> {
    pub binding: &'a StageBinding,
    pub plan: &'a FrozenPlan,
    pub key: &'a RecordKey<'a>,
    pub dispatch: DispatchId,
    pub intent: &'a [u8],
    pub prior: PriorProof<'a>,
}

/// Trusted inputs for one create. The predecessor is the canonical published head,
/// not a revision supplied by the caller of a public mutation route.
pub struct Create<'a> {
    pub binding: &'a StageBinding,
    pub plan: &'a FrozenPlan,
    pub key: &'a RecordKey<'a>,
    pub dispatch: DispatchId,
    pub predecessor: &'a [u8],
    pub intent: &'a [u8],
}

/// A conditional write to a dispatch slot. Only a first pending record requires
/// current dirty coverage. A later observation still has to match the prior version.
pub struct JournalWrite<'a> {
    pub frame: &'a [u8],
    pub expected: Option<&'a str>,
    pub dirty_generation: Option<u64>,
}
