//! Registry-side publication after a durable decision. Inputs from the stage must
//! come from the authenticated participant route, never a public request body.
mod shadow;
use super::Error;
use crate::{
    identity::{OperationId, StageId},
    record::{MAX_COUNTER, transport},
    registry::Grant,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
pub(crate) use shadow::Change;
pub use shadow::{CopyDisposition, OwnerChanges, Progress, Shadow};

fn canonical(v: &Value) -> Result<Vec<u8>, Error> {
    transport::canonical(v).map_err(|_| Error::TooLarge)
}
use crate::record::transport::{matches_digest, valid_hash};

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Decision {
    pub(crate) operation: OperationId,
    pub(crate) stage: StageId,
    pub(crate) revision: u64,
    pub(crate) manifest: String,
    pub(crate) gate_sequence: u64,
    pub(crate) phase: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    acks: [String; 2],
    candidate_head: String,
    checkpoint: String,
    delta_root: String,
    inventory: String,
    membership_generation: u64,
    operation: OperationId,
    ownership_epoch: u64,
    predecessor: u64,
    predecessor_head: String,
    revision: u64,
    stage: StageId,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Install {
    stage: StageId,
    operation: OperationId,
    revision: u64,
    manifest: String,
    installed: String,
    participant: String,
    gate_sequence: u64,
    ownership_epoch: u64,
}

impl Install {
    pub(crate) fn stage(d: &Decision, head: &str, epoch: u64) -> Self {
        Self {
            stage: d.stage,
            operation: d.operation,
            revision: d.revision,
            manifest: d.manifest.clone(),
            installed: head.to_owned(),
            participant: "stage".into(),
            gate_sequence: d.gate_sequence,
            ownership_epoch: epoch,
        }
    }
}

/// The closed gate and invisible owner changes for one decided manifest. An installation
/// alone cannot expose owners. Only the matching stage publication acknowledgement can.
#[derive(Debug)]
pub struct Publication {
    decision: Decision,
    installed: String,
    epoch: u64,
    shadow: Shadow,
    phase: Phase,
}

#[derive(Serialize, Deserialize)]
#[serde(remote = "Publication", deny_unknown_fields)]
struct StoredPublication {
    decision: Decision,
    installed: String,
    epoch: u64,
    #[serde(with = "shadow::StoredShadow")]
    shadow: Shadow,
    phase: Phase,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct ActivePublication(#[serde(with = "StoredPublication")] pub(crate) Publication);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Phase {
    Staging,
    Flipped,
    Published,
    Open,
    Finished,
}

impl Publication {
    /// Begin from the registry's decision, not a decision offered by the stage. The
    /// caller verifies the writer against durable authority inside the same transaction.
    /// Recompute the manifest commitment before accepting the stage's install receipt.
    pub fn begin(
        decision: Value,
        manifest: Value,
        ack: Value,
        grant: &Grant,
        root_page: Option<Value>,
    ) -> Result<Self, Error> {
        let d: Decision = serde_json::from_value(decision).map_err(|_| Error::DecisionMismatch)?;
        let bytes = canonical(&manifest)?;
        if bytes.len() > 4096 {
            return Err(Error::TooLarge);
        }
        if d.phase != "decided"
            || d.gate_sequence == 0
            || d.gate_sequence >= MAX_COUNTER
            || !matches_digest(&d.manifest, &Sha256::digest(&bytes))
        {
            return Err(Error::DecisionMismatch);
        }
        let m: Manifest = serde_json::from_value(manifest).map_err(|_| Error::DecisionMismatch)?;
        let a: Install = serde_json::from_value(ack).map_err(|_| Error::DecisionMismatch)?;
        if m.acks != ["stage", "registry"]
            || m.stage != d.stage
            || m.operation != d.operation
            || m.revision != d.revision
            || m.predecessor.checked_add(1) != Some(d.revision)
            || d.revision > MAX_COUNTER
            || ![&m.candidate_head, &m.checkpoint, &m.inventory, &m.delta_root, &m.predecessor_head]
                .into_iter()
                .all(|s| valid_hash(s))
            || a.participant != "stage"
            || a.stage != d.stage
            || a.operation != d.operation
            || a.manifest != d.manifest
            || a.revision != d.revision
            || a.installed != m.candidate_head
        {
            return Err(Error::DecisionMismatch);
        }
        if a.gate_sequence != d.gate_sequence
            || a.ownership_epoch > MAX_COUNTER
            || !matches!(a.ownership_epoch.checked_sub(m.ownership_epoch), Some(0 | 1))
        {
            return Err(Error::AckMismatch);
        }
        if m.membership_generation != grant.membership_generation {
            return Err(Error::StaleMembership);
        }
        if grant.stage != d.stage {
            return Err(Error::WrongStage);
        }
        if grant.operation.is_some_and(|op| op != d.operation) {
            return Err(Error::WrongOperation);
        }
        let mut shadow = Shadow::new(d.stage, d.operation, d.manifest.clone(), m.delta_root)?;
        if let Some(page) = root_page {
            shadow.expand(page)?;
        }
        Ok(Self {
            decision: d,
            installed: a.installed,
            epoch: a.ownership_epoch,
            shadow,
            phase: Phase::Staging,
        })
    }

    pub(crate) fn check_stored(
        &self,
        d: &Decision,
        ack: &Install,
        root: &str,
    ) -> Result<(), Error> {
        if self.decision != *d
            || self.installed != ack.installed
            || self.epoch != ack.ownership_epoch
            || (self.phase >= Phase::Flipped && !self.progress().complete)
            || !self.shadow.valid(d, root)
        {
            return Err(Error::DecisionMismatch);
        }
        Ok(())
    }

    pub(crate) fn terminal(&self) -> Option<Value> {
        (self.phase == Phase::Finished).then(|| Value::Object(self.receipt()))
    }

    pub(crate) fn published(&self) -> bool {
        self.phase >= Phase::Published
    }

    pub(crate) fn open_base(
        &self,
        dirty: &crate::capacity::Dirty,
    ) -> Option<crate::capacity::Base> {
        (self.phase >= Phase::Open).then(|| crate::capacity::Base {
            head: self.installed.clone(),
            ownership_epoch: self.epoch,
            gate_sequence: self.decision.gate_sequence + 1,
            dirty: dirty.clone(),
        })
    }

    pub fn progress(&self) -> &Progress {
        self.shadow.progress()
    }

    /// Read the pending digest without exposing or reconstructing the shadow frontier.
    pub(crate) fn next_page(&self) -> Option<&str> {
        self.shadow.next_page()
    }

    /// Only the staging phase accepts new batches. Persist the shadow and cursor together.
    pub fn apply<'a>(
        &mut self,
        bytes: &[u8],
        active: &Grant,
        now_ms: u64,
        existing: impl Fn(crate::identity::ResourceId) -> Option<&'a super::Owner>,
    ) -> Result<&Progress, Error> {
        if self.phase != Phase::Staging {
            return Err(Error::SupersededOperation);
        }
        self.shadow.apply(bytes, active, now_ms, existing)
    }

    /// Authenticate the sender before supplying a child branch.
    pub fn expand(&mut self, page: Value) -> Result<(), Error> {
        if self.phase != Phase::Staging {
            return Err(Error::SupersededOperation);
        }
        self.shadow.expand(page)
    }

    fn receipt(&self) -> serde_json::Map<String, Value> {
        let d = &self.decision;
        serde_json::Map::from_iter([
            ("operation".into(), json!(d.operation)),
            ("stage".into(), json!(d.stage)),
            ("revision".into(), json!(d.revision)),
            ("manifest".into(), json!(d.manifest)),
        ])
    }
    fn registry_ack(&self) -> Value {
        let mut ack = self.receipt();
        ack.insert("participant".into(), json!("registry"));
        ack.insert("installed".into(), json!(self.shadow.progress().root));
        Value::Object(ack)
    }
    fn stage_ack(&self, open: bool) -> Value {
        let mut ack = self.receipt();
        ack.insert("installed".into(), json!(self.installed));
        ack.insert("gate_sequence".into(), json!(self.decision.gate_sequence + u64::from(open)));
        ack.insert("ownership_epoch".into(), json!(self.epoch));
        if open {
            ack.insert("gate".into(), json!("open"));
        }
        Value::Object(ack)
    }

    /// Commit the registry generation pointer, not a copy of all owner rows. Keep reads fenced.
    pub fn flip(
        &mut self,
        operation: OperationId,
        manifest: &str,
        expected_batches: u64,
    ) -> Result<Value, Error> {
        if operation != self.decision.operation || manifest != self.decision.manifest {
            return Err(Error::DecisionMismatch);
        }
        let p = self.shadow.progress();
        if !p.complete || p.offset != 0 || p.next_batch != expected_batches {
            return Err(Error::Incomplete);
        }
        self.phase = self.phase.max(Phase::Flipped);
        Ok(self.registry_ack())
    }

    /// Validate the registry flip at the stage. Commit the returned acknowledgement
    /// with the stage's matching dirty-generation clear before sending it to the registry.
    pub fn publish(&mut self, registry_ack: &Value, sequence: u64) -> Result<Value, Error> {
        if self.phase < Phase::Flipped {
            return Err(Error::Incomplete);
        }
        if sequence != self.decision.gate_sequence || *registry_ack != self.registry_ack() {
            return Err(Error::AckMismatch);
        }
        self.phase = self.phase.max(Phase::Published);
        Ok(self.stage_ack(false))
    }

    /// An exact retry returns the same open sequence. A delayed acknowledgement for a
    /// different epoch, sequence, manifest or installed head cannot reopen this gate.
    pub fn open_gate(&mut self, ack: &Value) -> Result<Value, Error> {
        if self.phase < Phase::Published {
            return Err(Error::Incomplete);
        }
        if *ack != self.stage_ack(false) {
            return Err(Error::AckMismatch);
        }
        self.phase = self.phase.max(Phase::Open);
        Ok(self.stage_ack(true))
    }

    /// A missing map entry is unchanged. An explicit `None` is a logical deletion.
    pub fn visible_changes(&self) -> Option<&OwnerChanges> {
        (self.phase >= Phase::Open).then_some(&self.shadow.changes)
    }

    /// Retention releases administrative ownership without asserting cloud deletion.
    pub fn disposition(&self, resource: crate::identity::ResourceId) -> Option<&CopyDisposition> {
        if self.phase < Phase::Open {
            return None;
        }
        self.shadow.dispositions.get(&resource)
    }

    /// A terminal receipt requires the registry's open-gate receipt, not its flip alone.
    pub fn finish(&mut self, gate: &Value) -> Result<Value, Error> {
        if self.phase < Phase::Open {
            return Err(Error::Incomplete);
        }
        if *gate != self.stage_ack(true) {
            return Err(Error::AckMismatch);
        }
        self.phase = Phase::Finished;
        Ok(Value::Object(self.receipt()))
    }
}
