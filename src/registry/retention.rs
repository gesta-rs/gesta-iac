use crate::{
    capacity::Dirty,
    identity::{PinId, StageId, TicketId},
};
use serde::{Deserialize, Serialize};

/// A historical resource read. The gate, availability and dirty set are sampled together.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadPin {
    pub id: PinId,
    pub stage: StageId,
    pub head: String,
    pub revision: u64,
    pub expires_ms: u64,
    pub gate_sequence: u64,
    pub ownership_epoch: u64,
    pub availability: Option<String>,
    pub dirty: Dirty,
}

/// One queued edge. Only the store issues tickets. Present the whole ticket on retry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseTicket {
    pub id: TicketId,
    pub stage: StageId,
    pub parent: String,
    pub edge: String,
}

/// The original effect, even if a later publication has since reused the child.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeRelease {
    pub remaining: u64,
    pub enqueue: Option<String>,
}
