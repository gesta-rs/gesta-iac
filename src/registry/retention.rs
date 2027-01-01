use crate::{
    capacity::Dirty,
    identity::{PinId, ResourceId, StageId, TicketId},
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
    #[serde(deserialize_with = "Option::deserialize")]
    pub availability: Option<String>,
    pub dirty: Dirty,
}

impl ReadPin {
    /// The stage and registry preconditions captured together. This is a historical
    /// sample, not permission to start work without rechecking the current writer.
    pub fn base(&self) -> crate::capacity::Base {
        crate::capacity::Base {
            head: self.head.clone(),
            gate_sequence: self.gate_sequence,
            ownership_epoch: self.ownership_epoch,
            dirty: self.dirty.clone(),
        }
    }
}

/// Resume strictly after this resource on the same read pin.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceCursor {
    pub pin: PinId,
    pub after: ResourceId,
}

/// Sealed resource frames from a single snapshot, ordered by resource id.
#[derive(Debug, Eq, PartialEq)]
pub struct ResourcePage {
    pub entries: Vec<(ResourceId, Vec<u8>)>,
    /// Ids on this page marked by either the pinned head or the in-flight dirty set.
    /// Their frames are historical and cannot supply fresh outputs.
    pub unavailable: std::collections::BTreeSet<ResourceId>,
    pub next: Option<ResourceCursor>,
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
