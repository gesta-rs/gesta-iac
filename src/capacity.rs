//! Pre-dispatch admission. Stage and registry charges have separate receipts. Neither
//! a debit nor a frozen plan permits an owner claim until both bounds checks commit.
mod plan;
mod quote;
use crate::{
    identity::{CapacityId, OperationId, StageId},
    record::MAX_COUNTER,
};
pub use plan::*;
pub use quote::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("capacity")]
    Capacity,
    #[error("overflow")]
    Overflow,
    #[error("invalid_quote")]
    InvalidQuote,
    #[error("underquoted")]
    Underquoted,
    #[error("missing_object")]
    MissingObject,
    #[error("invalid_plan")]
    InvalidPlan,
    #[error("too_large")]
    TooLarge,
    #[error("invalid_counter")]
    InvalidCounter,
    #[error("wrong_stage")]
    WrongStage,
    #[error("wrong_operation")]
    WrongOperation,
    #[error("reservation_mismatch")]
    ReservationMismatch,
    #[error("reservation_conflict")]
    ReservationConflict,
    #[error("request_conflict")]
    RequestConflict,
    #[error("id_collision")]
    IdCollision,
    #[error("missing_charge")]
    MissingCharge,
    #[error("incomplete")]
    Incomplete,
    #[error("bounds_pending")]
    BoundsPending,
    #[error("released")]
    Released,
    #[error("ack_mismatch")]
    AckMismatch,
    #[error("stale_plan")]
    StalePlan,
    #[error("recovery_only")]
    RecoveryOnly,
    #[error("unsupported_feature")]
    UnsupportedFeature,
    #[error("invalid_phase")]
    InvalidPhase,
}

/// Fixed header allowance, charged separately from the stage's work pool.
pub const OPENING_BYTES: u64 = 4096;

/// Enforced logical quotas, not a filesystem free-space probe. Opening and stage
/// limits apply per stage. All stages compete for the store's registry allowance.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Quota {
    pub opening: u64,
    pub stage: u64,
    pub index: u64,
}

/// Store-owned cost model. Supply conservative byte ceilings for the actual schema.
/// The cache is one leaf. Shadow and receipt costs cover every distinct resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Costs {
    pub stage_overhead: u64,
    pub cache_per_resource: u64,
    pub cache_slots: u64,
    pub shadow_per_resource: u64,
    pub receipts_per_resource: u64,
    pub frontier: u64,
    pub overhead: u64,
}
impl Costs {
    pub fn required(self, resources: u64) -> Result<IndexBounds, Error> {
        if resources > MAX_COUNTER
            || [
                self.stage_overhead,
                self.cache_slots,
                self.cache_per_resource,
                self.shadow_per_resource,
                self.receipts_per_resource,
                self.frontier,
                self.overhead,
            ]
            .into_iter()
            .any(|n| !(1..=MAX_COUNTER).contains(&n))
        {
            return Err(Error::InvalidCounter);
        }
        let bytes = |cost: u64, n: u64| {
            cost.checked_mul(n).filter(|v| *v <= MAX_COUNTER).ok_or(Error::Overflow)
        };
        let index = IndexBounds {
            cache: bytes(self.cache_per_resource, resources.min(self.cache_slots))?,
            shadow: bytes(self.shadow_per_resource, resources)?,
            receipts: bytes(self.receipts_per_resource, resources)?,
            frontier: self.frontier,
            overhead: self.overhead,
        };
        index.total()?;
        Ok(index)
    }
}

/// Trusted stage snapshot captured by the store, never supplied by a remote client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Base {
    pub head: String,
    /// Sequence of the open registry gate sampled with this head. Registration starts
    /// at zero. Stage-only swaps do not advance it.
    pub gate_sequence: u64,
    pub ownership_epoch: u64,
    pub dirty: Dirty,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dirty {
    pub generation: u64,
    #[serde(deserialize_with = "Option::deserialize")]
    pub root: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Open {
    pub operation: OperationId,
    pub predecessor: String,
    pub requested_capacity: CapacityId,
    pub opening_bytes: u64,
    pub required: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Opening,
    StageCharged,
    BothCharged,
    Ready,
    Frozen,
    Reserved,
    Releasing,
    IndexReleased,
    Released,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Charge {
    pub id: CapacityId,
    pub operation: OperationId,
    pub stage: StageId,
    pub phase: Phase,
    pub stage_bytes: u64,
    pub index_bytes: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub id: CapacityId,
    pub operation: OperationId,
    pub stage: StageId,
    pub phase: Phase,
}

/// The only plan data the stage sends to the registry for bounds admission.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Summary {
    pub stage: StageId,
    pub operation: OperationId,
    pub capacity: CapacityId,
    #[serde(deserialize_with = "Option::deserialize")]
    pub plan_root: Option<String>,
    pub resources: u64,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admission {
    #[serde(flatten)]
    pub summary: Summary,
    pub admitted: bool,
}

/// One authenticated store transaction. Confirmation arguments must originate at the
/// other authority. The store compares them to its own committed receipts.
pub enum Step<'a> {
    Begin {
        request: OperationId,
        bounds: Bounds,
        reservation: Reservation,
    },
    ChargeIndex,
    Confirm(Option<Charge>),
    Freeze(&'a FrozenPlan),
    Admit,
    ConfirmBounds(&'a Admission),
    /// Close admission after publication, or start a clean abort before provider work.
    BeginRelease,
    ReleaseIndex,
    FinishRelease(Release),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum Receipt {
    Charge(Charge),
    Frozen {
        phase: Phase,
        plan_root: Option<String>,
    },
    Admitted(Admission),
    Reserved {
        phase: Phase,
        #[serde(flatten)]
        summary: Summary,
    },
    Release(Release),
}
