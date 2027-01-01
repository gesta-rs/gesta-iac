use super::Error;
use crate::{
    identity::{DispatchId, OperationId, StageId, StoreId},
    record::MAX_COUNTER,
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error as _, MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Active,
    RecoveryOnly,
}

// A derived enum decoder would also accept an object such as {"active": null}.
impl<'de> Deserialize<'de> for Mode {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ModeVisitor;

        impl Visitor<'_> for ModeVisitor {
            type Value = Mode;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("active or recovery_only")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Mode, E> {
                match value {
                    "active" => Ok(Mode::Active),
                    "recovery_only" => Ok(Mode::RecoveryOnly),
                    _ => Err(E::unknown_variant(value, &["active", "recovery_only"])),
                }
            }
        }

        d.deserialize_str(ModeVisitor)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Deploy,
    Observe,
    Record,
    Upload,
    Prepare,
    Decide,
    Install,
    Resume,
    DispatchNext,
    ReleaseCapacity,
    Start,
    ReserveOther,
    RaiseCeiling,
    AbortUnknown,
    PromoteSelf,
}

/// A writer's assertion. Compare it with the current grant inside the mutation transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Grant {
    pub binding_generation: u64,
    pub expires_ms: u64,
    pub graph_generation: u64,
    pub holder: String,
    pub membership_generation: u64,
    pub mode: Mode,
    pub nonce: OperationId,
    pub operation: Option<OperationId>,
    pub stage: StageId,
    pub store: StoreId,
    pub token: u64,
    pub writer_generation: u64,
}

impl<'de> Deserialize<'de> for Grant {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(remote = "Grant", deny_unknown_fields)]
        struct Wire {
            binding_generation: u64,
            expires_ms: u64,
            graph_generation: u64,
            holder: String,
            membership_generation: u64,
            mode: Mode,
            nonce: OperationId,
            // An active grant must include an explicit null.
            #[serde(deserialize_with = "Option::deserialize")]
            operation: Option<OperationId>,
            stage: StageId,
            store: StoreId,
            token: u64,
            writer_generation: u64,
        }

        struct GrantVisitor;

        impl<'de> Visitor<'de> for GrantVisitor {
            type Value = Grant;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a writer grant object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Grant, M::Error> {
                let grant = Wire::deserialize(MapAccessDeserializer::new(map))?;
                if grant.holder.is_empty()
                    || grant.holder.chars().any(char::is_control)
                    || (grant.mode == Mode::RecoveryOnly) != grant.operation.is_some()
                    || grant.binding_generation > MAX_COUNTER
                    || grant.expires_ms > MAX_COUNTER
                    || grant.graph_generation > MAX_COUNTER
                    || grant.membership_generation > MAX_COUNTER
                    || grant.token > MAX_COUNTER
                    || grant.writer_generation > MAX_COUNTER
                {
                    return Err(M::Error::custom("invalid writer grant"));
                }
                Ok(grant)
            }
        }

        d.deserialize_map(GrantVisitor)
    }
}

impl Grant {
    /// `self` is the durable authority. A newer generation fences even an expired writer.
    pub fn check(&self, presented: &Grant, now_ms: u64) -> Result<(), Error> {
        if presented.store != self.store {
            return Err(Error::WrongStore);
        }
        if presented.stage != self.stage {
            return Err(Error::WrongStage);
        }
        if presented.writer_generation != self.writer_generation {
            return Err(Error::StaleWriter);
        }
        if presented.token != self.token || now_ms >= self.expires_ms {
            return Err(Error::LeaseLost);
        }
        if presented.binding_generation != self.binding_generation {
            return Err(Error::StaleBinding);
        }
        if presented.membership_generation != self.membership_generation {
            return Err(Error::StaleMembership);
        }
        if presented.graph_generation != self.graph_generation {
            return Err(Error::StalePermit);
        }
        if presented.mode != self.mode
            || presented.operation != self.operation
            || presented.nonce != self.nonce
            || presented.expires_ms != self.expires_ms
            || presented.holder != self.holder
        {
            return Err(Error::GrantMismatch);
        }
        Ok(())
    }

    /// Check scope after fencing. `approved_next` comes from the frozen plan, not the caller.
    pub fn authorize(
        &self,
        action: Action,
        operation: OperationId,
        dispatch: Option<DispatchId>,
        approved_next: Option<DispatchId>,
    ) -> Result<(), Error> {
        match action {
            Action::RaiseCeiling | Action::AbortUnknown | Action::PromoteSelf => {
                return Err(match self.mode {
                    Mode::Active => Error::OutsideScope,
                    Mode::RecoveryOnly => Error::RecoveryOnly,
                });
            }
            Action::Deploy | Action::Start | Action::ReserveOther => {
                if self.mode == Mode::RecoveryOnly {
                    return Err(Error::RecoveryOnly);
                }
            }
            Action::Observe
            | Action::Record
            | Action::Upload
            | Action::Prepare
            | Action::Decide
            | Action::Install
            | Action::Resume
            | Action::DispatchNext
            | Action::ReleaseCapacity => {
                if self.mode == Mode::RecoveryOnly && self.operation != Some(operation) {
                    return Err(Error::WrongOperation);
                }
            }
        }
        if action == Action::DispatchNext && (dispatch.is_none() || dispatch != approved_next) {
            return Err(Error::OutsideScope);
        }
        Ok(())
    }
}
