use super::{ProjectId, StackId, StageAddress, StageId, StoreId};
use crate::record::MAX_COUNTER;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error, MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::fmt;

/// An inconsistent registration result. A binding does not establish current authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BindingError {
    #[error("registry ids must be distinct")]
    DuplicateId,
    #[error("stage locator does not match the registered stage")]
    InvalidLocator,
    #[error("invalid binding generation")]
    InvalidGeneration,
    #[error("invalid registration generation")]
    InvalidRegistration,
}

/// A registry snapshot, not a lease. Replaying a registration can return an old address
/// even after the binding has been renamed or retired.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct StageBinding(Registration);

impl<'de> Deserialize<'de> for StageBinding {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct BindingVisitor;

        impl<'de> Visitor<'de> for BindingVisitor {
            type Value = StageBinding;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a stage registration object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                Registration::deserialize(MapAccessDeserializer::new(map))?
                    .try_into()
                    .map_err(M::Error::custom)
            }
        }

        d.deserialize_map(BindingVisitor)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    #[serde(serialize_with = "write_address", deserialize_with = "parse_address")]
    address: StageAddress,
    binding_generation: u64,
    locator: Box<str>,
    project: ProjectId,
    registered_at: u64,
    stack: StackId,
    stage: StageId,
    store: StoreId,
}

fn write_address<S: Serializer>(address: &StageAddress, s: S) -> Result<S::Ok, S::Error> {
    s.collect_str(address)
}

fn parse_address<'de, D: Deserializer<'de>>(d: D) -> Result<StageAddress, D::Error> {
    String::deserialize(d)?.parse().map_err(D::Error::custom)
}

impl TryFrom<Registration> for StageBinding {
    type Error = BindingError;

    fn try_from(value: Registration) -> Result<Self, Self::Error> {
        let mut ids = [value.store.0, value.project.0, value.stack.0, value.stage.0];
        ids.sort_unstable();
        if !ids.is_sorted_by(|a, b| a < b) {
            return Err(BindingError::DuplicateId);
        }
        let target = value.locator.strip_prefix("stage:").and_then(|s| s.parse().ok());
        if target != Some(value.stage) {
            return Err(BindingError::InvalidLocator);
        }
        if !(1..=MAX_COUNTER).contains(&value.binding_generation) {
            return Err(BindingError::InvalidGeneration);
        }
        if !(1..=MAX_COUNTER).contains(&value.registered_at) {
            return Err(BindingError::InvalidRegistration);
        }
        Ok(Self(value))
    }
}

impl StageBinding {
    /// Check a v9 registration result. `registered_at` is the historical membership
    /// generation of registration. Discover the current membership separately.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: StoreId,
        project: ProjectId,
        stack: StackId,
        stage: StageId,
        address: StageAddress,
        locator: impl Into<Box<str>>,
        generation: u64,
        registered_at: u64,
    ) -> Result<Self, BindingError> {
        Registration {
            address,
            binding_generation: generation,
            locator: locator.into(),
            project,
            registered_at,
            stack,
            stage,
            store,
        }
        .try_into()
    }

    pub fn store(&self) -> StoreId {
        self.0.store
    }

    pub fn project(&self) -> ProjectId {
        self.0.project
    }

    pub fn stack(&self) -> StackId {
        self.0.stack
    }

    pub fn stage(&self) -> StageId {
        self.0.stage
    }

    pub fn address(&self) -> &StageAddress {
        &self.0.address
    }

    pub fn locator(&self) -> &str {
        &self.0.locator
    }

    /// The generation of this name binding, not the registry membership generation.
    pub fn generation(&self) -> u64 {
        self.0.binding_generation
    }

    /// The membership generation when the stage was first registered.
    pub fn registered_at(&self) -> u64 {
        self.0.registered_at
    }
}
