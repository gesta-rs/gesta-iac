use super::Error;
use crate::{
    identity::{EvidenceId, InstanceId, OperationId, ResourceId, StageId, TypeToken},
    record::{MAX_COUNTER, preflight_count},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OwnerKind {
    Provider,
    Component,
    State,
}

/// A physical copy and the pointer to its observation, never the observation itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyEvidence {
    pub id: InstanceId,
    pub evidence: EvidenceId,
}

fn serialize_token<S: Serializer>(token: &TypeToken, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(token.as_str())
}

fn deserialize_token<'de, D: Deserializer<'de>>(d: D) -> Result<TypeToken, D::Error> {
    String::deserialize(d)?.parse().map_err(D::Error::custom)
}

/// Unchecked fields of an active claim. Convert to [`Owner`] before using them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerFields {
    pub stage: StageId,
    pub resource: ResourceId,
    pub operation: OperationId,
    pub owner_generation: u64,
    pub kind: OwnerKind,
    #[serde(
        rename = "type",
        serialize_with = "serialize_token",
        deserialize_with = "deserialize_token"
    )]
    pub token: TypeToken,
    pub instances: Vec<CopyEvidence>,
}

/// Active registry claim. Reservation, recovery and retirement are not active ownership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "OwnerFields")]
pub struct Owner(OwnerFields);

impl TryFrom<OwnerFields> for Owner {
    type Error = Error;

    fn try_from(fields: OwnerFields) -> Result<Self, Error> {
        let namespace = fields.token.as_str().split('.').next();
        if !(1..=MAX_COUNTER).contains(&fields.owner_generation)
            || (fields.kind == OwnerKind::State) != (namespace == Some("Gesta"))
            || (fields.kind == OwnerKind::Provider) == fields.instances.is_empty()
        {
            return Err(Error::InvalidOwner);
        }
        if fields.kind == OwnerKind::Component {
            fields.token.check_component([]).map_err(|_| Error::InvalidOwner)?;
        }
        // At most one current plus sixteen old copies. Keep their order and avoid a second index.
        let mut copies = fields.instances.as_slice();
        if let Some((_, old)) = copies.split_first() {
            preflight_count("old_copies", old.len()).map_err(|_| Error::InvalidOwner)?;
        }
        while let Some((copy, rest)) = copies.split_first() {
            if rest.iter().any(|other| other.id == copy.id) {
                return Err(Error::DuplicateInstance);
            }
            copies = rest;
        }
        Ok(Self(fields))
    }
}

impl Owner {
    pub fn stage(&self) -> StageId {
        self.0.stage
    }

    pub fn resource(&self) -> ResourceId {
        self.0.resource
    }

    pub fn operation(&self) -> OperationId {
        self.0.operation
    }

    pub fn generation(&self) -> u64 {
        self.0.owner_generation
    }

    pub fn kind(&self) -> OwnerKind {
        self.0.kind
    }

    pub fn token(&self) -> &TypeToken {
        &self.0.token
    }

    /// Current first, then outstanding old copies in publication order.
    pub fn instances(&self) -> &[CopyEvidence] {
        &self.0.instances
    }

    /// Compare the entire prior claim. Cleanup can change copies without a generation bump.
    pub fn check_prior(&self, expected: &Self) -> Result<(), Error> {
        if self != expected {
            return Err(Error::StaleOwner);
        }
        Ok(())
    }

    /// Match a physical copy after looking up the active claim by resource id.
    pub fn match_claim(
        &self,
        stage: StageId,
        owner_generation: u64,
        instance: InstanceId,
    ) -> Result<(), Error> {
        if self.stage() != stage {
            return Err(Error::WrongStage);
        }
        if self.generation() != owner_generation {
            return Err(Error::StaleOwner);
        }
        if self.kind() != OwnerKind::Provider {
            return Err(Error::NonProvider);
        }
        if !self.instances().iter().any(|copy| copy.id == instance) {
            return Err(Error::WrongInstance);
        }
        Ok(())
    }
}

/// Check the registration already stored for this token, not a (token, namespace) key.
pub fn register_type(
    token: &TypeToken,
    registered_owner: Option<&str>,
    proposed_owner: &str,
) -> Result<(), Error> {
    if token.as_str().split('.').next() != Some(proposed_owner)
        || registered_owner.is_some_and(|owner| owner != proposed_owner)
    {
        return Err(Error::NamespaceConflict);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemovalPolicy {
    Destroy,
    Retain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CleanupPolicy {
    pub protect: bool,
    pub removal: RemovalPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Disposition {
    Refuse,
    Retain,
    Delete,
}

impl CleanupPolicy {
    /// Apply the current policy without weakening the safeguard captured for this copy.
    /// `Delete` still requires confirmation before retiring the claim.
    pub fn disposition(self, effective: Self) -> Disposition {
        if self.protect || effective.protect {
            Disposition::Refuse
        } else if self.removal == RemovalPolicy::Retain
            || effective.removal == RemovalPolicy::Retain
        {
            Disposition::Retain
        } else {
            Disposition::Delete
        }
    }
}
