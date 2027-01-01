//! Initial ownership reservations inside an admitted store transaction. The stage checks
//! the sibling key first. These rows neither authorize provider calls nor represent owners.

use super::{Error, Owner};
use crate::identity::{InstanceId, OperationId, ResourceId, StageId};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

// A non-provider sends an explicit null, not an omitted field.
fn instance<'de, D: Deserializer<'de>>(d: D) -> Result<Option<InstanceId>, D::Error> {
    Option::deserialize(d)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRequest {
    pub stage: StageId,
    pub resource: ResourceId,
    #[serde(deserialize_with = "instance")]
    pub instance: Option<InstanceId>,
    pub operation: OperationId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClaimStatus {
    Reserved,
    Provisioning,
    Recovering,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub stage: StageId,
    pub resource: ResourceId,
    #[serde(deserialize_with = "instance")]
    pub instance: Option<InstanceId>,
    pub operation: OperationId,
    pub owner_generation: u64,
    pub status: ClaimStatus,
}

impl Claim {
    pub fn request(&self) -> ClaimRequest {
        ClaimRequest {
            stage: self.stage,
            resource: self.resource,
            instance: self.instance,
            operation: self.operation,
        }
    }
}

/// One store's initial claims, including the occupancy of existing owners across stages.
/// Restore from the transaction's durable snapshot, not the requesting stage's declarations.
#[derive(Debug, Default)]
pub struct ClaimIndex {
    rows: BTreeMap<ResourceId, Claim>,
    owned: BTreeSet<ResourceId>,
    instances: BTreeSet<InstanceId>,
    retired: BTreeSet<ResourceId>,
}

impl ClaimIndex {
    /// Restore a store with no published owners.
    pub fn restore(
        rows: impl IntoIterator<Item = Claim>,
        retired: impl IntoIterator<Item = ResourceId>,
    ) -> Result<Self, Error> {
        Self::restore_with_owners(rows, retired, [])
    }

    pub fn restore_with_owners<'a>(
        rows: impl IntoIterator<Item = Claim>,
        retired: impl IntoIterator<Item = ResourceId>,
        owners: impl IntoIterator<Item = &'a Owner>,
    ) -> Result<Self, Error> {
        let mut index = Self::default();
        for id in retired {
            if !index.retired.insert(id) {
                return Err(Error::IdCollision);
            }
        }
        for owner in owners {
            if index.retired.contains(&owner.resource()) {
                return Err(Error::Retired);
            }
            if !index.owned.insert(owner.resource()) {
                return Err(Error::IdCollision);
            }
            for copy in owner.instances() {
                if !index.instances.insert(copy.id) {
                    return Err(Error::DuplicateInstance);
                }
            }
        }
        for row in rows {
            if row.owner_generation != 1 {
                return Err(Error::StaleOwner);
            }
            if row.instance.is_none() && row.status != ClaimStatus::Reserved {
                return Err(Error::NonProvider);
            }
            index.insert(row)?;
        }
        Ok(index)
    }

    pub(crate) fn get(&self, resource: ResourceId) -> Option<&Claim> {
        self.rows.get(&resource)
    }

    pub fn rows(&self) -> impl Iterator<Item = &Claim> {
        self.rows.values()
    }

    pub fn retired(&self) -> impl Iterator<Item = ResourceId> + '_ {
        self.retired.iter().copied()
    }

    fn insert(&mut self, row: Claim) -> Result<(), Error> {
        if self.retired.contains(&row.resource) {
            return Err(Error::Retired);
        }
        if self.owned.contains(&row.resource) {
            return Err(Error::IdCollision);
        }
        let Entry::Vacant(entry) = self.rows.entry(row.resource) else {
            return Err(Error::IdCollision);
        };
        if row.instance.is_some_and(|id| !self.instances.insert(id)) {
            return Err(Error::DuplicateInstance);
        }
        entry.insert(row);
        Ok(())
    }

    /// Replay returns the current state. It never rewinds a dispatched claim to reserved.
    pub fn reserve(&mut self, request: ClaimRequest) -> Result<Claim, Error> {
        if let Some(row) = self.rows.get(&request.resource) {
            return if row.request() == request { Ok(*row) } else { Err(Error::Reserved) };
        }
        let row = Claim {
            stage: request.stage,
            resource: request.resource,
            instance: request.instance,
            operation: request.operation,
            owner_generation: 1,
            status: ClaimStatus::Reserved,
        };
        self.insert(row)?;
        Ok(row)
    }

    fn matching(&self, request: ClaimRequest) -> Result<&Claim, Error> {
        if self.retired.contains(&request.resource) {
            return Err(Error::Retired);
        }
        let row = self.rows.get(&request.resource).ok_or(Error::InvalidTransition)?;
        if row.stage != request.stage {
            return Err(Error::WrongStage);
        }
        if row.operation != request.operation {
            return Err(Error::WrongOperation);
        }
        if row.instance != request.instance {
            return Err(Error::WrongInstance);
        }
        Ok(row)
    }

    fn transition(
        &mut self,
        request: ClaimRequest,
        from: ClaimStatus,
        to: ClaimStatus,
    ) -> Result<Claim, Error> {
        let row = self.matching(request)?;
        if row.instance.is_none() {
            return Err(Error::NonProvider);
        }
        if row.status != from {
            return Err(Error::InvalidTransition);
        }
        let row = Claim { status: to, ..*row };
        self.rows.insert(request.resource, row);
        Ok(row)
    }

    pub fn dispatch(&mut self, request: ClaimRequest) -> Result<Claim, Error> {
        self.transition(request, ClaimStatus::Reserved, ClaimStatus::Provisioning)
    }

    pub fn ambiguous(&mut self, request: ClaimRequest) -> Result<Claim, Error> {
        self.transition(request, ClaimStatus::Provisioning, ClaimStatus::Recovering)
    }

    /// Compare a proposed first owner with its claim after the stage has verified
    /// evidence. Passing this check does not publish the owner or open the gate.
    pub fn check_publication(
        &self,
        request: ClaimRequest,
        observed: Option<&Owner>,
    ) -> Result<(), Error> {
        let row = self.matching(request)?;
        let owner = observed.ok_or(Error::OutcomeUnknown)?;
        if owner.stage() != row.stage {
            return Err(Error::WrongStage);
        }
        if owner.operation() != row.operation {
            return Err(Error::WrongOperation);
        }
        if owner.resource() != row.resource || owner.generation() != row.owner_generation {
            return Err(Error::StaleOwner);
        }
        match (row.instance, owner.instances()) {
            (Some(_), _) if row.status == ClaimStatus::Reserved => Err(Error::InvalidTransition),
            (Some(id), [copy]) if copy.id == id => Ok(()),
            (None, []) => Ok(()),
            _ => Err(Error::WrongInstance),
        }
    }

    pub(crate) fn consume(&mut self, resource: ResourceId) {
        if let Some(id) = self.rows.remove(&resource).and_then(|row| row.instance) {
            self.instances.remove(&id);
        }
    }

    /// Clean abort before dispatch. The stage can release its key after this commits.
    pub fn abort(&mut self, request: ClaimRequest) -> Result<(), Error> {
        if self.matching(request)?.status != ClaimStatus::Reserved {
            return Err(Error::OutcomeUnknown);
        }
        self.rows.remove(&request.resource);
        if let Some(id) = request.instance {
            self.instances.remove(&id);
        }
        self.retired.insert(request.resource);
        Ok(())
    }
}
