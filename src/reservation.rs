//! Stage-local declaration transactions. These rows are not registry claims or permission to
//! dispatch. The store checks the grant and commits the affected rows in its stage transaction.
//! Head installation publishes reservations; abort releases them only after claim retirement.

mod plan;
pub use plan::{BoundDeclaration, BoundPlan, DeclarationPlan, Pin};

use crate::identity::{InstanceId, OperationId, ResourceId, ResourceKey, Segment, StageId};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    #[error("key_reserved")]
    KeyReserved,
    #[error("reservation_mismatch")]
    Mismatch,
    #[error("id_collision")]
    Collision,
    #[error("retired")]
    Retired,
    #[error("invalid_parent")]
    Parent,
    #[error(transparent)]
    Store(#[from] crate::StoreError),
    #[error("stale_plan")]
    Stale,
    #[error("cannot allocate a resource identity")]
    Allocation,
    #[error("invalid declarations: {0:?}")]
    Invalid(Vec<String>),
    #[error("unresolved reference: {0}")]
    Unresolved(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Reserved,
    Published,
}

// Missing and explicit null are different in the v9 row.
fn required<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
    T::deserialize(d)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Key {
    stage: StageId,
    sibling: ResourceKey,
}

impl Serialize for Key {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut row = serializer.serialize_struct("Key", 4)?;
        row.serialize_field("name", self.sibling.segment.name.as_str())?;
        row.serialize_field("parent", &self.sibling.parent)?;
        row.serialize_field("stage", &self.stage)?;
        row.serialize_field("type", self.sibling.segment.token.as_str())?;
        row.end()
    }
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            stage: StageId,
            #[serde(deserialize_with = "required")]
            parent: Option<ResourceId>,
            name: String,
            #[serde(rename = "type")]
            token: String,
        }
        let fields = Fields::deserialize(d)?;
        let segment = Segment::new(&fields.token, &fields.name).map_err(D::Error::custom)?;
        Ok(Self { stage: fields.stage, sibling: ResourceKey::new(fields.parent, segment) })
    }
}

/// The stage's v9 declaration row. Never send the sibling key to the registry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    #[serde(deserialize_with = "required")]
    instance: Option<InstanceId>,
    key: Key,
    operation: OperationId,
    resource: ResourceId,
    status: Status,
}

impl Row {
    pub fn reserved(
        stage: StageId,
        key: ResourceKey,
        operation: OperationId,
        resource: ResourceId,
        instance: Option<InstanceId>,
    ) -> Self {
        Self {
            instance,
            key: Key { stage, sibling: key },
            operation,
            resource,
            status: Status::Reserved,
        }
    }
    pub fn key(&self) -> &ResourceKey {
        &self.key.sibling
    }
    pub fn stage(&self) -> StageId {
        self.key.stage
    }
    pub fn operation(&self) -> OperationId {
        self.operation
    }
    pub fn resource(&self) -> ResourceId {
        self.resource
    }
    pub fn instance(&self) -> Option<InstanceId> {
        self.instance
    }
    pub(crate) fn install(&mut self, instance: Option<InstanceId>) {
        self.status = Status::Published;
        self.instance = instance;
    }
    pub fn status(&self) -> Status {
        self.status
    }
}

/// The declaration indexes of one stage transaction. Restore from the stage's rows and
/// tombstones, not by re-evaluating a program. The registry checks store-wide uniqueness.
#[derive(Debug)]
pub struct DeclarationIndex {
    stage: StageId,
    rows: BTreeMap<ResourceId, Row>,
    keys: BTreeMap<ResourceKey, ResourceId>,
    instances: BTreeSet<InstanceId>,
    retired: BTreeMap<ResourceId, OperationId>,
    aborted: BTreeSet<OperationId>,
    pending: BTreeMap<OperationId, usize>,
    children: BTreeMap<ResourceId, usize>,
}

impl DeclarationIndex {
    pub fn new(stage: StageId) -> Self {
        Self {
            stage,
            rows: BTreeMap::new(),
            keys: BTreeMap::new(),
            instances: BTreeSet::new(),
            retired: BTreeMap::new(),
            aborted: BTreeSet::new(),
            pending: BTreeMap::new(),
            children: BTreeMap::new(),
        }
    }

    /// Restore in any row order. Refuse duplicate ids, orphaned children and parent cycles.
    pub fn restore(
        stage: StageId,
        rows: impl IntoIterator<Item = Row>,
        retired: impl IntoIterator<Item = (ResourceId, OperationId)>,
    ) -> Result<Self, Error> {
        let mut index = Self::new(stage);
        for (id, op) in retired {
            if index.retired.insert(id, op).is_some() {
                return Err(Error::Collision);
            }
            index.aborted.insert(op);
        }
        for row in rows {
            index.check_unique(&row)?;
            index.insert(row);
        }
        for row in index.rows.values() {
            index.check_ancestry(row)?;
        }
        Ok(index)
    }

    pub fn rows(&self) -> impl DoubleEndedIterator<Item = &Row> {
        self.rows.values()
    }
    pub fn retired(&self) -> impl Iterator<Item = (ResourceId, OperationId)> + '_ {
        self.retired.iter().map(|(&id, &op)| (id, op))
    }
    pub(crate) fn by_resource(&self, id: ResourceId) -> Option<&Row> {
        self.rows.get(&id)
    }
    pub fn lookup(&self, key: &ResourceKey) -> Option<&Row> {
        self.rows.get(self.keys.get(key)?)
    }

    fn check_unique(&self, row: &Row) -> Result<(), Error> {
        if row.stage() != self.stage {
            return Err(Error::Mismatch);
        }
        if self.keys.contains_key(row.key()) {
            return Err(Error::KeyReserved);
        }
        if self.retired.contains_key(&row.resource) {
            return Err(Error::Retired);
        }
        if self.rows.contains_key(&row.resource)
            || row.instance.is_some_and(|id| self.instances.contains(&id))
        {
            return Err(Error::Collision);
        }
        Ok(())
    }

    fn parent(&self, row: &Row) -> Result<Option<&Row>, Error> {
        let Some(id) = row.key().parent else { return Ok(None) };
        let parent = self.rows.get(&id).ok_or(Error::Parent)?;
        if parent.status == Status::Reserved
            && (row.status == Status::Published || parent.operation != row.operation)
        {
            return Err(Error::Parent);
        }
        Ok(Some(parent))
    }

    fn check_ancestry(&self, row: &Row) -> Result<(), Error> {
        let mut current = row;
        for _ in 0..crate::identity::MAX_DEPTH {
            let Some(parent) = self.parent(current)? else { return Ok(()) };
            current = parent;
        }
        Err(Error::Parent)
    }

    fn insert(&mut self, row: Row) {
        if row.status == Status::Reserved {
            *self.pending.entry(row.operation).or_default() += 1;
        }
        if let Some(parent) = row.key().parent {
            *self.children.entry(parent).or_default() += 1;
        }
        self.instances.extend(row.instance);
        self.keys.insert(row.key().clone(), row.resource);
        self.rows.insert(row.resource, row);
    }

    /// Return false on an exact replay. A changed instance is not a replay.
    pub fn reserve(&mut self, row: Row) -> Result<bool, Error> {
        if row.status != Status::Reserved {
            return Err(Error::Mismatch);
        }
        if self.aborted.contains(&row.operation) {
            return Err(Error::Retired);
        }
        if self.rows.get(&row.resource) == Some(&row) {
            return Ok(false);
        }
        self.check_unique(&row)?;
        self.check_ancestry(&row)?;
        self.insert(row);
        Ok(true)
    }

    /// Apply the declaration part of head installation, parent first.
    pub fn publish(&mut self, operation: OperationId, resource: ResourceId) -> Result<&Row, Error> {
        let row = self.rows.get(&resource).ok_or(Error::Mismatch)?;
        if row.operation != operation {
            return Err(Error::Mismatch);
        }
        if self.aborted.contains(&operation) {
            return Err(Error::Retired);
        }
        if self.parent(row)?.is_some_and(|p| p.status != Status::Published) {
            return Err(Error::Parent);
        }
        let row = self.rows.get_mut(&resource).ok_or(Error::Mismatch)?;
        if row.status == Status::Reserved {
            decrement(&mut self.pending, operation);
            row.status = Status::Published;
        }
        Ok(row)
    }

    /// After the registry retires this claim, release the reserved key and tombstone its id.
    /// A repeated abort never removes a later occupant of the same key.
    pub fn abort(&mut self, operation: OperationId, resource: ResourceId) -> Result<(), Error> {
        if self.retired.get(&resource) == Some(&operation) {
            return Ok(());
        }
        let row = self.rows.get(&resource).ok_or(Error::Mismatch)?;
        if row.operation != operation || row.status != Status::Reserved {
            return Err(Error::Mismatch);
        }
        if self.children.contains_key(&resource) {
            return Err(Error::Parent);
        }
        let row = self.rows.remove(&resource).ok_or(Error::Mismatch)?;
        self.keys.remove(row.key());
        if let Some(instance) = row.instance {
            self.instances.remove(&instance);
        }
        if let Some(id) = row.key().parent {
            decrement(&mut self.children, id);
        }
        decrement(&mut self.pending, operation);
        self.aborted.insert(operation);
        self.retired.insert(resource, operation);
        Ok(())
    }
}

fn decrement<K: Ord>(counts: &mut BTreeMap<K, usize>, key: K) {
    if let std::collections::btree_map::Entry::Occupied(mut entry) = counts.entry(key) {
        if *entry.get() == 1 {
            entry.remove();
        } else {
            *entry.get_mut() -= 1;
        }
    }
}
