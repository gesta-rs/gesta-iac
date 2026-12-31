use super::{DeclarationIndex, Error, Row, Status};
use crate::identity::{InstanceId, OperationId, ResourceId, ResourceKey, ResourcePath};
use crate::input::{pick, resolve};
use crate::{DeclarationMatch, Reference, Stack, StageBinding, StoreError};
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};

/// Predecessor state compared inside the stage transaction. A pin is not a writer grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pin {
    pub binding: StageBinding,
    pub head: [u8; 32],
    pub membership_generation: u64,
    pub ownership_epoch: u64,
}

/// A preview borrows the program and allocates no durable identities.
#[derive(Debug)]
pub struct DeclarationPlan<'a> {
    pin: Pin,
    declarations: Vec<DeclarationMatch<'a>>,
}

/// One declaration after reservation. Parent and dependency edges use only logical ids.
#[derive(Debug)]
pub struct BoundDeclaration<'a> {
    pub declaration: DeclarationMatch<'a>,
    pub resource: ResourceId,
    pub instance: InstanceId,
    pub parent: Option<ResourceId>,
    pub upstream: Vec<ResourceId>,
}

/// A bound graph, not a provider dispatch permit. Entries follow typed path order.
/// `upstream` gives the execution dependencies, independently of reservation order.
#[derive(Debug)]
pub struct BoundPlan<'a> {
    entries: BTreeMap<&'a ResourcePath, BoundDeclaration<'a>>,
}

impl DeclarationIndex {
    /// Resolve only published siblings. In-flight rows belong to the apply operation, not
    /// the previous revision, including when this preview is rebuilt after a crash.
    pub fn plan<'a>(&self, pin: &Pin, stack: &'a Stack) -> Result<DeclarationPlan<'a>, Error> {
        if self.stage != pin.binding.stage()
            || stack.stage() != pin.binding.address()
            || pin.membership_generation < pin.binding.registered_at()
            || pin.membership_generation > crate::record::MAX_COUNTER
            || pin.ownership_epoch > crate::record::MAX_COUNTER
        {
            return Err(Error::Stale);
        }
        let declarations = stack
            .match_published(|key| {
                self.lookup(key).filter(|r| r.status == Status::Published).map(Row::resource)
            })
            .map_err(Error::Invalid)?;
        for item in &declarations {
            crate::record::preflight_count("dependencies", item.upstream.len())
                .map_err(|e| Error::Invalid(vec![format!("{}: {e}", item.path)]))?;
        }
        Ok(DeclarationPlan { pin: pin.clone(), declarations })
    }
}

impl<'a> DeclarationPlan<'a> {
    pub fn declarations(&self) -> &[DeclarationMatch<'a>] {
        &self.declarations
    }

    /// Reserve new physical declarations under an already admitted operation. The caller
    /// must compare the current grant and approved program before entering this transaction.
    /// `persist` conditionally writes one row before acknowledging it. After an ambiguous
    /// answer reload the stage rows and retry with the same operation, never the old cache.
    pub fn reserve(
        self,
        index: &mut DeclarationIndex,
        current: &Pin,
        operation: OperationId,
        persist: impl FnMut(&Row) -> Result<(), StoreError>,
    ) -> Result<BoundPlan<'a>, Error> {
        self.reserve_with(
            index,
            current,
            operation,
            |_| {
                let id = ResourceId::candidate().map_err(|_| Error::Allocation)?;
                let instance = crate::names::new_instance_id(&id.to_string())
                    .parse()
                    .map_err(|_| Error::Allocation)?;
                Ok((id, instance))
            },
            persist,
        )
    }

    /// As [`Self::reserve`], with an explicit candidate source. A replay does not ask it
    /// for another id. Validate the whole batch before writing the first reservation.
    pub fn reserve_with(
        self,
        index: &mut DeclarationIndex,
        current: &Pin,
        operation: OperationId,
        mut candidate: impl FnMut(&ResourcePath) -> Result<(ResourceId, InstanceId), Error>,
        mut persist: impl FnMut(&Row) -> Result<(), StoreError>,
    ) -> Result<BoundPlan<'a>, Error> {
        if self.pin != *current || index.stage != current.binding.stage() {
            return Err(Error::Stale);
        }
        if index.aborted.contains(&operation) {
            return Err(Error::Retired);
        }
        let mut replayed = 0;
        let mut ids = BTreeMap::new();
        let mut pending = Vec::new();
        let mut resources = BTreeSet::new();
        let mut instances = BTreeSet::new();
        for item in &self.declarations {
            let parent = item.parent.map(|path| identity(&ids, path)).transpose()?;
            let segment = item.path.segments().last().ok_or(Error::Parent)?;
            let key = ResourceKey::new(parent, segment.clone());
            let (resource, instance) = match (item.existing, index.lookup(&key)) {
                (Some(id), Some(row)) if row.status == Status::Published && row.resource == id => {
                    (id, row.instance.ok_or(Error::Mismatch)?)
                }
                (None, Some(row))
                    if row.status == Status::Reserved && row.operation == operation =>
                {
                    replayed += 1;
                    (row.resource, row.instance.ok_or(Error::Mismatch)?)
                }
                (None, Some(row)) if row.status == Status::Reserved => {
                    return Err(Error::KeyReserved);
                }
                (None, None) => {
                    let (id, instance) = candidate(item.path)?;
                    let row = Row::reserved(index.stage, key, operation, id, Some(instance));
                    index.check_unique(&row)?;
                    if !resources.insert(id) || !instances.insert(instance) {
                        return Err(Error::Collision);
                    }
                    pending.push(row);
                    (id, instance)
                }
                _ => return Err(Error::Stale),
            };
            ids.insert(item.path, (resource, instance));
        }
        if replayed != index.pending.get(&operation).copied().unwrap_or_default() {
            return Err(Error::Mismatch);
        }
        let mut entries = BTreeMap::new();
        for declaration in self.declarations {
            let &(resource, instance) = ids.get(declaration.path).ok_or(Error::Mismatch)?;
            let parent = declaration.parent.map(|p| identity(&ids, p)).transpose()?;
            let upstream =
                declaration.upstream.iter().map(|p| identity(&ids, p)).collect::<Result<_, _>>()?;
            entries.insert(
                declaration.path,
                BoundDeclaration { declaration, resource, instance, parent, upstream },
            );
        }
        for row in pending {
            persist(&row)?;
            index.insert(row);
        }
        Ok(BoundPlan { entries })
    }
}

fn identity(
    ids: &BTreeMap<&ResourcePath, (ResourceId, InstanceId)>,
    path: &ResourcePath,
) -> Result<ResourceId, Error> {
    ids.get(path).map(|pair| pair.0).ok_or(Error::Mismatch)
}

impl<'a> BoundPlan<'a> {
    pub(crate) fn maintenance() -> Self {
        Self { entries: BTreeMap::new() }
    }

    pub fn get(&self, path: &ResourcePath) -> Option<&BoundDeclaration<'a>> {
        self.entries.get(path)
    }
    pub fn entries(&self) -> impl Iterator<Item = &BoundDeclaration<'a>> {
        self.entries.values()
    }

    /// Resolve props without looking up a display name. A recorded reference reads only the
    /// pinned revision, even when the target has already applied in this operation.
    pub fn props(
        &self,
        path: &ResourcePath,
        previous: &BTreeMap<ResourceId, Json>,
        current: &BTreeMap<ResourceId, Json>,
        external: impl Fn(&Reference) -> Option<Json>,
    ) -> Result<Json, Error> {
        let item = self.get(path).ok_or(Error::Mismatch)?;
        resolve(&item.declaration.resource.props, &|reference| {
            if crate::outputs::is_external(reference) {
                return external(reference);
            }
            let target = self.get(reference.target.as_deref()?)?;
            if reference.recorded {
                return Some(
                    target
                        .declaration
                        .existing
                        .and_then(|id| previous.get(&id))
                        .and_then(|attrs| pick(attrs, &reference.path))
                        .cloned()
                        .unwrap_or(Json::Null),
                );
            }
            pick(current.get(&target.resource)?, &reference.path).cloned()
        })
        .map_err(|r| Error::Unresolved(r.to_string()))
    }
}
