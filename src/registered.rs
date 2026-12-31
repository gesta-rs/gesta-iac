//! Read-only planning against a registered stage. Paths identify declarations, never
//! provider copies. Only the reservation transaction binds new paths to durable ids.

mod checkpoint;
pub use checkpoint::{Checkpoint, RemoteCheckpoint, Upload};
mod compile;
pub use compile::{Batch, Destination, PinnedWriter, Quote, Writer};
mod deployment;
pub use deployment::{Budget, Deployment};
mod dispatcher;
pub use dispatcher::Dispatcher;
mod observe;
mod previous;
mod remote;
pub use remote::{Calls, RemoteStep};
mod resolution;
mod run;
pub use run::{Execution, Outcome};

use crate::{
    Action, DeclarationMatch, Detail, Preflight, Providers, Reference, Removal, Stack,
    identity::{OperationId, ResourceId, ResourcePath},
    plan::{cleanup, decide, details_basis},
    record::{self, Map, Record},
    registry::{self, Grant, Registry},
    reservation::{self, DeclarationIndex, DeclarationPlan, Pin},
    resource::Erased,
};
use previous::Previous;
use serde_json::Value as Json;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error(transparent)]
    Declaration(#[from] reservation::Error),
    #[error(transparent)]
    Registry(#[from] registry::Error),
    #[error(transparent)]
    Record(#[from] record::Error),
    #[error(transparent)]
    Dispatch(#[from] crate::dispatch::Error),
    #[error("registered provider inventory does not match the published graph")]
    Inventory,
    #[error("registered plan is stale")]
    Stale,
    #[error("{0}")]
    Invalid(String),
    #[error("{0}: proposed provider work exceeds the approved plan")]
    Ceiling(ResourcePath),
}

/// `props` may still contain the references in `unknown`. Never persist a preview.
/// Removals have no desired props. An existing id survives replacement.
pub struct Step {
    pub path: ResourcePath,
    pub existing: Option<ResourceId>,
    pub action: Action,
    pub props: Option<Json>,
    pub unknown: Vec<Reference>,
    pub details: Vec<Detail>,
    pub forget_old: bool,
    pub removal: Removal,
}

pub struct Plan<'a> {
    stack: &'a Stack,
    providers: &'a Providers,
    pin: Pin,
    previous: BTreeMap<ResourceId, Previous>,
    external: BTreeMap<Reference, Json>,
    steps: Vec<Step>,
    declared: BTreeMap<&'a ResourcePath, usize>,
}

/// Use authenticated resource payloads from one clean, pinned head. `external` contains
/// the exact references read through the registry's producer bindings at preview time.
/// No provider I/O, grant acquisition or candidate allocation occurs here.
pub fn plan<'a>(
    stack: &'a Stack,
    providers: &'a Providers,
    pin: &Pin,
    index: &DeclarationIndex,
    previous: BTreeMap<ResourceId, Map>,
    external: BTreeMap<Reference, Json>,
) -> Result<Plan<'a>, Error> {
    let records = previous
        .into_iter()
        .map(|(id, payload)| Ok((id, Record::new("resource", payload, Map::new(), true)?)))
        .collect::<Result<_, Error>>()?;
    plan_records(stack, providers, pin, index, records, external)
}

/// A clean stage at one membership generation. Records retain their optional fields.
pub struct Snapshot {
    pub(crate) pin: Pin,
    pub(crate) index: DeclarationIndex,
    pub(crate) records: BTreeMap<ResourceId, Record>,
    pub(crate) owners: BTreeMap<ResourceId, crate::ownership::Owner>,
}

impl Snapshot {
    pub fn pin(&self) -> &Pin {
        &self.pin
    }
    pub fn declarations(&self) -> &DeclarationIndex {
        &self.index
    }
    pub fn resource(&self, id: ResourceId) -> Option<&Record> {
        self.records.get(&id)
    }
    /// Held instances and evidence pointers from the same revision as `resource`.
    pub fn owner(&self, id: ResourceId) -> Option<&crate::ownership::Owner> {
        self.owners.get(&id)
    }

    /// Keep the declaration index for allocating candidates after plan approval.
    pub fn plan<'a>(
        self,
        stack: &'a Stack,
        providers: &'a Providers,
        external: BTreeMap<Reference, Json>,
    ) -> Result<(Plan<'a>, DeclarationIndex), Error> {
        let plan = plan_records(stack, providers, &self.pin, &self.index, self.records, external)?;
        Ok((plan, self.index))
    }
}

fn plan_records<'a>(
    stack: &'a Stack,
    providers: &'a Providers,
    pin: &Pin,
    index: &DeclarationIndex,
    previous: BTreeMap<ResourceId, Record>,
    external: BTreeMap<Reference, Json>,
) -> Result<Plan<'a>, Error> {
    if let Some(token) = providers.duplicates().first() {
        return Err(Error::Invalid(format!("two providers are registered for {token}")));
    }
    let declarations = index.plan(pin, stack)?;
    let previous = previous::open(pin, index, previous)?;
    let old_order =
        topological(previous.iter().map(|(&id, old)| (id, old.upstream.iter().copied())))?;
    let mut plan = Plan {
        stack,
        providers,
        pin: pin.clone(),
        previous,
        external,
        steps: Vec::with_capacity(declarations.declarations().len()),
        declared: BTreeMap::new(),
    };
    let by_path: BTreeMap<_, _> = declarations.declarations().iter().map(|d| (d.path, d)).collect();
    // A recorded read can point forward, so all predecessor matches must exist before diffing.
    let order = topological(by_path.iter().map(|(&path, d)| (path, d.upstream.iter())))?;
    for path in order {
        let item = by_path.get(path).ok_or(Error::Inventory)?;
        let (props, unknown) = plan.preview(&item.resource.props, &by_path)?;
        let step = plan.declare(item, props, unknown)?;
        plan.declared.insert(item.path, plan.steps.len());
        plan.steps.push(step);
    }
    for output in stack.outputs().values() {
        plan.preview(output, &by_path)?;
    }
    for id in old_order.into_iter().rev() {
        let prior = plan.previous.get(&id).ok_or(Error::Inventory)?;
        if let Some(step) = plan.removal(id, prior)? {
            plan.steps.push(step);
        }
    }
    Ok(plan)
}

// The new graph orders provider inputs. The old graph, reversed, orders destruction.
// Parentage orders identity reservation independently of either provider graph.
fn topological<K: Copy + Ord>(
    graph: impl Iterator<Item = (K, impl Iterator<Item = K>)>,
) -> Result<Vec<K>, Error> {
    let mut remaining = BTreeMap::new();
    let mut dependents = BTreeMap::<K, Vec<K>>::new();
    let mut ready = BTreeSet::new();
    for (key, upstream) in graph {
        let mut count = 0usize;
        for target in upstream {
            dependents.entry(target).or_default().push(key);
            count += 1;
        }
        if count == 0 {
            ready.insert(key);
        }
        remaining.insert(key, count);
    }
    let mut result = Vec::with_capacity(remaining.len());
    while let Some(key) = ready.pop_first() {
        result.push(key);
        for &next in dependents.get(&key).into_iter().flatten() {
            let count = remaining.get_mut(&next).ok_or(Error::Inventory)?;
            *count -= 1;
            if *count == 0 {
                ready.insert(next);
            }
        }
    }
    if result.len() != remaining.len() {
        return Err(Error::Inventory);
    }
    Ok(result)
}

impl<'a> Plan<'a> {
    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    pub fn pin(&self) -> &Pin {
        &self.pin
    }

    pub fn previous(&self, id: ResourceId) -> Option<&Map> {
        self.previous.get(&id)?.record.payload().ok()
    }

    /// Rebuild the reservation batch, allowing exact in-flight replays but no change
    /// to the published tree. Reservation compares the current pin in its transaction.
    pub fn declarations(&self, index: &DeclarationIndex) -> Result<DeclarationPlan<'a>, Error> {
        let mut published = 0;
        for slot in index.rows().filter(|r| r.status() == reservation::Status::Published) {
            self.previous.get(&slot.resource()).ok_or(Error::Stale)?.check(slot)?;
            published += 1;
        }
        if published != self.previous.len() {
            return Err(Error::Stale);
        }
        Ok(index.plan(&self.pin, self.stack)?)
    }

    /// Acquire a session only if the evaluated program still names the same stage,
    /// membership generation, head and ownership epoch. The comparison and lease
    /// acquisition share one transaction. A recovery grant cannot compile a new batch.
    pub fn acquire<'r>(
        &self,
        registry: &'r Registry,
        lease: registry::Lease,
        clock: impl FnOnce() -> u64,
    ) -> Result<registry::RegisteredSession<'r>, Error> {
        Ok(registry.acquire_plan(self.stack, &self.pin, lease, clock)?)
    }

    /// Fence a fresh deployment. The dispatch transaction must still validate its own
    /// grant and frozen intent. Recovery grants cannot approve a new plan.
    pub fn check_scope(
        &self,
        registry: &Registry,
        grant: &Grant,
        current: &Pin,
        operation: OperationId,
        clock: impl FnOnce() -> u64,
    ) -> Result<(), Error> {
        let bindings = registry.bind_references(grant.store, self.stack)?;
        self.check_sample(grant, current, &bindings)?;
        registry.check_writer(grant, clock)?;
        grant.authorize(registry::Action::Deploy, operation, None, None)?;
        Ok(())
    }

    fn check_sample(
        &self,
        grant: &Grant,
        current: &Pin,
        bindings: &registry::ReferenceBindings,
    ) -> Result<(), Error> {
        let binding = &self.pin.binding;
        if current != &self.pin
            || grant.store != binding.store()
            || grant.stage != binding.stage()
            || grant.binding_generation != binding.generation()
            || grant.membership_generation != self.pin.membership_generation
        {
            return Err(Error::Stale);
        }
        if bindings.consumer.binding.as_ref() != Some(binding)
            || bindings.consumer.metadata.membership_generation != self.pin.membership_generation
            || bindings.producers.iter().map(|p| p.references.len()).sum::<usize>()
                != self.external.len()
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn provider(&self, token: &str) -> Result<&dyn Erased, Error> {
        self.providers
            .get(token)
            .ok_or_else(|| Error::Invalid(format!("no provider is registered for {token}")))
    }

    fn evaluate(
        &self,
        path: &ResourcePath,
        existing: Option<ResourceId>,
        props: &Json,
        resolved: bool,
    ) -> Result<(Action, Vec<Detail>), Error> {
        let resource = self.stack.declared(path).ok_or(Error::Stale)?;
        let provider = self.provider(resource.resource_type)?;
        let row = existing.and_then(|id| self.previous.get(&id)).map(|prior| &prior.row);
        let error = |message: String| Error::Invalid(format!("{path}: {message}"));
        let action = decide(provider, row, props, None, None).map_err(error)?.action();
        let view = Preflight::declared(action, props, row, resolved);
        let details =
            provider.preflight(view, Some(details_basis(row, None, None))).map_err(error)?;
        Ok((action, details))
    }

    fn declare(
        &self,
        item: &DeclarationMatch<'_>,
        props: Json,
        unknown: Vec<Reference>,
    ) -> Result<Step, Error> {
        let path = item.path;
        let existing = item.existing;
        let (action, details) = self.evaluate(path, existing, &props, false)?;
        let prior = existing.and_then(|id| self.previous.get(&id));
        let removal = item.resource.removal;
        let has = |policy| {
            removal == policy
                || prior.is_some_and(|p| p.row.removal == policy || p.safeguard == policy)
        };
        let replacing = matches!(action, Action::Replace { .. });
        if has(Removal::Protect) && (replacing || details.iter().any(|d| d.destroys)) {
            return Err(Error::Invalid(format!("{path} is protected")));
        }
        if has(Removal::Retain) && action == (Action::Replace { delete_first: true }) {
            return Err(Error::Invalid(format!("{path} is retained and cannot be deleted first")));
        }
        if action == (Action::Replace { delete_first: false })
            && let Some(prior) = prior
        {
            record::preflight_count("old_copies", prior.row.old.len() + 1)?;
        }
        Ok(Step {
            path: path.clone(),
            existing,
            action,
            props: Some(props),
            unknown,
            details,
            forget_old: replacing && has(Removal::Retain),
            removal,
        })
    }

    fn removal(&self, id: ResourceId, prior: &Previous) -> Result<Option<Step>, Error> {
        let path = &prior.path;
        let row = &prior.row;
        let desired = self.stack.declared(path).map(|d| d.removal);
        if desired.is_some() && row.old.is_empty() {
            return Ok(None);
        }
        if prior.protected_old
            || row.removal == Removal::Protect
            || desired == Some(Removal::Protect)
            || (desired.is_none() && prior.safeguard == Removal::Protect)
        {
            return Err(Error::Invalid(format!("{path} is protected")));
        }
        let action = match desired {
            Some(Removal::Retain) => Action::Cleanup { delete: 0, forget: row.old.len() },
            Some(_) => cleanup(row),
            None if row.removal == Removal::Retain || prior.safeguard == Removal::Retain => {
                Action::Forget
            }
            None => Action::Delete,
        };
        self.provider(&row.resource_type)?
            .preflight(Preflight::removal(action, row, false), None)
            .map_err(|reason| Error::Invalid(format!("{path}: {reason}")))?;
        Ok(Some(Step {
            path: path.clone(),
            existing: Some(id),
            action,
            props: None,
            unknown: Vec::new(),
            details: Vec::new(),
            forget_old: false,
            removal: row.removal,
        }))
    }
}
