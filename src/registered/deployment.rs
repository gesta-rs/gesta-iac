use super::{Batch, Error, Writer};
use crate::{
    capacity::{Bounds, Dirty, Error as Limit, OPENING_BYTES, Open, Receipt, Reservation, Step},
    dispatch::{Existing, ReleaseState, ResolutionMode, dirty_root, field},
    identity::{CapacityId, DispatchId, OperationId},
    record::{MAX_FRAME, transport},
    registry::{self, Action},
};
use std::collections::{BTreeMap, BTreeSet};

/// Additional space for checkpoint records, the publication walk and emergency recovery.
/// Frozen pages, dispatch records, provider outcomes and store overhead are charged separately.
pub struct Budget {
    pub publication_bytes: u64,
    pub emergency_bytes: u64,
}

/// Replay this request after a lost acknowledgement. Recompiling would allocate new identities
/// and new sealed frames. Once a provider has been admitted, recover its journal instead.
pub struct Deployment<'a> {
    pub(super) batch: Batch<'a>,
    opening: Open,
    request: OperationId,
    bounds: Bounds,
    reservation: Reservation,
    pending: BTreeMap<DispatchId, Vec<u8>>,
    pub(super) reductions: BTreeMap<DispatchId, ResolutionMode>,
}

fn add(total: &mut u64, amount: u64) -> Result<(), Error> {
    *total = total.checked_add(amount).ok_or(registry::Error::Capacity(Limit::Overflow))?;
    Ok(())
}
impl<'a> Batch<'a> {
    fn check_binding(
        &self,
        g: &registry::Grant,
        key: &crate::record::RecordKey<'_>,
    ) -> Result<(), Error> {
        let binding = &self.pin.binding;
        if binding.store() != g.store
            || binding.stage() != g.stage
            || binding.generation() != g.binding_generation
            || self.pin.membership_generation != g.membership_generation
            || !key.bound_to(binding.stack(), g.stage)
        {
            return Err(Error::Stale);
        }
        g.authorize(Action::Deploy, self.approvals.plan().operation(), None, None)?;
        Ok(())
    }
    pub(super) fn check(&self, w: &Writer<'_>) -> Result<(), Error> {
        self.check_binding(w.grant, w.key)?;
        w.registry.check_writer(w.grant, w.clock)?;
        Ok(())
    }
    /// Compute the full quote and seal pending journals before the first debit. A malformed
    /// quote, wrong key or oversized pending journal cannot leave a half-open operation.
    pub fn prepare(self, w: &Writer<'_>, budget: Budget) -> Result<Deployment<'a>, Error> {
        self.check(w)?;
        let costs = w.registry.capacity_costs(w.grant.store)?;
        let free = w.registry.available_capacity(w.grant.store, w.grant.stage)?;
        self.seal(w.key, budget, costs, Some(free))
    }

    /// Prepare sealed requests for a store that charges capacity remotely.
    /// This only checks binding and operation scope. The authorities must fence
    /// the grant and confirm the quote and admission before any provider call.
    pub fn prepare_remote(
        self,
        grant: &registry::Grant,
        key: &crate::record::RecordKey<'_>,
        budget: Budget,
        costs: crate::capacity::Costs,
    ) -> Result<Deployment<'a>, Error> {
        self.check_binding(grant, key)?;
        self.seal(key, budget, costs, None)
    }

    fn seal(
        self,
        key: &crate::record::RecordKey<'_>,
        budget: Budget,
        costs: crate::capacity::Costs,
        free: Option<crate::capacity::Quota>,
    ) -> Result<Deployment<'a>, Error> {
        let plan = self.approvals.plan();
        let binding = &self.pin.binding;
        let capacity =
            CapacityId::candidate().map_err(|_| super::reservation::Error::Allocation)?;
        let request =
            OperationId::candidate().map_err(|_| super::reservation::Error::Allocation)?;
        let mut bounds = Bounds {
            engine_bytes: budget.publication_bytes,
            emergency_bytes: budget.emergency_bytes,
            provider_outcomes: 0,
            recovery_locators: 0,
            index: costs.required(plan.resources()).map_err(registry::Error::from)?,
        };
        if budget.emergency_bytes == 0 {
            return Err(registry::Error::Capacity(Limit::InvalidQuote).into());
        }
        for page in plan.pages.values() {
            add(&mut bounds.engine_bytes, page.len() as u64 + 64)?;
        }
        for &id in self.approvals.order() {
            let intent = self.approvals.intent(id).ok_or(Error::Inventory)?;
            let record = plan.open_intent(binding, key, id, intent)?;
            let limits = field(record.payload()?, "provider_bounds")?.map()?;
            let outcome = field(limits, "outcome_bytes")?.uint()?;
            let locator = field(limits, "locator_bytes")?.uint()?;
            if outcome > MAX_FRAME as u64 || locator > MAX_FRAME as u64 {
                return Err(registry::Error::Capacity(Limit::TooLarge).into());
            }
            add(&mut bounds.provider_outcomes, outcome)?;
            add(&mut bounds.recovery_locators, locator)?;
            add(
                &mut bounds.engine_bytes,
                4 * ((intent.len() as u64).div_ceil(3) + outcome.div_ceil(3)),
            )?;
        }
        let reservation =
            bounds.quote(capacity, costs.stage_overhead).map_err(registry::Error::from)?;
        if free.is_some_and(|f| {
            f.opening < OPENING_BYTES
                || f.stage < reservation.stage_bytes
                || f.index < reservation.index_bytes
        }) {
            return Err(registry::Error::Capacity(Limit::Capacity).into());
        }
        let head = transport::parse(self.basis.head())?;
        let predecessor = transport::counter(head.get("revision").ok_or(Error::Inventory)?)?;
        let mut pending = BTreeMap::new();
        let mut reductions = BTreeMap::new();
        for &id in self.approvals.order() {
            let step = plan.dispatch(id).ok_or(Error::Inventory)?;
            if step.action() == "retain" {
                continue;
            }
            let intent = self.approvals.intent(id).ok_or(Error::Inventory)?;
            if step.action() == "replace_create_first" {
                let approval = plan.open_intent(binding, key, id, intent)?;
                let data = approval.payload()?;
                let prior = field(data, "prior")?.map()?;
                let desired = field(data, "proposal")?.map()?;
                let decode = |v: &crate::record::Value| {
                    serde_json::from_slice(v.bytes()?).map_err(|_| Error::Inventory)
                };
                let provider = self
                    .providers
                    .registered(field(data, "type")?.text()?)
                    .ok_or(Error::Inventory)?;
                let diff = provider
                    .diff(
                        &decode(field(desired, "props")?)?,
                        &decode(field(prior, "props")?)?,
                        Some(&decode(field(prior, "attrs")?)?),
                    )
                    .map_err(Error::Invalid)?;
                match diff {
                    crate::Diff::Replace { delete_first: true } => {
                        return Err(crate::dispatch::Error::ReplacementOrder.into());
                    }
                    crate::Diff::Replace { delete_first: false } => {}
                    crate::Diff::Noop => {
                        reductions.insert(id, ResolutionMode::Satisfied);
                        continue;
                    }
                    crate::Diff::Update => {
                        let evidence = self.evidence(id).ok_or(Error::Inventory)?;
                        let frame = self
                            .basis
                            .prior(step.resource, evidence, |prior| {
                                Existing { binding, key, plan, dispatch: id, intent, prior }
                                    .pending_update(predecessor, reservation)
                            })
                            .ok_or(Error::Inventory)??;
                        reductions.insert(id, ResolutionMode::Reduced);
                        pending.insert(id, frame);
                        continue;
                    }
                }
            }
            pending.insert(id, plan.pending(binding, key, id, intent, predecessor, reservation)?);
        }
        let opening = Open {
            operation: plan.operation(),
            predecessor: self.base.head.clone(),
            requested_capacity: capacity,
            opening_bytes: OPENING_BYTES,
            required: vec!["core.3".into(), "operation.1".into()],
        };
        Ok(Deployment { batch: self, opening, request, bounds, reservation, pending, reductions })
    }
}
impl<'a> Deployment<'a> {
    pub fn batch(&self) -> &Batch<'a> {
        &self.batch
    }
    pub fn opening(&self) -> &Open {
        &self.opening
    }
    /// Reuse this request id when retrying the capacity debit for this deployment.
    pub fn capacity_request(&self) -> OperationId {
        self.request
    }
    pub fn reservation(&self) -> Reservation {
        self.reservation
    }
    pub fn bounds(&self) -> Bounds {
        self.bounds
    }
    pub fn pending(&self, id: DispatchId) -> Option<&[u8]> {
        self.pending.get(&id).map(Vec::as_slice)
    }

    /// Charge both stores, freeze and admit the plan, then reserve declarations and bind
    /// existing copies. Mark all affected ids dirty before issuing any pending journal.
    /// Recheck reductions with the provider's pure diff before releasing any unused
    /// reservation. Admission never sends a provider request.
    pub fn admit(&self, w: &Writer<'_>) -> Result<Dirty, Error> {
        self.batch.check(w)?;
        let registry = w.registry;
        let g = w.grant;
        let clock = w.clock;
        let approvals = &self.batch.approvals;
        let plan = approvals.plan();
        let binding = &self.batch.pin.binding;
        let op = plan.operation();
        let advance = |step| registry.capacity_step(g, op, self.reservation.id, step, clock);
        registry.open_operation(g, self.opening.clone(), self.batch.base.clone(), clock)?;
        advance(Step::Begin {
            request: self.request,
            bounds: self.bounds,
            reservation: self.reservation,
        })?;
        let Receipt::Charge(ack) = advance(Step::ChargeIndex)? else {
            return Err(Error::Inventory);
        };
        advance(Step::Confirm(Some(ack)))?;
        advance(Step::Freeze(plan))?;
        let Receipt::Admitted(ack) = advance(Step::Admit)? else { return Err(Error::Inventory) };
        registry.capacity_step(g, op, self.reservation.id, Step::ConfirmBounds(&ack), clock)?;
        for row in &self.batch.declarations {
            registry.reserve_declaration(g, row.clone(), clock)?;
            registry.reserve_owner(g, row, plan, clock)?;
        }
        let mut members = BTreeSet::new();
        let mut calls = approvals.order().iter().copied();
        while let Some(id) = calls.next() {
            let step = plan.dispatch(id).ok_or(Error::Inventory)?;
            let mode = self.reductions.get(&id).copied();
            if mode != Some(ResolutionMode::Satisfied) {
                members.insert(step.resource);
            }
            if step.action() == "create" {
                continue;
            }
            let evidence = self.batch.evidence(id).ok_or(Error::Inventory)?;
            let next = if step.action() == "replace_delete_first" {
                Some(calls.next().ok_or(Error::Inventory)?)
            } else {
                None
            };
            self.batch
                .basis
                .prior(step.resource, evidence, |prior| -> Result<(), Error> {
                    let first = Existing {
                        binding,
                        plan,
                        key: w.key,
                        dispatch: id,
                        intent: approvals.intent(id).ok_or(Error::Inventory)?,
                        prior,
                    };
                    if matches!(step.action(), "replace_delete_first" | "replace_create_first") {
                        let successor = next
                            .map(|dispatch| {
                                Ok::<_, Error>(Existing {
                                    dispatch,
                                    intent: approvals.intent(dispatch).ok_or(Error::Inventory)?,
                                    prior: crate::dispatch::PriorProof { ..first.prior },
                                    ..first
                                })
                            })
                            .transpose()?;
                        if let Some(mode) = mode {
                            let mut release = if let Some(saved) =
                                registry.saved_release(g, plan, id, mode, clock)?
                            {
                                saved
                            } else {
                                registry.reserve_replacement(g, &first, None, clock)?;
                                let proposed = first.reduction(mode)?;
                                let provider = self
                                    .batch
                                    .providers
                                    .registered(field(&proposed, "type")?.text()?)
                                    .ok_or(Error::Inventory)?;
                                let roots = registry.dispatch_roots(g, plan, clock)?;
                                provider.resolve(
                                    registry,
                                    g,
                                    &first,
                                    &proposed,
                                    roots.resolution_root.as_deref(),
                                    clock,
                                )?
                            };
                            if release.state == ReleaseState::Pending {
                                release = registry.release_instance(g, plan, &release, clock)?;
                            }
                            if release.state == ReleaseState::RegistryReleased {
                                registry.confirm_instance_release(g, plan, &release, clock)?;
                            }
                        } else {
                            registry.reserve_replacement(g, &first, successor.as_ref(), clock)?;
                        }
                    } else {
                        registry.bind_existing(g, &first, clock)?;
                    }
                    Ok(())
                })
                .ok_or(Error::Inventory)??;
        }
        let members: Vec<_> = members.into_iter().collect();
        let mut dirty = registry.dispatch_roots(g, plan, clock)?.dirty;
        let completed =
            dirty.generation.checked_sub(self.batch.base.dirty.generation).ok_or(Error::Stale)?;
        if completed > members.len().div_ceil(256) as u64
            || dirty.root != dirty_root(members.iter().copied().take((completed as usize) * 256))?
        {
            return Err(Error::Stale);
        }
        for (n, chunk) in members.chunks(256).enumerate().skip(completed as usize) {
            let root = dirty_root(members.iter().copied().take(n * 256 + chunk.len()))?
                .ok_or(Error::Inventory)?;
            dirty = registry.mark_dirty(g, plan, dirty.generation, chunk, &root, clock)?;
        }
        Ok(dirty)
    }
}
