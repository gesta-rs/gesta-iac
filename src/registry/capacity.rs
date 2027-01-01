//! The memory and file backends share a lock, but commit one participant transition
//! at a time. No debit is rolled back just because the next transaction failed.
mod journal;
use super::{Error, Grant, Mode, Registry, State};
use crate::{
    capacity::{
        Admission, Base, Bounds, Charge, Costs, Error as Refusal, FrozenPlan, OPENING_BYTES, Open,
        Phase, Quota, Receipt, Release, Reservation, Step, Summary,
    },
    identity::{CapacityId, OperationId, StageId, StoreId},
    ownership::{Claim, ClaimIndex, ClaimRequest, Error as OwnerError},
    record::MAX_COUNTER,
    reservation::Row,
};
pub use journal::DispatchBasis;
pub(super) use journal::{InventoryPage, version};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
struct Claims(ClaimIndex);
impl Serialize for Claims {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.rows())
    }
}
impl<'de> Deserialize<'de> for Claims {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let rows = Vec::<Claim>::deserialize(d)?;
        ClaimIndex::restore(rows, []).map(Self).map_err(D::Error::custom)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Ledger {
    quota: Quota,
    costs: Costs,
    operations: BTreeMap<StageId, Work>,
    decisions: BTreeMap<StageId, crate::ownership::Decision>,
    publications: BTreeMap<StageId, crate::ownership::ActivePublication>,
    published: BTreeMap<StageId, journal::Published>,
    claims: Claims,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Debit {
    bounds: Bounds,
    reservation: Reservation,
    requests: BTreeSet<OperationId>,
    index_held: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Work {
    open: Open,
    base: Base,
    store: StoreId,
    binding_generation: u64,
    membership_generation: u64,
    graph_generation: u64,
    phase: Phase,
    debit: Option<Debit>,
    frozen: Option<Summary>,
    plan_pages: crate::capacity::PlanPages,
    admitted: bool,
    journal: journal::Journal,
}

use crate::record::transport::valid_hash as hash;
fn check_open(open: &Open, base: &Base) -> Result<(), Refusal> {
    if open.required != ["core.3", "operation.1"] {
        return Err(Refusal::UnsupportedFeature);
    }
    if open.opening_bytes != OPENING_BYTES {
        return Err(Refusal::InvalidQuote);
    }
    if !hash(&base.head)
        || open.predecessor != base.head
        || base.dirty.root.as_ref().is_some_and(|s| !hash(s))
    {
        return Err(Refusal::StalePlan);
    }
    if base.dirty.generation > MAX_COUNTER
        || base.ownership_epoch > MAX_COUNTER
        || base.gate_sequence > MAX_COUNTER
    {
        return Err(Refusal::InvalidCounter);
    }
    Ok(())
}

impl Work {
    fn opening(&self, stage: StageId) -> Value {
        json!({"store":self.store,"stage":stage,"operation":self.open.operation,"binding_generation":self.binding_generation,
            "membership_generation":self.membership_generation,"graph_generation":self.graph_generation,
            "ownership_epoch":self.base.ownership_epoch,"predecessor_head":self.base.head,"dirty":self.base.dirty,
            "opening_bytes":OPENING_BYTES,"requested_capacity":self.open.requested_capacity,"phase":"opening",
            "plan_root":null,"journal_root":null,"obligations_root":null,"resolution_root":null,"capacity":null,"checkpoint":null})
    }
    fn closing(&self) -> bool {
        matches!(self.phase, Phase::Releasing | Phase::IndexReleased | Phase::Released)
    }
    fn check(&self, g: &Grant, op: OperationId, id: CapacityId) -> Result<(), Error> {
        if self.open.operation != op || g.operation.is_some_and(|pending| pending != op) {
            return Err(Error::WrongOperation);
        }
        if self.open.requested_capacity != id {
            return Err(Error::ReservationMismatch);
        }
        if self.binding_generation != g.binding_generation {
            return Err(Error::StaleBinding);
        }
        if self.graph_generation != g.graph_generation {
            return Err(Error::StalePermit);
        }
        if self.membership_generation != g.membership_generation {
            return Err(Error::StaleMembership);
        }
        Ok(())
    }
    fn engine_remaining(&self) -> Result<u64, Refusal> {
        let bytes = self.debit.as_ref().ok_or(Refusal::MissingCharge)?.bounds.engine_bytes;
        self.plan_pages.values().try_fold(bytes, |left, page| {
            left.checked_sub(page.len() as u64 + 64).ok_or(Refusal::Capacity)
        })
    }

    fn reservation(&self) -> Result<Reservation, Refusal> {
        Ok(self.debit.as_ref().ok_or(Refusal::MissingCharge)?.reservation)
    }
    fn receipt(&self, stage: StageId, phase: Phase) -> Result<Charge, Refusal> {
        let r = self.reservation()?;
        Ok(Charge {
            id: r.id,
            operation: self.open.operation,
            stage,
            phase,
            stage_bytes: r.stage_bytes,
            index_bytes: r.index_bytes,
        })
    }
    fn release(&self, stage: StageId, phase: Phase) -> Release {
        Release { id: self.open.requested_capacity, operation: self.open.operation, stage, phase }
    }
    fn summary(&self, stage: StageId, plan: &FrozenPlan) -> Result<Summary, Refusal> {
        if plan.stage() != stage {
            return Err(Refusal::WrongStage);
        }
        if plan.operation() != self.open.operation {
            return Err(Refusal::WrongOperation);
        }
        Ok(Summary {
            stage,
            operation: self.open.operation,
            capacity: self.open.requested_capacity,
            plan_root: plan.root().map(str::to_owned),
            resources: plan.resources(),
        })
    }
    fn advance(
        &mut self,
        g: &Grant,
        step: Step<'_>,
        costs: Costs,
        free: Quota,
    ) -> Result<(Receipt, bool), Refusal> {
        let stage = g.stage;
        let prior = self.phase;
        let mut extra = false;
        if self.closing()
            && !matches!(step, Step::BeginRelease | Step::ReleaseIndex | Step::FinishRelease(_))
        {
            return Err(Refusal::Released);
        }
        let receipt = match step {
            Step::Begin { request, bounds, reservation } => {
                if let Some(debit) = &mut self.debit {
                    if bounds != debit.bounds || reservation != debit.reservation {
                        return Err(if debit.requests.contains(&request) {
                            Refusal::RequestConflict
                        } else {
                            Refusal::ReservationConflict
                        });
                    }
                    extra = debit.requests.insert(request);
                } else {
                    if reservation.id != self.open.requested_capacity {
                        return Err(Refusal::ReservationMismatch);
                    }
                    if bounds.quote(reservation.id, costs.stage_overhead)? != reservation
                        || bounds.emergency_bytes == 0
                    {
                        return Err(Refusal::InvalidQuote);
                    }
                    if reservation.stage_bytes > free.stage {
                        return Err(Refusal::Capacity);
                    }
                    self.debit = Some(Debit {
                        bounds,
                        reservation,
                        requests: BTreeSet::from([request]),
                        index_held: false,
                    });
                    self.phase = Phase::StageCharged;
                }
                Receipt::Charge(self.receipt(stage, Phase::StageCharged)?)
            }
            Step::ChargeIndex => {
                let debit = self.debit.as_mut().ok_or(Refusal::MissingCharge)?;
                if !debit.index_held {
                    if debit.bounds.index.total()? != debit.reservation.index_bytes {
                        return Err(Refusal::InvalidQuote);
                    }
                    if debit.reservation.index_bytes > free.index {
                        return Err(Refusal::Capacity);
                    }
                    debit.index_held = true;
                    self.phase = Phase::BothCharged;
                }
                Receipt::Charge(self.receipt(stage, Phase::BothCharged)?)
            }
            Step::Confirm(ack) => {
                if !self.debit.as_ref().is_some_and(|d| d.index_held) {
                    return Err(Refusal::MissingCharge);
                }
                if ack.ok_or(Refusal::MissingCharge)? != self.receipt(stage, Phase::BothCharged)? {
                    return Err(Refusal::ReservationMismatch);
                }
                if prior == Phase::BothCharged {
                    self.phase = Phase::Ready;
                }
                Receipt::Charge(self.receipt(stage, Phase::Ready)?)
            }
            Step::Freeze(plan) => {
                let summary = self.summary(stage, plan)?;
                if let Some(old) = &self.frozen {
                    if old != &summary {
                        return Err(Refusal::StalePlan);
                    }
                } else {
                    if prior != Phase::Ready {
                        return Err(Refusal::MissingCharge);
                    }
                    if g.mode == Mode::RecoveryOnly {
                        return Err(Refusal::RecoveryOnly);
                    }
                    let bytes =
                        self.debit.as_ref().ok_or(Refusal::MissingCharge)?.bounds.engine_bytes;
                    if plan.pages.values().map(|page| page.len() as u64 + 64).sum::<u64>() > bytes {
                        return Err(Refusal::Capacity);
                    }
                    self.plan_pages = plan.pages.clone();
                    self.frozen = Some(summary.clone());
                    self.phase = Phase::Frozen;
                }
                Receipt::Frozen { phase: Phase::Frozen, plan_root: summary.plan_root }
            }
            Step::Admit => {
                let summary = self.frozen.as_ref().ok_or(Refusal::Incomplete)?;
                let debit = self.debit.as_ref().ok_or(Refusal::MissingCharge)?;
                if !self.admitted {
                    debit.bounds.index.covers(costs.required(summary.resources)?)?;
                    if summary.resources > 0
                        && (debit.bounds.provider_outcomes == 0
                            || debit.bounds.recovery_locators == 0)
                    {
                        return Err(Refusal::Underquoted);
                    }
                    self.admitted = true;
                    extra = true;
                }
                Receipt::Admitted(Admission { summary: summary.clone(), admitted: true })
            }
            Step::ConfirmBounds(ack) => {
                if !self.admitted {
                    return Err(Refusal::Incomplete);
                }
                if !ack.admitted || self.frozen.as_ref() != Some(&ack.summary) {
                    return Err(Refusal::AckMismatch);
                }
                self.phase = Phase::Reserved;
                Receipt::Reserved { phase: Phase::Reserved, summary: ack.summary.clone() }
            }
            Step::BeginRelease => {
                if !self.closing() {
                    self.phase = Phase::Releasing;
                }
                Receipt::Release(self.release(stage, Phase::Releasing))
            }
            Step::ReleaseIndex => {
                if !self.closing() {
                    return Err(Refusal::InvalidPhase);
                }
                if prior == Phase::Releasing {
                    if let Some(debit) = &mut self.debit {
                        debit.index_held = false;
                    }
                    self.phase = Phase::IndexReleased;
                }
                Receipt::Release(self.release(stage, Phase::IndexReleased))
            }
            Step::FinishRelease(ack) => {
                if !matches!(prior, Phase::IndexReleased | Phase::Released) {
                    return Err(Refusal::Incomplete);
                }
                if ack != self.release(stage, Phase::IndexReleased) {
                    return Err(Refusal::AckMismatch);
                }
                self.journal.release_inventory();
                self.phase = Phase::Released;
                Receipt::Release(self.release(stage, Phase::Released))
            }
        };
        Ok((receipt, extra || prior != self.phase))
    }
}

impl Ledger {
    pub(super) fn operation(&self, stage: StageId) -> Option<OperationId> {
        Some(self.operations.get(&stage)?.open.operation)
    }
    pub(super) fn prepared(&self, stage: StageId) -> bool {
        self.operations.get(&stage).is_some_and(|w| w.journal.prepared())
    }
    pub(super) fn require_admission(
        &self,
        stage: StageId,
        operation: OperationId,
    ) -> Result<(), Error> {
        let work = self.operations.get(&stage).ok_or(Refusal::BoundsPending)?;
        if work.open.operation != operation {
            return Err(Error::WrongOperation);
        }
        if work.closing() {
            return Err(Refusal::Released.into());
        }
        if work.phase != Phase::Reserved {
            return Err(Refusal::BoundsPending.into());
        }
        Ok(())
    }
    fn free(&self, stage: StageId) -> Result<Quota, Error> {
        let mut free = self.quota;
        for (&id, work) in &self.operations {
            if stage == id {
                free.opening = free.opening.checked_sub(OPENING_BYTES).ok_or(Error::Recovery)?;
            }
            if let Some(d) = &work.debit {
                if stage == id && work.phase != Phase::Released {
                    free.stage =
                        free.stage.checked_sub(d.reservation.stage_bytes).ok_or(Error::Recovery)?;
                }
                if d.index_held {
                    free.index =
                        free.index.checked_sub(d.reservation.index_bytes).ok_or(Error::Recovery)?;
                }
            }
        }
        Ok(free)
    }
    pub(super) fn validate(&self, s: &State, store: StoreId) -> Result<(), Error> {
        let mut ids = BTreeSet::new();
        let mut instances: BTreeSet<_> = self.claims.0.rows().filter_map(|c| c.instance).collect();
        let mut index = self.quota.index;
        self.costs.required(0)?;
        for (&stage, w) in &self.operations {
            check_open(&w.open, &w.base)?;
            if !ids.insert(w.open.requested_capacity)
                || w.store != store
                || !s.writers.contains_key(&stage)
                || s.stages.get(&stage) != Some(&w.binding_generation)
                || w.membership_generation > s.generation()
                || w.graph_generation != 1
                || self.quota.opening < OPENING_BYTES
            {
                return Err(Error::Recovery);
            }
            if let Some(d) = &w.debit {
                if d.requests.is_empty()
                    || d.bounds.quote(w.open.requested_capacity, self.costs.stage_overhead)?
                        != d.reservation
                    || d.reservation.stage_bytes > self.quota.stage
                    || w.phase == Phase::Opening
                {
                    return Err(Error::Recovery);
                }
                if d.index_held {
                    index = index.checked_sub(d.reservation.index_bytes).ok_or(Error::Recovery)?;
                }
                if w.phase != Phase::Releasing
                    && d.index_held
                        != matches!(
                            w.phase,
                            Phase::BothCharged | Phase::Ready | Phase::Frozen | Phase::Reserved
                        )
                {
                    return Err(Error::Recovery);
                }
            } else if !w.closing() && w.phase != Phase::Opening {
                return Err(Error::Recovery);
            }
            if let Some(f) = &w.frozen {
                if f.stage != stage
                    || f.operation != w.open.operation
                    || f.capacity != w.open.requested_capacity
                    || f.plan_root.as_ref().is_some_and(|s| !hash(s))
                    || !w.closing() && !matches!(w.phase, Phase::Frozen | Phase::Reserved)
                {
                    return Err(Error::Recovery);
                }
                let d = w.debit.as_ref().ok_or(Error::Recovery)?;
                if w.admitted {
                    d.bounds.index.covers(self.costs.required(f.resources)?)?;
                }
            } else if w.admitted || matches!(w.phase, Phase::Frozen | Phase::Reserved) {
                return Err(Error::Recovery);
            }
            w.journal.validate(stage, w, &self.claims.0)?;
            if w.closing() && w.journal.prepared() && self.terminal(stage).is_none() {
                return Err(Error::Recovery);
            }
            if (!w.closing() || w.journal.prepared())
                && w.journal.instances().any(|id| !instances.insert(id))
            {
                return Err(Error::Recovery);
            }
            if w.phase == Phase::Reserved && !w.admitted {
                return Err(Error::Recovery);
            }
        }
        self.validate_decisions().map_err(|_| Error::Recovery)?;
        self.validate_published(s, &mut ids)?;
        for (&stage, pending) in &s.pending {
            if self.operations.get(&stage).is_some_and(|w| {
                w.closing() && w.journal.prepared() && w.open.operation == pending.operation()
            }) {
                continue;
            }
            self.require_admission(stage, pending.operation())?;
        }
        for claim in self.claims.0.rows() {
            let pending = s.pending.get(&claim.stage).ok_or(Error::Recovery)?;
            if pending.by_resource(claim.resource).map(request) != Some(claim.request()) {
                return Err(Error::Recovery);
            }
        }
        Ok(())
    }
}

fn request(row: &Row) -> ClaimRequest {
    ClaimRequest {
        stage: row.stage(),
        resource: row.resource(),
        instance: row.instance(),
        operation: row.operation(),
    }
}

impl Registry {
    /// Install immutable store quotas and schema costs before the first operation. The
    /// store operator, not the deploying program, supplies these limits.
    /// Retained stage data has a separate allowance of four times the stage
    /// work pool. A new debit must fit alongside pinned and unreclaimed data.
    /// A refusal does not prevent reading, recovering or reclaiming the stage.
    pub fn configure_capacity(
        &self,
        store: StoreId,
        quota: Quota,
        costs: Costs,
    ) -> Result<(), Error> {
        self.update(false, |s| {
            s.discover(Some(store))?;
            if let Some(book) = &s.ledger {
                return if book.quota == quota && book.costs == costs {
                    Ok(())
                } else {
                    Err(Error::RequestConflict)
                };
            }
            if !s.pending.is_empty() {
                return Err(Error::Recovery);
            }
            costs.required(0)?;
            if quota.opening.max(quota.stage).max(quota.index) > MAX_COUNTER {
                return Err(Refusal::InvalidCounter.into());
            }
            s.ledger = Some(Ledger {
                quota,
                costs,
                operations: BTreeMap::new(),
                decisions: BTreeMap::new(),
                publications: BTreeMap::new(),
                published: BTreeMap::new(),
                claims: Claims::default(),
            });
            s.writer_changed = true;
            Ok(())
        })
    }

    /// Immutable storage costs for computing a reservation before opening a stage.
    pub fn capacity_costs(&self, store: StoreId) -> Result<Costs, Error> {
        self.read(|s| {
            s.discover(Some(store))?;
            Ok(s.ledger.as_ref().ok_or(Refusal::Capacity)?.costs)
        })
    }

    /// Read the uncharged work pools. A new debit must also fit the retained-data
    /// allowance. Only a successful debit reserves space.
    pub fn available_capacity(&self, store: StoreId, stage: StageId) -> Result<Quota, Error> {
        self.read(|s| {
            s.discover(Some(store))?;
            if !s.stages.contains_key(&stage) {
                return Err(Error::UnknownStage);
            }
            s.ledger.as_ref().ok_or(Refusal::Capacity)?.free(stage)
        })
    }

    /// Debit a header slot against the driver's pinned stage snapshot. Replay returns
    /// the opening receipt, not a claim that later work is still in its opening phase.
    pub fn open_operation(
        &self,
        g: &Grant,
        open: Open,
        base: Base,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            let book = s.ledger.as_mut().ok_or(Refusal::Capacity)?;
            check_open(&open, &base)?;
            book.check_history(g.stage, &open, &base)?;
            if let Some(w) = book.operations.get(&g.stage) {
                w.check(g, open.operation, open.requested_capacity)?;
                if w.open != open || w.base != base {
                    return Err(Error::RequestConflict);
                }
                return Ok(w.opening(g.stage));
            }
            if g.mode != Mode::Active {
                return Err(Error::RecoveryOnly);
            }
            if book.quota.opening < OPENING_BYTES {
                return Err(Refusal::Capacity.into());
            }
            if book
                .operations
                .values()
                .any(|w| w.open.requested_capacity == open.requested_capacity)
            {
                return Err(Error::IdCollision);
            }
            let work = Work {
                open,
                base,
                store: g.store,
                binding_generation: g.binding_generation,
                membership_generation: g.membership_generation,
                graph_generation: g.graph_generation,
                phase: Phase::Opening,
                debit: None,
                frozen: None,
                plan_pages: Default::default(),
                admitted: false,
                journal: journal::Journal::default(),
            };
            let reply = work.opening(g.stage);
            book.operations.insert(g.stage, work);
            s.writer_changed = true;
            Ok(reply)
        })
    }

    /// Commit one participant step. A lost reply can be replayed under the successor
    /// grant. A successful publication requires its terminal receipt and an active
    /// writer. The last credit frees its header slot and retains the completed result.
    pub fn capacity_step(
        &self,
        g: &Grant,
        operation: OperationId,
        id: CapacityId,
        step: Step<'_>,
        clock: impl FnOnce() -> u64,
    ) -> Result<Receipt, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            let book = s.ledger.as_mut().ok_or(Refusal::Capacity)?;
            if let Some(result) = book.replay_release(g, operation, id, &step) {
                return result;
            }
            let mut free = book.free(g.stage)?;
            let w = book.operations.get(&g.stage).ok_or(Refusal::MissingCharge)?;
            w.check(g, operation, id)?;
            if w.journal.prepared() {
                if !matches!(step, Step::BeginRelease | Step::ReleaseIndex | Step::FinishRelease(_))
                {
                    return Err(if w.closing() {
                        Refusal::Released.into()
                    } else {
                        Error::Reserved
                    });
                }
                let terminal = book.terminal(g.stage).ok_or(Error::Reserved)?;
                if g.mode != Mode::Active {
                    return Err(Error::RecoveryOnly);
                }
                if let Step::FinishRelease(ack) = step {
                    if w.phase != Phase::IndexReleased {
                        return Err(Refusal::Incomplete.into());
                    }
                    if ack != w.release(g.stage, Phase::IndexReleased) {
                        return Err(Refusal::AckMismatch.into());
                    }
                    let result = w.release(g.stage, Phase::Released);
                    book.complete(g.stage, terminal, &mut s.pending)?;
                    s.writer_changed = true;
                    return Ok(Receipt::Release(result));
                }
            } else if matches!(step, Step::BeginRelease)
                && (s.pending.contains_key(&g.stage) || w.journal.is_dirty())
            {
                return Err(Error::Reserved);
            }
            // Refunding work credits does not reclaim immutable data. Leave room
            // for this entire operation until its output joins the retained set.
            if matches!(step, Step::Begin { .. })
                && w.debit.is_none()
                && !w.closing()
                && let Some(published) = book.published.get(&g.stage)
            {
                let allowance = book.quota.stage.saturating_mul(4);
                free.stage = free.stage.min(allowance.saturating_sub(published.retained_bytes()?));
            }
            let w = book.operations.get_mut(&g.stage).ok_or(Error::Recovery)?;
            let (receipt, changed) = w.advance(g, step, book.costs, free)?;
            s.writer_changed = changed;
            Ok(receipt)
        })
    }

    /// Reserve an initial provider copy after the stage has committed its declaration.
    /// Recheck the admitted plan root and the exact proposed instance. No dispatch occurs.
    pub fn reserve_owner(
        &self,
        g: &Grant,
        row: &Row,
        plan: &FrozenPlan,
        clock: impl FnOnce() -> u64,
    ) -> Result<Claim, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            if g.mode != Mode::Active {
                return Err(Error::RecoveryOnly);
            }
            if row.stage() != g.stage {
                return Err(Error::WrongStage);
            }
            let book = s.ledger.as_mut().ok_or(Refusal::BoundsPending)?;
            book.require_admission(g.stage, row.operation())?;
            let work = book.operations.get(&g.stage).ok_or(Error::Recovery)?;
            work.check(g, row.operation(), work.open.requested_capacity)?;
            if work.frozen.as_ref() != Some(&work.summary(g.stage, plan)?) {
                return Err(Refusal::StalePlan.into());
            }
            if !s.pending.get(&g.stage).is_some_and(|p| p.contains(row)) {
                return Err(Error::ReservationMismatch);
            }
            if !row.instance().is_some_and(|id| plan.approves_initial(row.resource(), id)) {
                return Err(Error::OutsideScope);
            }
            if row
                .instance()
                .is_some_and(|id| book.bound_instance(id) || book.published_instance(id))
            {
                return Err(Error::DuplicateInstance);
            }
            let inserted = book.claims.0.get(row.resource()).is_none();
            let claim = book.claims.0.reserve(request(row)).map_err(|e| match e {
                OwnerError::DuplicateInstance => Error::DuplicateInstance,
                OwnerError::Reserved => Error::Reserved,
                _ => Error::IdCollision,
            })?;
            s.writer_changed = inserted;
            Ok(claim)
        })
    }
}
