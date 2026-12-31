mod execution;
mod existing;
mod obligations;
mod prepare;
pub use prepare::DispatchBasis;
pub(in crate::registry) use prepare::InventoryPage;
pub(super) use prepare::Published;
mod replacement;
use super::{Error, Grant, Ledger, Mode, Phase, Refusal, Registry, State, Work};
use crate::{
    capacity::{Dirty, FrozenPlan, Reservation},
    dispatch::{
        self, Create, Error as Denied, JournalEntry, JournalWrite, Resolution, check_payload, field,
    },
    identity::{DispatchId, ResourceId, StageId},
    ownership::{ClaimIndex, ClaimStatus},
    record::{JournalIndex, MAX_COUNTER, Map, Slot, transport},
};
use replacement::Binding;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
};

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Journal {
    dirty: Option<Dirty>,
    members: BTreeSet<ResourceId>,
    slots: BTreeMap<DispatchId, Stored>,
    #[serde(default)]
    reductions: BTreeMap<DispatchId, Reduction>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retained: BTreeMap<DispatchId, Retained>,
    #[serde(default)]
    obligations: obligations::Index,
    existing: BTreeMap<ResourceId, Binding>,
    #[serde(default)]
    inventory: prepare::Inventory,
    prepared: Option<prepare::Prepared>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Retained {
    pub(super) intent: String,
    pub(super) resolution: Resolution,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reduction {
    resolution: Resolution,
    expected_root: Option<String>,
    release: dispatch::InstanceRelease,
    intent: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    entry: JournalEntry,
    resolution: Resolution,
    intent: String,
    frame: String,
    outcome_limit: u64,
    locator_limit: u64,
    admitted_by: Option<u64>,
    attempt: u64,
    not_applied_final: bool,
}

pub(in crate::registry) fn version(bytes: &[u8]) -> String {
    let mut id = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        let _ = write!(id, "{byte:02x}");
    }
    id
}

impl Journal {
    fn check_slot(&self, plan: &FrozenPlan, slot: &Stored) -> Result<(), Denied> {
        let step = plan.dispatch(slot.entry.dispatch).ok_or(Denied::MissingObject)?;
        let matches = match self.reductions.get(&slot.entry.dispatch) {
            Some(r) => {
                step.action() == "replace_create_first"
                    && step.instance == r.release.instance
                    && r.matches(slot)
                    && r.release.state == dispatch::ReleaseState::Confirmed
            }
            None => {
                step.action() == slot.resolution.action && step.instance == slot.resolution.instance
            }
        };
        if step.resource != slot.entry.resource
            || !matches
            || step.version != slot.resolution.intent
        {
            return Err(Denied::IntentMismatch);
        }
        Ok(())
    }

    fn no_call(&self, id: DispatchId) -> bool {
        self.retained.contains_key(&id)
            || self.reductions.get(&id).is_some_and(|r| {
                r.resolution.mode == "satisfied"
                    && r.release.state == dispatch::ReleaseState::Confirmed
            })
    }
    fn complete(&self, id: DispatchId) -> bool {
        self.no_call(id)
            || self.slots.get(&id).is_some_and(|s| {
                s.admitted_by.is_some()
                    && matches!(s.entry.outcome.as_str(), "observed" | "deleted")
            })
    }
    pub(super) fn release_inventory(&mut self) {
        let prior = std::mem::take(&mut self.inventory);
        self.inventory.files.discard(prior.files);
    }
    pub(super) fn is_dirty(&self) -> bool {
        self.dirty.is_some() || self.existing.values().any(|b| b.replacement.is_some())
    }

    pub(super) fn validate(
        &self,
        stage: StageId,
        w: &Work,
        claims: &ClaimIndex,
    ) -> Result<(), Error> {
        self.inventory.validate().map_err(|_| Error::Recovery)?;
        self.validate_reductions(w)?;
        if !self.retained.is_empty()
            || !self.obligations.is_empty()
            || !self.obligations.blocked.is_empty()
        {
            let root =
                w.frozen.as_ref().and_then(|f| f.plan_root.as_deref()).ok_or(Error::Recovery)?;
            let plan = FrozenPlan::restore(stage, w.open.operation, root, &w.plan_pages)?;
            self.obligations.validate(self, &plan)?;
            for (&id, retained) in &self.retained {
                let step = plan.dispatch(id).ok_or(Error::Recovery)?;
                let binding = self.existing.get(&step.resource).ok_or(Error::Recovery)?;
                let r = &retained.resolution;
                if step.action() != "retain"
                    || step.requires.is_some_and(|dep| !self.complete(dep))
                    || r.mode != "approved"
                    || r.action != step.action()
                    || r.instance != step.instance
                    || r.intent != step.version
                    || binding.first != id
                    || binding.replacement.is_some()
                    || !binding.can_retain(step.instance)
                    || claims.get(step.resource).is_some()
                    || !self.members.contains(&step.resource)
                    || self.slots.contains_key(&id)
                    || self.reductions.contains_key(&id)
                    || self.obligations.rows.contains_key(&step.resource)
                {
                    return Err(Error::Recovery);
                }
                let intent = transport::decode(&retained.intent).map_err(|_| Error::Recovery)?;
                if intent.len() != step.length
                    || !transport::matches_digest(&r.intent, &Sha256::digest(&intent))
                {
                    return Err(Error::Recovery);
                }
            }
        }
        if let Some(dirty) = &self.dirty {
            if self.members.is_empty()
                || dirty.generation <= w.base.dirty.generation
                || dirty.generation > MAX_COUNTER
                || dirty.root != dispatch::dirty_root(self.members.iter().copied())?
            {
                return Err(Error::Recovery);
            }
        } else {
            if !self.members.is_empty() || !self.slots.is_empty() {
                return Err(Error::Recovery);
            }
            if self.prepared.is_none() {
                return Ok(());
            }
            if !self.satisfied_only(w) {
                return Err(Error::Recovery);
            }
        }
        if !(w.phase == Phase::Reserved || w.closing() && self.prepared.is_some()) {
            return Err(Error::Recovery);
        }
        for resource in &self.members {
            if self.existing.contains_key(resource) && claims.get(*resource).is_none() {
                continue;
            }
            let c = claims.get(*resource).ok_or(Error::Recovery)?;
            if c.stage != stage || c.operation != w.open.operation {
                return Err(Error::Recovery);
            }
        }
        for (id, slot) in &self.slots {
            let e = &slot.entry;
            let owned = match slot.resolution.action.as_str() {
                "create" => claims.get(e.resource).is_some_and(|claim| {
                    claim.instance == Some(slot.resolution.instance)
                        && slot.admitted_by.is_some() == (claim.status != ClaimStatus::Reserved)
                }),
                "update"
                | "delete"
                | "cleanup"
                | "replace_create_first"
                | "replace_delete_first"
                | "create_replacement" => {
                    self.existing.get(&e.resource).is_some_and(|b| b.valid_slot(slot, &self.slots))
                        && slot.attempt <= 1
                }
                _ => false,
            };
            if *id != e.dispatch
                || e.stage != stage
                || e.operation != w.open.operation
                || !self.members.contains(&e.resource)
                || !owned
                || match slot.resolution.mode.as_str() {
                    "refused" => e.outcome != "failed",
                    "approved" => e.outcome == "failed",
                    "reduced" => e.outcome == "failed" || !self.reductions.contains_key(id),
                    _ => true,
                }
                || slot.admitted_by.is_some() != (slot.attempt != 0)
                || slot.attempt > MAX_COUNTER
                || (slot.not_applied_final && e.outcome != "unknown")
                || (slot.attempt == 0 && e.outcome != "pending")
                || (slot.attempt > 1 && e.outcome == "pending")
            {
                return Err(Error::Recovery);
            }
            let frame = transport::decode(&slot.frame).map_err(|_| Error::Recovery)?;
            let intent = transport::decode(&slot.intent).map_err(|_| Error::Recovery)?;
            if frame.len() as u64 != e.length
                || !transport::matches_digest(&e.version, &Sha256::digest(&frame))
                || !transport::matches_digest(&slot.resolution.intent, &Sha256::digest(&intent))
            {
                return Err(Error::Recovery);
            }
        }
        if let Some(p) = &self.prepared {
            p.validate(w, stage).map_err(|_| Error::Recovery)?;
        }
        Ok(())
    }
    pub(super) fn prepared(&self) -> bool {
        self.prepared.is_some()
    }
    // Check before preflight and again in the transaction that consumes the permit.
    // A recorded slot with no attempt must not block another such slot on takeover.
    fn check_start(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        id: DispatchId,
        slot: &Stored,
    ) -> Result<(), Error> {
        self.check_slot(plan, slot)?;
        g.authorize(
            crate::registry::Action::DispatchNext,
            plan.operation(),
            Some(id),
            Some(slot.entry.dispatch),
        )?;
        if slot.entry.outcome != "pending" || slot.admitted_by.is_some() || slot.attempt != 0 {
            return Err(Denied::DispatchConflict.into());
        }
        if self.obligations.blocked.contains_key(&id)
            || g.mode == Mode::RecoveryOnly
                && self.slots.values().any(|s| {
                    s.admitted_by.is_some()
                        && matches!(s.entry.outcome.as_str(), "pending" | "unknown")
                })
        {
            return Err(Denied::Blocked.into());
        }
        Ok(())
    }

    fn covers(&self, id: ResourceId, generation: u64) -> Result<(), Denied> {
        self.require_releases()?;
        let mark = self.dirty.as_ref().ok_or(Denied::MissingDirty)?;
        if mark.generation != generation {
            return Err(Denied::StaleDirty);
        }
        if !self.members.contains(&id) {
            return Err(Denied::MissingDirty);
        }
        Ok(())
    }
}

impl Work {
    fn remaining_limits(
        &self,
        dispatch: DispatchId,
        resource: ResourceId,
        outcome: u64,
        locator: u64,
        encoded: usize,
    ) -> Result<(u64, u64, u64), Error> {
        let bounds = &self.debit.as_ref().ok_or(Refusal::MissingCharge)?.bounds;
        let mut remaining =
            (bounds.provider_outcomes, bounds.recovery_locators, self.engine_remaining()?);
        for retained in self.journal.retained.values() {
            remaining.2 =
                remaining.2.checked_sub(retained.intent.len() as u64).ok_or(Denied::Capacity)?;
        }
        for (key, binding) in &self.journal.existing {
            if let Some(hold) = &binding.replacement {
                if *key == resource {
                    if !binding.includes(dispatch)
                        || outcome > hold.outcome
                        || locator > hold.locator
                        || encoded as u64 > hold.encoded
                    {
                        return Err(Denied::Capacity.into());
                    }
                } else {
                    remaining.0 = remaining.0.checked_sub(hold.outcome).ok_or(Denied::Capacity)?;
                    remaining.1 = remaining.1.checked_sub(hold.locator).ok_or(Denied::Capacity)?;
                    remaining.2 = remaining.2.checked_sub(hold.encoded).ok_or(Denied::Capacity)?;
                }
            }
        }
        for (id, r) in &self.journal.slots {
            if *id == dispatch
                || self
                    .journal
                    .existing
                    .get(&r.entry.resource)
                    .is_some_and(|b| b.replacement.is_some())
            {
                continue;
            }
            if r.entry.resource == resource {
                return Err(Denied::DispatchConflict.into());
            }
            remaining.0 = remaining.0.checked_sub(r.outcome_limit).ok_or(Denied::Capacity)?;
            remaining.1 = remaining.1.checked_sub(r.locator_limit).ok_or(Denied::Capacity)?;
            remaining.2 = remaining
                .2
                .checked_sub((r.frame.len() + r.intent.len()) as u64)
                .ok_or(Denied::Capacity)?;
        }
        Ok(remaining)
    }

    fn check_limits(
        &self,
        dispatch: DispatchId,
        resource: ResourceId,
        outcome: u64,
        locator: u64,
        bytes: usize,
        encoded: usize,
    ) -> Result<(), Error> {
        let remaining = self.remaining_limits(dispatch, resource, outcome, locator, encoded)?;
        if outcome == 0
            || locator == 0
            || outcome > remaining.0
            || locator > remaining.1
            || bytes as u64 > outcome
            || encoded as u64 > remaining.2
        {
            return Err(Denied::Capacity.into());
        }
        Ok(())
    }
}

impl Ledger {
    fn checked(&self, g: &Grant, plan: &FrozenPlan) -> Result<&Work, Error> {
        self.require_admission(g.stage, plan.operation())?;
        let w = self.operations.get(&g.stage).ok_or(Error::Recovery)?;
        w.check(g, plan.operation(), w.open.requested_capacity)?;
        if w.frozen.as_ref() != Some(&w.summary(g.stage, plan)?) {
            return Err(Refusal::StalePlan.into());
        }
        Ok(w)
    }
}

fn check_frame(
    c: &Create<'_>,
    frame: &[u8],
    reservation: Reservation,
    predecessor: u64,
    approved: &Map,
) -> Result<String, Denied> {
    let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
    let index = JournalIndex::new(
        c.plan.stage(),
        c.plan.operation(),
        step.resource,
        c.dispatch,
        predecessor,
    );
    let record = c.key.open(frame, &Slot::new("journal", step.resource, Some(&index))?)?;
    check_payload(record.payload()?, reservation, approved)
}

fn check_binding(s: &State, g: &Grant, c: &Create<'_>) -> Result<(), Error> {
    if c.binding.stage() != g.stage
        || s.resolve(g.store, c.binding.address())?.as_ref() != Some(c.binding)
    {
        return Err(Error::StaleBinding);
    }
    Ok(())
}

impl Registry {
    /// Mark bound copies or reserved creates before writing a pending journal. Extensions
    /// advance the generation and keep earlier members. A stale generation cannot shrink it.
    pub fn mark_dirty(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        expected: u64,
        add: &[ResourceId],
        root: &str,
        clock: impl FnOnce() -> u64,
    ) -> Result<Dirty, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            let book = s.ledger.as_mut().ok_or(Refusal::BoundsPending)?;
            let w = book.checked(g, plan)?;
            if w.journal.prepared() {
                return Err(Error::Reserved);
            }
            w.journal.require_releases()?;
            if w.journal
                .reductions
                .values()
                .any(|r| r.resolution.mode == "satisfied" && add.contains(&r.release.resource))
            {
                return Err(Denied::Blocked.into());
            }
            let current = w.journal.dirty.as_ref().unwrap_or(&w.base.dirty);
            if w.base.dirty.root.is_some() {
                return Err(Denied::StaleDirty.into());
            }
            if add.is_empty()
                || add.len() > 256
                || add.windows(2).any(|pair| matches!(pair,[a,b] if a>=b))
            {
                return Err(Denied::InvalidIndex.into());
            }
            for id in add {
                if w.journal
                    .existing
                    .get(id)
                    .is_some_and(|b| plan.dispatch(b.first).is_some_and(|s| s.resource == *id))
                {
                    continue;
                }
                let claim = book.claims.0.get(*id).ok_or(Denied::StaleOwner)?;
                if claim.stage != g.stage
                    || claim.operation != plan.operation()
                    || !plan.contains(*id)
                {
                    return Err(Denied::StaleOwner.into());
                }
            }
            if current.generation != expected {
                if expected.checked_add(1) == Some(current.generation)
                    && current.root.as_deref() == Some(root)
                    && add.iter().all(|r| w.journal.members.contains(r))
                {
                    return Ok(current.clone());
                }
                return Err(Denied::StaleDirty.into());
            }
            if g.mode != Mode::Active {
                return Err(Error::RecoveryOnly);
            }
            if expected >= MAX_COUNTER {
                return Err(Error::CounterExhausted);
            }
            let mut members = w.journal.members.clone();
            members.extend(add);
            let computed = dispatch::dirty_root(members.iter().copied())?;
            if computed.as_deref() != Some(root) || computed == current.root {
                return Err(Denied::StaleDirty.into());
            }
            let mark = Dirty { generation: expected + 1, root: computed };
            let journal = &mut book.operations.get_mut(&g.stage).ok_or(Error::Recovery)?.journal;
            journal.members = members;
            journal.dirty = Some(mark.clone());
            s.writer_changed = true;
            Ok(mark)
        })
    }

    /// Authenticate an initial create's frozen approval and journal frame. A pending
    /// write records the resolution atomically. A late result cannot overwrite a newer one.
    pub fn record_create(
        &self,
        g: &Grant,
        c: &Create<'_>,
        write: JournalWrite<'_>,
        clock: impl FnOnce() -> u64,
    ) -> Result<JournalEntry, Error> {
        self.record_attempt(g, c, write, 1, clock)
    }

    fn record_attempt(
        &self,
        g: &Grant,
        c: &Create<'_>,
        write: JournalWrite<'_>,
        attempt: u64,
        clock: impl FnOnce() -> u64,
    ) -> Result<JournalEntry, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            check_binding(s, g, c)?;
            let book = s.ledger.as_mut().ok_or(Refusal::BoundsPending)?;
            let w = book.checked(g, c.plan)?;
            let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
            if step.action() != "create" {
                return Err(Denied::DispatchConflict.into());
            }
            let old = w.journal.slots.get(&c.dispatch);
            if old.is_none() {
                if w.journal.obligations.blocked.contains_key(&c.dispatch) {
                    return Err(Denied::Blocked.into());
                }
                w.journal
                    .covers(step.resource, write.dirty_generation.ok_or(Denied::MissingDirty)?)?;
            }
            let claim = book.claims.0.get(step.resource).ok_or(Denied::StaleOwner)?;
            if claim.stage != g.stage
                || claim.operation != c.plan.operation()
                || claim.instance != Some(step.instance)
            {
                return Err(Denied::StaleOwner.into());
            }
            let declaration = s
                .pending
                .get(&g.stage)
                .and_then(|p| p.by_resource(step.resource))
                .ok_or(Error::ReservationMismatch)?;
            if c.predecessor.len() > 4096
                || !transport::matches_digest(&w.base.head, &Sha256::digest(c.predecessor))
            {
                return Err(Refusal::StalePlan.into());
            }
            let head = transport::parse(c.predecessor).map_err(|_| Denied::InvalidIndex)?;
            if head.get("stage").and_then(Value::as_str).and_then(|v| v.parse().ok())
                != Some(g.stage)
                || head.get("ownership_epoch").and_then(Value::as_u64)
                    != Some(w.base.ownership_epoch)
            {
                return Err(Refusal::StalePlan.into());
            }
            let predecessor =
                head.get("revision").and_then(Value::as_u64).ok_or(Denied::InvalidIndex)?;
            let intent = c.plan.open_intent(c.binding, c.key, c.dispatch, c.intent)?;
            let approved = intent.payload().map_err(Denied::from)?;
            if field(approved, "type")?.text().map_err(Denied::from)?
                != declaration.key().segment.token.as_str()
            {
                return Err(Denied::IntentMismatch.into());
            }
            let outcome = check_frame(c, write.frame, w.reservation()?, predecessor, approved)?;
            let version = version(write.frame);
            if let Some(slot) = old
                && slot.entry.version == version
            {
                return Ok(slot.entry.clone());
            }
            if old.is_some_and(|slot| {
                slot.not_applied_final || (slot.attempt != 0 && slot.attempt != attempt)
            }) {
                return Err(Denied::StaleJournal.into());
            }
            if old.map(|r| r.entry.version.as_str()) != write.expected {
                return Err(Denied::StaleJournal.into());
            }
            match (old.map(|r| r.entry.outcome.as_str()), outcome.as_str()) {
                (None, "pending")
                    if g.mode == Mode::Active && claim.status == ClaimStatus::Reserved => {}
                (Some(previous), next) if old.is_some_and(|slot| slot.admitted_by.is_some()) => {
                    dispatch::check_transition(step.action(), previous, next)?;
                }
                _ => return Err(Denied::DispatchConflict.into()),
            }
            let limits = field(approved, "provider_bounds")?.map().map_err(Denied::from)?;
            let outcome_limit = field(limits, "outcome_bytes")?.uint().map_err(Denied::from)?;
            let locator_limit = field(limits, "locator_bytes")?.uint().map_err(Denied::from)?;
            if field(field(approved, "proposal")?.map().map_err(Denied::from)?, "lookup")?
                .bytes()
                .map_err(Denied::from)?
                .len() as u64
                > locator_limit
            {
                return Err(Denied::Capacity.into());
            }
            let intent = transport::encode(c.intent).map_err(Denied::from)?;
            let frame = transport::encode(write.frame).map_err(Denied::from)?;
            w.check_limits(
                c.dispatch,
                step.resource,
                outcome_limit,
                locator_limit,
                write.frame.len(),
                intent.len() + frame.len(),
            )?;
            let entry = JournalEntry {
                stage: g.stage,
                operation: c.plan.operation(),
                resource: step.resource,
                dispatch: c.dispatch,
                predecessor,
                outcome,
                length: write.frame.len() as u64,
                version,
            };
            let resolution = Resolution {
                action: "create".into(),
                instance: step.instance,
                intent: step.version.clone(),
                mode: if entry.outcome == "failed" { "refused" } else { "approved" }.into(),
            };
            let stored = Stored {
                entry: entry.clone(),
                resolution,
                intent,
                frame,
                outcome_limit,
                locator_limit,
                admitted_by: old.and_then(|s| s.admitted_by),
                attempt: old.map_or(0, |s| s.attempt),
                not_applied_final: false,
            };
            let work = book.operations.get_mut(&g.stage).ok_or(Error::Recovery)?;
            if entry.outcome == "unknown" {
                book.claims.0.ambiguous(claim.request()).map_err(|_| Denied::DispatchConflict)?;
            }
            work.journal.slots.insert(c.dispatch, stored);
            s.writer_changed = true;
            Ok(entry)
        })
    }

    /// Admit the first provider attempt once. Compare a fresh re-diff with the sealed
    /// approval. A lost successful reply requires observation, never a second dispatch.
    pub fn admit_create(
        &self,
        g: &Grant,
        c: &Create<'_>,
        proposed: &Map,
        pending: &str,
        dirty_generation: u64,
        clock: impl FnOnce() -> u64,
    ) -> Result<(), Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            check_binding(s, g, c)?;
            let book = s.ledger.as_mut().ok_or(Refusal::BoundsPending)?;
            let w = book.checked(g, c.plan)?;
            let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
            w.journal.covers(step.resource, dirty_generation)?;
            let stored = w.journal.slots.get(&c.dispatch).ok_or(Denied::MissingObject)?;
            if stored.entry.version != pending {
                return Err(Denied::StaleJournal.into());
            }
            w.journal.check_start(g, c.plan, c.dispatch, stored)?;
            let intent = c.plan.open_intent(c.binding, c.key, c.dispatch, c.intent)?;
            dispatch::check_intent(&intent, proposed)?;
            for dep in field(proposed, "dependencies")?.array().map_err(Denied::from)? {
                let id: DispatchId = dep
                    .text()
                    .map_err(Denied::from)?
                    .parse()
                    .map_err(|_| Denied::IntentMismatch)?;
                if !w.journal.no_call(id)
                    && w.journal.slots.get(&id).is_none_or(|s| s.entry.outcome != "observed")
                {
                    return Err(Denied::Blocked.into());
                }
            }
            let claim = book.claims.0.get(step.resource).ok_or(Denied::StaleOwner)?;
            if claim.stage != g.stage
                || claim.operation != c.plan.operation()
                || claim.instance != Some(step.instance)
                || claim.status != ClaimStatus::Reserved
            {
                return Err(Denied::StaleOwner.into());
            }
            let claim = claim.request();
            let slot = book
                .operations
                .get_mut(&g.stage)
                .and_then(|w| w.journal.slots.get_mut(&c.dispatch))
                .ok_or(Error::Recovery)?;
            book.claims.0.dispatch(claim).map_err(|_| Denied::DispatchConflict)?;
            slot.admitted_by = Some(g.writer_generation);
            slot.attempt = 1;
            s.writer_changed = true;
            Ok(())
        })
    }

    /// Recover the original approval and current journal from one snapshot. This read
    /// does not authorize a provider retry. Open both records in their trusted slots.
    pub fn read_dispatch(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        id: DispatchId,
        clock: impl FnOnce() -> u64,
    ) -> Result<dispatch::Snapshot, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            let w = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?.checked(g, plan)?;
            let stored = w.journal.slots.get(&id).ok_or(Denied::MissingObject)?;
            w.journal.check_slot(plan, stored)?;
            Ok(dispatch::Snapshot {
                entry: stored.entry.clone(),
                intent: transport::decode(&stored.intent).map_err(Denied::from)?,
                frame: transport::decode(&stored.frame).map_err(Denied::from)?,
                admitted: stored.admitted_by.is_some(),
                attempt: stored.attempt,
                not_applied_final: stored.not_applied_final,
            })
        })
    }

    pub(crate) fn dispatch_generation(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        clock: impl FnOnce() -> u64,
    ) -> Result<u64, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            let w = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?.checked(g, plan)?;
            Ok(w.journal.dirty.as_ref().ok_or(Denied::MissingDirty)?.generation)
        })
    }

    /// Read the current roots without exposing a sealed payload or granting authority.
    pub fn dispatch_roots(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        clock: impl FnOnce() -> u64,
    ) -> Result<dispatch::Roots, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            let w = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?.checked(g, plan)?;
            w.roots()
        })
    }
}
use serde_json::Value;
