use super::{
    Denied, Error, FrozenPlan, Grant, Journal, Mode, Refusal, Registry, Resolution, dispatch,
};
use crate::{
    dispatch::{Obligation, ObligationEntry, ObligationReason as Reason, ObligationUpdate},
    identity::{DispatchId, OperationId, ResourceId},
    registry::Action,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ops::Bound::{Excluded, Unbounded},
};

#[derive(Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Index {
    pub(super) rows: BTreeMap<ResourceId, Obligation>,
    pub(super) blocked: BTreeMap<DispatchId, Resolution>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    proofs: Proofs,
}

pub(super) type Rows = BTreeMap<ResourceId, Obligation>;
type Proofs = BTreeMap<DispatchId, (DispatchId, Vec<DispatchId>)>;

pub(super) fn rows_root(rows: &Rows) -> Result<Option<String>, Denied> {
    dispatch::ordered_root(rows.iter().map(|(&id, row)| (id, row)))
}

impl Index {
    pub(super) fn root(&self) -> Result<Option<String>, Denied> {
        rows_root(&self.rows)
    }
    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    fn check_blocked(
        j: &Journal,
        plan: &FrozenPlan,
        blocked: &BTreeMap<DispatchId, Resolution>,
        proofs: &Proofs,
    ) -> Result<(), Denied> {
        for (&id, (selected, deps)) in proofs {
            if !blocked.contains_key(&id)
                || !deps.get(1..).is_some_and(|rest| rest.contains(selected))
            {
                return Err(Denied::InvalidObligations);
            }
            dispatch::Approvals::check_dependencies(plan, id, deps)?;
        }
        // A missing slot is not evidence. Follow the selected edges to a failed
        // slot, rejecting cycles even through edges absent from the public index.
        let mut visited = BTreeMap::new();
        for &start in blocked.keys() {
            let mut id = start;
            while blocked.contains_key(&id) {
                if let Some(&previous) = visited.get(&id) {
                    if previous == start {
                        return Err(Denied::Blocked);
                    }
                    break;
                }
                visited.insert(id, start);
                let step = plan.dispatch(id).ok_or(Denied::MissingObject)?;
                id = proofs.get(&id).map(|p| p.0).or(step.requires).ok_or(Denied::Blocked)?;
            }
            if !blocked.contains_key(&id)
                && j.slots.get(&id).is_none_or(|s| s.entry.outcome != "failed")
            {
                return Err(Denied::Blocked);
            }
        }
        Ok(())
    }

    fn derive(
        j: &Journal,
        plan: &FrozenPlan,
        proofs: &Proofs,
    ) -> Result<(Rows, BTreeMap<DispatchId, Resolution>), Denied> {
        let mut rows = Rows::new();
        let mut blocked = BTreeMap::new();
        for id in plan.dispatch_ids() {
            let step = plan.dispatch(id).ok_or(Denied::MissingObject)?;
            let value = if let Some(slot) = j.slots.get(&id) {
                j.check_slot(plan, slot)?;
                let reason = match slot.entry.outcome.as_str() {
                    "observed" | "deleted" | "deleted_prior" => continue,
                    "unknown" => Reason::Unknown,
                    "failed" => Reason::Failed,
                    _ => return Err(Denied::Blocked),
                };
                Obligation { dispatch: Some(id), reason }
            } else if j.retained.contains_key(&id)
                || j.reductions.get(&id).is_some_and(|r| r.resolution.mode == "satisfied")
            {
                continue;
            } else {
                if j.reductions.contains_key(&id) {
                    return Err(Denied::Blocked);
                }
                blocked.insert(
                    id,
                    Resolution {
                        action: step.action().into(),
                        instance: step.instance,
                        intent: step.version.clone(),
                        mode: "blocked".into(),
                    },
                );
                Obligation { dispatch: None, reason: Reason::Blocked }
            };
            if rows.insert(step.resource, value).is_some() {
                return Err(Denied::InvalidObligations);
            }
        }
        Self::check_blocked(j, plan, &blocked, proofs)?;
        Ok((rows, blocked))
    }

    pub(super) fn settled(&self, j: &Journal, plan: &FrozenPlan) -> Result<(), Denied> {
        let (rows, blocked) = Self::derive(j, plan, &self.proofs)?;
        if self.rows.values().any(|r| r.reason == Reason::Unknown)
            || self.rows != rows
            || self.blocked != blocked
        {
            return Err(Denied::Blocked);
        }
        Ok(())
    }

    pub(super) fn validate(&self, j: &Journal, plan: &FrozenPlan) -> Result<(), Error> {
        for (&id, row) in &self.rows {
            match row.dispatch {
                Some(d) => {
                    let slot = j.slots.get(&d).ok_or(Error::Recovery)?;
                    // A settlement can precede the next obligations CAS.
                    if slot.entry.resource != id
                        || row.reason == Reason::Blocked
                        || (row.reason == Reason::Failed && slot.entry.outcome != "failed")
                    {
                        return Err(Error::Recovery);
                    }
                }
                None if row.reason == Reason::Blocked => {}
                None => return Err(Error::Recovery),
            }
        }
        let mut blocked = 0;
        for (&id, r) in &self.blocked {
            let step = plan.dispatch(id).ok_or(Error::Recovery)?;
            if j.slots.contains_key(&id)
                || j.reductions.contains_key(&id)
                || j.retained.contains_key(&id)
                || r.mode != "blocked"
                || r.intent != step.version
                || r.action != step.action()
                || r.instance != step.instance
                || self.rows.get(&step.resource).is_none_or(|row| row.reason != Reason::Blocked)
            {
                return Err(Error::Recovery);
            }
            blocked += 1;
        }
        if blocked != self.rows.values().filter(|row| row.reason == Reason::Blocked).count() {
            return Err(Error::Recovery);
        }
        Self::check_blocked(j, plan, &self.blocked, &self.proofs).map_err(|_| Error::Recovery)
    }
}

impl Registry {
    pub(crate) fn outstanding(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        clock: impl FnOnce() -> u64,
    ) -> Result<ObligationUpdate, Error> {
        self.propose_obligations(g, plan, None, clock)
    }

    pub(crate) fn settle_outstanding(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        proofs: Proofs,
        clock: &dyn Fn() -> u64,
    ) -> Result<(), Error> {
        let update = self.propose_obligations(g, plan, Some(&proofs), clock)?;
        self.replace_obligations(g, plan, &update, Some(proofs), clock)?;
        Ok(())
    }

    fn propose_obligations(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        proofs: Option<&Proofs>,
        clock: impl FnOnce() -> u64,
    ) -> Result<ObligationUpdate, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Observe, plan.operation(), None, None)?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            let work = book.checked(g, plan)?;
            let journal = &work.journal;
            let (rows, _) =
                Index::derive(journal, plan, proofs.unwrap_or(&journal.obligations.proofs))?;
            Ok(ObligationUpdate {
                operation: plan.operation(),
                phase: if g.mode == Mode::RecoveryOnly { "recovering" } else { "reserved" }.into(),
                expected_journal: dispatch::journal_root(journal.slots.values().map(|s| &s.entry))?,
                expected_root: journal.obligations.root()?,
                entries: rows
                    .into_iter()
                    .map(|(key, value)| ObligationEntry { key, value })
                    .collect(),
            })
        })
    }

    /// Replace the complete outstanding set at one phase, journal root and prior
    /// obligations root. Re-read the roots after a stale comparison or lost answer.
    pub fn record_obligations(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        update: &ObligationUpdate,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<String>, Error> {
        self.replace_obligations(g, plan, update, None, clock)
    }

    fn replace_obligations(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        update: &ObligationUpdate,
        proofs: Option<Proofs>,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<String>, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Record, update.operation, None, None)?;
            if update.operation != plan.operation() {
                return Err(Error::WrongOperation);
            }
            let book = s.ledger.as_mut().ok_or(Refusal::BoundsPending)?;
            let w = book.checked(g, plan)?;
            let j = &w.journal;
            let phase = if g.mode == Mode::RecoveryOnly { "recovering" } else { "reserved" };
            if j.prepared()
                || update.phase != phase
                || j.obligations.root()? != update.expected_root
                || dispatch::journal_root(j.slots.values().map(|s| &s.entry))?
                    != update.expected_journal
            {
                return Err(Denied::StaleObligations.into());
            }
            j.require_releases()?;
            if update.entries.len() as u64 > plan.resources() {
                return Err(Denied::InvalidObligations.into());
            }
            let edges = proofs.as_ref().unwrap_or(&j.obligations.proofs);
            let (rows, blocked) = Index::derive(j, plan, edges)?;
            if !rows
                .iter()
                .map(|(&key, &value)| ObligationEntry { key, value })
                .eq(update.entries.iter().copied())
            {
                return Err(Denied::InvalidObligations.into());
            }
            let root = rows_root(&rows)?;
            if rows != j.obligations.rows
                || blocked != j.obligations.blocked
                || *edges != j.obligations.proofs
            {
                let index = &mut book
                    .operations
                    .get_mut(&g.stage)
                    .ok_or(Error::Recovery)?
                    .journal
                    .obligations;
                index.rows = rows;
                index.blocked = blocked;
                if let Some(proofs) = proofs {
                    index.proofs = proofs;
                }
                s.writer_changed = true;
            }
            Ok(root)
        })
    }

    /// Recover the obligations root from a terminal operation, including during
    /// capacity release. `None` means the operation finished without outstanding
    /// work. A missing or unfinished operation returns `Incomplete`.
    pub fn completed_obligations_root(
        &self,
        g: &Grant,
        operation: OperationId,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<String>, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Observe, operation, None, None)?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            let (root, _) =
                book.completed_obligations(g.stage, operation).ok_or(Error::Incomplete)?;
            Ok(root.map(str::to_owned))
        })
    }

    /// Read at most 256 outstanding resources after an exclusive key at the given root.
    /// Use the live dispatch roots for pending work or [`Self::completed_obligations_root`]
    /// for a terminal operation. The immutable terminal index outlives the frozen plan.
    pub fn obligations(
        &self,
        g: &Grant,
        operation: OperationId,
        root: Option<&str>,
        after: Option<ResourceId>,
        limit: usize,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        if !(1..=256).contains(&limit) {
            return Err(Error::InvalidLimit);
        }
        self.read(|s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Observe, operation, None, None)?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            let live_root;
            let (expected, entries) =
                if let Some(completed) = book.completed_obligations(g.stage, operation) {
                    completed
                } else {
                    book.require_admission(g.stage, operation)?;
                    let w = book.operations.get(&g.stage).ok_or(Error::Recovery)?;
                    w.check(g, operation, w.open.requested_capacity)?;
                    live_root = w.journal.obligations.root()?;
                    (live_root.as_deref(), &w.journal.obligations.rows)
                };
            if expected != root {
                return Err(Denied::StaleCursor.into());
            }
            let mut rows = entries.range((after.map_or(Unbounded, Excluded), Unbounded));
            let entries: Vec<_> = rows
                .by_ref()
                .take(limit)
                .map(|(&key, &value)| ObligationEntry { key, value })
                .collect();
            let next = entries.last().filter(|_| rows.next().is_some()).map(|e| e.key);
            Ok(json!({"entries":entries,"next":next}))
        })
    }
}
