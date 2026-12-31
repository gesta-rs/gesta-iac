use super::super::{Journal, Reduction, version};
use super::{
    Denied, Diff, Error, Existing, ExistingProvider, Grant, Map, Mode, Refusal, Registry, Resource,
    Work, bound, decode, edit, field, transport,
};
use crate::{
    capacity::FrozenPlan,
    dispatch::{self, InstanceRelease, ReleaseState, Resolution, ResolutionMode},
    identity::DispatchId,
    registry::Action,
};
use serde_json::{Value, json};
use std::ops::Bound::{Excluded, Unbounded};

impl Reduction {
    pub(in crate::registry::capacity::journal) fn matches(&self, slot: &super::Stored) -> bool {
        let actual = &slot.resolution;
        let expected = &self.resolution;
        actual.intent == expected.intent
            && actual.instance == expected.instance
            && actual.action == expected.action
            && actual.mode
                == if slot.entry.outcome == "failed" { "refused" } else { &expected.mode }
    }
}

impl Journal {
    pub(in crate::registry::capacity::journal) fn resolutions(
        &self,
    ) -> impl Iterator<Item = (DispatchId, &Resolution)> {
        self.slots
            .iter()
            .map(|(&id, s)| (id, &s.resolution))
            .chain(
                self.reductions
                    .iter()
                    .filter(|(id, _)| !self.slots.contains_key(id))
                    .map(|(&id, r)| (id, &r.resolution)),
            )
            .chain(self.retained.iter().map(|(&id, r)| (id, &r.resolution)))
            .chain(self.obligations.blocked.iter().map(|(&id, r)| (id, r)))
    }
    pub(in crate::registry::capacity::journal) fn require_releases(&self) -> Result<(), Denied> {
        if self.reductions.values().any(|r| r.release.state != ReleaseState::Confirmed) {
            return Err(Denied::Blocked);
        }
        Ok(())
    }
    pub(in crate::registry::capacity::journal) fn validate_reductions(
        &self,
        w: &Work,
    ) -> Result<(), Error> {
        for (&id, r) in &self.reductions {
            let release = &r.release;
            let binding = self.existing.get(&release.resource).ok_or(Error::Recovery)?;
            let hold = binding.replacement.as_ref().ok_or(Error::Recovery)?;
            if id != release.dispatch
                || release.operation != w.open.operation
                || binding.first != id
                || hold.instance != release.instance
                || binding.copies.first() != Some(&r.resolution.instance)
                || match (self.slots.get(&id), &r.intent) {
                    (Some(s), None) => !r.matches(s) || s.entry.resource != release.resource,
                    (None, Some(intent)) => {
                        version(&transport::decode(intent).map_err(|_| Error::Recovery)?)
                            != release.intent
                    }
                    _ => true,
                }
                || !matches!(
                    (r.resolution.mode.as_str(), r.resolution.action.as_str()),
                    ("reduced", "update") | ("satisfied", "noop")
                )
                || release.intent != r.resolution.intent
                || !transport::valid_hash(&release.resolution_root)
                || r.expected_root.as_ref().is_some_and(|root| !transport::valid_hash(root))
                || (self.members.contains(&release.resource)
                    && (r.resolution.mode == "satisfied"
                        || release.state != ReleaseState::Confirmed))
            {
                return Err(Error::Recovery);
            }
        }
        Ok(())
    }
}

impl Registry {
    pub(crate) fn saved_release(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        id: DispatchId,
        mode: ResolutionMode,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<InstanceRelease>, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            let w = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?.checked(g, plan)?;
            let Some(row) = w.journal.reductions.get(&id) else { return Ok(None) };
            if !matches!(
                (mode, row.resolution.mode.as_str()),
                (ResolutionMode::Satisfied, "satisfied") | (ResolutionMode::Reduced, "reduced")
            ) {
                return Err(Denied::DispatchConflict.into());
            }
            Ok(Some(row.release.clone()))
        })
    }

    /// Re-diff an unstarted create-first replacement against its authenticated
    /// prior copy. Record the smaller action and pending release in one CAS.
    /// The provider never receives a mutation request here.
    pub fn resolve_dispatch<R: Resource>(
        &self,
        g: &Grant,
        c: &Existing<'_>,
        provider: &impl ExistingProvider<R>,
        proposed: &Map,
        expected_root: Option<&str>,
        clock: impl Fn() -> u64,
    ) -> Result<InstanceRelease, Error> {
        let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
        if step.action() != "replace_create_first" {
            return Err(Denied::PlanCeiling.into());
        }
        let approval = c.plan.open_intent(c.binding, c.key, c.dispatch, c.intent)?;
        let p = approval.payload().map_err(Denied::from)?;
        let (mode, action, diff) = match dispatch::check_intent(&approval, proposed)? {
            ResolutionMode::Reduced => ("reduced", "update", Diff::Update),
            ResolutionMode::Satisfied => ("satisfied", "noop", Diff::Noop),
            ResolutionMode::Approved => return Err(Denied::PlanCeiling.into()),
        };
        let prior = field(p, "prior")?.map().map_err(Denied::from)?;
        let instance = field(prior, "instance")?
            .text()
            .map_err(Denied::from)?
            .parse()
            .map_err(|_| Denied::IntentMismatch)?;
        let resolution = Resolution {
            intent: step.version.clone(),
            mode: mode.into(),
            action: action.into(),
            instance,
        };
        let check = |w: &Work, resolution: &Resolution| -> Result<Option<InstanceRelease>, Error> {
            let j = &w.journal;
            if let Some(r) = j.reductions.get(&c.dispatch) {
                if &r.resolution != resolution || r.expected_root.as_deref() != expected_root {
                    return Err(Denied::DispatchConflict.into());
                }
                let mut original = r.release.clone();
                original.state = ReleaseState::Pending;
                return Ok(Some(original));
            }
            if g.mode != Mode::Active {
                return Err(Error::RecoveryOnly);
            }
            let binding = j.existing.get(&step.resource).ok_or(Denied::StaleOwner)?;
            if binding.first != c.dispatch
                || binding.copies.first() != Some(&instance)
                || binding.replacement.as_ref().is_none_or(|h| h.instance != step.instance)
                || j.slots.contains_key(&c.dispatch)
                || j.members.contains(&step.resource)
                || j.prepared()
            {
                return Err(Denied::DispatchConflict.into());
            }
            if dispatch::resolution_root(j.resolutions())?.as_deref() != expected_root {
                return Err(Denied::StaleJournal.into());
            }
            Ok(None)
        };
        let (base, replay) = self.read(|s| {
            s.check_writer(g, clock())?;
            let w = bound(s, g, c)?;
            Ok((w.base.clone(), check(w, &resolution)?))
        })?;
        if let Some(receipt) = replay {
            return Ok(receipt);
        }
        c.prior.verify(c.key, &base, p)?;
        if field(p, "type")?.text().map_err(Denied::from)? != R::TYPE
            || provider.scope() != field(p, "scope")?.bytes().map_err(Denied::from)?
        {
            return Err(Denied::ScopeChanged.into());
        }
        let old: R = decode(prior, "props")?;
        let attrs: R::Attrs = decode(prior, "attrs")?;
        let desired: R = decode(field(p, "proposal")?.map().map_err(Denied::from)?, "props")?;
        if provider.diff(&desired, &old, Some(&attrs)) != diff
            || provider.refuse(&desired, &old, Some(&attrs)).is_some()
        {
            return Err(Denied::PlanCeiling.into());
        }
        if provider.details(&desired, Some(&old), Some(&attrs)).iter().any(|d| d.destroys) {
            return Err(Denied::DestructiveDetail.into());
        }
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            let w = bound(s, g, c)?;
            if let Some(replay) = check(w, &resolution)? {
                return Ok(replay);
            }
            let root = dispatch::resolution_root(
                w.journal.resolutions().chain([(c.dispatch, &resolution)]),
            )?
            .ok_or(Denied::InvalidIndex)?;
            let release = InstanceRelease {
                operation: c.plan.operation(),
                resource: step.resource,
                dispatch: c.dispatch,
                intent: step.version.clone(),
                resolution_root: root,
                instance: step.instance,
                state: ReleaseState::Pending,
            };
            let row = Reduction {
                resolution,
                expected_root: expected_root.map(str::to_owned),
                release: release.clone(),
                intent: Some(transport::encode(c.intent).map_err(Denied::from)?),
            };
            edit(s, g)?.journal.reductions.insert(c.dispatch, row);
            s.writer_changed = true;
            Ok(release)
        })
    }

    /// Read a bounded page at the exact current resolution root, including
    /// unfinished releases. A takeover grant can resume from this page alone.
    pub fn resolutions(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        root: Option<&str>,
        after: Option<DispatchId>,
        limit: usize,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        if !(1..=256).contains(&limit) {
            return Err(Error::InvalidLimit);
        }
        self.read(|s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Observe, plan.operation(), None, None)?;
            let j = &s.ledger.as_ref().ok_or(Refusal::BoundsPending)?.checked(g, plan)?.journal;
            if dispatch::resolution_root(j.resolutions())?.as_deref() != root {
                return Err(Denied::StaleCursor.into());
            }
            let range = (after.map_or(Unbounded, Excluded), Unbounded);
            let mut slots = j.slots.range(range).peekable();
            let mut reductions = j.reductions.range(range).peekable();
            let mut retained = j.retained.range(range).peekable();
            let mut blocked = j.obligations.blocked.range(range).peekable();
            let mut entries = Vec::new();
            let mut releases = Vec::new();
            let mut last = None;
            let mut next = None;
            while let Some(id) = [
                slots.peek().map(|s| s.0),
                reductions.peek().map(|r| r.0),
                retained.peek().map(|r| r.0),
                blocked.peek().map(|b| b.0),
            ]
            .into_iter()
            .flatten()
            .min()
            {
                if entries.len() == limit {
                    next = last;
                    break;
                }
                let reduction = reductions.next_if(|r| r.0 == id).map(|r| r.1);
                if let Some(r) = reduction {
                    releases.push(&r.release);
                }
                let value = slots
                    .next_if(|s| s.0 == id)
                    .map(|s| &s.1.resolution)
                    .or_else(|| reduction.map(|r| &r.resolution))
                    .or_else(|| retained.next_if(|r| r.0 == id).map(|r| &r.1.resolution))
                    .or_else(|| blocked.next_if(|b| b.0 == id).map(|b| b.1))
                    .ok_or(Error::Recovery)?;
                entries.push(json!({"key":id,"value":value}));
                last = Some(id);
            }
            Ok(json!({"entries":entries,"releases":releases,"next":next}))
        })
    }

    /// Retire only the recorded provisional instance. Lost answers replay the
    /// registry receipt even after a successor has confirmed it.
    pub fn release_instance(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        request: &InstanceRelease,
        clock: impl FnOnce() -> u64,
    ) -> Result<InstanceRelease, Error> {
        self.transition_release(g, plan, request, ReleaseState::RegistryReleased, clock)
    }
    /// Confirm the registry receipt against durable release state. A receipt
    /// supplied before the registry commit cannot unlock the stage.
    pub fn confirm_instance_release(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        receipt: &InstanceRelease,
        clock: impl FnOnce() -> u64,
    ) -> Result<InstanceRelease, Error> {
        self.transition_release(g, plan, receipt, ReleaseState::Confirmed, clock)
    }
    fn transition_release(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        input: &InstanceRelease,
        target: ReleaseState,
        clock: impl FnOnce() -> u64,
    ) -> Result<InstanceRelease, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Resume, plan.operation(), None, None)?;
            let w = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?.checked(g, plan)?;
            let stored =
                &w.journal.reductions.get(&input.dispatch).ok_or(Error::AckMismatch)?.release;
            let expected = if target == ReleaseState::Confirmed {
                ReleaseState::RegistryReleased
            } else {
                ReleaseState::Pending
            };
            let mut result = stored.clone();
            result.state = expected;
            if &result != input {
                return Err(Error::AckMismatch);
            }
            if stored.state == expected {
                edit(s, g)?
                    .journal
                    .reductions
                    .get_mut(&input.dispatch)
                    .ok_or(Error::Recovery)?
                    .release
                    .state = target;
                s.writer_changed = true;
            } else if stored.state == ReleaseState::Pending {
                return Err(Error::Incomplete);
            }
            result.state = target;
            Ok(result)
        })
    }
}
