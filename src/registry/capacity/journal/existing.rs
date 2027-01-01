use super::{
    Denied, Error, Grant, Ledger, Mode, Refusal, Registry, State, Stored, Work,
    replacement::{self, Binding},
    version,
};
use crate::{
    Action, Cx, Diff, Generation, Owner, Preflight, Removal, Resource, ResourceState, STATE_FORMAT,
    Status,
    dispatch::{
        self, Existing, ExistingProvider, ExistingResult as Outcome, JournalEntry, JournalReader,
        Recovery, RecoveryRequest, Resolution, encode_attrs, field,
    },
    identity::ResourceId,
    record::{JournalIndex, MAX_FRAME, Map, Slot, Value, transport},
    resource::Adopt,
};

mod reduction;

impl Ledger {
    pub(in crate::registry) fn bound_existing(&self, id: ResourceId) -> bool {
        self.operations
            .values()
            .any(|w| (!w.closing() || w.journal.prepared()) && w.journal.existing.contains_key(&id))
    }
}

fn checked<'a>(s: &'a State, g: &Grant, c: &Existing<'_>) -> Result<&'a Work, Error> {
    if c.binding.stage() != g.stage
        || s.resolve(g.store, c.binding.address())?.as_ref() != Some(c.binding)
    {
        return Err(Error::StaleBinding);
    }
    let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
    let w = book.checked(g, c.plan)?;
    let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
    if w.journal.obligations.blocked.contains_key(&c.dispatch) {
        return Err(Denied::Blocked.into());
    }
    if !matches!(
        step.action(),
        "update"
            | "delete"
            | "cleanup"
            | "retain"
            | "replace_create_first"
            | "replace_delete_first"
            | "create_replacement"
    ) {
        return Err(Denied::DispatchConflict.into());
    }
    if book.claims.0.get(step.resource).is_some()
        || s.pending.values().any(|p| p.by_resource(step.resource).is_some())
    {
        return Err(Error::Reserved);
    }
    Ok(w)
}
fn bound<'a>(s: &'a State, g: &Grant, c: &Existing<'_>) -> Result<&'a Work, Error> {
    let w = checked(s, g, c)?;
    let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
    if step.action() == "retain" || w.journal.retained.contains_key(&c.dispatch) {
        return Err(Denied::DispatchConflict.into());
    }
    if w.journal
        .existing
        .get(&step.resource)
        .is_none_or(|b| !b.includes(c.dispatch) || b.evidence != c.prior.evidence_id)
    {
        return Err(Denied::StaleOwner.into());
    }
    Ok(w)
}
fn edit<'a>(s: &'a mut State, g: &Grant) -> Result<&'a mut Work, Error> {
    s.ledger.as_mut().and_then(|b| b.operations.get_mut(&g.stage)).ok_or(Error::Recovery)
}

fn verified_binding(
    s: &State,
    w: &Work,
    c: &Existing<'_>,
    retaining: bool,
) -> Result<Binding, Error> {
    let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
    if !matches!(step.action(), "update" | "delete" | "cleanup" | "retain") {
        return Err(Denied::DispatchConflict.into());
    }
    let intent = c.plan.open_intent(c.binding, c.key, c.dispatch, c.intent)?;
    let p = intent.payload().map_err(Denied::from)?;
    let (_, resource) = c.prior.verify(c.key, &w.base, p)?;
    let binding = Binding::new(c.dispatch, &resource, c.prior.evidence_id)?;
    if step.action() == "retain" {
        if !binding.can_retain(step.instance) {
            return Err(Denied::Blocked.into());
        }
        if retaining {
            for dep in field(p, "dependencies")?.array().map_err(Denied::from)? {
                let id = dep.text().map_err(Denied::from)?.parse().map_err(|_| Denied::Blocked)?;
                if !w.journal.complete(id) {
                    return Err(Denied::Blocked.into());
                }
            }
        }
        let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
        if let Some(owner) = book.published_owner(step.resource) {
            let generation = field(p, "owner_generation")?.uint().map_err(Denied::from)?;
            if owner.match_claim(c.plan.stage(), generation, step.instance).is_err()
                || owner.token().as_str() != field(p, "type")?.text().map_err(Denied::from)?
                || !owner
                    .instances()
                    .iter()
                    .any(|copy| copy.id == step.instance && copy.evidence == binding.evidence)
            {
                return Err(Denied::StaleOwner.into());
            }
        }
    }
    Ok(binding)
}

fn decode<T: serde::de::DeserializeOwned>(copy: &Map, key: &str) -> Result<T, Denied> {
    serde_json::from_slice(field(copy, key)?.bytes()?).map_err(|_| Denied::InvalidProps)
}
fn policy(value: &Value) -> Result<Removal, Denied> {
    let p = value.map()?;
    if field(p, "protect")? == &Value::Bool(true) {
        return Ok(Removal::Protect);
    }
    match field(p, "removal")?.text()? {
        "destroy" => Ok(Removal::Destroy),
        "retain" => Ok(Removal::Retain),
        _ => Err(Denied::InvalidProps),
    }
}
// Expose every predecessor generation to the provider's existing refusal hook.
fn preflight_row(resource: &Map) -> Result<ResourceState, Denied> {
    let current = field(resource, "current")?.map()?;
    let old = field(resource, "old")?
        .array()?
        .iter()
        .map(|v| {
            let copy = v.map()?;
            Ok(Generation {
                instance_id: field(copy, "instance")?.text()?.into(),
                props: decode(copy, "props")?,
                attrs: Some(decode(copy, "attrs")?),
                upstream: Vec::new(),
                retained: policy(field(copy, "safeguard")?)? == Removal::Retain,
            })
        })
        .collect::<Result<Vec<_>, Denied>>()?;
    let upstream = field(resource, "upstream")?
        .array()?
        .iter()
        .map(|v| v.text().map(str::to_owned))
        .collect::<crate::record::Result<Vec<_>>>()?;
    Ok(ResourceState {
        format: STATE_FORMAT,
        fqn: field(resource, "name")?.text()?.into(),
        resource_type: field(resource, "type")?.text()?.into(),
        instance_id: field(current, "instance")?.text()?.into(),
        status: if old.is_empty() { Status::Created } else { Status::Replaced },
        props: decode(current, "props")?,
        attrs: Some(decode(current, "attrs")?),
        prior: None,
        old,
        upstream,
        delete_first: false,
        removal: policy(field(resource, "policy")?)?,
    })
}

impl Registry {
    /// Pin a published copy to one approved dispatch. This reserves no new identity.
    /// The proof must connect the predecessor's resource, owner and evidence indexes.
    pub fn bind_existing(
        &self,
        g: &Grant,
        c: &Existing<'_>,
        clock: impl FnOnce() -> u64,
    ) -> Result<(), Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            let w = checked(s, g, c)?;
            let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
            let binding = verified_binding(s, w, c, false)?;
            Self::install_binding(s, g, step.resource, binding)
        })
    }

    /// Record a sealed retention approval against a dirty, bound copy. There is
    /// no provider attempt or journal entry. A successor may replay the receipt.
    pub fn retain_copy(
        &self,
        g: &Grant,
        c: &Existing<'_>,
        clock: impl FnOnce() -> u64,
    ) -> Result<(), Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            let w = checked(s, g, c)?;
            let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
            if step.action() != "retain" {
                return Err(Denied::DispatchConflict.into());
            }
            let j = &w.journal;
            let binding = verified_binding(s, w, c, true)?;
            if j.existing.get(&step.resource) != Some(&binding) {
                return Err(Denied::StaleOwner.into());
            }
            let generation = j.dirty.as_ref().ok_or(Denied::MissingDirty)?.generation;
            j.covers(step.resource, generation)?;
            if j.slots.contains_key(&c.dispatch)
                || j.reductions.contains_key(&c.dispatch)
                || j.obligations.rows.contains_key(&step.resource)
            {
                return Err(Denied::DispatchConflict.into());
            }
            if let Some(row) = j.retained.get(&c.dispatch) {
                return if row.resolution.intent == step.version
                    && row.resolution.instance == step.instance
                {
                    Ok(())
                } else {
                    Err(Denied::DispatchConflict.into())
                };
            }
            if g.mode != Mode::Active {
                return Err(Error::RecoveryOnly);
            }
            if j.prepared() {
                return Err(Error::Reserved);
            }
            // The sealed approval uses unpadded base64 and no provider allowance.
            let encoded = (c.intent.len() as u64 * 4).div_ceil(3);
            if encoded > w.remaining_limits(c.dispatch, step.resource, 0, 0, 0)?.2 {
                return Err(Denied::Capacity.into());
            }
            let retained = super::Retained {
                intent: transport::encode(c.intent).map_err(Denied::from)?,
                resolution: Resolution {
                    mode: "approved".into(),
                    action: "retain".into(),
                    instance: step.instance,
                    intent: step.version.clone(),
                },
            };
            edit(s, g)?.journal.retained.insert(c.dispatch, retained);
            s.writer_changed = true;
            Ok(())
        })
    }

    /// Reserve the successor instance and both calls' maximum charges before changing
    /// the old copy. Supply the separate creation approval only for delete-first.
    pub fn reserve_replacement(
        &self,
        g: &Grant,
        first: &Existing<'_>,
        successor: Option<&Existing<'_>>,
        clock: impl FnOnce() -> u64,
    ) -> Result<(), Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            let w = checked(s, g, first)?;
            let step = first.plan.dispatch(first.dispatch).ok_or(Denied::MissingObject)?;
            if !matches!(step.action(), "replace_create_first" | "replace_delete_first") {
                return Err(Denied::DispatchConflict.into());
            }
            let intent =
                first.plan.open_intent(first.binding, first.key, first.dispatch, first.intent)?;
            let p = intent.payload().map_err(Denied::from)?;
            let (_, resource) = first.prior.verify(first.key, &w.base, p)?;
            let mut binding = Binding::new(first.dispatch, &resource, first.prior.evidence_id)?;
            binding.reserve(w, first, p, successor)?;
            Self::install_binding(s, g, step.resource, binding)
        })
    }

    fn install_binding(
        s: &mut State,
        g: &Grant,
        id: ResourceId,
        binding: Binding,
    ) -> Result<(), Error> {
        let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
        if let Some(current) =
            book.operations.get(&g.stage).and_then(|w| w.journal.existing.get(&id))
        {
            if book
                .operations
                .get(&g.stage)
                .is_some_and(|w| w.journal.reductions.contains_key(&binding.first))
            {
                return Err(Denied::DispatchConflict.into());
            }
            return if current == &binding { Ok(()) } else { Err(Denied::DispatchConflict.into()) };
        }
        if g.mode != Mode::Active {
            return Err(Error::RecoveryOnly);
        }
        if book.bound_existing(id) {
            return Err(Error::Reserved);
        }
        book.check_instances(g.stage, id, &binding)?;
        edit(s, g)?.journal.existing.insert(id, binding);
        s.writer_changed = true;
        Ok(())
    }

    /// Install one authenticated pending update, delete, replacement or cleanup. Exact replay
    /// returns its original version and never grants permission to call the provider.
    /// After a confirmed reduction, only an update of the prior instance is valid.
    pub fn record_existing(
        &self,
        g: &Grant,
        c: &Existing<'_>,
        pending: &[u8],
        dirty_generation: u64,
        clock: impl FnOnce() -> u64,
    ) -> Result<JournalEntry, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            let w = bound(s, g, c)?;
            let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
            w.journal.covers(step.resource, dirty_generation)?;
            let reduction = w.journal.reductions.get(&c.dispatch);
            let intent = c.plan.open_intent(c.binding, c.key, c.dispatch, c.intent)?;
            let p = intent.payload().map_err(Denied::from)?;
            let (predecessor, _) = c.prior.verify(c.key, &w.base, p)?;
            if pending.len() > MAX_FRAME {
                return Err(Denied::TooLarge.into());
            }
            let entry = JournalEntry {
                stage: g.stage,
                operation: c.plan.operation(),
                resource: step.resource,
                dispatch: c.dispatch,
                predecessor,
                outcome: "pending".into(),
                length: pending.len() as u64,
                version: version(pending),
            };
            let reader = JournalReader {
                plan: c.plan,
                binding: c.binding,
                key: c.key,
                predecessor,
                reservation: w.reservation()?,
            };
            replacement::open(&reader, &entry, c, pending, &w.journal)?;
            if let Some(current) = w.journal.slots.get(&c.dispatch) {
                return if current.entry == entry {
                    Ok(entry)
                } else {
                    Err(Denied::StaleJournal.into())
                };
            }
            if g.mode != Mode::Active && step.action() != "create_replacement" {
                return Err(Error::RecoveryOnly);
            }
            let limits = field(p, "provider_bounds")?.map().map_err(Denied::from)?;
            let outcome_limit = field(limits, "outcome_bytes")?.uint().map_err(Denied::from)?;
            let locator_limit = field(limits, "locator_bytes")?.uint().map_err(Denied::from)?;
            let frame = transport::encode(pending).map_err(Denied::from)?;
            let encoded = if reduction.is_none() {
                Some(transport::encode(c.intent).map_err(Denied::from)?)
            } else {
                None
            };
            let intent = encoded
                .as_ref()
                .or_else(|| reduction.and_then(|r| r.intent.as_ref()))
                .ok_or(Error::Recovery)?;
            w.check_limits(
                c.dispatch,
                step.resource,
                outcome_limit,
                locator_limit,
                pending.len(),
                intent.len() + frame.len(),
            )?;
            let resolution = match reduction {
                Some(r) => r.resolution.clone(),
                None => Resolution {
                    mode: "approved".into(),
                    action: step.action().into(),
                    instance: step.instance,
                    intent: step.version.clone(),
                },
            };
            let journal = &mut edit(s, g)?.journal;
            let intent = encoded
                .or_else(|| journal.reductions.get_mut(&c.dispatch)?.intent.take())
                .ok_or(Error::Recovery)?;
            let stored = Stored {
                entry: entry.clone(),
                resolution,
                intent,
                frame,
                outcome_limit,
                locator_limit,
                admitted_by: None,
                attempt: 0,
                not_applied_final: false,
            };
            if step.action() == "create_replacement" {
                let hold = journal
                    .existing
                    .get_mut(&step.resource)
                    .and_then(|b| b.replacement.as_mut())
                    .ok_or(Error::Recovery)?;
                if hold.successor_intent.as_ref() != Some(&stored.intent) {
                    return Err(Denied::IntentMismatch.into());
                }
                hold.successor_intent = None;
            }
            journal.slots.insert(c.dispatch, stored);
            s.writer_changed = true;
            Ok(entry)
        })
    }

    /// Check a fresh observation and re-diff before admitting one mutation of a
    /// published copy. A lost response must go through [`Self::recover_existing`].
    pub async fn execute_existing<R: Resource>(
        &self,
        g: &Grant,
        c: &Existing<'_>,
        provider: &impl ExistingProvider<R>,
        proposed: &Map,
        dirty_generation: u64,
        clock: impl Fn() -> u64,
    ) -> Result<Outcome, Error> {
        self.drive_existing(g, c, provider, Some((proposed, dirty_generation)), clock).await
    }

    /// Resolve an admitted operation by its original lookup, including under a
    /// successor grant. This path never sends an update or deletion.
    pub async fn recover_existing<R: Resource>(
        &self,
        g: &Grant,
        c: &Existing<'_>,
        provider: &impl ExistingProvider<R>,
        clock: impl Fn() -> u64,
    ) -> Result<Outcome, Error> {
        self.drive_existing(g, c, provider, None, clock).await
    }

    async fn drive_existing<R: Resource>(
        &self,
        g: &Grant,
        c: &Existing<'_>,
        provider: &impl ExistingProvider<R>,
        start: Option<(&Map, u64)>,
        clock: impl Fn() -> u64,
    ) -> Result<Outcome, Error> {
        let (entry, attempt, admitted, negative, reservation) = self.read(|s| {
            s.check_writer(g, clock())?;
            let w = bound(s, g, c)?;
            let slot = w.journal.slots.get(&c.dispatch).ok_or(Denied::MissingObject)?;
            w.journal.check_slot(c.plan, slot)?;
            Ok((
                slot.entry.clone(),
                slot.attempt,
                slot.admitted_by.is_some(),
                slot.not_applied_final,
                w.reservation()?,
            ))
        })?;
        let entry = &entry;
        let reader = JournalReader {
            plan: c.plan,
            binding: c.binding,
            key: c.key,
            predecessor: entry.predecessor,
            reservation,
        };
        let (base, limit, journal, reduced) = self.read(|s| {
            s.check_writer(g, clock())?;
            let w = bound(s, g, c)?;
            let slot = w.journal.slots.get(&c.dispatch).ok_or(Denied::MissingObject)?;
            if slot.entry != *entry || slot.attempt != attempt || slot.not_applied_final != negative
            {
                return Err(Denied::StaleJournal.into());
            }
            if let Some((_, generation)) = start {
                w.journal.covers(entry.resource, generation)?;
                w.journal.check_start(g, c.plan, c.dispatch, slot)?;
            }
            Ok((
                w.base.clone(),
                slot.outcome_limit.min(MAX_FRAME as u64) as usize,
                replacement::open(
                    &reader,
                    entry,
                    c,
                    &transport::decode(&slot.frame).map_err(Denied::from)?,
                    &w.journal,
                )?,
                w.journal.reductions.contains_key(&c.dispatch),
            ))
        })?;
        let p = journal.approval().payload().map_err(Denied::from)?;
        let (revision, resource) = c.prior.verify(c.key, &base, p)?;
        if revision != entry.predecessor
            || field(p, "type")?.text().map_err(Denied::from)? != R::TYPE
        {
            return Err(Denied::IntentMismatch.into());
        }
        let target = journal.correlation()?;
        if target.scope != provider.scope() {
            return Err(Denied::ScopeChanged.into());
        }
        if admitted == start.is_some() {
            return Err(Denied::DispatchConflict.into());
        }
        match entry.outcome.as_str() {
            "observed" => return Ok(Outcome::Observed),
            "deleted" => return Ok(Outcome::Deleted),
            "deleted_prior" => return Ok(Outcome::DeletedPrior),
            "failed" => return Ok(Outcome::Failed),
            _ => {}
        }
        if negative {
            return Ok(Outcome::NotAppliedFinal);
        }
        let clock = &clock;
        if start.is_none() {
            self.check_writer(g, clock)?;
        }
        let authorize = start.map(|(proposed, generation)| {
            (proposed, reduced, async move {
                self.update(false, |s| {
                    s.check_writer(g, clock())?;
                    let journal = &bound(s, g, c)?.journal;
                    journal.covers(entry.resource, generation)?;
                    let slot = journal.slots.get(&c.dispatch).ok_or(Denied::MissingObject)?;
                    if slot.entry != *entry {
                        return Err(Denied::DispatchConflict.into());
                    }
                    journal.check_start(g, c.plan, c.dispatch, slot)?;
                    let slot = edit(s, g)?
                        .journal
                        .slots
                        .get_mut(&c.dispatch)
                        .ok_or(Denied::MissingObject)?;
                    slot.admitted_by = Some(g.writer_generation);
                    slot.attempt = 1;
                    s.writer_changed = true;
                    Ok(())
                })
            })
        });
        let (frame, negative) =
            journal.call_existing::<R>(provider, g, &resource, limit, authorize).await?;
        self.finish_existing(g, c, &journal, frame, negative, clock)
    }
}

impl dispatch::VerifiedJournal<'_> {
    pub(crate) async fn call_existing<R: Resource>(
        &self,
        provider: &impl ExistingProvider<R>,
        g: &Grant,
        resource: &crate::record::Record,
        limit: usize,
        start: Option<(&Map, bool, impl Future<Output = Result<(), Error>>)>,
    ) -> Result<(Option<Vec<u8>>, bool), Error> {
        let journal = self;
        let entry = self.entry();
        let target = self.correlation()?;
        let p = self.approval().payload().map_err(Denied::from)?;
        if field(p, "type")?.text().map_err(Denied::from)? != R::TYPE {
            return Err(Denied::IntentMismatch.into());
        }
        if target.scope != provider.scope() {
            return Err(Denied::ScopeChanged.into());
        }
        let prior = field(p, "prior")?.map().map_err(Denied::from)?;
        let old: R = decode(prior, "props")?;
        let attrs: R::Attrs = decode(prior, "attrs")?;
        let creating = matches!(target.action, "replace_create_first" | "create_replacement");
        let desired: Option<R> = if !matches!(target.action, "delete" | "cleanup") {
            Some(decode(field(p, "proposal")?.map().map_err(Denied::from)?, "props")?)
        } else {
            None
        };
        let request = RecoveryRequest {
            stage: g.stage,
            operation: entry.operation,
            resource: entry.resource,
            dispatch: entry.dispatch,
            attempt: 1,
            intent: target.intent,
            action: target.action,
            instance: target.instance,
            scope: target.scope,
            lookup: target.lookup,
            props: if target.action == "replace_delete_first" {
                &old
            } else {
                desired.as_ref().unwrap_or(&old)
            },
            prior: Some(&attrs),
        };
        let address = self.binding().address();
        let resource = resource.payload().map_err(Denied::from)?;
        let cx = Cx {
            address: address.clone(),
            resource: Some(entry.resource),
            fqn: field(resource, "name")?.text().map_err(Denied::from)?.into(),
            instance_id: target.instance.to_string(),
            fresh: false,
            adopt: Adopt::No,
        };
        let evidence = request.correlation();
        let result = if let Some((proposed, reduced, authorize)) = start {
            g.authorize(
                crate::registry::Action::DispatchNext,
                entry.operation,
                Some(entry.dispatch),
                Some(target.dispatch),
            )?;
            let mode = if reduced {
                dispatch::ResolutionMode::Reduced
            } else {
                dispatch::ResolutionMode::Approved
            };
            if dispatch::check_intent(journal.approval(), proposed)? != mode {
                return Err(Denied::PlanCeiling.into());
            }
            let row = preflight_row(resource)?;
            let operation = match target.action {
                "update" => Action::Update,
                "delete" => Action::Delete,
                "cleanup" => Action::Cleanup { delete: 1, forget: 0 },
                "replace_delete_first" | "create_replacement" => {
                    Action::Replace { delete_first: true }
                }
                "replace_create_first" => Action::Replace { delete_first: false },
                _ => return Err(Denied::DispatchConflict.into()),
            };
            if provider
                .preflight(&Preflight {
                    operation,
                    desired: desired.as_ref(),
                    row: Some(&row),
                    resolved: true,
                    listed: None,
                })
                .is_some()
            {
                return Err(Denied::Preflight.into());
            }
            if let Some(news) = &desired {
                let expected = match target.action {
                    "update" => Diff::Update,
                    "replace_create_first" => Diff::Replace { delete_first: false },
                    _ => Diff::Replace { delete_first: true },
                };
                if provider.diff(news, &old, Some(&attrs)) != expected
                    || provider.refuse(news, &old, Some(&attrs)).is_some()
                {
                    return Err(Denied::PlanCeiling.into());
                }
                if provider.details(news, Some(&old), Some(&attrs)).iter().any(|d| d.destroys) {
                    return Err(Denied::DestructiveDetail.into());
                }
            }
            if target.action != "create_replacement" {
                let observed = if target.action == "replace_create_first" {
                    let instance = field(prior, "instance")?.text().map_err(Denied::from)?;
                    let prior_cx = Cx { instance_id: instance.into(), ..cx.clone() };
                    let old_request = RecoveryRequest {
                        instance: instance.parse().map_err(|_| Denied::IntentMismatch)?,
                        lookup: field(prior, "lookup")?.bytes().map_err(Denied::from)?,
                        props: &old,
                        ..request
                    };
                    provider.observe_copy(&prior_cx, &old_request).await
                } else {
                    provider.observe_copy(&cx, &request).await
                };
                let (owner, physical) = observed.map_err(|_| Denied::Preflight)?;
                let preflight = field(p, "preflight")?.map().map_err(Denied::from)?;
                if owner != Owner::Ours {
                    return Err(Denied::ForeignOwner.into());
                }
                if physical != field(preflight, "physical_id")?.text().map_err(Denied::from)? {
                    return Err(Denied::StaleOwner.into());
                }
            }
            if creating && !provider.absent(&cx, &request).await.map_err(|_| Denied::Preflight)? {
                return Err(Denied::ForeignOwner.into());
            }
            if provider.scope() != target.scope {
                return Err(Denied::ScopeChanged.into());
            }
            authorize.await?;
            if provider.scope() != target.scope {
                return Err(Denied::ScopeChanged.into());
            }
            if creating {
                provider.create(&cx, &request).await.map(Recovery::Applied)
            } else if target.action == "update" {
                provider.update_copy(&cx, &request).await.map(Recovery::Applied)
            } else {
                provider.delete_copy(&cx, &request).await.map(|()| Recovery::Deleted)
            }
        } else {
            provider.recover(&cx, request).await
        };
        if provider.scope() != target.scope {
            return Err(Denied::ScopeChanged.into());
        }
        let proof = match result {
            Ok(Recovery::Applied(v)) => {
                encode_attrs(&v, limit).map_or(Recovery::Inconclusive, Recovery::Applied)
            }
            Ok(Recovery::Deleted) => Recovery::Deleted,
            Ok(Recovery::NotAppliedFinal) => Recovery::NotAppliedFinal,
            Ok(Recovery::RefusedFinal) => Recovery::RefusedFinal,
            Ok(Recovery::Inconclusive) | Err(_) => Recovery::Inconclusive,
        };
        let negative = matches!(proof, Recovery::NotAppliedFinal);
        Ok((journal.settle(&evidence, proof)?, negative))
    }
}

impl Registry {
    fn finish_existing(
        &self,
        g: &Grant,
        c: &Existing<'_>,
        journal: &dispatch::VerifiedJournal<'_>,
        frame: Option<Vec<u8>>,
        negative: bool,
        clock: impl Fn() -> u64,
    ) -> Result<Outcome, Error> {
        let entry = journal.entry();
        let next = frame
            .map(|frame| -> Result<_, Denied> {
                let index = JournalIndex::new(
                    g.stage,
                    entry.operation,
                    entry.resource,
                    c.dispatch,
                    entry.predecessor,
                );
                let record =
                    c.key.open(&frame, &Slot::new("journal", entry.resource, Some(&index))?)?;
                let outcome = journal.check_settlement(record.payload()?)?;
                Ok((
                    JournalEntry {
                        outcome,
                        length: frame.len() as u64,
                        version: version(&frame),
                        ..entry.clone()
                    },
                    transport::encode(&frame)?,
                ))
            })
            .transpose()?;
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            let w = bound(s, g, c)?;
            let stored = w.journal.slots.get(&c.dispatch).ok_or(Denied::MissingObject)?;
            if stored.entry != *entry || stored.attempt != 1 || stored.not_applied_final {
                return Err(Denied::StaleJournal.into());
            }
            if let Some((new, encoded)) = &next {
                w.check_limits(
                    c.dispatch,
                    entry.resource,
                    stored.outcome_limit,
                    stored.locator_limit,
                    new.length as usize,
                    encoded.len() + stored.intent.len(),
                )?;
            }
            let slot =
                edit(s, g)?.journal.slots.get_mut(&c.dispatch).ok_or(Denied::MissingObject)?;
            let changed = next.is_some() || negative;
            if let Some((new, encoded)) = next {
                slot.entry = new;
                slot.frame = encoded;
                if slot.entry.outcome == "failed" {
                    slot.resolution.mode = "refused".into();
                }
            }
            slot.not_applied_final = negative;
            let outcome = match slot.entry.outcome.as_str() {
                "observed" => Outcome::Observed,
                "deleted" => Outcome::Deleted,
                "deleted_prior" => Outcome::DeletedPrior,
                "failed" => Outcome::Failed,
                "unknown" if negative => Outcome::NotAppliedFinal,
                "unknown" => Outcome::Unknown,
                _ => return Err(Denied::InvalidTransition.into()),
            };
            s.writer_changed = changed;
            Ok(outcome)
        })
    }
}
