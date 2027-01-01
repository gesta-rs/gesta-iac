use super::{Error, Grant, Refusal, Registry, Value, hash};
use crate::registry::local::Objects;
use crate::{
    capacity::{Base, Open, Phase, Receipt, Release, Step},
    identity::{
        CapacityId, EvidenceId, InstanceId, OperationId, ResourceId, StageBinding, StageId,
    },
    ownership::{CopyDisposition, Owner, RemovalPolicy},
    registry::{State, capacity::Ledger, stage::Pending},
    reservation::{Row, Status},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Completed {
    capacity: CapacityId,
    receipt: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    obligations_root: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    obligations: super::super::obligations::Rows,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RetainedCopy {
    pub(super) disposition: CopyDisposition,
    pub(super) version: String,
}

// Current state outlives the operation slot. Receipts keep no journal or page pins.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::registry::capacity) struct Published {
    pub(super) base: Base,
    pub(super) head: Value,
    pub(super) objects: Objects,
    pub(super) retention: super::retention::Retention,
    declarations: BTreeMap<ResourceId, Row>,
    owners: BTreeMap<ResourceId, Owner>,
    #[serde(default)]
    retired: BTreeSet<ResourceId>,
    completed: BTreeMap<OperationId, Completed>,
}

impl Registry {
    /// Resolve a provider's context from the exact journaled declaration, not its
    /// display name. A reservation from another operation cannot supply the context.
    pub fn dispatch_declaration(
        &self,
        g: &Grant,
        plan: &crate::capacity::FrozenPlan,
        id: crate::identity::DispatchId,
        clock: impl FnOnce() -> u64,
    ) -> Result<Row, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            g.authorize(crate::registry::Action::Observe, plan.operation(), None, None)?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            let work = book.checked(g, plan)?;
            let step = plan.dispatch(id).ok_or(Error::OutsideScope)?;
            if work.journal.slots.get(&id).is_none_or(|slot| slot.entry.resource != step.resource) {
                return Err(Error::OutsideScope);
            }
            let row = if step.action() == "create" {
                s.pending
                    .get(&g.stage)
                    .filter(|p| p.operation() == plan.operation())
                    .and_then(|p| p.by_resource(step.resource))
            } else {
                book.published
                    .get(&g.stage)
                    .filter(|p| p.base == work.base)
                    .and_then(|p| p.declarations.get(&step.resource))
            };
            row.cloned().ok_or(Error::ReservationMismatch)
        })
    }

    fn clean_publication<'a>(
        s: &'a State,
        binding: &StageBinding,
    ) -> Result<(Base, Option<&'a Published>), Error> {
        let base = Self::sample(s, binding)?;
        let stage = binding.stage();
        let book = s.ledger.as_ref();
        if s.pending.contains_key(&stage)
            || book.is_some_and(|b| b.operations.contains_key(&stage))
            || base.dirty.root.is_some()
        {
            return Err(Error::Recovery);
        }
        let published = book.and_then(|b| b.published.get(&stage));
        Ok((base, published))
    }

    /// Read a retained copy's disposition and original sealed evidence from a clean stage.
    pub fn retained_copy(
        &self,
        binding: &StageBinding,
        id: EvidenceId,
    ) -> Result<Option<(CopyDisposition, Vec<u8>)>, Error> {
        self.read(|s| {
            let (_, Some(p)) = Self::clean_publication(s, binding)? else { return Ok(None) };
            let Some(copy) = p.retention.copies.get(&id) else { return Ok(None) };
            Ok(Some((copy.disposition, p.objects.checked(&copy.version)?)))
        })
    }

    /// Read the current graph for replanning, including observed copies from a partial
    /// publication. This does not make them available to consumers. A local preview writes neither
    /// pins nor leases. Provider code runs only after releasing the read lock.
    pub fn deployment_snapshot(
        &self,
        binding: &crate::StageBinding,
        key: &crate::record::RecordKey<'_>,
    ) -> Result<crate::registered::Snapshot, Error> {
        self.read(|s| {
            let stage = binding.stage();
            if !key.bound_to(binding.stack(), stage) {
                return Err(Error::StaleBinding);
            }
            let (base, published) = Self::clean_publication(s, binding)?;
            let meta = s.discover(Some(binding.store()))?;
            let pin = planning_pin(binding, meta.membership_generation, &base)?;
            let Some(p) = published else {
                return Ok(crate::registered::Snapshot {
                    pin,
                    index: crate::reservation::DeclarationIndex::new(stage),
                    records: BTreeMap::new(),
                    owners: BTreeMap::new(),
                });
            };
            snapshot(pin, key, &p.head, &p.declarations, p.owners.clone(), |id| p.object(id))
        })
    }
}

fn planning_pin(
    binding: &StageBinding,
    membership_generation: u64,
    base: &Base,
) -> Result<crate::reservation::Pin, Error> {
    let mut head = [0; 32];
    if !crate::record::transport::valid_hash(&base.head) {
        return Err(Error::Recovery);
    }
    for (pair, out) in base.head.as_bytes().chunks_exact(2).zip(&mut head) {
        *out = u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| Error::Recovery)?, 16)
            .map_err(|_| Error::Recovery)?;
    }
    Ok(crate::reservation::Pin {
        binding: binding.clone(),
        membership_generation,
        head,
        ownership_epoch: base.ownership_epoch,
    })
}

fn snapshot(
    pin: crate::reservation::Pin,
    key: &crate::record::RecordKey<'_>,
    head: &Value,
    declarations: &BTreeMap<ResourceId, Row>,
    owners: BTreeMap<ResourceId, Owner>,
    read: impl Fn(&str) -> Result<Vec<u8>, crate::dispatch::Error>,
) -> Result<crate::registered::Snapshot, Error> {
    use crate::{dispatch, record::Slot, reservation::DeclarationIndex};
    let root = head.pointer("/roots/resources").ok_or(Error::Recovery)?;
    let mut records = BTreeMap::new();
    let mut after = None;
    loop {
        let mut count = 0;
        let more = dispatch::visit_range(root, after, &read, |id, entry, has_next| {
            let row = declarations.get(&id).ok_or(dispatch::Error::InvalidIndex)?;
            let bytes = super::recovery::frame(entry, &read)?;
            let record = key.open(&bytes, &Slot::new("resource", row.resource(), None)?)?;
            if records.insert(id, record).is_some() {
                return Err(dispatch::Error::InvalidIndex);
            }
            count += 1;
            after = Some(id);
            Ok(!has_next || count < 256)
        })?;
        if !more {
            break;
        }
        if count == 0 {
            return Err(Error::Recovery);
        }
    }
    if records.len() != declarations.len() {
        return Err(Error::Recovery);
    }
    let index = DeclarationIndex::restore(pin.binding.stage(), declarations.values().cloned(), [])
        .map_err(|_| Error::Recovery)?;
    Ok(crate::registered::Snapshot { pin, index, records, owners })
}

impl crate::registered::Snapshot {
    /// Load a planning snapshot from a registry sample and its pinned stage projection.
    /// The map must contain exactly the published declarations and their matching
    /// registry owners. The resource index authenticates each sealed frame before planning.
    /// The writer must still compare the pin again before reservation.
    pub fn from_pinned(
        binding: &StageBinding,
        membership_generation: u64,
        pin: &crate::registry::ReadPin,
        head: &Value,
        rows: impl IntoIterator<Item = (Row, Owner)>,
        key: &crate::record::RecordKey<'_>,
        read: impl Fn(&str) -> Result<Vec<u8>, crate::dispatch::Error>,
    ) -> Result<Self, Error> {
        if pin.stage != binding.stage() || !key.bound_to(binding.stack(), pin.stage) {
            return Err(Error::StaleBinding);
        }
        if pin.dirty.root.is_some()
            || !pin.gate_sequence.is_multiple_of(2)
            || pin.head != hash(head)?
            || head.get("stage").and_then(Value::as_str).and_then(|x| x.parse().ok())
                != Some(pin.stage)
            || super::counter(head, "revision")? != pin.revision
            || super::counter(head, "ownership_epoch")? != pin.ownership_epoch
            || head.pointer("/roots/availability") != Some(&serde_json::json!(pin.availability))
        {
            return Err(Error::Recovery);
        }
        let mut declarations = BTreeMap::new();
        let mut owners = BTreeMap::new();
        let mut instances = BTreeSet::new();
        for (row, owner) in rows {
            let id = row.resource();
            if row.status() != Status::Published
                || row.stage() != pin.stage
                || owner.stage() != pin.stage
                || owner.resource() != id
                || owner.token() != &row.key().segment.token
                || owner.instances().first().map(|c| c.id) != row.instance()
                || owner.instances().iter().any(|copy| !instances.insert(copy.id))
                || declarations.insert(id, row).is_some()
            {
                return Err(Error::Recovery);
            }
            owners.insert(id, owner);
        }
        let base = pin.base();
        let scope = planning_pin(binding, membership_generation, &base)?;
        snapshot(scope, key, head, &declarations, owners, read)
    }
}

impl Published {
    // A registration already determines every byte of revision zero. Only a reader
    // pin needs to materialize it in the ledger before the first deployment.
    pub(super) fn initial(stage: StageId) -> Result<Self, Error> {
        let head = serde_json::json!({
            "stage": stage, "deployment": 0, "revision": 0, "ownership_epoch": 0,
            "roots": {"resources": null, "ownership": null, "evidence": null, "availability": null}
        });
        Ok(Self {
            base: Base {
                head: hash(&head)?,
                gate_sequence: 0,
                ownership_epoch: 0,
                dirty: crate::capacity::Dirty { generation: 0, root: None },
            },
            head,
            objects: Objects::default(),
            retention: Default::default(),
            declarations: BTreeMap::new(),
            owners: BTreeMap::new(),
            retired: BTreeSet::new(),
            completed: BTreeMap::new(),
        })
    }

    fn valid_origin(&self, stage: StageId) -> Result<bool, Error> {
        if !self.completed.is_empty() {
            return Ok(self.head.get("revision").and_then(Value::as_u64).is_some_and(|n| n > 0));
        }
        Ok(self.base == Self::initial(stage)?.base
            && self.declarations.is_empty()
            && self.owners.is_empty()
            && self.retired.is_empty()
            && self.objects.keys().next().is_none())
    }
}

impl Ledger {
    pub(in crate::registry::capacity::journal) fn completed_obligations(
        &self,
        stage: StageId,
        operation: OperationId,
    ) -> Option<(Option<&str>, &super::super::obligations::Rows)> {
        if let Some(w) = self.operations.get(&stage).filter(|w| w.open.operation == operation) {
            self.terminal(stage)?;
            let checkpoint = &w.journal.prepared.as_ref()?.checkpoint;
            return Some((
                checkpoint.get("obligations_root")?.as_str(),
                &w.journal.obligations.rows,
            ));
        }
        let completed = self.published.get(&stage)?.completed.get(&operation)?;
        Some((completed.obligations_root.as_deref(), &completed.obligations))
    }
    pub(in crate::registry) fn files(&self, stage: StageId) -> impl Iterator<Item = &Objects> {
        let journal = self.operations.get(&stage).map(|w| &w.journal);
        [
            self.published.get(&stage).map(|p| &p.objects),
            journal.map(|j| &j.inventory.files),
            journal.and_then(|j| j.prepared.as_ref()).map(|p| &p.pins),
        ]
        .into_iter()
        .flatten()
    }
    pub(in crate::registry) fn object_sets(&self) -> impl Iterator<Item = (StageId, &Objects)> {
        self.published
            .keys()
            .chain(self.operations.keys().filter(|s| !self.published.contains_key(s)))
            .flat_map(|&stage| self.files(stage).map(move |objects| (stage, objects)))
    }
    pub(in crate::registry) fn attach_files(&mut self, dir: &std::path::Path) -> Result<(), Error> {
        for (&stage, p) in &mut self.published {
            p.objects.attach(dir, stage);
        }
        for (&stage, w) in &mut self.operations {
            w.journal.inventory.attach(dir, stage)?;
            if let Some(p) = &mut w.journal.prepared {
                p.pins.attach(dir, stage);
            }
        }
        Ok(())
    }
    pub(in crate::registry) fn terminal(&self, stage: StageId) -> Option<Value> {
        let p = self.operations.get(&stage)?.journal.prepared.as_ref()?;
        if let Some(swap) = &p.swap {
            return Some(swap.receipt.clone());
        }
        self.publications.get(&stage)?.0.terminal()
    }

    pub(in crate::registry) fn retired_resource(&self, id: ResourceId) -> bool {
        self.published.values().any(|p| p.retired.contains(&id))
    }

    pub(in crate::registry) fn published_owner(&self, id: ResourceId) -> Option<&Owner> {
        self.published.values().find_map(|p| p.owners.get(&id))
    }
    pub(in crate::registry) fn published_declarations(
        &self,
        stage: StageId,
    ) -> impl Iterator<Item = &Row> {
        self.published.get(&stage).into_iter().flat_map(|p| p.declarations.values())
    }
    pub(in crate::registry::capacity) fn published_instance(&self, id: InstanceId) -> bool {
        self.published.values().any(|p| {
            p.owners.values().any(|o| o.instances().iter().any(|copy| copy.id == id))
                || p.retention.copies.values().any(|copy| {
                    matches!(copy.disposition, CopyDisposition::Retained { instance, .. } if instance == id)
                })
        })
    }
    pub(in crate::registry::capacity) fn validate_published(
        &self,
        s: &State,
        ids: &mut BTreeSet<CapacityId>,
    ) -> Result<(), Error> {
        let mut resources = BTreeSet::new();
        let mut copies = BTreeSet::new();
        for (&stage, p) in &self.published {
            if !s.stages.contains_key(&stage)
                || !p.valid_origin(stage)?
                || hash(&p.head)? != p.base.head
                || self.operations.get(&stage).is_some_and(|w| w.base != p.base)
            {
                return Err(Error::Recovery);
            }
            for (op, c) in &p.completed {
                if !ids.insert(c.capacity)
                    || super::super::obligations::rows_root(&c.obligations)
                        .map_err(|_| Error::Recovery)?
                        != c.obligations_root
                    || c.receipt
                        .get("operation")
                        .and_then(Value::as_str)
                        .and_then(|v| v.parse().ok())
                        != Some(*op)
                    || c.receipt.get("stage").and_then(Value::as_str).and_then(|v| v.parse().ok())
                        != Some(stage)
                {
                    return Err(Error::Recovery);
                }
            }
            if p.retired.iter().any(|&id| !resources.insert(id) || self.claims.0.get(id).is_some())
            {
                return Err(Error::Recovery);
            }
            for (&id, copy) in &p.retention.copies {
                let CopyDisposition::Retained {
                    stage: origin,
                    resource,
                    operation,
                    instance,
                    evidence,
                    safeguard,
                } = copy.disposition
                else {
                    return Err(Error::Recovery);
                };
                if origin != stage
                    || evidence != id
                    || safeguard.protect
                    || safeguard.removal != RemovalPolicy::Retain
                    || !p.completed.contains_key(&operation)
                    || !(p.owners.contains_key(&resource) || p.retired.contains(&resource))
                    || !copies.insert(instance)
                {
                    return Err(Error::Recovery);
                }
            }
            for (&id, owner) in &p.owners {
                if owner.stage() != stage
                    || owner.resource() != id
                    || !resources.insert(id)
                    || self.claims.0.get(id).is_some()
                    || owner.instances().iter().any(|copy| !copies.insert(copy.id))
                {
                    return Err(Error::Recovery);
                }
            }
            for (&id, row) in &p.declarations {
                if row.stage() != stage
                    || row.resource() != id
                    || row.status() != Status::Published
                    || p.owners.get(&id).is_none_or(|owner| {
                        owner.instances().first().map(|copy| copy.id) != row.instance()
                    })
                {
                    return Err(Error::Recovery);
                }
            }
            p.retention.validate(p, stage)?;
        }
        Ok(())
    }
    pub(in crate::registry::capacity) fn check_history(
        &self,
        stage: StageId,
        open: &Open,
        base: &Base,
    ) -> Result<(), Error> {
        if let Some(p) = self.published.get(&stage) {
            if p.completed.contains_key(&open.operation) {
                return Err(Refusal::Released.into());
            }
            if p.base != *base {
                return Err(Refusal::StalePlan.into());
            }
        }
        if self
            .published
            .values()
            .any(|p| p.completed.values().any(|c| c.capacity == open.requested_capacity))
        {
            return Err(Error::IdCollision);
        }
        Ok(())
    }
    pub(in crate::registry::capacity) fn replay_release(
        &self,
        g: &Grant,
        operation: OperationId,
        id: CapacityId,
        step: &Step<'_>,
    ) -> Option<Result<Receipt, Error>> {
        let stage = g.stage;
        let completed = self.published.get(&stage)?.completed.get(&operation)?;
        if g.mode != crate::registry::Mode::Active {
            return Some(Err(Error::RecoveryOnly));
        }
        if completed.capacity != id {
            return Some(Err(Error::ReservationMismatch));
        }
        let release = |phase| Release { id, stage, operation, phase };
        Some(match step {
            Step::BeginRelease => Ok(Receipt::Release(release(Phase::Releasing))),
            Step::ReleaseIndex => Ok(Receipt::Release(release(Phase::IndexReleased))),
            Step::FinishRelease(ack) if *ack == release(Phase::IndexReleased) => {
                Ok(Receipt::Release(release(Phase::Released)))
            }
            Step::FinishRelease(_) => Err(Refusal::AckMismatch.into()),
            _ => Err(Refusal::Released.into()),
        })
    }

    pub(in crate::registry::capacity) fn complete(
        &mut self,
        stage: StageId,
        receipt: Value,
        pending: &mut BTreeMap<StageId, Pending>,
    ) -> Result<(), Error> {
        let w = self.operations.get(&stage).ok_or(Error::Recovery)?;
        let p = w.journal.prepared.as_ref().ok_or(Error::Recovery)?;
        let publication = self.publications.get(&stage);
        let base = match &p.swap {
            Some(swap) => swap.published.clone(),
            None => publication
                .and_then(|a| a.0.open_base(p.published_dirty.as_ref()?))
                .ok_or(Error::Incomplete)?,
        };
        let changes = publication.and_then(|a| a.0.visible_changes());
        let operation = w.open.operation;
        let capacity = w.open.requested_capacity;
        let mut retained = 0;
        if let Some(rows) = changes {
            for resource in rows.keys() {
                if let Some(action @ CopyDisposition::Retained { evidence, .. }) =
                    publication.and_then(|a| a.0.disposition(*resource))
                {
                    if p.retained.get(evidence).is_none_or(|copy| &copy.disposition != action) {
                        return Err(Error::Recovery);
                    }
                    retained += 1;
                }
            }
        }
        if retained != p.retained.len() {
            return Err(Error::Recovery);
        }
        let added = super::retention::Additions::plan(self.published.get(&stage), p)?;
        let journal = self.operations.remove(&stage).ok_or(Error::Recovery)?.journal;
        let mut p = journal.prepared.ok_or(Error::Recovery)?;
        let prior = self.published.remove(&stage);
        let (mut objects, mut declarations, mut owners, mut completed, mut retention, mut retired) =
            prior
                .map(|mut p| {
                    p.retention.retire(p.base.head, p.head);
                    (p.objects, p.declarations, p.owners, p.completed, p.retention, p.retired)
                })
                .unwrap_or_default();
        retention.accept(p.readers);
        retention.copies.extend(p.retained);
        added.install(&mut retention, &mut objects, p.pins);
        objects.discard(journal.inventory.files);
        owners.append(&mut p.prior_owners);
        if let Some(rows) = changes {
            for (&id, owner) in rows {
                if let Some(owner) = owner {
                    owners.insert(id, owner.clone());
                } else {
                    owners.remove(&id);
                    declarations.remove(&id);
                    retired.insert(id);
                }
            }
        }
        if let Some(keys) = pending.remove(&stage) {
            for row in keys.rows() {
                self.claims.0.consume(row.resource());
                if journal.obligations.rows.contains_key(&row.resource()) {
                    retired.insert(row.resource());
                } else {
                    declarations.insert(row.resource(), row.clone());
                }
            }
        }
        for (id, row) in &mut declarations {
            if let Some(owner) = owners.get(id) {
                row.install(owner.instances().first().map(|copy| copy.id));
            }
        }
        let obligations_root =
            p.checkpoint.get("obligations_root").and_then(Value::as_str).map(str::to_owned);
        completed.insert(
            operation,
            Completed {
                capacity,
                receipt,
                obligations_root,
                obligations: journal.obligations.rows,
            },
        );
        self.published.insert(
            stage,
            Published {
                base,
                head: p.head,
                objects,
                declarations,
                owners,
                completed,
                retention,
                retired,
            },
        );
        self.decisions.remove(&stage);
        self.publications.remove(&stage);
        Ok(())
    }
}

impl Registry {
    pub(crate) fn checkpoint_accepted(
        &self,
        g: &Grant,
        operation: OperationId,
        capacity: CapacityId,
        clock: impl FnOnce() -> u64,
    ) -> Result<bool, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            g.authorize(crate::registry::Action::Observe, operation, None, None)?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            if let Some(receipt) =
                book.published.get(&g.stage).and_then(|p| p.completed.get(&operation))
            {
                return if receipt.capacity == capacity {
                    Ok(true)
                } else {
                    Err(Error::RequestConflict)
                };
            }
            let Some(work) = book.operations.get(&g.stage) else { return Ok(false) };
            work.check(g, operation, capacity)?;
            Ok(work.journal.prepared())
        })
    }

    /// Finish an accepted checkpoint, promote a recovering writer and release both
    /// charges. Replay after release returns the terminal receipt without applying again.
    /// The returned grant still holds the writer lease.
    pub fn finish_deployment(
        &self,
        g: &Grant,
        operation: OperationId,
        clock: impl Fn() -> u64,
    ) -> Result<(Grant, Value), Error> {
        let terminal = match self.completed_operation(g, operation, &clock)? {
            Some(value) => value,
            None => self.publish_prepared(g, operation, &clock)?,
        };
        let active = if g.mode == crate::registry::Mode::RecoveryOnly {
            let next = self.promote(g, &terminal, &clock)?;
            self.activate(&next, &clock)?
        } else {
            g.clone()
        };
        let capacity = self.read(|s| {
            s.check_writer(&active, clock())?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            if let Some(w) = book.operations.get(&g.stage).filter(|w| w.open.operation == operation)
            {
                return Ok(Some(w.open.requested_capacity));
            }
            if !book.published.get(&g.stage).is_some_and(|p| p.completed.contains_key(&operation)) {
                return Err(Error::Recovery);
            }
            Ok(None)
        })?;
        if let Some(id) = capacity {
            let release = |step| self.capacity_step(&active, operation, id, step, &clock);
            release(Step::BeginRelease)?;
            let Receipt::Release(ack) = release(Step::ReleaseIndex)? else {
                return Err(Error::Recovery);
            };
            release(Step::FinishRelease(ack))?;
        }
        Ok((active, terminal))
    }

    /// Read the terminal receipt during cleanup or after the stage has opened a
    /// later operation. Neither a decision nor an open gate is a terminal receipt.
    pub fn completed_operation(
        &self,
        g: &Grant,
        operation: OperationId,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<Value>, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            g.authorize(crate::registry::Action::Observe, operation, None, None)?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            if book.operation(g.stage) == Some(operation) {
                return Ok(book.terminal(g.stage));
            }
            Ok(book
                .published
                .get(&g.stage)
                .and_then(|p| p.completed.get(&operation))
                .map(|c| c.receipt.clone()))
        })
    }
}
