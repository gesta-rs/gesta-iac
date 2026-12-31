use super::{Deployment, Error, Json, Map, Record, Writer};
use crate::{
    dispatch::{
        CheckpointProof, CopyObservation, InventoryBuilder, InventoryPlan, JournalReader,
        ObservedCandidate, ResourceIndexPlan, VerifiedJournal,
        candidate::{Index, digest},
        evidence_index, field, ordered_root, ownership_index, proof_path,
    },
    identity::{DispatchId, EvidenceId, ResourceId},
    ownership::{CopyEvidence, Owner, OwnerFields, OwnerKind},
    record::{RecordKey, Slot, Value, transport},
    registry::verification::Role,
    reservation::BoundDeclaration,
};
use serde_json::json;
use std::collections::BTreeMap;
type Pages = BTreeMap<String, Vec<u8>>;
mod upload;
pub use upload::Upload;
fn text(id: impl ToString) -> Value {
    Value::Text(id.to_string())
}
struct Observation<'a> {
    evidence: &'a [u8],
    physical: String,
    id: EvidenceId,
}
fn existing<'a>(
    batch: &'a super::Batch<'_>,
    key: &RecordKey<'_>,
    id: ResourceId,
    copy: &CopyEvidence,
) -> Result<Observation<'a>, Error> {
    let (_, evidence) = batch.basis.frames(id, copy.evidence).ok_or(Error::Inventory)?;
    let record = key.open(evidence, &Slot::new("evidence", id, None)?)?;
    let physical = field(record.payload()?, "physical_id")?.text()?.to_owned();
    Ok(Observation { evidence, physical, id: copy.evidence })
}
struct Survivor<'a> {
    before: Option<&'a Owner>,
    owner: Owner,
    resource: std::borrow::Cow<'a, [u8]>,
    physical: String,
    evidence: std::borrow::Cow<'a, [u8]>,
    evidence_id: EvidenceId,
    dispatch: DispatchId,
    journal: Option<Index<DispatchId>>,
    deletion: Option<DispatchId>,
    old: Vec<Observation<'a>>,
    cleanup: Option<(&'a [u8], EvidenceId)>,
}
impl<'a> Survivor<'a> {
    fn cleanup(
        batch: &'a super::Batch<'_>,
        key: &RecordKey<'_>,
        dispatch: DispatchId,
        approval: &Record,
        entry: Option<&crate::dispatch::JournalEntry>,
    ) -> Result<Self, Error> {
        let plan = batch.approvals.plan();
        let id = plan.dispatch(dispatch).ok_or(Error::Inventory)?.resource;
        let before = batch.owners.get(&id).ok_or(Error::Inventory)?;
        let target = batch.evidence(dispatch).ok_or(Error::Inventory)?;
        let (current, old) = before.instances().split_first().ok_or(Error::Inventory)?;
        let position =
            old.iter().position(|copy| copy.evidence == target).ok_or(Error::Inventory)?;
        let (frame, _) = batch.basis.frames(id, target).ok_or(Error::Inventory)?;
        let slot = Slot::new("resource", id, None)?;
        let prior = key.open(frame, &slot)?;
        let mut payload = prior.payload()?.clone();
        let Some(Value::Array(copies)) = payload.get_mut("old") else {
            return Err(Error::Inventory);
        };
        if copies.get(position) != Some(field(approval.payload()?, "prior")?) {
            return Err(Error::Stale);
        }
        copies.remove(position);
        let resource = key.seal(&prior.with_payload(payload)?, &slot)?;
        let owner = Owner::try_from(OwnerFields {
            stage: plan.stage(),
            resource: id,
            operation: plan.operation(),
            owner_generation: before.generation(),
            kind: before.kind(),
            token: before.token().clone(),
            instances: before
                .instances()
                .iter()
                .filter(|p| p.evidence != target)
                .cloned()
                .collect(),
        })
        .map_err(|_| Error::Inventory)?;
        let observation = existing(batch, key, id, current)?;
        let old = old
            .iter()
            .filter(|p| p.evidence != target)
            .map(|p| existing(batch, key, id, p))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            owner,
            before: Some(before),
            resource: resource.into(),
            physical: observation.physical,
            evidence: std::borrow::Cow::Borrowed(observation.evidence),
            evidence_id: current.evidence,
            dispatch,
            journal: entry.map(|entry| Index::build([(dispatch, entry)], None)).transpose()?,
            deletion: None,
            old,
            cleanup: Some((frame, target)),
        })
    }

    fn seal(
        batch: &'a super::Batch<'_>,
        key: &RecordKey<'_>,
        journal: &VerifiedJournal<'_>,
        deleted: Option<&crate::dispatch::JournalEntry>,
        row: &BoundDeclaration<'_>,
        physical: String,
    ) -> Result<Self, Error> {
        let entry = journal.entry();
        let approval = journal.approval().payload()?;
        let payload = journal.payload()?;
        let copy = field(payload, "observed")?;
        let segment = row.declaration.path.segments().last().ok_or(Error::Inventory)?;
        if entry.resource != row.resource
            || entry.outcome != "observed"
            || segment.token.as_str() != field(payload, "type")?.text()?
        {
            return Err(Error::Inventory);
        }
        let action = field(payload, "action")?.text()?;
        let before = batch.owners.get(&row.resource);
        let instance =
            field(copy.map()?, "instance")?.text()?.parse().map_err(|_| Error::Inventory)?;
        if (action == "create_replacement") != deleted.is_some()
            || (instance != row.instance)
                != matches!(action, "create_replacement" | "replace_create_first")
        {
            return Err(Error::Inventory);
        }
        let (owner, evidence_id, prior) = match (action, before) {
            ("create", None) | ("create_replacement" | "replace_create_first", Some(_)) => {
                let evidence_id =
                    EvidenceId::candidate().map_err(|_| super::reservation::Error::Allocation)?;
                let mut instances = vec![CopyEvidence { id: instance, evidence: evidence_id }];
                if let Some(prior) = before {
                    instances.extend(
                        prior.instances().iter().skip(usize::from(deleted.is_some())).cloned(),
                    );
                }
                let owner = Owner::try_from(OwnerFields {
                    stage: entry.stage,
                    resource: entry.resource,
                    operation: entry.operation,
                    owner_generation: before.map_or(1, Owner::generation),
                    kind: OwnerKind::Provider,
                    token: segment.token.clone(),
                    instances,
                })
                .map_err(|_| Error::Inventory)?;
                (owner, evidence_id, None)
            }
            ("update", Some(old)) => {
                let current = old.instances().first().ok_or(Error::Inventory)?;
                if current.id != row.instance {
                    return Err(Error::Stale);
                }
                let frames =
                    batch.basis.frames(row.resource, current.evidence).ok_or(Error::Inventory)?;
                (old.clone(), current.evidence, Some(frames))
            }
            _ => return Err(Error::Inventory),
        };
        let slot = Slot::new("resource", row.resource, None)?;
        let mut copies = Vec::new();
        let mut previous = None;
        if let Some(prior) = before {
            let current = prior.instances().first().ok_or(Error::Inventory)?;
            let (bytes, _) =
                batch.basis.frames(row.resource, current.evidence).ok_or(Error::Inventory)?;
            let record = key.open(bytes, &slot)?;
            if action == "replace_create_first" {
                copies.push(field(record.payload()?, "current")?.clone());
            }
            copies.extend_from_slice(field(record.payload()?, "old")?.array()?);
            previous = Some(record);
        }
        let old = owner
            .instances()
            .iter()
            .skip(1)
            .map(|p| existing(batch, key, row.resource, p))
            .collect::<Result<Vec<_>, _>>()?;
        let resource = Map::from([
            ("id".into(), text(row.resource)),
            ("parent".into(), row.parent.map_or(Value::Null, text)),
            ("kind".into(), text("provider")),
            (
                "namespace".into(),
                text(segment.token.as_str().split('.').next().ok_or(Error::Inventory)?),
            ),
            ("type".into(), text(segment.token.as_str())),
            ("name".into(), text(segment.name.as_str())),
            ("policy".into(), field(approval, "policy")?.clone()),
            ("upstream".into(), Value::Array(row.upstream.iter().map(text).collect())),
            ("current".into(), copy.clone()),
            ("old".into(), Value::Array(copies)),
        ]);
        let resource = match previous {
            Some(old) => old.with_payload(resource)?,
            None => Record::new("resource", resource, Map::new(), true)?,
        };
        let resource = key.seal(&resource, &slot)?;
        let evidence = if let Some((_, prior_evidence)) = prior {
            std::borrow::Cow::Borrowed(prior_evidence)
        } else {
            let evidence = Map::from([
                ("stage".into(), text(entry.stage)),
                ("resource".into(), text(row.resource)),
                ("evidence".into(), text(evidence_id)),
                ("type".into(), text(segment.token.as_str())),
                ("scope".into(), field(approval, "scope")?.clone()),
                ("lookup".into(), field(copy.map()?, "lookup")?.clone()),
                ("instance".into(), text(instance)),
                ("physical_id".into(), text(&physical)),
                ("owner".into(), text("ours")),
                ("owner_generation".into(), Value::Uint(owner.generation())),
            ]);
            std::borrow::Cow::Owned(key.seal(
                &Record::new("evidence", evidence, Map::new(), true)?,
                &Slot::new("evidence", row.resource, None)?,
            )?)
        };
        Ok(Self {
            before,
            owner,
            physical,
            resource: resource.into(),
            evidence,
            evidence_id,
            dispatch: entry.dispatch,
            deletion: deleted.map(|d| d.dispatch),
            old,
            cleanup: None,
            journal: Some(if let Some(d) = deleted {
                let mut rows = [(entry.dispatch, entry), (d.dispatch, d)];
                rows.sort_unstable_by_key(|r| r.0);
                Index::build(rows, None)?
            } else {
                Index::build([(entry.dispatch, entry)], None)?
            }),
        })
    }
}

/// A frozen publication proposal. Keep it until the stage accepts `stage`: rebuilding
/// changes nonces and therefore the manifest. After acceptance the store can finish alone.
pub struct Checkpoint<'a> {
    reader: JournalReader<'a>,
    predecessor: &'a [u8],
    inventory: InventoryPlan,
    manifest: Vec<u8>,
    head: Vec<u8>,
    checkpoint: Vec<u8>,
    survivors: BTreeMap<ResourceId, Survivor<'a>>,
    policies: &'a BTreeMap<ResourceId, (u64, Vec<u8>)>,
    deleted: Vec<Owner>,
    resources: Json,
    ownership: Json,
    journal: Option<Index<ResourceId>>,
    evidence: Json,
    all_evidence: Json,
    delta: Option<Index<ResourceId>>,
    pages: Pages,
    affected: Option<BTreeMap<String, String>>,
}
impl Checkpoint<'_> {
    /// New resource versions and changed index pages committed by the manifest.
    /// Reused subtrees and predecessor proofs are not publication writes.
    pub fn inventory(&self) -> &InventoryPlan {
        &self.inventory
    }
    pub fn manifest(&self) -> &[u8] {
        &self.manifest
    }
    /// Stage inventory tail first. Prepare rechecks every owner, including journal and
    /// evidence proofs, then persists the verification cursor before returning it.
    pub fn stage(&self, w: &Writer<'_>) -> Result<Json, Error> {
        for page in &self.inventory.pages {
            w.registry.stage_inventory(w.grant, self.reader.plan, page, w.clock)?;
        }
        let mut paths = Vec::with_capacity(self.survivors.len());
        let mut covered = std::collections::BTreeSet::new();
        let prior = transport::parse(self.predecessor)?;
        for (&id, copy) in &self.survivors {
            let mut pages = Vec::new();
            proof_path(&self.resources, id, &self.pages, &mut pages)?;
            proof_path(&self.ownership, id, &self.pages, &mut pages)?;
            if copy.before != Some(&copy.owner) {
                self.delta.as_ref().ok_or(Error::Inventory)?.path(id, &mut pages)?;
            }
            if let Some(journal) = &copy.journal {
                self.journal.as_ref().ok_or(Error::Inventory)?.path(id, &mut pages)?;
                journal.path(copy.dispatch, &mut pages)?;
                if let Some(id) = copy.deletion {
                    journal.path(id, &mut pages)?;
                }
            }
            let satisfied = copy.cleanup.is_none() && copy.journal.is_none();
            let roots = prior.get("roots").ok_or(Error::Inventory)?;
            let old_resources = roots.get("resources").ok_or(Error::Inventory)?;
            let old_ownership = roots.get("ownership").ok_or(Error::Inventory)?;
            let old_evidence = roots.get("evidence").ok_or(Error::Inventory)?;
            if copy.cleanup.is_some() || (satisfied && *old_resources != self.resources) {
                proof_path(old_resources, id, &self.pages, &mut pages)?;
            }
            if satisfied && *old_ownership != self.ownership {
                proof_path(old_ownership, id, &self.pages, &mut pages)?;
            }
            let mut observations = Vec::with_capacity(1 + copy.old.len());
            for (eid, bytes, physical) in
                std::iter::once((copy.evidence_id, copy.evidence.as_ref(), copy.physical.as_str()))
                    .chain(copy.old.iter().map(|o| (o.id, o.evidence, o.physical.as_str())))
            {
                proof_path(&self.evidence, eid, &self.pages, &mut pages)?;
                if self.all_evidence != self.evidence {
                    proof_path(&self.all_evidence, eid, &self.pages, &mut pages)?;
                }
                if satisfied && *old_evidence != self.all_evidence {
                    proof_path(old_evidence, eid, &self.pages, &mut pages)?;
                }
                observations.push(CopyObservation { evidence: bytes, physical_id: physical });
            }
            covered.extend(pages.iter().map(|p| p.as_ptr()));
            paths.push((copy, pages, observations));
        }
        let extra = self
            .pages
            .values()
            .filter(|v| !covered.contains(&v.as_ptr()))
            .map(Vec::as_slice)
            .collect::<Vec<_>>();
        let candidates: Vec<_> = paths
            .iter()
            .map(|(copy, pages, observations)| ObservedCandidate {
                before: copy.before,
                after: &copy.owner,
                proof: CheckpointProof {
                    checkpoint: &self.checkpoint,
                    head: &self.head,
                    pages,
                    resource: &copy.resource,
                    observations,
                    cleanup_prior: copy.cleanup.map(|(frame, _)| (self.predecessor, frame)),
                },
            })
            .collect();
        let mut deletion_pages = Vec::new();
        let deleted = if self.deleted.is_empty() {
            None
        } else {
            let delta = self.delta.as_ref().ok_or(Error::Inventory)?;
            for owner in &self.deleted {
                delta.path(owner.resource(), &mut deletion_pages)?;
            }
            Some(crate::dispatch::DeletionProof {
                before: &self.deleted,
                checkpoint: &self.checkpoint,
                head: &self.head,
                pages: &deletion_pages,
            })
        };
        Ok(w.registry.prepare_registered(
            w.grant,
            &self.reader,
            (self.predecessor, &self.manifest),
            (&self.checkpoint, &self.head, &extra),
            (&candidates, deleted, self.policies),
            w.clock,
        )?)
    }
}

type ReadPage<'a> = dyn Fn(&str) -> Result<Vec<u8>, crate::dispatch::Error> + 'a;

/// One fenced recovery sample. Obtain the roots and obligations from the
/// operation header, the frames at that journal root, and pages at the predecessor.
pub struct RemoteCheckpoint<'a> {
    pub grant: &'a crate::registry::Grant,
    pub key: &'a RecordKey<'a>,
    pub roots: crate::dispatch::Roots,
    pub obligations: Option<crate::dispatch::ObligationUpdate>,
    pub journals: BTreeMap<DispatchId, crate::dispatch::Snapshot>,
    pub read: &'a ReadPage<'a>,
}

enum Source<'a> {
    Local(&'a Writer<'a>),
    Remote { journals: BTreeMap<DispatchId, crate::dispatch::Snapshot>, read: &'a ReadPage<'a> },
}

impl Deployment<'_> {
    /// Re-observe settled copies and build a success checkpoint at the pinned head.
    /// An update reuses the existing ownership and physical evidence.
    pub async fn checkpoint<'a>(&'a self, w: &'a Writer<'_>) -> Result<Checkpoint<'a>, Error> {
        let plan = self.batch.approvals.plan();
        let roots = w.registry.dispatch_roots(w.grant, plan, w.clock)?;
        let obligations = roots
            .obligations_root
            .as_ref()
            .map(|_| w.registry.outstanding(w.grant, plan, w.clock))
            .transpose()?;
        self.assemble(w.grant, w.key, roots, obligations, Source::Local(w)).await
    }

    /// Authenticate every result, re-observe the physical copies and construct
    /// the same candidate as a local writer. The store still fences publication.
    pub async fn checkpoint_remote<'a>(
        &'a self,
        input: RemoteCheckpoint<'a>,
    ) -> Result<Checkpoint<'a>, Error> {
        let RemoteCheckpoint { grant, key, roots, obligations, journals, read } = input;
        let binding = &self.batch.pin.binding;
        if binding.stage() != grant.stage
            || binding.store() != grant.store
            || binding.generation() != grant.binding_generation
            || self.batch.pin.membership_generation != grant.membership_generation
            || !key.bound_to(binding.stack(), binding.stage())
        {
            return Err(Error::Stale);
        }
        grant.authorize(crate::registry::Action::Observe, self.opening().operation, None, None)?;
        self.assemble(grant, key, roots, obligations, Source::Remote { journals, read }).await
    }

    async fn assemble<'a>(
        &'a self,
        g: &crate::registry::Grant,
        key: &'a RecordKey<'a>,
        roots: crate::dispatch::Roots,
        obligations: Option<crate::dispatch::ObligationUpdate>,
        mut source: Source<'a>,
    ) -> Result<Checkpoint<'a>, Error> {
        let binding = &self.batch.pin.binding;
        let plan = self.batch.approvals.plan();
        let predecessor = self.batch.basis.head();
        let base = transport::parse(predecessor)?;
        let revision = transport::counter(base.get("revision").ok_or(Error::Inventory)?)?;
        let deployment = transport::counter(base.get("deployment").ok_or(Error::Inventory)?)?;
        let epoch = self.batch.base.ownership_epoch;
        let reader = JournalReader {
            binding,
            key,
            plan,
            predecessor: revision,
            reservation: self.reservation(),
        };
        let mut outstanding = BTreeMap::new();
        let partial = roots.obligations_root.is_some();
        if partial != obligations.is_some() {
            return Err(Error::Stale);
        }
        if let Some(update) = obligations {
            if update.operation != plan.operation()
                || ordered_root(update.entries.iter().map(|row| (row.key, row.value)))?
                    != roots.obligations_root
                || update.expected_root != roots.obligations_root
                || update.expected_journal != roots.journal_root
            {
                return Err(Error::Stale);
            }
            for row in update.entries {
                if row.value.reason == crate::dispatch::ObligationReason::Unknown {
                    return Err(crate::dispatch::Error::Blocked.into());
                }
                outstanding.insert(row.key, row.value);
            }
        }
        let mut entries = Vec::new();
        let graph = reader.open_present(
            &mut entries,
            roots.journal_root.as_deref(),
            |id| {
                plan.dispatch(id).is_some_and(|step| {
                    outstanding.get(&step.resource).is_some_and(|o| o.dispatch.is_none())
                })
            },
            |id| {
                self.no_call(id)
                    && plan
                        .dispatch(id)
                        .is_some_and(|step| !outstanding.contains_key(&step.resource))
            },
            |id| self.reductions.get(&id) == Some(&crate::dispatch::ResolutionMode::Reduced),
            |id| match &mut source {
                Source::Local(w) => w.registry.read_dispatch(g, plan, id, w.clock),
                Source::Remote { journals, .. } => journals
                    .remove(&id)
                    .ok_or(crate::registry::Error::Dispatch(crate::dispatch::Error::MissingObject)),
            },
        )?;
        let bound: BTreeMap<_, _> = self.batch.bound.entries().map(|d| (d.resource, d)).collect();
        let mut survivors = BTreeMap::new();
        let mut removals = BTreeMap::new();
        let mut inner = BTreeMap::new();
        let mut changes = BTreeMap::new();
        let mut generations = BTreeMap::new();
        let mut replacements = BTreeMap::new();
        let mut retired = Vec::new();
        for dispatch in plan.dispatch_ids() {
            let step = plan.dispatch(dispatch).ok_or(Error::Inventory)?;
            let id = step.resource;
            if self.reductions.get(&dispatch) == Some(&crate::dispatch::ResolutionMode::Satisfied) {
                let before = self.batch.owners.get(&id).ok_or(Error::Inventory)?;
                let [current] = before.instances() else { return Err(Error::Inventory) };
                let observation = existing(&self.batch, key, id, current)?;
                let (frame, _) =
                    self.batch.basis.frames(id, current.evidence).ok_or(Error::Inventory)?;
                survivors.insert(
                    id,
                    Survivor {
                        before: Some(before),
                        owner: before.clone(),
                        resource: frame.into(),
                        physical: observation.physical,
                        evidence: observation.evidence.into(),
                        evidence_id: current.evidence,
                        dispatch,
                        journal: None,
                        deletion: None,
                        old: Vec::new(),
                        cleanup: None,
                    },
                );
                continue;
            }
            if step.action() != "retain" || outstanding.contains_key(&id) {
                continue;
            }
            let owner = self.batch.owners.get(&id).ok_or(Error::Inventory)?;
            let target = self.batch.evidence(dispatch).ok_or(Error::Inventory)?;
            if let [current] = owner.instances()
                && current.evidence == target
            {
                let disposition =
                    crate::ownership::CopyDisposition::retained(owner, plan.operation(), current);
                changes.insert(id, json!({"before":owner,"after":null,"disposition":disposition}));
                generations.insert(id, owner.generation());
                retired.push(target);
                removals.insert(id, owner.clone());
            } else {
                let intent = self.batch.approvals.intent(dispatch).ok_or(Error::Inventory)?;
                let approval = plan.open_intent(binding, key, dispatch, intent)?;
                survivors
                    .insert(id, Survivor::cleanup(&self.batch, key, dispatch, &approval, None)?);
            }
        }
        for &dispatch in graph.order() {
            let journal = graph.get(dispatch).ok_or(Error::Inventory)?;
            let id = journal.entry().resource;
            if journal.entry().outcome == "failed" {
                if outstanding.get(&id).and_then(|o| o.dispatch) != Some(dispatch) {
                    return Err(crate::dispatch::Error::Blocked.into());
                }
                inner.insert(
                    id,
                    ordered_root([(dispatch, journal.entry())])?.ok_or(Error::Inventory)?,
                );
                continue;
            }
            if field(journal.payload()?, "action")?.text()? == "cleanup" {
                if journal.entry().outcome != "deleted"
                    || survivors
                        .insert(
                            id,
                            Survivor::cleanup(
                                &self.batch,
                                key,
                                dispatch,
                                journal.approval(),
                                Some(journal.entry()),
                            )?,
                        )
                        .is_some()
                {
                    return Err(Error::Inventory);
                }
                continue;
            }
            if journal.entry().outcome == "deleted_prior" {
                if replacements.insert(id, journal.entry()).is_some() {
                    return Err(Error::Inventory);
                }
                continue;
            }
            if journal.entry().outcome == "deleted"
                && field(journal.payload()?, "action")?.text()? == "delete"
            {
                let owner = self.batch.owners.get(&id).ok_or(Error::Inventory)?;
                let [copy] = owner.instances() else { return Err(Error::Inventory) };
                let disposition =
                    crate::ownership::CopyDisposition::Deleted { dispatch, instance: copy.id };
                changes.insert(id, json!({"before":owner,"after":null,"disposition":disposition}));
                inner.insert(
                    id,
                    ordered_root([(dispatch, journal.entry())])?.ok_or(Error::Inventory)?,
                );
                generations.insert(id, owner.generation());
                retired.push(copy.evidence);
                removals.insert(id, owner.clone());
                continue;
            }
            let row = bound.get(&id).ok_or(Error::Inventory)?;
            let physical = match &source {
                Source::Local(w) => {
                    w.observe(binding, self.batch.providers, plan, dispatch).await?
                }
                Source::Remote { .. } => {
                    let name = row
                        .declaration
                        .path
                        .segments()
                        .last()
                        .ok_or(Error::Inventory)?
                        .name
                        .as_str();
                    super::observe::probe(
                        binding,
                        self.batch.providers,
                        journal.entry(),
                        journal.approval().payload()?,
                        journal.payload()?,
                        name,
                        (journal.correlation()?.intent, 1),
                    )
                    .await?
                }
            };
            if survivors
                .insert(
                    id,
                    Survivor::seal(
                        &self.batch,
                        key,
                        journal,
                        replacements.remove(&id),
                        row,
                        physical,
                    )?,
                )
                .is_some()
            {
                return Err(Error::Inventory);
            }
        }
        if !replacements.is_empty() {
            return Err(Error::Inventory);
        }
        let mut inventory = InventoryBuilder::default();
        for (&id, c) in &survivors {
            if c.before != Some(&c.owner) {
                let disposition = if let Some((_, target)) = c.cleanup {
                    let copy = c
                        .before
                        .and_then(|o| o.instances().iter().find(|p| p.evidence == target))
                        .ok_or(Error::Inventory)?;
                    retired.push(target);
                    Some(if c.journal.is_none() {
                        crate::ownership::CopyDisposition::retained(
                            c.before.ok_or(Error::Inventory)?,
                            plan.operation(),
                            copy,
                        )
                    } else {
                        crate::ownership::CopyDisposition::Deleted {
                            dispatch: c.dispatch,
                            instance: copy.id,
                        }
                    })
                } else if let Some(dispatch) = c.deletion {
                    let copy =
                        c.before.and_then(|o| o.instances().first()).ok_or(Error::Inventory)?;
                    retired.push(copy.evidence);
                    Some(crate::ownership::CopyDisposition::Deleted { dispatch, instance: copy.id })
                } else {
                    None
                };
                changes.insert(
                    id,
                    json!({"before":c.before,"after":c.owner,"disposition":disposition}),
                );
            }
            if let Some(j) = &c.journal
                && inner.insert(id, j.root.clone()).is_some()
            {
                return Err(Error::Inventory);
            }
            generations.insert(id, c.owner.generation());
        }
        let delta = if changes.is_empty() {
            None
        } else {
            Some(Index::build(changes, Some((&mut inventory, Role::Delta)))?)
        };
        let journal = if inner.is_empty() { None } else { Some(Index::build(inner, None)?) };
        if journal.as_ref().map(|j| j.root.as_str()) != roots.journal_root.as_deref() {
            return Err(Error::Stale);
        }
        let root = |name: &str| base.get("roots").and_then(|v| v.get(name)).and_then(Json::as_str);
        let maintenance = self.batch.maintenance()
            || plan.root().is_some()
                && plan.dispatch_ids().all(|id| {
                    plan.dispatch(id).is_some_and(|s| matches!(s.action(), "cleanup" | "retain"))
                });
        let remote = matches!(source, Source::Remote { .. });
        let build = |read: &ReadPage<'_>| {
            let mut rows: Vec<_> = generations
                .keys()
                .map(|&id| (id, survivors.get(&id).map(|c| c.resource.as_ref())))
                .collect();
            if !self.batch.policies.is_empty() {
                rows.extend(
                    self.batch.policies.iter().map(|(&id, (_, v))| (id, Some(v.as_slice()))),
                );
                rows.sort_unstable_by_key(|row| row.0);
            }
            let resources = ResourceIndexPlan::build(root("resources"), &rows, read)?;
            let owners: Vec<_> = generations
                .keys()
                .map(|&id| (id, survivors.get(&id).map(|c| c.owner.generation())))
                .collect();
            let ownership = ownership_index(root("ownership"), &owners, read)?;
            let mut observations: Vec<_> = survivors
                .values()
                .flat_map(|c| {
                    std::iter::once((c.evidence_id, Some(c.evidence.as_ref())))
                        .chain(c.old.iter().map(|o| (o.id, Some(o.evidence))))
                })
                .collect();
            observations.sort_unstable_by_key(|v| v.0);
            let mut pages = Pages::new();
            let mut all_evidence = None;
            if !retired.is_empty() {
                let checkpoint = evidence_index(root("evidence"), &observations, read)?;
                all_evidence = checkpoint.root;
                pages.extend(checkpoint.pages);
                if !remote {
                    pages.extend(checkpoint.predecessor);
                }
                observations.extend(retired.into_iter().map(|id| (id, None)));
                observations.sort_unstable_by_key(|v| v.0);
            }
            let evidence = evidence_index(root("evidence"), &observations, read)?;
            for (hash, bytes) in resources.versions {
                inventory.version(&hash, bytes)?;
            }
            let mut tree = |name,
                            role,
                            after: Option<String>,
                            new: Pages,
                            old: Pages|
             -> Result<Json, crate::dispatch::Error> {
                if let Some(role) = role {
                    inventory.index(
                        role,
                        root(name),
                        after.as_deref(),
                        new.iter().chain(&old).map(|(k, v)| (k.as_str(), v.as_slice())),
                    )?;
                }
                if !remote {
                    pages.extend(old);
                }
                pages.extend(new);
                Ok(json!(after))
            };
            let resources = tree(
                "resources",
                Some(Role::Resources),
                resources.root,
                resources.pages,
                resources.predecessor,
            )?;
            let ownership = tree(
                "ownership",
                Some(Role::Ownership),
                ownership.root,
                ownership.pages,
                ownership.predecessor,
            )?;
            let evidence =
                tree("evidence", None, evidence.root, evidence.pages, evidence.predecessor)?;
            let all_evidence = all_evidence.map(Json::String).unwrap_or_else(|| evidence.clone());
            let availability = if partial {
                for &id in outstanding.keys() {
                    if generations
                        .insert(id, self.batch.owners.get(&id).map_or(1, Owner::generation))
                        .is_some()
                    {
                        return Err(crate::dispatch::Error::InvalidIndex);
                    }
                }
                let marks: Vec<_> = generations.keys().map(|&id| (id, Some(()))).collect();
                let a = crate::dispatch::availability_index(root("availability"), &marks, read)?;
                tree("availability", Some(Role::Availability), a.root, a.pages, a.predecessor)?
            } else if maintenance {
                json!(root("availability"))
            } else {
                Json::Null
            };
            Ok((resources, ownership, evidence, all_evidence, availability, pages))
        };
        let (resources, ownership, evidence, all_evidence, availability, pages) = match source {
            Source::Local(w) => w.registry.with_predecessor(g, plan, w.clock, build)?,
            Source::Remote { journals, read } => {
                if !journals.is_empty() {
                    return Err(Error::Stale);
                }
                build(read)?
            }
        };
        // Policy edits affect an existing slot, but do not dirty a producer.
        for (&id, &(generation, _)) in &self.batch.policies {
            if generations.insert(id, generation).is_some() {
                return Err(Error::Inventory);
            }
        }
        let mut affected_pages = remote.then(BTreeMap::new);
        let affected = crate::dispatch::ordered_pages(
            generations.iter().map(|(&id, &n)| (id, n)),
            affected_pages.as_mut(),
        )?;
        let inventory = inventory.finish()?;
        let head = transport::canonical(
            &json!({"stage":g.stage,"deployment":deployment+u64::from(!maintenance&&!partial),"revision":revision+1,"ownership_epoch":if delta.is_none(){epoch}else if removals.is_empty(){epoch.max(1)}else{epoch+1},"roots":{"resources":resources,"evidence":evidence,"ownership":ownership,"availability":availability}}),
        )?;
        let checkpoint = transport::canonical(
            &json!({"store":g.store,"stage":g.stage,"operation":plan.operation(),"binding_generation":g.binding_generation,"membership_generation":g.membership_generation,"graph_generation":g.graph_generation,"ownership_epoch":epoch,"predecessor_head":self.batch.base.head,"dirty":roots.dirty,"capacity":reader.reservation,"plan_root":plan.root(),"journal_root":roots.journal_root,"resolution_root":roots.resolution_root,"obligations_root":roots.obligations_root,"result":if partial{"partial"}else if maintenance{"maintenance"}else{"success"},"availability":availability,"affected":affected,"evidence_root":all_evidence}),
        )?;
        let acks = if delta.is_some() { &["stage", "registry"][..] } else { &["stage"][..] };
        let manifest = transport::canonical(
            &json!({"acks":acks,"stage":g.stage,"operation":plan.operation(),"revision":revision+1,"predecessor":revision,"predecessor_head":self.batch.base.head,"candidate_head":digest(&head),"checkpoint":digest(&checkpoint),"membership_generation":g.membership_generation,"ownership_epoch":epoch,"delta_root":delta.as_ref().map(|d|&d.root),"inventory":inventory.root}),
        )?;
        Ok(Checkpoint {
            reader,
            predecessor,
            inventory,
            manifest,
            head,
            checkpoint,
            survivors,
            policies: &self.batch.policies,
            deleted: removals.into_values().collect(),
            pages,
            affected: affected_pages,
            all_evidence,
            resources,
            ownership,
            journal,
            evidence,
            delta,
        })
    }
}
