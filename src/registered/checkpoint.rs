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
fn text(id: impl ToString) -> Value {
    Value::Text(id.to_string())
}
struct Survivor<'a> {
    before: Option<&'a Owner>,
    owner: Owner,
    resource: Vec<u8>,
    physical: String,
    evidence: std::borrow::Cow<'a, [u8]>,
    evidence_id: EvidenceId,
    dispatch: DispatchId,
    journal: Index<DispatchId>,
    deletion: Option<DispatchId>,
}
impl<'a> Survivor<'a> {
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
            || (instance != row.instance) != deleted.is_some()
        {
            return Err(Error::Inventory);
        }
        let (owner, evidence_id, prior) = match (action, before) {
            ("create", None) | ("create_replacement", Some(_)) => {
                if before.is_some_and(|o| o.instances().len() != 1) {
                    return Err(Error::Inventory);
                }
                let evidence_id =
                    EvidenceId::candidate().map_err(|_| super::reservation::Error::Allocation)?;
                let owner = Owner::try_from(OwnerFields {
                    stage: entry.stage,
                    resource: entry.resource,
                    operation: entry.operation,
                    owner_generation: before.map_or(1, Owner::generation),
                    kind: OwnerKind::Provider,
                    token: segment.token.clone(),
                    instances: vec![CopyEvidence { id: instance, evidence: evidence_id }],
                })
                .map_err(|_| Error::Inventory)?;
                (owner, evidence_id, None)
            }
            ("update", Some(old)) => {
                let [current] = old.instances() else { return Err(Error::Inventory) };
                if current.id != row.instance {
                    return Err(Error::Stale);
                }
                let frames =
                    batch.basis.frames(row.resource, current.evidence).ok_or(Error::Inventory)?;
                (old.clone(), current.evidence, Some(frames))
            }
            _ => return Err(Error::Inventory),
        };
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
            ("old".into(), Value::Array(Vec::new())),
        ]);
        let slot = Slot::new("resource", row.resource, None)?;
        let (resource, evidence) = if let Some((frame, prior_evidence)) = prior {
            let old = key.open(frame, &slot)?;
            (
                key.seal(&old.with_payload(resource)?, &slot)?,
                std::borrow::Cow::Borrowed(prior_evidence),
            )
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
            let seal = |kind, payload| {
                key.seal(
                    &Record::new(kind, payload, Map::new(), true)?,
                    &Slot::new(kind, row.resource, None)?,
                )
            };
            let frame = if let Some(old) = before {
                let copy = old.instances().first().ok_or(Error::Inventory)?;
                let (bytes, _) =
                    batch.basis.frames(row.resource, copy.evidence).ok_or(Error::Inventory)?;
                key.seal(&key.open(bytes, &slot)?.with_payload(resource)?, &slot)?
            } else {
                seal("resource", resource)?
            };
            (frame, std::borrow::Cow::Owned(seal("evidence", evidence)?))
        };
        Ok(Self {
            before,
            owner,
            physical,
            resource,
            evidence,
            evidence_id,
            dispatch: entry.dispatch,
            deletion: deleted.map(|d| d.dispatch),
            journal: if let Some(d) = deleted {
                let mut rows = [(entry.dispatch, entry), (d.dispatch, d)];
                rows.sort_unstable_by_key(|r| r.0);
                Index::build(rows, None)?
            } else {
                Index::build([(entry.dispatch, entry)], None)?
            },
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
    deleted: Vec<Owner>,
    resources: Json,
    ownership: Json,
    journal: Index<ResourceId>,
    evidence: Json,
    all_evidence: Json,
    delta: Option<Index<ResourceId>>,
    pages: Pages,
}
impl Checkpoint<'_> {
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
        for (&id, copy) in &self.survivors {
            let mut pages = Vec::new();
            proof_path(&self.resources, id, &self.pages, &mut pages)?;
            proof_path(&self.ownership, id, &self.pages, &mut pages)?;
            if copy.before != Some(&copy.owner) {
                self.delta.as_ref().ok_or(Error::Inventory)?.path(id, &mut pages)?;
            }
            self.journal.path(id, &mut pages)?;
            copy.journal.path(copy.dispatch, &mut pages)?;
            if let Some(id) = copy.deletion {
                copy.journal.path(id, &mut pages)?
            }
            proof_path(&self.evidence, copy.evidence_id, &self.pages, &mut pages)?;
            if self.all_evidence != self.evidence {
                proof_path(&self.all_evidence, copy.evidence_id, &self.pages, &mut pages)?;
            }
            covered.extend(pages.iter().map(|p| p.as_ptr()));
            paths.push((
                copy,
                pages,
                [CopyObservation { evidence: &copy.evidence, physical_id: &copy.physical }],
            ));
        }
        let mut extra = self
            .pages
            .values()
            .filter(|v| !covered.contains(&v.as_ptr()))
            .map(Vec::as_slice)
            .collect::<Vec<_>>();
        let per = extra.len().div_ceil(paths.len() + self.deleted.len());
        for (_, pages, _) in &mut paths {
            pages.extend(extra.drain(extra.len().saturating_sub(per)..));
        }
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
                    cleanup_prior: None,
                },
            })
            .collect();
        if !self.deleted.is_empty() {
            let delta = self.delta.as_ref().ok_or(Error::Inventory)?;
            for owner in &self.deleted {
                delta.path(owner.resource(), &mut extra)?;
            }
            let deleted = crate::dispatch::DeletionProof {
                before: &self.deleted,
                checkpoint: &self.checkpoint,
                head: &self.head,
                pages: &extra,
            };
            return Ok(if candidates.is_empty() {
                w.registry.prepare_deleted(
                    w.grant,
                    &self.reader,
                    self.predecessor,
                    &self.manifest,
                    deleted,
                    w.clock,
                )?
            } else {
                w.registry.prepare_mixed(
                    w.grant,
                    &self.reader,
                    self.predecessor,
                    &self.manifest,
                    crate::dispatch::MixedProof { observed: &candidates, deleted },
                    w.clock,
                )?
            });
        }
        Ok(w.registry.prepare_observed(
            w.grant,
            &self.reader,
            self.predecessor,
            &self.manifest,
            &candidates,
            w.clock,
        )?)
    }
}

impl Deployment<'_> {
    /// Re-observe settled copies and build a success checkpoint at the pinned head.
    /// An update reuses the existing ownership and physical evidence.
    pub async fn checkpoint<'a>(&'a self, w: &'a Writer<'_>) -> Result<Checkpoint<'a>, Error> {
        let binding = &self.batch.pin.binding;
        let plan = self.batch.approvals.plan();
        let predecessor = self.batch.basis.head();
        let base = transport::parse(predecessor)?;
        let revision = transport::counter(base.get("revision").ok_or(Error::Inventory)?)?;
        let deployment = transport::counter(base.get("deployment").ok_or(Error::Inventory)?)?;
        let epoch = self.batch.base.ownership_epoch;
        let reader = JournalReader {
            binding,
            key: w.key,
            plan,
            predecessor: revision,
            reservation: self.reservation(),
        };
        let g = w.grant;
        let roots = w.registry.dispatch_roots(g, plan, w.clock)?;
        if roots.obligations_root.is_some() {
            return Err(Error::Inventory);
        }
        let mut entries = Vec::new();
        let graph = reader.open_graph(&mut entries, roots.journal_root.as_deref(), |id| {
            w.registry.read_dispatch(g, plan, id, w.clock)
        })?;
        let bound: BTreeMap<_, _> = self.batch.bound.entries().map(|d| (d.resource, d)).collect();
        let mut survivors = BTreeMap::new();
        let mut removals = BTreeMap::new();
        let mut inner = BTreeMap::new();
        let mut changes = BTreeMap::new();
        let mut generations = BTreeMap::new();
        let mut replacements = BTreeMap::new();
        let mut retired = Vec::new();
        for &dispatch in graph.order() {
            let journal = graph.get(dispatch).ok_or(Error::Inventory)?;
            let id = journal.entry().resource;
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
            let physical = w.observe(binding, self.batch.providers, plan, dispatch).await?;
            if survivors
                .insert(
                    id,
                    Survivor::seal(
                        &self.batch,
                        w.key,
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
                let disposition = if let Some(dispatch) = c.deletion {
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
            if inner.insert(id, c.journal.root.clone()).is_some() {
                return Err(Error::Inventory);
            }
            generations.insert(id, c.owner.generation());
        }
        let delta = if changes.is_empty() {
            None
        } else {
            Some(Index::build(changes, Some((&mut inventory, Role::Delta)))?)
        };
        let journal = Index::build(inner, None)?;
        if Some(journal.root.as_str()) != roots.journal_root.as_deref() {
            return Err(Error::Stale);
        }
        let affected = ordered_root(generations.iter().map(|(&id, &n)| (id, n)))?;
        let root = |name: &str| base.get("roots").and_then(|v| v.get(name)).and_then(Json::as_str);
        let (resources, ownership, evidence, all_evidence, pages) =
            w.registry.with_predecessor(g, plan, w.clock, |read| {
                let rows: Vec<_> = generations
                    .keys()
                    .map(|&id| (id, survivors.get(&id).map(|c| c.resource.as_slice())))
                    .collect();
                let resources = ResourceIndexPlan::build(root("resources"), &rows, read)?;
                let owners: Vec<_> = generations
                    .keys()
                    .map(|&id| (id, survivors.get(&id).map(|c| c.owner.generation())))
                    .collect();
                let ownership = ownership_index(root("ownership"), &owners, read)?;
                let mut observations: Vec<_> = survivors
                    .values()
                    .map(|c| (c.evidence_id, Some(c.evidence.as_ref())))
                    .collect();
                observations.sort_unstable_by_key(|v| v.0);
                let mut pages = Pages::new();
                let mut all_evidence = None;
                if !retired.is_empty() {
                    let checkpoint = evidence_index(root("evidence"), &observations, read)?;
                    all_evidence = checkpoint.root;
                    pages.extend(checkpoint.pages);
                    pages.extend(checkpoint.predecessor);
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
                    pages.extend(old);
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
                let all_evidence =
                    all_evidence.map(Json::String).unwrap_or_else(|| evidence.clone());
                Ok((resources, ownership, evidence, all_evidence, pages))
            })?;
        let inventory = inventory.finish()?;
        let head = transport::canonical(
            &json!({"stage":g.stage,"deployment":deployment+1,"revision":revision+1,"ownership_epoch":if removals.is_empty(){epoch.max(1)}else{epoch+1},"roots":{"resources":resources,"evidence":evidence,"ownership":ownership,"availability":null}}),
        )?;
        let checkpoint = transport::canonical(
            &json!({"store":g.store,"stage":g.stage,"operation":plan.operation(),"binding_generation":g.binding_generation,"membership_generation":g.membership_generation,"graph_generation":g.graph_generation,"ownership_epoch":epoch,"predecessor_head":self.batch.base.head,"dirty":roots.dirty,"capacity":reader.reservation,"plan_root":plan.root(),"journal_root":roots.journal_root,"resolution_root":roots.resolution_root,"obligations_root":null,"result":"success","availability":null,"affected":affected,"evidence_root":all_evidence}),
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
            deleted: removals.into_values().collect(),
            pages,
            all_evidence,
            resources,
            ownership,
            journal,
            evidence,
            delta,
        })
    }
}
