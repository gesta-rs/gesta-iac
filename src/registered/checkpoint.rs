use super::{Deployment, Error, Json, Map, Record, Writer};
use crate::{
    dispatch::{
        CheckpointProof, CopyObservation, InventoryBuilder, InventoryPlan, JournalReader,
        ObservedCandidate, VerifiedJournal,
        candidate::{Index, digest},
        field,
    },
    identity::{DispatchId, EvidenceId, ResourceId},
    ownership::{CopyEvidence, Owner, OwnerFields, OwnerKind},
    record::{RecordKey, Slot, Value, transport},
    registry::verification::Role,
    reservation::BoundDeclaration,
};
use serde_json::json;
use std::collections::BTreeMap;
fn reference(bytes: &[u8]) -> Json {
    json!({"length":bytes.len(),"version":digest(bytes)})
}
fn text(id: impl ToString) -> Value {
    Value::Text(id.to_string())
}
struct Created {
    owner: Owner,
    resource: Vec<u8>,
    physical: String,
    evidence: Vec<u8>,
    evidence_id: EvidenceId,
    dispatch: DispatchId,
    journal: Index<DispatchId>,
}
impl Created {
    fn seal(
        key: &RecordKey<'_>,
        journal: &VerifiedJournal<'_>,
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
            || field(payload, "action")?.text()? != "create"
            || field(copy.map()?, "instance")?.text()?.parse() != Ok(row.instance)
            || segment.token.as_str() != field(payload, "type")?.text()?
        {
            return Err(Error::Inventory);
        }
        let evidence_id =
            EvidenceId::candidate().map_err(|_| super::reservation::Error::Allocation)?;
        let owner = Owner::try_from(OwnerFields {
            stage: entry.stage,
            resource: entry.resource,
            operation: entry.operation,
            owner_generation: 1,
            kind: OwnerKind::Provider,
            token: segment.token.clone(),
            instances: vec![CopyEvidence { id: row.instance, evidence: evidence_id }],
        })
        .map_err(|_| Error::Inventory)?;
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
        let evidence = Map::from([
            ("stage".into(), text(entry.stage)),
            ("resource".into(), text(row.resource)),
            ("evidence".into(), text(evidence_id)),
            ("type".into(), text(segment.token.as_str())),
            ("scope".into(), field(approval, "scope")?.clone()),
            ("lookup".into(), field(copy.map()?, "lookup")?.clone()),
            ("instance".into(), text(row.instance)),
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
        Ok(Self {
            owner,
            physical,
            resource: seal("resource", resource)?,
            evidence: seal("evidence", evidence)?,
            evidence_id,
            dispatch: entry.dispatch,
            journal: Index::build([(entry.dispatch, entry)], None)?,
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
    created: BTreeMap<ResourceId, Created>,
    resources: Index<ResourceId>,
    ownership: Index<ResourceId>,
    journal: Index<ResourceId>,
    evidence: Index<EvidenceId>,
    delta: Index<ResourceId>,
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
        let mut paths = Vec::with_capacity(self.created.len());
        for (&id, copy) in &self.created {
            let mut pages = Vec::new();
            self.resources.path(id, &mut pages)?;
            self.ownership.path(id, &mut pages)?;
            self.delta.path(id, &mut pages)?;
            self.journal.path(id, &mut pages)?;
            copy.journal.path(copy.dispatch, &mut pages)?;
            self.evidence.path(copy.evidence_id, &mut pages)?;
            paths.push((
                copy,
                pages,
                [CopyObservation { evidence: &copy.evidence, physical_id: &copy.physical }],
            ));
        }
        let candidates: Vec<_> = paths
            .iter()
            .map(|(copy, pages, observations)| ObservedCandidate {
                before: None,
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
    /// Build the initial deployment at a registered, empty stage. Re-observe each
    /// provider copy at its committed lookup. A missing or ambiguous result cannot publish.
    pub async fn initial_checkpoint<'a>(
        &'a self,
        w: &'a Writer<'_>,
    ) -> Result<Checkpoint<'a>, Error> {
        let binding = &self.batch.pin.binding;
        let plan = self.batch.approvals.plan();
        let predecessor = self.batch.basis.head();
        let base = transport::parse(predecessor)?;
        if base.get("revision").and_then(Json::as_u64) != Some(0)
            || self.batch.base.ownership_epoch != 0
        {
            return Err(Error::Stale);
        }
        let reader = JournalReader {
            binding,
            key: w.key,
            plan,
            predecessor: 0,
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
        let mut created = BTreeMap::new();
        for &dispatch in graph.order() {
            let journal = graph.get(dispatch).ok_or(Error::Inventory)?;
            let id = journal.entry().resource;
            let row = bound.get(&id).ok_or(Error::Inventory)?;
            let physical = w.observe(binding, self.batch.providers, plan, dispatch).await?;
            if created.insert(id, Created::seal(w.key, journal, row, physical)?).is_some() {
                return Err(Error::Inventory);
            }
        }
        if created.len() != bound.len() {
            return Err(Error::Inventory);
        }
        let mut inventory = InventoryBuilder::default();
        let resources = Index::build(
            created.iter().map(|(&id, c)| (id, reference(&c.resource))),
            Some((&mut inventory, Role::Resources)),
        )?;
        let ownership = Index::build(
            created.iter().map(|(&id, c)| (id, c.owner.generation())),
            Some((&mut inventory, Role::Ownership)),
        )?;
        let delta = Index::build(
            created
                .iter()
                .map(|(&id, c)| (id, json!({"before":null,"after":c.owner,"disposition":null}))),
            Some((&mut inventory, Role::Delta)),
        )?;
        let journal = Index::build(created.iter().map(|(&id, c)| (id, &c.journal.root)), None)?;
        if Some(journal.root.as_str()) != roots.journal_root.as_deref() {
            return Err(Error::Stale);
        }
        let mut observations = BTreeMap::new();
        for copy in created.values() {
            inventory.version(&digest(&copy.resource), &copy.resource)?;
            if observations.insert(copy.evidence_id, reference(&copy.evidence)).is_some() {
                return Err(Error::Inventory);
            }
        }
        let evidence = Index::build(observations, None)?;
        let inventory = inventory.finish()?;
        let head = transport::canonical(
            &json!({"stage":g.stage,"deployment":1,"revision":1,"ownership_epoch":1,"roots":{"resources":resources.root,"evidence":evidence.root,"ownership":ownership.root,"availability":null}}),
        )?;
        let checkpoint = transport::canonical(
            &json!({"store":g.store,"stage":g.stage,"operation":plan.operation(),"binding_generation":g.binding_generation,"membership_generation":g.membership_generation,"graph_generation":g.graph_generation,"ownership_epoch":0,"predecessor_head":self.batch.base.head,"dirty":roots.dirty,"capacity":reader.reservation,"plan_root":plan.root(),"journal_root":roots.journal_root,"resolution_root":roots.resolution_root,"obligations_root":null,"result":"success","availability":null,"affected":ownership.root,"evidence_root":evidence.root}),
        )?;
        let manifest = transport::canonical(
            &json!({"acks":["stage","registry"],"stage":g.stage,"operation":plan.operation(),"revision":1,"predecessor":0,"predecessor_head":self.batch.base.head,"candidate_head":digest(&head),"checkpoint":digest(&checkpoint),"membership_generation":g.membership_generation,"ownership_epoch":0,"delta_root":delta.root,"inventory":inventory.root}),
        )?;
        Ok(Checkpoint {
            reader,
            predecessor,
            inventory,
            manifest,
            head,
            checkpoint,
            created,
            resources,
            ownership,
            journal,
            evidence,
            delta,
        })
    }
}
