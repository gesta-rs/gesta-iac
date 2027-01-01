use super::{
    Denied, Error, Grant, Refusal, Registry, Stored, Work, dispatch, field, transport, version,
};
use crate::{
    dispatch::{JournalReader, ObservedCandidate, VerifiedJournal},
    identity::StageId,
    ownership::{ClaimIndex, CopyDisposition},
    record::MAX_COUNTER,
    registry::Action,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
mod basis;
pub use basis::DispatchBasis;
mod batches;
mod closed;
pub(in crate::registry::capacity) use closed::Published;
mod decision;
mod deletion;
mod graph;
mod install;
mod inventory;
mod publish;
mod reach;
mod recovery;
mod retain;
mod retention;
pub(super) use inventory::Inventory;
pub(in crate::registry) use inventory::Page as InventoryPage;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    manifest: Value,
    checkpoint: Value,
    head: Value,
    walk: inventory::Walk,
    verified: Option<Value>,
    swap: Option<decision::Swap>,
    installed: Option<crate::ownership::Install>,
    published_dirty: Option<crate::capacity::Dirty>,
    prior_owners: BTreeMap<crate::identity::ResourceId, crate::ownership::Owner>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    retained: BTreeMap<crate::identity::EvidenceId, closed::RetainedCopy>,
    pins: crate::registry::local::Objects,
    #[serde(default)]
    readers: BTreeMap<crate::identity::PinId, crate::registry::ReadPin>,
}

fn object(bytes: &[u8]) -> Result<Value, Denied> {
    if bytes.len() > 4096 {
        return Err(Denied::TooLarge);
    }
    Ok(transport::parse(bytes)?)
}
fn hash(value: &Value) -> Result<String, Denied> {
    Ok(version(&transport::canonical(value)?))
}
fn digest<'a>(v: &'a Value, name: &str) -> Result<&'a str, Denied> {
    v.get(name)
        .and_then(Value::as_str)
        .filter(|s| transport::valid_hash(s))
        .ok_or(Denied::InvalidIndex)
}
fn counter(v: &Value, name: &str) -> Result<u64, Denied> {
    Ok(transport::counter(v.get(name).ok_or(Denied::InvalidIndex)?)?)
}

impl super::Journal {
    pub(super) fn satisfied_only(&self, w: &Work) -> bool {
        self.dirty.is_none()
            && w.base.dirty.root.is_none()
            && (!self.reductions.is_empty()
                || w.frozen.as_ref().is_some_and(|f| f.plan_root.is_none() && f.resources == 0))
            && self.reductions.len() == self.existing.len()
            && self.reductions.values().all(|r| r.resolution.mode == "satisfied")
            && self.require_releases().is_ok()
    }

    fn satisfied(&self) -> impl Iterator<Item = crate::identity::ResourceId> + '_ {
        self.reductions
            .values()
            .filter(|r| r.resolution.mode == "satisfied")
            .map(|r| r.release.resource)
    }
}

impl Work {
    pub(super) fn roots(&self) -> Result<dispatch::Roots, Error> {
        let published = self.journal.prepared.as_ref().and_then(|p| {
            p.published_dirty.as_ref().or_else(|| p.swap.as_ref().map(|swap| &swap.published.dirty))
        });
        self.roots_with(published.or(self.journal.dirty.as_ref()))
    }

    fn roots_with(&self, dirty: Option<&crate::capacity::Dirty>) -> Result<dispatch::Roots, Error> {
        let slots = &self.journal.slots;
        Ok(dispatch::Roots {
            dirty: dirty.unwrap_or(&self.base.dirty).clone(),
            journal_root: dispatch::journal_root(slots.values().map(|s| &s.entry))?,
            resolution_root: dispatch::resolution_root(self.journal.resolutions())?,
            obligations_root: self.journal.obligations.root()?,
        })
    }
    fn maintenance(&self) -> bool {
        (!self.journal.slots.is_empty() || !self.journal.retained.is_empty())
            && self.journal.reductions.is_empty()
            && self.journal.slots.values().all(|s| s.resolution.action == "cleanup")
    }

    fn initial_cursor(&self, manifest: &Value) -> Result<Value, Error> {
        let first =
            self.journal.members.first().copied().into_iter().chain(self.journal.satisfied()).min();
        if first.is_none() && !self.journal.satisfied_only(self) {
            return Err(Denied::MissingDirty.into());
        }
        let inventory = digest(manifest, "inventory")?;
        let frontier =
            dispatch::ordered_root(first.map(|id| (id, json!({"depth":0,"page":inventory}))))?;
        Ok(
            json!({"operation":self.open.operation,"manifest":hash(manifest)?,"inventory":inventory,"frontier":frontier,"visited":null,"offset":0,"phase":"inventory","version":0}),
        )
    }
}

impl Prepared {
    pub(super) fn validate(&self, w: &Work, stage: StageId) -> Result<(), Error> {
        let roots = w.roots_with(w.journal.dirty.as_ref())?;
        let cp = &self.checkpoint;
        let m = &self.manifest;
        let frozen = w.frozen.as_ref().ok_or(Refusal::StalePlan)?;
        let head_roots = self.head.get("roots").ok_or(Denied::InvalidIndex)?;
        let availability = head_roots.get("availability").ok_or(Denied::InvalidIndex)?;
        if self.readers.len() > 64
            || self.readers.iter().any(|(id, pin)| {
                pin.id != *id
                    || pin.stage != stage
                    || pin.dirty.root.is_some()
                    || self.head.get("revision").and_then(Value::as_u64) != Some(pin.revision)
                    || m.get("candidate_head").and_then(Value::as_str) != Some(pin.head.as_str())
                    || pin.availability.as_deref() != availability.as_str()
            })
        {
            return Err(Error::Recovery);
        }
        if !availability.is_null() {
            digest(head_roots, "availability")?;
        }
        let maintenance = w.maintenance();
        let partial = roots.obligations_root.is_some();
        let result = if partial {
            "partial"
        } else if maintenance {
            "maintenance"
        } else {
            "success"
        };
        let (affected, evidence) = if frozen.plan_root.is_none() {
            let affected = if cp.get("affected") == Some(&Value::Null) {
                None
            } else {
                Some(digest(cp, "affected")?)
            };
            (affected, head_roots.get("evidence").ok_or(Denied::InvalidIndex)?.as_str())
        } else {
            let evidence = if partial && cp.get("evidence_root") == Some(&Value::Null) {
                None
            } else {
                Some(digest(cp, "evidence_root")?)
            };
            (Some(digest(cp, "affected")?), evidence)
        };
        let expected = json!({"store":w.store,"stage":stage,"operation":w.open.operation,"binding_generation":w.binding_generation,"membership_generation":w.membership_generation,"graph_generation":w.graph_generation,"ownership_epoch":w.base.ownership_epoch,"predecessor_head":w.base.head,"dirty":roots.dirty,"capacity":w.reservation()?,"plan_root":frozen.plan_root,"journal_root":roots.journal_root,"resolution_root":roots.resolution_root,"obligations_root":roots.obligations_root,"result":result,"availability":availability,"affected":affected,"evidence_root":evidence});
        if *cp != expected
            || digest(m, "checkpoint")? != hash(cp)?
            || digest(m, "candidate_head")? != hash(&self.head)?
            || !self.walk.valid(&w.journal.inventory, digest(m, "inventory")?)
            || self.walk.complete() != self.verified.is_some()
            || self.verified.as_ref().is_some_and(|proof| self.progress(w).as_ref() != Ok(proof))
        {
            return Err(Denied::StaleJournal.into());
        }
        if w.journal.slots.values().any(|s| {
            s.admitted_by.is_none()
                || match s.resolution.action.as_str() {
                    _ if partial && s.entry.outcome == "failed" => {
                        w.journal.obligations.rows.get(&s.entry.resource).is_none_or(|r| {
                            r.dispatch != Some(s.entry.dispatch)
                                || r.reason != dispatch::ObligationReason::Failed
                        })
                    }
                    "cleanup" | "delete" => s.entry.outcome != "deleted",
                    "replace_delete_first" => s.entry.outcome != "deleted_prior",
                    _ => s.entry.outcome != "observed",
                }
        }) {
            return Err(Denied::Blocked.into());
        }
        if let Some(swap) = &self.swap
            && &self.local_swap(w, stage)? != swap
        {
            return Err(Error::Recovery);
        }
        if self.pins.keys().any(|id| !transport::valid_hash(id)) {
            return Err(Error::Recovery);
        }
        Ok(())
    }
    fn pin(&mut self, bytes: &[u8], remaining: &mut u64) -> Result<(), Error> {
        let id = version(bytes);
        if !self.pins.contains_key(&id) {
            let encoded = transport::encode(bytes).map_err(Denied::from)?;
            *remaining =
                remaining.checked_sub(encoded.len() as u64 + 64).ok_or(Denied::Capacity)?;
            self.pins.insert(id, encoded, Vec::new());
        }
        Ok(())
    }
}

// Rebuild the ownership delta rather than accepting an unrelated digest beside a valid proof.
fn change(
    w: &Work,
    claims: &ClaimIndex,
    c: &ObservedCandidate<'_>,
    slot: &Stored,
    verified: &VerifiedJournal<'_>,
) -> Result<Option<Value>, Error> {
    let after = c.after;
    let id = after.resource();
    let action = slot.resolution.action.as_str();
    let mut disposition = None;
    if action == "create" {
        let claim = claims.get(id).ok_or(Denied::StaleOwner)?;
        claims.check_publication(claim.request(), Some(after)).map_err(|_| Denied::StaleOwner)?;
        if c.before.is_some() {
            return Err(Denied::StaleOwner.into());
        }
    } else {
        let before = c.before.ok_or(Denied::StaleOwner)?;
        let bound = w.journal.existing.get(&id).ok_or(Denied::StaleOwner)?;
        let approval = verified.approval().payload().map_err(Denied::from)?;
        if before.resource() != id
            || before.stage() != after.stage()
            || before.token() != after.token()
            || before.generation() != after.generation()
            || before.generation()
                != field(approval, "owner_generation")?.uint().map_err(Denied::from)?
            || !before.instances().iter().map(|p| p.id).eq(bound.copies.iter().copied())
        {
            return Err(Denied::StaleOwner.into());
        }
        if action == "update" {
            before.check_prior(after).map_err(|_| Denied::StaleOwner)?;
            return Ok(None);
        }
        if action == "cleanup" {
            let target = slot.resolution.instance;
            let (_, old) = before.instances().split_first().ok_or(Denied::StaleOwner)?;
            if bound.first != slot.entry.dispatch
                || !old.iter().any(|copy| copy.id == target && copy.evidence == bound.evidence)
                || !before.instances().iter().filter(|copy| copy.id != target).eq(after.instances())
            {
                return Err(Denied::StaleOwner.into());
            }
            let disposition = CopyDisposition::Deleted { dispatch: bound.first, instance: target };
            return Ok(Some(json!({"before":before,"after":after,"disposition":disposition})));
        }
        let (_, remaining) = after.instances().split_first().ok_or(Denied::StaleOwner)?;
        let retained = if action == "create_replacement" {
            let (prior, old) = before.instances().split_first().ok_or(Denied::StaleOwner)?;
            disposition =
                Some(CopyDisposition::Deleted { dispatch: bound.first, instance: prior.id });
            old
        } else {
            before.instances()
        };
        if remaining != retained {
            return Err(Denied::StaleOwner.into());
        }
    }
    Ok(Some(json!({"before":c.before,"after":after,"disposition":disposition})))
}

fn verify_satisfied(
    w: &Work,
    reader: &JournalReader<'_>,
    base: &Value,
    p: &Prepared,
    c: &ObservedCandidate<'_>,
    remaining: &mut u64,
) -> Result<(), Error> {
    let id = c.after.resource();
    let bound = w.journal.existing.get(&id).ok_or(Denied::Blocked)?;
    let r = w.journal.reductions.get(&bound.first).ok_or(Denied::Blocked)?;
    if r.resolution.mode != "satisfied"
        || r.release.resource != id
        || r.resolution.instance != bound.copies.first().copied().ok_or(Denied::StaleOwner)?
    {
        return Err(Denied::Blocked.into());
    }
    let intent = r.intent.as_ref().ok_or(Error::Recovery)?;
    *remaining = remaining.checked_sub(intent.len() as u64).ok_or(Denied::Capacity)?;
    let approval = reader.plan.open_intent(
        reader.binding,
        reader.key,
        bound.first,
        &transport::decode(intent).map_err(Denied::from)?,
    )?;
    let approved = approval.payload().map_err(Denied::from)?;
    if field(approved, "action")?.text().map_err(Denied::from)? != "replace_create_first"
        || field(approved, "instance")?.text().map_err(Denied::from)?.parse()
            != Ok(r.release.instance)
        || c.before != Some(c.after)
        || c.after.generation()
            != field(approved, "owner_generation")?.uint().map_err(Denied::from)?
        || !c.after.instances().iter().map(|copy| copy.id).eq(bound.copies.iter().copied())
        || c.after.instances().first().is_none_or(|copy| copy.evidence != bound.evidence)
    {
        return Err(Denied::StaleOwner.into());
    }
    c.proof.verify(
        reader,
        dispatch::CheckpointBasis::Satisfied(base),
        approved,
        (digest(&p.manifest, "checkpoint")?, digest(&p.manifest, "candidate_head")?),
        c.after,
    )?;
    Ok(())
}

type Header<'a> = (&'a [u8], &'a [u8], &'a [&'a [u8]]);
type Policies = BTreeMap<crate::identity::ResourceId, (u64, Vec<u8>)>;
type Effects<'a> = (&'a [ObservedCandidate<'a>], Option<dispatch::DeletionProof<'a>>, &'a Policies);

struct Candidates<'a> {
    registered: Option<(Header<'a>, &'a Policies)>,
    observed: &'a [ObservedCandidate<'a>],
    deleted: Option<dispatch::DeletionProof<'a>>,
}

impl Candidates<'_> {
    fn affected(
        &self,
        members: &std::collections::BTreeSet<crate::identity::ResourceId>,
        outstanding: &BTreeMap<crate::identity::ResourceId, u64>,
    ) -> Result<Option<String>, Denied> {
        let mut observed = self.observed.iter().map(|c| c.after).peekable();
        let mut deleted = self.deleted.iter().flat_map(|proof| proof.before).peekable();
        let root = dispatch::ordered_root(members.iter().map_while(|&id| {
            if let Some(&generation) = outstanding.get(&id) {
                return Some((id, generation));
            }
            let owner = observed
                .next_if(|o| o.resource() == id)
                .or_else(|| deleted.next_if(|o| o.resource() == id))?;
            Some((id, owner.generation()))
        }))?;
        if observed.peek().is_some() || deleted.peek().is_some() {
            return Err(Denied::Blocked);
        }
        Ok(root)
    }
}

impl Registry {
    /// Freeze observed results or an old-copy cleanup batch. A nonempty settled
    /// obligations index requires a partial checkpoint. Supply only observed copies;
    /// failed and blocked resources cannot become owners. The deployment counter stays put.
    /// Cleanup requires a confirmed deletion and the predecessor resource frame.
    /// It advances the state revision without advancing deployment.
    /// Supply observed candidates in resource order, with both approval and deletion
    /// already journaled for delete-first. Replay the same manifest after a lost reply.
    /// For a satisfied replacement, supply the unchanged owner, resource and evidence,
    /// including predecessor index paths. No dirty mark or journal row is required.
    /// This is not a decision: inventory verification and publication still have to run.
    pub fn prepare_observed(
        &self,
        g: &Grant,
        reader: &JournalReader<'_>,
        predecessor: &[u8],
        manifest: &[u8],
        candidates: &[ObservedCandidate<'_>],
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        self.prepare_success(
            g,
            reader,
            predecessor,
            manifest,
            Candidates { observed: candidates, deleted: None, registered: None },
            clock,
        )
    }

    /// Freeze a successful operation that deleted the last physical copy of
    /// each affected provider. A cleanup or delete-first gap is not a removal.
    /// Verify inventory and publish through the registry before releasing capacity.
    pub fn prepare_deleted(
        &self,
        g: &Grant,
        reader: &JournalReader<'_>,
        predecessor: &[u8],
        manifest: &[u8],
        proof: dispatch::DeletionProof<'_>,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        self.prepare_success(
            g,
            reader,
            predecessor,
            manifest,
            Candidates { observed: &[], deleted: Some(proof), registered: None },
            clock,
        )
    }

    /// Prepare a deployment with both surviving resources and last-copy deletions.
    /// The two sorted sets must cover the dirty set exactly once. Verification
    /// and ownership publication use one inventory and one registry decision.
    pub fn prepare_mixed(
        &self,
        g: &Grant,
        reader: &JournalReader<'_>,
        predecessor: &[u8],
        manifest: &[u8],
        proof: dispatch::MixedProof<'_>,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        if proof.observed.is_empty() || proof.deleted.before.is_empty() {
            return Err(Denied::Blocked.into());
        }
        self.prepare_success(
            g,
            reader,
            predecessor,
            manifest,
            Candidates { observed: proof.observed, deleted: Some(proof.deleted), registered: None },
            clock,
        )
    }

    pub(crate) fn prepare_registered(
        &self,
        g: &Grant,
        reader: &JournalReader<'_>,
        (predecessor, manifest): (&[u8], &[u8]),
        header: Header<'_>,
        (observed, deleted, policies): Effects<'_>,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        self.prepare_success(
            g,
            reader,
            predecessor,
            manifest,
            Candidates { observed, deleted, registered: Some((header, policies)) },
            clock,
        )
    }

    fn prepare_success(
        &self,
        g: &Grant,
        reader: &JournalReader<'_>,
        predecessor: &[u8],
        manifest: &[u8],
        inputs: Candidates<'_>,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        self.update(false,|s|{
            s.check_writer(g,clock())?;
            g.authorize(Action::Prepare,reader.plan.operation(),None,None)?;
            if reader.binding.stage()!=g.stage || s.resolve(g.store,reader.binding.address())?.as_ref()!=Some(reader.binding){return Err(Error::StaleBinding);}
            let book=s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            let w=book.checked(g,reader.plan)?;
            let m=object(manifest)?;
            if let Some(p)=&w.journal.prepared{
                return if p.manifest==m{p.progress(w)}else{Err(Error::RequestConflict)};
            }
            let base=object(predecessor)?;
            if version(predecessor)!=w.base.head || reader.predecessor!=counter(&base,"revision")? || reader.reservation!=w.reservation()?{return Err(Refusal::StalePlan.into());}
            let j=&w.journal;
            j.require_releases()?;
            let partial=!j.obligations.is_empty();
            if partial{j.obligations.settled(j,reader.plan)?;}
            let maintenance=w.maintenance();
            let mut members=std::borrow::Cow::Borrowed(&j.members);
            for id in j.satisfied(){
                if !members.to_mut().insert(id){return Err(Denied::DispatchConflict.into());}
            }
            let accounted=j.slots.len()+j.retained.len()+members.len()-j.members.len()+j.obligations.blocked.len();
            let mut outstanding=BTreeMap::new();
            for (&id,row) in &j.obligations.rows{
                if row.dispatch.is_none(){members.to_mut().insert(id);}
                let generation=if let Some(claim)=book.claims.0.get(id){
                    if claim.stage!=g.stage || claim.operation!=w.open.operation{return Err(Denied::StaleOwner.into());}
                    claim.owner_generation
                }else{
                    book.published_owner(id).filter(|owner|owner.stage()==g.stage).ok_or(Denied::StaleOwner)?.generation()
                };
                outstanding.insert(id,generation);
            }
            if accounted!=reader.plan.dispatch_count() || members.len() as u64!=reader.plan.resources() || s.pending.get(&g.stage).is_some_and(|p|p.rows().any(|r|!members.contains(&r.resource()))){return Err(Denied::Blocked.into());}
            let removed=inputs.deleted.as_ref().map_or(0,|proof|proof.before.len());
            if inputs.observed.len()+removed+outstanding.len()!=members.len(){
                return Err(Denied::Blocked.into());
            }
            let empty = Policies::new();
            let policies = inputs.registered.map_or(&empty, |(_, edits)| edits);
            let candidates=inputs.observed;
            let (checkpoint,head,epoch)=if let Some(((checkpoint,head,_),_))=inputs.registered && candidates.is_empty() && inputs.deleted.is_none(){
                if w.base.dirty.root.is_some() || partial!=j.dirty.is_some() || partial!=reader.plan.root().is_some() || outstanding.len()!=members.len(){return Err(Denied::Blocked.into())}
                let mut roots=base.get("roots").ok_or(Denied::InvalidIndex)?.clone();
                *roots.get_mut("availability").ok_or(Denied::InvalidIndex)?=if partial{
                    object(checkpoint)?.get("availability").ok_or(Denied::InvalidIndex)?.clone()
                }else{Value::Null};
                if !policies.is_empty() {
                    *roots.get_mut("resources").ok_or(Denied::InvalidIndex)? = object(head)?.pointer("/roots/resources").ok_or(Denied::InvalidIndex)?.clone();
                }
                let expected=json!({"stage":g.stage,"revision":reader.predecessor+1,"deployment":counter(&base,"deployment")?+u64::from(!partial),"ownership_epoch":w.base.ownership_epoch,"roots":roots});
                if object(head)?!=expected{return Err(Denied::IntentMismatch.into())}
                (checkpoint,head,w.base.ownership_epoch)
            }else if let Some(proof)=&inputs.deleted {
                let deleted=j.slots.values().filter(|s|s.resolution.action=="delete" && s.entry.outcome=="deleted").count();
                let released=j.existing.values().filter(|b|b.copies.len()==1 && j.retained.contains_key(&b.first)).count();
                if proof.before.is_empty() || proof.before.len()!=deleted+released{return Err(Denied::Blocked.into());}
                (proof.checkpoint,proof.head,w.base.ownership_epoch.checked_add(1).filter(|v|*v<=MAX_COUNTER).ok_or(Error::CounterExhausted)?)
            }else{
                let first=candidates.first().ok_or(Denied::MissingDirty)?;
                (first.proof.checkpoint,first.proof.head,w.base.ownership_epoch.max(1))
            };
            let mut p=Prepared{walk:inventory::Walk::new(digest(&m,"inventory")?),verified:None,swap:None,installed:None,published_dirty:None,prior_owners:BTreeMap::new(),retained:BTreeMap::new(),manifest:m,checkpoint:object(checkpoint)?,head:object(head)?,pins:Default::default(),readers:BTreeMap::new()};
            p.validate(w,g.stage)?;
            if j.dirty.is_none() && (!j.satisfied_only(w) || ["ownership","evidence","resources"].iter().any(|k|
                (*k!="resources" || policies.is_empty()) && p.head.get("roots").and_then(|r|r.get(k))!=base.get("roots").and_then(|r|r.get(k)))){
                return Err(Denied::InventoryMismatch.into());
            }
            let mut remaining=w.engine_remaining()?;
            // Metadata edits are authenticated against the published owner, not
            // counted as dirty dispatches, journal outcomes or ownership changes.
            for (&id, (generation, frame)) in policies {
                let owner = book.published_owner(id).ok_or(Denied::StaleOwner)?;
                if owner.stage()!=g.stage || owner.generation()!=*generation || !members.to_mut().insert(id) {
                    return Err(Denied::StaleOwner.into());
                }
                outstanding.insert(id,*generation);
                p.pin(frame, &mut remaining)?;
            }
            let affected=inputs.affected(&members,&outstanding)?;
            if let Some(((_,_,pages),_))=inputs.registered{
                if pages.len()>members.len().saturating_mul(9*16){return Err(Denied::TooLarge.into())}
                for page in pages{
                    if page.len()>65536{return Err(Denied::TooLarge.into());}
                    p.pin(page,&mut remaining)?;
                }
            }
            let graph=graph::Graph::open(reader,j,&mut remaining)?;
            let mut slots=BTreeMap::new();
            for slot in j.slots.values(){
                if slot.entry.outcome=="failed"{
                    let step=reader.plan.dispatch(slot.entry.dispatch).ok_or(Denied::Blocked)?;
                    if step.action()=="create"{
                        let claim=book.claims.0.get(step.resource).ok_or(Denied::StaleOwner)?;
                        if claim.instance!=Some(step.instance){return Err(Denied::StaleOwner.into());}
                    }else{
                        let verified=graph.get(slot.entry.dispatch)?;
                        let generation=field(verified.approval().payload().map_err(Denied::from)?,"owner_generation")?.uint().map_err(Denied::from)?;
                        if outstanding.get(&slot.entry.resource)!=Some(&generation){return Err(Denied::StaleOwner.into());}
                    }
                }else if (slot.entry.outcome=="observed" || slot.resolution.action=="cleanup") && slots.insert(slot.entry.resource,slot).is_some(){return Err(Denied::DispatchConflict.into());}
            }
            let mut delta=Vec::new();
            for c in candidates{
                let id=c.after.resource();
                if let Some(owner)=book.published_owner(id) && Some(owner)!=c.before{return Err(Denied::StaleOwner.into());}
                if let Some(slot)=slots.get(&id){
                    let verified=graph.get(slot.entry.dispatch)?;
                    verified.verify_checkpoint(digest(&p.manifest,"checkpoint")?,digest(&p.manifest,"candidate_head")?,c.after,&c.proof)?;
                    if let Some(row)=change(w,&book.claims.0,c,slot,verified)?{delta.push((id,row));}
                }else if j.existing.get(&id).is_some_and(|b|j.retained.contains_key(&b.first)){
                    let before=c.before.ok_or(Denied::StaleOwner)?;
                    delta.push((id,p.retain(book,w,&graph,before,Some(c),&mut remaining)?));
                }else{verify_satisfied(w,reader,&base,&p,c,&mut remaining)?;}
                if let Some(before)=c.before{p.prior_owners.insert(id,before.clone());}
                for bytes in c.proof.pages.iter().copied().chain([c.proof.resource]).chain(c.proof.observations.iter().map(|o|o.evidence)){p.pin(bytes,&mut remaining)?;}
            }
            let deleted=if let Some(proof)=&inputs.deleted{
                delta.extend(p.deletions(book,w,&graph,&base,proof,&mut remaining)?);
                if !candidates.is_empty(){delta.sort_unstable_by_key(|row|row.0);}
                proof.before
            }else{&[]};
            drop(graph);
            if p.retained.len()!=j.retained.len(){return Err(Denied::Blocked.into());}
            if !partial{
                let expected=if maintenance{base.pointer("/roots/availability")}else{Some(&Value::Null)};
                if p.head.pointer("/roots/availability")!=expected{return Err(Denied::InventoryMismatch.into())}
            }
            if maintenance && deleted.is_empty() && base.pointer("/roots/ownership")!=p.head.pointer("/roots/ownership"){return Err(Denied::InventoryMismatch.into())}
            if candidates.iter().flat_map(|c|c.after.instances()).any(|copy|p.retained.contains_key(&copy.evidence)||book.published.get(&g.stage).is_some_and(|prior|prior.retention.copies.contains_key(&copy.evidence))){
                return Err(Denied::EvidenceMismatch.into());
            }
            let reach=reach::collect(&base,&p,candidates,deleted,policies,partial.then_some((&j.members,&delta)))?;
            let delta_root=if partial && !delta.is_empty(){Some(digest(&p.manifest,"delta_root")?.to_owned())}else{dispatch::ordered_root(delta)?};
            let acks=if delta_root.is_none(){vec!["stage"]}else{vec!["stage","registry"]};
            let revision=reader.predecessor.checked_add(1).ok_or(Denied::InvalidIndex)?;
            let deployment=counter(&base,"deployment")?+u64::from(!maintenance && !partial);
            if revision>MAX_COUNTER || p.checkpoint.get("affected")!=Some(&json!(affected)) || counter(&p.head,"deployment")?!=deployment || counter(&p.head,"ownership_epoch")?!=epoch || p.manifest!=json!({"acks":acks,"stage":g.stage,"operation":w.open.operation,"revision":revision,"predecessor":reader.predecessor,"predecessor_head":w.base.head,"candidate_head":hash(&p.head)?,"checkpoint":hash(&p.checkpoint)?,"membership_generation":w.membership_generation,"ownership_epoch":w.base.ownership_epoch,"delta_root":delta_root,"inventory":digest(&p.manifest,"inventory")?}){return Err(Denied::IntentMismatch.into());}
            p.walk.admit(reach,&j.inventory,remaining)?;
            let cursor=p.progress(w)?;
            s.ledger.as_mut().and_then(|b|b.operations.get_mut(&g.stage)).ok_or(Error::Recovery)?.journal.prepared=Some(p);
            s.writer_changed=true;
            Ok(cursor)
        })
    }
}
