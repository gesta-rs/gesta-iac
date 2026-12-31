use super::{Denied, Error, Published, Refusal, Registry, dispatch, recovery, transport};
use crate::{
    capacity::Base,
    dispatch::PriorProof,
    identity::{EvidenceId, ResourceId, StageBinding, StageId},
    registry::capacity::Ledger,
};
use std::collections::{BTreeMap, btree_map::Entry};

/// Sealed inputs from one clean predecessor. A dispatch must still authenticate
/// the records against its approved intent and obtain a permit.
pub struct DispatchBasis {
    head: Vec<u8>,
    resources: BTreeMap<ResourceId, ResourceProof>,
    pub(crate) availability_bytes: u64,
}

struct ResourceProof {
    generation: u64,
    resource: Vec<u8>,
    pages: Vec<Vec<u8>>,
    copies: BTreeMap<EvidenceId, EvidenceProof>,
}

struct EvidenceProof {
    evidence: Vec<u8>,
    pages: Vec<Vec<u8>>,
}

impl DispatchBasis {
    pub(crate) fn proof_pages(&self) -> impl Iterator<Item = &[u8]> {
        self.resources
            .values()
            .flat_map(|resource| {
                resource.pages.iter().chain(resource.copies.values().flat_map(|c| &c.pages))
            })
            .map(Vec::as_slice)
    }

    pub(crate) fn frames(&self, id: ResourceId, evidence: EvidenceId) -> Option<(&[u8], &[u8])> {
        let proof = self.resources.get(&id)?;
        Some((&proof.resource, &proof.copies.get(&evidence)?.evidence))
    }
    pub fn head(&self) -> &[u8] {
        &self.head
    }

    pub fn generation(&self, id: ResourceId) -> Option<u64> {
        Some(self.resources.get(&id)?.generation)
    }

    pub fn prior<T>(
        &self,
        id: ResourceId,
        evidence: EvidenceId,
        with: impl FnOnce(PriorProof<'_>) -> T,
    ) -> Option<T> {
        let resource = self.resources.get(&id)?;
        let copy = resource.copies.get(&evidence)?;
        let pages: Vec<_> = resource.pages.iter().chain(&copy.pages).map(Vec::as_slice).collect();
        Some(with(PriorProof {
            head: &self.head,
            pages: &pages,
            resource: &resource.resource,
            evidence: &copy.evidence,
            evidence_id: evidence,
        }))
    }
}

impl Registry {
    pub(crate) fn with_predecessor<T>(
        &self,
        g: &super::Grant,
        plan: &crate::capacity::FrozenPlan,
        clock: impl FnOnce() -> u64,
        build: impl FnOnce(&dyn Fn(&str) -> Result<Vec<u8>, Denied>) -> Result<T, Denied>,
    ) -> Result<T, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            let work = book.checked(g, plan)?;
            let prior = book.published.get(&g.stage);
            if prior.is_some_and(|p| p.base != work.base) {
                return Err(Refusal::StalePlan.into());
            }
            Ok(build(&|id| prior.ok_or(Denied::MissingObject)?.object(id))?)
        })
    }

    /// Read only the requested held copies, sharing resource and ownership paths
    /// across copies of the same resource. No reader pin survives this read.
    pub fn dispatch_basis(
        &self,
        binding: &StageBinding,
        base: &Base,
        targets: &[(ResourceId, EvidenceId)],
    ) -> Result<DispatchBasis, Error> {
        self.deployment_basis(binding, base, targets, &mut std::iter::empty())
    }

    pub(crate) fn deployment_basis(
        &self,
        binding: &StageBinding,
        base: &Base,
        targets: &[(ResourceId, EvidenceId)],
        affected: &mut dyn Iterator<Item = ResourceId>,
    ) -> Result<DispatchBasis, Error> {
        self.read(|s| {
            if s.resolve(binding.store(), binding.address())?.as_ref() != Some(binding) {
                return Err(Error::StaleBinding);
            }
            let stage = binding.stage();
            let book = s.ledger.as_ref();
            if s.pending.contains_key(&stage)
                || book.is_some_and(|b| b.operations.contains_key(&stage))
            {
                return Err(Error::Recovery);
            }
            let initial;
            let prior = match book.and_then(|b| b.published.get(&stage)) {
                Some(p) => p,
                None => {
                    initial = Published::initial(stage)?;
                    &initial
                }
            };
            if &prior.base != base {
                return Err(Refusal::StalePlan.into());
            }
            if base.dirty.root.is_some() {
                return Err(Error::Recovery);
            }
            Source { head: &prior.head, read: &|id| prior.object(id) }.collect(
                targets,
                affected,
                |id, evidence| {
                    held_generation(book.ok_or(Denied::StaleOwner)?, stage, id, evidence)
                },
            )
        })
    }
}

fn held_generation(
    book: &Ledger,
    stage: StageId,
    id: ResourceId,
    evidence: EvidenceId,
) -> Result<u64, Denied> {
    let owner = book.published_owner(id).ok_or(Denied::StaleOwner)?;
    if owner.stage() != stage || !owner.instances().iter().any(|copy| copy.evidence == evidence) {
        return Err(Denied::StaleOwner);
    }
    Ok(owner.generation())
}

pub(super) struct PriorFrames {
    pub(super) pages: Vec<Vec<u8>>,
    pub(super) resource: Vec<u8>,
    pub(super) evidence: Vec<u8>,
}

struct Source<'a> {
    head: &'a super::Value,
    read: &'a dyn Fn(&str) -> Result<Vec<u8>, Denied>,
}

impl DispatchBasis {
    pub(crate) fn from_pinned(
        head: &super::Value,
        base: &Base,
        snapshot: &crate::registered::Snapshot,
        targets: &[(ResourceId, EvidenceId)],
        affected: &mut dyn Iterator<Item = ResourceId>,
        read: &dyn Fn(&str) -> Result<Vec<u8>, Denied>,
    ) -> Result<Self, Error> {
        if super::hash(head)? != base.head
            || base.dirty.root.is_some()
            || base.ownership_epoch != snapshot.pin().ownership_epoch
        {
            return Err(Refusal::StalePlan.into());
        }
        Source { head, read }.collect(targets, affected, |id, e| {
            let owner = snapshot.owner(id).ok_or(Denied::StaleOwner)?;
            if !owner.instances().iter().any(|c| c.evidence == e) {
                return Err(Denied::StaleOwner);
            }
            Ok(owner.generation())
        })
    }
}

impl Source<'_> {
    fn collect(
        &self,
        targets: &[(ResourceId, EvidenceId)],
        affected: &mut dyn Iterator<Item = ResourceId>,
        generation: impl Fn(ResourceId, EvidenceId) -> Result<u64, Denied>,
    ) -> Result<DispatchBasis, Error> {
        let mut resources = BTreeMap::new();
        for &(id, evidence) in targets {
            let expected = generation(id, evidence)?;
            let proof = match resources.entry(id) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(self.resource_proof(id, expected)?),
            };
            if let Entry::Vacant(entry) = proof.copies.entry(evidence) {
                entry.insert(self.evidence_proof(evidence)?);
            }
        }
        // Failed creates can leave availability marks without a resource row.
        // A partial publication marks every affected resource, independent of
        // which calls failed. Price that exact edit while the pin is readable.
        let mut availability_bytes = 0u64;
        if let Some(root) = self.root("availability")?.as_str() {
            let mut marks: Vec<_> = affected.map(|id| (id, Some(()))).collect();
            if !marks.is_empty() {
                marks.sort_unstable_by_key(|row| row.0);
                marks.dedup_by_key(|row| row.0);
                let edit = dispatch::availability_index(Some(root), &marks, self.read)?;
                for page in edit.pages.values().chain(edit.predecessor.values()) {
                    // One base64 proof pin and its digest, plus inventory reference.
                    availability_bytes = (page.len() as u64)
                        .div_ceil(3)
                        .checked_mul(4)
                        .and_then(|bytes| bytes.checked_add(64 + 68))
                        .and_then(|bytes| availability_bytes.checked_add(bytes))
                        .ok_or(Refusal::Overflow)?;
                }
            }
        }
        Ok(DispatchBasis {
            head: transport::canonical(self.head).map_err(Denied::from)?,
            resources,
            availability_bytes,
        })
    }
    fn root(&self, name: &str) -> Result<&super::Value, Denied> {
        self.head.get("roots").and_then(|roots| roots.get(name)).ok_or(Denied::InvalidIndex)
    }

    fn resource_proof(&self, id: ResourceId, expected: u64) -> Result<ResourceProof, Denied> {
        let mut pages = Vec::new();
        let read = self.read;
        let entry = dispatch::read_path(self.root("resources")?, id, read, Some(&mut pages))?;
        let generation = dispatch::read_path(self.root("ownership")?, id, read, Some(&mut pages))?;
        if generation.as_u64() != Some(expected) {
            return Err(Denied::StaleOwner);
        }
        Ok(ResourceProof {
            generation: expected,
            resource: recovery::frame(&entry, read)?,
            pages,
            copies: BTreeMap::new(),
        })
    }

    fn evidence_proof(&self, evidence: EvidenceId) -> Result<EvidenceProof, Denied> {
        let mut pages = Vec::new();
        let read = self.read;
        let entry = dispatch::read_path(self.root("evidence")?, evidence, read, Some(&mut pages))?;
        Ok(EvidenceProof { evidence: recovery::frame(&entry, read)?, pages })
    }
}
impl Published {
    pub(super) fn prior_frames(
        &self,
        book: &Ledger,
        stage: StageId,
        id: ResourceId,
        evidence: EvidenceId,
    ) -> Result<PriorFrames, Denied> {
        let generation = held_generation(book, stage, id, evidence)?;
        let source = Source { head: &self.head, read: &|id| self.object(id) };
        let ResourceProof { mut pages, resource, .. } = source.resource_proof(id, generation)?;
        let copy = source.evidence_proof(evidence)?;
        pages.extend(copy.pages);
        Ok(PriorFrames { pages, resource, evidence: copy.evidence })
    }
}
