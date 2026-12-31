use super::{
    CopyDisposition, Denied, Error, Prepared, Value, Work, counter, field, graph::Graph, json,
};
use crate::{dispatch::DeletionProof, identity::ResourceId, registry::capacity::Ledger};

impl Prepared {
    pub(super) fn deletions(
        &mut self,
        book: &Ledger,
        w: &Work,
        graph: &Graph<'_>,
        base: &Value,
        proof: &DeletionProof<'_>,
        remaining: &mut u64,
    ) -> Result<Vec<(ResourceId, Value)>, Error> {
        let reader = graph.reader;
        let roots = self.head.get("roots").ok_or(Denied::InvalidIndex)?;
        if self.head.as_object().is_none_or(|o| o.len() != 5)
            || roots.as_object().is_none_or(|o| o.len() != 4)
            || self.head.get("stage") != Some(&json!(reader.binding.stage()))
            || counter(&self.head, "revision")? != reader.predecessor + 1
            || counter(base, "ownership_epoch")? != w.base.ownership_epoch
        {
            return Err(Denied::IntentMismatch.into());
        }
        let mut delta = Vec::with_capacity(proof.before.len());
        for owner in proof.before {
            let id = owner.resource();
            let bound = w.journal.existing.get(&id).ok_or(Denied::StaleOwner)?;
            if w.journal.retained.contains_key(&bound.first) {
                delta.push((id, self.retain(book, w, graph, owner, None, remaining)?));
                self.prior_owners.insert(id, owner.clone());
                continue;
            }
            let slot = w.journal.slots.get(&bound.first).ok_or(Denied::Blocked)?;
            if slot.entry.resource != id
                || slot.resolution.action != "delete"
                || slot.entry.outcome != "deleted"
                || bound.replacement.is_some()
            {
                return Err(Denied::Blocked.into());
            }
            let verified = graph.get(bound.first)?;
            let approval = verified.approval().payload().map_err(Denied::from)?;
            let [copy] = owner.instances() else { return Err(Denied::StaleOwner.into()) };
            if owner.stage() != reader.binding.stage()
                || owner.token().as_str()
                    != field(approval, "type")?.text().map_err(Denied::from)?
                || owner.generation()
                    != field(approval, "owner_generation")?.uint().map_err(Denied::from)?
                || bound.copies.as_slice() != [copy.id]
                || copy.id != slot.resolution.instance
                || copy.evidence != bound.evidence
                || book.published_owner(id).is_some_and(|current| current != owner)
            {
                return Err(Denied::StaleOwner.into());
            }
            let disposition = CopyDisposition::Deleted { dispatch: bound.first, instance: copy.id };
            delta.push((id, json!({"before":owner,"after":null,"disposition":disposition})));
            self.prior_owners.insert(id, owner.clone());
        }
        if proof.pages.len() > proof.before.len().saturating_mul(9 * 16) {
            return Err(Denied::TooLarge.into());
        }
        for page in proof.pages {
            if page.len() > 65536 {
                return Err(Denied::TooLarge.into());
            }
            self.pin(page, remaining)?;
        }
        Ok(delta)
    }
}
