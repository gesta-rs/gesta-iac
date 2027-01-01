use super::{
    CopyDisposition, Denied, Error, ObservedCandidate, Prepared, Work, closed::RetainedCopy,
    digest, field, graph::Graph, transport, version,
};
use crate::{
    dispatch::{CheckpointBasis, PriorProof},
    ownership::Owner,
    registry::capacity::Ledger,
};
use serde_json::{Value, json};

impl Prepared {
    pub(super) fn retain(
        &mut self,
        book: &Ledger,
        w: &Work,
        graph: &Graph<'_>,
        before: &Owner,
        survivor: Option<&ObservedCandidate<'_>>,
        remaining: &mut u64,
    ) -> Result<Value, Error> {
        let id = before.resource();
        let reader = graph.reader;
        let stage = reader.binding.stage();
        let bound = w.journal.existing.get(&id).ok_or(Denied::StaleOwner)?;
        let held = w.journal.retained.get(&bound.first).ok_or(Denied::Blocked)?;
        if book.published_owner(id) != Some(before)
            || bound.replacement.is_some()
            || before.stage() != stage
            || held.resolution.action != "retain"
            || held.resolution.mode != "approved"
            || !before.instances().iter().map(|c| c.id).eq(bound.copies.iter().copied())
        {
            return Err(Denied::StaleOwner.into());
        }
        *remaining = remaining.checked_sub(held.intent.len() as u64).ok_or(Denied::Capacity)?;
        let intent = reader.plan.open_intent(
            reader.binding,
            reader.key,
            bound.first,
            &transport::decode(&held.intent).map_err(Denied::from)?,
        )?;
        let approval = intent.payload().map_err(Denied::from)?;
        let target = before
            .instances()
            .iter()
            .find(|c| c.evidence == bound.evidence && c.id == held.resolution.instance)
            .ok_or(Denied::StaleOwner)?;
        if field(approval, "action")?.text().map_err(Denied::from)? != "retain"
            || field(approval, "instance")?.text().map_err(Denied::from)?.parse() != Ok(target.id)
            || field(approval, "type")?.text().map_err(Denied::from)? != before.token().as_str()
        {
            return Err(Denied::IntentMismatch.into());
        }
        for dependency in field(approval, "dependencies")?.array().map_err(Denied::from)? {
            let dispatch =
                dependency.text().map_err(Denied::from)?.parse().map_err(|_| Denied::Blocked)?;
            if !w.journal.no_call(dispatch)
                && !matches!(graph.get(dispatch)?.entry().outcome.as_str(), "observed" | "deleted")
            {
                return Err(Denied::Blocked.into());
            }
        }
        let published = book.published.get(&stage).ok_or(Denied::StaleOwner)?;
        if published.retention.copies.contains_key(&target.evidence) {
            return Err(Denied::StaleOwner.into());
        }
        let frames = published.prior_frames(book, stage, id, target.evidence)?;
        let pages: Vec<_> = frames.pages.iter().map(Vec::as_slice).collect();
        PriorProof {
            head: &transport::canonical(&published.head).map_err(Denied::from)?,
            resource: &frames.resource,
            evidence: &frames.evidence,
            evidence_id: target.evidence,
            pages: &pages,
        }
        .verify(reader.key, &w.base, approval)?;
        let after = survivor.map(|c| c.after);
        if let Some(c) = survivor {
            if c.before != Some(before)
                || before.instances().first() == Some(target)
                || c.after.generation() != before.generation()
                || !before.instances().iter().filter(|p| p.id != target.id).eq(c.after.instances())
            {
                return Err(Denied::StaleOwner.into());
            }
            c.proof.verify(
                reader,
                CheckpointBasis::Retained,
                approval,
                (digest(&self.manifest, "checkpoint")?, digest(&self.manifest, "candidate_head")?),
                c.after,
            )?;
        } else if before.instances().len() != 1 {
            return Err(Denied::StaleOwner.into());
        }
        let disposition = CopyDisposition::retained(before, w.open.operation, target);
        self.pin(&frames.evidence, remaining)?;
        let row = json!({"before":before,"after":after,"disposition":disposition});
        if self
            .retained
            .insert(
                target.evidence,
                RetainedCopy { disposition, version: version(&frames.evidence) },
            )
            .is_some()
        {
            return Err(Denied::StaleOwner.into());
        }
        Ok(row)
    }
}
