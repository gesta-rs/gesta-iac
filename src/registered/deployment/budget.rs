use super::{Batch, Bounds, Budget, Error, Limit, field, registry};
use crate::{
    capacity::Costs,
    record::{MAX_FRAME, RecordKey},
};

const EMERGENCY_SLOT: u64 = 4096;
const DIGEST: u64 = 64;
// Head, checkpoint and publication manifest each have their own bounded slot.
const HEADERS: u64 = 3 * 4096;
// Each immutable tree has 32-byte keys, at most a length and digest per value,
// and 256-way pages. Allow for JSON, branch links, a page digest, inventory
// references and base64 proof pins as well as the leaf row itself.
const INDEX_ROW: u64 = 512;

fn add(total: &mut u64, bytes: u64) -> Result<(), registry::Error> {
    *total = total.checked_add(bytes).ok_or(Limit::Overflow)?;
    Ok(())
}

fn times(n: u64, bytes: u64) -> Result<u64, registry::Error> {
    n.checked_mul(bytes).ok_or_else(|| Limit::Overflow.into())
}

fn encoded(bytes: u64) -> Result<u64, registry::Error> {
    times(bytes.div_ceil(3), 4)
}

fn pin(total: &mut u64, frame: &[u8]) -> Result<(), registry::Error> {
    add(total, encoded(frame.len() as u64)?)?;
    add(total, DIGEST)
}

impl Batch<'_> {
    pub(super) fn preflight(
        &self,
        key: &RecordKey<'_>,
        budget: Budget,
        costs: Costs,
    ) -> Result<Bounds, Error> {
        let plan = self.approvals.plan();
        let mut bounds = Bounds {
            engine_bytes: budget.publication_bytes,
            emergency_bytes: budget.emergency_bytes,
            provider_outcomes: 0,
            recovery_locators: 0,
            index: costs.required(plan.resources()).map_err(registry::Error::from)?,
        };
        if budget.emergency_bytes < EMERGENCY_SLOT {
            return Err(registry::Error::Capacity(Limit::Underquoted).into());
        }
        for page in plan.pages.values() {
            add(&mut bounds.engine_bytes, page.len() as u64)?;
            add(&mut bounds.engine_bytes, DIGEST)?;
        }
        let mut publication = HEADERS;
        let mut updates_only = true;
        for (&resource, (_, frame)) in &self.policies {
            key.open(frame, &crate::record::Slot::new("resource", resource, None)?)?;
            pin(&mut publication, frame)?;
            add(&mut publication, INDEX_ROW)?;
        }
        for &id in self.approvals.order() {
            let intent = self.approvals.intent(id).ok_or(Error::Inventory)?;
            let record = plan.open_intent(&self.pin.binding, key, id, intent)?;
            let data = record.payload()?;
            let limits = field(data, "provider_bounds")?.map()?;
            let outcome = field(limits, "outcome_bytes")?.uint()?;
            let locator = field(limits, "locator_bytes")?.uint()?;
            if outcome > MAX_FRAME as u64 || locator > MAX_FRAME as u64 {
                return Err(registry::Error::Capacity(Limit::TooLarge).into());
            }
            // The immutable journal ledger keeps pending, unknown and terminal
            // versions until release. The local proof pins only the latest one.
            add(&mut bounds.provider_outcomes, times(3, outcome)?)?;
            add(&mut bounds.recovery_locators, locator)?;
            pin(&mut bounds.engine_bytes, intent)?;
            let encoded_outcome = encoded(outcome)?;
            add(&mut bounds.engine_bytes, encoded_outcome)?;
            add(&mut bounds.engine_bytes, DIGEST)?;

            // The observed copy is contained in the bounded journal. Evidence
            // repeats scope and lookup and may carry a physical locator too.
            updates_only &= field(data, "action")?.text()? == "update";
            add(&mut publication, encoded_outcome)?;
            add(&mut publication, encoded(field(data, "scope")?.bytes()?.len() as u64)?)?;
            add(&mut publication, times(2, encoded(locator)?)?)?;
            // Resource/evidence envelopes, journal paths and ownership delta,
            // dirty, resolution, obligation and affected rows, plus inventory.
            add(&mut publication, 4 * 2048)?;
        }
        // New resource, ownership, availability and both evidence trees.
        add(&mut publication, times(plan.resources(), 5 * INDEX_ROW)?)?;
        for row in self.bound.entries().filter(|row| plan.contains(row.resource)) {
            // Upstream includes unchanged dependencies absent from the intent.
            add(&mut publication, times(row.upstream.len() as u64, 48)?)?;
        }
        for (&resource, owner) in &self.owners {
            for (i, copy) in owner.instances().iter().enumerate() {
                let (frame, evidence) =
                    self.basis.frames(resource, copy.evidence).ok_or(Error::Inventory)?;
                if i == 0 {
                    pin(&mut publication, frame)?;
                }
                pin(&mut publication, evidence)?;
                // Before and after ownership rows both carry each held copy.
                add(&mut publication, INDEX_ROW)?;
            }
        }
        // Insertions and removals can move separators and touch siblings
        // outside the prior proof. Cover old and new resource/owner trees,
        // plus the evidence intermediate root before retirement.
        let mut paths = times(self.prior_resources, 4 * INDEX_ROW)?;
        add(&mut paths, times(self.prior_copies, 3 * INDEX_ROW)?)?;
        if updates_only {
            // In-place updates cannot split or merge pages. Charge both paths
            // with room for a wider length counter, capped at the dense bound
            // because different proofs can share pages.
            let mut sparse = 0;
            for page in self.basis.proof_pages() {
                add(&mut sparse, times(2, encoded(page.len() as u64)?)?)?;
                add(&mut sparse, 2 * DIGEST + 16)?;
                if sparse >= paths {
                    break;
                }
            }
            paths = paths.min(sparse);
        }
        add(&mut bounds.engine_bytes, paths)?;
        add(&mut bounds.engine_bytes, self.basis.availability_bytes)?;
        if publication > budget.publication_bytes {
            return Err(registry::Error::Capacity(Limit::Underquoted).into());
        }
        Ok(bounds)
    }
}
