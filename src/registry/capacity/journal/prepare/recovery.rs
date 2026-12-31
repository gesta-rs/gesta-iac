use super::{
    Action, Denied, Error, Grant, Published, Refusal, Registry, Value, counter, digest, dispatch,
    transport, version,
};
use crate::{
    capacity::FrozenPlan, dispatch::RecoveredExisting, identity::DispatchId, record::MAX_FRAME,
};

impl Published {
    pub(super) fn object(&self, id: &str) -> Result<Vec<u8>, Denied> {
        self.objects.read(id)
    }
    fn frame(&self, entry: &Value) -> Result<Vec<u8>, Denied> {
        frame(entry, |id| self.object(id))
    }
}

pub(super) fn frame(
    entry: &Value,
    read: impl FnOnce(&str) -> Result<Vec<u8>, Denied>,
) -> Result<Vec<u8>, Denied> {
    let size = counter(entry, "length")?;
    if !(1..=MAX_FRAME as u64).contains(&size) {
        return Err(Denied::InvalidIndex);
    }
    let id = digest(entry, "version")?;
    let bytes = read(id)?;
    if bytes.len() as u64 != size || version(&bytes) != id {
        return Err(Denied::InvalidIndex);
    }
    Ok(bytes)
}

impl Registry {
    /// Rebuild the admitted plan from the takeover grant alone. Verify every
    /// page and prerequisite against the root frozen before dispatch.
    pub fn recover_plan(
        &self,
        g: &Grant,
        clock: impl FnOnce() -> u64,
    ) -> Result<FrozenPlan, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            let operation = g.operation.ok_or(Error::OutsideScope)?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            book.require_admission(g.stage, operation)?;
            let w = book.operations.get(&g.stage).ok_or(Error::Recovery)?;
            let frozen = w.frozen.as_ref().ok_or(Error::Recovery)?;
            let plan = match &frozen.plan_root {
                Some(root) => FrozenPlan::restore(g.stage, operation, root, &w.plan_pages)?,
                None => FrozenPlan::empty(g.stage, operation),
            };
            book.checked(g, &plan)?;
            Ok(plan)
        })
    }

    /// Recover one existing-copy approval and its predecessor proof. The bound
    /// resource selects the index paths, never a caller-supplied object digest.
    /// A reserved successor can be read before its journal exists. It still
    /// requires a verified deletion before it can be recorded or dispatched.
    pub fn recover_existing_input(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        id: DispatchId,
        clock: impl FnOnce() -> u64,
    ) -> Result<RecoveredExisting, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Observe, plan.operation(), None, None)?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            let w = book.checked(g, plan)?;
            let step = plan.dispatch(id).ok_or(Denied::MissingObject)?;
            let binding = w
                .journal
                .existing
                .get(&step.resource)
                .filter(|b| b.includes(id))
                .ok_or(Denied::Blocked)?;
            let encoded = match w.journal.slots.get(&id) {
                Some(slot) => &slot.intent,
                None if step.requires == Some(binding.first) => binding
                    .replacement
                    .as_ref()
                    .and_then(|h| h.successor_intent.as_ref())
                    .ok_or(Denied::MissingObject)?,
                None => w
                    .journal
                    .reductions
                    .get(&id)
                    .and_then(|r| r.intent.as_ref())
                    .ok_or(Denied::MissingObject)?,
            };
            let intent = transport::decode(encoded).map_err(Denied::from)?;
            if intent.len() != step.length || version(&intent) != step.version {
                return Err(Denied::IntentMismatch.into());
            }
            let prior = book.published.get(&g.stage).ok_or(Denied::MissingObject)?;
            if prior.base != w.base {
                return Err(Refusal::StalePlan.into());
            }
            let owner = book.published_owner(step.resource).ok_or(Denied::StaleOwner)?;
            let evidence_id = binding.evidence;
            if owner.stage() != g.stage
                || !owner.instances().iter().any(|copy| copy.evidence == evidence_id)
            {
                return Err(Denied::StaleOwner.into());
            }
            let roots = prior.head.get("roots").ok_or(Denied::InvalidIndex)?;
            let root = |name: &str| roots.get(name).ok_or(Denied::InvalidIndex);
            let mut pages = Vec::new();
            let read = |hash: &str| prior.object(hash);
            let resource = prior.frame(&dispatch::read_path(
                root("resources")?,
                step.resource,
                read,
                Some(&mut pages),
            )?)?;
            let generation =
                dispatch::read_path(root("ownership")?, step.resource, read, Some(&mut pages))?;
            if generation.as_u64() != Some(owner.generation()) {
                return Err(Denied::StaleOwner.into());
            }
            let evidence = prior.frame(&dispatch::read_path(
                root("evidence")?,
                evidence_id,
                read,
                Some(&mut pages),
            )?)?;
            Ok(RecoveredExisting {
                intent,
                head: transport::canonical(&prior.head).map_err(Denied::from)?,
                pages,
                resource,
                evidence,
                evidence_id,
            })
        })
    }
}
