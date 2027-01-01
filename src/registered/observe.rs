use super::{Error, Providers, Writer};
use crate::{
    Cx, StageBinding,
    capacity::FrozenPlan,
    dispatch::{Error as Denied, RecoveryRequest, field},
    identity::DispatchId,
    record::{JournalIndex, Map, Slot, Value, transport},
    registry,
    resource::Adopt,
};
use sha2::{Digest, Sha256};

// Opening the journal already checked that the observed copy equals the proposal
// except for attrs. A reduced replacement must instead target the prior lookup.
fn check_proposal(approved: &Map, journal: &Map) -> Result<(), Error> {
    if field(journal, "type")? != field(approved, "type")?
        || field(journal, "prior")? != field(approved, "prior")?
    {
        return Err(Denied::IntentMismatch.into());
    }
    let proposal = field(approved, "proposal")?;
    let effective = field(journal, "proposed")?;
    if field(approved, "action")?.text()? == "replace_create_first"
        && field(journal, "action")?.text()? == "update"
    {
        // The journal's update invariant pins both instance and lookup to prior.
        for key in ["props", "safeguard"] {
            if field(effective.map()?, key)? != field(proposal.map()?, key)? {
                return Err(Denied::ProposalChanged.into());
            }
        }
    } else if field(approved, "action")? != field(journal, "action")? || proposal != effective {
        return Err(Denied::IntentMismatch.into());
    }
    Ok(())
}

impl Writer<'_> {
    /// Read the copy settled by an observed dispatch and confirm its physical id.
    /// This neither retries a mutation nor treats a journal result as fresh ownership.
    pub async fn observe(
        &self,
        binding: &StageBinding,
        providers: &Providers,
        plan: &FrozenPlan,
        id: DispatchId,
    ) -> Result<String, Error> {
        let stored = self.registry.read_dispatch(self.grant, plan, id, self.clock)?;
        self.grant.authorize(registry::Action::Observe, plan.operation(), None, None)?;
        if self.registry.resolve(self.grant.store, binding.address())?.as_ref() != Some(binding) {
            return Err(registry::Error::StaleBinding.into());
        }
        let entry = stored.entry;
        if !stored.admitted || entry.outcome != "observed" {
            return Err(Denied::Blocked.into());
        }
        let step = plan.dispatch(id).ok_or(Denied::MissingObject)?;
        if entry.dispatch != id
            || entry.stage != plan.stage()
            || entry.operation != plan.operation()
            || entry.resource != step.resource
            || entry.length != stored.frame.len() as u64
            || !transport::matches_digest(&entry.version, &Sha256::digest(&stored.frame))
        {
            return Err(Denied::JournalIdentity.into());
        }
        let intent = plan.open_intent(binding, self.key, id, &stored.intent)?;
        let approved = intent.payload()?;
        let mut index =
            JournalIndex::new(entry.stage, entry.operation, entry.resource, id, entry.predecessor);
        index.outcome = Some(entry.outcome.clone());
        let slot = Slot::new("journal", entry.resource, Some(&index))?;
        let record = self.key.open(&stored.frame, &slot)?;
        let journal = record.payload()?;
        check_proposal(approved, journal)?;
        let current = field(journal, "observed")?.map()?;
        let prior = match field(journal, "prior")? {
            Value::Null => None,
            copy => Some(copy.map()?),
        };
        let token = field(approved, "type")?.text()?;
        let row = self.registry.dispatch_declaration(self.grant, plan, id, self.clock)?;
        let declared = prior.unwrap_or(current);
        if row.resource() != entry.resource
            || row.key().segment.token.as_str() != token
            || field(declared, "instance")?.text()?.parse().ok() != row.instance()
        {
            return Err(Error::Inventory);
        }
        self.registry.check_writer(self.grant, self.clock)?;
        let result = probe(
            binding,
            providers,
            &entry,
            approved,
            journal,
            row.key().segment.name.as_str(),
            (&step.version, stored.attempt),
        )
        .await;
        self.registry.check_writer(self.grant, self.clock)?;
        result
    }
}

pub(super) async fn probe(
    binding: &StageBinding,
    providers: &Providers,
    entry: &crate::dispatch::JournalEntry,
    approved: &Map,
    journal: &Map,
    name: &str,
    (intent, attempt): (&str, u64),
) -> Result<String, Error> {
    if entry.outcome != "observed" {
        return Err(Denied::Blocked.into());
    }
    let token = field(approved, "type")?.text()?;
    let current = field(journal, "observed")?.map()?;
    let prior = match field(journal, "prior")? {
        Value::Null => None,
        copy => Some(copy.map()?),
    };
    let provider = providers
        .registered(token)
        .ok_or_else(|| Error::Invalid(format!("expected one journaled provider for {token}")))?;
    let action = field(journal, "action")?.text()?;
    let instance = field(current, "instance")?.text()?;
    let cx = Cx {
        address: binding.address().clone(),
        resource: Some(entry.resource),
        fqn: name.into(),
        instance_id: instance.into(),
        fresh: false,
        adopt: Adopt::No,
    };
    let request = RecoveryRequest {
        stage: entry.stage,
        operation: entry.operation,
        resource: entry.resource,
        dispatch: entry.dispatch,
        attempt,
        intent,
        action,
        instance: instance.parse().map_err(|_| Denied::JournalIdentity)?,
        scope: field(approved, "scope")?.bytes()?,
        lookup: field(current, "lookup")?.bytes()?,
        props: field(current, "props")?,
        prior: prior.map(|copy| field(copy, "attrs")).transpose()?,
    };
    let physical = provider.observe_copy(&cx, request).await?;
    let bounds = field(approved, "provider_bounds")?.map()?;
    if physical.len() as u64 > field(bounds, "locator_bytes")?.uint()? {
        return Err(Denied::Capacity.into());
    }
    // An update keeps the old copy. A create-first replacement coexists with it.
    if matches!(action, "update" | "replace_create_first") {
        let before = field(field(approved, "preflight")?.map()?, "physical_id")?.text()?;
        if (physical == before) != (action == "update") {
            return Err(Denied::StaleOwner.into());
        }
    }
    Ok(physical)
}
