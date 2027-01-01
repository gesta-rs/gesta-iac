use super::{
    Error, Expected, MAX_DEPTH, MAX_FRAME, Map, Slot, Value, field, fields, index_pages, prove,
    transport,
};
use crate::{
    dispatch::{CheckpointBasis, JournalReader},
    ownership::Owner,
};
use sha2::{Digest, Sha256};

/// A sealed evidence frame and the physical id independently observed by the provider.
pub struct CopyObservation<'a> {
    pub evidence: &'a [u8],
    pub physical_id: &'a str,
}

/// Canonical public objects and private frames for a single candidate owner.
/// Supply the current observation first, followed by old copies in owner order.
pub struct CheckpointProof<'a> {
    pub checkpoint: &'a [u8],
    pub head: &'a [u8],
    pub pages: &'a [&'a [u8]],
    pub resource: &'a [u8],
    /// For cleanup only, the predecessor head and its sealed resource frame.
    /// Include the predecessor resource path in `pages`.
    pub cleanup_prior: Option<(&'a [u8], &'a [u8])>,
    pub observations: &'a [CopyObservation<'a>],
}

fn pinned(bytes: &[u8], digest: &str) -> Result<Value, Error> {
    if bytes.len() > 4096 {
        return Err(Error::TooLarge);
    }
    if !transport::matches_digest(digest, &Sha256::digest(bytes)) {
        return Err(Error::InvalidIndex);
    }
    Ok(transport::parse(bytes)?)
}

impl CheckpointProof<'_> {
    pub(crate) fn verify(
        &self,
        reader: &JournalReader<'_>,
        basis: CheckpointBasis<'_>,
        approved: &Map,
        digests: (&str, &str),
        owner: &Owner,
    ) -> Result<(), Error> {
        let id = owner.resource();
        let action = match basis {
            CheckpointBasis::Journal(_, _, journal) => field(journal, "action")?.text()?,
            CheckpointBasis::Satisfied(_) => "noop",
            CheckpointBasis::Retained => "retain",
        };
        if field(approved, "resource")?.text()?.parse() != Ok(id)
            || owner.stage() != reader.plan.stage()
            || owner.token().as_str() != field(approved, "type")?.text()?
            || (!matches!(action, "update" | "noop")
                && owner.operation() != reader.plan.operation())
            || self.observations.len() != owner.instances().len()
            || self.observations.is_empty()
        {
            return Err(Error::EvidenceMismatch);
        }
        if matches!(action, "cleanup" | "retain") != self.cleanup_prior.is_some() {
            return Err(Error::IntentMismatch);
        }
        if self.resource.len() > MAX_FRAME
            || self.cleanup_prior.is_some_and(|(_, frame)| frame.len() > MAX_FRAME)
            || self.pages.len()
                > (5 + usize::from(self.cleanup_prior.is_some())
                    + (2 + usize::from(action == "noop")) * self.observations.len())
                    * MAX_DEPTH
            || self.observations.iter().any(|o| o.evidence.len() > MAX_FRAME)
        {
            return Err(Error::TooLarge);
        }
        let checkpoint = pinned(self.checkpoint, digests.0)?;
        let head = pinned(self.head, digests.1)?;
        let [stage, revision, _, _, roots] =
            fields(&head, ["stage", "revision", "deployment", "ownership_epoch", "roots"])?;
        let [resources, evidence, ownership, _] =
            fields(roots, ["resources", "evidence", "ownership", "availability"])?;
        let [
            _,
            _,
            binding,
            capacity,
            _,
            evidence_root,
            _,
            journal_root,
            _,
            _,
            operation,
            _,
            plan,
            predecessor,
            _,
            _,
            checkpoint_stage,
            store,
        ] = fields(
            &checkpoint,
            [
                "affected",
                "availability",
                "binding_generation",
                "capacity",
                "dirty",
                "evidence_root",
                "graph_generation",
                "journal_root",
                "membership_generation",
                "obligations_root",
                "operation",
                "ownership_epoch",
                "plan_root",
                "predecessor_head",
                "resolution_root",
                "result",
                "stage",
                "store",
            ],
        )?;
        if stage != &reader.plan.stage().to_string()
            || checkpoint_stage != stage
            || operation != &reader.plan.operation().to_string()
            || store != &reader.binding.store().to_string()
            || transport::counter(binding)? != reader.binding.generation()
            || predecessor != field(approved, "recorded_basis")?.text()?
            || Some(transport::counter(revision)?) != reader.predecessor.checked_add(1)
            || plan.as_str() != reader.plan.root()
            || *capacity != serde_json::to_value(reader.reservation).map_err(|_| Error::Capacity)?
        {
            return Err(Error::IntentMismatch);
        }
        let pages = index_pages(self.pages)?;
        let observed = match basis {
            CheckpointBasis::Journal(entry, deletion, journal) => {
                let check_dispatches = |root: &Value| {
                    for e in std::iter::once(entry).chain(deletion) {
                        let check = |row: &Value| {
                            if *row
                                != serde_json::to_value(e).map_err(|_| Error::JournalIdentity)?
                            {
                                return Err(Error::JournalIdentity);
                            }
                            Ok(())
                        };
                        prove(&pages, root, e.dispatch, Expected::Selected(&check), None, None, 1)?;
                    }
                    Ok(())
                };
                prove(
                    &pages,
                    journal_root,
                    entry.resource,
                    Expected::Selected(&check_dispatches),
                    None,
                    None,
                    1,
                )?;
                field(journal, "observed")?
            }
            CheckpointBasis::Retained => field(approved, "prior")?,
            CheckpointBasis::Satisfied(base) => {
                let roots = base.get("roots").ok_or(Error::InvalidIndex)?;
                prove(
                    &pages,
                    roots.get("resources").ok_or(Error::InvalidIndex)?,
                    id,
                    Expected::Frame(self.resource),
                    None,
                    None,
                    1,
                )?;
                prove(
                    &pages,
                    roots.get("ownership").ok_or(Error::InvalidIndex)?,
                    id,
                    Expected::Owner(owner.generation()),
                    None,
                    None,
                    1,
                )?;
                field(approved, "prior")?
            }
        };
        prove(&pages, resources, id, Expected::Frame(self.resource), None, None, 1)?;
        prove(&pages, ownership, id, Expected::Owner(owner.generation()), None, None, 1)?;
        let record = reader.key.open(self.resource, &Slot::new("resource", id, None)?)?;
        let resource = record.payload()?;
        let current = field(resource, "current")?;
        let old = field(resource, "old")?.array()?;
        if let Some((head, frame)) = self.cleanup_prior {
            let prior = pinned(head, super::digest(predecessor)?)?;
            let roots = prior.get("roots").ok_or(Error::InvalidIndex)?;
            // A mixed deployment can add observations to the checkpoint.
            // The stage checks the complete evidence transition across all resources.
            prove(
                &pages,
                roots.get("resources").ok_or(Error::InvalidIndex)?,
                id,
                Expected::Frame(frame),
                None,
                None,
                1,
            )?;
            let previous = reader.key.open(frame, &Slot::new("resource", id, None)?)?;
            let previous = previous.payload()?;
            let target = field(approved, "prior")?;
            let copies = field(previous, "old")?.array()?;
            if copies.len() != old.len() + 1
                || !copies.iter().filter(|copy| *copy != target).eq(old)
                || previous
                    .iter()
                    .any(|(name, value)| name != "old" && resource.get(name) != Some(value))
            {
                return Err(Error::EvidenceMismatch);
            }
        } else if current != observed {
            return Err(Error::EvidenceMismatch);
        }
        if field(resource, "type")? != field(approved, "type")?
            || old.len() + 1 != owner.instances().len()
            || (action == "replace_create_first" && !old.contains(field(approved, "prior")?))
            || (action == "create_replacement"
                && old.iter().any(|v| {
                    v.map().is_ok_and(|m| m.get("instance") == approved.get("prior_instance"))
                }))
            || (action == "create" && !old.is_empty())
        {
            return Err(Error::EvidenceMismatch);
        }
        let slot = Slot::new("evidence", id, None)?;
        for ((copy, pointer), observation) in
            std::iter::once(current).chain(old).zip(owner.instances()).zip(self.observations)
        {
            let expected = Expected::Frame(observation.evidence);
            prove(&pages, evidence, pointer.evidence, expected, None, None, 1)?;
            if let CheckpointBasis::Satisfied(base) = basis {
                let prior =
                    base.get("roots").and_then(|r| r.get("evidence")).ok_or(Error::InvalidIndex)?;
                if prior != evidence {
                    prove(&pages, prior, pointer.evidence, expected, None, None, 1)?;
                }
            }
            if evidence != evidence_root {
                prove(&pages, evidence_root, pointer.evidence, expected, None, None, 1)?;
            }
            let frame = reader.key.open(observation.evidence, &slot)?;
            let observed = frame.payload()?;
            let copy = copy.map()?;
            for name in ["type", "stage", "resource", "scope"] {
                if field(observed, name)? != field(approved, name)? {
                    return Err(Error::EvidenceMismatch);
                }
            }
            if field(observed, "owner_generation")?.uint()? != owner.generation()
                || field(observed, "evidence")?.text()?.parse() != Ok(pointer.evidence)
                || field(observed, "instance")?.text()?.parse() != Ok(pointer.id)
                || field(observed, "instance")? != field(copy, "instance")?
                || field(observed, "lookup")? != field(copy, "lookup")?
                || field(observed, "physical_id")?.text()? != observation.physical_id
            {
                return Err(Error::EvidenceMismatch);
            }
        }
        Ok(())
    }
}
