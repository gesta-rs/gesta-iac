use super::{Denied, Error, Journal, Ledger, Stored, Work, field};
use crate::{
    dispatch::{Existing, JournalEntry, JournalReader, VerifiedJournal, replacement_pair},
    identity::{DispatchId, InstanceId},
    record::{Map, Record, Value, transport},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Binding {
    pub first: DispatchId,
    pub evidence: crate::identity::EvidenceId,
    pub(super) copies: Vec<InstanceId>,
    pub replacement: Option<Hold>,
}
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Hold {
    successor: Option<DispatchId>,
    pub successor_intent: Option<String>,
    pub(super) instance: InstanceId,
    pub outcome: u64,
    pub locator: u64,
    pub encoded: u64,
}

impl Ledger {
    pub(in crate::registry::capacity) fn bound_instance(&self, id: InstanceId) -> bool {
        self.operations.values().any(|w| {
            (!w.closing() || w.journal.prepared()) && w.journal.instances().any(|i| i == id)
        })
    }
    pub(super) fn check_instances(
        &self,
        stage: crate::identity::StageId,
        resource: crate::identity::ResourceId,
        binding: &Binding,
    ) -> Result<(), Error> {
        if self.retired_resource(resource) {
            return Err(Denied::StaleOwner.into());
        }
        let prior = self.published_owner(resource);
        if prior.is_some_and(|owner| {
            owner.stage() != stage
                || !owner.instances().iter().map(|c| c.id).eq(binding.copies.iter().copied())
        }) {
            return Err(Denied::StaleOwner.into());
        }
        if binding.instances().any(|id| {
            self.bound_instance(id)
                || self.claims.0.rows().any(|r| r.instance == Some(id))
                || (prior.is_none() || !binding.copies.contains(&id)) && self.published_instance(id)
        }) {
            return Err(Error::DuplicateInstance);
        }
        Ok(())
    }
}
impl Journal {
    pub(in crate::registry::capacity) fn instances(&self) -> impl Iterator<Item = InstanceId> + '_ {
        self.existing.values().flat_map(|binding| {
            let released = self
                .reductions
                .get(&binding.first)
                .is_some_and(|r| r.release.state == crate::dispatch::ReleaseState::Confirmed);
            binding
                .copies
                .iter()
                .copied()
                .chain(binding.replacement.iter().filter(move |_| !released).map(|h| h.instance))
        })
    }
}
fn instance(copy: &Value) -> Result<InstanceId, Denied> {
    field(copy.map()?, "instance")?.text()?.parse().map_err(|_| Denied::IntentMismatch)
}

impl Binding {
    pub(super) fn new(
        first: DispatchId,
        resource: &Record,
        evidence: crate::identity::EvidenceId,
    ) -> Result<Self, Denied> {
        let p = resource.payload()?;
        let mut copies = vec![instance(field(p, "current")?)?];
        for old in field(p, "old")?.array()? {
            copies.push(instance(old)?);
        }
        Ok(Self { first, copies, evidence, replacement: None })
    }
    pub(super) fn reserve(
        &mut self,
        w: &Work,
        first: &Existing<'_>,
        p: &Map,
        successor: Option<&Existing<'_>>,
    ) -> Result<(), Error> {
        let step = first.plan.dispatch(first.dispatch).ok_or(Denied::MissingObject)?;
        let next = successor
            .map(|c| -> Result<Record, Error> {
                if c.binding != first.binding
                    || c.plan.root() != first.plan.root()
                    || c.plan.operation() != first.plan.operation()
                    || c.plan.stage() != first.plan.stage()
                {
                    return Err(Denied::IntentMismatch.into());
                }
                let other = first.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
                if other.resource != step.resource
                    || other.requires != Some(first.dispatch)
                    || other.action() != "create_replacement"
                {
                    return Err(Denied::DispatchConflict.into());
                }
                Ok(first.plan.open_intent(first.binding, first.key, c.dispatch, c.intent)?)
            })
            .transpose()?;
        let next = next.as_ref().map(Record::payload).transpose().map_err(Denied::from)?;
        replacement_pair(p, next)?;
        let id = instance(field(p, "proposal")?)?;
        if self.copies.contains(&id) {
            return Err(Error::DuplicateInstance);
        }
        if !first.plan.approves_create(step.resource, id) {
            return Err(Denied::IntentMismatch.into());
        }
        let mut hold = Hold {
            instance: id,
            successor: successor.map(|s| s.dispatch),
            successor_intent: successor
                .filter(|s| !w.journal.slots.contains_key(&s.dispatch))
                .map(|s| transport::encode(s.intent))
                .transpose()
                .map_err(Denied::from)?,
            outcome: 0,
            locator: 0,
            encoded: 0,
        };
        hold.charge(p, first.intent.len())?;
        if let (Some(c), Some(approval)) = (successor, next) {
            hold.charge(approval, c.intent.len())?;
        }
        w.check_limits(
            first.dispatch,
            step.resource,
            hold.outcome,
            hold.locator,
            0,
            usize::try_from(hold.encoded).map_err(|_| Denied::Capacity)?,
        )?;
        self.replacement = Some(hold);
        Ok(())
    }
    fn instances(&self) -> impl Iterator<Item = InstanceId> + '_ {
        self.copies.iter().copied().chain(self.replacement.iter().map(|h| h.instance))
    }
    pub(super) fn can_retain(&self, instance: InstanceId) -> bool {
        match self.copies.split_first() {
            Some((current, [])) => *current == instance,
            Some((_, old)) => old.contains(&instance),
            None => false,
        }
    }
    pub(super) fn includes(&self, id: DispatchId) -> bool {
        self.first == id || self.replacement.as_ref().and_then(|h| h.successor) == Some(id)
    }
    pub(super) fn valid_slot(&self, slot: &Stored, slots: &BTreeMap<DispatchId, Stored>) -> bool {
        let id = slot.entry.dispatch;
        let instance = slot.resolution.instance;
        let Some(hold) = &self.replacement else {
            return id == self.first
                && self.copies.contains(&instance)
                && matches!(slot.resolution.action.as_str(), "update" | "delete" | "cleanup");
        };
        match slot.resolution.action.as_str() {
            "update" => {
                matches!(slot.resolution.mode.as_str(), "reduced" | "refused")
                    && hold.successor.is_none()
                    && id == self.first
                    && self.copies.first() == Some(&instance)
            }
            "replace_create_first" => {
                hold.successor.is_none() && id == self.first && instance == hold.instance
            }
            "replace_delete_first" => {
                hold.successor.is_some()
                    && id == self.first
                    && self.copies.first() == Some(&instance)
            }
            "create_replacement" => {
                hold.successor == Some(id)
                    && instance == hold.instance
                    && slots.get(&self.first).is_some_and(|s| {
                        s.entry.outcome == "deleted_prior"
                            && s.entry.resource == slot.entry.resource
                    })
            }
            _ => false,
        }
    }
}
impl Hold {
    fn charge(&mut self, p: &Map, intent: usize) -> Result<(), Denied> {
        let bounds = field(p, "provider_bounds")?.map()?;
        let outcome = field(bounds, "outcome_bytes")?.uint()?;
        let locator = field(bounds, "locator_bytes")?.uint()?;
        let target = if field(p, "action")?.text()? == "replace_delete_first" {
            "prior"
        } else {
            "proposal"
        };
        if outcome == 0
            || locator == 0
            || field(field(p, target)?.map()?, "lookup")?.bytes()?.len() as u64 > locator
        {
            return Err(Denied::Capacity);
        }
        self.outcome += outcome;
        self.locator += locator;
        self.encoded += 4 * ((intent as u64).div_ceil(3) + outcome.div_ceil(3));
        Ok(())
    }
}

// A public outcome alone is not evidence. Reopen the exact deletion from this
// operation before accepting or sending the creation, including after takeover.
pub(super) struct Deletion {
    entry: JournalEntry,
    intent: Vec<u8>,
    frame: Vec<u8>,
}
impl Deletion {
    pub(super) fn load(w: &Work, c: &Existing<'_>) -> Result<Option<Self>, Error> {
        let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
        if step.action() != "create_replacement" {
            return Ok(None);
        }
        let id = step.requires.ok_or(Denied::Blocked)?;
        let slot = w.journal.slots.get(&id).ok_or(Denied::Blocked)?;
        if slot.entry.outcome != "deleted_prior" || slot.admitted_by.is_none() {
            return Err(Denied::Blocked.into());
        }
        Ok(Some(Self {
            entry: slot.entry.clone(),
            intent: transport::decode(&slot.intent).map_err(Denied::from)?,
            frame: transport::decode(&slot.frame).map_err(Denied::from)?,
        }))
    }
}
pub(super) fn open<'a>(
    reader: &'a JournalReader<'a>,
    entry: &'a JournalEntry,
    c: &Existing<'_>,
    frame: &[u8],
    deletion: Option<&Deletion>,
    reduced: bool,
) -> Result<VerifiedJournal<'a>, Denied> {
    if let Some(d) = deletion {
        let prior = reader.open(&d.entry, &d.intent, &d.frame, &[])?;
        reader.open(entry, c.intent, frame, &[&prior])
    } else {
        reader.open_effective(entry, c.intent, frame, &[], reduced)
    }
}
