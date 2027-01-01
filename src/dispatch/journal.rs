use super::{Correlation, Error, JournalEntry, Recovery, Verdict, field};
use crate::{
    capacity::{FrozenPlan, Reservation},
    identity::{DispatchId, StageBinding},
    record::{JournalIndex, MAX_FRAME, Map, Record, RecordKey, Slot, Value, transport},
};
use sha2::{Digest, Sha256};
mod remote;
pub use remote::Settlement;

/// Validate a change of outcome, after checking for an exact replay by version.
pub fn check_transition(action: &str, previous: &str, next: &str) -> Result<(), Error> {
    let terminal = match action {
        "create" | "update" | "create_replacement" | "replace_create_first" => "observed",
        "replace_delete_first" => "deleted_prior",
        "cleanup" | "delete" => "deleted",
        _ => return Err(Error::InvalidTransition),
    };
    match previous {
        "pending" if next == "unknown" => Ok(()),
        "pending" | "unknown" if next == terminal || next == "failed" => Ok(()),
        "observed" | "deleted" | "deleted_prior" | "failed" => Err(Error::TerminalOutcome),
        _ => Err(Error::InvalidTransition),
    }
}

pub(crate) fn check_payload(
    p: &Map,
    reservation: Reservation,
    approved: &Map,
) -> Result<String, Error> {
    check_effective(p, reservation, approved, false)
}

fn check_effective(
    p: &Map,
    reservation: Reservation,
    approved: &Map,
    reduced: bool,
) -> Result<String, Error> {
    for name in ["type", "prior"] {
        if field(p, name)? != field(approved, name)? {
            return Err(Error::IntentMismatch);
        }
    }
    if reduced {
        if field(approved, "action")?.text()? != "replace_create_first"
            || field(p, "action")?.text()? != "update"
        {
            return Err(Error::IntentMismatch);
        }
        super::approval::check_update(
            field(approved, "prior")?.map()?,
            field(approved, "proposal")?.map()?,
            field(p, "proposed")?,
        )?;
    } else if field(p, "action")? != field(approved, "action")?
        || field(p, "proposed")? != field(approved, "proposal")?
    {
        return Err(Error::IntentMismatch);
    }
    let cap = field(p, "capacity")?.map()?;
    if field(cap, "id")?.text()?.parse() != Ok(reservation.id)
        || field(cap, "stage_bytes")?.uint()? != reservation.stage_bytes
        || field(cap, "index_bytes")?.uint()? != reservation.index_bytes
        || field(cap, "emergency_bytes")?.uint()? != reservation.emergency_bytes
    {
        return Err(Error::Capacity);
    }
    // Record validation checks that the prior is present exactly while owed.
    // No other copy belongs to this dispatch, even if another lane owes its cleanup.
    let cleanup = field(p, "cleanup")?.array()?;
    if !cleanup.is_empty()
        && (cleanup.len() != 1 || cleanup.first() != Some(field(approved, "prior_instance")?))
    {
        return Err(Error::JournalIdentity);
    }
    Ok(field(p, "outcome")?.text()?.to_owned())
}

pub(crate) fn seal_outcome(
    key: &RecordKey<'_>,
    journal: &Record,
    index: &JournalIndex,
    limit: usize,
    outcome: &str,
    attrs: Option<Vec<u8>>,
) -> Result<Vec<u8>, Error> {
    let old = journal.payload()?;
    check_transition(field(old, "action")?.text()?, field(old, "outcome")?.text()?, outcome)?;
    let mut p = old.clone();
    p.insert("outcome".into(), Value::Text(outcome.into()));
    if matches!(outcome, "deleted" | "deleted_prior") {
        p.insert("cleanup".into(), Value::Array(Vec::new()));
    }
    if let Some(attrs) = attrs {
        if attrs.len() > limit {
            return Err(Error::Capacity);
        }
        let mut copy = field(old, "proposed")?.map()?.clone();
        copy.insert("attrs".into(), Value::Bytes(attrs));
        p.insert("observed".into(), Value::Map(copy));
    }
    let record = journal.with_payload(p)?;
    let frame = key.seal(&record, &Slot::new("journal", index.resource, Some(index))?)?;
    if frame.len() > limit {
        return Err(Error::Capacity);
    }
    Ok(frame)
}

/// Inputs pinned by the operation header. The revision and capacity come from the
/// trusted predecessor and reservation, never the frame being opened.
pub struct JournalReader<'a> {
    pub plan: &'a FrozenPlan,
    pub binding: &'a StageBinding,
    pub key: &'a RecordKey<'a>,
    pub predecessor: u64,
    pub reservation: Reservation,
}

/// An authenticated, approved dispatch. This is evidence, not a writer grant.
pub struct VerifiedJournal<'a> {
    reader: &'a JournalReader<'a>,
    entry: &'a JournalEntry,
    deletion: Option<JournalEntry>,
    approval: Record,
    journal: Record,
    index: JournalIndex,
    limit: usize,
}

/// The records are authentic, but their prerequisite outcomes are not yet proven.
pub(crate) struct Authenticated<'a> {
    step: &'a crate::capacity::Dispatch,
    approval: Record,
    journal: Record,
    index: JournalIndex,
    limit: usize,
    locator: u64,
}

impl Authenticated<'_> {
    pub(crate) fn into_approval(self) -> Record {
        self.approval
    }

    pub(crate) fn dependencies(&self) -> Result<&[Value], Error> {
        Ok(field(self.approval.payload()?, "dependencies")?.array()?)
    }
}

impl<'a> JournalReader<'a> {
    /// Authenticate an indexed version and all required earlier calls from this same
    /// pinned operation. A delete-first creation needs the matching `deleted_prior`.
    pub fn open(
        &'a self,
        entry: &'a JournalEntry,
        intent: &[u8],
        frame: &[u8],
        dependencies: &[&VerifiedJournal<'_>],
    ) -> Result<VerifiedJournal<'a>, Error> {
        self.open_effective(entry, intent, frame, dependencies, false)
    }

    pub(crate) fn open_effective(
        &'a self,
        entry: &'a JournalEntry,
        intent: &[u8],
        frame: &[u8],
        dependencies: &[&VerifiedJournal<'_>],
        reduced: bool,
    ) -> Result<VerifiedJournal<'a>, Error> {
        let records = self.authenticate(entry, intent, frame, reduced)?;
        if records.dependencies()?.len() != dependencies.len() {
            return Err(Error::Blocked);
        }
        self.verify_dependencies(
            entry,
            records,
            |_| false,
            |id| dependencies.iter().copied().find(|v| v.entry.dispatch == id),
        )
    }

    pub(crate) fn authenticate(
        &self,
        entry: &JournalEntry,
        intent: &[u8],
        frame: &[u8],
        reduced: bool,
    ) -> Result<Authenticated<'a>, Error> {
        if entry.stage != self.plan.stage()
            || entry.operation != self.plan.operation()
            || entry.predecessor != self.predecessor
            || frame.len() as u64 != entry.length
            || frame.len() > MAX_FRAME
            || !transport::matches_digest(&entry.version, &Sha256::digest(frame))
        {
            return Err(Error::JournalIdentity);
        }
        let step = self.plan.dispatch(entry.dispatch).ok_or(Error::MissingObject)?;
        if step.resource != entry.resource {
            return Err(Error::JournalIdentity);
        }
        let approval = self.plan.open_intent(self.binding, self.key, entry.dispatch, intent)?;
        let p = approval.payload()?;
        let mut index = JournalIndex::new(
            entry.stage,
            entry.operation,
            entry.resource,
            entry.dispatch,
            self.predecessor,
        );
        index.outcome = Some(entry.outcome.clone());
        let journal = self.key.open(frame, &Slot::new("journal", entry.resource, Some(&index))?)?;
        index.outcome = None;
        check_effective(journal.payload()?, self.reservation, p, reduced)?;
        let limits = field(p, "provider_bounds")?.map()?;
        let limit = field(limits, "outcome_bytes")?.uint()?.min(MAX_FRAME as u64) as usize;
        let locator = field(limits, "locator_bytes")?.uint()?;
        if frame.len() > limit || locator == 0 {
            return Err(Error::Capacity);
        }
        Ok(Authenticated { step, approval, journal, index, limit, locator })
    }

    pub(crate) fn verify_dependencies<'b>(
        &'a self,
        entry: &'a JournalEntry,
        records: Authenticated<'a>,
        completed: impl Fn(DispatchId) -> bool,
        dependency: impl Fn(DispatchId) -> Option<&'b VerifiedJournal<'b>>,
    ) -> Result<VerifiedJournal<'a>, Error> {
        self.verify_with(entry, records, completed, |id| {
            let other =
                dependency(id).filter(|v| std::ptr::eq(v.reader, self)).ok_or(Error::Blocked)?;
            Ok((other.entry, &other.approval))
        })
    }

    /// An admitted terminal journal already passed its own prerequisite checks.
    /// Authenticate each direct edge again without walking its entire ancestry.
    pub(crate) fn verify_with<'b, R: std::borrow::Borrow<Record>>(
        &'a self,
        entry: &'a JournalEntry,
        records: Authenticated<'a>,
        completed: impl Fn(DispatchId) -> bool,
        dependency: impl Fn(DispatchId) -> Result<(&'b JournalEntry, R), Error>,
    ) -> Result<VerifiedJournal<'a>, Error> {
        let step = records.step;
        let p = records.approval.payload()?;
        let mut deletion = None;
        for dep in records.dependencies()? {
            let id = dep.text()?.parse().map_err(|_| Error::Blocked)?;
            // Only a confirmed no-call resolution can replace a journal. The
            // second half of a delete-first replacement still needs its deletion.
            if completed(id) && step.action() != "create_replacement" {
                continue;
            }
            let (other, approval) = dependency(id)?;
            if other.dispatch != id {
                return Err(Error::JournalIdentity);
            }
            if step.action() == "create_replacement" && step.requires == Some(id) {
                if other.outcome != "deleted_prior" {
                    return Err(Error::Blocked);
                }
                deletion = Some(other.clone());
                let old = approval.borrow().payload()?;
                for name in ["type", "scope", "prior", "proposal", "owner_generation"] {
                    if field(old, name)? != field(p, name)? {
                        return Err(Error::IntentMismatch);
                    }
                }
            } else if !matches!(other.outcome.as_str(), "observed" | "deleted" | "deleted_prior") {
                return Err(Error::Blocked);
            }
        }
        if step.action() == "create_replacement" && deletion.is_none() {
            return Err(Error::Blocked);
        }
        let Authenticated { approval, journal, index, limit, locator, .. } = records;
        let verified =
            VerifiedJournal { reader: self, entry, deletion, approval, journal, index, limit };
        if verified.correlation()?.lookup.len() as u64 > locator {
            return Err(Error::Capacity);
        }
        Ok(verified)
    }
}

impl VerifiedJournal<'_> {
    pub fn entry(&self) -> &JournalEntry {
        self.entry
    }

    /// The authenticated journal payload, including the observed copy when present.
    pub fn payload(&self) -> Result<&Map, Error> {
        Ok(self.journal.payload()?)
    }

    pub(crate) fn approval(&self) -> &Record {
        &self.approval
    }

    pub(crate) fn check_settlement(&self, p: &Map) -> Result<String, Error> {
        let approved = self.approval.payload()?;
        let reduced = field(self.journal.payload()?, "action")? != field(approved, "action")?;
        check_effective(p, self.reader.reservation, approved, reduced)
    }

    /// Check an observed resource or confirmed old-copy cleanup before publication.
    /// Supply both digests from the pinned manifest and the candidate owner.
    /// An update keeps the owner unchanged.
    /// This does not validate unrelated claims or authorize a head swap.
    pub fn verify_checkpoint(
        &self,
        checkpoint: &str,
        head: &str,
        owner: &crate::ownership::Owner,
        proof: &super::CheckpointProof<'_>,
    ) -> Result<(), Error> {
        let action = field(self.approval.payload()?, "action")?.text()?;
        if self.entry.outcome != if action == "cleanup" { "deleted" } else { "observed" } {
            return Err(Error::InvalidTransition);
        }
        proof.verify(
            self.reader,
            super::CheckpointBasis::Journal(
                self.entry,
                self.deletion.as_ref(),
                self.journal.payload()?,
            ),
            self.approval.payload()?,
            (checkpoint, head),
            owner,
        )
    }

    /// Deletion targets the prior copy even when the approval also names its successor.
    pub fn correlation(&self) -> Result<Correlation<'_>, Error> {
        let step = self.reader.plan.dispatch(self.entry.dispatch).ok_or(Error::MissingObject)?;
        let p = self.approval.payload()?;
        let action = field(self.journal.payload()?, "action")?.text()?;
        let copy = match action {
            "delete" | "cleanup" | "replace_delete_first" => field(p, "prior")?,
            _ => field(self.journal.payload()?, "proposed")?,
        }
        .map()?;
        Ok(Correlation {
            dispatch: self.entry.dispatch,
            intent: &step.version,
            action,
            instance: field(copy, "instance")?
                .text()?
                .parse()
                .map_err(|_| Error::IntentMismatch)?,
            scope: field(p, "scope")?.bytes()?,
            lookup: field(copy, "lookup")?.bytes()?,
        })
    }

    /// Construct the next sealed frame for a conditional write against this version.
    /// No frame means the journal is already unknown. A negative proof is never a
    /// failed call or a retry permit. The writer must fence and persist it separately.
    pub fn settle(
        &self,
        evidence: &Correlation<'_>,
        proof: Recovery<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let expected = self.correlation()?;
        let (outcome, attrs) = match expected.check(evidence, &proof)? {
            Verdict::Record => {
                let Recovery::Applied(attrs) = proof else {
                    return Err(Error::InvalidRecovery);
                };
                ("observed", Some(attrs))
            }
            Verdict::RecordDeleted if expected.action == "replace_delete_first" => {
                ("deleted_prior", None)
            }
            Verdict::RecordDeleted => ("deleted", None),
            Verdict::Fail => ("failed", None),
            Verdict::Retry | Verdict::Wait => ("unknown", None),
        };
        if outcome == "unknown" && self.entry.outcome == "unknown" {
            return Ok(None);
        }
        let seal = |outcome, attrs| {
            seal_outcome(self.reader.key, &self.journal, &self.index, self.limit, outcome, attrs)
        };
        match seal(outcome, attrs) {
            Err(Error::Capacity) if outcome == "observed" => {
                if self.entry.outcome == "unknown" {
                    Ok(None)
                } else {
                    seal("unknown", None).map(Some)
                }
            }
            result => result.map(Some),
        }
    }
}
