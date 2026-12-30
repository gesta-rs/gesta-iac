use super::{Denied, Error, Grant, Mode, Refusal, Registry, check_binding, check_payload};
use crate::{
    Action, Cx, Preflight, Resource,
    dispatch::{
        Create, CreateProvider, CreateResult, JournalWrite, Recovery, RecoveryRequest, Snapshot,
        field,
    },
    record::{JournalIndex, Record, Slot, Value, transport},
    resource::Adopt,
};
use sha2::{Digest, Sha256};
use std::io::{self, Write};

// Do not buffer an unbounded result before discovering that it cannot be journaled.
struct Bounded {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.bytes.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Attempt {
    generation: u64,
    snapshot: Snapshot,
    journal: Record,
    index: JournalIndex,
    limit: usize,
    cx: Cx,
}
impl Attempt {
    fn frame(
        &self,
        c: &Create<'_>,
        outcome: &str,
        attrs: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, Denied> {
        let mut p = self.journal.payload()?.clone();
        p.insert("outcome".into(), Value::Text(outcome.into()));
        if let Some(attrs) = attrs {
            let mut copy = field(&p, "proposed")?.map()?.clone();
            copy.insert("attrs".into(), Value::Bytes(attrs));
            p.insert("observed".into(), Value::Map(copy));
        }
        let record = self.journal.with_payload(p)?;
        let slot = Slot::new("journal", self.index.resource, Some(&self.index))?;
        let frame = c.key.seal(&record, &slot)?;
        if frame.len() > self.limit {
            return Err(Denied::Capacity);
        }
        Ok(frame)
    }
    fn observed<A: serde::Serialize>(&self, c: &Create<'_>, attrs: &A) -> Result<Vec<u8>, Denied> {
        let mut out = Bounded { bytes: Vec::new(), limit: self.limit };
        serde_json::to_writer(&mut out, attrs).map_err(|_| Denied::Capacity)?;
        self.frame(c, "observed", Some(out.bytes))
    }
}

impl Registry {
    /// Send one initial create. `proposed` is the current re-diff, not the authority
    /// for the call. Only the authenticated approval supplies provider inputs.
    pub async fn execute_create<R: Resource>(
        &self,
        g: &Grant,
        c: &Create<'_>,
        provider: &impl CreateProvider<R>,
        proposed: &crate::record::Map,
        dirty_generation: u64,
        clock: impl Fn() -> u64,
    ) -> Result<CreateResult, Error> {
        self.drive_create(g, c, provider, Some((proposed, dirty_generation)), clock).await
    }

    /// Ask for evidence about an admitted create. A successor can settle the original
    /// dispatch but cannot start it. A final negative proof is not a retry permit.
    pub async fn recover_create<R: Resource>(
        &self,
        g: &Grant,
        c: &Create<'_>,
        provider: &impl CreateProvider<R>,
        clock: impl Fn() -> u64,
    ) -> Result<CreateResult, Error> {
        self.drive_create(g, c, provider, None, clock).await
    }

    fn attempt(
        &self,
        g: &Grant,
        c: &Create<'_>,
        intent: &Record,
        now: u64,
    ) -> Result<Attempt, Error> {
        let snapshot = self.read_dispatch(g, c.plan, c.dispatch, || now)?;
        let entry = &snapshot.entry;
        let mut index = JournalIndex::new(
            g.stage,
            c.plan.operation(),
            entry.resource,
            c.dispatch,
            entry.predecessor,
        );
        index.outcome = Some(entry.outcome.clone());
        let journal = c
            .key
            .open(
                &snapshot.frame,
                &Slot::new("journal", entry.resource, Some(&index)).map_err(Denied::from)?,
            )
            .map_err(Denied::from)?;
        index.outcome = None;
        let (cx, limit, generation) = self.read(|s| {
            s.check_writer(g, now)?;
            check_binding(s, g, c)?;
            let w = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?.checked(g, c.plan)?;
            let slot = w.journal.slots.get(&c.dispatch).ok_or(Denied::MissingObject)?;
            if slot.entry != *entry || slot.admitted_by.is_some() != snapshot.admitted {
                return Err(Denied::StaleJournal.into());
            }
            if c.predecessor.len() > 4096
                || !transport::matches_digest(&w.base.head, &Sha256::digest(c.predecessor))
            {
                return Err(Refusal::StalePlan.into());
            }
            check_payload(
                journal.payload().map_err(Denied::from)?,
                w.reservation()?,
                intent.payload().map_err(Denied::from)?,
            )?;
            let row = s
                .pending
                .get(&g.stage)
                .and_then(|p| p.by_resource(entry.resource))
                .ok_or(Error::ReservationMismatch)?;
            let address = c.binding.address();
            let cx = Cx {
                stack: address.stack_name().into(),
                stage: address.stage().into(),
                fqn: row.key().segment.name.as_str().into(),
                instance_id: slot.resolution.instance.to_string(),
                fresh: false,
                adopt: Adopt::No,
            };
            let generation = w.journal.dirty.as_ref().ok_or(Denied::MissingDirty)?.generation;
            w.journal.covers(entry.resource, generation)?;
            Ok((cx, slot.outcome_limit.min(crate::record::MAX_FRAME as u64) as usize, generation))
        })?;
        Ok(Attempt { snapshot, journal, index, limit, cx, generation })
    }

    async fn drive_create<R: Resource>(
        &self,
        g: &Grant,
        c: &Create<'_>,
        provider: &impl CreateProvider<R>,
        start: Option<(&crate::record::Map, u64)>,
        clock: impl Fn() -> u64,
    ) -> Result<CreateResult, Error> {
        let approval = c.plan.open_intent(c.binding, c.key, c.dispatch, c.intent)?;
        let p = approval.payload().map_err(Denied::from)?;
        let step = c.plan.dispatch(c.dispatch).ok_or(Denied::MissingObject)?;
        if step.action() != "create" || field(p, "type")?.text().map_err(Denied::from)? != R::TYPE {
            return Err(Denied::IntentMismatch.into());
        }
        let scope = field(p, "scope")?.bytes().map_err(Denied::from)?;
        if scope != provider.scope() {
            return Err(Denied::ScopeChanged.into());
        }
        let proposal = field(p, "proposal")?.map().map_err(Denied::from)?;
        let props: R =
            serde_json::from_slice(field(proposal, "props")?.bytes().map_err(Denied::from)?)
                .map_err(|_| Denied::InvalidProps)?;
        let request = RecoveryRequest {
            stage: g.stage,
            operation: c.plan.operation(),
            resource: step.resource,
            dispatch: c.dispatch,
            intent: &step.version,
            action: step.action(),
            instance: step.instance,
            scope,
            lookup: field(proposal, "lookup")?.bytes().map_err(Denied::from)?,
            props: &props,
            prior: None,
        };
        let attempt = self.attempt(g, c, &approval, clock())?;
        let entry = &attempt.snapshot.entry;
        if start.is_none() {
            match entry.outcome.as_str() {
                "observed" => return Ok(CreateResult::Observed),
                "failed" => return Ok(CreateResult::Failed),
                _ => {}
            }
        }
        if start.is_some() == attempt.snapshot.admitted {
            return Err(Denied::DispatchConflict.into());
        }
        let unknown = if entry.outcome == "pending" {
            Some(attempt.frame(c, "unknown", None)?)
        } else {
            None
        };
        let cx = &attempt.cx;
        let result = if let Some((proposed, generation)) = start {
            if g.mode != Mode::Active {
                return Err(Error::RecoveryOnly);
            }
            if generation != attempt.generation {
                return Err(Denied::StaleDirty.into());
            }
            crate::dispatch::check_intent(&approval, proposed)?;
            let view = Preflight {
                operation: Action::Create,
                desired: Some(&props),
                row: None,
                resolved: true,
                listed: None,
            };
            if provider.preflight(&view).is_some() {
                return Err(Denied::Preflight.into());
            }
            if provider.details(&props, None, None).iter().any(|d| d.destroys) {
                return Err(Denied::DestructiveDetail.into());
            }
            if !provider.absent(cx, &request).await.map_err(|_| Denied::Preflight)? {
                return Err(Denied::ForeignOwner.into());
            }
            if provider.scope() != scope {
                return Err(Denied::ScopeChanged.into());
            }
            self.admit_create(g, c, proposed, &entry.version, generation, &clock)?;
            provider.create(cx, &request).await.map(Recovery::Applied)
        } else {
            self.check_writer(g, &clock)?;
            provider.recover(cx, request).await
        };
        let mut status = CreateResult::Unknown;
        let mut invalid = false;
        let frame = match result {
            Ok(Recovery::Applied(attrs)) => match attempt.observed(c, &attrs) {
                Ok(frame) => {
                    status = CreateResult::Observed;
                    Some(frame)
                }
                Err(_) => unknown,
            },
            Ok(Recovery::RefusedFinal) => {
                status = CreateResult::Failed;
                Some(attempt.frame(c, "failed", None)?)
            }
            Ok(Recovery::NotAppliedFinal) => {
                status = CreateResult::NotAppliedFinal;
                unknown
            }
            Ok(Recovery::Deleted) => {
                invalid = true;
                unknown
            }
            Err(_) | Ok(Recovery::Inconclusive) => unknown,
        };
        if let Some(frame) = frame {
            self.record_create(
                g,
                c,
                JournalWrite {
                    frame: &frame,
                    expected: Some(&entry.version),
                    dirty_generation: None,
                },
                clock,
            )?;
        } else {
            let current = self.read_dispatch(g, c.plan, c.dispatch, clock)?;
            if current.entry != *entry {
                return Err(Denied::StaleJournal.into());
            }
        }
        if invalid {
            return Err(Denied::InvalidRecovery.into());
        }
        Ok(status)
    }
}
