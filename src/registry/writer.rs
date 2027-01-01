//! In these two backends the registry and stage share one critical section and one
//! durable commit. There is no externally visible interval between fencing and binding.
use super::{Error, Grant, Mode, Registry, State};
use crate::{
    identity::{OperationId, StageId, StoreId},
    record::MAX_COUNTER,
};
use serde::{Deserialize, Serialize};

/// Acquisition arguments. A retry must use the same nonce and arguments. The stage
/// comes from the registered binding, not a client-supplied filesystem path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pub store: StoreId,
    pub nonce: OperationId,
    pub holder: String,
    pub ttl_ms: u64,
    pub binding_generation: u64,
    pub membership_generation: u64,
    pub graph_generation: u64,
}

fn increment(n: u64) -> Result<u64, Error> {
    if n >= MAX_COUNTER {
        return Err(Error::CounterExhausted);
    }
    Ok(n + 1)
}

fn deadline(now: u64, ttl: u64) -> Result<u64, Error> {
    if !(1_000..=600_000).contains(&ttl) {
        return Err(Error::BadRequest);
    }
    now.checked_add(ttl).filter(|n| *n <= MAX_COUNTER).ok_or(Error::CounterExhausted)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Renewal {
    old_expiry: u64,
    ttl_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Status {
    Open,
    Released,
    Broken,
}

/// Keep the last closed grant as the release receipt and both high-water marks.
/// A close consumes a writer generation but does not bind a new stage token.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Writer {
    grant: Grant,
    ttl_ms: u64,
    renewal: Option<Renewal>,
    promotion: Option<OperationId>,
    status: Status,
}

impl Writer {
    pub(super) fn operation(&self) -> Option<OperationId> {
        self.grant.operation
    }
    fn generation(&self) -> Result<u64, Error> {
        if self.status == Status::Open {
            Ok(self.grant.writer_generation)
        } else {
            increment(self.grant.writer_generation)
        }
    }

    pub(super) fn validate(
        &self,
        store: StoreId,
        stage: StageId,
        binding: u64,
        membership: u64,
    ) -> Result<(), Error> {
        let g = &self.grant;
        if g.store != store
            || self.promotion.is_some_and(|op| g.operation.is_some_and(|pending| pending != op))
            || g.stage != stage
            || g.binding_generation != binding
            || !(1..=membership).contains(&g.membership_generation)
            || g.graph_generation != 1
            || g.token == 0
            || g.token > g.writer_generation
            || self.generation().is_err()
            || deadline(0, self.ttl_ms).is_err()
            || g.expires_ms < self.ttl_ms
            || self.renewal.as_ref().is_some_and(|r| {
                r.old_expiry >= g.expires_ms
                    || r.old_expiry < self.ttl_ms
                    || deadline(0, r.ttl_ms).is_err()
            })
        {
            return Err(Error::Recovery);
        }
        Ok(())
    }

    fn check(&self, grant: &Grant, now: u64) -> Result<(), Error> {
        if self.status != Status::Open {
            return Err(Error::StaleWriter);
        }
        self.grant.check(grant, now)
    }

    fn acquire(
        previous: Option<&Self>,
        stage: StageId,
        lease: Lease,
        now: u64,
        pending: Option<OperationId>,
    ) -> Result<Option<Self>, Error> {
        if lease.holder.is_empty() || lease.holder.chars().any(char::is_control) {
            return Err(Error::BadRequest);
        }
        let (generation, token) = if let Some(old) = previous {
            let current = &old.grant;
            if current.nonce == lease.nonce {
                if current.holder != lease.holder
                    || old.ttl_ms != lease.ttl_ms
                    || current.membership_generation != lease.membership_generation
                {
                    return Err(Error::RequestConflict);
                }
                old.check(current, now)?;
                return Ok(None);
            }
            if old.status == Status::Open
                && current.expires_ms > now
                && current.membership_generation == lease.membership_generation
            {
                return Err(Error::LeaseBusy);
            }
            (increment(old.generation()?)?, increment(current.token)?)
        } else {
            (1, 1)
        };
        let expires_ms = deadline(now, lease.ttl_ms)?;
        let grant = Grant {
            store: lease.store,
            stage,
            nonce: lease.nonce,
            holder: lease.holder,
            token,
            expires_ms,
            graph_generation: lease.graph_generation,
            binding_generation: lease.binding_generation,
            membership_generation: lease.membership_generation,
            writer_generation: generation,
            mode: if pending.is_some() { Mode::RecoveryOnly } else { Mode::Active },
            operation: pending,
        };
        Ok(Some(Self {
            grant,
            ttl_ms: lease.ttl_ms,
            renewal: None,
            promotion: None,
            status: Status::Open,
        }))
    }

    fn renew(&mut self, grant: &Grant, ttl_ms: u64, now: u64) -> Result<bool, Error> {
        if let Some(replay) = &self.renewal
            && grant.expires_ms == replay.old_expiry
            && ttl_ms == replay.ttl_ms
        {
            let mut updated = grant.clone();
            updated.expires_ms = self.grant.expires_ms;
            self.check(&updated, now)?;
            return Ok(false);
        }
        self.check(grant, now)?;
        let expiry = deadline(now, ttl_ms)?;
        if expiry <= self.grant.expires_ms {
            return Err(Error::BadRequest);
        }
        self.renewal = Some(Renewal { old_expiry: self.grant.expires_ms, ttl_ms });
        self.grant.expires_ms = expiry;
        Ok(true)
    }
}

impl State {
    pub(super) fn check_writer(&self, grant: &Grant, now: u64) -> Result<(), Error> {
        self.validate_permit(grant)?;
        self.writers.get(&grant.stage).ok_or(Error::LeaseLost)?.check(grant, now)
    }
    fn permit(
        &self,
        store: StoreId,
        stage: StageId,
        binding: u64,
        membership: u64,
        graph: u64,
    ) -> Result<(), Error> {
        let meta = self.discover(None)?;
        if store != meta.store {
            return Err(Error::WrongStore);
        }
        let generation = self.stages.get(&stage).ok_or(Error::UnknownStage)?;
        if binding != *generation {
            return Err(Error::StaleBinding);
        }
        if membership != meta.membership_generation {
            return Err(Error::StaleMembership);
        }
        // Registration is the only graph state until the first graph publication.
        if graph != 1 {
            return Err(Error::StalePermit);
        }
        Ok(())
    }
    fn validate_permit(&self, g: &Grant) -> Result<(), Error> {
        self.permit(
            g.store,
            g.stage,
            g.binding_generation,
            g.membership_generation,
            g.graph_generation,
        )
    }
    pub(super) fn acquire_writer(
        &mut self,
        stage: StageId,
        lease: Lease,
        clock: impl FnOnce() -> u64,
    ) -> Result<Grant, Error> {
        self.permit(
            lease.store,
            stage,
            lease.binding_generation,
            lease.membership_generation,
            lease.graph_generation,
        )?;
        let old = self.writers.get(&stage);
        let pending = self
            .pending
            .get(&stage)
            .map(super::stage::Pending::operation)
            .or_else(|| self.ledger.as_ref()?.operation(stage));
        let Some(writer) = Writer::acquire(old, stage, lease, clock(), pending)? else {
            return Ok(old.ok_or(Error::Recovery)?.grant.clone());
        };
        let grant = writer.grant.clone();
        self.writers.insert(stage, writer);
        self.writer_changed = true;
        Ok(grant)
    }
}

impl Registry {
    /// Bind a registered stage to one writer. `clock` is the store's trusted millisecond
    /// clock, sampled after taking the lock. Never use a timestamp supplied by a client.
    pub fn acquire(
        &self,
        stage: StageId,
        lease: Lease,
        clock: impl FnOnce() -> u64,
    ) -> Result<Grant, Error> {
        self.update(false, |s| s.acquire_writer(stage, lease, clock))
    }

    /// Propose an active grant after checking the stage's durable terminal receipt.
    /// The recovery grant remains authoritative until the stage activates the proposal.
    pub fn promote(
        &self,
        g: &Grant,
        receipt: &serde_json::Value,
        clock: impl FnOnce() -> u64,
    ) -> Result<Grant, Error> {
        self.update(false, |s| {
            let now = clock();
            s.check_writer(g, now)?;
            let op = g.operation.ok_or(Error::OutsideScope)?;
            let book = s.ledger.as_ref().ok_or(Error::Incomplete)?;
            if book.operation(g.stage) != Some(op) {
                return Err(Error::WrongOperation);
            }
            if book.terminal(g.stage).as_ref().ok_or(Error::Incomplete)? != receipt {
                return Err(Error::AckMismatch);
            }
            let writer = s.writers.get_mut(&g.stage).ok_or(Error::LeaseLost)?;
            s.writer_changed = writer.promotion != Some(op);
            writer.promotion = Some(op);
            let mut proposal = g.clone();
            proposal.mode = Mode::Active;
            proposal.operation = None;
            Ok(proposal)
        })
    }

    /// Confirm the registry's exact promotion at the stage. A later lease,
    /// renewal or takeover fences an earlier confirmation.
    pub fn activate(&self, proposal: &Grant, clock: impl FnOnce() -> u64) -> Result<Grant, Error> {
        self.update(false, |s| {
            s.validate_permit(proposal)?;
            let writer = s.writers.get_mut(&proposal.stage).ok_or(Error::LeaseLost)?;
            let now = clock();
            let mut expected = writer.grant.clone();
            expected.mode = Mode::Active;
            expected.operation = None;
            expected.check(proposal, now)?;
            writer.check(&writer.grant, now)?;
            let op = writer.promotion.ok_or(Error::Incomplete)?;
            if writer.grant.mode == Mode::RecoveryOnly {
                if writer.grant.operation != Some(op) {
                    return Err(Error::WrongOperation);
                }
                writer.grant = expected;
                writer.renewal = None;
                s.writer_changed = true;
            }
            Ok(writer.grant.clone())
        })
    }

    /// Check the exact grant at this instant. This is not authorization for a later write.
    pub fn check_writer(&self, grant: &Grant, clock: impl FnOnce() -> u64) -> Result<(), Error> {
        self.read(|s| s.check_writer(grant, clock()))
    }

    /// Extend a live lease. Replaying the preceding grant and TTL returns the same
    /// extension, without moving its deadline again.
    pub fn renew(
        &self,
        grant: &Grant,
        ttl_ms: u64,
        clock: impl FnOnce() -> u64,
    ) -> Result<Grant, Error> {
        self.update(false, |s| {
            s.validate_permit(grant)?;
            let writer = s.writers.get_mut(&grant.stage).ok_or(Error::LeaseLost)?;
            s.writer_changed = writer.renew(grant, ttl_ms, clock())?;
            Ok(writer.grant.clone())
        })
    }

    /// Close this exact lease. The returned generation fences the released writer.
    pub fn release(&self, grant: &Grant, clock: impl FnOnce() -> u64) -> Result<u64, Error> {
        self.update(false, |s| {
            s.validate_permit(grant)?;
            let writer = s.writers.get_mut(&grant.stage).ok_or(Error::LeaseLost)?;
            if writer.status == Status::Released && writer.grant == *grant {
                return writer.generation();
            }
            writer.check(grant, clock())?;
            let generation = increment(writer.grant.writer_generation)?;
            writer.status = Status::Released;
            s.writer_changed = true;
            Ok(generation)
        })
    }

    /// Administratively fence one observed generation. A delayed break cannot close
    /// its successor. This never cancels an external provider request.
    pub fn break_writer(
        &self,
        store: StoreId,
        stage: StageId,
        expected_writer_generation: u64,
    ) -> Result<u64, Error> {
        self.update(false, |s| {
            if s.discover(None)?.store != store {
                return Err(Error::WrongStore);
            }
            if !s.stages.contains_key(&stage) {
                return Err(Error::UnknownStage);
            }
            let writer = s.writers.get_mut(&stage).ok_or(Error::LeaseLost)?;
            if writer.grant.writer_generation != expected_writer_generation
                || writer.status == Status::Released
            {
                return Err(Error::StaleWriter);
            }
            let generation = increment(expected_writer_generation)?;
            s.writer_changed = writer.status != Status::Broken;
            writer.status = Status::Broken;
            Ok(generation)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takeover_never_wraps_or_reuses_a_token() {
        let case = include_str!("../../tests/fixtures/m32-1/v9/wire.jsonl")
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .find(|case| case["case"] == "takeover")
            .unwrap();
        let grant: Grant =
            serde_json::from_value(case["input"]["before"]["active"].clone()).unwrap();
        let lease: Lease =
            serde_json::from_value(case["input"]["request"]["body"].clone()).unwrap();
        let stage = grant.stage;
        let mut old =
            Writer { grant, ttl_ms: 60_000, renewal: None, promotion: None, status: Status::Open };
        let pending = serde_json::from_value(case["input"]["before"]["pending"].clone()).unwrap();
        let next =
            Writer::acquire(Some(&old), stage, lease.clone(), 61_000, pending).unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(next.grant).unwrap(),
            case["expect"]["ok"]["body"]["grant"]
        );
        old.grant.writer_generation = MAX_COUNTER;
        assert!(matches!(
            Writer::acquire(Some(&old), stage, lease, 61_000, pending),
            Err(Error::CounterExhausted)
        ));
    }
}
