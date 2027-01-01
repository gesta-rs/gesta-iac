use super::{
    Action, Denied, Error, Grant, Prepared, Refusal, Registry, Value, Work, counter, digest, hash,
    json,
};
use crate::{
    capacity::{Base, Dirty},
    identity::{OperationId, StageBinding, StageId},
    ownership::Decision,
    record::MAX_COUNTER,
    registry::capacity::Ledger,
};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Swap {
    pub(super) published: Base,
    pub(super) receipt: Value,
}

fn close(sequence: u64) -> Result<u64, Error> {
    // Leave room for the matching open-gate receipt.
    if sequence >= MAX_COUNTER - 1 {
        return Err(Error::CounterExhausted);
    }
    Ok(sequence + 1)
}

impl Prepared {
    fn verified_manifest(&self, w: &Work, stage: StageId) -> Result<String, Error> {
        let proof = self.verified.as_ref().ok_or(Denied::Blocked)?;
        if !self.walk.complete() || *proof != self.progress(w)? {
            return Err(Error::DecisionMismatch);
        }
        let m = &self.manifest;
        if digest(m, "predecessor_head")? != w.base.head
            || counter(m, "ownership_epoch")? != w.base.ownership_epoch
            || counter(m, "membership_generation")? != w.membership_generation
            || m.get("stage").and_then(Value::as_str).and_then(|id| id.parse().ok()) != Some(stage)
            || m.get("operation").and_then(Value::as_str).and_then(|id| id.parse().ok())
                != Some(w.open.operation)
            || digest(m, "candidate_head")? != hash(&self.head)?
            || digest(m, "checkpoint")? != hash(&self.checkpoint)?
            || counter(m, "revision")? != counter(&self.head, "revision")?
        {
            return Err(Error::DecisionMismatch);
        }
        Ok(digest(proof, "manifest")?.to_owned())
    }
    pub(super) fn decision(&self, w: &Work, stage: StageId) -> Result<Decision, Error> {
        let manifest = self.verified_manifest(w, stage)?;
        if self.swap.is_some() || self.manifest.get("acks") != Some(&json!(["stage", "registry"])) {
            return Err(Error::DecisionMismatch);
        }
        digest(&self.manifest, "delta_root")?;
        // A decision must still have room for the mandatory dirty clear.
        self.cleared(w.journal.dirty.as_ref())?;
        Ok(Decision {
            operation: w.open.operation,
            stage,
            manifest,
            revision: counter(&self.manifest, "revision")?,
            gate_sequence: close(w.base.gate_sequence)?,
            phase: "decided".into(),
        })
    }
    pub(super) fn local_swap(&self, w: &Work, stage: StageId) -> Result<Swap, Error> {
        let manifest = self.verified_manifest(w, stage)?;
        if self.manifest.get("acks") != Some(&json!(["stage"]))
            || self.manifest.get("delta_root") != Some(&Value::Null)
            || counter(&self.head, "ownership_epoch")? != w.base.ownership_epoch
        {
            return Err(Error::DecisionMismatch);
        }
        let published = Base {
            head: digest(&self.manifest, "candidate_head")?.to_owned(),
            ownership_epoch: w.base.ownership_epoch,
            gate_sequence: w.base.gate_sequence,
            dirty: if w.journal.satisfied_only(w) {
                w.base.dirty.clone()
            } else {
                self.cleared(w.journal.dirty.as_ref())?
            },
        };
        let receipt = json!({"stage":stage,"operation":w.open.operation,"manifest":manifest,"revision":counter(&self.manifest,"revision")?});
        Ok(Swap { published, receipt })
    }

    pub(super) fn cleared(&self, dirty: Option<&Dirty>) -> Result<Dirty, Error> {
        let dirty = dirty.ok_or(Denied::MissingDirty)?;
        if self.checkpoint.get("dirty") != Some(&json!(dirty)) {
            return Err(Denied::StaleDirty.into());
        }
        if dirty.generation >= MAX_COUNTER {
            return Err(Error::CounterExhausted);
        }
        Ok(Dirty { generation: dirty.generation + 1, root: None })
    }
}

pub(super) fn receipt(d: &Decision) -> Result<Value, Error> {
    serde_json::to_value(d).map_err(|_| Error::Recovery)
}

impl Ledger {
    pub(in crate::registry::capacity) fn validate_decisions(&self) -> Result<(), Error> {
        for (&stage, d) in &self.decisions {
            let w = self.operations.get(&stage).ok_or(Error::Recovery)?;
            let p = w.journal.prepared.as_ref().ok_or(Error::Recovery)?;
            if p.decision(w, stage)? != *d {
                return Err(Error::Recovery);
            }
        }
        self.validate_installs()
    }
    pub(super) fn publication(
        &self,
        g: &Grant,
        operation: OperationId,
    ) -> Result<(&Work, &Prepared), Error> {
        self.require_admission(g.stage, operation)?;
        let w = self.operations.get(&g.stage).ok_or(Error::Recovery)?;
        w.check(g, operation, w.open.requested_capacity)?;
        Ok((w, w.journal.prepared.as_ref().ok_or(Denied::Blocked)?))
    }
}

impl Registry {
    /// Commit the ownership decision. The durable decision itself is the closed
    /// gate, so no current read can slip between the two. Replay never increments it.
    pub fn decide_publication(
        &self,
        g: &Grant,
        operation: OperationId,
        manifest: &str,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Decide, operation, None, None)?;
            let book = s.ledger.as_mut().ok_or(Refusal::BoundsPending)?;
            let (w, p) = book.publication(g, operation)?;
            if let Some(d) = book.decisions.get(&g.stage) {
                return if d.manifest == manifest {
                    receipt(d)
                } else {
                    Err(Error::DecisionMismatch)
                };
            }
            let decision = p.decision(w, g.stage)?;
            if decision.manifest != manifest {
                return Err(Error::DecisionMismatch);
            }
            let result = receipt(&decision)?;
            book.decisions.insert(g.stage, decision);
            s.writer_changed = true;
            Ok(result)
        })
    }

    /// Publish a verified stage-only change. Head, dirty clear and terminal receipt
    /// commit together. An ownership change must use [`Self::decide_publication`].
    pub fn swap_stage(
        &self,
        g: &Grant,
        operation: OperationId,
        manifest: &str,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Decide, operation, None, None)?;
            let book = s.ledger.as_mut().ok_or(Refusal::BoundsPending)?;
            let (w, p) = book.publication(g, operation)?;
            if book.decisions.contains_key(&g.stage) {
                return Err(Error::Fenced);
            }
            if hash(&p.manifest)? != manifest {
                return Err(Error::DecisionMismatch);
            }
            if let Some(swap) = &p.swap {
                return Ok(swap.receipt.clone());
            }
            let swap = p.local_swap(w, g.stage)?;
            let result = swap.receipt.clone();
            book.operations
                .get_mut(&g.stage)
                .and_then(|w| w.journal.prepared.as_mut())
                .ok_or(Error::Recovery)?
                .swap = Some(swap);
            s.writer_changed = true;
            Ok(result)
        })
    }

    /// Recover the recorded decision or stage-only receipt under a current writer.
    /// A verified candidate without a committed decision returns `None`.
    pub fn publication_result(
        &self,
        g: &Grant,
        operation: OperationId,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<Value>, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Observe, operation, None, None)?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            let (_, p) = book.publication(g, operation)?;
            if let Some(d) = book.decisions.get(&g.stage) {
                return Ok(Some(receipt(d)?));
            }
            Ok(p.swap.as_ref().map(|swap| swap.receipt.clone()))
        })
    }

    /// A registered stage starts at the canonical empty revision zero, even
    /// before capacity configuration or the first successful lease.
    /// Sample the published head and live dirty set, including after capacity
    /// release. Recheck the sample before returning a current read. A closed gate
    /// refuses new samples without invalidating historical pins or recovery reads.
    pub fn current_base(&self, binding: &StageBinding) -> Result<Base, Error> {
        self.read(|s| Self::sample(s, binding))
    }

    pub(in crate::registry) fn sample(
        s: &crate::registry::State,
        binding: &StageBinding,
    ) -> Result<Base, Error> {
        if s.resolve(binding.store(), binding.address())?.as_ref() != Some(binding) {
            return Err(Error::StaleBinding);
        }
        let stage = binding.stage();
        let initial = || Ok(super::Published::initial(stage)?.base);
        let Some(book) = &s.ledger else {
            return initial();
        };
        let Some(w) = book.operations.get(&stage) else {
            return book.published.get(&stage).map_or_else(initial, |p| Ok(p.base.clone()));
        };
        if book.decisions.contains_key(&stage) {
            let dirty = w
                .journal
                .prepared
                .as_ref()
                .and_then(|p| p.published_dirty.as_ref())
                .ok_or(Error::Fenced)?;
            return book
                .publications
                .get(&stage)
                .and_then(|a| a.0.open_base(dirty))
                .ok_or(Error::Fenced);
        }
        if let Some(swap) = w.journal.prepared.as_ref().and_then(|p| p.swap.as_ref()) {
            return Ok(swap.published.clone());
        }
        Ok(Base {
            head: w.base.head.clone(),
            gate_sequence: w.base.gate_sequence,
            ownership_epoch: w.base.ownership_epoch,
            dirty: w.journal.dirty.as_ref().unwrap_or(&w.base.dirty).clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gate_requires_space_for_both_transitions() {
        assert_eq!(close(MAX_COUNTER - 2), Ok(MAX_COUNTER - 1));
        assert_eq!(close(MAX_COUNTER - 1), Err(Error::CounterExhausted));
        assert_eq!(close(MAX_COUNTER), Err(Error::CounterExhausted));
    }
}
