use super::{Deployment, Dispatcher, Error, Providers, Writer};
use crate::{
    StageBinding,
    capacity::FrozenPlan,
    dispatch::{
        self, Create, CreateResult, Existing, ExistingResult, JournalWrite, PriorProof, field,
    },
    identity::DispatchId,
    registry,
};

/// What the journal proves about this dispatch. An inconclusive result or a final
/// negative observation never triggers an automatic resend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    Observed,
    Deleted,
    DeletedPrior,
    Failed,
    Unknown,
    NotAppliedFinal,
}
impl From<CreateResult> for Outcome {
    fn from(value: CreateResult) -> Self {
        match value {
            CreateResult::Observed => Self::Observed,
            CreateResult::Unknown => Self::Unknown,
            CreateResult::NotAppliedFinal => Self::NotAppliedFinal,
            CreateResult::Failed => Self::Failed,
        }
    }
}
impl From<ExistingResult> for Outcome {
    fn from(value: ExistingResult) -> Self {
        match value {
            ExistingResult::Observed => Self::Observed,
            ExistingResult::Deleted => Self::Deleted,
            ExistingResult::DeletedPrior => Self::DeletedPrior,
            ExistingResult::Unknown => Self::Unknown,
            ExistingResult::NotAppliedFinal => Self::NotAppliedFinal,
            ExistingResult::Failed => Self::Failed,
        }
    }
}

impl Writer<'_> {
    /// Observe an admitted attempt using just a registered binding, the recovered
    /// plan and the provider registry. No stack program, candidate ids or new approval.
    pub async fn recover(
        &self,
        binding: &StageBinding,
        providers: &Providers,
        plan: &FrozenPlan,
        id: DispatchId,
    ) -> Result<Outcome, Error> {
        let stored = self.registry.read_dispatch(self.grant, plan, id, self.clock)?;
        if !stored.admitted {
            return Err(dispatch::Error::Blocked.into());
        }
        self.drive(binding, providers, plan, &stored, None).await
    }
    async fn drive(
        &self,
        binding: &StageBinding,
        providers: &Providers,
        plan: &FrozenPlan,
        stored: &dispatch::Snapshot,
        start: Option<u64>,
    ) -> Result<Outcome, Error> {
        let id = stored.entry.dispatch;
        let record = plan.open_intent(binding, self.key, id, &stored.intent)?;
        let p = record.payload()?;
        let token = field(p, "type")?.text()?;
        let driver = Dispatcher::new(providers, token, self.registry, self.grant, self.clock)?;
        if field(p, "action")?.text()? == "create" {
            let head = self.registry.recover_predecessor(self.grant, plan, self.clock)?;
            let c = Create {
                binding,
                key: self.key,
                plan,
                intent: &stored.intent,
                dispatch: id,
                predecessor: &head,
            };
            return Ok(match start {
                Some(generation) => driver.create(&c, p, generation).await?,
                None => driver.recover_create(&c).await?,
            }
            .into());
        }
        let saved = self.registry.recover_existing_input(self.grant, plan, id, self.clock)?;
        let pages: Vec<_> = saved.pages.iter().map(Vec::as_slice).collect();
        let prior = PriorProof {
            head: &saved.head,
            pages: &pages,
            resource: &saved.resource,
            evidence: &saved.evidence,
            evidence_id: saved.evidence_id,
        };
        let c =
            Existing { binding, key: self.key, plan, intent: &saved.intent, dispatch: id, prior };
        Ok(match start {
            Some(generation) => driver.existing(&c, p, generation).await?,
            None => driver.recover_existing(&c).await?,
        }
        .into())
    }
}
impl Deployment<'_> {
    /// Run one frozen dispatch. Re-entering after admission is observation only, including
    /// if the first call's response was lost. A pending, unadmitted frame can still start.
    pub async fn dispatch(&self, w: &Writer<'_>, id: DispatchId) -> Result<Outcome, Error> {
        self.batch.check(w)?;
        let plan = self.batch.approvals.plan();
        let binding = &self.batch.pin.binding;
        let step = plan.dispatch(id).ok_or(Error::Inventory)?;
        let intent = self.batch.approvals.intent(id).ok_or(Error::Inventory)?;
        let frame = self.pending(id).ok_or(Error::Inventory)?;
        let load = || w.registry.read_dispatch(w.grant, plan, id, w.clock);
        let dirty = w.registry.dispatch_roots(w.grant, plan, w.clock)?.dirty;
        let stored = match load() {
            Ok(stored) => stored,
            Err(registry::Error::Dispatch(dispatch::Error::MissingObject)) => {
                if step.action() == "create" {
                    let c = Create {
                        binding,
                        key: w.key,
                        plan,
                        intent,
                        dispatch: id,
                        predecessor: self.batch.basis.head(),
                    };
                    w.registry.record_create(
                        w.grant,
                        &c,
                        JournalWrite {
                            frame,
                            expected: None,
                            dirty_generation: Some(dirty.generation),
                        },
                        w.clock,
                    )?;
                } else {
                    let evidence = self.batch.evidence(id).ok_or(Error::Inventory)?;
                    self.batch
                        .basis
                        .prior(step.resource, evidence, |prior| {
                            let c =
                                Existing { binding, key: w.key, plan, intent, dispatch: id, prior };
                            w.registry.record_existing(
                                w.grant,
                                &c,
                                frame,
                                dirty.generation,
                                w.clock,
                            )
                        })
                        .ok_or(Error::Inventory)??;
                }
                load()?
            }
            Err(e) => return Err(e.into()),
        };
        let start = (!stored.admitted).then_some(dirty.generation);
        w.drive(binding, self.batch.providers, plan, &stored, start).await
    }
}
