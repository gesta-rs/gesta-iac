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
    Retained,
    Satisfied,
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
        let reduced;
        let proposed = if start.is_some()
            && field(p, "action")?.text()? == "replace_create_first"
            && self
                .registry
                .saved_release(self.grant, plan, id, dispatch::ResolutionMode::Reduced, self.clock)?
                .is_some()
        {
            reduced = c.reduction(dispatch::ResolutionMode::Reduced)?;
            &reduced
        } else {
            p
        };
        Ok(match start {
            Some(generation) => driver.existing(&c, proposed, generation).await?,
            None => driver.recover_existing(&c).await?,
        }
        .into())
    }
}
/// A provider outcome that still needs recovery is not a successful deployment.
/// Only the terminal receipt proves publication and release of the operation charges.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Execution {
    Published(super::Json),
    /// The receipt covers only proven effects. Read the remaining obligations
    /// by operation before replanning. No deployment revision was issued.
    Partial {
        receipt: super::Json,
        obligations: String,
    },
    /// Only old copies were released. Plan again before issuing further work.
    Maintenance(super::Json),
    Stopped {
        dispatch: DispatchId,
        outcome: Outcome,
    },
}
impl Deployment<'_> {
    /// Run the approved batch under an active writer. Retry this same deployment after
    /// an interrupted call. Once the checkpoint is durable, resume only publication.
    /// The caller still holds the lease and must release it.
    pub async fn execute(&self, w: &Writer<'_>) -> Result<Execution, Error> {
        self.batch.check(w)?;
        let operation = self.batch.approvals.plan().operation();
        if !w.registry.checkpoint_accepted(w.grant, operation, self.reservation().id, w.clock)? {
            self.admit(w)?;
            let approvals = &self.batch.approvals;
            let plan = approvals.plan();
            let mut unsettled = std::collections::BTreeMap::new();
            let mut stopped = None;
            let mut deferred = false;
            for &dispatch in approvals.order() {
                let step = plan.dispatch(dispatch).ok_or(Error::Inventory)?;
                if !unsettled.is_empty() && step.requires.is_some() {
                    let intent = plan.open_intent(
                        &self.batch.pin.binding,
                        w.key,
                        dispatch,
                        approvals.intent(dispatch).ok_or(Error::Inventory)?,
                    )?;
                    let deps = field(intent.payload()?, "dependencies")?.array()?;
                    for dep in deps {
                        let id: DispatchId = dep.text()?.parse().map_err(|_| Error::Inventory)?;
                        if let Some(&outcome) = unsettled.get(&id) {
                            // Only the public prerequisite can justify a blocked
                            // obligation. Never journal or send a dependent prematurely.
                            deferred |= outcome != Outcome::Failed || step.requires != Some(id);
                            unsettled.insert(dispatch, outcome);
                            break;
                        }
                    }
                    if unsettled.contains_key(&dispatch) {
                        continue;
                    }
                }
                let outcome = self.dispatch(w, dispatch).await?;
                match outcome {
                    Outcome::Observed
                    | Outcome::Deleted
                    | Outcome::DeletedPrior
                    | Outcome::Retained
                    | Outcome::Satisfied => {}
                    Outcome::Failed | Outcome::Unknown | Outcome::NotAppliedFinal => {
                        unsettled.insert(dispatch, outcome);
                        if outcome != Outcome::Failed {
                            stopped.get_or_insert(Execution::Stopped { dispatch, outcome });
                        }
                    }
                }
            }
            if !deferred
                && (!unsettled.is_empty()
                    || w.registry
                        .dispatch_roots(w.grant, plan, w.clock)?
                        .obligations_root
                        .is_some())
            {
                let update = w.registry.outstanding(w.grant, plan, w.clock)?;
                w.registry.record_obligations(w.grant, plan, &update, w.clock)?;
            }
            if let Some(result) = stopped {
                return Ok(result);
            }
            if deferred {
                return Err(dispatch::Error::Blocked.into());
            }
            self.checkpoint(w).await?.stage(w)?;
        }
        let (_, receipt) = w.registry.finish_deployment(w.grant, operation, w.clock)?;
        if let Some(obligations) =
            w.registry.completed_obligations_root(w.grant, operation, w.clock)?
        {
            return Ok(Execution::Partial { receipt, obligations });
        }
        Ok(if self.batch.maintenance() {
            Execution::Maintenance(receipt)
        } else {
            Execution::Published(receipt)
        })
    }

    /// Run one frozen dispatch. Re-entering after admission is observation only, including
    /// if the first call's response was lost. A pending, unadmitted frame can still start.
    pub async fn dispatch(&self, w: &Writer<'_>, id: DispatchId) -> Result<Outcome, Error> {
        self.batch.check(w)?;
        let plan = self.batch.approvals.plan();
        let binding = &self.batch.pin.binding;
        let step = plan.dispatch(id).ok_or(Error::Inventory)?;
        let intent = self.batch.approvals.intent(id).ok_or(Error::Inventory)?;
        if step.action() == "retain" {
            let evidence = self.batch.evidence(id).ok_or(Error::Inventory)?;
            self.batch
                .basis
                .prior(step.resource, evidence, |prior| {
                    let c = Existing { binding, key: w.key, plan, intent, dispatch: id, prior };
                    w.registry.retain_copy(w.grant, &c, w.clock)
                })
                .ok_or(Error::Inventory)??;
            return Ok(Outcome::Retained);
        }
        if self.reductions.get(&id) == Some(&dispatch::ResolutionMode::Satisfied) {
            let release = w
                .registry
                .saved_release(w.grant, plan, id, dispatch::ResolutionMode::Satisfied, w.clock)?
                .ok_or(Error::Inventory)?;
            if release.state != dispatch::ReleaseState::Confirmed {
                return Err(dispatch::Error::Blocked.into());
            }
            return Ok(Outcome::Satisfied);
        }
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
