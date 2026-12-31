use super::{Deployment, Error};
use crate::{
    dispatch::{
        self, JournalEntry, JournalReader, Resolution, ResolutionMode, VerifiedJournal, field,
    },
    identity::{DispatchId, InstanceId, ResourceId},
    ownership::Owner,
    record::{RecordKey, transport},
};

/// A remote writer's view of a sealed batch. Neither the public plan nor a
/// pending frame alone is authority to send a request.
pub struct Calls<'a> {
    deployment: &'a Deployment<'a>,
    reader: JournalReader<'a>,
}

/// Reservation and ordering facts from the approved plan, before any reduction.
#[non_exhaustive]
pub struct RemoteStep<'a> {
    pub resource: ResourceId,
    pub instance: InstanceId,
    pub action: &'static str,
    pub requires: Option<DispatchId>,
    pub owner: Option<&'a Owner>,
    pub reduction: Option<Resolution>,
}

impl Deployment<'_> {
    pub(super) fn no_call(&self, id: DispatchId) -> bool {
        self.reductions.get(&id) == Some(&ResolutionMode::Satisfied)
            || self
                .batch
                .approvals
                .plan()
                .dispatch(id)
                .is_some_and(|step| step.action() == "retain")
    }

    /// Bind lookup and verification to the compiled predecessor, not to the
    /// revision claimed in a remote response.
    pub fn calls<'a>(&'a self, key: &'a RecordKey<'a>) -> Result<Calls<'a>, Error> {
        let binding = &self.batch.pin.binding;
        if !key.bound_to(binding.stack(), binding.stage()) {
            return Err(Error::Stale);
        }
        let head = transport::parse(self.batch.basis.head())?;
        Ok(Calls {
            deployment: self,
            reader: JournalReader {
                binding,
                key,
                plan: self.batch.approvals.plan(),
                reservation: self.reservation(),
                predecessor: transport::counter(head.get("revision").ok_or(Error::Inventory)?)?,
            },
        })
    }
}

impl Calls<'_> {
    pub fn predecessor(&self) -> u64 {
        self.reader.predecessor
    }

    pub fn step(&self, id: DispatchId) -> Result<RemoteStep<'_>, dispatch::Error> {
        let step = self.reader.plan.dispatch(id).ok_or(dispatch::Error::MissingObject)?;
        let owner = self.deployment.batch.owners.get(&step.resource);
        let reduction = if let Some(&mode) = self.deployment.reductions.get(&id) {
            let (action, mode) = match mode {
                ResolutionMode::Reduced => ("update", "reduced"),
                ResolutionMode::Satisfied => ("noop", "satisfied"),
                ResolutionMode::Approved => return Err(dispatch::Error::PlanCeiling),
            };
            let instance =
                owner.and_then(|o| o.instances().first()).ok_or(dispatch::Error::StaleOwner)?.id;
            Some(Resolution {
                instance,
                action: action.into(),
                mode: mode.into(),
                intent: step.version.clone(),
            })
        } else {
            None
        };
        Ok(RemoteStep {
            resource: step.resource,
            instance: step.instance,
            action: step.action(),
            requires: step.requires,
            owner,
            reduction,
        })
    }

    fn intent(&self, id: DispatchId) -> Result<&[u8], dispatch::Error> {
        self.deployment.batch.approvals.intent(id).ok_or(dispatch::Error::MissingObject)
    }

    /// The public index carries one blocking edge. Check every private edge
    /// before deciding which independent calls can still proceed.
    pub fn dependencies(&self, id: DispatchId) -> Result<Vec<DispatchId>, dispatch::Error> {
        let approved = self.reader.plan.open_intent(
            self.reader.binding,
            self.reader.key,
            id,
            self.intent(id)?,
        )?;
        let dependencies = field(approved.payload()?, "dependencies")?
            .array()?
            .iter()
            .map(|v| v.text()?.parse().map_err(|_| dispatch::Error::InvalidIndex))
            .collect::<Result<Vec<_>, _>>()?;
        dispatch::Approvals::check_dependencies(self.reader.plan, id, &dependencies)?;
        Ok(dependencies)
    }

    /// Reopen a pending or recovered call and authenticate each direct
    /// prerequisite from the operation's journal. No provider runs here.
    pub fn open<'a, 'b>(
        &'a self,
        entry: &'a JournalEntry,
        frame: &[u8],
        dependency: impl Fn(DispatchId) -> Option<(&'b JournalEntry, &'b [u8])>,
    ) -> Result<VerifiedJournal<'a>, dispatch::Error> {
        let authenticate = |entry: &JournalEntry, frame: &[u8]| {
            let id = entry.dispatch;
            let reduced = self.deployment.reductions.get(&id) == Some(&ResolutionMode::Reduced);
            self.reader.authenticate(entry, self.intent(id)?, frame, reduced)
        };
        self.reader.verify_with(
            entry,
            authenticate(entry, frame)?,
            |id| self.deployment.no_call(id),
            |id| {
                let (other, bytes) = dependency(id).ok_or(dispatch::Error::Blocked)?;
                Ok((other, authenticate(other, bytes)?.into_approval()))
            },
        )
    }
}
