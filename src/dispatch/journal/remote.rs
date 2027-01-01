use super::{Error, Recovery, VerifiedJournal, field};
use crate::{
    Cx, Providers, Resource,
    dispatch::{self, CreateProvider, RecoveryRequest},
    record::Slot,
    registry,
    reservation::{Row, Status},
    resource::Adopt,
};
use futures_util::future::LocalBoxFuture;

/// Candidate result. It becomes durable only after a CAS on the input version.
/// A missing frame means an already unknown slot remains inconclusive.
pub struct Settlement {
    pub outcome: String,
    pub frame: Option<Vec<u8>>,
}

impl VerifiedJournal<'_> {
    /// A smaller action pins the resolution ledger at each journal write.
    pub fn reduced(&self) -> Result<bool, Error> {
        Ok(field(self.approval.payload()?, "action")?.text()? != self.correlation()?.action)
    }

    pub(crate) fn binding(&self) -> &crate::StageBinding {
        self.reader.binding
    }

    /// Verify a previously published copy against the pinned resource, ownership
    /// and evidence indexes. A missing permit only observes the current attempt.
    pub async fn dispatch_existing(
        &self,
        batch: &crate::registered::Batch<'_>,
        grant: &registry::Grant,
        permit: Option<LocalBoxFuture<'_, bool>>,
    ) -> Result<Settlement, registry::Error> {
        let entry = self.entry;
        let id = entry.dispatch;
        let binding = self.binding();
        if grant.store != binding.store()
            || grant.stage != entry.stage
            || grant.binding_generation != binding.generation()
            || batch.approvals().plan().root() != self.reader.plan.root()
            || batch.approvals().plan().operation() != entry.operation
        {
            return Err(registry::Error::StaleBinding);
        }
        if entry.outcome != "pending" && (permit.is_some() || entry.outcome != "unknown") {
            return Err(Error::InvalidTransition.into());
        }
        let approved = self.approval.payload().map_err(Error::from)?;
        let evidence = batch.evidence(id).ok_or(Error::MissingObject)?;
        let (revision, resource) = batch
            .basis()
            .prior(entry.resource, evidence, |proof| {
                proof.verify(self.reader.key, batch.predecessor(), approved)
            })
            .ok_or(Error::MissingObject)??;
        if revision != entry.predecessor {
            return Err(Error::StaleJournal.into());
        }
        let token = field(approved, "type")?.text().map_err(Error::from)?;
        let provider = batch.providers().registered(token).ok_or(Error::IntentMismatch)?;
        let frame = provider.remote_existing(self, grant, &resource, self.limit, permit).await?;
        Ok(self.settlement(frame)?)
    }

    /// Run preflight against the authenticated destination, then await the store's
    /// one-shot pending CAS. `authorize` must return true only on a fresh insert,
    /// never on replay of a successful receipt. An ambiguous answer requires recovery.
    pub async fn start_create(
        &self,
        providers: &Providers,
        row: &Row,
        authorize: impl Future<Output = bool>,
    ) -> Result<Settlement, registry::Error> {
        self.create(providers, row, Some(Box::pin(authorize))).await
    }

    /// Observe the pinned lookup of a pending or unknown dispatch without resending.
    pub async fn recover_create(
        &self,
        providers: &Providers,
        row: &Row,
    ) -> Result<Settlement, registry::Error> {
        self.create(providers, row, None).await
    }

    async fn create(
        &self,
        providers: &Providers,
        row: &Row,
        permit: Option<LocalBoxFuture<'_, bool>>,
    ) -> Result<Settlement, registry::Error> {
        let target = self.correlation()?;
        let entry = self.entry;
        if target.action != "create"
            || row.stage() != entry.stage
            || row.operation() != entry.operation
            || row.status() != Status::Reserved
            || row.resource() != entry.resource
            || row.instance() != Some(target.instance)
        {
            return Err(registry::Error::ReservationMismatch);
        }
        if entry.outcome != "pending" && (permit.is_some() || entry.outcome != "unknown") {
            return Err(Error::InvalidTransition.into());
        }
        let token = row.key().segment.token.as_str();
        let provider = providers.registered(token).ok_or(Error::IntentMismatch)?;
        let cx = Cx {
            address: self.reader.binding.address().clone(),
            resource: Some(entry.resource),
            fqn: row.key().segment.name.as_str().into(),
            instance_id: target.instance.to_string(),
            fresh: false,
            adopt: Adopt::No,
        };
        provider.remote_create(self, &cx, permit).await
    }

    pub(crate) async fn call_create<R: Resource>(
        &self,
        provider: &impl CreateProvider<R>,
        cx: &Cx,
        permit: Option<LocalBoxFuture<'_, bool>>,
    ) -> Result<Settlement, Error> {
        let approved = self.approval.payload()?;
        if field(approved, "type")?.text()? != R::TYPE {
            return Err(Error::IntentMismatch);
        }
        let target = self.correlation()?;
        if provider.scope() != target.scope {
            return Err(Error::ScopeChanged);
        }
        let proposal = field(approved, "proposal")?.map()?;
        let props: R = serde_json::from_slice(field(proposal, "props")?.bytes()?)
            .map_err(|_| Error::InvalidProps)?;
        let entry = self.entry;
        let request = RecoveryRequest {
            stage: entry.stage,
            operation: entry.operation,
            resource: entry.resource,
            dispatch: entry.dispatch,
            attempt: 1,
            intent: target.intent,
            action: target.action,
            instance: target.instance,
            scope: target.scope,
            lookup: target.lookup,
            props: &props,
            prior: None,
        };
        let evidence = request.correlation();
        let result = if let Some(permit) = permit {
            dispatch::check_intent(&self.approval, approved)?;
            dispatch::preflight_create(provider, cx, &request).await?;
            if !permit.await {
                return Err(Error::StaleJournal);
            }
            if provider.scope() != target.scope {
                return Err(Error::ScopeChanged);
            }
            provider.create(cx, &request).await.map(Recovery::Applied)
        } else {
            provider.recover(cx, request).await
        };
        if provider.scope() != target.scope {
            return Err(Error::ScopeChanged);
        }
        let proof = match result {
            Ok(Recovery::Applied(attrs)) => dispatch::encode_attrs(&attrs, self.limit)
                .map_or(Recovery::Inconclusive, Recovery::Applied),
            Ok(Recovery::RefusedFinal) => Recovery::RefusedFinal,
            Ok(Recovery::Deleted) => return Err(Error::InvalidRecovery),
            Ok(Recovery::NotAppliedFinal | Recovery::Inconclusive) | Err(_) => {
                Recovery::Inconclusive
            }
        };
        self.settlement(self.settle(&evidence, proof)?)
    }
    fn settlement(&self, frame: Option<Vec<u8>>) -> Result<Settlement, Error> {
        let entry = self.entry;
        let outcome = if let Some(bytes) = &frame {
            let record = self
                .reader
                .key
                .open(bytes, &Slot::new("journal", entry.resource, Some(&self.index))?)?;
            self.check_settlement(record.payload()?)?
        } else {
            entry.outcome.clone()
        };
        Ok(Settlement { outcome, frame })
    }
}
