use super::{Cx, Erased, Owner, Resource, Typed};
use crate::{
    dispatch::{
        Create, CreateResult, Error as Denied, Existing, ExistingProvider, ExistingResult,
        RecoveryRequest, Retry,
    },
    record::{Map, Value},
    registry::{Error, Grant, Registry},
};
use futures_util::future::LocalBoxFuture;

type Dispatch<'a, T> = LocalBoxFuture<'a, Result<T, Error>>;

/// The same provider used for planning, with the resource type retained for registry calls.
pub(crate) trait Registered: Erased {
    fn scope(&self) -> &[u8];
    fn remote_existing<'a>(
        &'a self,
        journal: &'a crate::dispatch::VerifiedJournal<'_>,
        grant: &'a Grant,
        resource: &'a crate::record::Record,
        limit: usize,
        permit: Option<LocalBoxFuture<'a, bool>>,
    ) -> Dispatch<'a, Option<Vec<u8>>>;
    fn remote_create<'a>(
        &'a self,
        journal: &'a crate::dispatch::VerifiedJournal<'_>,
        cx: &'a Cx,
        permit: Option<LocalBoxFuture<'a, bool>>,
    ) -> Dispatch<'a, crate::dispatch::Settlement>;
    fn resolve(
        &self,
        registry: &Registry,
        grant: &Grant,
        c: &Existing<'_>,
        proposed: &Map,
        root: Option<&str>,
        clock: &dyn Fn() -> u64,
    ) -> Result<crate::dispatch::InstanceRelease, Error>;

    /// Decode the settled copy's props and the original prior attrs for a read-only probe.
    fn observe_copy<'a>(
        &'a self,
        cx: &'a Cx,
        request: RecoveryRequest<'a, Value, Value>,
    ) -> Dispatch<'a, String>;

    fn execute_create<'a>(
        &'a self,
        registry: &'a Registry,
        grant: &'a Grant,
        create: &'a Create<'_>,
        proposed: &'a Map,
        dirty_generation: u64,
        clock: &'a dyn Fn() -> u64,
    ) -> Dispatch<'a, CreateResult>;

    fn recover_create<'a>(
        &'a self,
        registry: &'a Registry,
        grant: &'a Grant,
        create: &'a Create<'_>,
        clock: &'a dyn Fn() -> u64,
    ) -> Dispatch<'a, CreateResult>;

    fn retry_create<'a>(
        &'a self,
        registry: &'a Registry,
        grant: &'a Grant,
        create: &'a Create<'_>,
        retry: Retry<'a>,
        clock: &'a dyn Fn() -> u64,
    ) -> Dispatch<'a, CreateResult>;

    fn execute_existing<'a>(
        &'a self,
        registry: &'a Registry,
        grant: &'a Grant,
        existing: &'a Existing<'_>,
        proposed: &'a Map,
        dirty_generation: u64,
        clock: &'a dyn Fn() -> u64,
    ) -> Dispatch<'a, ExistingResult>;

    fn recover_existing<'a>(
        &'a self,
        registry: &'a Registry,
        grant: &'a Grant,
        existing: &'a Existing<'_>,
        clock: &'a dyn Fn() -> u64,
    ) -> Dispatch<'a, ExistingResult>;
}

impl<R: Resource, P: ExistingProvider<R>> Registered for Typed<R, P> {
    fn remote_existing<'a>(
        &'a self,
        journal: &'a crate::dispatch::VerifiedJournal<'_>,
        grant: &'a Grant,
        resource: &'a crate::record::Record,
        limit: usize,
        permit: Option<LocalBoxFuture<'a, bool>>,
    ) -> Dispatch<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            let approved = journal.approval().payload().map_err(Denied::from)?;
            let reduced = journal.reduced()?;
            let smaller;
            let proposed = if reduced {
                smaller = crate::dispatch::reduction(
                    journal.approval(),
                    crate::dispatch::ResolutionMode::Reduced,
                )?;
                &smaller
            } else {
                approved
            };
            let send = permit.map(|permit| {
                (proposed, reduced, async move {
                    if permit.await { Ok(()) } else { Err(Denied::StaleJournal.into()) }
                })
            });
            let (frame, _) =
                journal.call_existing::<R>(&self.provider, grant, resource, limit, send).await?;
            Ok(frame)
        })
    }
    fn remote_create<'a>(
        &'a self,
        journal: &'a crate::dispatch::VerifiedJournal<'_>,
        cx: &'a Cx,
        permit: Option<LocalBoxFuture<'a, bool>>,
    ) -> Dispatch<'a, crate::dispatch::Settlement> {
        Box::pin(async move {
            journal.call_create::<R>(&self.provider, cx, permit).await.map_err(Error::from)
        })
    }
    fn resolve(
        &self,
        registry: &Registry,
        grant: &Grant,
        c: &Existing<'_>,
        proposed: &Map,
        root: Option<&str>,
        clock: &dyn Fn() -> u64,
    ) -> Result<crate::dispatch::InstanceRelease, Error> {
        registry.resolve_dispatch::<R>(grant, c, &self.provider, proposed, root, clock)
    }
    fn scope(&self) -> &[u8] {
        self.provider.scope()
    }

    fn observe_copy<'a>(
        &'a self,
        cx: &'a Cx,
        request: RecoveryRequest<'a, Value, Value>,
    ) -> Dispatch<'a, String> {
        fn decode<T: serde::de::DeserializeOwned>(value: &Value) -> Result<T, Denied> {
            serde_json::from_slice(value.bytes()?).map_err(|_| Denied::InvalidProps)
        }

        Box::pin(async move {
            let props: R = decode(request.props)?;
            let prior: Option<R::Attrs> = request.prior.map(decode).transpose()?;
            let request = RecoveryRequest {
                stage: request.stage,
                operation: request.operation,
                resource: request.resource,
                dispatch: request.dispatch,
                attempt: request.attempt,
                intent: request.intent,
                action: request.action,
                instance: request.instance,
                scope: request.scope,
                lookup: request.lookup,
                props: &props,
                prior: prior.as_ref(),
            };
            if self.provider.scope() != request.scope {
                return Err(Denied::ScopeChanged.into());
            }
            let result = self.provider.observe_copy(cx, &request).await;
            if self.provider.scope() != request.scope {
                return Err(Denied::ScopeChanged.into());
            }
            let (owner, physical) = result.map_err(|_| Denied::Preflight)?;
            if owner != Owner::Ours || physical.is_empty() {
                return Err(Denied::ForeignOwner.into());
            }
            Ok(physical)
        })
    }

    fn execute_create<'a>(
        &'a self,
        registry: &'a Registry,
        grant: &'a Grant,
        create: &'a Create<'_>,
        proposed: &'a Map,
        dirty_generation: u64,
        clock: &'a dyn Fn() -> u64,
    ) -> Dispatch<'a, CreateResult> {
        Box::pin(registry.execute_create::<R>(
            grant,
            create,
            &self.provider,
            proposed,
            dirty_generation,
            clock,
        ))
    }

    fn recover_create<'a>(
        &'a self,
        registry: &'a Registry,
        grant: &'a Grant,
        create: &'a Create<'_>,
        clock: &'a dyn Fn() -> u64,
    ) -> Dispatch<'a, CreateResult> {
        Box::pin(registry.recover_create::<R>(grant, create, &self.provider, clock))
    }

    fn retry_create<'a>(
        &'a self,
        registry: &'a Registry,
        grant: &'a Grant,
        create: &'a Create<'_>,
        retry: Retry<'a>,
        clock: &'a dyn Fn() -> u64,
    ) -> Dispatch<'a, CreateResult> {
        Box::pin(registry.retry_create::<R>(grant, create, &self.provider, retry, clock))
    }

    fn execute_existing<'a>(
        &'a self,
        registry: &'a Registry,
        grant: &'a Grant,
        existing: &'a Existing<'_>,
        proposed: &'a Map,
        dirty_generation: u64,
        clock: &'a dyn Fn() -> u64,
    ) -> Dispatch<'a, ExistingResult> {
        Box::pin(registry.execute_existing::<R>(
            grant,
            existing,
            &self.provider,
            proposed,
            dirty_generation,
            clock,
        ))
    }

    fn recover_existing<'a>(
        &'a self,
        registry: &'a Registry,
        grant: &'a Grant,
        existing: &'a Existing<'_>,
        clock: &'a dyn Fn() -> u64,
    ) -> Dispatch<'a, ExistingResult> {
        Box::pin(registry.recover_existing::<R>(grant, existing, &self.provider, clock))
    }
}
