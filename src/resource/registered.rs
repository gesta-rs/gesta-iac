use super::{Erased, Resource, Typed};
use crate::{
    dispatch::{Create, CreateResult, Existing, ExistingProvider, ExistingResult, Retry},
    record::Map,
    registry::{Error, Grant, Registry},
};
use futures_util::future::LocalBoxFuture;

type Dispatch<'a, T> = LocalBoxFuture<'a, Result<T, Error>>;

/// The same provider used for planning, with the resource type retained for registry calls.
pub(crate) trait Registered: Erased {
    fn scope(&self) -> &[u8];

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
    fn scope(&self) -> &[u8] {
        self.provider.scope()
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
