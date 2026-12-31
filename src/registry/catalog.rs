//! The identity and lease operations a registered deployment needs. A catalog pins
//! one store. Transport failures remain distinct from a definitive registry refusal.
use super::{
    Error, Grant, Lease, Lookup, Metadata, OperationId, Page, Registry, StageAddress, StageId,
    StoreId,
    intent::{Intent, Reply},
};

pub trait Catalog {
    type Failure: From<Error>;

    fn discover(&self) -> impl Future<Output = Result<Metadata, Self::Failure>>;
    fn lookup(&self, address: &StageAddress)
    -> impl Future<Output = Result<Lookup, Self::Failure>>;
    fn list(
        &self,
        project: Option<&str>,
        limit: usize,
        cursor: Option<&str>,
    ) -> impl Future<Output = Result<Page, Self::Failure>>;
    fn send(&self, intent: Intent) -> impl Future<Output = Result<Reply, Self::Failure>>;
    /// The nonce identifies the acquisition. Both generations come from a fresh preview.
    fn acquire(
        &self,
        stage: StageId,
        lease: &Lease,
    ) -> impl Future<Output = Result<Grant, Self::Failure>>;
    fn renew(
        &self,
        grant: &Grant,
        ttl_ms: u64,
        request: OperationId,
    ) -> impl Future<Output = Result<Grant, Self::Failure>>;
    fn release(
        &self,
        grant: &Grant,
        request: OperationId,
    ) -> impl Future<Output = Result<u64, Self::Failure>>;
}

/// For a memory or filesystem store. The store samples its own clock under the lock.
pub struct Local<'a, C> {
    registry: &'a Registry,
    store: StoreId,
    clock: C,
}

impl Registry {
    /// Pin the expected identity, including when preparing a pristine root for bootstrap.
    pub fn catalog<C: Fn() -> u64>(&self, store: StoreId, clock: C) -> Local<'_, C> {
        Local { registry: self, store, clock }
    }
}

impl<C: Fn() -> u64> Catalog for Local<'_, C> {
    type Failure = Error;
    async fn discover(&self) -> Result<Metadata, Error> {
        self.registry.discover(Some(self.store))
    }
    async fn lookup(&self, address: &StageAddress) -> Result<Lookup, Error> {
        self.registry.lookup(self.store, address)
    }
    async fn list(
        &self,
        project: Option<&str>,
        limit: usize,
        cursor: Option<&str>,
    ) -> Result<Page, Error> {
        self.registry.list(self.store, project, limit, cursor)
    }
    async fn send(&self, intent: Intent) -> Result<Reply, Error> {
        if intent.store() != self.store {
            return Err(Error::PinMismatch);
        }
        intent.send(self.registry)
    }
    async fn acquire(&self, stage: StageId, lease: &Lease) -> Result<Grant, Error> {
        if lease.store != self.store {
            return Err(Error::PinMismatch);
        }
        self.registry.acquire(stage, lease.clone(), &self.clock)
    }
    async fn renew(
        &self,
        grant: &Grant,
        ttl_ms: u64,
        _request: OperationId,
    ) -> Result<Grant, Error> {
        if grant.store != self.store {
            return Err(Error::PinMismatch);
        }
        self.registry.renew(grant, ttl_ms, &self.clock)
    }
    async fn release(&self, grant: &Grant, _request: OperationId) -> Result<u64, Error> {
        if grant.store != self.store {
            return Err(Error::PinMismatch);
        }
        self.registry.release(grant, &self.clock)
    }
}
