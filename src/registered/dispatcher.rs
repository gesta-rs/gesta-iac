use super::Error;
use crate::{
    Providers,
    dispatch::{Create, CreateResult, Existing, ExistingResult, Retry},
    record::Map,
    registry::{Grant, Registry},
    resource::Registered,
};

/// Select the same provider used to plan a declaration. The token only selects an
/// adapter. The registry authenticates the exact token, scope, copy and dispatch
/// against the frozen intent before the adapter can reach the provider.
pub struct Dispatcher<'a> {
    provider: &'a dyn Registered,
    registry: &'a Registry,
    grant: &'a Grant,
    clock: &'a dyn Fn() -> u64,
}

impl<'a> Dispatcher<'a> {
    /// A provider registered only with [`Providers::with`] cannot dispatch or recover
    /// journaled operations. Duplicate registrations are ambiguous even across modes.
    pub fn new(
        providers: &'a Providers,
        token: &str,
        registry: &'a Registry,
        grant: &'a Grant,
        clock: &'a dyn Fn() -> u64,
    ) -> Result<Self, Error> {
        let provider = providers.registered(token).ok_or_else(|| {
            Error::Invalid(format!("expected one journaled provider for {token}"))
        })?;
        Ok(Self { provider, registry, grant, clock })
    }

    /// Credential-free destination committed to the approval before any mutation.
    pub fn scope(&self) -> &[u8] {
        self.provider.scope()
    }

    /// Send an initial create only from its pending journal entry.
    pub async fn create(
        &self,
        input: &Create<'_>,
        proposed: &Map,
        dirty_generation: u64,
    ) -> Result<CreateResult, Error> {
        Ok(self
            .provider
            .execute_create(
                self.registry,
                self.grant,
                input,
                proposed,
                dirty_generation,
                self.clock,
            )
            .await?)
    }

    /// Observe a previous attempt without reissuing the create.
    pub async fn recover_create(&self, input: &Create<'_>) -> Result<CreateResult, Error> {
        Ok(self.provider.recover_create(self.registry, self.grant, input, self.clock).await?)
    }

    /// Consume a final negative observation for exactly the specified attempt.
    pub async fn retry_create(
        &self,
        input: &Create<'_>,
        retry: Retry<'_>,
    ) -> Result<CreateResult, Error> {
        Ok(self.provider.retry_create(self.registry, self.grant, input, retry, self.clock).await?)
    }

    /// Execute the approved mutation of an existing resource, including a replacement step.
    pub async fn existing(
        &self,
        input: &Existing<'_>,
        proposed: &Map,
        dirty_generation: u64,
    ) -> Result<ExistingResult, Error> {
        Ok(self
            .provider
            .execute_existing(
                self.registry,
                self.grant,
                input,
                proposed,
                dirty_generation,
                self.clock,
            )
            .await?)
    }

    /// Resolve an admitted dispatch by its pinned lookup, never by its display name.
    pub async fn recover_existing(&self, input: &Existing<'_>) -> Result<ExistingResult, Error> {
        Ok(self.provider.recover_existing(self.registry, self.grant, input, self.clock).await?)
    }
}
