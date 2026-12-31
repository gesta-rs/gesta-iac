use super::catalog::Catalog;
use super::{Error, Grant, Lease, Lookup, Registry, StageAddress, StageBinding, State, StoreId};
use crate::{Reference, Stack, outputs};
use std::collections::BTreeMap;

/// One registered output producer. Relative and qualified spellings resolving
/// to the same stage share its binding, but keep their original `Reference::fqn`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Producer {
    pub binding: StageBinding,
    /// Distinct references, sorted independently of program declaration order.
    pub references: Vec<Reference>,
}

/// A read-only membership snapshot. The consumer can be a preview of an
/// unregistered stage. Every producer must already have a binding.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReferenceBindings {
    pub address: StageAddress,
    pub consumer: Lookup,
    /// One entry per producer in address order.
    pub producers: Vec<Producer>,
}

fn producer(lookup: Lookup, references: Vec<Reference>) -> Result<Producer, Error> {
    if lookup.project.is_none() {
        return Err(Error::MissingProject);
    }
    let binding = lookup.binding.ok_or(Error::UnknownStage)?;
    Ok(Producer { binding, references })
}

impl ReferenceBindings {
    /// Read through a pinned catalog. Remote lookups are independent transactions:
    /// never mix membership generations, even for unchanged producer names.
    pub async fn preview<C: Catalog>(catalog: &C, stack: &Stack) -> Result<Self, C::Failure> {
        let targets = Targets::collect(stack)?;
        let consumer = catalog.lookup(targets.address).await?;
        if consumer.project.is_none() {
            return Err(Error::MissingProject.into());
        }
        let mut producers = Vec::with_capacity(targets.groups.len());
        for (target, references) in targets.groups {
            let lookup = catalog.lookup(&target).await?;
            if lookup.metadata != consumer.metadata {
                return Err(Error::StaleMembership.into());
            }
            producers.push(producer(lookup, references)?);
        }
        Ok(Self { address: targets.address.clone(), consumer, producers })
    }

    /// Compare the evaluated references again before sending the lease. The
    /// registry compares these generations atomically when fencing the writer.
    pub async fn admit<C: Catalog>(
        &self,
        catalog: &C,
        stack: &Stack,
        lease: &Lease,
    ) -> Result<Grant, C::Failure> {
        let current = Self::preview(catalog, stack).await?;
        if current.consumer.metadata.store != self.consumer.metadata.store
            || lease.store != self.consumer.metadata.store
        {
            return Err(Error::PinMismatch.into());
        }
        if current.consumer.metadata.membership_generation
            != self.consumer.metadata.membership_generation
            || lease.membership_generation != self.consumer.metadata.membership_generation
        {
            return Err(Error::StaleMembership.into());
        }
        let binding = self.consumer.binding.as_ref().ok_or(Error::UnknownStage)?;
        if current != *self || lease.binding_generation != binding.generation() {
            return Err(Error::StaleBinding.into());
        }
        catalog.acquire(binding.stage(), lease).await
    }
}

struct Targets<'a> {
    address: &'a StageAddress,
    groups: BTreeMap<StageAddress, Vec<Reference>>,
}

impl<'a> Targets<'a> {
    fn collect(stack: &'a Stack) -> Result<Self, Error> {
        let address = stack.stage();
        let values = stack.resources().iter().map(|d| &d.props).chain(stack.outputs().values());
        let (mut groups, errors) = outputs::group(address.project(), values);
        if !errors.is_empty() {
            return Err(Error::InvalidName);
        }
        for refs in groups.values_mut() {
            refs.sort_unstable();
        }
        Ok(Self { address, groups })
    }

    fn bind(self, state: &State, store: StoreId) -> Result<ReferenceBindings, Error> {
        let consumer = state.lookup(store, self.address)?;
        let mut producers = Vec::with_capacity(self.groups.len());
        for (target, references) in self.groups {
            producers.push(producer(state.lookup(store, &target)?, references)?);
        }
        Ok(ReferenceBindings { address: self.address.clone(), consumer, producers })
    }

    fn recheck(
        self,
        state: &State,
        expected: &ReferenceBindings,
    ) -> Result<ReferenceBindings, Error> {
        let metadata = &expected.consumer.metadata;
        if state.discover(Some(metadata.store))?.membership_generation
            != metadata.membership_generation
        {
            return Err(Error::StaleMembership);
        }
        let current = self.bind(state, metadata.store)?;
        if current != *expected {
            return Err(Error::StaleBinding);
        }
        Ok(current)
    }
}

/// A registered writer and the producer identities checked when acquiring it.
/// Release the grant explicitly. Dropping this value leaves the lease until expiry.
#[must_use]
pub struct RegisteredSession<'a> {
    registry: &'a Registry,
    binding: StageBinding,
    producers: Vec<Producer>,
    grant: Grant,
}

impl RegisteredSession<'_> {
    pub fn address(&self) -> &StageAddress {
        self.binding.address()
    }
    pub fn binding(&self) -> &StageBinding {
        &self.binding
    }
    pub fn producers(&self) -> &[Producer] {
        &self.producers
    }

    /// Pass the current grant to registry operations. Each operation fences it again.
    pub fn grant(&self) -> &Grant {
        &self.grant
    }

    /// Borrow this session for compilation, dispatch or recovery. Renew between
    /// calls, then borrow a new writer with the confirmed grant.
    pub fn writer<'a>(
        &'a self,
        key: &'a crate::record::RecordKey<'a>,
        clock: &'a dyn Fn() -> u64,
    ) -> Result<crate::registered::Writer<'a>, Error> {
        if !key.bound_to(self.binding.stack(), self.binding.stage()) {
            return Err(Error::StaleBinding);
        }
        Ok(crate::registered::Writer { registry: self.registry, grant: &self.grant, key, clock })
    }

    /// Replace the session's grant only after the registry confirms renewal.
    pub fn renew(&mut self, ttl_ms: u64, clock: impl FnOnce() -> u64) -> Result<(), Error> {
        self.grant = self.registry.renew(&self.grant, ttl_ms, clock)?;
        Ok(())
    }

    /// Close the lease. An exact retry returns the same fencing generation.
    pub fn release(&self, clock: impl FnOnce() -> u64) -> Result<u64, Error> {
        self.registry.release(&self.grant, clock)
    }
}

impl Registry {
    /// Resolve references in declared props and outputs before replacing them
    /// with values. Reads the consumer and all producers at one membership
    /// generation. Creates nothing and does not read output values.
    pub fn bind_references(
        &self,
        store: StoreId,
        stack: &Stack,
    ) -> Result<ReferenceBindings, Error> {
        let targets = Targets::collect(stack)?;
        self.read(|state| targets.bind(state, store))
    }

    /// Recheck a preview after evaluating the program again. A membership
    /// change requires a new snapshot even if the producer names still match.
    /// This checks identities, not output freshness or permission to write.
    pub fn check_references(
        &self,
        expected: &ReferenceBindings,
        stack: &Stack,
    ) -> Result<(), Error> {
        let targets = Targets::collect(stack)?;
        self.read(|state| targets.recheck(state, expected).map(drop))
    }

    pub(crate) fn acquire_plan(
        &self,
        stack: &Stack,
        pin: &crate::reservation::Pin,
        lease: Lease,
        clock: impl FnOnce() -> u64,
    ) -> Result<RegisteredSession<'_>, Error> {
        use crate::record::transport;
        let targets = Targets::collect(stack)?;
        self.update(false, |state| {
            let current = targets.bind(state, lease.store)?;
            if current.consumer.metadata.membership_generation != pin.membership_generation {
                return Err(Error::StaleMembership);
            }
            let binding = current.consumer.binding.ok_or(Error::UnknownStage)?;
            if binding != pin.binding {
                return Err(Error::StaleBinding);
            }
            let base = Self::sample(state, &binding)?;
            if !transport::matches_digest(&base.head, &pin.head)
                || base.ownership_epoch != pin.ownership_epoch
            {
                return Err(crate::capacity::Error::StalePlan.into());
            }
            let grant = state.acquire_writer(binding.stage(), lease, clock)?;
            Ok(RegisteredSession { registry: self, binding, producers: current.producers, grant })
        })
    }

    /// Recheck the preview and acquire its registered consumer in one transaction.
    /// A new consumer must first register and take a fresh preview. A pending
    /// operation yields a recovery-only grant, never authority for a new plan.
    /// Producer identities do not prove the freshness of their outputs.
    pub fn acquire_session(
        &self,
        expected: &ReferenceBindings,
        stack: &Stack,
        lease: Lease,
        clock: impl FnOnce() -> u64,
    ) -> Result<RegisteredSession<'_>, Error> {
        let targets = Targets::collect(stack)?;
        self.update(false, |state| {
            let current = targets.recheck(state, expected)?;
            let binding = current.consumer.binding.ok_or(Error::UnknownStage)?;
            let grant = state.acquire_writer(binding.stage(), lease, clock)?;
            Ok(RegisteredSession { registry: self, binding, producers: current.producers, grant })
        })
    }
}
