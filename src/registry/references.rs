use super::{Error, Lookup, Registry, StageAddress, StageBinding, StoreId};
use crate::{Reference, Stack, outputs};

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

impl Registry {
    /// Resolve references in declared props and outputs before replacing them
    /// with values. Reads the consumer and all producers at one membership
    /// generation. Creates nothing and does not read output values.
    pub fn bind_references(
        &self,
        store: StoreId,
        stack: &Stack,
    ) -> Result<ReferenceBindings, Error> {
        let address = stack.stage();
        let values = stack.resources().iter().map(|d| &d.props).chain(stack.outputs().values());
        let (mut groups, errors) = outputs::group(address.project(), values);
        if !errors.is_empty() {
            return Err(Error::InvalidName);
        }
        for refs in groups.values_mut() {
            refs.sort_unstable();
        }
        self.read(|state| {
            let consumer = state.lookup(store, address)?;
            let mut producers = Vec::with_capacity(groups.len());
            for (target, references) in groups {
                let lookup = state.lookup(store, &target)?;
                if lookup.project.is_none() {
                    return Err(Error::MissingProject);
                }
                let binding = lookup.binding.ok_or(Error::UnknownStage)?;
                producers.push(Producer { binding, references });
            }
            Ok(ReferenceBindings { address: address.clone(), consumer, producers })
        })
    }

    /// Recheck a preview after evaluating the program again. A membership
    /// change requires a new snapshot even if the producer names still match.
    /// This checks identities, not output freshness or permission to write.
    pub fn check_references(
        &self,
        expected: &ReferenceBindings,
        stack: &Stack,
    ) -> Result<(), Error> {
        let metadata = &expected.consumer.metadata;
        let current = self.bind_references(metadata.store, stack)?;
        if current.consumer.metadata.membership_generation != metadata.membership_generation {
            return Err(Error::StaleMembership);
        }
        if current != *expected {
            return Err(Error::StaleBinding);
        }
        Ok(())
    }
}
