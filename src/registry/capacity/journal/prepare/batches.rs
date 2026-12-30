use super::{Action, Denied, Error, Grant, Prepared, Refusal, Registry, Value, transport};
use crate::{
    identity::OperationId,
    ownership::{Error as Rejected, Progress, Publication},
};

fn refusal(reason: Rejected) -> Error {
    match reason {
        Rejected::Grant(error) => error,
        Rejected::WrongStage => Error::WrongStage,
        Rejected::DecisionMismatch => Error::DecisionMismatch,
        Rejected::StaleOwner => Denied::StaleOwner.into(),
        Rejected::TooLarge => Denied::TooLarge.into(),
        Rejected::Incomplete => Error::Incomplete,
        Rejected::StaleBatch => Error::StaleBatch,
        Rejected::WrongLeaf => Error::WrongLeaf,
        Rejected::WrongPage => Error::WrongPage,
        Rejected::SupersededOperation => Error::SupersededOperation,
        Rejected::BatchConflict => Error::BatchConflict,
        _ => Error::BadRequest,
    }
}

impl Registry {
    fn update_shadow<T>(
        &self,
        g: &Grant,
        operation: OperationId,
        manifest: &str,
        clock: impl FnOnce() -> u64,
        step: impl FnOnce(&mut Publication, &Prepared, u64) -> Result<T, Rejected>,
    ) -> Result<T, Error> {
        self.update(false, |s| {
            let now = clock();
            s.check_writer(g, now)?;
            g.authorize(Action::Install, operation, None, None)?;
            let book = s.ledger.as_mut().ok_or(Refusal::BoundsPending)?;
            book.decided(g, operation, manifest)?;
            let prepared = book
                .operations
                .get(&g.stage)
                .and_then(|w| w.journal.prepared.as_ref())
                .ok_or(Error::Recovery)?;
            let active = book.publications.get_mut(&g.stage).ok_or(Denied::Blocked)?;
            let result = step(&mut active.0, prepared, now).map_err(refusal)?;
            s.writer_changed = true;
            Ok(result)
        })
    }

    /// Authenticate and expand the next branch supplied by the stage. A branch
    /// cannot replace a partially consumed leaf or skip a pending page.
    pub fn expand_owners(
        &self,
        g: &Grant,
        operation: OperationId,
        manifest: &str,
        branch: &[u8],
        clock: impl FnOnce() -> u64,
    ) -> Result<(), Error> {
        self.update_shadow(g, operation, manifest, clock, |publication, _, _| {
            if branch.len() > 65536 {
                return Err(Rejected::TooLarge);
            }
            publication.expand(transport::parse(branch).map_err(|_| Rejected::WrongPage)?)
        })
    }

    /// Apply one canonical `stage_owners` message from the authenticated stage.
    /// Compare against the registry snapshot pinned at preparation. Commit the
    /// owner changes, cached leaf and replay cursor together, without opening reads.
    pub fn stage_owners(
        &self,
        g: &Grant,
        operation: OperationId,
        manifest: &str,
        message: &[u8],
        clock: impl FnOnce() -> u64,
    ) -> Result<Progress, Error> {
        self.update_shadow(g, operation, manifest, clock, |publication, prepared, now| {
            publication.apply(message, g, now, |id| prepared.prior_owners.get(&id)).cloned()
        })
    }

    /// Switch to the complete shadow and return the registry acknowledgement.
    /// Replaying the exact batch count returns the same receipt. Current reads
    /// remain fenced until the stage publishes and the registry opens the gate.
    pub fn publish_owners(
        &self,
        g: &Grant,
        operation: OperationId,
        manifest: &str,
        expected_batches: u64,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        self.update_shadow(g, operation, manifest, clock, |publication, _, _| {
            publication.flip(operation, manifest, expected_batches)
        })
    }
}
