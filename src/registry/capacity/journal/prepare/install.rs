use super::{
    Action, Denied, Error, Grant, Prepared, Refusal, Registry, Value, Work, counter,
    decision::receipt, digest, transport,
};
use crate::{
    identity::OperationId,
    ownership::{ActivePublication, Decision, Install, Progress, Publication},
    registry::capacity::Ledger,
};

impl Prepared {
    fn installation(&self, w: &Work, d: &Decision) -> Result<Install, Error> {
        if self.decision(w, d.stage)? != *d {
            return Err(Error::DecisionMismatch);
        }
        let head = digest(&self.manifest, "candidate_head")?;
        let epoch = counter(&self.head, "ownership_epoch")?;
        if !matches!(epoch.checked_sub(w.base.ownership_epoch), Some(0 | 1)) {
            return Err(Error::DecisionMismatch);
        }
        Ok(Install::stage(d, head, epoch))
    }

    // Only the stage resolves a page from its pins. The registry authenticates
    // the transferred branch against the root committed by the decision.
    fn root_branch(&self) -> Result<Option<Value>, Error> {
        let root = digest(&self.manifest, "delta_root")?;
        let pin = self.pins.get(root).ok_or(Denied::MissingObject)?;
        let bytes = transport::decode(pin).map_err(Denied::from)?;
        let page = transport::parse(&bytes).map_err(Denied::from)?;
        match page.get("kind").and_then(Value::as_str) {
            Some("branch") => Ok(Some(page)),
            Some("leaf") => Ok(None),
            _ => Err(Denied::InvalidIndex.into()),
        }
    }
}

impl Ledger {
    pub(super) fn validate_installs(&self) -> Result<(), Error> {
        for (&stage, w) in &self.operations {
            let Some(p) = &w.journal.prepared else { continue };
            if p.published_dirty.is_some()
                != self.publications.get(&stage).is_some_and(|a| a.0.published())
                || p.published_dirty
                    .as_ref()
                    .is_some_and(|dirty| p.cleared(w.journal.dirty.as_ref()).as_ref() != Ok(dirty))
            {
                return Err(Error::Recovery);
            }
            if let Some(ack) = &p.installed {
                let d = self.decisions.get(&stage).ok_or(Error::Recovery)?;
                if &p.installation(w, d)? != ack {
                    return Err(Error::Recovery);
                }
            }
        }
        for (&stage, active) in &self.publications {
            let d = self.decisions.get(&stage).ok_or(Error::Recovery)?;
            let p = self
                .operations
                .get(&stage)
                .and_then(|w| w.journal.prepared.as_ref())
                .ok_or(Error::Recovery)?;
            let ack = p.installed.as_ref().ok_or(Error::Recovery)?;
            active
                .0
                .check_stored(d, ack, digest(&p.manifest, "delta_root")?)
                .map_err(|_| Error::Recovery)?;
        }
        Ok(())
    }

    pub(super) fn decided(
        &self,
        g: &Grant,
        operation: OperationId,
        manifest: &str,
    ) -> Result<(&Work, &Prepared, &Decision), Error> {
        let (w, p) = self.publication(g, operation)?;
        let d = self.decisions.get(&g.stage).ok_or(Denied::Blocked)?;
        if d.operation != operation || d.manifest != manifest {
            return Err(Error::DecisionMismatch);
        }
        Ok((w, p, d))
    }
}

/// The installed head pointer and the stage's acknowledgement are one durable row.
fn acknowledgement(ack: &Install) -> Result<Value, Error> {
    serde_json::to_value(ack).map_err(|_| Error::Recovery)
}

impl Registry {
    /// Install only the candidate named by the registry decision, against its
    /// pinned predecessor. Replay returns the original acknowledgement, including
    /// its closed gate sequence. Installation neither clears dirtiness nor opens reads.
    pub fn install_publication(
        &self,
        g: &Grant,
        operation: OperationId,
        manifest: &str,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Install, operation, None, None)?;
            let book = s.ledger.as_mut().ok_or(Refusal::BoundsPending)?;
            let (w, p, d) = book.decided(g, operation, manifest)?;
            if let Some(ack) = &p.installed {
                return acknowledgement(ack);
            }
            let installed = p.installation(w, d)?;
            let result = acknowledgement(&installed)?;
            book.operations
                .get_mut(&g.stage)
                .and_then(|w| w.journal.prepared.as_mut())
                .ok_or(Error::Recovery)?
                .installed = Some(installed);
            s.writer_changed = true;
            Ok(result)
        })
    }

    /// Read the installed head under the recovery grant, never as a current read.
    /// A decision without a matching installation has no installed head yet.
    pub fn installed_head(
        &self,
        g: &Grant,
        operation: OperationId,
        manifest: &str,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<Value>, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Observe, operation, None, None)?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            let (_, p, _) = book.decided(g, operation, manifest)?;
            Ok(p.installed.as_ref().map(|_| p.head.clone()))
        })
    }

    /// Start one invisible ownership shadow using the installed stage receipt.
    /// A successor receives the stored cursor, never a new traversal.
    pub fn begin_ownership(
        &self,
        g: &Grant,
        operation: OperationId,
        manifest: &str,
        clock: impl FnOnce() -> u64,
    ) -> Result<Progress, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Install, operation, None, None)?;
            let book = s.ledger.as_mut().ok_or(Refusal::BoundsPending)?;
            let (_, p, d) = book.decided(g, operation, manifest)?;
            let ack = p.installed.as_ref().ok_or(Denied::Blocked)?;
            if let Some(active) = book.publications.get(&g.stage) {
                return Ok(active.0.progress().clone());
            }
            let publication = Publication::begin(
                receipt(d)?,
                p.manifest.clone(),
                acknowledgement(ack)?,
                g,
                p.root_branch()?,
            )
            .map_err(|_| Error::DecisionMismatch)?;
            let cursor = publication.progress().clone();
            book.publications.insert(g.stage, ActivePublication(publication));
            s.writer_changed = true;
            Ok(cursor)
        })
    }
}
