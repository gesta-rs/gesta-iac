use super::{
    Error, JournalEntry, JournalReader, Snapshot, VerifiedJournal, journal::Authenticated,
    journal_root,
};
use crate::identity::DispatchId;
use std::collections::BTreeMap;

/// A complete journal index pinned to one operation and one journal root.
/// A terminal result is not implied: inspect each entry before publishing.
pub struct JournalGraph<'a> {
    order: Vec<DispatchId>,
    journals: BTreeMap<DispatchId, VerifiedJournal<'a>>,
}

impl<'a> JournalGraph<'a> {
    /// Prerequisites precede their consumers. Independent traversals start in plan
    /// index order and follow the dependency order in each sealed approval.
    pub fn order(&self) -> &[DispatchId] {
        &self.order
    }

    pub fn get(&self, id: DispatchId) -> Option<&VerifiedJournal<'a>> {
        self.journals.get(&id)
    }
}

struct Pending<'a> {
    position: usize,
    records: Authenticated<'a>,
    next: Option<usize>,
}

impl Pending<'_> {
    fn next_dependency(&mut self) -> Result<Option<DispatchId>, Error> {
        let next = self.next.get_or_insert(0);
        let Some(value) = self.records.dependencies()?.get(*next) else {
            return Ok(None);
        };
        *next += 1;
        value.text()?.parse().map(Some).map_err(|_| Error::InvalidIndex)
    }
}

impl<'a> JournalReader<'a> {
    /// Read every provider dispatch once, checking the complete index against the pinned
    /// journal root. Only the caller-owned entry buffer and the decoded records
    /// survive the scan. The buffer is replaced and must be ignored on error.
    pub fn open_graph<E: From<Error>>(
        &'a self,
        entries: &'a mut Vec<JournalEntry>,
        expected_root: Option<&str>,
        load: impl FnMut(DispatchId) -> Result<Snapshot, E>,
    ) -> Result<JournalGraph<'a>, E> {
        self.open_present(entries, expected_root, |_| false, |_| false, |_| false, load)
    }

    pub(crate) fn open_present<E: From<Error>>(
        &'a self,
        entries: &'a mut Vec<JournalEntry>,
        expected_root: Option<&str>,
        blocked: impl Fn(DispatchId) -> bool,
        completed: impl Fn(DispatchId) -> bool,
        reduced: impl Fn(DispatchId) -> bool,
        mut load: impl FnMut(DispatchId) -> Result<Snapshot, E>,
    ) -> Result<JournalGraph<'a>, E> {
        entries.clear();
        entries.reserve(self.plan.dispatch_count());
        let mut pending = BTreeMap::new();
        for id in self.plan.dispatch_ids() {
            if blocked(id)
                || completed(id)
                || self.plan.dispatch(id).is_some_and(|step| step.action() == "retain")
            {
                continue;
            }
            let Snapshot { entry, intent, frame, .. } = load(id)?;
            if entry.dispatch != id {
                return Err(Error::JournalIdentity.into());
            }
            let records = self.authenticate(&entry, &intent, &frame, reduced(id))?;
            pending.insert(id, Pending { position: entries.len(), records, next: None });
            entries.push(entry);
        }
        if journal_root(entries.iter())?.as_deref() != expected_root {
            return Err(Error::StaleJournal.into());
        }

        let mut graph =
            JournalGraph { order: Vec::with_capacity(entries.len()), journals: BTreeMap::new() };
        let mut stack = Vec::new();
        while let Some((&start, _)) = pending.first_key_value() {
            stack.push(start);
            while let Some(&id) = stack.last() {
                let current = pending.get_mut(&id).ok_or(Error::InvalidIndex)?;
                if let Some(dep) = current.next_dependency()? {
                    // open_intent checked membership. Removed nodes are complete;
                    // a pending node with a cursor is already on this path.
                    if let Some(prior) = pending.get(&dep) {
                        if prior.next.is_some() {
                            return Err(Error::InvalidIndex.into());
                        }
                        stack.push(dep);
                    }
                    continue;
                }
                stack.pop();
                let node = pending.remove(&id).ok_or(Error::InvalidIndex)?;
                let entry = entries.get(node.position).ok_or(Error::InvalidIndex)?;
                let verified =
                    self.verify_dependencies(entry, node.records, &completed, |id| graph.get(id))?;
                graph.order.push(entry.dispatch);
                graph.journals.insert(entry.dispatch, verified);
            }
        }
        Ok(graph)
    }
}
