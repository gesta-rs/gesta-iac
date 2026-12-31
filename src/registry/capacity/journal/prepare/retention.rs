use super::{
    Denied, Error, MAX_COUNTER, Prepared, Published, Refusal, Registry, Value, counter, digest,
    dispatch, hash, transport,
};
use crate::{
    identity::{EvidenceId, PinId, ResourceId, StageBinding, StageId, TicketId},
    registry::{EdgeRelease, ReadPin, ReleaseTicket, State, local::Objects},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
mod reader;
#[cfg(test)]
mod tests;

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Retention {
    nodes: BTreeMap<String, Node>,
    // Permanent references, independent of expiring reader and history pins.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(super) copies: BTreeMap<EvidenceId, super::closed::RetainedCopy>,
    pins: BTreeMap<PinId, ReadPin>,
    #[serde(default)]
    dirty: BTreeMap<String, std::collections::BTreeSet<ResourceId>>,
    #[serde(default)]
    retained: BTreeMap<String, (crate::capacity::Base, u64)>,
    historical: BTreeMap<String, Value>,
    queue: VecDeque<(String, String)>,
    ticket: Option<(ReleaseTicket, Option<EdgeRelease>)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Node {
    page: bool,
    references: u64,
}

fn roots(head: &Value) -> impl Iterator<Item = &str> {
    ["resources", "ownership", "evidence", "availability"]
        .into_iter()
        .filter_map(move |k| head.get("roots")?.get(k)?.as_str())
}

fn children(node: &Node, bytes: &[u8]) -> Result<Vec<(String, bool)>, Error> {
    if !node.page {
        return Ok(Vec::new());
    }
    let page = transport::parse(bytes).map_err(Denied::from)?;
    let mut result = Vec::new();
    match page.get("kind").and_then(Value::as_str) {
        Some("branch") => {
            for child in page.get("children").and_then(Value::as_array).ok_or(Error::Recovery)? {
                result.push((digest(child, "page")?.to_owned(), true));
            }
        }
        Some("leaf") => {
            for row in page.get("entries").and_then(Value::as_array).ok_or(Error::Recovery)? {
                let value = row.get("value").ok_or(Error::Recovery)?;
                if value.get("version").is_some() {
                    result.push((digest(value, "version")?.to_owned(), false));
                }
            }
        }
        _ => return Err(Error::Recovery),
    }
    Ok(result)
}

// Compute the fallible part before taking the operation out of the memory ledger.
pub(super) struct Additions {
    nodes: BTreeMap<String, Node>,
    edges: BTreeMap<String, Vec<(String, bool)>>,
}
impl Additions {
    pub(super) fn plan(prior: Option<&Published>, candidate: &Prepared) -> Result<Self, Error> {
        if candidate.retained.iter().any(|(id, copy)| {
            !candidate.pins.contains_key(&copy.version)
                || prior.is_some_and(|p| p.retention.copies.contains_key(id))
        }) {
            return Err(Error::Recovery);
        }
        Self::build(
            prior.map(|p| (&p.retention, &p.objects)),
            &candidate.head,
            &candidate.pins,
            candidate.retained.values(),
        )
    }
    fn build<'a>(
        prior: Option<(&Retention, &Objects)>,
        head: &Value,
        pins: &Objects,
        copies: impl Iterator<Item = &'a super::closed::RetainedCopy>,
    ) -> Result<Self, Error> {
        let mut added = BTreeMap::<String, Node>::new();
        let mut edges = BTreeMap::new();
        let mut pending: Vec<_> = roots(head)
            .map(|id| (id.to_owned(), true))
            .chain(copies.map(|copy| (copy.version.clone(), false)))
            .collect();
        while let Some((id, page)) = pending.pop() {
            let old = prior.and_then(|(r, _)| r.nodes.get(&id));
            let first = !added.contains_key(&id);
            let node = added
                .entry(id.clone())
                .or_insert_with(|| Node { page, references: old.map_or(0, |n| n.references) });
            if page != node.page
                || old.is_some_and(|n| n.page != page)
                || node.references >= MAX_COUNTER
            {
                return Err(Error::Recovery);
            }
            node.references += 1;
            if !first || prior.is_some_and(|(_, objects)| objects.contains_key(&id)) {
                continue;
            }
            if pins.contains_key(&id) {
                let outgoing = children(node, &pins.checked(&id)?)?;
                pending.extend(outgoing.iter().cloned());
                edges.insert(id, outgoing);
            }
        }
        Ok(Self { nodes: added, edges })
    }
    pub(super) fn install(self, r: &mut Retention, objects: &mut Objects, pins: Objects) {
        objects.promote(pins, self.edges);
        for (id, node) in self.nodes {
            r.nodes.insert(id, node);
        }
    }
}

impl Published {
    pub(in crate::registry::capacity) fn retained_bytes(&self) -> Result<u64, Error> {
        // Allow one row per immutable object for its digest and reference bookkeeping.
        // A historical head can enqueue up to four edges when its last pin expires.
        const ROW: u64 = 512;
        let r = &self.retention;
        let rows = r.nodes.len() as u64 + r.queue.len() as u64 + 4 * r.historical.len() as u64;
        let bytes = self.objects.payload_bytes(r.nodes.len())?;
        Ok(bytes.saturating_add(rows.saturating_mul(ROW)))
    }
}

impl Retention {
    pub(super) fn accept(&mut self, readers: BTreeMap<PinId, ReadPin>) {
        self.pins.extend(readers);
    }
    pub(super) fn retire(&mut self, id: String, head: Value) {
        if self.retained.contains_key(&id) || self.pins.values().any(|pin| pin.head == id) {
            self.historical.insert(id, head);
        } else {
            self.enqueue(&id, &head);
        }
    }
    fn enqueue(&mut self, id: &str, head: &Value) {
        self.queue.extend(roots(head).map(|child| (id.to_owned(), child.to_owned())));
    }
    fn prune(&mut self, now: u64) {
        self.pins.retain(|_, p| p.expires_ms > now);
        self.dirty
            .retain(|root, _| self.pins.values().any(|pin| pin.dirty.root.as_ref() == Some(root)));
        self.retained.retain(|_, (_, until)| *until > now);
        self.historical.retain(|id, head| {
            if self.retained.contains_key(id) || self.pins.values().any(|p| &p.head == id) {
                return true;
            }
            self.queue.extend(roots(head).map(|child| (id.clone(), child.to_owned())));
            false
        });
    }
    pub(super) fn validate(&self, p: &Published, stage: StageId) -> Result<(), Error> {
        let mut incoming = BTreeMap::<String, u64>::new();
        for (root, members) in &self.dirty {
            if dispatch::dirty_root(members.iter().copied())?.as_ref() != Some(root)
                || !self.pins.values().any(|pin| pin.dirty.root.as_ref() == Some(root))
            {
                return Err(Error::Recovery);
            }
        }
        for (id, (base, until)) in &self.retained {
            if id != &base.head
                || *until > MAX_COUNTER
                || (*id != p.base.head && !self.historical.contains_key(id))
            {
                return Err(Error::Recovery);
            }
        }
        for (id, head) in &self.historical {
            if hash(head)? != *id
                || !(self.retained.contains_key(id)
                    || self.pins.values().any(|pin| pin.head == *id))
            {
                return Err(Error::Recovery);
            }
        }
        for (id, pin) in &self.pins {
            if pin.id != *id
                || pin.stage != stage
                || pin.dirty.root.as_ref().is_some_and(|root| !self.dirty.contains_key(root))
                || (pin.head != p.base.head && !self.historical.contains_key(&pin.head))
            {
                return Err(Error::Recovery);
            }
        }
        for copy in self.copies.values() {
            if self.nodes.get(&copy.version).is_none_or(|node| node.page)
                || !p.objects.contains_key(&copy.version)
            {
                return Err(Error::Recovery);
            }
            *incoming.entry(copy.version.clone()).or_default() += 1;
        }
        for id in std::iter::once(&p.head)
            .chain(self.historical.values())
            .flat_map(roots)
            .chain(self.queue.iter().map(|(_, id)| id.as_str()))
        {
            *incoming.entry(id.to_owned()).or_default() += 1;
        }
        for (id, node) in &self.nodes {
            if !transport::valid_hash(id) {
                return Err(Error::Recovery);
            }
            let edges = p.objects.edges(id);
            if !node.page && !edges.is_empty() {
                return Err(Error::Recovery);
            }
            for (child, page) in edges {
                if self.nodes.get(child).is_none_or(|n| n.page != *page) {
                    return Err(Error::Recovery);
                }
                *incoming.entry(child.clone()).or_default() += 1;
            }
        }
        if incoming.len() != self.nodes.len()
            || self.nodes.iter().any(|(k, n)| incoming.get(k) != Some(&n.references))
            || p.objects.keys().any(|id| !self.nodes.contains_key(id))
            || self.pins.len() > 64
        {
            return Err(Error::Recovery);
        }
        Ok(())
    }
    fn begin(&mut self, stage: StageId, now: u64) -> Result<Option<ReleaseTicket>, Error> {
        if let Some((ticket, _)) = &self.ticket {
            return Ok(Some(ticket.clone()));
        }
        self.prune(now);
        let Some((parent, edge)) = self.queue.front() else { return Ok(None) };
        let ticket = ReleaseTicket {
            id: TicketId::candidate().map_err(|_| Error::Io)?,
            stage,
            parent: parent.clone(),
            edge: edge.clone(),
        };
        self.ticket = Some((ticket.clone(), None));
        Ok(Some(ticket))
    }
    fn apply(
        &mut self,
        objects: &mut Objects,
        request: &ReleaseTicket,
    ) -> Result<EdgeRelease, Error> {
        let (_, receipt) =
            self.ticket.as_mut().filter(|(t, _)| t == request).ok_or(Error::AckMismatch)?;
        if let Some(effect) = receipt {
            return Ok(effect.clone());
        }
        let (parent, id) = self.queue.front().ok_or(Error::Recovery)?;
        if parent != &request.parent || id != &request.edge {
            return Err(Error::Recovery);
        }
        let node = self.nodes.get_mut(id).ok_or(Error::Recovery)?;
        let remaining = node.references.checked_sub(1).ok_or(Error::Recovery)?;
        let enqueue = if remaining == 0 {
            let outgoing = objects.remove(id);
            self.nodes.remove(id);
            let id = id.clone();
            self.queue.extend(outgoing.into_iter().map(|(edge, _)| (id.clone(), edge)));
            Some(id)
        } else {
            node.references = remaining;
            None
        };
        self.queue.pop_front();
        let effect = EdgeRelease { remaining, enqueue };
        *receipt = Some(effect.clone());
        Ok(effect)
    }
}

fn published<'a>(s: &'a mut State, binding: &StageBinding) -> Result<&'a mut Published, Error> {
    if s.resolve(binding.store(), binding.address())?.as_ref() != Some(binding) {
        return Err(Error::StaleBinding);
    }
    s.ledger.as_mut().and_then(|b| b.published.get_mut(&binding.stage())).ok_or(Error::Incomplete)
}

impl Registry {
    /// Journal one release before decrementing. A restart returns the same ticket,
    /// even after a successful decrement whose reply was lost. None means no work is ready.
    pub fn begin_reclamation(
        &self,
        binding: &StageBinding,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<ReleaseTicket>, Error> {
        self.update(false, |s| {
            let r = &mut published(s, binding)?.retention;
            let new = r.ticket.is_none();
            let count = r.pins.len() + r.retained.len();
            let result = r.begin(binding.stage(), clock())?;
            s.writer_changed =
                new && (result.is_some() || r.pins.len() + r.retained.len() != count);
            Ok(result)
        })
    }
    /// Release exactly one parent edge and queue its children on the last reference.
    /// The effect remains replayable until explicitly acknowledged.
    pub fn release_edge(
        &self,
        binding: &StageBinding,
        ticket: &ReleaseTicket,
    ) -> Result<EdgeRelease, Error> {
        self.update(false, |s| {
            let p = published(s, binding)?;
            let changed = matches!(p.retention.ticket, Some((_, None)));
            let effect = p.retention.apply(&mut p.objects, ticket)?;
            s.writer_changed = changed;
            Ok(effect)
        })
    }
    /// Forget an applied ticket. After a lost reply, resume with `begin_reclamation`.
    pub fn acknowledge_reclamation(
        &self,
        binding: &StageBinding,
        ticket: &ReleaseTicket,
    ) -> Result<(), Error> {
        self.update(false, |s| {
            let r = &mut published(s, binding)?.retention;
            match &r.ticket {
                Some((t, Some(_))) if t == ticket => r.ticket = None,
                None => return Ok(()),
                _ => return Err(Error::AckMismatch),
            }
            s.writer_changed = true;
            Ok(())
        })
    }
}
