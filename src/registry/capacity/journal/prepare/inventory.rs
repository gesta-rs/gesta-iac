use super::{
    Action, Denied, Error, Grant, Prepared, Refusal, Registry, Value, Work, digest, dispatch, hash,
    json, reach::Reach, transport, version,
};
use crate::{capacity::FrozenPlan, dispatch::VerifyInventory};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::registry) struct Page {
    kind: String,
    pub(in crate::registry) next: Option<String>,
    pub(in crate::registry) pages: Vec<String>,
    pub(in crate::registry) versions: Vec<String>,
}
fn ordered(ids: &[String]) -> bool {
    ids.iter().all(|v| transport::valid_hash(v)) && ids.windows(2).all(|w| matches!(w,[a,b] if a<b))
}
impl Page {
    pub(in crate::registry) fn check(&self) -> Result<(), Denied> {
        if self.pages.len() + self.versions.len() > 256 {
            return Err(Denied::TooLarge);
        }
        if self.kind != "inventory"
            || !ordered(&self.pages)
            || !ordered(&self.versions)
            || self.next.as_ref().is_some_and(|v| !transport::valid_hash(v))
        {
            return Err(Denied::InventoryMismatch);
        }
        Ok(())
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::registry::capacity::journal) struct Inventory {
    pub(in crate::registry::capacity::journal) files: crate::registry::local::Objects,
    #[serde(skip)]
    pages: BTreeMap<String, Page>,
    bytes: u64,
}
impl Inventory {
    pub(super) fn attach(
        &mut self,
        dir: &std::path::Path,
        stage: crate::identity::StageId,
    ) -> Result<(), Error> {
        self.files.attach(dir, stage);
        for id in self.files.keys() {
            let bytes = self.files.read(id).map_err(|_| Error::Recovery)?;
            if bytes.len() > 65536 || self.pages.len() >= 4096 || version(&bytes) != *id {
                return Err(Error::Recovery);
            }
            self.pages
                .insert(id.clone(), serde_json::from_slice(&bytes).map_err(|_| Error::Recovery)?);
        }
        Ok(())
    }
    pub(in crate::registry::capacity::journal) fn validate(&self) -> Result<(), Denied> {
        let mut total = 0;
        for (id, page) in &self.pages {
            page.check()?;
            let bytes = transport::canonical(
                &serde_json::to_value(page).map_err(|_| Denied::InvalidIndex)?,
            )?;
            if version(&bytes) != *id
                || bytes.len() > 65536
                || page.next.as_ref().is_some_and(|n| !self.pages.contains_key(n))
            {
                return Err(Denied::InvalidIndex);
            }
            total += bytes.len() as u64;
        }
        if total != self.bytes || self.pages.len() > 4096 {
            return Err(Denied::InvalidIndex);
        }
        Ok(())
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Position {
    version: u64,
    next: Option<String>,
    page_offset: usize,
    visited: usize,
    versions: usize,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Walk {
    reachable: Reach,
    position: Position,
}
impl Walk {
    pub(super) fn new(root: &str) -> Self {
        Self {
            reachable: Reach::default(),
            position: Position { next: Some(root.to_owned()), ..Position::default() },
        }
    }
    pub(super) fn admit(
        &mut self,
        reachable: Reach,
        inventory: &Inventory,
        remaining: u64,
    ) -> Result<(), Error> {
        if inventory.bytes + 64 * (reachable.pages.len() + reachable.versions.len()) as u64
            > remaining
        {
            return Err(Denied::Capacity.into());
        }
        self.reachable = reachable;
        Ok(())
    }
    pub(super) fn complete(&self) -> bool {
        self.position.next.is_none() && self.position.version != 0
    }
    pub(super) fn valid(&self, inventory: &Inventory, root: &str) -> bool {
        let pos = &self.position;
        if !ordered(&self.reachable.pages)
            || !ordered(&self.reachable.versions)
            || pos.visited > self.reachable.pages.len()
            || pos.versions > self.reachable.versions.len()
            || pos.version > (pos.visited + inventory.pages.len()) as u64
        {
            return false;
        }
        let mut next = Some(root);
        let (mut pages, mut versions) = (0, 0);
        for _ in 0..=inventory.pages.len() {
            let Some(id) = next else {
                return self.complete()
                    && pos.page_offset == 0
                    && pages == pos.visited
                    && versions == pos.versions
                    && pages == self.reachable.pages.len()
                    && versions == self.reachable.versions.len();
            };
            let Some(page) = inventory.pages.get(id) else {
                return false;
            };
            let current = pos.next.as_deref() == Some(id);
            let count = if current { pos.page_offset } else { page.pages.len() };
            if count > page.pages.len()
                || self.reachable.pages.get(pages..pages + count) != page.pages.get(..count)
            {
                return false;
            }
            pages += count;
            if current {
                return pages == pos.visited
                    && versions == pos.versions
                    && (pos.version != 0 || (id == root && count == 0));
            }
            if self.reachable.versions.get(versions..versions + page.versions.len())
                != Some(page.versions.as_slice())
            {
                return false;
            }
            versions += page.versions.len();
            next = page.next.as_deref();
        }
        false
    }
    fn advance(&self, inventory: &Inventory, limit: usize) -> Result<Position, Denied> {
        let mut pos = self.position.clone();
        let id = pos.next.as_ref().ok_or(Denied::StaleCursor)?;
        let page = inventory.pages.get(id).ok_or(Denied::MissingObject)?;
        let chunk = page.pages.get(pos.page_offset..).ok_or(Denied::StaleCursor)?;
        let count = chunk.len().min(limit);
        if self.reachable.pages.get(pos.visited..pos.visited + count) != chunk.get(..count) {
            return Err(Denied::InventoryMismatch);
        }
        pos.page_offset += count;
        pos.visited += count;
        if pos.page_offset == page.pages.len() {
            let end = pos.versions + page.versions.len();
            if self.reachable.versions.get(pos.versions..end) != Some(page.versions.as_slice()) {
                return Err(Denied::InventoryMismatch);
            }
            pos.versions = end;
            pos.next.clone_from(&page.next);
            pos.page_offset = 0;
            if pos.next.is_none()
                && (pos.visited != self.reachable.pages.len()
                    || end != self.reachable.versions.len())
            {
                return Err(Denied::InventoryMismatch);
            }
        }
        pos.version += 1;
        Ok(pos)
    }
}

impl Prepared {
    pub(super) fn progress(&self, w: &Work) -> Result<Value, Error> {
        self.receipt(w, &self.walk.position)
    }
    fn receipt(&self, w: &Work, pos: &Position) -> Result<Value, Error> {
        if pos.version == 0 {
            return w.initial_cursor(&self.manifest);
        }
        let operation = w.open.operation;
        let manifest = hash(&self.manifest)?;
        let inventory = digest(&self.manifest, "inventory")?;
        if pos.next.is_none() {
            return Ok(
                json!({"phase":"verified","operation":operation,"manifest":manifest,"inventory":inventory,"checkpoint":digest(&self.manifest,"checkpoint")?}),
            );
        }
        let (done, todo) =
            self.walk.reachable.pages.split_at_checked(pos.visited).ok_or(Error::Recovery)?;
        let visited = dispatch::ordered_root(done.iter().map(|id| (id, true)))?;
        let frontier =
            dispatch::ordered_root(todo.iter().map(|id| (id, json!({"depth":1,"page":id}))))?;
        Ok(
            json!({"phase":"walk","operation":operation,"manifest":manifest,"inventory":inventory,"version":pos.version,"offset":pos.visited,"frontier":frontier,"visited":visited}),
        )
    }
}

impl Registry {
    /// Stage one canonical inventory page, tail first. Returns its content address.
    /// Replaying an admitted page does not consume the operation's budget again.
    pub fn stage_inventory(
        &self,
        g: &Grant,
        plan: &FrozenPlan,
        bytes: &[u8],
        clock: impl FnOnce() -> u64,
    ) -> Result<String, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Upload, plan.operation(), None, None)?;
            let book = s.ledger.as_mut().ok_or(Refusal::BoundsPending)?;
            let w = book.checked(g, plan)?;
            if bytes.len() > 65536 {
                return Err(Denied::TooLarge.into());
            }
            let id = version(bytes);
            let inventory = &w.journal.inventory;
            if inventory.pages.contains_key(&id) {
                return Ok(id);
            }
            if w.journal.prepared() {
                return Err(Error::Reserved);
            }
            let value = transport::parse(bytes).map_err(Denied::from)?;
            if value.get("next").is_none() {
                return Err(Denied::InventoryMismatch.into());
            }
            let page: Page =
                serde_json::from_value(value).map_err(|_| Denied::InventoryMismatch)?;
            page.check()?;
            if page.next.as_ref().is_some_and(|n| !inventory.pages.contains_key(n)) {
                return Err(Denied::MissingObject.into());
            }
            if inventory.pages.len() >= 4096
                || inventory.bytes + bytes.len() as u64 > w.engine_remaining()?
            {
                return Err(Denied::Capacity.into());
            }
            let inv =
                &mut book.operations.get_mut(&g.stage).ok_or(Error::Recovery)?.journal.inventory;
            inv.files.insert(
                id.clone(),
                transport::encode(bytes).map_err(Denied::from)?,
                Vec::new(),
            );
            inv.bytes += bytes.len() as u64;
            inv.pages.insert(id.clone(), page);
            s.writer_changed = true;
            Ok(id)
        })
    }

    /// Compare the next sorted page ids with the independently authenticated paths.
    /// Each commit checks up to four page receipts and 256 version references. On a
    /// lost reply, replay preparation to read the durable cursor or verification proof.
    pub fn verify_inventory(
        &self,
        g: &Grant,
        request: &VerifyInventory,
        clock: impl FnOnce() -> u64,
    ) -> Result<Value, Error> {
        self.update(false, |s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Resume, request.operation, None, None)?;
            if request.limit == 0 || request.limit > crate::record::MAX_COUNTER {
                return Err(Error::InvalidLimit);
            }
            let w = s
                .ledger
                .as_mut()
                .and_then(|l| l.operations.get_mut(&g.stage))
                .ok_or(Refusal::BoundsPending)?;
            w.check(g, request.operation, w.open.requested_capacity)?;
            let p = w.journal.prepared.as_ref().ok_or(Denied::Blocked)?;
            if request.manifest != hash(&p.manifest)?
                || request.expected_version != p.walk.position.version
            {
                return Err(Denied::StaleCursor.into());
            }
            let pos = p.walk.advance(&w.journal.inventory, request.limit.min(4) as usize)?;
            let prior = &p.walk.position;
            for id in p
                .walk
                .reachable
                .pages
                .get(prior.visited..pos.visited)
                .ok_or(Error::Recovery)?
                .iter()
                .chain(
                    p.walk
                        .reachable
                        .versions
                        .get(prior.versions..pos.versions)
                        .ok_or(Error::Recovery)?,
                )
            {
                p.pins.checked(id)?;
            }
            let receipt = p.receipt(w, &pos)?;
            let prepared = w.journal.prepared.as_mut().ok_or(Error::Recovery)?;
            if pos.next.is_none() {
                prepared.verified = Some(receipt.clone());
            }
            prepared.walk.position = pos;
            s.writer_changed = true;
            Ok(receipt)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ids(text: &str) -> Vec<String> {
        text.chars().map(|ch| ch.to_string().repeat(64)).collect()
    }
    fn fixture(pages: &str, versions: &str) -> (Walk, Inventory) {
        let root = "a".repeat(64);
        let mut walk = Walk::new(&root);
        walk.reachable = Reach { pages: ids("12345"), versions: ids("67") };
        let mut inventory = Inventory::default();
        inventory.pages.insert(
            root,
            Page {
                kind: "inventory".into(),
                next: None,
                pages: ids(pages),
                versions: ids(versions),
            },
        );
        (walk, inventory)
    }
    #[test]
    fn counts_and_order_are_global_across_linked_pages() {
        let (mut walk, mut inv) = fixture("12", "6");
        let tail = "b".repeat(64);
        inv.pages.get_mut(&"a".repeat(64)).unwrap().next = Some(tail.clone());
        inv.pages.insert(
            tail.clone(),
            Page { kind: "inventory".into(), next: None, pages: ids("345"), versions: ids("7") },
        );
        walk.position = walk.advance(&inv, 1).unwrap();
        assert_eq!(walk.position.visited, 1);
        walk.position = walk.advance(&inv, 4).unwrap();
        assert_eq!(walk.position.next.as_ref(), Some(&tail));
        assert!(walk.valid(&inv, &"a".repeat(64)));
        assert!(walk.advance(&inv, 4).unwrap().next.is_none());
        inv.pages.get_mut(&tail).unwrap().versions = ids("67");
        assert!(matches!(walk.advance(&inv, 4), Err(Denied::InventoryMismatch)));
        assert_eq!(walk.position.visited, 2);
    }
    #[test]
    fn omissions_substitutions_and_unreachable_objects_never_verify() {
        for (pages, versions) in [
            ("1234", "67"),
            ("123456", "67"),
            ("12345", "6"),
            ("12345", "678"),
            ("12347", "67"),
            ("12345", "68"),
        ] {
            let (mut walk, inv) = fixture(pages, versions);
            walk.position = walk.advance(&inv, 3).unwrap();
            assert!(matches!(walk.advance(&inv, 4), Err(Denied::InventoryMismatch)));
        }
        for pages in ["112", "21"] {
            let (_, inv) = fixture(pages, "");
            assert_eq!(inv.pages.values().next().unwrap().check(), Err(Denied::InventoryMismatch));
        }
    }
}
