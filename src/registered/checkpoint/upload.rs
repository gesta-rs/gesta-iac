use super::{Checkpoint, Error, Role, digest, transport};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};

/// Borrowed sealed versions and canonical object bytes. Stage them in order.
#[derive(Clone, Copy)]
pub enum Upload<'a> {
    Resource(&'a [u8]),
    Evidence(&'a [u8]),
    Object(Role, &'a [u8]),
}

struct Order<'a> {
    pages: BTreeMap<Cow<'a, str>, &'a [u8]>,
    sent: BTreeSet<(Role, &'a [u8])>,
    uploads: Vec<Upload<'a>>,
}
impl<'a> Order<'a> {
    fn visit(&mut self, role: Role, id: Option<&str>) -> Result<(), Error> {
        let Some(id) = id else { return Ok(()) };
        let Some(&bytes) = self.pages.get(id) else { return Ok(()) };
        if !self.sent.insert((role, bytes)) {
            return Ok(());
        }
        let parsed = transport::parse(bytes)?;
        if let Some(children) = parsed.get("children").and_then(|v| v.as_array()) {
            for child in children {
                self.visit(role, child.get("page").and_then(|v| v.as_str()))?;
            }
        }
        self.uploads.push(Upload::Object(role, bytes));
        Ok(())
    }
}
impl Checkpoint<'_> {
    /// Frozen checkpoint header, committed by the manifest.
    pub fn header(&self) -> &[u8] {
        &self.checkpoint
    }

    /// Child objects precede parents. Unchanged predecessor subtrees are already
    /// present. A digest shared by two roles requires admission under both.
    pub fn uploads(&self) -> Result<Vec<Upload<'_>>, Error> {
        let affected = self.affected.as_ref().ok_or(Error::Stale)?;
        let mut order = Order {
            pages: self
                .pages
                .iter()
                .map(|(k, v)| (Cow::Borrowed(k.as_str()), v.as_slice()))
                .collect(),
            sent: BTreeSet::new(),
            uploads: Vec::new(),
        };
        for (_, frame) in self.policies.values() {
            order.uploads.push(Upload::Resource(frame));
        }
        for s in self.survivors.values() {
            if let Cow::Owned(frame) = &s.resource {
                order.uploads.push(Upload::Resource(frame))
            }
            if let Cow::Owned(frame) = &s.evidence {
                order.uploads.push(Upload::Evidence(frame))
            }
        }
        let header = transport::parse(self.header())?;
        order.pages.extend(affected.iter().map(|(k, v)| (Cow::Borrowed(k.as_str()), v.as_bytes())));
        if let Some(delta) = &self.delta {
            order.pages.extend(delta.pages().map(|v| (Cow::Owned(digest(v)), v)));
            order.visit(Role::Delta, Some(&delta.root))?;
        }
        for (role, root) in [
            (Role::Resources, &self.resources),
            (Role::Ownership, &self.ownership),
            (Role::Evidence, &self.evidence),
            (Role::Evidence, &self.all_evidence),
            (Role::Affected, header.get("affected").ok_or(Error::Inventory)?),
            (Role::Availability, header.get("availability").ok_or(Error::Inventory)?),
        ] {
            order.visit(role, root.as_str())?;
        }
        order.uploads.extend(
            self.inventory.pages.iter().map(|bytes| Upload::Object(Role::Inventory, bytes)),
        );
        order.uploads.push(Upload::Object(Role::Head, &self.head));
        Ok(order.uploads)
    }
}
