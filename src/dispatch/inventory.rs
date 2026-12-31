use super::{Error, digest, fields, index::finish, rows};
use crate::{
    identity::ResourceId,
    ownership::Change,
    record::{MAX_FRAME, transport},
    registry::verification::Role,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const MAX_BYTES: usize = 65_536;
const MAX_ENTRIES: usize = 256;
const MAX_PAGES: usize = 4096;

/// The manifest commits to `root`. Pass `pages` to `Registry::stage_inventory`
/// in vector order: every continuation precedes the page that names it.
#[derive(Debug)]
pub struct InventoryPlan {
    pub root: String,
    pub pages: Vec<Vec<u8>>,
}

/// Build one publication's inventory. The stage independently verifies the
/// resulting commitments against the pinned head, checkpoint and claims.
#[derive(Default)]
pub struct InventoryBuilder {
    indexes: BTreeSet<Role>,
    pages: BTreeSet<String>,
    expected: BTreeMap<String, usize>,
    supplied: BTreeMap<String, usize>,
}

impl InventoryBuilder {
    /// Supply the union of predecessor proof pages and candidate pages for one
    /// changed index. An omitted subtree must have the same digest and key range
    /// on both sides. Delta has no predecessor. Evidence is pinned separately.
    pub fn index<'a>(
        &mut self,
        role: Role,
        prior: Option<&str>,
        candidate: Option<&str>,
        pages: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    ) -> Result<(), Error> {
        if !matches!(role, Role::Resources | Role::Ownership | Role::Availability | Role::Delta)
            || (role == Role::Delta && prior.is_some())
            || self.indexes.contains(&role)
        {
            return Err(Error::InventoryMismatch);
        }
        let mut objects = BTreeMap::new();
        for (id, bytes) in pages {
            if bytes.len() > MAX_BYTES {
                return Err(Error::TooLarge);
            }
            if !transport::matches_digest(id, &Sha256::digest(bytes))
                || objects.insert(id, bytes).is_some_and(|old| old != bytes)
            {
                return Err(Error::InventoryMismatch);
            }
        }
        let old = Tree::load(role, &objects, prior)?;
        let new = Tree::load(role, &objects, candidate)?;
        if old.opaque != new.opaque {
            return Err(Error::MissingObject);
        }
        if objects.keys().any(|id| !old.pages.contains(id) && !new.pages.contains(id)) {
            return Err(Error::InventoryMismatch);
        }
        let mut expected = BTreeMap::new();
        for (key, (id, length)) in new.frames {
            if let Some((previous, size)) = old.frames.get(&key)
                && *previous == id
            {
                if *size != length {
                    return Err(Error::InventoryMismatch);
                }
                continue;
            }
            if expected.insert(id, length).is_some_and(|size| size != length) {
                return Err(Error::InventoryMismatch);
            }
        }
        if role == Role::Resources {
            self.expected = expected;
        }
        self.pages.extend(new.pages.difference(&old.pages).map(|&id| id.to_owned()));
        self.indexes.insert(role);
        Ok(())
    }

    /// Supply a new resource version, not its transport encoding. Shared frames
    /// count once. The builder keeps the verified length, not the private bytes.
    pub fn version(&mut self, id: &str, bytes: &[u8]) -> Result<(), Error> {
        if bytes.is_empty() || bytes.len() > MAX_FRAME {
            return Err(Error::TooLarge);
        }
        if !transport::matches_digest(id, &Sha256::digest(bytes)) {
            return Err(Error::InventoryMismatch);
        }
        self.supplied.insert(id.to_owned(), bytes.len());
        Ok(())
    }

    pub fn finish(self) -> Result<InventoryPlan, Error> {
        if self.expected != self.supplied {
            return Err(Error::InventoryMismatch);
        }
        pack(self.pages, self.expected, MAX_BYTES)
    }
}

// Only supplied nodes contribute pages. Opaque child edges are proof obligations,
// scoped to this role and compared before taking the set difference.
#[derive(Default)]
struct Tree<'a> {
    pages: BTreeSet<&'a str>,
    opaque: BTreeSet<(String, Option<ResourceId>, Option<ResourceId>)>,
    frames: BTreeMap<ResourceId, (String, usize)>,
}

impl<'a> Tree<'a> {
    fn load(
        role: Role,
        objects: &BTreeMap<&'a str, &[u8]>,
        root: Option<&str>,
    ) -> Result<Self, Error> {
        let mut tree = Self::default();
        if let Some(id) = root {
            if !transport::valid_hash(id) {
                return Err(Error::InvalidIndex);
            }
            tree.walk(role, objects, id, None, None, 1)?;
        }
        Ok(tree)
    }

    fn walk(
        &mut self,
        role: Role,
        objects: &BTreeMap<&'a str, &[u8]>,
        id: &str,
        first: Option<ResourceId>,
        end: Option<ResourceId>,
        depth: usize,
    ) -> Result<(), Error> {
        if depth > 16 {
            return Err(Error::TooLarge);
        }
        let Some((&id, bytes)) = objects.get_key_value(id) else {
            self.opaque.insert((id.to_owned(), first, end));
            return Ok(());
        };
        if !self.pages.insert(id) {
            return Err(Error::InvalidIndex);
        }
        let page = transport::parse(bytes)?;
        rows(&page, first, end, |branch, key, value, upper| {
            if branch {
                return self.walk(role, objects, digest(value)?, Some(key), upper, depth + 1);
            }
            match role {
                Role::Resources => {
                    let [length, version] = fields(value, ["length", "version"])?;
                    let length = transport::counter(length)?;
                    if !(1..=MAX_FRAME as u64).contains(&length) {
                        return Err(Error::InvalidIndex);
                    }
                    self.frames.insert(key, (digest(version)?.to_owned(), length as usize));
                }
                Role::Ownership if transport::counter(value)? > 0 => {}
                Role::Availability if value.as_bool() == Some(true) => {}
                Role::Delta => {
                    let change = Change::deserialize(value).map_err(|_| Error::InvalidIndex)?;
                    if (change.before.is_none() && change.after.is_none())
                        || change.before.iter().chain(&change.after).any(|o| o.resource() != key)
                    {
                        return Err(Error::InvalidIndex);
                    }
                }
                _ => return Err(Error::InvalidIndex),
            }
            Ok(())
        })
    }
}

// Fields are in canonical byte order. All strings are fixed ASCII tokens or
// checked lowercase digests, so no escaping changes the encoded length.
#[derive(Serialize)]
struct Page {
    kind: &'static str,
    next: Option<String>,
    pages: Vec<String>,
    versions: Vec<String>,
}

fn pack(
    pages: BTreeSet<String>,
    versions: BTreeMap<String, usize>,
    max_bytes: usize,
) -> Result<InventoryPlan, Error> {
    if pages.len() + versions.len() > MAX_ENTRIES * MAX_PAGES {
        return Err(Error::TooLarge);
    }
    let mut ids = versions
        .into_keys()
        .rev()
        .map(|id| (true, id))
        .chain(pages.into_iter().rev().map(|id| (false, id)))
        .peekable();
    let mut output = Vec::new();
    let mut page = Page { kind: "inventory", next: None, pages: Vec::new(), versions: Vec::new() };
    loop {
        if output.len() == MAX_PAGES {
            return Err(Error::TooLarge);
        }
        let mut size = br#"{"kind":"inventory","next":null,"pages":[],"versions":[]}"#.len();
        if page.next.is_some() {
            size += 66 - 4; // quoted SHA-256 in place of null
        }
        while let Some((version, id)) = ids.peek() {
            if page.pages.len() + page.versions.len() == MAX_ENTRIES {
                break;
            }
            let list = if *version { &mut page.versions } else { &mut page.pages };
            let added = id.len() + 2 + usize::from(!list.is_empty());
            if size + added > max_bytes {
                break;
            }
            size += added;
            list.push(ids.next().ok_or(Error::InvalidIndex)?.1);
        }
        if size > max_bytes
            || (page.pages.is_empty() && page.versions.is_empty() && ids.peek().is_some())
        {
            return Err(Error::TooLarge);
        }
        page.pages.reverse();
        page.versions.reverse();
        let bytes = serde_json::to_vec(&page).map_err(|_| Error::InvalidIndex)?;
        let root = finish(Sha256::new(), &bytes);
        output.push(bytes);
        if ids.peek().is_none() {
            return Ok(InventoryPlan { root, pages: output });
        }
        page.next = Some(root);
        page.pages.clear();
        page.versions.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn object(value: Value) -> (String, Vec<u8>) {
        let bytes = transport::canonical(&value).unwrap();
        (finish(Sha256::new(), &bytes), bytes)
    }

    fn leaf(key: u32, value: Value) -> (String, Vec<u8>) {
        object(json!({"kind":"leaf","entries":[{"key":format!("{key:032x}"),"value":value}]}))
    }

    #[test]
    fn combined_limit_links_sorted_chunks_tail_first() {
        let ids = (1..=255).map(|i| format!("{i:064x}")).collect::<BTreeSet<_>>();
        let mut versions = BTreeMap::from([("a".repeat(64), 1)]);
        let full = pack(ids.clone(), versions.clone(), MAX_BYTES).unwrap();
        assert_eq!(full.pages.len(), 1);
        versions.insert("b".repeat(64), 1);
        let plan = pack(ids.clone(), versions, MAX_BYTES).unwrap();
        let [tail, head] = plan.pages.as_slice() else { panic!("expected two inventory pages") };
        assert_eq!(plan.root, finish(Sha256::new(), head));
        let root = transport::parse(head).unwrap();
        assert_eq!(root["next"], finish(Sha256::new(), tail));
        let last = transport::parse(tail).unwrap();
        assert_eq!(last["next"], Value::Null);
        assert_eq!(last["versions"], json!(["a".repeat(64), "b".repeat(64)]));
        let listed = [&root, &last].into_iter().flat_map(|p| p["pages"].as_array().unwrap());
        assert!(listed.map(Value::as_str).eq(ids.iter().map(|id| Some(id.as_str()))));
    }

    #[test]
    fn byte_limit_includes_continuation_quotes_and_commas() {
        // At the production limits the count always binds first for SHA-256.
        let ids = (1..=3).map(|i| format!("{i:064x}")).collect::<BTreeSet<_>>();
        let size = transport::canonical(&json!({
            "kind":"inventory","next":null,"pages":ids,"versions":[]
        }))
        .unwrap()
        .len();
        assert_eq!(pack(ids.clone(), BTreeMap::new(), size).unwrap().pages.len(), 1);
        let plan = pack(ids.clone(), BTreeMap::new(), size - 1).unwrap();
        assert_eq!(plan.pages.len(), 2);
        assert!(plan.pages.iter().all(|p| p.len() < size));
        let smallest_link = plan.pages[1].len();
        assert_eq!(pack(ids, BTreeMap::new(), smallest_link - 1).unwrap_err(), Error::TooLarge);
    }

    #[test]
    fn only_changed_paths_and_versions_are_inventoried() {
        let frame = b"stored frame";
        let version = finish(Sha256::new(), frame);
        let (old, prior) = leaf(1, json!({"length":1,"version":"f".repeat(64)}));
        let (new, candidate) = leaf(1, json!({"length":frame.len(),"version":version}));
        let branch = |child: &str, split: u32| {
            object(json!({"kind":"branch","children":[
            {"first":format!("{:032x}",1),"page":child},
            {"first":format!("{split:032x}"),"page":"e".repeat(64)}]}))
        };
        let (a, before) = branch(&old, 2);
        let (b, after) = branch(&new, 2);
        let (c, moved) = branch(&new, 3);
        let paths = |id: &str, bytes: &[u8]| {
            let mut builder = InventoryBuilder::default();
            builder.index(
                Role::Resources,
                Some(&a),
                Some(id),
                [
                    (a.as_str(), before.as_slice()),
                    (old.as_str(), prior.as_slice()),
                    (new.as_str(), candidate.as_slice()),
                    (id, bytes),
                ],
            )?;
            Ok::<_, Error>(builder)
        };
        assert!(matches!(paths(&c, &moved), Err(Error::MissingObject)));
        assert_eq!(paths(&b, &after).unwrap().finish().unwrap_err(), Error::InventoryMismatch);
        let mut builder = paths(&b, &after).unwrap();
        assert_eq!(builder.version(&version, b"other"), Err(Error::InventoryMismatch));
        builder.version(&version, frame).unwrap();
        let plan = builder.finish().unwrap();
        let mut expected = [b, new];
        expected.sort();
        assert_eq!(
            transport::parse(&plan.pages[0]).unwrap(),
            json!({
                "kind":"inventory","pages":expected,"versions":[version],"next":null
            })
        );
    }

    #[test]
    fn shared_versions_count_once_and_must_match_the_leaf_length() {
        let frame = b"version";
        let id = finish(Sha256::new(), frame);
        let (root, bytes) = object(json!({"kind":"leaf","entries":[
            {"key":"0".repeat(32),"value":{"version":id,"length":frame.len()}},
            {"key":"1".repeat(32),"value":{"version":id,"length":frame.len()}}
        ]}));
        let mut builder = InventoryBuilder::default();
        builder.version(&id, frame).unwrap();
        builder
            .index(Role::Resources, None, Some(&root), [(root.as_str(), bytes.as_slice())])
            .unwrap();
        let plan = builder.finish().unwrap();
        assert_eq!(transport::parse(&plan.pages[0]).unwrap()["versions"], json!([id]));

        let (root, bytes) = leaf(1, json!({"version":id,"length":frame.len()+1}));
        let mut builder = InventoryBuilder::default();
        builder.version(&id, frame).unwrap();
        builder
            .index(Role::Resources, None, Some(&root), [(root.as_str(), bytes.as_slice())])
            .unwrap();
        assert_eq!(builder.finish().unwrap_err(), Error::InventoryMismatch);
    }

    #[test]
    fn unchanged_index_still_has_an_empty_inventory_commitment() {
        let (id, bytes) = leaf(1, json!(1));
        let mut builder = InventoryBuilder::default();
        builder
            .index(Role::Ownership, Some(&id), Some(&id), [(id.as_str(), bytes.as_slice())])
            .unwrap();
        let plan = builder.finish().unwrap();
        let (root, page) = object(json!({"kind":"inventory","pages":[],"versions":[],"next":null}));
        assert_eq!(plan.root, root);
        assert_eq!(plan.pages, [page]);
    }

    #[test]
    fn typed_edges_reject_wrong_roles_detached_nodes_and_digest_conflicts() {
        let (id, bytes) = leaf(1, json!(true));
        let (other, detached) = leaf(2, json!(true));
        let mut builder = InventoryBuilder::default();
        let page = (id.as_str(), bytes.as_slice());
        for role in [Role::Evidence, Role::Affected, Role::Resources, Role::Ownership, Role::Delta]
        {
            assert!(builder.index(role, None, Some(&id), [page]).is_err());
        }
        for key in [&id, &other] {
            assert_eq!(
                builder.index(
                    Role::Availability,
                    None,
                    Some(&id),
                    [page, (key.as_str(), detached.as_slice())],
                ),
                Err(Error::InventoryMismatch)
            );
        }
        builder.index(Role::Availability, None, Some(&id), [page, page]).unwrap();
        let plan = builder.finish().unwrap();
        assert_eq!(transport::parse(&plan.pages[0]).unwrap()["pages"], json!([id]));
    }
}
