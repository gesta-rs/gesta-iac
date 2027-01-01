use super::{
    Error, EvidenceId, MAX_DEPTH, MAX_FRAME, MAX_PAGE, ResourceId, Value, checked_page, digest,
    fields, rows, transport,
};
use crate::dispatch::index::finish;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::str::FromStr;

#[cfg(test)]
mod tests;
const FANOUT: usize = 256;
type Change<'a> = (ResourceId, Option<&'a [u8]>);
type Row<K> = (K, Value);

#[derive(Default, Debug)]
pub(crate) struct IndexPlan {
    pub root: Option<String>,
    pub pages: BTreeMap<String, Vec<u8>>,
    pub predecessor: BTreeMap<String, Vec<u8>>,
}

/// The resource part of a candidate head. Pages and versions contain only new
/// content. Predecessor pages are proof inputs, not new inventory entries.
#[derive(Default, Debug)]
pub struct ResourceIndexPlan<'a> {
    pub root: Option<String>,
    pub pages: BTreeMap<String, Vec<u8>>,
    pub versions: BTreeMap<String, &'a [u8]>,
    pub predecessor: BTreeMap<String, Vec<u8>>,
    /// Existing keys removed by the changes, for the history writer.
    pub removed: BTreeSet<ResourceId>,
}

struct Block<K> {
    branch: bool,
    entries: Vec<Row<K>>,
}

struct Child<K> {
    first: K,
    end: Option<K>,
    hash: String,
    edited: Option<Block<K>>,
    sparse: bool,
}

struct Planner<R> {
    plan: IndexPlan,
    read: R,
    validate: fn(&Value) -> Result<(), Error>,
    deepest: usize,
}

impl<'a> ResourceIndexPlan<'a> {
    /// Apply a strictly increasing batch of resource ids. `Some` supplies the
    /// complete sealed frame, `None` removes the key. A null root starts empty.
    /// `read` supplies canonical predecessor pages by digest, never payloads.
    pub fn build(
        root: Option<&str>,
        changes: &[Change<'a>],
        read: impl FnMut(&str) -> Result<Vec<u8>, Error>,
    ) -> Result<Self, Error> {
        let mut versions = BTreeMap::new();
        let mut removed = BTreeSet::new();
        let plan = IndexPlan::build(root, changes, read, validate_frame, |entries, id, frame| {
            if let Some(bytes) = frame {
                return put_frame(entries, id, bytes, Some(&mut versions));
            }
            Ok(entries.remove(&id).is_some() && removed.insert(id))
        })?;
        Ok(Self {
            root: plan.root,
            pages: plan.pages,
            predecessor: plan.predecessor,
            versions,
            removed,
        })
    }
}

pub(crate) fn availability_index(
    root: Option<&str>,
    changes: &[(ResourceId, Option<()>)],
    read: impl FnMut(&str) -> Result<Vec<u8>, Error>,
) -> Result<IndexPlan, Error> {
    IndexPlan::build(
        root,
        changes,
        read,
        |value| match value {
            Value::Bool(true) => Ok(()),
            _ => Err(Error::InvalidIndex),
        },
        |entries, id, _| Ok(entries.insert(id, Value::Bool(true)).is_none()),
    )
}

fn validate_owner(value: &Value) -> Result<(), Error> {
    if transport::counter(value)? == 0 {
        return Err(Error::InvalidIndex);
    }
    Ok(())
}

pub(crate) fn ownership_index(
    root: Option<&str>,
    changes: &[(ResourceId, Option<u64>)],
    read: impl FnMut(&str) -> Result<Vec<u8>, Error>,
) -> Result<IndexPlan, Error> {
    IndexPlan::build(root, changes, read, validate_owner, |entries, id, generation| {
        let Some(generation) = generation else {
            return Ok(entries.remove(&id).is_some());
        };
        let value = Value::from(generation);
        validate_owner(&value)?;
        Ok(entries.insert(id, value).is_none_or(|old| old != generation))
    })
}

fn validate_frame(value: &Value) -> Result<(), Error> {
    let [length, version] = fields(value, ["length", "version"])?;
    digest(version)?;
    if !(1..=MAX_FRAME as u64).contains(&transport::counter(length)?) {
        return Err(Error::InvalidIndex);
    }
    Ok(())
}

fn put_frame<'a, K: Ord>(
    entries: &mut BTreeMap<K, Value>,
    id: K,
    bytes: &'a [u8],
    versions: Option<&mut BTreeMap<String, &'a [u8]>>,
) -> Result<bool, Error> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(Error::TooLarge);
    }
    let hash = finish(Sha256::new(), bytes);
    if let Some(v) = entries.get(&id)
        && v.get("version").and_then(Value::as_str) == Some(&hash)
    {
        if v.get("length").and_then(Value::as_u64) != Some(bytes.len() as u64) {
            return Err(Error::InvalidIndex);
        }
        return Ok(false);
    }
    if let Some(versions) = versions {
        versions.insert(hash.clone(), bytes);
    }
    entries.insert(id, json!({"length":bytes.len(),"version":hash}));
    Ok(true)
}

pub(crate) fn evidence_index(
    root: Option<&str>,
    changes: &[(EvidenceId, Option<&[u8]>)],
    read: impl FnMut(&str) -> Result<Vec<u8>, Error>,
) -> Result<IndexPlan, Error> {
    IndexPlan::build(root, changes, read, validate_frame, |entries, id, frame| match frame {
        Some(bytes) => put_frame(entries, id, bytes, None),
        None => Ok(entries.remove(&id).is_some()),
    })
}

impl IndexPlan {
    fn build<K: Copy + Ord + FromStr + Serialize, V: Copy>(
        root: Option<&str>,
        changes: &[(K, Option<V>)],
        read: impl FnMut(&str) -> Result<Vec<u8>, Error>,
        validate: fn(&Value) -> Result<(), Error>,
        mut update: impl FnMut(&mut BTreeMap<K, Value>, K, Option<V>) -> Result<bool, Error>,
    ) -> Result<Self, Error> {
        if root.is_some_and(|id| !transport::valid_hash(id))
            || changes.windows(2).any(|pair| matches!(pair,[a,b] if a.0>=b.0))
        {
            return Err(Error::InvalidIndex);
        }
        if changes.is_empty() {
            return Ok(Self { root: root.map(str::to_owned), ..Self::default() });
        }
        let mut planner = Planner { plan: Self::default(), read, validate, deepest: 1 };
        let mut block = match root {
            Some(id) => planner.load(id, None, None, 1)?,
            None => Block { branch: false, entries: Vec::new() },
        };
        if !planner.edit(&mut block, changes, None, 1, &mut update)? {
            planner.plan.root = root.map(str::to_owned);
            return Ok(planner.plan);
        }
        loop {
            if block.branch && block.entries.len() == 1 {
                let (_, value) = block.entries.pop().ok_or(Error::InvalidIndex)?;
                planner.plan.root = Some(digest(&value)?.to_owned());
                break;
            }
            let mut level = planner.pack(block)?;
            if level.len() <= 1 {
                planner.plan.root =
                    level.pop().map(|(_, value)| digest(&value).map(str::to_owned)).transpose()?;
                break;
            }
            planner.deepest += 1;
            if planner.deepest > MAX_DEPTH {
                return Err(Error::TooLarge);
            }
            block = Block { branch: true, entries: level };
        }
        Ok(planner.plan)
    }
}

impl<R: FnMut(&str) -> Result<Vec<u8>, Error>> Planner<R> {
    fn load<K: Copy + Ord + FromStr>(
        &mut self,
        id: &str,
        first: Option<K>,
        end: Option<K>,
        depth: usize,
    ) -> Result<Block<K>, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        self.deepest = self.deepest.max(depth);
        let page = if let Some(bytes) = self.plan.predecessor.get(id) {
            transport::parse(bytes)?
        } else {
            let bytes = (self.read)(id)?;
            let page = checked_page(id, &bytes)?;
            self.plan.predecessor.insert(id.to_owned(), bytes);
            page
        };
        let mut block = Block { branch: false, entries: Vec::new() };
        rows(&page, first, end, |branch, key, value, _| {
            if !branch {
                (self.validate)(value)?;
            }
            block.branch = branch;
            block.entries.push((key, value.clone()));
            Ok(())
        })?;
        Ok(block)
    }

    fn edit<K: Copy + Ord + FromStr + Serialize, V: Copy>(
        &mut self,
        block: &mut Block<K>,
        mut changes: &[(K, Option<V>)],
        end: Option<K>,
        depth: usize,
        update: &mut impl FnMut(&mut BTreeMap<K, Value>, K, Option<V>) -> Result<bool, Error>,
    ) -> Result<bool, Error> {
        if !block.branch {
            let mut changed = false;
            let mut entries = std::mem::take(&mut block.entries).into_iter().collect();
            for &(id, value) in changes {
                changed |= update(&mut entries, id, value)?;
            }
            block.entries = entries.into_iter().collect();
            return Ok(changed);
        }
        let mut changed = false;
        let mut children = VecDeque::new();
        let mut old = std::mem::take(&mut block.entries).into_iter().peekable();
        while let Some((first, value)) = old.next() {
            let Value::String(hash) = value else { return Err(Error::InvalidIndex) };
            let upper = old.peek().map(|row| row.0).or(end);
            let count =
                upper.map_or(changes.len(), |bound| changes.partition_point(|c| c.0 < bound));
            let (batch, rest) = changes.split_at(count);
            changes = rest;
            let mut child = Child { first, end: upper, hash, edited: None, sparse: false };
            if !batch.is_empty() {
                let mut page = self.load(&child.hash, Some(first), upper, depth + 1)?;
                let before = page.entries.len();
                if self.edit(&mut page, batch, upper, depth + 1, update)? {
                    changed = true;
                    if page.entries.is_empty() {
                        continue;
                    }
                    child.sparse = page.entries.len() < before && page.entries.len() <= FANOUT / 2;
                }
                child.edited = Some(page);
            }
            children.push_back(child);
        }
        if !changed {
            block.entries =
                children.into_iter().map(|c| (c.first, Value::String(c.hash))).collect();
            return Ok(false);
        }
        // A moved separator also changes the exclusive bound of the preceding
        // subtree. The verifier needs its right edge, even if its hash is stable.
        let mut next = end;
        for child in children.iter().rev() {
            if child.end != next {
                let mut link = Some((child.first, child.hash.clone()));
                let mut level = depth;
                while let Some((first, id)) = link {
                    level += 1;
                    let mut page = self.load(&id, Some(first), child.end, level)?;
                    link = if page.branch {
                        let (key, value) = page.entries.pop().ok_or(Error::InvalidIndex)?;
                        Some((key, digest(&value)?.to_owned()))
                    } else {
                        None
                    };
                }
            }
            next = Some(
                child
                    .edited
                    .as_ref()
                    .and_then(|b| b.entries.first())
                    .map_or(child.first, |row| row.0),
            );
        }
        // Pair a shrinking page with at most one sibling. Repack once so no
        // transient page enters the inventory, even for adjacent changes.
        while let Some(child) = children.pop_front() {
            if children.front().is_some_and(|next| child.sparse || next.sparse) {
                let sibling = children.pop_front().ok_or(Error::InvalidIndex)?;
                let mut left = self.materialize(child, depth + 1)?;
                let right = self.materialize(sibling, depth + 1)?;
                if left.branch != right.branch {
                    return Err(Error::InvalidIndex);
                }
                left.entries.extend(right.entries);
                block.entries.extend(self.pack(left)?);
            } else if let Some(page) = child.edited {
                block.entries.extend(self.pack(page)?);
            } else {
                block.entries.push((child.first, Value::String(child.hash)));
            }
        }
        Ok(true)
    }
    fn materialize<K: Copy + Ord + FromStr>(
        &mut self,
        child: Child<K>,
        depth: usize,
    ) -> Result<Block<K>, Error> {
        match child.edited {
            Some(page) => Ok(page),
            None => self.load(&child.hash, Some(child.first), child.end, depth),
        }
    }
    fn pack<K: Copy + Serialize>(&mut self, block: Block<K>) -> Result<Vec<Row<K>>, Error> {
        if block.entries.is_empty() {
            return Ok(Vec::new());
        }
        let count = block.entries.len().div_ceil(FANOUT);
        let width = block.entries.len().div_ceil(count);
        let mut links = Vec::with_capacity(count);
        for chunk in block.entries.chunks(width) {
            let first = chunk.first().ok_or(Error::InvalidIndex)?.0;
            let mut page =
                if block.branch { json!({"kind":"branch"}) } else { json!({"kind":"leaf"}) };
            let (name, items) = if block.branch {
                (
                    "children",
                    chunk.iter().map(|(id, value)| json!({"first":id,"page":value})).collect(),
                )
            } else {
                (
                    "entries",
                    chunk.iter().map(|(id, value)| json!({"key":id,"value":value})).collect(),
                )
            };
            page.as_object_mut()
                .ok_or(Error::InvalidIndex)?
                .insert(name.to_owned(), Value::Array(items));
            let bytes = transport::canonical(&page)?;
            if bytes.len() > MAX_PAGE {
                return Err(Error::TooLarge);
            }
            let id = finish(Sha256::new(), &bytes);
            if !self.plan.predecessor.contains_key(&id) {
                self.plan.pages.insert(id.clone(), bytes);
            }
            links.push((first, Value::String(id)));
        }
        Ok(links)
    }
}
