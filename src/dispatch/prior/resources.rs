use super::{
    Error, MAX_DEPTH, MAX_FRAME, MAX_PAGE, ResourceId, Value, checked_page, digest, fields, rows,
    transport,
};
use crate::dispatch::index::finish;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[cfg(test)]
mod tests;
const FANOUT: usize = 256;
type Change<'a> = (ResourceId, Option<&'a [u8]>);
type Row = (ResourceId, Value);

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

#[derive(Default)]
struct Block {
    branch: bool,
    entries: Vec<Row>,
}

struct Child {
    first: ResourceId,
    end: Option<ResourceId>,
    hash: String,
    edited: Option<Block>,
    sparse: bool,
}

struct Planner<'a, R> {
    plan: ResourceIndexPlan<'a>,
    read: R,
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
        if root.is_some_and(|id| !transport::valid_hash(id))
            || changes.windows(2).any(|pair| matches!(pair,[a,b] if a.0>=b.0))
        {
            return Err(Error::InvalidIndex);
        }
        if changes.is_empty() {
            return Ok(Self { root: root.map(str::to_owned), ..Self::default() });
        }
        let mut planner = Planner { plan: Self::default(), read, deepest: 1 };
        let mut block = match root {
            Some(id) => planner.load(id, None, None, 1)?,
            None => Block::default(),
        };
        if !planner.edit(&mut block, changes, None, 1)? {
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

impl<'a, R: FnMut(&str) -> Result<Vec<u8>, Error>> Planner<'a, R> {
    fn load(
        &mut self,
        id: &str,
        first: Option<ResourceId>,
        end: Option<ResourceId>,
        depth: usize,
    ) -> Result<Block, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        self.deepest = self.deepest.max(depth);
        let bytes = (self.read)(id)?;
        let page = checked_page(id, &bytes)?;
        let mut block = Block::default();
        rows(&page, first, end, |branch, key, value, _| {
            if !branch {
                let [length, version] = fields(value, ["length", "version"])?;
                digest(version)?;
                if !(1..=MAX_FRAME as u64).contains(&transport::counter(length)?) {
                    return Err(Error::InvalidIndex);
                }
            }
            block.branch = branch;
            block.entries.push((key, value.clone()));
            Ok(())
        })?;
        self.plan.predecessor.insert(id.to_owned(), bytes);
        Ok(block)
    }

    fn leaf(&mut self, block: &mut Block, changes: &[Change<'a>]) -> Result<bool, Error> {
        let mut changed = false;
        let mut entries: BTreeMap<_, _> = std::mem::take(&mut block.entries).into_iter().collect();
        for &(id, frame) in changes {
            let Some(bytes) = frame else {
                if entries.remove(&id).is_some() {
                    self.plan.removed.insert(id);
                    changed = true;
                }
                continue;
            };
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
                continue;
            }
            entries.insert(id, json!({"length":bytes.len(),"version":hash}));
            self.plan.versions.insert(hash, bytes);
            changed = true;
        }
        block.entries = entries.into_iter().collect();
        Ok(changed)
    }

    fn edit(
        &mut self,
        block: &mut Block,
        mut changes: &[Change<'a>],
        end: Option<ResourceId>,
        depth: usize,
    ) -> Result<bool, Error> {
        if !block.branch {
            return self.leaf(block, changes);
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
                if self.edit(&mut page, batch, upper, depth + 1)? {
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
                    if level > MAX_DEPTH {
                        return Err(Error::TooLarge);
                    }
                    let page = if let Some(bytes) = self.plan.predecessor.get(&id) {
                        transport::parse(bytes)?
                    } else {
                        self.load(&id, Some(first), child.end, level)?;
                        transport::parse(
                            self.plan.predecessor.get(&id).ok_or(Error::InvalidIndex)?,
                        )?
                    };
                    link = match page
                        .get("children")
                        .and_then(Value::as_array)
                        .and_then(|rows| rows.last())
                    {
                        None => None,
                        Some(row) => {
                            let [key, value] = fields(row, ["first", "page"])?;
                            Some((
                                key.as_str()
                                    .and_then(|s| s.parse().ok())
                                    .ok_or(Error::InvalidIndex)?,
                                digest(value)?.to_owned(),
                            ))
                        }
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
    fn materialize(&mut self, child: Child, depth: usize) -> Result<Block, Error> {
        match child.edited {
            Some(page) => Ok(page),
            None => self.load(&child.hash, Some(child.first), child.end, depth),
        }
    }
    fn pack(&mut self, block: Block) -> Result<Vec<Row>, Error> {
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
