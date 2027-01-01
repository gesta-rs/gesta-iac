use super::*;
use crate::ownership::Change;

#[derive(Clone, Copy, Serialize, Deserialize)]
enum Tree {
    Affected,
    Delta,
    Owners,
    Resources,
    Availability,
    AddedEvidence,
    RemovedEvidence,
}

impl Tree {
    fn role(self) -> Role {
        match self {
            Self::Affected => Role::Affected,
            Self::Delta => Role::Delta,
            Self::Owners => Role::Ownership,
            Self::Resources => Role::Resources,
            Self::Availability => Role::Availability,
            Self::AddedEvidence | Self::RemovedEvidence => Role::Evidence,
        }
    }

    fn columns(self) -> (&'static str, &'static str) {
        match self {
            Self::Affected => ("", "affected"),
            Self::Delta => ("", "delta"),
            Self::Owners => ("prior_owner", "owner"),
            Self::Resources => ("prior_frame", "frame"),
            Self::Availability => ("prior_unavailable", "unavailable"),
            Self::AddedEvidence => ("prior", "checkpoint"),
            Self::RemovedEvidence => ("sealed", "head"),
        }
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Edge {
    id: String,
    first: Option<ResourceId>,
    end: Option<ResourceId>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair {
    tree: Tree,
    old: Option<Edge>,
    new: Option<Edge>,
    depth: usize,
}

/// Private admission state. Each step compares one aligned pair of pages, or
/// consumes a bounded batch of join rows. Siblings spill into the scratch index.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    binding: Binding,
    roots: Vec<Pair>,
    path: Vec<(Option<String>, Option<String>)>,
    pending: usize,
    first: Option<ResourceId>,
    epoch: u64,
    next_epoch: u64,
    deleted: bool,
    created: bool,
    next: Option<String>,
    inventories: usize,
    last_page: Option<String>,
    last_version: Option<String>,
}

fn slot(index: &mut impl Scratch, key: String, column: &str, value: Value) -> Result<(), Error> {
    let mut row = index.take(&key)?.unwrap_or_else(|| json!({}));
    if row.as_object_mut().ok_or(Error::Recovery)?.insert(column.into(), value).is_some() {
        return Err(Error::WrongKind);
    }
    index.insert(key, row)
}

fn frame(value: &Value) -> Result<(&str, usize), Error> {
    let [version, length] = fields(value, ["version", "length"])?;
    let length = counter(length)?;
    if !(1..=MAX_FRAME as u64).contains(&length) {
        return Err(Error::TooLarge);
    }
    Ok((digest(version)?, length as usize))
}

impl Admission {
    pub(super) fn start(
        binding: Binding,
        old: Head<'_>,
        new: Head<'_>,
        affected: &str,
        evidence: Option<&str>,
        delta: Option<&str>,
    ) -> Self {
        let edge = |id: &str| Edge { id: id.into(), first: None, end: None };
        let roots = [
            (Tree::RemovedEvidence, evidence, new.evidence),
            (Tree::AddedEvidence, old.evidence, evidence),
            (Tree::Availability, old.availability, new.availability),
            (Tree::Resources, old.resources, new.resources),
            (Tree::Owners, old.ownership, new.ownership),
            (Tree::Delta, None, delta),
            (Tree::Affected, None, Some(affected)),
        ]
        .into_iter()
        .filter(|(_, a, b)| a != b)
        .map(|(tree, a, b)| Pair { tree, old: a.map(edge), new: b.map(edge), depth: 1 })
        .collect();
        Self {
            next: Some(binding.inventory.clone()),
            binding,
            roots,
            path: Vec::new(),
            pending: 0,
            first: None,
            epoch: old.epoch,
            next_epoch: new.epoch,
            deleted: false,
            created: false,
            inventories: 0,
            last_page: None,
            last_version: None,
        }
    }

    fn read(
        &mut self,
        store: &impl Dictionary,
        index: &mut impl Scratch,
        tree: Tree,
        edge: Option<&Edge>,
        new: bool,
    ) -> Result<Vec<Edge>, Error> {
        let Some(edge) = edge else { return Ok(Vec::new()) };
        let role = tree.role();
        let stage = self.binding.stage;
        let page = object(store, stage, role, &edge.id)?;
        if matches!(role, Role::Resources | Role::Ownership | Role::Availability | Role::Delta) {
            let prefix = if new { "new" } else { "old" };
            index.insert(format!("{prefix}:{role:?}:{}", edge.id), json!(role))?;
        }
        let mut entries = Vec::new();
        dispatch::rows(&page, edge.first, edge.end, |branch, key, value, end| {
            entries.push((branch, key, value, end));
            Ok(())
        })?;
        let mut children = Vec::new();
        let (prior, current) = tree.columns();
        for (branch, key, value, end) in entries {
            if branch {
                children.push(Edge { id: digest(value)?.into(), first: Some(key), end });
                continue;
            }
            match role {
                Role::Resources | Role::Evidence => {
                    let (id, length) = frame(value)?;
                    if new && store.version_length(stage, role, id)? != length {
                        return Err(Error::ImmutableConflict);
                    }
                }
                Role::Ownership | Role::Affected => {
                    if counter(value)? == 0 {
                        return Err(Error::WrongKind);
                    }
                    if role == Role::Affected {
                        self.first = Some(self.first.map_or(key, |first| first.min(key)));
                    }
                }
                Role::Availability if value.as_bool() != Some(true) => {
                    return Err(Error::WrongKind);
                }
                _ => {}
            }
            let prefix = if role == Role::Evidence { "e" } else { "r" };
            slot(
                index,
                format!("{prefix}:{key}"),
                if new { current } else { prior },
                value.clone(),
            )?;
        }
        Ok(children)
    }

    fn compare(
        &mut self,
        store: &impl Dictionary,
        index: &mut impl Scratch,
        pair: Pair,
    ) -> Result<(), Error> {
        let Pair { tree, old, new, depth } = pair;
        if !(1..=16).contains(&depth) {
            return Err(Error::Depth);
        }
        if depth > self.path.len() + 1 {
            return Err(Error::Recovery);
        }
        self.path.truncate(depth - 1);
        let prior = old.as_ref().map(|edge| edge.id.as_str());
        let next = new.as_ref().map(|edge| edge.id.as_str());
        if self.path.iter().any(|(a, b)| {
            (prior.is_some() && a.as_deref() == prior) || (next.is_some() && b.as_deref() == next)
        }) {
            return Err(Error::Cycle);
        }
        let mut left = self.read(store, index, tree, old.as_ref(), false)?;
        let mut right = self.read(store, index, tree, new.as_ref(), true)?;
        self.path.push((old.map(|e| e.id), new.map(|e| e.id)));
        // Push in reverse key order. A matching digest is reusable only for
        // the same typed edge and key interval in the pinned predecessor.
        while !left.is_empty() || !right.is_empty() {
            let a = left.last().and_then(|e| e.first);
            let b = right.last().and_then(|e| e.first);
            let old = if a >= b { left.pop() } else { None };
            let new = if b >= a { right.pop() } else { None };
            if old == new {
                continue;
            }
            if depth == 16 {
                return Err(Error::Depth);
            }
            self.pending += 1;
            index.insert(
                format!("q:{}", self.pending),
                json!(Pair { tree, old, new, depth: depth + 1 }),
            )?;
        }
        Ok(())
    }

    fn resource(
        &mut self,
        store: &impl Dictionary,
        index: &mut impl Scratch,
        key: ResourceId,
        row: Value,
    ) -> Result<(), Error> {
        let generation = row.get("affected");
        let old = row.get("prior_frame");
        let new = row.get("frame");
        let owner = row.get("owner");
        let prior = row.get("prior_owner");
        if generation.is_none()
            && (old != new
                || owner != prior
                || row.get("unavailable") != row.get("prior_unavailable"))
        {
            return Err(Error::InventoryMismatch);
        }
        if let Some(current) = new.filter(|_| old != new) {
            let (id, length) = frame(current)?;
            let k = format!("v:{id}");
            if index.take(&k)?.is_some_and(|n| n != length) {
                return Err(Error::ImmutableConflict);
            }
            index.insert(k, json!(length))?;
        }
        let Some(delta) = row.get("delta") else {
            if prior != owner || old.is_some() != new.is_some() {
                return Err(Error::StaleOwner);
            }
            return Ok(());
        };
        let change = Change::deserialize(delta).map_err(|_| Error::StaleOwner)?;
        let stage = self.binding.stage;
        let existing = store.owner(stage, key)?;
        change
            .check(stage, self.binding.operation, key, existing.as_ref())
            .map_err(|_| Error::StaleOwner)?;
        let before = change.before.as_ref();
        let after = change.after.as_ref();
        if generation.and_then(Value::as_u64) != before.or(after).map(Owner::generation)
            || ((before.is_none() || after.is_none() || prior.is_some() || owner.is_some())
                && (prior.and_then(Value::as_u64) != before.map(Owner::generation)
                    || owner.and_then(Value::as_u64) != after.map(Owner::generation)))
            || old.is_some() != before.is_some()
            || new.is_some() != after.is_some()
        {
            return Err(Error::StaleOwner);
        }
        self.deleted |= after.is_none();
        self.created |= before.is_none();
        let old_copies = before.map_or(&[][..], Owner::instances);
        let new_copies = after.map_or(&[][..], Owner::instances);
        for (copies, other, column) in
            [(old_copies, new_copies, "retired"), (new_copies, old_copies, "added")]
        {
            for copy in copies {
                if other.contains(copy) {
                    continue;
                }
                if other.iter().any(|c| c.id == copy.id || c.evidence == copy.evidence) {
                    return Err(Error::EvidenceMismatch);
                }
                slot(index, format!("e:{}", copy.evidence), column, Value::Bool(true))?;
            }
        }
        Ok(())
    }

    fn evidence(row: &Value) -> Result<(), Error> {
        let prior = row.get("prior");
        let checkpoint = row.get("checkpoint");
        let sealed = row.get("sealed");
        let head = row.get("head");
        // Compare predecessor -> checkpoint (additions only), then checkpoint
        // -> candidate (removals only). Equal subtrees have no join rows.
        if row.get("added").is_some() && row.get("retired").is_some()
            || if row.get("added").is_some() {
                prior.is_some() || checkpoint.is_none()
            } else {
                prior != checkpoint
            }
            || if row.get("retired").is_some() {
                sealed.is_none() || head.is_some()
            } else {
                sealed != head
            }
        {
            return Err(Error::EvidenceMismatch);
        }
        Ok(())
    }

    /// Persist `self` and the scratch writes in one transaction. `true` means
    /// the typed reachability and complete linked inventory agree.
    pub fn step(
        &mut self,
        store: &impl Dictionary,
        index: &mut impl Scratch,
    ) -> Result<bool, Error> {
        let pair = if self.pending == 0 {
            self.roots.pop()
        } else {
            let item = index.take(&format!("q:{}", self.pending))?.ok_or(Error::Recovery)?;
            self.pending -= 1;
            Some(serde_json::from_value(item).map_err(|_| Error::Recovery)?)
        };
        if let Some(pair) = pair {
            self.compare(store, index, pair)?;
            return Ok(false);
        }
        for prefix in ["r:", "e:", "new:"] {
            // A resource join can include two complete physical-copy lists.
            // Evidence and reachability rows only carry digests and counters.
            let limit = if prefix == "r:" { 16 } else { 256 };
            for _ in 0..limit {
                let Some(key) = index.first(prefix)? else { break };
                let name = key.strip_prefix(prefix).ok_or(Error::Recovery)?;
                let row = index.take(&key)?.ok_or(Error::Recovery)?;
                match prefix {
                    "r:" => self.resource(
                        store,
                        index,
                        name.parse().map_err(|_| Error::Recovery)?,
                        row,
                    )?,
                    "e:" => Self::evidence(&row)?,
                    _ => {
                        if index.take(&format!("old:{name}"))?.is_none() {
                            let (_, id) = name.split_once(':').ok_or(Error::Recovery)?;
                            let k = format!("p:{id}");
                            let mut roles = index.take(&k)?.unwrap_or_else(|| json!([]));
                            roles.as_array_mut().ok_or(Error::Recovery)?.push(row);
                            index.insert(k, roles)?;
                        }
                    }
                }
            }
            if index.first(prefix)?.is_some() {
                return Ok(false);
            }
        }
        let expected_epoch = if self.deleted {
            self.epoch + 1
        } else if self.created {
            self.epoch.max(1)
        } else {
            self.epoch
        };
        if self.next_epoch != expected_epoch {
            return Err(Error::StaleHead);
        }
        let id = self.next.as_ref().ok_or(Error::StaleCursor)?;
        if self.inventories >= 4096 {
            return Err(Error::TooLarge);
        }
        let page = self.binding.inventory_page(store, id)?;
        self.inventories += 1;
        for (prefix, ids, last) in [
            ("p:", &page.pages, &mut self.last_page),
            ("v:", &page.versions, &mut self.last_version),
        ] {
            for item in ids {
                if last.as_ref().is_some_and(|prev| prev >= item) {
                    return Err(Error::InventoryMismatch);
                }
                let value =
                    index.take(&format!("{prefix}{item}"))?.ok_or(Error::InventoryMismatch)?;
                index.insert(format!("{}:{prefix}{item}", self.binding.manifest), value)?;
            }
            if let Some(end) = ids.last() {
                *last = Some(end.clone());
            }
            if page.next.is_none() && index.first(prefix)?.is_some() {
                return Err(Error::InventoryMismatch);
            }
        }
        self.next = page.next;
        Ok(self.next.is_none())
    }

    pub fn finish(self) -> Result<Verification, Error> {
        if self.next.is_some() || self.inventories == 0 {
            return Err(Error::Incomplete);
        }
        Verification::new(self.binding, self.first.ok_or(Error::Incomplete)?)
    }
}
