use super::Error;
use crate::{
    identity::{DispatchId, InstanceId, OperationId, ResourceId, StageId},
    record::{MAX_FRAME, transport},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
    sync::Arc,
};

pub(crate) type PlanPages = Arc<BTreeMap<String, String>>;

/// The public dispatch index pinned by a stage. It does not authenticate sealed intents.
#[derive(Debug)]
pub struct FrozenPlan {
    stage: StageId,
    operation: OperationId,
    root: Option<String>,
    pub(crate) pages: PlanPages,
    resources: BTreeSet<ResourceId>,
    creates: BTreeSet<(ResourceId, InstanceId, bool)>,
    dispatches: Vec<Dispatch>,
}

impl FrozenPlan {
    /// A null root denotes no dispatches, never a missing page.
    pub fn empty(stage: StageId, operation: OperationId) -> Self {
        Self {
            stage,
            operation,
            root: None,
            pages: PlanPages::default(),
            resources: BTreeSet::new(),
            creates: BTreeSet::new(),
            dispatches: Vec::new(),
        }
    }

    /// `read` must resolve only plan pages admitted for this stage and operation.
    pub fn verify<'a>(
        stage: StageId,
        operation: OperationId,
        root: &str,
        mut read: impl FnMut(&str) -> Option<&'a [u8]>,
    ) -> Result<Self, Error> {
        let mut pages = BTreeMap::new();
        let mut index = Index::default();
        index.visit(root, None, 1, &mut |id| {
            let bytes = read(id)?;
            if bytes.len() <= 65536
                && let Ok(text) = std::str::from_utf8(bytes)
            {
                pages.insert(id.to_owned(), text.to_owned());
            }
            Some(bytes)
        })?;
        Self::from_index(stage, operation, root, index, Arc::new(pages))
    }

    pub(crate) fn restore(
        stage: StageId,
        operation: OperationId,
        root: &str,
        pages: &PlanPages,
    ) -> Result<Self, Error> {
        let mut index = Index::default();
        index.visit(root, None, 1, &mut |id| pages.get(id).map(String::as_bytes))?;
        if index.pages != pages.len() {
            return Err(Error::InvalidPlan);
        }
        Self::from_index(stage, operation, root, index, Arc::clone(pages))
    }

    fn from_index(
        stage: StageId,
        operation: OperationId,
        root: &str,
        index: Index,
        pages: PlanPages,
    ) -> Result<Self, Error> {
        index.check_prerequisites()?;
        let mut plan = Self::empty(stage, operation);
        plan.pages = pages;
        plan.root = Some(root.to_owned());
        plan.dispatches = index.dispatches;
        for dispatch in &plan.dispatches {
            plan.resources.insert(dispatch.resource);
            if matches!(
                dispatch.action,
                Action::Create | Action::CreateReplacement | Action::ReplaceCreateFirst
            ) {
                plan.creates.insert((
                    dispatch.resource,
                    dispatch.instance,
                    dispatch.action == Action::Create,
                ));
            }
        }
        Ok(plan)
    }

    /// Dispatch ids in index order. Dependencies, not this order, govern execution.
    pub fn dispatch_ids(&self) -> impl ExactSizeIterator<Item = DispatchId> + '_ {
        self.dispatches.iter().map(|d| d.key)
    }

    pub(crate) fn dispatch_count(&self) -> usize {
        self.dispatches.len()
    }

    pub(crate) fn dispatch(&self, id: DispatchId) -> Option<&Dispatch> {
        let index = self.dispatches.binary_search_by_key(&id, |d| d.key).ok()?;
        self.dispatches.get(index)
    }

    pub fn stage(&self) -> StageId {
        self.stage
    }

    pub fn operation(&self) -> OperationId {
        self.operation
    }

    pub fn root(&self) -> Option<&str> {
        self.root.as_deref()
    }

    pub fn resources(&self) -> u64 {
        self.resources.len() as u64
    }

    pub fn contains(&self, resource: ResourceId) -> bool {
        self.resources.contains(&resource)
    }

    /// Membership includes blocked creations. Dispatch still needs prerequisite evidence.
    pub fn approves_create(&self, resource: ResourceId, instance: InstanceId) -> bool {
        self.approves_initial(resource, instance)
            || self.creates.contains(&(resource, instance, false))
    }

    pub(crate) fn approves_initial(&self, resource: ResourceId, instance: InstanceId) -> bool {
        self.creates.contains(&(resource, instance, true))
    }
}

#[derive(Default)]
struct Index {
    pages: usize,
    dispatches: Vec<Dispatch>,
}

#[derive(Debug, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    Create,
    Update,
    Delete,
    Cleanup,
    Retain,
    ReplaceCreateFirst,
    ReplaceDeleteFirst,
    CreateReplacement,
}

#[derive(Debug)]
pub(crate) struct Dispatch {
    key: DispatchId,
    action: Action,
    pub(crate) instance: InstanceId,
    pub(crate) resource: ResourceId,
    pub(crate) requires: Option<DispatchId>,
    pub(crate) length: usize,
    pub(crate) version: String,
}

impl Dispatch {
    pub(crate) fn action(&self) -> &'static str {
        match self.action {
            Action::Create => "create",
            Action::Update => "update",
            Action::Delete => "delete",
            Action::Cleanup => "cleanup",
            Action::Retain => "retain",
            Action::ReplaceCreateFirst => "replace_create_first",
            Action::ReplaceDeleteFirst => "replace_delete_first",
            Action::CreateReplacement => "create_replacement",
        }
    }
}

use crate::record::transport::valid_hash as digest;

fn id<T: FromStr>(value: &Value) -> Result<T, Error> {
    value.as_str().and_then(|s| s.parse().ok()).ok_or(Error::InvalidPlan)
}

fn fields<'a, const N: usize>(value: &'a Value, keys: [&str; N]) -> Result<[&'a Value; N], Error> {
    let object = value.as_object().ok_or(Error::InvalidPlan)?;
    if object.len() != N {
        return Err(Error::InvalidPlan);
    }
    let mut out = [value; N];
    for (slot, key) in out.iter_mut().zip(keys) {
        *slot = object.get(key).ok_or(Error::InvalidPlan)?;
    }
    Ok(out)
}

impl Dispatch {
    fn parse(entry: &Value) -> Result<Self, Error> {
        let [key, value] = fields(entry, ["key", "value"])?;
        let [action, instance, intent, requires, resource] =
            fields(value, ["action", "instance", "intent", "requires", "resource"])?;
        let [length, version] = fields(intent, ["length", "version"])?;
        if !version.as_str().is_some_and(digest)
            || !length.as_u64().is_some_and(|n| (1..=MAX_FRAME as u64).contains(&n))
            || !action.is_string()
        {
            return Err(Error::InvalidPlan);
        }
        Ok(Self {
            key: id(key)?,
            length: length.as_u64().ok_or(Error::InvalidPlan)? as usize,
            version: version.as_str().ok_or(Error::InvalidPlan)?.to_owned(),
            action: serde::Deserialize::deserialize(action).map_err(|_| Error::InvalidPlan)?,
            instance: id(instance)?,
            resource: id(resource)?,
            requires: if requires.is_null() { None } else { Some(id(requires)?) },
        })
    }
}

impl Index {
    fn visit<'a>(
        &mut self,
        hash: &str,
        first: Option<DispatchId>,
        depth: usize,
        read: &mut impl FnMut(&str) -> Option<&'a [u8]>,
    ) -> Result<(), Error> {
        if depth > 16 || self.pages >= 4096 {
            return Err(Error::TooLarge);
        }
        if !digest(hash) {
            return Err(Error::InvalidPlan);
        }
        self.pages += 1;
        let bytes = read(hash).ok_or(Error::MissingObject)?;
        if bytes.len() > 65_536 {
            return Err(Error::TooLarge);
        }
        if !transport::matches_digest(hash, &Sha256::digest(bytes)) {
            return Err(Error::InvalidPlan);
        }
        let page = transport::parse(bytes).map_err(|_| Error::InvalidPlan)?;
        let name = match page.get("kind").and_then(Value::as_str) {
            Some("branch") => "children",
            Some("leaf") => "entries",
            _ => return Err(Error::InvalidPlan),
        };
        let [_, rows] = fields(&page, ["kind", name])?;
        let rows = rows.as_array().ok_or(Error::InvalidPlan)?;
        if rows.len() > 256 {
            return Err(Error::TooLarge);
        }
        if rows.is_empty() {
            return Err(Error::InvalidPlan);
        }
        // A single ascending scan enforces exclusive upper bounds across sibling subtrees.
        let offset = self.dispatches.len();
        for row in rows {
            if name == "children" {
                let [min, child] = fields(row, ["first", "page"])?;
                let child = child.as_str().ok_or(Error::InvalidPlan)?;
                self.visit(child, Some(id(min)?), depth + 1, read)?;
            } else {
                let dispatch = Dispatch::parse(row)?;
                if self.dispatches.last().is_some_and(|prev| prev.key >= dispatch.key) {
                    return Err(Error::InvalidPlan);
                }
                self.dispatches.push(dispatch);
            }
        }
        if first.is_some_and(|min| Some(min) != self.dispatches.get(offset).map(|d| d.key)) {
            return Err(Error::InvalidPlan);
        }
        Ok(())
    }

    fn check_prerequisites(&self) -> Result<(), Error> {
        // Dispatch ids sort by identity, not execution order. Follow each edge once,
        // including forward references, without recursing down a long dependency chain.
        let mut visited = vec![None; self.dispatches.len()];
        let mut replacements = BTreeSet::new();
        for start in 0..self.dispatches.len() {
            let mut current = start;
            loop {
                let slot = visited.get_mut(current).ok_or(Error::InvalidPlan)?;
                if let Some(previous) = *slot {
                    if previous == start {
                        return Err(Error::InvalidPlan);
                    }
                    break;
                }
                *slot = Some(start);
                let dispatch = self.dispatches.get(current).ok_or(Error::InvalidPlan)?;
                let Some(key) = dispatch.requires else {
                    if dispatch.action == Action::CreateReplacement {
                        return Err(Error::InvalidPlan);
                    }
                    break;
                };
                current = self
                    .dispatches
                    .binary_search_by_key(&key, |d| d.key)
                    .map_err(|_| Error::InvalidPlan)?;
                if dispatch.action == Action::CreateReplacement {
                    let prior = self.dispatches.get(current).ok_or(Error::InvalidPlan)?;
                    if prior.action != Action::ReplaceDeleteFirst
                        || prior.resource != dispatch.resource
                        || prior.instance == dispatch.instance
                        || !replacements.insert(key)
                    {
                        return Err(Error::InvalidPlan);
                    }
                }
            }
        }
        if self
            .dispatches
            .iter()
            .any(|d| d.action == Action::ReplaceDeleteFirst && !replacements.contains(&d.key))
        {
            return Err(Error::InvalidPlan);
        }
        Ok(())
    }
}
