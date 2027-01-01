use super::*;
use crate::identity::{ResourceAddress, ResourceId, ResourceKey, ResourcePath, Segment};
use std::sync::atomic::{AtomicU64, Ordering};

/// A read-only match against one stage's pinned tree. A new parent has no durable id,
/// so its children cannot match existing roots with the same name.
#[derive(Debug)]
pub struct DeclarationMatch<'a> {
    pub path: &'a ResourcePath,
    pub parent: Option<&'a ResourcePath>,
    pub existing: Option<ResourceId>,
    pub resource: &'a Declared,
    /// Ordinary local dependencies, including generated secrets. Recorded reads add none.
    pub upstream: &'a [ResourcePath],
}

#[derive(Debug)]
struct Slot {
    parent: Option<Arc<ResourcePath>>,
    index: Option<usize>,
    attempted: bool,
}

#[derive(Debug)]
pub(super) struct Declarations {
    evaluation: u64,
    slots: BTreeMap<Arc<ResourcePath>, Slot>,
}

impl Declarations {
    pub(super) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self { evaluation: NEXT.fetch_add(1, Ordering::Relaxed), slots: BTreeMap::new() }
    }

    pub(super) fn unresolved(&self) -> Vec<String> {
        self.slots
            .iter()
            .filter_map(|(path, slot)| {
                let leaf = path.segments().last()?;
                (!slot.attempted).then(|| {
                    format!(
                        "a handle names {:?} as a {}, but {path} is not declared",
                        leaf.name.as_str(),
                        leaf.token.as_str()
                    )
                })
            })
            .collect()
    }

    pub(super) fn begin(&mut self, path: &ResourcePath) -> bool {
        self.slots.get_mut(path).is_some_and(|slot| !std::mem::replace(&mut slot.attempted, true))
    }

    pub(super) fn bind(&mut self, path: &ResourcePath, index: usize) {
        if let Some(slot) = self.slots.get_mut(path) {
            slot.index = Some(index);
        }
    }

    pub(super) fn index(&self, path: &ResourcePath) -> Option<usize> {
        self.slots.get(path)?.index
    }

    pub(super) fn owns<R>(&self, handle: &Handle<R>) -> bool {
        self.evaluation == handle.evaluation && handle.path.is_some()
    }

    pub(super) fn check_reference(&self, who: &str, reference: &Reference) -> Result<(), String> {
        if reference.evaluation.map(std::num::NonZeroU64::get) != Some(self.evaluation) {
            return Err(format!("{who} references {:?} from another evaluation", reference.fqn));
        }
        let path = reference
            .target
            .as_deref()
            .ok_or_else(|| format!("{who} has an invalid declaration reference"))?;
        if !self.slots.contains_key(path)
            || path.segments().last().is_none_or(|s| s.name.as_str() != reference.fqn)
        {
            return Err(format!("{who} references an unknown declaration {path}"));
        }
        if !reference.recorded && self.index(path).is_none() {
            return Err(format!(
                "{who} references {:?}, which is not declared before it",
                reference.fqn
            ));
        }
        Ok(())
    }
}

impl Stack {
    pub(super) fn reserve<R: Resource>(
        &mut self,
        parent: Option<&Arc<ResourcePath>>,
        name: &str,
    ) -> Handle<R> {
        let mut handle = Handle {
            fqn: name.to_owned(),
            evaluation: self.declarations.evaluation,
            path: None,
            _resource: PhantomData,
        };
        let path = (|| {
            let mut parts = parent.map_or_else(Vec::new, |p| p.segments().to_vec());
            parts.push(Segment::new(R::TYPE, name)?);
            let path = ResourcePath::new(parts)?;
            ResourceAddress::check_size(&self.stage, &path)?;
            Ok::<_, crate::identity::AddressError>(path)
        })();
        let path = match path {
            Ok(path) => path,
            Err(error) => {
                self.error(check_id(name).err().map_or_else(
                    || format!("invalid {} declaration {name:?}: {error}", R::TYPE),
                    |e| e.to_string(),
                ));
                return handle;
            }
        };
        let path = match self.declarations.slots.get_key_value(&path) {
            Some((path, _)) => Arc::clone(path),
            None => {
                let path = Arc::new(path);
                self.declarations.slots.insert(
                    Arc::clone(&path),
                    Slot { parent: parent.cloned(), index: None, attempted: false },
                );
                path
            }
        };
        handle.path = Some(path);
        handle
    }

    /// Declare children under a provider resource, including a forward handle. The parent
    /// must be filled by this program. Children keep their identity outside the closure.
    pub fn children<R: Resource, T>(
        &mut self,
        parent: &Handle<R>,
        build: impl FnOnce(&mut Scope<'_>) -> T,
    ) -> T {
        let valid = self.declarations.owns(parent);
        if !valid {
            self.error("cannot declare children under a foreign or invalid handle");
        }
        build(&mut Scope { stack: self, parent: parent.path.clone().filter(|_| valid) })
    }

    /// Look up a declaration by its full typed path in this evaluation.
    /// A forward handle has no declaration until the program fills its slot.
    pub fn declared(&self, path: &ResourcePath) -> Option<&Declared> {
        self.resources.get(self.declarations.index(path)?)
    }

    /// Match a pinned stage tree without allocating resource or instance ids. Results are
    /// ordered by typed path, parents before descendants, independent of evaluation order.
    pub fn match_declarations(
        &self,
        previous: &BTreeMap<ResourceKey, ResourceId>,
    ) -> Result<Vec<DeclarationMatch<'_>>, Vec<String>> {
        self.match_published(|key| previous.get(key).copied())
    }

    pub(crate) fn match_published(
        &self,
        lookup: impl Fn(&ResourceKey) -> Option<ResourceId>,
    ) -> Result<Vec<DeclarationMatch<'_>>, Vec<String>> {
        let mut errors = self.errors.clone();
        errors.extend(self.declarations.unresolved());
        if !errors.is_empty() {
            return Err(errors);
        }
        let mut matched = BTreeMap::new();
        let mut result = Vec::with_capacity(self.resources.len());
        for (path, slot) in &self.declarations.slots {
            let Some(resource) = slot.index.and_then(|i| self.resources.get(i)) else {
                return Err(vec![format!("unresolved declaration {path}")]);
            };
            let parent = slot.parent.as_deref();
            let existing = path.segments().last().and_then(|segment| {
                let id = match parent {
                    None => None,
                    Some(parent) => Some(*matched.get(parent)?),
                };
                lookup(&ResourceKey::new(id, segment.clone()))
            });
            if let Some(id) = existing {
                matched.insert(path.as_ref(), id);
            }
            result.push(DeclarationMatch {
                path,
                parent,
                existing,
                resource,
                upstream: &resource.typed_upstream,
            });
        }
        Ok(result)
    }

    /// Refuse trees or typed siblings before handing declarations to a two-name backend.
    /// Forward handles count too: a recorded read can name a slot before it is filled.
    pub fn check_legacy_layout(&self) -> Result<(), String> {
        let mut names = BTreeMap::new();
        for (path, slot) in &self.declarations.slots {
            if slot.parent.is_some() {
                return Err(format!(
                    "{path} requires typed state; legacy resources have no parent"
                ));
            }
            if let Some(leaf) = path.segments().last()
                && let Some(other) = names.insert(&leaf.name, path)
            {
                return Err(format!(
                    "{:?} requires typed state; the legacy backend cannot distinguish {other} from {path}",
                    leaf.name.as_str()
                ));
            }
        }
        Ok(())
    }
}

/// A subtree of the current program. A scope cannot declare siblings of its own parent.
pub struct Scope<'a> {
    stack: &'a mut Stack,
    parent: Option<Arc<ResourcePath>>,
}

impl Scope<'_> {
    /// Reserve a typed child for a recorded reference or a nested declaration.
    pub fn handle<R: Resource>(&mut self, name: &str) -> Handle<R> {
        match &self.parent {
            Some(path) => self.stack.reserve(Some(path), name),
            None => Handle {
                fqn: name.to_owned(),
                evaluation: self.stack.declarations.evaluation,
                path: None,
                _resource: PhantomData,
            },
        }
    }

    /// Fill a typed child slot exactly once.
    pub fn add<R: Resource>(&mut self, name: &str, props: R) -> Handle<R> {
        let handle = self.handle(name);
        self.stack.declare(handle, props)
    }

    /// Extend a descendant without escaping this subtree.
    pub fn children<R: Resource, T>(
        &mut self,
        parent: &Handle<R>,
        build: impl FnOnce(&mut Scope<'_>) -> T,
    ) -> T {
        if !self.parent.as_ref().zip(parent.path.as_ref()).is_some_and(|(root, child)| {
            child.segments().len() > root.segments().len()
                && child.segments().starts_with(root.segments())
        }) {
            self.stack.error("child declaration would escape its parent scope");
            return build(&mut Scope { stack: self.stack, parent: None });
        }
        self.stack.children(parent, build)
    }
}
