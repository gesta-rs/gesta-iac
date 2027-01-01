//! The program's side: declaring resources and outputs.

mod declarations;
use declarations::Declarations;
pub use declarations::{DeclarationMatch, Scope};

use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;
use std::rc::Rc;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::StageAddress;
use crate::generated::{GeneratedSecret, MAX_GENERATED_BYTES, MIN_GENERATED_BYTES, generate};
use crate::input::{Input, Reference, references, resolve_known};
use crate::names::check_id;
use crate::outputs::{self, Read, StackRef, is_external};
use crate::resource::Resource;
use crate::seal::KeyWrapper;
use crate::secret::{SECRET_KEY, Secret, SecretError};
use crate::secrets::Secrets;
use crate::state::{Removal, ResourceState, StateStore};

/// A resource as declared: its props as JSON, references included (as [`Input::Ref`] sentinels).
#[derive(Clone, Debug, PartialEq)]
pub struct Declared {
    pub fqn: String,
    pub resource_type: &'static str,
    pub props: Json,
    /// Legacy names for flat providers. Use [`DeclarationMatch::upstream`] for typed edges.
    pub upstream: Vec<String>,
    typed_upstream: Vec<crate::identity::ResourcePath>,
    /// See [`Stack::retain`] and [`Stack::protect`].
    pub removal: Removal,
}

/// The desired infrastructure of one stage, built by your program and handed to
/// [`Session::plan`](crate::Session::plan).
///
/// Resources reference each other through [`Handle::output`]. A handle from [`Stack::add`] only
/// exists once its resource has been added, and an output reference must point backwards, so the
/// graph cannot have cycles. [`Handle::recorded`] references read state from before the run and
/// add no dependency: they may point forwards, through [`Stack::handle`]. Mistakes (bad or
/// duplicate ids, unserializable props) are collected and reported together when planning.
#[derive(Debug)]
pub struct Stack {
    stage: StageAddress,
    dev: bool,
    resources: Vec<Declared>,
    outputs: BTreeMap<String, Json>,
    errors: Vec<String>,
    secrets: Rc<Secrets>,
    /// Whether the stage's state is sealed, so secrets may be kept in it.
    sealed: bool,
    /// The generated secrets in state, by fqn: a later run declaring the same one gets its value.
    stored: BTreeMap<String, GeneratedSecret>,
    /// The generated secrets declared, by the SHA-256 of their value.
    generated: BTreeMap<String, Handle<GeneratedSecret>>,
    declarations: Declarations,
}

/// A project selected for output reads in the same store. See [`Stack::project`].
pub struct ProjectRef<'a> {
    project: &'a str,
    errors: &'a mut Vec<String>,
}

impl ProjectRef<'_> {
    /// Reference a stage in the selected project, even when its name matches
    /// a stage in the caller's project.
    pub fn reference(&mut self, stack: &str, stage: &str) -> StackRef {
        StackRef::new(Some(self.project), stack, stage, self.errors)
    }
}

impl Stack {
    /// An empty stack for `stage`, whose secrets come from the process environment.
    pub fn new(stage: StageAddress) -> Self {
        Self {
            stage,
            dev: false,
            resources: Vec::new(),
            outputs: BTreeMap::new(),
            errors: Vec::new(),
            secrets: Rc::new(Secrets::env()),
            sealed: false,
            stored: BTreeMap::new(),
            generated: BTreeMap::new(),
            declarations: Declarations::new(),
        }
    }

    /// The stack for a stage whose state is sealed or not, and holds `rows`.
    pub(crate) fn from_state(stage: StageAddress, sealed: bool, rows: &[ResourceState]) -> Self {
        crate::generated::remember_values(rows);
        let stored = rows
            .iter()
            .filter(|row| row.resource_type == GeneratedSecret::TYPE)
            .filter_map(|row| {
                Some((row.fqn.clone(), serde_json::from_value(row.props.clone()).ok()?))
            })
            .collect();
        Self { sealed, stored, ..Self::new(stage) }
    }

    /// The stack with its secrets looked up in `secrets` (the run's sources) instead.
    pub fn with_secrets(mut self, secrets: Rc<Secrets>) -> Self {
        self.secrets = secrets;
        self
    }

    /// The secret `key` holds, from the first of the run's secret sources that has it. Pass a
    /// missing one to [`Stack::error`], or fall back to something else.
    pub fn secret(&self, key: &str) -> Result<Secret, SecretError> {
        self.secrets.secret(key)
    }

    /// A stack declared to run locally (e.g. under `wrangler dev`), never deployed.
    pub fn for_dev(stage: StageAddress) -> Self {
        Self { dev: true, ..Self::new(stage) }
    }

    /// Whether the stack is declared for local development: a program may then skip what only
    /// a deployment needs (an access key, say) or tune settings for a laptop.
    pub fn is_dev(&self) -> bool {
        self.dev
    }

    pub fn stage(&self) -> &StageAddress {
        &self.stage
    }

    /// Report a problem found while declaring the stack, such as a failed build or a missing
    /// secret. Planning refuses to go on, and lists it with every other problem.
    pub fn error(&mut self, message: impl Into<String>) {
        self.errors.push(message.into());
    }

    /// Declare a root resource. The type and decoded name identify a sibling.
    /// A slash belongs to the name. Use [`Stack::children`] for a parent relationship.
    pub fn add<R: Resource>(&mut self, id: &str, props: R) -> Handle<R> {
        let handle = self.handle(id);
        self.declare(handle, props)
    }

    fn declare<R: Resource>(&mut self, handle: Handle<R>, props: R) -> Handle<R> {
        let Some(path) = handle.path.as_deref() else { return handle };
        let id = handle.fqn.as_str();
        if !self.declarations.begin(path) {
            self.errors.push(format!("resource {id:?} is declared twice at {path}"));
            return handle;
        }
        let mut props = match serde_json::to_value(&props) {
            Ok(props) => props,
            Err(e) => {
                self.errors.push(format!("cannot encode the props of {id:?}: {e}"));
                return handle;
            }
        };
        let mut typed_upstream = match self.upstream_of(id, &mut props) {
            Ok(upstream) => upstream,
            Err(e) => {
                self.errors.push(e);
                return handle;
            }
        };
        // A generated secret in the props: apply it first, so its value is kept before use.
        typed_upstream.extend(self.generated_in(&props));
        let mut upstream: Vec<_> = typed_upstream
            .iter()
            .filter_map(|path| path.segments().last().map(|s| s.name.as_str().to_owned()))
            .collect();
        upstream.sort();
        upstream.dedup();
        self.declarations.bind(path, self.resources.len());
        self.resources.push(Declared {
            fqn: id.to_owned(),
            resource_type: R::TYPE,
            props,
            upstream,
            typed_upstream: typed_upstream.into_iter().collect(),
            removal: Removal::Destroy,
        });
        handle
    }

    /// Protect a resource: no plan may delete it, or replace it (which deletes its current
    /// copy), `destroy` included. The flag is kept in its state, so dropping its declaration
    /// does not delete it either. To lift it, deploy without this call (with the resource still
    /// declared), or run the CLI's `unprotect` command.
    pub fn protect<R: Resource>(&mut self, handle: &Handle<R>) {
        self.set_removal(handle, Removal::Protect);
    }

    /// Retain a resource: a plan that no longer declares it, or `destroy`, forgets it instead of
    /// deleting it. Its row is removed and the resource stays in the cloud, out of gesta's
    /// reach. A replace that creates the new copy first forgets the old one; a replace that
    /// deletes first is refused. The policy is kept in its state, like
    /// [`protect`](Stack::protect)'s; deploying without this call lifts it.
    pub fn retain<R: Resource>(&mut self, handle: &Handle<R>) {
        self.set_removal(handle, Removal::Retain);
    }

    fn set_removal<R>(&mut self, handle: &Handle<R>, removal: Removal) {
        let verb = if removal == Removal::Protect { "protect" } else { "retain" };
        let fqn = &handle.fqn;
        if !self.declarations.owns(handle) {
            self.error(format!("cannot {verb} {fqn:?} through a foreign or invalid handle"));
            return;
        }
        let index = handle.path.as_deref().and_then(|path| self.declarations.index(path));
        match index.and_then(|i| self.resources.get_mut(i)) {
            Some(resource) if resource.removal.is_destroy() || resource.removal == removal => {
                resource.removal = removal
            }
            Some(_) => {
                self.errors.push(format!("{fqn:?} cannot be both protected and retained"));
            }
            None => self.errors.push(format!("cannot {verb} {fqn:?}: it is not declared")),
        }
    }

    /// Whether the stage's state is sealed, which [`Stack::generated_secret`] and
    /// [`Stack::output_secret`] need. Only a stack from
    /// [`Session::stack`](crate::Session::stack) can be.
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Declare a secret of random bytes under `id`, made on the first deploy and kept in the
    /// stage's sealed state. Every later run returns the same [`Secret`], until its size or
    /// [rotation](GeneratedSecret::rotation) changes: then a new value replaces it, and the
    /// resources using it are updated.
    ///
    /// Resources whose props hold the secret depend on it, so its value is in state before any
    /// provider is given it. Plans, reports and `state show` never print it; to read it, publish
    /// it with [`Stack::output_secret`]. A stage whose state is not sealed refuses it: a value kept
    /// in state must be sealed there.
    pub fn generated_secret(&mut self, id: &str, secret: GeneratedSecret) -> Secret {
        if !self.sealed {
            self.errors.push(format!(
                "generated secret {id:?} needs sealed state: its value is kept in the state of \
                 {}, so seal it first (see state seal)",
                self.stage
            ));
        }
        let bytes = secret.size();
        if !(MIN_GENERATED_BYTES..=MAX_GENERATED_BYTES).contains(&bytes) {
            self.errors.push(format!(
                "generated secret {id:?} has {bytes} bytes; it needs {MIN_GENERATED_BYTES} to \
                 {MAX_GENERATED_BYTES}"
            ));
            return Secret::new(id, String::new());
        }
        let stored = self.stored.get(id).filter(|stored| stored.same_kind(&secret));
        let value = match stored {
            Some(stored) => stored.value().to_owned(),
            None => generate(bytes).unwrap_or_else(|e| {
                self.errors.push(format!("cannot generate secret {id:?}: {e}"));
                String::new()
            }),
        };
        let handle = Secret::new(id, value.clone());
        let declaration = self.add(id, secret.with_value(value));
        self.generated.insert(handle.sha256().to_owned(), declaration);
        handle
    }

    /// Publish `secret` after deploying. Reports and the `outputs` command show it as
    /// `(secret)`; `outputs --reveal` prints its value. A generated secret is published once it
    /// is deployed. Its JSON is `{"$gesta:secret": {"name", "sha256"}}` ([`SECRET_KEY`]),
    /// without the value; [`Secret::reveal`] gets that in the process that ran the program.
    /// Refused on a stage whose state is not sealed, like [`Stack::generated_secret`].
    pub fn output_secret(&mut self, name: &str, secret: &Secret) {
        if !self.sealed {
            self.errors.push(format!(
                "secret output {name:?} needs sealed state: outputs will be kept in the state of \
                 {}, so seal it first (see state seal)",
                self.stage
            ));
            return;
        }
        // A generated secret's output resolves from its row, so it exists once that does.
        let value = match self.generated.get(secret.sha256()) {
            Some(handle) => serde_json::to_value(Input::<Secret>::Ref(Reference {
                evaluation: None,
                target: handle.path.clone(),
                fqn: handle.fqn.clone(),
                path: vec!["secret".to_owned()],
                secret: false,
                recorded: false,
            })),
            None => serde_json::to_value(secret),
        };
        match value {
            Ok(value) => {
                let mut output = serde_json::Map::new();
                output.insert(SECRET_KEY.to_owned(), value);
                self.outputs.insert(name.to_owned(), Json::Object(output));
            }
            Err(e) => self.errors.push(format!("cannot encode output {name:?}: {e}")),
        }
    }

    /// Select another project for a reference, as in
    /// `stack.project("platform").reference("storage", "prod")`.
    /// This neither creates a project nor changes the declaring stack's project.
    pub fn project<'a>(&'a mut self, project: &'a str) -> ProjectRef<'a> {
        ProjectRef { project, errors: &mut self.errors }
    }

    /// Another stage's outputs: `stack.reference("bank", "prod").output::<String>("url")` is an
    /// [`Input`] that plans resolve from that stage's outputs record, which its last fully
    /// successful deploy wrote. The record is opened with this run's keys, so one of them must
    /// be in the other stage's keyring. The stage belongs to this stack's project.
    /// Use [`Self::project`] to qualify it. Invalid names are stack errors.
    pub fn reference(&mut self, stack: &str, stage: &str) -> StackRef {
        StackRef::new(None, stack, stage, &mut self.errors)
    }

    /// Publish a value after deploying, e.g. a URL. It may contain [`Handle::output`] references,
    /// and references to other stages' outputs.
    pub fn output(&mut self, name: &str, value: impl Serialize) {
        match serde_json::to_value(value) {
            Ok(value) if references(&value).iter().any(|r| r.recorded) => {
                self.errors.push(format!(
                    "output {name:?} holds a recorded reference; outputs are resolved after the \
                     run, so use Handle::output"
                ));
            }
            Ok(mut value) => match self.upstream_of(&format!("output {name:?}"), &mut value) {
                Ok(_) => {
                    self.outputs.insert(name.to_owned(), value);
                }
                Err(e) => self.errors.push(e),
            },
            Err(e) => self.errors.push(format!("cannot encode output {name:?}: {e}")),
        }
    }

    /// The generated secrets declared here whose [`Secret`] appears in `json`.
    fn generated_in(&self, json: &Json) -> Vec<crate::identity::ResourcePath> {
        let mut found = Vec::new();
        if self.generated.is_empty() {
            return found;
        }
        let mut stack = vec![json];
        while let Some(json) = stack.pop() {
            match json {
                Json::Object(map) => {
                    let sha256 = map.get("sha256").and_then(Json::as_str);
                    let fqn = sha256.and_then(|sha256| self.generated.get(sha256));
                    match fqn.filter(|_| map.len() == 2 && map.contains_key("name")) {
                        Some(handle) => found.extend(handle.path().cloned()),
                        None => stack.extend(map.values()),
                    }
                }
                Json::Array(items) => stack.extend(items),
                _ => {}
            }
        }
        found
    }

    fn upstream_of(
        &self,
        who: &str,
        json: &mut Json,
    ) -> Result<BTreeSet<crate::identity::ResourcePath>, String> {
        let mut upstream = BTreeSet::new();
        let mut pending = vec![json];
        while let Some(value) = pending.pop() {
            match value {
                Json::Object(map) if map.len() == 1 && map.contains_key(crate::REF_KEY) => {
                    let Some(raw) = map.get_mut(crate::REF_KEY) else { continue };
                    let reference = Reference::deserialize(&*raw)
                        .map_err(|e| format!("{who} has an invalid reference: {e}"))?;
                    if is_external(&reference)
                        && reference.target.is_none()
                        && reference.evaluation.is_none()
                    {
                        continue;
                    }
                    self.declarations.check_reference(who, &reference)?;
                    if let Some(fields) = raw.as_object_mut() {
                        fields.remove("evaluation");
                    }
                    if !reference.recorded {
                        upstream.extend(reference.target.map(Arc::unwrap_or_clone));
                    }
                }
                Json::Object(map) => pending.extend(map.values_mut()),
                Json::Array(items) => pending.extend(items),
                _ => {}
            }
        }
        Ok(upstream)
    }

    /// Whether any prop or output references another stage's outputs ([`Stack::reference`]).
    pub fn references_other_stages(&self) -> bool {
        let json = self.resources.iter().map(|d| &d.props).chain(self.outputs.values());
        json.flat_map(references).any(|r| is_external(&r))
    }

    /// Replace every reference to another stage's outputs with its value now, read from the
    /// stages' outputs records in `store` and opened with `keys`, as a plan reads them. For
    /// `dev`, which plans nothing. Returns the stages read, or every problem together.
    pub async fn read_references<S: StateStore>(
        &mut self,
        store: &S,
        keys: &[&dyn KeyWrapper],
    ) -> Result<Vec<Read>, Vec<String>> {
        let json = self.resources.iter().map(|d| &d.props).chain(self.outputs.values());
        let (externals, errors) = outputs::read(store, self.stage.project(), json, keys).await;
        if !errors.is_empty() {
            return Err(errors);
        }
        let lookup = |reference: &Reference| externals.get(reference);
        for declared in &mut self.resources {
            declared.props = resolve_known(&declared.props, &lookup).0;
        }
        for value in self.outputs.values_mut() {
            *value = resolve_known(value, &lookup).0;
        }
        Ok(externals.reads)
    }

    /// The resources declared so far, in order.
    pub fn resources(&self) -> &[Declared] {
        &self.resources
    }

    pub(crate) fn outputs(&self) -> &BTreeMap<String, Json> {
        &self.outputs
    }

    /// Problems found while declaring (see [`Stack::error`]).
    pub fn errors(&self) -> &[String] {
        &self.errors
    }

    /// A handle to the resource declared under `fqn` as an `R`, now or later in the program.
    /// Use it for [`Handle::recorded`] references, which may point forwards: two resources can
    /// then name each other. Planning checks that `fqn` is declared as an `R`. A
    /// [`Handle::output`] through it must still point backwards, like any other.
    pub fn handle<R: Resource>(&mut self, fqn: &str) -> Handle<R> {
        self.reserve(None, fqn)
    }

    pub(crate) fn whole_program_errors(&self) -> Vec<String> {
        self.declarations.unresolved()
    }
}

/// A declared resource, for referencing its attributes from other resources' props.
#[derive(Debug)]
pub struct Handle<R> {
    evaluation: u64,
    path: Option<Arc<crate::identity::ResourcePath>>,
    fqn: String,
    _resource: PhantomData<fn() -> R>,
}

impl<R> Clone for Handle<R> {
    fn clone(&self) -> Self {
        Self {
            fqn: self.fqn.clone(),
            evaluation: self.evaluation,
            path: self.path.clone(),
            _resource: PhantomData,
        }
    }
}

impl<R: Resource> Handle<R> {
    /// The typed path reserved by this handle, absent for an invalid declaration.
    pub fn path(&self) -> Option<&crate::identity::ResourcePath> {
        self.path.as_deref()
    }

    pub fn fqn(&self) -> &str {
        &self.fqn
    }

    /// A reference to the attribute at `path` (keys and array indices joined by `.`, such as
    /// `"id"` or `"routes.0.pattern"`), for use as an [`Input`] in another resource's props.
    pub fn output<T>(&self, path: &str) -> Input<T> {
        Input::Ref(Reference {
            target: self.path.clone(),
            evaluation: std::num::NonZeroU64::new(self.evaluation),
            fqn: self.fqn.clone(),
            path: path.split('.').map(str::to_owned).collect(),
            secret: false,
            recorded: false,
        })
    }

    /// The attribute at `path` as state held it before this run, for another resource's props.
    /// It adds no dependency, so two resources can name each other through it (see
    /// [`Stack::handle`]). It is always known when planning, and the apply sees the same value:
    /// `None` when the resource has no state yet, or no such attribute.
    pub fn recorded<T>(&self, path: &str) -> Input<Option<T>> {
        Input::Ref(Reference {
            target: self.path.clone(),
            evaluation: std::num::NonZeroU64::new(self.evaluation),
            fqn: self.fqn.clone(),
            path: path.split('.').map(str::to_owned).collect(),
            secret: false,
            recorded: true,
        })
    }
}
