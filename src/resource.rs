//! Resources, providers, and the type-erased registry the engine drives them through.

use std::collections::BTreeMap;
use std::fmt::{self, Debug};
use std::future::Future;
use std::marker::PhantomData;

use futures_util::future::LocalBoxFuture;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value as Json;

use crate::input::Unresolved;
use crate::names::{clean, physical_name};
use crate::plan::Action;
use crate::state::ResourceState;

mod registered;
pub(crate) use registered::Registered;

/// A kind of infrastructure. The implementing type is the resource's *props*: what you declare.
/// [`Resource::Attrs`] is what the provider reports back once it exists (ids, URLs, ...), and
/// what other resources can reference with [`Handle::output`](crate::Handle::output).
pub trait Resource: Serialize + DeserializeOwned + Clone + Debug + 'static {
    /// Stable type name, stored in state and used to find the provider, e.g. `"Cloudflare.D1"`.
    const TYPE: &'static str;
    /// What the provider reports. Rows keep the attrs of the version that wrote them, so a field
    /// added later must decode when absent (`#[serde(default)]`); until a deploy rewrites the
    /// row, drift reports it as unchecked.
    type Attrs: Serialize + DeserializeOwned + Clone + Debug + 'static;
}

/// What a change of props requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Diff {
    Noop,
    Update,
    /// The resource must be recreated. By default the new copy is created first, dependents move
    /// to it, and the old copy is deleted at the end of the run. `delete_first` deletes the old
    /// copy before creating the new one, for resources that cannot coexist (a fixed name).
    Replace {
        delete_first: bool,
    },
}

impl Diff {
    /// The default diff: [`Diff::Update`] if the props serialize differently, else [`Diff::Noop`].
    pub fn of<R: Serialize>(news: &R, olds: &R) -> Self {
        match (serde_json::to_value(news), serde_json::to_value(olds)) {
            (Ok(news), Ok(olds)) if news == olds => Self::Noop,
            _ => Self::Update,
        }
    }
}

/// A line a provider shows under a plan's step: what the change does that its action does not
/// say, such as a Durable Object class it renames or deletes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detail {
    pub text: String,
    /// It deletes data for good. Refused on a protected resource, and an apply refuses one its
    /// plan did not show.
    pub destroys: bool,
}

impl Detail {
    pub fn new(text: impl Into<String>) -> Self {
        Self { text: text.into(), destroys: false }
    }

    /// A detail that deletes data for good.
    pub fn destroying(text: impl Into<String>) -> Self {
        Self { text: text.into(), destroys: true }
    }
}

/// The props and attributes a resource was last applied with.
#[derive(Debug)]
pub struct Prior<'a, R: Resource> {
    pub props: &'a R,
    pub attrs: &'a R::Attrs,
}

/// A proposed operation, before the engine changes the resource or its record.
#[non_exhaustive]
pub struct Preflight<'a, R> {
    /// The action under consideration. A create probe may turn a create into an adoption,
    /// which is checked again.
    pub operation: Action,
    /// The declaration with known references resolved. Absent for deletion and cleanup.
    pub desired: Option<&'a R>,
    /// The full stored row, even when refresh found nothing. During an update `props` is
    /// the attempted change and `prior` holds the last success. During replacement `old`
    /// holds earlier generations, including any still awaiting deletion.
    pub row: Option<&'a ResourceState>,
    /// False when planning, true at apply with all references resolved.
    pub resolved: bool,
    /// Props and attributes for a nuke candidate found only by listing, without a state row.
    pub listed: Option<(&'a Json, &'a Json)>,
}

impl<'a> Preflight<'a, Json> {
    pub(crate) fn declared(
        operation: Action,
        desired: &'a Json,
        row: Option<&'a ResourceState>,
        resolved: bool,
    ) -> Self {
        Self { operation, desired: Some(desired), row, resolved, listed: None }
    }

    pub(crate) fn removal(operation: Action, row: &'a ResourceState, resolved: bool) -> Self {
        Self { operation, desired: None, row: Some(row), resolved, listed: None }
    }
}

/// What a provider found where a resource would be: see [`Provider::read`].
#[derive(Clone, Debug, PartialEq)]
pub enum Observed<A> {
    /// Nothing is there.
    Gone,
    /// It exists: its attributes as the cloud reports them, and whose its markers say it is.
    Found { attrs: A, owner: Owner },
}

/// Whose a resource found in the cloud is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Owner {
    /// This resource's: found by the id its state recorded or by a name derived from its
    /// instance id, or its markers (a Worker's tags, a secret's comment) name this stage and
    /// resource.
    Ours,
    /// It has no markers: made outside gesta, or by a stage whose state was lost.
    Unmarked,
    /// Its markers name someone else, such as `web/prod api`.
    Other(String),
}

impl fmt::Display for Owner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            // Markers, a recorded id, a derived name, or a resource every stage shares: not
            // only markers say so.
            Self::Ours => f.write_str("it is this stage's"),
            Self::Unmarked => f.write_str("it has no gesta markers"),
            Self::Other(who) => write!(f, "its markers name {who}"),
        }
    }
}

/// How far a step may take over a resource it finds under its name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Adopt {
    /// Only one that is [`Owner::Ours`].
    #[default]
    No,
    /// Also an [`Owner::Unmarked`] one: the step resumes a create that may have made it.
    Unmarked,
    /// Any: the plan adopts it.
    Any,
}

/// What a provider call is about: which stack, stage and resource, and which copy of it.
#[derive(Clone, Debug)]
pub struct Cx {
    pub(crate) address: crate::StageAddress,
    pub(crate) resource: Option<crate::identity::ResourceId>,
    pub(crate) fqn: String,
    pub(crate) instance_id: String,
    pub(crate) fresh: bool,
    pub(crate) adopt: Adopt,
}

impl Cx {
    /// The project, stack and stage names for this call. Not an ownership marker.
    pub fn address(&self) -> &crate::StageAddress {
        &self.address
    }

    /// Stable across replacements. Legacy rows and discovery probes have no logical id.
    pub fn resource_id(&self) -> Option<crate::identity::ResourceId> {
        self.resource
    }

    pub fn stack(&self) -> &str {
        self.address.stack_name()
    }

    pub fn stage(&self) -> &str {
        self.address.stage()
    }

    /// The resource's fully qualified name in the stack (its id, with any `/` namespaces).
    pub fn fqn(&self) -> &str {
        &self.fqn
    }

    /// Identifies this copy of the resource. Written to state *before* the provider is called and
    /// kept until the copy is deleted (a replace makes a new copy with a new id), so a retry after
    /// a crash sees the same id.
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// A deterministic cloud name for this copy, `{stack}-{stage}-{fqn}-{suffix}` lowercased and
    /// at most `max_len` characters. Derived from the instance id, so it survives a crash: use it
    /// to find a resource a crashed run may already have created, instead of creating another.
    pub fn physical_name(&self, max_len: usize) -> String {
        physical_name(self.stack(), self.stage(), &self.fqn, &self.instance_id, max_len)
    }

    /// The instance id is new: no earlier call used it, so nothing named after it can exist. A
    /// [`read`](Provider::read) of a resource whose name derives from the instance id answers
    /// [`Observed::Gone`] without asking the cloud.
    pub fn fresh(&self) -> bool {
        self.fresh
    }

    /// The plan adopts this resource ([`PlanOptions::adopt`](crate::PlanOptions::adopt), or
    /// markers that name this stage): whatever is found under its name becomes this copy.
    pub fn adopting(&self) -> bool {
        self.adopt == Adopt::Any
    }

    /// Whether this step may take over `owner`'s resource, found under its name `what`:
    /// [`Owner::Ours`] always, and anything else only when the plan adopts it. A step resuming
    /// an interrupted create may also take an unmarked one, which that create may have made.
    /// Otherwise the error is [`ProviderError::not_ours`]. `reconcile` calls this on what its
    /// `read` found before changing anything.
    pub fn claim(&self, what: &str, owner: &Owner) -> Result<(), ProviderError> {
        let allowed = match owner {
            Owner::Ours => true,
            Owner::Unmarked => self.adopt >= Adopt::Unmarked,
            Owner::Other(_) => self.adopt == Adopt::Any,
        };
        if allowed { Ok(()) } else { Err(ProviderError::not_ours(what, owner.clone())) }
    }
}

/// A provider call failed. The message is shown to the user and the run continues with whatever
/// does not depend on this resource.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ProviderError {
    message: String,
    not_ours: Option<Owner>,
}

impl ProviderError {
    pub fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), not_ours: None }
    }

    /// `what` exists under the resource's name and is not this stage's, and the step does not
    /// adopt it. See [`Cx::claim`].
    pub fn not_ours(what: &str, owner: Owner) -> Self {
        Self {
            message: format!("{what} already exists and is not this stage's: {owner}"),
            not_ours: Some(owner),
        }
    }

    /// For [`not_ours`](Self::not_ours): whose the resource is.
    pub fn owner(&self) -> Option<&Owner> {
        self.not_ours.as_ref()
    }
}

impl From<Unresolved> for ProviderError {
    fn from(unresolved: Unresolved) -> Self {
        Self::new(unresolved.to_string())
    }
}

/// Reads, creates, updates and deletes one [`Resource`] type in some cloud.
///
/// `reconcile` and `delete` must be idempotent, because the engine retries them after a crash
/// without knowing whether the earlier attempt took effect:
/// - `reconcile` observes, then ensures, then syncs. It observes with `read`, so the two agree on
///   what exists and whose it is, and [claims](Cx::claim) what it found before changing it. It
///   then creates the resource if missing, and makes it match `news`.
/// - `delete` treats "not found" as success, and must cope with `attrs: None` (a copy whose
///   creation crashed before its attributes were recorded) by looking it up by name.
///
/// The attributes `reconcile` returns are what `read` would report right after it: a read
/// after a clean deploy equals the stored attributes, so any difference later is drift.
pub trait Provider<R: Resource>: 'static {
    /// Attribute keys an update never changes (ids, names). While a resource is being updated, the
    /// plan resolves references to these from the current state, so dependents are planned
    /// precisely instead of against values known only after the apply.
    const STABLE_ATTRS: &'static [&'static str] = &[];

    /// Attribute paths (`value_sha256`, `settings.secret`) the cloud never reports back, which
    /// `read` copies from `attrs` instead of observing. Drift lists them as unchecked.
    const UNOBSERVED: &'static [&'static str] = &[];

    /// Find the resource and report it as the cloud sees it, without changing anything: by
    /// `attrs` (the stored attributes) when there are some, else by name. A resource named from
    /// the instance id answers [`Observed::Gone`] when [`Cx::fresh`], without asking.
    ///
    /// Before a create, `props` may hold a reference to a resource being created in the same
    /// run ([`Input::Ref`](crate::Input::Ref)). If the provider needs it to find the resource (a
    /// consumer's queue), nothing can be there yet: answer [`Observed::Gone`].
    fn read(
        &self,
        cx: &Cx,
        props: &R,
        attrs: Option<&R::Attrs>,
    ) -> impl Future<Output = Result<Observed<R::Attrs>, ProviderError>>;

    /// Resolve an ambiguous dispatch by its pinned lookup and dispatch id. Presence or
    /// absence alone proves neither success nor final failure. Without correlated evidence
    /// leave the effect unresolved. A transport error is also inconclusive.
    fn recover(
        &self,
        _cx: &Cx,
        _request: crate::dispatch::RecoveryRequest<'_, R, R::Attrs>,
    ) -> impl Future<Output = Result<crate::dispatch::Recovery<R::Attrs>, ProviderError>> {
        async { Ok(crate::dispatch::Recovery::Inconclusive) }
    }

    /// What changing `olds` into `news` requires. `attrs` is `None` if the resource's creation
    /// was interrupted. Defaults to [`Diff::of`], which treats a value not known yet as a change.
    ///
    /// While planning, an [`Input`](crate::Input) field of `news` that references a resource
    /// changing in the same run may still be an [`Input::Ref`](crate::Input::Ref): its value is
    /// only known once that change is applied. The plan shows what this returns, and the apply,
    /// which calls it again with every value known, may do less but never more: anything more
    /// destructive is refused until the user plans again. So when a field that forces a replace is
    /// not known yet, return [`Diff::Replace`] if the plan should show the replace up front, or
    /// let the apply refuse it and the next plan show it.
    fn diff(&self, news: &R, olds: &R, attrs: Option<&R::Attrs>) -> Diff {
        let _ = attrs;
        Diff::of(news, olds)
    }

    /// Refuse an operation using its full state, including pending copies. Unlike
    /// [`refuse`](Self::refuse), this also covers creates, missing resources, removals and
    /// cleanup. A replacement includes the deletion of its old copies. Check every generation
    /// relevant to the operation, including on retries. Return a reason without secret values.
    ///
    /// Called without I/O when planning and again before applying the step. Defer checks of
    /// unknown references until apply. The default accepts every operation.
    fn preflight(&self, view: &Preflight<'_, R>) -> Option<String> {
        let _ = view;
        None
    }

    /// Why turning `olds` into `news` is refused outright, whatever the diff: a change that would
    /// make data unreadable or lose it, which no flag allows. `attrs` are the recorded ones, as
    /// for [`diff`](Provider::diff). Checked when planning (a plan error) and again at apply with
    /// every value known, before anything is sent. Values still
    /// [`Input::Ref`](crate::Input::Ref) at plan time are unknown: refuse only what is known.
    /// `None` by default.
    fn refuse(&self, news: &R, olds: &R, attrs: Option<&R::Attrs>) -> Option<String> {
        let _ = (news, olds, attrs);
        None
    }

    /// What turning `olds` (`None` for a create) into `news` does that its action does not say,
    /// shown under its step in the plan, even when the step changes nothing. A
    /// [destroying](Detail::destroying) detail is refused on a protected resource, and the apply
    /// computes the details again with every value known: one that destroys and was not in the
    /// plan is refused ([`StepResult::ExceedsPlan`](crate::StepResult::ExceedsPlan)). Empty by
    /// default.
    fn details(&self, news: &R, olds: Option<&R>, attrs: Option<&R::Attrs>) -> Vec<Detail> {
        let _ = (news, olds, attrs);
        Vec::new()
    }

    /// Create the resource (`prior: None`) or update it, returning its attributes.
    fn reconcile(
        &self,
        cx: &Cx,
        news: &R,
        prior: Option<Prior<'_, R>>,
    ) -> impl Future<Output = Result<R::Attrs, ProviderError>>;

    /// Delete the resource; succeed if it is already gone.
    fn delete(
        &self,
        cx: &Cx,
        props: &R,
        attrs: Option<&R::Attrs>,
    ) -> impl Future<Output = Result<(), ProviderError>>;

    /// When `nuke` deletes resources of this type: lower first, so what uses a resource goes
    /// before it. `None`: never, even when the stage's state holds one (a resource shared with
    /// other stages, such as the account's one Secrets Store). `destroy` is not affected.
    const NUKE_RANK: Option<u8> = Some(3);

    /// Every resource of this type in the account that `scope`'s stage made, for `nuke`: found
    /// by the markers it carries ([`Evidence::Tags`]) or by a name of the stage's shape
    /// ([`DiscoveryScope::derived`], [`Evidence::Name`]), never by anything looser. Read whole pages, and
    /// keep only matches. Lists nothing by default.
    fn list(
        &self,
        scope: &DiscoveryScope<'_>,
    ) -> impl Future<Output = Result<Vec<Listed<R>>, ProviderError>> {
        let _ = scope;
        async { Ok(Vec::new()) }
    }

    /// How `nuke` deletes one resource it found, listed or held in state and not kept by it:
    /// the props to pass `delete` (a bucket's `force_destroy` from [`DiscoveryScope::empty_buckets`]), a
    /// note on what goes with it, or why it is kept instead. Deletes `props` as they are by
    /// default.
    fn nuking(
        &self,
        scope: &DiscoveryScope<'_>,
        props: R,
        attrs: &R::Attrs,
    ) -> impl Future<Output = Result<Nuking<R>, ProviderError>> {
        let _ = (scope, attrs);
        async { Ok(Nuking::delete(props)) }
    }
}

/// What [`Provider::nuking`] decided for one resource.
#[derive(Clone, Debug)]
pub struct Nuking<R> {
    /// What `delete` is given.
    pub props: R,
    /// What deleting it also deletes, shown beside it.
    pub note: Option<String>,
    /// Why nuke keeps it instead.
    pub keep: Option<String>,
}

impl<R> Nuking<R> {
    pub fn delete(props: R) -> Self {
        Self { props, note: None, keep: None }
    }

    #[must_use]
    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    #[must_use]
    pub fn keep(mut self, why: impl Into<String>) -> Self {
        self.keep = Some(why.into());
        self
    }
}

/// The stage `nuke` looks for.
#[derive(Clone, Copy, Debug)]
pub struct DiscoveryScope<'a> {
    pub stack: &'a str,
    pub stage: &'a str,
    /// Delete what a non-empty bucket holds, so the bucket can go too (`--empty-buckets`).
    pub empty_buckets: bool,
}

impl DiscoveryScope<'_> {
    /// Whether `name` has the shape of a name derived for this stage: the stage's cleaned
    /// `{stack}-{stage}-` prefix, then lowercase letters, digits and `-`, then `-` and the eight
    /// characters of an instance id, at most 63 characters in all. Stack `a-b`, stage `c` and
    /// stack `a`, stage `b-c` share a prefix, so a name can match two stages; a name whose prefix
    /// was shortened to fit matches none.
    pub fn derived(&self, name: &str) -> bool {
        let Some(rest) = name.strip_prefix(&self.prefix()) else { return false };
        let Some((readable, suffix)) = rest.rsplit_once('-') else { return false };
        let lower = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
        name.len() <= 63
            && suffix.len() == 8
            && suffix.chars().all(lower)
            && !readable.is_empty()
            && !readable.starts_with('-')
            && readable.chars().all(|c| lower(c) || c == '-')
    }

    /// The prefix every name derived for this stage starts with: `{stack}-{stage}-`, cleaned.
    pub fn prefix(&self) -> String {
        format!("{}-", clean(&format!("{}-{}", self.stack, self.stage)))
    }
}

/// How a resource was matched to a stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Evidence {
    /// Markers it carries name the stage (a Worker's tags, a store secret's comment).
    Tags,
    /// Its name has the shape of one derived for the stage ([`DiscoveryScope::derived`]).
    Name,
    /// The stage's state holds it.
    State,
}

impl fmt::Display for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tags => "tags",
            Self::Name => "name",
            Self::State => "state",
        })
    }
}

/// A resource [`Provider::list`] found.
#[derive(Clone, Debug)]
pub struct Listed<R: Resource> {
    /// Enough to delete it, rebuilt from what was observed.
    pub props: R,
    pub attrs: R::Attrs,
    pub evidence: Evidence,
}

impl<R: Resource> Listed<R> {
    pub fn new(props: R, attrs: R::Attrs, evidence: Evidence) -> Self {
        Self { props, attrs, evidence }
    }
}

/// A [`Listed`] resource seen through JSON.
pub(crate) struct ListedJson {
    pub(crate) props: Json,
    pub(crate) attrs: Json,
    pub(crate) evidence: Evidence,
}

/// A provider seen through JSON, so the engine can hold providers of every type in one map.
/// Errors are messages for the user.
pub(crate) trait Erased {
    fn stable_attrs(&self) -> &'static [&'static str];
    fn unobserved(&self) -> &'static [&'static str];
    /// Compute details in the same pass so preflight need not decode the props again.
    /// No basis means a removal, or a probe whose details were already computed.
    fn preflight(
        &self,
        view: Preflight<'_, Json>,
        basis: Option<(Option<&Json>, Option<&Json>)>,
    ) -> Result<Vec<Detail>, String>;
    fn diff(&self, news: &Json, olds: &Json, attrs: Option<&Json>) -> Result<Diff, String>;
    fn read<'a>(
        &'a self,
        cx: &'a Cx,
        props: &'a Json,
        attrs: Option<&'a Json>,
    ) -> LocalBoxFuture<'a, Result<Observed<Json>, String>>;
    fn reconcile<'a>(
        &'a self,
        cx: &'a Cx,
        news: &'a Json,
        prior: Option<(&'a Json, &'a Json)>,
    ) -> LocalBoxFuture<'a, Result<Json, ProviderError>>;
    fn delete<'a>(
        &'a self,
        cx: &'a Cx,
        props: &'a Json,
        attrs: Option<&'a Json>,
    ) -> LocalBoxFuture<'a, Result<(), String>>;
    fn nuke_rank(&self) -> Option<u8>;
    fn list<'a>(
        &'a self,
        scope: &'a DiscoveryScope<'a>,
    ) -> LocalBoxFuture<'a, Result<Vec<ListedJson>, String>>;
    fn nuking<'a>(
        &'a self,
        scope: &'a DiscoveryScope<'a>,
        props: &'a Json,
        attrs: &'a Json,
    ) -> LocalBoxFuture<'a, Result<Nuking<Json>, String>>;
}

struct Typed<R, P> {
    provider: P,
    _resource: PhantomData<fn() -> R>,
}

fn decode<T: DeserializeOwned>(json: &Json, what: &str) -> Result<T, String> {
    serde_json::from_value(json.clone()).map_err(|e| format!("cannot decode {what}: {e}"))
}

fn encode<T: Serialize>(value: &T) -> Result<Json, String> {
    serde_json::to_value(value).map_err(|e| format!("cannot encode what was listed: {e}"))
}

impl<R: Resource, P: Provider<R>> Erased for Typed<R, P> {
    fn stable_attrs(&self) -> &'static [&'static str] {
        P::STABLE_ATTRS
    }

    fn unobserved(&self) -> &'static [&'static str] {
        P::UNOBSERVED
    }

    fn read<'a>(
        &'a self,
        cx: &'a Cx,
        props: &'a Json,
        attrs: Option<&'a Json>,
    ) -> LocalBoxFuture<'a, Result<Observed<Json>, String>> {
        Box::pin(async move {
            let props: R = decode(props, "props")?;
            let attrs: Option<R::Attrs> =
                attrs.map(|a| decode(a, "stored attributes")).transpose()?;
            match self.provider.read(cx, &props, attrs.as_ref()).await.map_err(|e| e.to_string())? {
                Observed::Gone => Ok(Observed::Gone),
                Observed::Found { attrs, owner } => Ok(Observed::Found {
                    attrs: serde_json::to_value(attrs)
                        .map_err(|e| format!("cannot encode attributes: {e}"))?,
                    owner,
                }),
            }
        })
    }

    fn preflight(
        &self,
        view: Preflight<'_, Json>,
        basis: Option<(Option<&Json>, Option<&Json>)>,
    ) -> Result<Vec<Detail>, String> {
        let Preflight { operation, desired, row, resolved, listed } = view;
        let desired: Option<R> = desired.map(|p| decode(p, "props")).transpose()?;
        let typed = Preflight { operation, desired: desired.as_ref(), row, resolved, listed };
        if let Some(reason) = self.provider.preflight(&typed) {
            return Err(format!("refused: {reason}"));
        }
        let (Some(news), Some((olds, attrs))) = (typed.desired, basis) else {
            return Ok(Vec::new());
        };
        let olds: Option<R> = olds.map(|o| decode(o, "stored props")).transpose()?;
        let attrs: Option<R::Attrs> = attrs.map(|a| decode(a, "stored attributes")).transpose()?;
        Ok(self.provider.details(news, olds.as_ref(), attrs.as_ref()))
    }

    fn diff(&self, news: &Json, olds: &Json, attrs: Option<&Json>) -> Result<Diff, String> {
        let news: R = decode(news, "props")?;
        let olds: R = decode(olds, "stored props")?;
        let attrs: Option<R::Attrs> = attrs.map(|a| decode(a, "stored attributes")).transpose()?;
        if let Some(reason) = self.provider.refuse(&news, &olds, attrs.as_ref()) {
            return Err(format!("refused: {reason}"));
        }
        Ok(self.provider.diff(&news, &olds, attrs.as_ref()))
    }

    fn reconcile<'a>(
        &'a self,
        cx: &'a Cx,
        news: &'a Json,
        prior: Option<(&'a Json, &'a Json)>,
    ) -> LocalBoxFuture<'a, Result<Json, ProviderError>> {
        Box::pin(async move {
            let news: R = decode(news, "props").map_err(ProviderError::new)?;
            let prior: Option<(R, R::Attrs)> = match prior {
                Some((props, attrs)) => Some((
                    decode(props, "stored props").map_err(ProviderError::new)?,
                    decode(attrs, "stored attributes").map_err(ProviderError::new)?,
                )),
                None => None,
            };
            let prior = prior.as_ref().map(|(props, attrs)| Prior { props, attrs });
            let attrs = self.provider.reconcile(cx, &news, prior).await?;
            serde_json::to_value(attrs)
                .map_err(|e| ProviderError::new(format!("cannot encode attributes: {e}")))
        })
    }

    fn delete<'a>(
        &'a self,
        cx: &'a Cx,
        props: &'a Json,
        attrs: Option<&'a Json>,
    ) -> LocalBoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let props: R = decode(props, "stored props")?;
            let attrs: Option<R::Attrs> =
                attrs.map(|a| decode(a, "stored attributes")).transpose()?;
            self.provider.delete(cx, &props, attrs.as_ref()).await.map_err(|e| e.to_string())
        })
    }

    fn nuke_rank(&self) -> Option<u8> {
        P::NUKE_RANK
    }

    fn list<'a>(
        &'a self,
        scope: &'a DiscoveryScope<'a>,
    ) -> LocalBoxFuture<'a, Result<Vec<ListedJson>, String>> {
        Box::pin(async move {
            let listed = self.provider.list(scope).await.map_err(|e| e.to_string())?;
            listed
                .into_iter()
                .map(|l| {
                    Ok(ListedJson {
                        props: encode(&l.props)?,
                        attrs: encode(&l.attrs)?,
                        evidence: l.evidence,
                    })
                })
                .collect()
        })
    }

    fn nuking<'a>(
        &'a self,
        scope: &'a DiscoveryScope<'a>,
        props: &'a Json,
        attrs: &'a Json,
    ) -> LocalBoxFuture<'a, Result<Nuking<Json>, String>> {
        Box::pin(async move {
            let props: R = decode(props, "props")?;
            let attrs: R::Attrs = decode(attrs, "attributes")?;
            let nuking = self.provider.nuking(scope, props, &attrs).await;
            let nuking = nuking.map_err(|e| e.to_string())?;
            Ok(Nuking { props: encode(&nuking.props)?, note: nuking.note, keep: nuking.keep })
        })
    }
}

enum Entry {
    Ordinary(Box<dyn Erased>),
    Registered(Box<dyn Registered>),
}

impl Entry {
    fn erased(&self) -> &dyn Erased {
        match self {
            Self::Ordinary(provider) => provider.as_ref(),
            Self::Registered(provider) => provider.as_ref(),
        }
    }
}

/// The providers a run can use, keyed by [`Resource::TYPE`]. Destroy and orphan deletes find
/// providers from the type stored in state, so a provider must stay registered for as long as
/// any resource of its type may exist.
///
/// The engine's own resource types are registered from the start:
/// [`GeneratedSecret`](crate::GeneratedSecret).
pub struct Providers {
    by_type: BTreeMap<&'static str, Entry>,
    duplicates: Vec<&'static str>,
}

impl Default for Providers {
    fn default() -> Self {
        let none = Self { by_type: BTreeMap::new(), duplicates: Vec::new() };
        none.with::<crate::GeneratedSecret>(crate::generated::Generator)
    }
}

impl Providers {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register the provider for `R`. Registering a type twice is reported when planning.
    pub fn with<R: Resource>(self, provider: impl Provider<R>) -> Self {
        let typed = Typed::<R, _> { provider, _resource: PhantomData };
        self.insert(R::TYPE, Entry::Ordinary(Box::new(typed)))
    }

    /// Register one provider for both ordinary calls and journaled dispatch.
    /// Use this instead of [`Self::with`] for the same resource type.
    pub fn with_registered<R: Resource>(
        self,
        provider: impl crate::dispatch::ExistingProvider<R>,
    ) -> Self {
        let typed = Typed::<R, _> { provider, _resource: PhantomData };
        self.insert(R::TYPE, Entry::Registered(Box::new(typed)))
    }

    fn insert(mut self, token: &'static str, entry: Entry) -> Self {
        if self.by_type.insert(token, entry).is_some() {
            self.duplicates.push(token);
        }
        self
    }

    pub(crate) fn get(&self, resource_type: &str) -> Option<&dyn Erased> {
        self.by_type.get(resource_type).map(Entry::erased)
    }

    pub(crate) fn registered(&self, token: &str) -> Option<&dyn Registered> {
        match self.by_type.get(token)? {
            Entry::Registered(provider) if !self.duplicates.contains(&token) => {
                Some(provider.as_ref())
            }
            _ => None,
        }
    }

    /// Every provider, by type.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (&'static str, &dyn Erased)> {
        self.by_type.iter().map(|(t, p)| (*t, p.erased()))
    }

    pub(crate) fn duplicates(&self) -> &[&'static str] {
        &self.duplicates
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_derived_name_has_the_stage_s_prefix_a_readable_part_and_an_instance_suffix() {
        let scope = DiscoveryScope { stack: "My_App", stage: "test", empty_buckets: false };
        assert!(scope.derived("my-app-test-photos-abcd2345"));
        assert!(scope.derived("my-app-test-api-v2-i0000001"));
        for name in [
            "my-app-test-photos",           // no instance suffix
            "my-app-test-abcd2345",         // no readable part
            "my-app-test--x-abcd2345",      // not a cleaned name
            "my-app-testing-x-abcd2345",    // another stage
            "my-app-test-x-abcd234",        // a suffix of 7
            "my-app-test-x-ABCD2345",       // not lowercase
            "my-app-test-x_y-abcd2345",     // not cleaned
            "other-my-app-test-x-abcd2345", // another prefix
        ] {
            assert!(!scope.derived(name), "{name}");
        }
        let long = format!("my-app-test-{}-abcd2345", "x".repeat(43));
        assert_eq!(long.len(), 64);
        assert!(!scope.derived(&long), "longer than 63");
        let longest = format!("my-app-test-{}-abcd2345", "x".repeat(42));
        assert!(scope.derived(&longest), "63 characters");
    }

    fn cx(adopt: Adopt) -> Cx {
        Cx {
            address: crate::StageAddress::in_default("app", "test").unwrap(),
            resource: None,
            fqn: "photos".into(),
            instance_id: "i0001".into(),
            fresh: false,
            adopt,
        }
    }

    #[test]
    fn a_step_claims_its_own_always_an_unmarked_one_when_resuming_and_any_when_adopting() {
        let other = Owner::Other("web/prod photos".into());
        let allowed = |adopt, owner: &Owner| cx(adopt).claim("bucket b", owner).is_ok();
        assert!(allowed(Adopt::No, &Owner::Ours));
        assert!(!allowed(Adopt::No, &Owner::Unmarked));
        assert!(!allowed(Adopt::No, &other));
        assert!(allowed(Adopt::Unmarked, &Owner::Unmarked));
        assert!(!allowed(Adopt::Unmarked, &other));
        assert!(allowed(Adopt::Any, &Owner::Unmarked));
        assert!(allowed(Adopt::Any, &other));
    }

    #[test]
    fn a_refused_claim_names_what_and_whose_it_is() {
        let other = Owner::Other("web/prod photos".into());
        let e = cx(Adopt::No).claim("bucket b", &other).unwrap_err();
        assert_eq!(e.owner(), Some(&other));
        assert_eq!(
            e.to_string(),
            "bucket b already exists and is not this stage's: its markers name web/prod photos"
        );
        assert_eq!(ProviderError::new("boom").owner(), None);
    }
}
