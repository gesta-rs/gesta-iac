//! Planning: what each resource needs, decided from its state row and its declared props.

use std::collections::BTreeMap;
use std::fmt;

use serde_json::Value as Json;

use crate::StageAddress;
use crate::drift::compare;
use crate::input::{Reference, pick, resolve_known};
use crate::outputs::{Externals, Read, is_external};
use crate::resource::{Detail, Diff, Erased, Observed, Owner, Preflight, Providers};
use crate::stack::{Declared, Stack};
use crate::state::{Removal, ResourceState, Status};
use crate::style::{Role, Styles};

/// What happens to a resource in a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Noop,
    Create,
    Update,
    /// Take over a resource found under its name ([`Finding::Adopted`]), then make it match.
    Adopt,
    Replace {
        delete_first: bool,
    },
    /// No longer declared: deleted after every create, update and replace has succeeded.
    Delete,
    /// No longer declared, and retained ([`Stack::retain`]): its row is removed, with its old
    /// copies', and nothing is deleted. Runs with the deletes.
    Forget,
    /// Old copies left by a replace, deleted (or, for copies retained when they were replaced,
    /// forgotten) after every create, update and replace has succeeded.
    Cleanup {
        delete: usize,
        forget: usize,
    },
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Noop => f.write_str("  no change"),
            Self::Create => f.write_str("+ create"),
            Self::Update => f.write_str("~ update"),
            Self::Adopt => f.write_str("~ adopt"),
            Self::Replace { delete_first: false } => f.write_str("± replace"),
            Self::Replace { delete_first: true } => f.write_str("± replace (delete first)"),
            Self::Delete => f.write_str("- delete"),
            Self::Forget => f.write_str("- forget"),
            Self::Cleanup { delete, forget } => {
                let copies =
                    |n: usize| if n == 1 { "1 old copy".into() } else { format!("{n} old copies") };
                match (delete, forget) {
                    (n, 0) => write!(f, "- delete {}", copies(*n)),
                    (0, n) => write!(f, "- forget {}", copies(*n)),
                    (d, n) => write!(f, "- delete {d}, forget {}", copies(*n)),
                }
            }
        }
    }
}

impl Action {
    /// The colour an action is shown in. A no-op only shows when its removal policy changes: an
    /// update. A forget changes state alone.
    pub(crate) fn role(self) -> Role {
        match self {
            Self::Noop
            | Self::Update
            | Self::Adopt
            | Self::Forget
            | Self::Cleanup { delete: 0, .. } => Role::Update,
            Self::Create => Role::Create,
            Self::Replace { .. } => Role::Replace,
            Self::Delete | Self::Cleanup { .. } => Role::Delete,
        }
    }

    /// How destructive an action is, for holding an apply to its plan: no change (or forget,
    /// which deletes nothing); then create or update; then replace; then delete-first replace
    /// (nothing of the resource exists while its new copy is made); then delete.
    pub(crate) fn severity(self) -> u8 {
        match self {
            Self::Noop | Self::Forget | Self::Cleanup { delete: 0, .. } => 0,
            Self::Create | Self::Update | Self::Adopt => 1,
            Self::Replace { delete_first: false } => 2,
            Self::Replace { delete_first: true } => 3,
            Self::Delete | Self::Cleanup { .. } => 4,
        }
    }
}

/// One line of a plan.
#[derive(Clone, Debug, PartialEq)]
pub struct Step {
    pub fqn: String,
    pub resource_type: String,
    pub action: Action,
    /// The status a crashed or failed run left the resource in, if it is resuming from one.
    pub resuming: Option<Status>,
    /// Values its props reference that are only known once an upstream change is applied, if
    /// `action` depended on them. The provider's diff saw them as
    /// [`Input::Ref`](crate::Input::Ref) and chose `action` anyway.
    pub unknown: Vec<Reference>,
    /// Its removal policy changes ([`Stack::retain`](crate::Stack::retain),
    /// [`Stack::protect`](crate::Stack::protect)): from the policy in its state, to this.
    pub removal: Option<(Removal, Removal)>,
    /// A replace forgets the old copy instead of deleting it: the resource is retained, in state
    /// or as declared.
    pub forget_old: bool,
    /// What reading the cloud found, if it changed the step.
    pub finding: Option<Finding>,
    /// What the change does that its action does not say ([`Provider::details`](crate::Provider::details)),
    /// shown under the step.
    pub details: Vec<Detail>,
}

/// What reading the cloud before planning found about a resource.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    /// `--refresh`: nothing is where state says it is. The step creates it again under the same
    /// instance id.
    Missing,
    /// `--refresh`: these attributes differ from state. The step updates it, even when its props
    /// are unchanged.
    Drifted(Vec<String>),
    /// It exists under its name: the step takes it over. Without `--adopt`, only one whose
    /// markers name this stage ([`Owner::Ours`]) is adopted.
    Adopted(Owner),
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("missing"),
            Self::Drifted(paths) => write!(f, "drifted: {}", paths.join(", ")),
            Self::Adopted(Owner::Ours) => write!(f, "{}", Owner::Ours),
            Self::Adopted(owner) => write!(f, "--adopt: {owner}"),
        }
    }
}

/// The action a decision shows as, given what was found.
pub(crate) fn action_of(decision: Decision, finding: Option<&Finding>) -> Action {
    match (finding, decision) {
        (Some(Finding::Adopted(_)), Decision::Create { .. } | Decision::Update) => Action::Adopt,
        (_, decision) => decision.action(),
    }
}

/// How a step names a change of removal policy.
fn removal_change((from, to): (Removal, Removal)) -> &'static str {
    match (from, to) {
        (_, Removal::Protect) => "protect",
        (_, Removal::Retain) => "retain",
        (Removal::Retain, Removal::Destroy) => "unretain",
        (_, Removal::Destroy) => "unprotect",
    }
}

/// What a run will do, made by [`Session::plan`](crate::Session::plan) or
/// [`Session::plan_destroy`](crate::Session::plan_destroy) and carried out by
/// [`Session::apply`](crate::Session::apply).
///
/// The plan is a ceiling for the apply. A step whose props reference values not known yet (see
/// [`Step::unknown`]) is decided again once they are, and may then do less than planned (an
/// update that turns out unchanged), never more: a step that would now need something more
/// destructive is refused, with [`StepResult::ExceedsPlan`](crate::StepResult::ExceedsPlan).
#[derive(Clone, Debug)]
pub struct Plan {
    pub(crate) stage: StageAddress,
    pub(crate) declared: Vec<Declared>,
    pub(crate) outputs: BTreeMap<String, Json>,
    /// What it read from other stages' outputs; the apply uses these values.
    pub(crate) externals: Externals,
    /// The rows the plan was made from; the apply refuses to run if they have changed.
    pub(crate) rows: Vec<ResourceState>,
    pub(crate) steps: Vec<Step>,
    pub(crate) destroy: bool,
    /// Attributes `--refresh` read, by fqn: what the diffs and references used.
    pub(crate) observed: BTreeMap<String, Json>,
    /// How many rows `--refresh` read; `None` without it.
    pub(crate) refreshed: Option<usize>,
    /// The instance id each create's new copy takes, minted when planning so that the probe and
    /// the create name the same copy.
    pub(crate) minted: BTreeMap<String, String>,
    /// What to look for before creating; taken and settled by the session.
    pub(crate) probes: Vec<Probe>,
}

/// A create's look for something already under the resource's name.
#[derive(Clone, Debug)]
pub(crate) struct Probe {
    pub(crate) fqn: String,
    pub(crate) resource_type: String,
    /// Its props. A reference to a resource changing in this run is not resolved yet: a
    /// provider that needs it to find the resource answers [`Observed::Gone`], since what it
    /// would find there does not exist yet.
    pub(crate) props: Json,
    pub(crate) instance_id: String,
    /// The instance id is new (no row), so a name derived from it is new too. Otherwise the probe
    /// is for a create a run left `creating`.
    pub(crate) fresh: bool,
}

/// Fold what the probes found into `plan`: a resource whose markers name this stage is adopted,
/// and anything else under the name is a plan error unless `adopt`. An unmarked resource found by
/// a resumed create may be what the interrupted create made, so the resume takes it.
pub(crate) fn settle_probes(
    providers: &Providers,
    plan: &mut Plan,
    found: Vec<(Probe, Result<Observed<Json>, String>)>,
    adopt: bool,
) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    for (probe, result) in found {
        let owner = match result {
            Err(e) => {
                errors.push(format!("cannot look for {:?} before creating it: {e}", probe.fqn));
                continue;
            }
            Ok(Observed::Gone) => continue,
            Ok(Observed::Found { owner, .. }) => owner,
        };
        let resumes = !probe.fresh && matches!(owner, Owner::Ours | Owner::Unmarked);
        if resumes {
            continue;
        }
        if owner != Owner::Ours && !adopt {
            errors.push(format!(
                "{:?}: a {} already exists under its name and is not this stage's: {owner}; \
                 deploy with --adopt to take it over",
                probe.fqn, probe.resource_type
            ));
            continue;
        }
        let row = plan.rows.iter().find(|r| r.fqn == probe.fqn);
        let view = Preflight::declared(Action::Adopt, &probe.props, row, false);
        if let Some(provider) = providers.get(&probe.resource_type)
            && let Err(e) = provider.preflight(view, None)
        {
            errors.push(format!("{:?}: {e}", probe.fqn));
            continue;
        }
        if let Some(step) = plan.steps.iter_mut().find(|s| s.fqn == probe.fqn) {
            step.action = Action::Adopt;
            step.finding = Some(Finding::Adopted(owner));
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors) }
}

/// Step counts by kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    pub create: usize,
    pub update: usize,
    pub adopt: usize,
    pub replace: usize,
    pub delete: usize,
    pub cleanup: usize,
    pub forget: usize,
    pub unchanged: usize,
}

impl Plan {
    pub fn stage(&self) -> &StageAddress {
        &self.stage
    }

    pub fn steps(&self) -> &[Step] {
        &self.steps
    }

    pub fn is_destroy(&self) -> bool {
        self.destroy
    }

    /// The other stages whose outputs the plan read ([`Stack::reference`]).
    pub fn reads(&self) -> &[Read] {
        &self.externals.reads
    }

    pub fn summary(&self) -> Summary {
        let mut summary = Summary::default();
        for step in &self.steps {
            match step.action {
                Action::Noop => summary.unchanged += 1,
                Action::Create => summary.create += 1,
                Action::Update => summary.update += 1,
                Action::Adopt => summary.adopt += 1,
                Action::Replace { .. } => summary.replace += 1,
                Action::Delete => summary.delete += 1,
                Action::Forget | Action::Cleanup { delete: 0, .. } => summary.forget += 1,
                Action::Cleanup { .. } => summary.cleanup += 1,
            }
        }
        summary
    }

    /// Whether applying this plan would change anything: call a provider, forget a resource, or
    /// change a removal policy.
    pub fn has_changes(&self) -> bool {
        self.steps.iter().any(|s| s.action != Action::Noop || s.removal.is_some())
    }
}

impl Plan {
    /// The plan as text, painted with `styles`. [`Display`](fmt::Display) is the plain render.
    pub fn render(&self, styles: Styles) -> String {
        let mut text = String::new();
        // Writing to a String cannot fail.
        let _ = self.write(&mut text, styles);
        text
    }

    fn write(&self, f: &mut impl fmt::Write, styles: Styles) -> fmt::Result {
        let what = if self.destroy { "Destroy" } else { "Plan" };
        writeln!(f, "{}", styles.paint(Role::Heading, format!("{what} for {}:", self.stage)))?;
        for read in &self.externals.reads {
            let names: Vec<String> = read
                .outputs
                .iter()
                .map(
                    |(name, secret)| {
                        if *secret { format!("{name} (secret)") } else { name.clone() }
                    },
                )
                .collect();
            let line = format!(
                "Reads {} (deployed {}): {}",
                read.stage,
                crate::cli::utc(read.deployed_at_ms),
                names.join(", ")
            );
            writeln!(f, "  {}", styles.paint(Role::Dim, line))?;
        }
        if let Some(read) = self.refreshed {
            let found = |f: &dyn Fn(&Finding) -> bool| {
                self.steps.iter().filter(|s| s.finding.as_ref().is_some_and(f)).count()
            };
            let counts: Vec<String> = [
                (found(&|f| matches!(f, Finding::Drifted(_))), "drifted"),
                (found(&|f| *f == Finding::Missing), "missing"),
                (found(&|f| matches!(f, Finding::Adopted(_))), "taken back"),
            ]
            .iter()
            .filter(|(n, _)| *n > 0)
            .map(|(n, what)| format!("{n} {what}"))
            .collect();
            let counts = if counts.is_empty() { "no drift".to_owned() } else { counts.join(", ") };
            let resources =
                if read == 1 { "1 resource".to_owned() } else { format!("{read} resources") };
            let line = format!("Refreshed {resources}: {counts}.");
            writeln!(f, "  {}", styles.paint(Role::Dim, line))?;
        }
        let width = self.steps.iter().map(|s| s.fqn.len()).max().unwrap_or(0);
        let shown =
            |s: &&Step| s.action != Action::Noop || s.removal.is_some() || !s.details.is_empty();
        for step in self.steps.iter().filter(shown) {
            let action = match (step.action, step.removal) {
                (Action::Noop, Some(change)) => format!("  {}", removal_change(change)),
                (action, _) => action.to_string(),
            };
            let action = styles.paint(step.action.role(), format!("{action:<28}"));
            write!(f, "  {action} {:<width$}  {}", step.fqn, step.resource_type)?;
            if let (action, Some(change)) = (step.action, step.removal)
                && action != Action::Noop
            {
                write!(f, "  (and {})", removal_change(change))?;
            }
            if step.forget_old {
                write!(f, "  (forgets the old copy)")?;
            }
            if let Some(finding) = &step.finding {
                write!(f, "  {}", styles.paint(Role::Warning, format!("({finding})")))?;
            }
            if let Some(status) = step.resuming {
                let note = format!("(resuming: left {status:?})");
                write!(f, "  {}", styles.paint(Role::Warning, note))?;
            }
            if !step.unknown.is_empty() {
                let names: Vec<String> = step.unknown.iter().map(ToString::to_string).collect();
                let note = format!("(known after apply: {})", names.join(", "));
                write!(f, "  {}", styles.paint(Role::Dim, note))?;
            }
            writeln!(f)?;
            for detail in &step.details {
                let role = if detail.destroys { Role::Delete } else { Role::Dim };
                writeln!(f, "      {}", styles.paint(role, &detail.text))?;
            }
        }
        let s = self.summary();
        if !self.has_changes() {
            let note = format!("No changes ({} unchanged).", s.unchanged);
            return writeln!(f, "  {}", styles.paint(Role::Dim, note));
        }
        write!(
            f,
            "{} to create, {} to update, {} to replace, {} to delete",
            s.create, s.update, s.replace, s.delete
        )?;
        if s.adopt > 0 {
            write!(f, ", {} to adopt", s.adopt)?;
        }
        if s.cleanup > 0 {
            write!(f, ", {} with old copies to delete", s.cleanup)?;
        }
        if s.forget > 0 {
            write!(f, ", {} to forget", s.forget)?;
        }
        writeln!(f, ", {} unchanged.", s.unchanged)
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.write(f, Styles::PLAIN)
    }
}

/// What a declared resource needs, given its row and its resolved props.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Noop,
    /// Create; `reuse` keeps the row's instance id (resuming an interrupted create, or recreating
    /// a resource whose delete was interrupted), so the provider can find what was half made.
    Create {
        reuse: bool,
    },
    Update,
    /// Replace; `resume` carries on the row's interrupted replace (same new instance id, same old
    /// copies), otherwise the current copy joins the old copies and a fresh instance is made.
    Replace {
        delete_first: bool,
        resume: bool,
    },
}

impl Decision {
    pub(crate) fn action(self) -> Action {
        match self {
            Self::Noop => Action::Noop,
            Self::Create { .. } => Action::Create,
            Self::Update => Action::Update,
            Self::Replace { delete_first, .. } => Action::Replace { delete_first },
        }
    }
}

/// Decide what a declared resource needs. While planning, `news` may still hold references to
/// values not known yet; the provider's diff sees them as [`Input::Ref`](crate::Input::Ref).
///
/// `finding` is what reading the cloud found, and `observed` the attributes it read: a missing
/// resource is created again under its instance id, and a drifted or adopted one is updated even
/// when its props are unchanged.
pub(crate) fn decide(
    provider: &dyn Erased,
    row: Option<&ResourceState>,
    news: &Json,
    finding: Option<&Finding>,
    observed: Option<&Json>,
) -> Result<Decision, String> {
    let Some(row) = row else {
        return Ok(Decision::Create { reuse: false });
    };
    if row.status == Status::Deleting || finding == Some(&Finding::Missing) {
        return Ok(Decision::Create { reuse: true });
    }
    // A copy whose create or replace was interrupted has no known attributes.
    let attrs = match row.status {
        Status::Creating | Status::Replacing => None,
        _ => observed.or(row.attrs.as_ref()),
    };
    let diff = provider.diff(news, &row.props, attrs)?;
    let decision = match (row.status, diff) {
        (_, Diff::Replace { delete_first }) => Decision::Replace { delete_first, resume: false },
        (Status::Creating, _) => Decision::Create { reuse: true },
        (Status::Updating, _) => Decision::Update,
        (Status::Replacing, _) => {
            Decision::Replace { delete_first: row.delete_first, resume: true }
        }
        (_, Diff::Noop) => Decision::Noop,
        (_, Diff::Update) => Decision::Update,
    };
    Ok(match (finding, decision) {
        (Some(Finding::Drifted(_) | Finding::Adopted(_)), Decision::Noop) => Decision::Update,
        (_, decision) => decision,
    })
}

/// The stored props and attributes a declared resource's details are computed from: none for a
/// create, and no attributes for a copy whose create or replace was interrupted (as [`decide`]).
pub(crate) fn details_basis<'a>(
    row: Option<&'a ResourceState>,
    finding: Option<&Finding>,
    observed: Option<&'a Json>,
) -> (Option<&'a Json>, Option<&'a Json>) {
    match row {
        None => (None, None),
        Some(row) if row.status == Status::Deleting || finding == Some(&Finding::Missing) => {
            (None, None)
        }
        Some(row) if matches!(row.status, Status::Creating | Status::Replacing) => {
            (Some(&row.props), None)
        }
        Some(row) => (Some(&row.props), observed.or(row.attrs.as_ref())),
    }
}

/// The value a recorded reference reads: the attribute in the row's stored attributes (for a row
/// left `updating`, those it was updated from), or `null` without one.
pub(crate) fn recorded_value(rows: &BTreeMap<&str, &ResourceState>, reference: &Reference) -> Json {
    rows.get(reference.fqn.as_str())
        .and_then(|row| row.attrs.as_ref())
        .and_then(|attrs| pick(attrs, &reference.path))
        .cloned()
        .unwrap_or(Json::Null)
}

/// What phase 2 does with a declared row's old copies.
pub(crate) fn cleanup(row: &ResourceState) -> Action {
    let forget = row.old.iter().filter(|g| g.retained).count();
    Action::Cleanup { delete: row.old.len() - forget, forget }
}

fn resuming(status: Status) -> Option<Status> {
    match status {
        Status::Creating | Status::Updating | Status::Replacing | Status::Deleting => Some(status),
        Status::Created | Status::Updated | Status::Replaced => None,
    }
}

/// Plan `stack` (or, with `None`, the destruction of everything in `rows`).
/// What was read from the cloud before planning.
#[derive(Debug, Default)]
pub(crate) struct Observations {
    /// `--refresh`: how many rows were read.
    pub(crate) refreshed: Option<usize>,
    /// What each refreshed row's read returned, by fqn.
    pub(crate) rows: BTreeMap<String, Observed<Json>>,
    /// `--adopt`: take over what is found and is not this stage's.
    pub(crate) adopt: bool,
}

pub(crate) fn plan(
    providers: &Providers,
    stage: &StageAddress,
    stack: Option<&Stack>,
    rows: Vec<ResourceState>,
    externals: Externals,
    observations: Observations,
    new_id: &dyn Fn(&str) -> String,
) -> Result<Plan, Vec<String>> {
    let mut errors: Vec<String> = stack.map(|s| s.errors().to_vec()).unwrap_or_default();
    errors.extend(stack.map(Stack::whole_program_errors).unwrap_or_default());
    errors.extend(
        providers.duplicates().iter().map(|t| format!("two providers are registered for {t}")),
    );
    let declared: Vec<Declared> = stack.map(|s| s.resources().to_vec()).unwrap_or_default();
    let by_fqn: BTreeMap<&str, &ResourceState> = rows.iter().map(|r| (r.fqn.as_str(), r)).collect();
    // What --refresh read replaces what state recorded, for diffs and references alike.
    let observed: BTreeMap<String, Json> = observations
        .rows
        .iter()
        .filter_map(|(fqn, seen)| match seen {
            Observed::Found { attrs, .. } => Some((fqn.clone(), attrs.clone())),
            Observed::Gone => None,
        })
        .collect();

    let mut actions: BTreeMap<&str, Action> = BTreeMap::new();
    let (mut minted, mut probes) = (BTreeMap::new(), Vec::new());
    let mut steps = Vec::new();
    for resource in &declared {
        let row = by_fqn.get(resource.fqn.as_str()).copied();
        let Some(provider) = providers.get(resource.resource_type) else {
            errors.push(format!(
                "no provider is registered for {} (resource {:?})",
                resource.resource_type, resource.fqn
            ));
            continue;
        };
        if let Some(row) = row
            && row.resource_type != resource.resource_type
        {
            errors.push(format!(
                "resource {:?} is a {} in state but is declared as a {}; give it another id, or \
                 remove it in one deploy and add it back in the next",
                resource.fqn, row.resource_type, resource.resource_type
            ));
            continue;
        }
        // References resolve now only to upstreams whose attributes cannot change in this run.
        let known = |reference: &Reference| -> bool {
            // State from before the run is known now.
            if reference.recorded {
                return true;
            }
            // Another stage's outputs were read before planning: a reference that did not
            // resolve is already a plan error.
            if is_external(reference) {
                return externals.values.contains_key(reference);
            }
            let Some(up_row) = by_fqn.get(reference.fqn.as_str()) else {
                return false;
            };
            match actions.get(reference.fqn.as_str()) {
                Some(Action::Noop) => true,
                Some(Action::Update) => providers
                    .get(&up_row.resource_type)
                    .zip(reference.path.first())
                    .is_some_and(|(p, key)| p.stable_attrs().contains(&key.as_str())),
                _ => false,
            }
        };
        let lookup = |reference: &Reference| -> Option<Json> {
            if !known(reference) {
                return None;
            }
            if reference.recorded {
                return Some(recorded_value(&by_fqn, reference));
            }
            if is_external(reference) {
                return externals.get(reference);
            }
            let attrs = match observed.get(&reference.fqn) {
                Some(attrs) => attrs,
                None => by_fqn.get(reference.fqn.as_str())?.attrs.as_ref()?,
            };
            pick(attrs, &reference.path).cloned()
        };
        let (news, unknown) = resolve_known(&resource.props, &lookup);
        // A reference into a settled upstream that still did not resolve names a missing attribute.
        if let Some(reference) = unknown.iter().find(|r| known(r)) {
            errors.push(format!(
                "{:?} references {reference}, which {:?} does not have",
                resource.fqn, reference.fqn
            ));
            continue;
        }
        let finding = match (row, observations.rows.get(&resource.fqn)) {
            (Some(_), Some(Observed::Gone)) => Some(Finding::Missing),
            (Some(row), Some(Observed::Found { attrs, owner: Owner::Ours })) => {
                let stored = row.attrs.clone().unwrap_or(Json::Null);
                let (changes, _) = compare(&stored, attrs, provider.unobserved());
                (!changes.is_empty())
                    .then(|| Finding::Drifted(changes.into_iter().map(|c| c.path).collect()))
            }
            (Some(_), Some(Observed::Found { owner, .. })) if observations.adopt => {
                Some(Finding::Adopted(owner.clone()))
            }
            (Some(_), Some(Observed::Found { owner, .. })) => {
                errors.push(format!(
                    "{:?} is no longer this stage's: {owner}; deploy with --adopt to take it back",
                    resource.fqn
                ));
                continue;
            }
            _ => None,
        };
        // Without a row (or with one being deleted, or gone from the cloud) the action is a
        // create whatever the props are, so nothing unknown can change it.
        let unknown = match row {
            Some(row) if row.status != Status::Deleting && finding != Some(Finding::Missing) => {
                unknown
            }
            _ => Vec::new(),
        };
        let decided = decide(provider, row, &news, finding.as_ref(), observed.get(&resource.fqn));
        let decision = match decided {
            Ok(decision) => decision,
            Err(e) => {
                errors.push(format!("{:?}: {e}", resource.fqn));
                continue;
            }
        };
        let action = action_of(decision, finding.as_ref());
        let view = Preflight::declared(action, &news, row, false);
        let basis = details_basis(row, finding.as_ref(), observed.get(&resource.fqn));
        let details = match provider.preflight(view, Some(basis)) {
            Ok(details) => details,
            Err(e) => {
                errors.push(format!("{:?}: {e}", resource.fqn));
                continue;
            }
        };
        // A create looks first for what is already under the resource's name. Names never come
        // from references, so props with one not known yet are probed too.
        let probe = |instance_id: &str, fresh| Probe {
            fqn: resource.fqn.clone(),
            resource_type: resource.resource_type.to_owned(),
            props: news.clone(),
            instance_id: instance_id.to_owned(),
            fresh,
        };
        match (decision, row) {
            (Decision::Create { reuse: false }, _) => {
                let instance_id = new_id(&resource.fqn);
                probes.push(probe(&instance_id, true));
                minted.insert(resource.fqn.clone(), instance_id);
            }
            (Decision::Create { reuse: true }, Some(row)) if row.status == Status::Creating => {
                probes.push(probe(&row.instance_id, false));
            }
            _ => {}
        }
        // A policy in state holds for this run, whatever the program now declares.
        let has =
            |removal| row.is_some_and(|r| r.removal == removal) || resource.removal == removal;
        if matches!(action, Action::Replace { .. }) && has(Removal::Protect) {
            errors.push(format!(
                "{:?} is protected, and its change needs a replace, which deletes its current \
                 copy; unprotect it first (deploy without `protect`, or run `unprotect`)",
                resource.fqn
            ));
            continue;
        }
        let destroys: Vec<&str> =
            details.iter().filter(|d| d.destroys).map(|d| d.text.as_str()).collect();
        if !destroys.is_empty() && has(Removal::Protect) {
            errors.push(format!(
                "{:?} is protected, and its change deletes data ({}); unprotect it first (deploy \
                 without `protect`, or run `unprotect`)",
                resource.fqn,
                destroys.join("; ")
            ));
            continue;
        }
        if action == (Action::Replace { delete_first: true }) && has(Removal::Retain) {
            errors.push(format!(
                "{:?} is retained, and its change needs a delete-first replace, which deletes its \
                 only copy; deploy it without `retain` first, or give it another id",
                resource.fqn
            ));
            continue;
        }
        actions.insert(&resource.fqn, action);
        steps.push(Step {
            fqn: resource.fqn.clone(),
            resource_type: resource.resource_type.to_owned(),
            action,
            resuming: row.and_then(|r| resuming(r.status)),
            unknown,
            removal: row
                .filter(|r| r.removal != resource.removal)
                .map(|r| (r.removal, resource.removal)),
            forget_old: matches!(action, Action::Replace { .. }) && has(Removal::Retain),
            finding,
            details,
        });
    }

    for row in &rows {
        let is_declared = declared.iter().any(|d| d.fqn == row.fqn);
        if is_declared && row.old.is_empty() {
            continue;
        }
        let Some(provider) = providers.get(&row.resource_type) else {
            errors.push(format!(
                "no provider is registered for {} (resource {:?} in state); it is needed to \
                 delete it",
                row.resource_type, row.fqn
            ));
            continue;
        };
        if !is_declared && row.removal == Removal::Protect {
            let why = if stack.is_some() { "is no longer declared" } else { "would be destroyed" };
            errors.push(format!(
                "{:?} is protected, and {why}; to delete it, unprotect it first (deploy it \
                 without `protect`, or run `unprotect`)",
                row.fqn
            ));
            continue;
        }
        let (action, resuming) = if is_declared {
            (cleanup(row), None)
        } else if row.removal == Removal::Retain {
            (Action::Forget, None)
        } else {
            (Action::Delete, resuming(row.status))
        };
        if let Err(e) = provider.preflight(Preflight::removal(action, row, false), None) {
            errors.push(format!("{:?}: {e}", row.fqn));
            continue;
        }
        steps.push(Step {
            fqn: row.fqn.clone(),
            resource_type: row.resource_type.clone(),
            action,
            resuming,
            unknown: Vec::new(),
            removal: None,
            forget_old: false,
            finding: None,
            details: Vec::new(),
        });
    }

    if !errors.is_empty() {
        return Err(errors);
    }
    Ok(Plan {
        stage: stage.clone(),
        declared,
        outputs: stack.map(|s| s.outputs().clone()).unwrap_or_default(),
        externals,
        rows,
        steps,
        destroy: stack.is_none(),
        observed,
        refreshed: observations.refreshed,
        minted,
        probes,
    })
}
