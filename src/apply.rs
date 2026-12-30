//! Applying a plan: write ahead, call the provider, record the result.
//!
//! Phase 1 creates, updates and replaces declared resources, each as soon as everything it
//! references is done (up to the engine's concurrency). Phase 2 runs only if phase 1 fully
//! succeeded: it deletes resources that are no longer declared and the old copies replaces left
//! behind, each after everything that referenced it. Any store failure stops the run at once,
//! dropping provider calls in flight, which is exactly what a crash does; the rows written ahead
//! of each call let the next run pick up where this one stopped.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use futures_util::StreamExt;
use futures_util::future::LocalBoxFuture;
use futures_util::stream::FuturesUnordered;
use serde_json::Value as Json;

use crate::StageAddress;
use crate::input::{pick, resolve};
use crate::plan::{
    Action, Decision, Finding, Plan, action_of, decide, details_basis, recorded_value,
};
use crate::resource::{Adopt, Cx, Erased, Preflight, ProviderError, Providers};
use crate::stack::Declared;
use crate::state::{
    Applied, Codec, Generation, Removal, ResourceState, STATE_FORMAT, StateStore, Status,
    StoreError,
};
use crate::style::{Role, Styles};

/// How one step of a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StepResult {
    Done,
    /// The provider (or resolving the props) failed; the message says why.
    Failed(String),
    /// Not attempted: a resource it depends on (or that depends on it, for deletes) did not
    /// succeed.
    Blocked {
        by: String,
    },
    /// Not attempted: deletes and cleanups only run when every other step succeeded.
    Deferred,
    /// Not attempted: once the values its plan could not know were known, it needed `needs`,
    /// which is more destructive than the plan's action, or its change deletes data the plan did
    /// not show (`destroys`, the [details](crate::Detail) that say so). Nothing was changed; plan
    /// again to see (and approve) it.
    ExceedsPlan {
        needs: Action,
        destroys: Vec<String>,
    },
}

/// One resource's part in a run.
#[derive(Clone, Debug, PartialEq)]
pub struct StepReport {
    pub fqn: String,
    /// What was done or attempted; for a step that was not attempted, what the plan said.
    pub action: Action,
    pub result: StepResult,
}

/// What a run did.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub steps: Vec<StepReport>,
    /// The stack's outputs that could be resolved.
    pub outputs: BTreeMap<String, Json>,
}

impl Report {
    pub fn succeeded(&self) -> bool {
        self.steps.iter().all(|s| s.result == StepResult::Done)
    }

    /// Steps that did something or did not succeed (everything but resources left unchanged).
    pub fn changes(&self) -> impl Iterator<Item = &StepReport> {
        self.steps.iter().filter(|s| s.action != Action::Noop || s.result != StepResult::Done)
    }

    /// What each step did, and a count of the results, painted with `styles`. The outputs are not
    /// included.
    pub fn render(&self, styles: Styles) -> String {
        let width = self.steps.iter().map(|s| s.fqn.len()).max().unwrap_or(0);
        let mut text = String::new();
        for step in self.changes() {
            let (role, result) = match &step.result {
                StepResult::Done => (Role::Success, "done".to_owned()),
                StepResult::Failed(e) => (Role::Error, format!("FAILED: {e}")),
                StepResult::Blocked { by } => (Role::Warning, format!("blocked by {by}")),
                StepResult::Deferred => {
                    (Role::Warning, "deferred (an earlier step failed)".to_owned())
                }
                StepResult::ExceedsPlan { needs, destroys } if destroys.is_empty() => (
                    Role::Error,
                    format!(
                        "NOT DONE: it would {}, which the plan did not show; plan again to review it",
                        needs.to_string().trim_start_matches(|c: char| !c.is_alphabetic())
                    ),
                ),
                StepResult::ExceedsPlan { destroys, .. } => (
                    Role::Error,
                    format!(
                        "NOT DONE: it would delete data ({}), which the plan did not show; plan \
                         again to review it",
                        destroys.join("; ")
                    ),
                ),
            };
            let action =
                styles.paint(step.action.role(), format!("{:<28}", step.action.to_string()));
            text.push_str(&format!(
                "  {action} {:<width$}  {}\n",
                step.fqn,
                styles.paint(role, result)
            ));
        }
        let count =
            |f: &dyn Fn(&StepResult) -> bool| self.changes().filter(|s| f(&s.result)).count();
        text.push_str(&format!(
            "{} done, {} failed, {} blocked, {} deferred",
            count(&|r| *r == StepResult::Done),
            count(&|r| matches!(r, StepResult::Failed(_))),
            count(&|r| matches!(r, StepResult::Blocked { .. })),
            count(&|r| *r == StepResult::Deferred),
        ));
        let replan = count(&|r| matches!(r, StepResult::ExceedsPlan { .. }));
        if replan > 0 {
            text.push_str(&format!(", {replan} need a new plan"));
        }
        text.push_str(".\n");
        text
    }
}

/// How a node of the dependency graph ended.
#[derive(Clone, Debug)]
enum Finished {
    Done(Action),
    Failed(Action, String),
    Blocked(String),
    Exceeded { planned: Action, needs: Action, destroys: Vec<String> },
}

impl Finished {
    fn ok(&self) -> bool {
        matches!(self, Self::Done(_))
    }
}

async fn tagged<T>(node: String, future: LocalBoxFuture<'_, T>) -> (String, T) {
    (node, future.await)
}

/// Runs `work` for every node once all its `deps` are done, at most `concurrency` at a time.
/// A node whose dependency did not succeed is blocked, not run. Store errors abort everything.
async fn run_graph<'a>(
    nodes: Vec<String>,
    deps: &BTreeMap<String, Vec<String>>,
    concurrency: usize,
    work: &'a dyn Fn(String) -> LocalBoxFuture<'a, Result<Finished, StoreError>>,
) -> Result<BTreeMap<String, Finished>, StoreError> {
    let mut results: BTreeMap<String, Finished> = BTreeMap::new();
    let mut waiting = nodes;
    let mut running = FuturesUnordered::new();
    loop {
        let mut progressed = true;
        while progressed {
            progressed = false;
            let mut still = Vec::new();
            for node in std::mem::take(&mut waiting) {
                let node_deps = deps.get(&node).map(Vec::as_slice).unwrap_or_default();
                if let Some(bad) =
                    node_deps.iter().find(|d| results.get(*d).is_some_and(|r| !r.ok()))
                {
                    results.insert(node, Finished::Blocked(bad.clone()));
                    progressed = true;
                } else if running.len() < concurrency
                    && node_deps.iter().all(|d| results.get(d).is_some_and(Finished::ok))
                {
                    running.push(tagged(node.clone(), work(node)));
                } else {
                    still.push(node);
                }
            }
            waiting = still;
        }
        match running.next().await {
            Some((node, finished)) => {
                results.insert(node, finished?);
            }
            None if waiting.is_empty() => return Ok(results),
            // Nothing runs and nothing can start: a dependency cycle among old rows. Break it
            // by running one node anyway; a wrong order fails at the provider and is retried.
            None => {
                let node = waiting.remove(0);
                running.push(tagged(node.clone(), work(node)));
            }
        }
    }
}

struct Run<'a, S> {
    store: &'a S,
    codec: &'a Codec,
    providers: &'a Providers,
    stage: &'a StageAddress,
    new_id: &'a dyn Fn(&str) -> String,
    declared: BTreeMap<&'a str, &'a Declared>,
    /// What the plan read from other stages' outputs.
    externals: &'a crate::outputs::Externals,
    /// What the plan said for each declared resource: the most the apply may do to it.
    planned: BTreeMap<&'a str, Action>,
    /// The destroying details the plan showed, by declared resource: the only data its apply
    /// may delete.
    destroys: BTreeMap<&'a str, BTreeSet<&'a str>>,
    /// The rows the plan was made from, which recorded references read.
    recorded: BTreeMap<&'a str, &'a ResourceState>,
    /// What reading the cloud found, by declared resource.
    findings: BTreeMap<&'a str, &'a Finding>,
    /// Attributes `--refresh` read, by fqn.
    observed: &'a BTreeMap<String, Json>,
    /// The instance ids the plan minted for its creates.
    minted: &'a BTreeMap<String, String>,
    rows: RefCell<BTreeMap<String, ResourceState>>,
    /// Attributes of resources phase 1 has finished with, for resolving references.
    attrs: RefCell<BTreeMap<String, Json>>,
}

impl<S: StateStore> Run<'_, S> {
    /// The context of a call about `fqn`'s copy `instance_id`: whether the id is `fresh`, and
    /// how far the call may take over what it finds under the resource's name.
    fn cx(&self, fqn: &str, instance_id: &str, fresh: bool, adopt: Adopt) -> Cx {
        Cx {
            stack: self.stage.stack_name().to_owned(),
            stage: self.stage.stage().to_owned(),
            fqn: fqn.to_owned(),
            instance_id: instance_id.to_owned(),
            fresh,
            adopt,
        }
    }

    async fn put(&self, row: &ResourceState) -> Result<(), StoreError> {
        self.store.put(self.stage, &row.fqn, &self.codec.encode(row)?).await?;
        self.rows.borrow_mut().insert(row.fqn.clone(), row.clone());
        Ok(())
    }

    async fn remove(&self, fqn: &str) -> Result<(), StoreError> {
        self.store.delete(self.stage, fqn).await?;
        self.rows.borrow_mut().remove(fqn);
        Ok(())
    }

    /// What phase 2 does with `row`: delete or forget it if it is no longer declared, or clean
    /// up its old copies.
    fn phase_two(&self, row: &ResourceState) -> Action {
        if self.declared.contains_key(row.fqn.as_str()) {
            crate::plan::cleanup(row)
        } else if row.removal == Removal::Retain {
            Action::Forget
        } else {
            Action::Delete
        }
    }

    fn provider(&self, resource_type: &str) -> Result<&dyn Erased, String> {
        self.providers
            .get(resource_type)
            .ok_or_else(|| format!("no provider is registered for {resource_type}"))
    }

    /// Delete `row`'s old copies, oldest first, recording each as it goes. A copy retained when
    /// it was replaced, or every copy with `forget_all`, is forgotten: its record goes, and no
    /// provider is called. Removing the last copy of a `replaced` row settles it to `created` in
    /// the same write: two writes would leave a window where a crash strands the row as
    /// `replaced` with nothing left to clean.
    async fn delete_old(
        &self,
        provider: &dyn Erased,
        row: &mut ResourceState,
        forget_all: bool,
    ) -> Result<Result<(), String>, StoreError> {
        while let Some(old) = row.old.first().cloned() {
            let cx = self.cx(&row.fqn, &old.instance_id, false, Adopt::No);
            if !(old.retained || forget_all)
                && let Err(e) = provider.delete(&cx, &old.props, old.attrs.as_ref()).await
            {
                return Ok(Err(format!("deleting old copy {} failed: {e}", old.instance_id)));
            }
            row.old.remove(0);
            if row.old.is_empty() && row.status == Status::Replaced {
                row.status = Status::Created;
            }
            self.put(row).await?;
        }
        Ok(Ok(()))
    }

    /// Phase 1: bring one declared resource to its declared props.
    async fn converge(&self, fqn: &str) -> Result<Finished, StoreError> {
        let Some(resource) = self.declared.get(fqn).copied() else {
            return Ok(Finished::Failed(Action::Noop, "not declared".into()));
        };
        let provider = match self.provider(resource.resource_type) {
            Ok(provider) => provider,
            Err(e) => return Ok(Finished::Failed(Action::Noop, e)),
        };
        let news = {
            let attrs = self.attrs.borrow();
            let lookup = |r: &crate::Reference| match self.externals.values.get(r) {
                Some(value) => Some(value.clone()),
                None if r.recorded => Some(recorded_value(&self.recorded, r)),
                None => pick(attrs.get(&r.fqn)?, &r.path).cloned(),
            };
            resolve(&resource.props, &lookup)
        };
        let planned = self.planned.get(fqn).copied().unwrap_or(Action::Noop);
        let news = match news {
            Ok(news) => news,
            Err(reference) => {
                return Ok(Finished::Failed(
                    planned,
                    format!(
                        "cannot resolve {reference}: {:?} has no such attribute",
                        reference.fqn
                    ),
                ));
            }
        };
        let row = self.rows.borrow().get(fqn).cloned();
        let finding = self.findings.get(fqn).copied();
        let decision = match decide(provider, row.as_ref(), &news, finding, self.observed.get(fqn))
        {
            Ok(decision) => decision,
            Err(e) => return Ok(Finished::Failed(planned, e)),
        };
        let action = action_of(decision, finding);
        // A planned adoption takes over whatever it finds; a resumed create may take over the
        // unmarked resource the interrupted attempt may have made.
        let adopting = if planned == Action::Adopt { Adopt::Any } else { Adopt::No };
        // The plan is a ceiling: with every value now known, doing less than planned is fine,
        // doing more is not. Refuse before writing anything.
        if action.severity() > planned.severity() {
            return Ok(Finished::Exceeded { planned, needs: action, destroys: Vec::new() });
        }
        // So is the data its change deletes.
        let view = Preflight::declared(action, &news, row.as_ref(), true);
        let basis = details_basis(row.as_ref(), finding, self.observed.get(fqn));
        let details = match provider.preflight(view, Some(basis)) {
            Ok(details) => details,
            Err(e) => return Ok(Finished::Failed(planned, e)),
        };
        let allowed = self.destroys.get(fqn);
        let unplanned: Vec<String> = details
            .into_iter()
            .filter(|d| d.destroys && !allowed.is_some_and(|a| a.contains(d.text.as_str())))
            .map(|d| d.text)
            .collect();
        if !unplanned.is_empty() {
            return Ok(Finished::Exceeded { planned, needs: action, destroys: unplanned });
        }
        let failed = |e: String| Ok(Finished::Failed(action, e));
        let refused = |e: ProviderError, fresh| Ok(Finished::Failed(action, failure(e, fresh)));
        let template = |status, instance_id: String, old| ResourceState {
            format: STATE_FORMAT,
            fqn: fqn.to_owned(),
            resource_type: resource.resource_type.to_owned(),
            instance_id,
            status,
            props: news.clone(),
            attrs: None,
            upstream: resource.upstream.clone(),
            prior: None,
            old,
            delete_first: false,
            removal: resource.removal,
        };

        let row = match (decision, row) {
            (Decision::Noop, Some(mut row)) => {
                if row.removal != resource.removal {
                    row.removal = resource.removal;
                    self.put(&row).await?;
                }
                row
            }
            (Decision::Create { reuse }, row) => {
                let (instance_id, fresh, adopt) = match (&row, reuse) {
                    (Some(row), true) => {
                        let resuming = matches!(row.status, Status::Creating | Status::Deleting);
                        let adopt = if resuming { Adopt::Unmarked } else { Adopt::No };
                        (row.instance_id.clone(), false, adopt.max(adopting))
                    }
                    _ => {
                        let minted = self.minted.get(fqn).cloned();
                        (minted.unwrap_or_else(|| (self.new_id)(fqn)), true, adopting)
                    }
                };
                let old = row.map(|r| r.old).unwrap_or_default();
                let mut next = template(Status::Creating, instance_id, old);
                self.put(&next).await?;
                let cx = self.cx(fqn, &next.instance_id, fresh, adopt);
                match provider.reconcile(&cx, &news, None).await {
                    Ok(attrs) => next.attrs = Some(attrs),
                    Err(e) => return refused(e, cx.fresh()),
                }
                next.status = Status::Created;
                self.put(&next).await?;
                next
            }
            (Decision::Update, Some(row)) => {
                let prior = match (row.status, &row.prior, &row.attrs) {
                    (Status::Updating, Some(prior), _) => prior.clone(),
                    (_, _, Some(attrs)) => {
                        Applied { props: row.props.clone(), attrs: attrs.clone() }
                    }
                    _ => return failed("its state has no attributes to update from".into()),
                };
                let mut next = template(Status::Updating, row.instance_id.clone(), row.old);
                next.attrs = Some(prior.attrs.clone());
                next.prior = Some(prior);
                self.put(&next).await?;
                let cx = self.cx(fqn, &next.instance_id, false, adopting);
                let prior = next.prior.take();
                let applied = prior.as_ref().map(|p| (&p.props, &p.attrs));
                match provider.reconcile(&cx, &news, applied).await {
                    Ok(attrs) => next.attrs = Some(attrs),
                    Err(e) => return refused(e, cx.fresh()),
                }
                next.status = Status::Updated;
                self.put(&next).await?;
                next
            }
            (Decision::Replace { delete_first, resume }, Some(row)) => {
                let (instance_id, old) = if resume {
                    (row.instance_id.clone(), row.old.clone())
                } else {
                    let mut old = row.old.clone();
                    old.push(Generation {
                        instance_id: row.instance_id.clone(),
                        props: row.props.clone(),
                        attrs: match row.status {
                            Status::Creating | Status::Replacing => None,
                            _ => row.attrs.clone(),
                        },
                        upstream: row.upstream.clone(),
                        // Retained in state or as declared: the plan said it is forgotten.
                        retained: row.removal == Removal::Retain
                            || resource.removal == Removal::Retain,
                    });
                    ((self.new_id)(fqn), old)
                };
                let mut next = template(Status::Replacing, instance_id, old);
                next.delete_first = delete_first;
                self.put(&next).await?;
                if delete_first && let Err(e) = self.delete_old(provider, &mut next, false).await? {
                    return failed(e);
                }
                // A resumed replace may already have made its new copy.
                let adopt = if resume { Adopt::Unmarked } else { Adopt::No };
                let cx = self.cx(fqn, &next.instance_id, !resume, adopt);
                match provider.reconcile(&cx, &news, None).await {
                    Ok(attrs) => next.attrs = Some(attrs),
                    Err(e) => return refused(e, cx.fresh()),
                }
                next.delete_first = false;
                next.status = if next.old.is_empty() { Status::Created } else { Status::Replaced };
                self.put(&next).await?;
                next
            }
            (_, None) => return failed("its state row is missing".into()),
        };
        match row.attrs {
            Some(attrs) => {
                self.attrs.borrow_mut().insert(fqn.to_owned(), attrs);
                Ok(Finished::Done(action))
            }
            None => failed("its state has no attributes".into()),
        }
    }

    /// Phase 2: delete (or forget) a row that is no longer declared, or its old copies.
    async fn collect(&self, fqn: &str) -> Result<Finished, StoreError> {
        let Some(mut row) = self.rows.borrow().get(fqn).cloned() else {
            return Ok(Finished::Done(Action::Delete));
        };
        let action = self.phase_two(&row);
        let provider = match self.provider(&row.resource_type) {
            Ok(provider) => provider,
            Err(e) => return Ok(Finished::Failed(action, e)),
        };
        if let Err(e) = provider.preflight(Preflight::removal(action, &row, true), None) {
            return Ok(Finished::Failed(action, e));
        }
        if action == Action::Forget {
            // Each write leaves a row that forgets the same way, so a crash anywhere converges.
            if let Err(e) = self.delete_old(provider, &mut row, true).await? {
                return Ok(Finished::Failed(action, e));
            }
            self.remove(fqn).await?;
            return Ok(Finished::Done(action));
        }
        let orphan = action == Action::Delete;
        if orphan && row.status != Status::Deleting {
            row.status = Status::Deleting;
            self.put(&row).await?;
        }
        if let Err(e) = self.delete_old(provider, &mut row, false).await? {
            return Ok(Finished::Failed(action, e));
        }
        if orphan {
            let cx = self.cx(fqn, &row.instance_id, false, Adopt::No);
            if let Err(e) = provider.delete(&cx, &row.props, row.attrs.as_ref()).await {
                return Ok(Finished::Failed(action, e));
            }
            self.remove(fqn).await?;
        }
        Ok(Finished::Done(action))
    }
}

/// A provider's error as the step's failure. A resource found under the name that is not this
/// stage's says how to take it over: one found by a new copy appeared after the plan looked.
fn failure(e: ProviderError, fresh: bool) -> String {
    match e.owner() {
        Some(_) if fresh => format!(
            "{e}; it appeared after the plan: plan again, and deploy with --adopt to take it over"
        ),
        Some(_) => format!("{e}; deploy with --refresh --adopt to take it back"),
        None => e.to_string(),
    }
}

pub(crate) async fn apply<S: StateStore>(
    (store, codec): (&S, &Codec),
    providers: &Providers,
    new_id: &dyn Fn(&str) -> String,
    concurrency: usize,
    plan: &Plan,
) -> Result<Report, StoreError> {
    let run = Run {
        store,
        codec,
        providers,
        stage: &plan.stage,
        new_id,
        declared: plan.declared.iter().map(|d| (d.fqn.as_str(), d)).collect(),
        externals: &plan.externals,
        planned: plan
            .steps
            .iter()
            .filter(|s| {
                !matches!(s.action, Action::Delete | Action::Forget | Action::Cleanup { .. })
            })
            .map(|s| (s.fqn.as_str(), s.action))
            .collect(),
        destroys: plan
            .steps
            .iter()
            .filter(|s| !s.details.is_empty())
            .map(|s| {
                let texts = s.details.iter().filter(|d| d.destroys).map(|d| d.text.as_str());
                (s.fqn.as_str(), texts.collect())
            })
            .collect(),
        recorded: plan.rows.iter().map(|r| (r.fqn.as_str(), r)).collect(),
        findings: plan
            .steps
            .iter()
            .filter_map(|s| s.finding.as_ref().map(|f| (s.fqn.as_str(), f)))
            .collect(),
        observed: &plan.observed,
        minted: &plan.minted,
        rows: RefCell::new(plan.rows.iter().map(|r| (r.fqn.clone(), r.clone())).collect()),
        attrs: RefCell::new(BTreeMap::new()),
    };
    let concurrency = concurrency.max(1);

    // Phase 1, in declaration order (which is a topological order).
    let nodes: Vec<String> = plan.declared.iter().map(|d| d.fqn.clone()).collect();
    let deps: BTreeMap<String, Vec<String>> =
        plan.declared.iter().map(|d| (d.fqn.clone(), d.upstream.clone())).collect();
    let run = &run;
    let converge = |fqn: String| -> LocalBoxFuture<'_, Result<Finished, StoreError>> {
        Box::pin(async move { run.converge(&fqn).await })
    };
    let converged = run_graph(nodes.clone(), &deps, concurrency, &converge).await?;
    let phase_one_ok = converged.values().all(Finished::ok);

    // Phase 2: rows to delete, and declared rows with old copies.
    let candidates: Vec<String> = run
        .rows
        .borrow()
        .values()
        .filter(|r| !run.declared.contains_key(r.fqn.as_str()) || !r.old.is_empty())
        .map(|r| r.fqn.clone())
        .collect();
    let collected = if phase_one_ok {
        // A row is deleted after the rows (also being deleted) that reference it.
        let set: BTreeSet<&String> = candidates.iter().collect();
        let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for row in run.rows.borrow().values().filter(|r| set.contains(&r.fqn)) {
            for upstream in row.all_upstream().filter(|u| set.contains(u) && **u != row.fqn) {
                deps.entry(upstream.clone()).or_default().push(row.fqn.clone());
            }
        }
        let collect = |fqn: String| -> LocalBoxFuture<'_, Result<Finished, StoreError>> {
            Box::pin(async move { run.collect(&fqn).await })
        };
        run_graph(candidates.clone(), &deps, concurrency, &collect).await?
    } else {
        BTreeMap::new()
    };

    let mut steps = Vec::new();
    for fqn in &nodes {
        let planned = run.planned.get(fqn.as_str()).copied().unwrap_or(Action::Noop);
        if let Some(finished) = converged.get(fqn) {
            steps.push(report(fqn, finished, planned));
        }
    }
    for fqn in &candidates {
        let planned = run.rows.borrow().get(fqn).map_or(Action::Delete, |r| run.phase_two(r));
        steps.push(match collected.get(fqn) {
            Some(finished) => report(fqn, finished, planned),
            None => StepReport { fqn: fqn.clone(), action: planned, result: StepResult::Deferred },
        });
    }

    let attrs = run.attrs.borrow();
    let lookup = |r: &crate::Reference| match plan.externals.values.get(r) {
        Some(value) => Some(value.clone()),
        None => pick(attrs.get(&r.fqn)?, &r.path).cloned(),
    };
    let outputs = plan
        .outputs
        .iter()
        .filter_map(|(name, value)| Some((name.clone(), resolve(value, &lookup).ok()?)))
        .collect();
    Ok(Report { steps, outputs })
}

/// The report line for a finished node; `planned` stands in for the action of a blocked one.
fn report(fqn: &str, finished: &Finished, planned: Action) -> StepReport {
    let (action, result) = match finished {
        Finished::Done(action) => (*action, StepResult::Done),
        Finished::Failed(action, e) => (*action, StepResult::Failed(e.clone())),
        Finished::Blocked(by) => (planned, StepResult::Blocked { by: by.clone() }),
        Finished::Exceeded { planned, needs, destroys } => {
            (*planned, StepResult::ExceedsPlan { needs: *needs, destroys: destroys.clone() })
        }
    };
    StepReport { fqn: fqn.to_owned(), action, result }
}
