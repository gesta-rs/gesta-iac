//! Recorded references (a resource read as state held it before the run), names for resources
//! declared later, and the details a provider shows under a plan's step.

mod support;

use std::cell::RefCell;
use std::rc::Rc;

use gesta_iac::{
    Action, Cx, Detail, Engine, Error, Handle, Input, Observed, Owner, Plan, Prior, Provider,
    ProviderError, Report, Resource, Stack, StateStore, StepResult,
};
use pollster::FutureExt as _;
use serde::{Deserialize, Serialize};
use support::{Bucket, World};

/// A pen pal. It writes down what its partner was called before this run, and keeps items:
/// dropping an item it holds needs `discard`, which deletes the item's contents for good.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Pal {
    name: String,
    #[serde(default = "nobody")]
    partner: Input<Option<String>>,
    /// An ordinary reference, to apply it after another resource.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    after: Option<Input<String>>,
    #[serde(default)]
    items: Vec<String>,
    #[serde(default = "nothing")]
    discard: Input<Vec<String>>,
    /// Shown under its step whatever changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

fn nobody() -> Input<Option<String>> {
    Input::Value(None)
}

fn nothing() -> Input<Vec<String>> {
    Input::Value(Vec::new())
}

impl Pal {
    fn new(name: &str) -> Self {
        Self {
            name: name.into(),
            partner: nobody(),
            after: None,
            items: Vec::new(),
            discard: nothing(),
            note: None,
        }
    }

    fn partner(mut self, partner: &Handle<Pal>) -> Self {
        self.partner = partner.recorded("name");
        self
    }

    fn after(mut self, upstream: Input<String>) -> Self {
        self.after = Some(upstream);
        self
    }

    fn items(mut self, items: &[&str]) -> Self {
        self.items = items.iter().map(|s| (*s).to_owned()).collect();
        self
    }

    fn discard(mut self, discard: impl Into<Input<Vec<String>>>) -> Self {
        self.discard = discard.into();
        self
    }

    fn note(mut self, note: &str) -> Self {
        self.note = Some(note.into());
        self
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct PalAttrs {
    name: String,
    partner: Option<String>,
    after: Option<String>,
    items: Vec<String>,
}

impl Resource for Pal {
    const TYPE: &'static str = "Test.Pal";
    type Attrs = PalAttrs;
}

/// What each reconcile was given, in order: `"{fqn}: partner {partner:?}"`.
#[derive(Clone, Default)]
struct Pals(Rc<RefCell<Vec<String>>>);

fn item_line(item: &str) -> String {
    format!("item {item}: discard, with its contents")
}

impl Provider<Pal> for Pals {
    async fn read(
        &self,
        _cx: &Cx,
        _props: &Pal,
        attrs: Option<&PalAttrs>,
    ) -> Result<Observed<PalAttrs>, ProviderError> {
        Ok(match attrs {
            Some(attrs) => Observed::Found { attrs: attrs.clone(), owner: Owner::Ours },
            None => Observed::Gone,
        })
    }

    /// Dropping a recorded item without discarding it. Only the recorded attrs say what it holds.
    fn refuse(&self, news: &Pal, _olds: &Pal, attrs: Option<&PalAttrs>) -> Option<String> {
        let discard = news.discard.get().ok()?;
        let dropped = attrs?
            .items
            .iter()
            .find(|item| !news.items.contains(item) && !discard.contains(item))?;
        Some(format!("dropping item {dropped} needs discard"))
    }

    fn details(&self, news: &Pal, _olds: Option<&Pal>, attrs: Option<&PalAttrs>) -> Vec<Detail> {
        let mut details = Vec::new();
        if let Some(note) = &news.note {
            details.push(Detail::new(format!("note: {note}")));
        }
        if let (Ok(discard), Some(attrs)) = (news.discard.get(), attrs) {
            for item in discard.iter().filter(|item| attrs.items.contains(item)) {
                details.push(Detail::destroying(item_line(item)));
            }
        }
        details
    }

    async fn reconcile(
        &self,
        cx: &Cx,
        news: &Pal,
        _prior: Option<Prior<'_, Pal>>,
    ) -> Result<PalAttrs, ProviderError> {
        let partner = news.partner.get()?.clone();
        self.0.borrow_mut().push(format!("{}: partner {partner:?}", cx.fqn()));
        let after = match &news.after {
            Some(after) => Some(after.get()?.clone()),
            None => None,
        };
        Ok(PalAttrs { name: news.name.clone(), partner, after, items: news.items.clone() })
    }

    async fn delete(
        &self,
        _cx: &Cx,
        _props: &Pal,
        _attrs: Option<&PalAttrs>,
    ) -> Result<(), ProviderError> {
        Ok(())
    }
}

fn engine<'a, S: StateStore>(world: &'a World<S>, pals: &Pals) -> Engine<&'a S> {
    Engine::new(&world.store, world.providers().with::<Pal>(pals.clone()))
}

fn plan<S: StateStore>(engine: &Engine<S>, program: &dyn Fn(&mut Stack)) -> Result<Plan, Error> {
    async {
        let session = engine.open(&support::stage()).await?;
        let mut stack = session.stack().await;
        program(&mut stack);
        session.plan(&stack).await
    }
    .block_on()
}

fn run<S: StateStore>(
    engine: &Engine<S>,
    program: &dyn Fn(&mut Stack),
) -> Result<(Plan, Report), Error> {
    async {
        let session = engine.open(&support::stage()).await?;
        let mut stack = session.stack().await;
        program(&mut stack);
        let plan = session.plan(&stack).await?;
        let report = session.apply(&plan).await?;
        Ok((plan, report))
    }
    .block_on()
}

fn attrs<S: StateStore>(world: &World<S>, fqn: &str) -> PalAttrs {
    let rows = world.rows();
    let row = rows.iter().find(|r| r.fqn == fqn).unwrap();
    serde_json::from_value(row.attrs.clone().unwrap()).unwrap()
}

fn plan_errors(result: Result<Plan, Error>) -> Vec<String> {
    match result {
        Err(Error::Invalid(errors)) => errors,
        other => panic!("expected plan errors, got {other:?}"),
    }
}

#[test]
fn two_resources_name_each_other_through_recorded_references() {
    let world = World::default();
    let pals = Pals::default();
    let engine = engine(&world, &pals);
    let program = |stack: &mut Stack| {
        let bob = stack.handle::<Pal>("bob");
        let alice = stack.add("alice", Pal::new("alice").partner(&bob));
        stack.add("bob", Pal::new("bob").partner(&alice));
    };
    let (plan, report) = run(&engine, &program).unwrap();
    assert!(report.succeeded(), "{report:#?}");
    // No dependency edge either way, so no cycle.
    assert!(plan.steps().iter().all(|s| s.unknown.is_empty()), "{plan:#?}");
    assert!(world.rows().iter().all(|r| r.upstream.is_empty()), "{:#?}", world.rows());
    // Nothing was recorded before the first run.
    assert_eq!(attrs(&world, "alice").partner, None);
    assert_eq!(attrs(&world, "bob").partner, None);

    let (_, report) = run(&engine, &program).unwrap();
    assert!(report.succeeded(), "{report:#?}");
    assert_eq!(attrs(&world, "alice").partner.as_deref(), Some("bob"));
    assert_eq!(attrs(&world, "bob").partner.as_deref(), Some("alice"));

    // Settled: the same program changes nothing.
    let plan = self::plan(&engine, &program).unwrap();
    assert!(!plan.has_changes(), "{plan}");
}

#[test]
fn a_recorded_reference_reads_state_as_it_was_before_the_run() {
    let world = World::default();
    let pals = Pals::default();
    let engine = engine(&world, &pals);
    run(&engine, &|stack: &mut Stack| {
        stack.add("alice", Pal::new("alice"));
    })
    .unwrap();

    // Alice is renamed, and Bob is applied after her (an ordinary reference), in the same run.
    let program = |stack: &mut Stack| {
        let alice = stack.add("alice", Pal::new("alicia"));
        stack.add("bob", Pal::new("bob").partner(&alice).after(alice.output("name")));
    };
    let (_, report) = run(&engine, &program).unwrap();
    assert!(report.succeeded(), "{report:#?}");
    let bob = attrs(&world, "bob");
    assert_eq!(bob.after.as_deref(), Some("alicia"), "the ordinary reference sees this run");
    assert_eq!(bob.partner.as_deref(), Some("alice"), "the recorded one sees the run before");
    let log = pals.0.borrow().clone();
    let at = |entry: &str| log.iter().position(|l| l.starts_with(entry)).unwrap();
    assert!(at("alice:") < at("bob:"), "{log:?}");

    let (_, report) = run(&engine, &program).unwrap();
    assert!(report.succeeded(), "{report:#?}");
    assert_eq!(attrs(&world, "bob").partner.as_deref(), Some("alicia"));
}

#[test]
fn stack_handle_names_a_resource_declared_with_that_type() {
    let world = World::default();
    let pals = Pals::default();
    let engine = engine(&world, &pals);

    let errors = plan_errors(plan(&engine, &|stack: &mut Stack| {
        let ghost = stack.handle::<Pal>("ghost");
        stack.add("alice", Pal::new("alice").partner(&ghost));
    }));
    assert!(
        errors.iter().any(|e| e.contains("\"ghost\"") && e.contains("not declared")),
        "{errors:?}"
    );

    let errors = plan_errors(plan(&engine, &|stack: &mut Stack| {
        let _ = stack.handle::<Bucket>("alice");
        stack.add("alice", Pal::new("alice"));
    }));
    assert!(
        errors.iter().any(|e| e.contains("\"alice\"") && e.contains("Fake.Bucket")),
        "{errors:?}"
    );

    // An ordinary reference still points backwards: through a later handle it is refused.
    let errors = plan_errors(plan(&engine, &|stack: &mut Stack| {
        let bob = stack.handle::<Pal>("bob");
        stack.add("alice", Pal::new("alice").after(bob.output("name")));
        stack.add("bob", Pal::new("bob"));
    }));
    assert!(errors.iter().any(|e| e.contains("not declared before it")), "{errors:?}");
}

#[test]
fn an_output_cannot_hold_a_recorded_reference() {
    let world = World::default();
    let pals = Pals::default();
    let engine = engine(&world, &pals);
    let errors = plan_errors(plan(&engine, &|stack: &mut Stack| {
        let alice = stack.add("alice", Pal::new("alice"));
        stack.output("was", alice.recorded::<String>("name"));
    }));
    assert!(
        errors.iter().any(|e| e.contains("output \"was\"") && e.contains("recorded")),
        "{errors:?}"
    );
}

#[test]
fn details_show_under_their_step_and_a_no_op_step_with_details_is_listed() {
    let world = World::default();
    let pals = Pals::default();
    let engine = engine(&world, &pals);
    run(&engine, &|stack: &mut Stack| {
        stack.add("alice", Pal::new("alice").items(&["x", "y"]));
        stack.add("bob", Pal::new("bob").note("hello"));
    })
    .unwrap();

    let plan = plan(&engine, &|stack: &mut Stack| {
        stack.add("alice", Pal::new("alice").items(&["x"]).discard(vec!["y".to_owned()]));
        stack.add("bob", Pal::new("bob").note("hello"));
    })
    .unwrap();
    let alice = plan.steps().iter().find(|s| s.fqn == "alice").unwrap();
    assert_eq!(alice.details, [Detail::destroying(item_line("y"))]);
    let bob = plan.steps().iter().find(|s| s.fqn == "bob").unwrap();
    assert_eq!((bob.action, bob.details.clone()), (Action::Noop, vec![Detail::new("note: hello")]));
    let text = plan.to_string();
    let lines: Vec<&str> = text.lines().collect();
    let at = lines.iter().position(|l| l.contains("~ update") && l.contains("alice")).unwrap();
    assert_eq!(lines[at + 1], format!("      {}", item_line("y")), "{text}");
    let at = lines.iter().position(|l| l.contains("no change") && l.contains("bob")).unwrap();
    assert_eq!(lines[at + 1], "      note: hello", "{text}");

    // Details alone are not changes.
    let plan = self::plan(&engine, &|stack: &mut Stack| {
        stack.add("alice", Pal::new("alice").items(&["x", "y"]));
        stack.add("bob", Pal::new("bob").note("hello"));
    })
    .unwrap();
    assert!(!plan.has_changes(), "{plan}");
    assert!(plan.to_string().contains("      note: hello"), "{plan}");
    assert!(plan.to_string().contains("No changes"), "{plan}");
}

#[test]
fn refuse_sees_the_recorded_attrs() {
    let world = World::default();
    let pals = Pals::default();
    let engine = engine(&world, &pals);
    run(&engine, &|stack: &mut Stack| {
        stack.add("alice", Pal::new("alice").items(&["x", "y"]));
    })
    .unwrap();
    let errors = plan_errors(plan(&engine, &|stack: &mut Stack| {
        stack.add("alice", Pal::new("alice").items(&["x"]));
    }));
    assert!(errors.iter().any(|e| e.contains("dropping item y needs discard")), "{errors:?}");
}

#[test]
fn a_pending_cleanup_does_not_erase_the_approved_destructive_details() {
    let world = World::default();
    let engine = engine(&world, &Pals::default());
    run(&engine, &|s| {
        s.add("alice", Pal::new("alice").items(&["x", "y"]));
    })
    .unwrap();
    let mut row = world.row("alice");
    row.status = gesta_iac::Status::Replaced;
    row.old.push(gesta_iac::Generation {
        instance_id: "previous".into(),
        props: row.props.clone(),
        attrs: row.attrs.clone(),
        upstream: Vec::new(),
        retained: false,
    });
    world.put_row(&row);
    let (plan, report) = run(&engine, &|s| {
        s.add("alice", Pal::new("alice").items(&["x"]).discard(vec!["y".to_owned()]));
    })
    .unwrap();
    assert_eq!(plan.steps()[0].details, [Detail::destroying(item_line("y"))]);
    assert!(report.succeeded(), "{report:?}");
    assert_eq!(attrs(&world, "alice").items, ["x"]);
    assert!(world.row("alice").old.is_empty());
}

#[test]
fn protect_refuses_a_change_that_destroys_data() {
    let world = World::default();
    let pals = Pals::default();
    let engine = engine(&world, &pals);
    run(&engine, &|stack: &mut Stack| {
        let alice = stack.add("alice", Pal::new("alice").items(&["x", "y"]));
        stack.protect(&alice);
    })
    .unwrap();
    let errors = plan_errors(plan(&engine, &|stack: &mut Stack| {
        let alice =
            stack.add("alice", Pal::new("alice").items(&["x"]).discard(vec!["y".to_owned()]));
        stack.protect(&alice);
    }));
    assert!(
        errors.iter().any(|e| e.contains("\"alice\" is protected") && e.contains(&item_line("y"))),
        "{errors:?}"
    );
    assert!(pals.0.borrow().len() == 1, "{:?}", pals.0.borrow());
}

#[test]
fn a_destroying_detail_the_plan_did_not_show_exceeds_it() {
    let world = World::default();
    let pals = Pals::default();
    let engine = engine(&world, &pals);
    run(&engine, &|stack: &mut Stack| {
        stack.add("list", Pal::new("list"));
        stack.add("alice", Pal::new("alice").items(&["x", "y"]));
    })
    .unwrap();

    // Alice discards whatever the list holds after this run: not known when planning.
    let program = |stack: &mut Stack| {
        let list = stack.add("list", Pal::new("list").items(&["y"]));
        stack.add("alice", Pal::new("alice").items(&["x"]).discard(list.output("items")));
    };
    let (plan, report) = run(&engine, &program).unwrap();
    let alice = plan.steps().iter().find(|s| s.fqn == "alice").unwrap();
    assert!(alice.details.is_empty(), "{alice:?}");
    let alice = report.steps.iter().find(|s| s.fqn == "alice").unwrap();
    assert_eq!(
        alice.result,
        StepResult::ExceedsPlan { needs: Action::Update, destroys: vec![item_line("y")] }
    );
    assert!(report.render(gesta_iac::style::Styles::PLAIN).contains("it would delete data"));
    assert_eq!(attrs(&world, "alice").items, ["x", "y"], "nothing was changed");

    // The next plan shows it.
    let plan = self::plan(&engine, &program).unwrap();
    let alice = plan.steps().iter().find(|s| s.fqn == "alice").unwrap();
    assert_eq!(alice.details, [Detail::destroying(item_line("y"))]);
}
