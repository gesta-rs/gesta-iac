//! Stack references: the outputs record a deploy writes, and other stages reading it.

mod support;

use gesta_iac::seal::{Key, StateKey};
use gesta_iac::{
    Action, Cx, Engine, Error, GeneratedSecret, Input, Plan, Prior, Provider, ProviderError,
    Report, Resource, SECRET_KEY, Secret, Stack, StageAddress, StateStore, StepResult,
};
use pollster::FutureExt as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use support::{Bucket, Crashing, Op, When, World};

/// A note holding a text: something that takes any value from another stage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Note {
    text: Input<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct NoteAttrs {
    text: String,
}

impl Resource for Note {
    const TYPE: &'static str = "Test.Note";
    type Attrs = NoteAttrs;
}

struct Notes;

impl Provider<Note> for Notes {
    async fn read(
        &self,
        _cx: &Cx,
        _props: &Note,
        attrs: Option<&NoteAttrs>,
    ) -> Result<gesta_iac::Observed<NoteAttrs>, ProviderError> {
        Ok(match attrs {
            Some(attrs) => {
                gesta_iac::Observed::Found { attrs: attrs.clone(), owner: gesta_iac::Owner::Ours }
            }
            None => gesta_iac::Observed::Gone,
        })
    }

    async fn reconcile(
        &self,
        _cx: &Cx,
        news: &Note,
        _prior: Option<Prior<'_, Note>>,
    ) -> Result<NoteAttrs, ProviderError> {
        let text = news.text.get().map_err(|e| ProviderError::new(e.to_string()))?;
        Ok(NoteAttrs { text: text.clone() })
    }

    async fn delete(
        &self,
        _cx: &Cx,
        _props: &Note,
        _attrs: Option<&NoteAttrs>,
    ) -> Result<(), ProviderError> {
        Ok(())
    }
}

/// The world's engine, which also knows notes.
fn engine<S: StateStore>(world: &World<S>) -> Engine<&S> {
    let engine = Engine::new(&world.store, world.providers().with::<Note>(Notes));
    match &world.key {
        Some(key) => engine.with_state_key(StateKey::new(key.clone())),
        None => engine,
    }
}

fn bank() -> StageAddress {
    StageAddress::in_default("bank", "prod").unwrap()
}

fn ops() -> StageAddress {
    StageAddress::in_default("ops", "prod").unwrap()
}

fn plan_at<S: StateStore>(
    engine: &Engine<S>,
    stage: &StageAddress,
    program: &dyn Fn(&mut Stack),
) -> Result<Plan, Error> {
    async {
        let session = engine.open(stage).await?;
        let mut stack = session.stack().await;
        program(&mut stack);
        session.plan(&stack).await
    }
    .block_on()
}

/// Plan and apply `program` (or a destroy, with `None`) on `stage`.
fn run_at<S: StateStore>(
    engine: &Engine<S>,
    stage: &StageAddress,
    program: Option<&dyn Fn(&mut Stack)>,
) -> Result<(Plan, Report), Error> {
    async {
        let session = engine.open(stage).await?;
        let plan = match program {
            Some(program) => {
                let mut stack = session.stack().await;
                program(&mut stack);
                session.plan(&stack).await?
            }
            None => session.plan_destroy().await?,
        };
        let report = session.apply(&plan).await?;
        Ok((plan, report))
    }
    .block_on()
}

fn deploy_at<S: StateStore>(world: &World<S>, stage: &StageAddress, program: &dyn Fn(&mut Stack)) {
    let (_, report) = run_at(&engine(world), stage, Some(program)).unwrap();
    assert!(report.succeeded(), "{report:#?}");
}

/// The bank: a bucket, its url, and a value with a list inside.
fn bank_v1(stack: &mut Stack) {
    let site = stack.add("site", Bucket::new("eu"));
    stack.output("url", site.output::<String>("url"));
    stack.output("routes", json!({ "list": ["/a", "/b"] }));
}

/// The bucket moves region: a replace, so its url changes.
fn bank_v2(stack: &mut Stack) {
    let site = stack.add("site", Bucket::new("us"));
    stack.output("url", site.output::<String>("url"));
    stack.output("routes", json!({ "list": ["/a", "/b"] }));
}

/// Ops: notes holding the bank's outputs.
fn ops_program(stack: &mut Stack) {
    let bank = stack.reference("bank", "prod");
    stack.add("check", Note { text: bank.output("url") });
    stack.add("route", Note { text: bank.output("routes.list.1") });
}

/// The stored outputs record of a plaintext stage.
fn record<S: StateStore>(world: &World<S>, stage: &StageAddress) -> Option<Json> {
    let bytes = world.store.outputs(stage).block_on().unwrap()?;
    Some(serde_json::from_slice(&bytes).unwrap())
}

fn log_len<S: StateStore>(world: &World<S>, stage: &StageAddress) -> usize {
    world.store.history(stage, None, usize::MAX).block_on().unwrap().unwrap().entries.len()
}

fn plan_errors(result: Result<Plan, Error>) -> Vec<String> {
    match result {
        Err(Error::Invalid(errors)) => errors,
        other => panic!("expected plan errors, got {other:?}"),
    }
}

#[test]
fn a_reference_reads_another_stages_outputs_and_the_plan_names_what_it_read() {
    let world = World::default();
    deploy_at(&world, &bank(), &bank_v1);
    let stored = record(&world, &bank()).unwrap();
    assert_eq!(stored["format"], 1);
    let url = stored["outputs"]["url"].as_str().unwrap().to_owned();

    let plan = plan_at(&engine(&world), &ops(), &ops_program).unwrap();
    let text = plan.to_string();
    assert!(
        text.starts_with("Plan for default/ops/prod:\n  Reads default/bank/prod (deployed 20"),
        "{text}"
    );
    assert!(text.contains(" UTC): routes, url\n"), "{text}");
    assert_eq!(plan.reads().len(), 1);
    assert_eq!(plan.reads()[0].outputs, [("routes".into(), false), ("url".into(), false)]);
    let (_, report) = run_at(&engine(&world), &ops(), Some(&ops_program)).unwrap();
    assert!(report.succeeded(), "{report:#?}");
    let props = |fqn: &str| {
        let rows = world.engine().read(&ops()).block_on().unwrap();
        rows.into_iter().find(|r| r.fqn == fqn).unwrap().props
    };
    assert_eq!(props("check")["text"], url.as_str());
    assert_eq!(props("route")["text"], "/b");
    assert!(!plan_at(&engine(&world), &ops(), &ops_program).unwrap().has_changes());

    // A changed value is an update of whatever uses it, on the dependent's next plan.
    deploy_at(&world, &bank(), &bank_v2);
    let plan = plan_at(&engine(&world), &ops(), &ops_program).unwrap();
    let changed: Vec<(&str, Action)> = plan
        .steps()
        .iter()
        .filter(|s| s.action != Action::Noop)
        .map(|s| (s.fqn.as_str(), s.action))
        .collect();
    assert_eq!(changed, [("check", Action::Update)]);
    assert!(plan.steps().iter().all(|s| s.unknown.is_empty()), "{plan}");
}

#[test]
fn relative_and_qualified_reads_share_only_the_same_producer() {
    let world = World::default();
    deploy_at(&world, &bank(), &|stack| stack.output("url", "default-url"));
    let platform: StageAddress = "platform/bank/prod".parse().unwrap();
    let mut record = record(&world, &bank()).unwrap();
    record["outputs"]["url"] = json!("platform-url");
    world.store.put_outputs(&platform, &serde_json::to_vec(&record).unwrap()).block_on().unwrap();

    let mut dev = Stack::for_dev("platform/ops/prod".parse().unwrap());
    let local = dev.reference("bank", "prod");
    let explicit = dev.project("platform").reference("bank", "prod");
    let other = dev.project("default").reference("bank", "prod");
    assert_eq!(local.stage(), "bank/prod");
    assert_eq!(explicit.stage(), "platform/bank/prod");
    for (name, target) in [("local", local), ("explicit", explicit), ("other", other)] {
        dev.add(name, Note { text: target.output("url") });
    }
    let reads = dev.read_references(&world.store, &[]).block_on().unwrap();
    assert_eq!(
        reads.iter().map(|r| r.stage.as_str()).collect::<Vec<_>>(),
        ["default/bank/prod", "platform/bank/prod"]
    );
    assert_eq!(
        dev.resources().iter().map(|d| d.props["text"].as_str().unwrap()).collect::<Vec<_>>(),
        ["platform-url", "platform-url", "default-url"]
    );

    let program = |stack: &mut Stack| {
        let source = stack.project("platform").reference("bank", "prod");
        stack.output("url", source.output::<String>("url"));
    };
    let (plan, report) = run_at(&engine(&world), &ops(), Some(&program)).unwrap();
    assert_eq!(plan.reads()[0].stage, "platform/bank/prod");
    assert_eq!(report.outputs["url"], "platform-url");
    let engine = engine(&world);
    let session = engine.open(&ops()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    program(&mut stack);
    assert_eq!(session.outputs(&stack).block_on().unwrap()["url"], "platform-url");
}

#[test]
fn missing_or_malformed_projects_never_fall_back_to_default() {
    let world = World::default();
    deploy_at(&world, &bank(), &|stack| stack.output("url", "default-url"));
    let mut dev = Stack::for_dev("missing/ops/prod".parse().unwrap());
    let local = dev.reference("bank", "prod");
    dev.output("url", local.output::<String>("url"));
    assert_eq!(
        dev.read_references(&world.store, &[]).block_on().unwrap_err(),
        ["missing/bank/prod has no outputs: has it been deployed?"]
    );
    for (project, stack) in [(None, "default/bank"), (Some("@default"), "bank"), (Some(""), "bank")]
    {
        let mut dev = Stack::for_dev(ops());
        let invalid = match project {
            Some(name) => dev.project(name).reference(stack, "prod"),
            None => dev.reference(stack, "prod"),
        };
        dev.output("url", invalid.output::<String>("url"));
        assert!(!dev.errors().is_empty());
        assert!(dev.read_references(&world.store, &[]).block_on().is_err());
    }
}

#[test]
fn every_reference_problem_is_reported_with_the_stacks_own() {
    let world = World::default();
    deploy_at(&world, &bank(), &bank_v1);
    let errors = plan_errors(plan_at(&engine(&world), &ops(), &|stack: &mut Stack| {
        let bank = stack.reference("bank", "prod");
        let nowhere = stack.reference("billing", "prod");
        let bad = stack.reference("bank", "no prod");
        stack.add("a", Note { text: nowhere.output("url") });
        stack.add("b", Note { text: bank.output("missing") });
        stack.add("c", Note { text: bank.output("url.deeper") });
        stack.add("d", Note { text: bad.output("url") });
        stack.output("e", bank.output::<Secret>("url"));
        stack.error("the build failed");
    }));
    assert_eq!(
        errors,
        [
            "cannot reference bank/no prod: invalid_name",
            "the build failed",
            "\"bank/no prod\" is not a stage (write it as stack/stage or project/stack/stage)",
            "default/bank/prod has no output \"missing\"",
            "default/bank/prod has no output \"url.deeper\"",
            "output \"url\" of default/bank/prod is not secret",
            "default/billing/prod has no outputs: has it been deployed?",
        ]
    );
}

#[test]
fn a_secret_output_arrives_as_a_secret_and_only_a_key_in_its_keyring_opens_it() {
    let world = World::sealed();
    let (_, report) = run_at(
        &world.engine(),
        &bank(),
        Some(&|stack: &mut Stack| {
            let key = stack.generated_secret("key", GeneratedSecret::bytes(32));
            stack.output_secret("access_key", &key);
        }),
    )
    .unwrap();
    let published = report.outputs["access_key"][SECRET_KEY].clone();
    let value = serde_json::from_value::<Secret>(published).unwrap().reveal().unwrap();
    let stored = world.store.outputs(&bank()).block_on().unwrap().unwrap();
    assert!(stored.starts_with(br#"{"sealed":1,"#));
    assert!(!String::from_utf8(stored).unwrap().contains(&value), "the record holds the value");

    let read = |stack: &mut Stack| {
        let bank = stack.reference("bank", "prod");
        stack.output("got", bank.output::<Secret>("access_key"));
    };
    let (plan, report) = run_at(&engine(&world), &ops(), Some(&read)).unwrap();
    assert!(plan.to_string().contains("): access_key (secret)\n"), "{plan}");
    let got: Secret = serde_json::from_value(report.outputs["got"].clone()).unwrap();
    assert_eq!(got.name(), "default/bank/prod:access_key");
    assert_eq!(got.reveal().unwrap(), value);

    let errors = plan_errors(plan_at(&engine(&world), &ops(), &|stack: &mut Stack| {
        let bank = stack.reference("bank", "prod");
        stack.output("plain", bank.output::<String>("access_key"));
    }));
    assert_eq!(
        errors,
        ["output \"access_key\" of default/bank/prod is secret: read it as a Secret"]
    );

    // Another stage sealed under another key cannot open the bank's record, unless it is given
    // a key the bank's keyring holds.
    let other_key = StateKey::new(Key::generate().unwrap());
    let other = Engine::new(&world.store, world.providers()).with_state_key(other_key);
    let elsewhere = StageAddress::in_default("ops", "other").unwrap();
    let errors = plan_errors(plan_at(&other, &elsewhere, &read));
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert!(
        errors[0].starts_with("no key opens default/bank/prod (its keyring holds key:"),
        "{errors:?}"
    );
    let bank_key = StateKey::new(world.key.clone().unwrap());
    let plan = async {
        let session = other.open(&elsewhere).await?;
        let mut stack = session.stack().await;
        read(&mut stack);
        session.plan_with(&stack, &[&bank_key]).await
    }
    .block_on();
    assert!(plan.is_ok(), "{plan:?}");
}

#[test]
fn a_failed_deploy_keeps_the_previous_record() {
    let world = World::default();
    deploy_at(&world, &bank(), &bank_v1);
    let before = record(&world, &bank()).unwrap();
    world.cloud.fail(Op::Reconcile, "extra", When::Before);
    let v2 = |stack: &mut Stack| {
        bank_v1(stack);
        stack.add("extra", Bucket::new("eu"));
        stack.output("more", "value");
    };
    let (_, report) = run_at(&engine(&world), &bank(), Some(&v2)).unwrap();
    assert!(!report.succeeded());
    assert!(report.outputs.contains_key("more"), "the report shows what resolved");
    assert_eq!(record(&world, &bank()).unwrap(), before);
    let (_, report) = run_at(&engine(&world), &bank(), Some(&v2)).unwrap();
    assert!(report.succeeded(), "{report:#?}");
    assert_eq!(record(&world, &bank()).unwrap()["outputs"]["more"], "value");
}

#[test]
fn a_record_is_written_when_it_differs_and_a_stage_without_one_gets_one() {
    let world = World::default();
    deploy_at(&world, &bank(), &bank_v1);
    let entries = log_len(&world, &bank());
    deploy_at(&world, &bank(), &bank_v1);
    assert_eq!(log_len(&world, &bank()), entries, "an unchanged deploy writes nothing");

    // A stage deployed before records existed gets one on its next deploy, with no changes.
    world.store.delete_outputs(&bank()).block_on().unwrap();
    deploy_at(&world, &bank(), &bank_v1);
    assert_eq!(log_len(&world, &bank()), entries + 2);
    assert!(record(&world, &bank()).is_some());
}

#[test]
fn destroy_deletes_the_record_before_its_first_step() {
    let world = World::default();
    deploy_at(&world, &bank(), &bank_v1);
    let rows = world.engine().read(&bank()).block_on().unwrap();
    // Crash at the destroy's first write: the record is gone, and no row has changed.
    let crashing = world.engine_on(Crashing::after(&world.store, 1));
    assert!(run_at(&crashing, &bank(), None).is_err());
    assert_eq!(record(&world, &bank()), None);
    assert_eq!(world.engine().read(&bank()).block_on().unwrap(), rows);
    let errors = plan_errors(plan_at(&engine(&world), &ops(), &ops_program));
    assert_eq!(errors.len(), 1, "{errors:?}");

    let (_, report) = run_at(&engine(&world), &bank(), None).unwrap();
    assert!(report.succeeded(), "{report:#?}");
    assert!(report.steps.iter().all(|s| s.result == StepResult::Done));
    assert_eq!(record(&world, &bank()), None);
}

#[test]
fn a_reference_to_a_stage_that_moved_says_where_it_went() {
    let world = World::default();
    deploy_at(&world, &bank(), &bank_v1);
    // Mid-migrate, the stage is still whole here but marked: its copy elsewhere is the one.
    world.store.set_moved(&bank(), Some("cloudflare:shared")).block_on().unwrap();
    let errors = plan_errors(plan_at(&engine(&world), &ops(), &ops_program));
    assert_eq!(
        errors,
        [
            "cannot read the outputs of default/bank/prod: default/bank/prod moved to cloudflare:shared; set \
          GESTA_STATE=cloudflare:shared"
        ]
    );
}
