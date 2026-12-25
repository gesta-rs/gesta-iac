//! Adoption: before creating a declared resource, the plan looks for one already under its name.
//! Only a resource whose markers name this stage is taken over without `--adopt`.

mod support;

use gesta_iac::{Action, Error, Finding, Owner, Plan, PlanOptions, Report, Stack, StateStore};
use pollster::FutureExt as _;
use support::*;

/// A bucket with a fixed name, `shared`, and a function on it.
fn fixed(stack: &mut Stack) {
    let photos = stack.add("photos", Bucket { name: Some("shared".into()), ..Bucket::new("eu") });
    stack.add("thumbs", Function { bucket: photos.output("id"), memory: 128 });
}

/// Two buckets with fixed names.
fn two_fixed(stack: &mut Stack) {
    stack.add("photos", Bucket { name: Some("shared".into()), ..Bucket::new("eu") });
    stack.add("archive", Bucket { name: Some("archive".into()), ..Bucket::new("eu") });
}

/// A bucket named `name` made outside this run, marked by `owner` if anyone. Its id.
fn existing(world: &World, name: &str, owner: Option<&str>) -> String {
    let id = format!("ext-{name}");
    world.cloud.buckets.borrow_mut().insert(
        id.clone(),
        CloudBucket {
            name: name.into(),
            region: "eu".into(),
            tags: vec!["theirs".into()],
            owner: owner.map(str::to_owned),
        },
    );
    id
}

fn plan(world: &World, program: &dyn Fn(&mut Stack), adopt: bool) -> Result<Plan, Error> {
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    program(&mut stack);
    session.plan_with_options(&stack, &[], PlanOptions { adopt, ..Default::default() }).block_on()
}

fn deploy_with(world: &World, program: &dyn Fn(&mut Stack), adopt: bool) -> (Plan, Report) {
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    program(&mut stack);
    let options = PlanOptions { adopt, ..Default::default() };
    let plan = session.plan_with_options(&stack, &[], options).block_on().unwrap();
    let report = session.apply(&plan).block_on().unwrap();
    (plan, report)
}

fn errors(result: Result<Plan, Error>) -> Vec<String> {
    match result {
        Err(Error::Invalid(errors)) => errors,
        other => panic!("expected plan errors, got {other:?}"),
    }
}

fn reads(world: &World) -> Vec<String> {
    let calls = world.cloud.calls.borrow();
    calls.iter().filter(|(op, _)| *op == Op::Read).map(|(_, fqn)| fqn.clone()).collect()
}

fn line(plan: &Plan, fqn: &str) -> String {
    let text = plan.to_string();
    let pattern = format!(" {fqn} ");
    text.lines().find(|l| l.contains(&pattern)).unwrap_or_default().to_owned()
}

#[test]
fn a_probe_reads_only_resources_with_fixed_names() {
    let world = World::default();
    plan(&world, &v1, false).unwrap();
    assert!(reads(&world).is_empty(), "names derived from new instance ids are new");

    let plan = plan(&world, &fixed, false).unwrap();
    assert_eq!(reads(&world), ["photos"]);
    assert!(plan.steps().iter().all(|s| s.action == Action::Create && s.finding.is_none()));
}

#[test]
fn what_is_found_under_a_name_is_refused_without_adopt_and_every_one_is_reported() {
    let world = World::default();
    existing(&world, "shared", None);
    existing(&world, "archive", Some("web/prod archive"));
    let errors = errors(plan(&world, &two_fixed, false));
    assert!(
        errors.contains(
            &"\"photos\": a Fake.Bucket already exists under its name and is not this stage's: it \
              has no gesta markers; deploy with --adopt to take it over"
                .to_owned()
        ),
        "{errors:#?}"
    );
    assert!(
        errors.contains(
            &"\"archive\": a Fake.Bucket already exists under its name and is not this stage's: \
              its markers name web/prod archive; deploy with --adopt to take it over"
                .to_owned()
        ),
        "{errors:#?}"
    );
    assert!(world.rows().is_empty());
    assert!(world.take_log().is_empty());
}

#[test]
fn with_adopt_the_plan_names_the_adoption_and_the_deploy_takes_it_over() {
    let world = World::default();
    let id = existing(&world, "shared", None);
    let (plan, report) = deploy_with(&world, &fixed, true);
    let photos = plan.steps().iter().find(|s| s.fqn == "photos").unwrap();
    assert_eq!(photos.action, Action::Adopt);
    assert_eq!(photos.finding, Some(Finding::Adopted(Owner::Unmarked)));
    assert!(line(&plan, "photos").starts_with("  ~ adopt "), "{plan}");
    assert!(
        line(&plan, "photos").ends_with(" photos  Fake.Bucket  (--adopt: it has no gesta markers)"),
        "{plan}"
    );
    assert!(plan.to_string().contains(", 1 to adopt"), "{plan}");

    assert!(report.succeeded(), "{report:?}");
    assert_eq!(world.row("photos").attrs.unwrap()["id"], id.as_str());
    let bucket = world.cloud.buckets.borrow()[&id].clone();
    assert_eq!(bucket.owner.as_deref(), Some("app/test photos"));
    assert!(bucket.tags.is_empty(), "made to match its props");
    assert_eq!(world.cloud.buckets.borrow().len(), 1);
    assert_eq!(world.cloud.functions.borrow().values().next().unwrap().bucket, id);
    assert_settled(&world, Some(&fixed));
}

#[test]
fn a_resource_whose_markers_name_this_stage_is_adopted_without_a_flag() {
    // State is lost; the bucket's marker still names this stage and resource.
    let world = World::default();
    deploy(&world, &fixed);
    let id = world.row("photos").attrs.unwrap()["id"].as_str().unwrap().to_owned();
    for fqn in ["photos", "thumbs"] {
        world.store.delete(&stage(), fqn).block_on().unwrap();
    }
    let (plan, report) = deploy_with(&world, &fixed, false);
    let photos = plan.steps().iter().find(|s| s.fqn == "photos").unwrap();
    assert_eq!(photos.action, Action::Adopt);
    assert_eq!(photos.finding, Some(Finding::Adopted(Owner::Ours)));
    assert!(line(&plan, "photos").ends_with("  (it is this stage's)"), "{plan}");
    assert!(report.succeeded(), "{report:?}");
    assert_eq!(world.row("photos").attrs.unwrap()["id"], id.as_str());
    assert_eq!(world.cloud.buckets.borrow().len(), 1);
}

#[test]
fn something_that_appears_between_plan_and_apply_fails_its_step_until_adopted() {
    let world = World::default();
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    fixed(&mut stack);
    let plan = session.plan(&stack).block_on().unwrap();
    let id = existing(&world, "shared", Some("web/prod photos"));
    let report = session.apply(&plan).block_on().unwrap();
    drop(session);

    assert!(!report.succeeded());
    let text = report.render(gesta_iac::style::Styles::new(false));
    assert!(
        text.contains(
            "bucket shared already exists and is not this stage's: its markers name web/prod \
             photos; it appeared after the plan: plan again, and deploy with --adopt to take it \
             over"
        ),
        "{text}"
    );
    assert!(text.contains("1 blocked"), "{text}");
    let bucket = world.cloud.buckets.borrow()[&id].clone();
    assert_eq!(
        (bucket.owner.as_deref(), bucket.tags),
        (Some("web/prod photos"), vec!["theirs".to_owned()])
    );

    // The interrupted create is looked for again: refused without --adopt, taken over with it.
    let errors = errors(self::plan(&world, &fixed, false));
    assert!(errors.iter().any(|e| e.contains("its markers name web/prod photos")), "{errors:?}");
    let (_, report) = deploy_with(&world, &fixed, true);
    assert!(report.succeeded(), "{report:?}");
    assert_eq!(world.row("photos").attrs.unwrap()["id"], id.as_str());
    assert_settled(&world, Some(&fixed));
}

#[test]
fn a_planned_create_that_finds_its_own_resource_at_apply_takes_it() {
    let world = World::default();
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    fixed(&mut stack);
    let plan = session.plan(&stack).block_on().unwrap();
    let id = existing(&world, "shared", Some("app/test photos"));
    let report = session.apply(&plan).block_on().unwrap();
    assert!(report.succeeded(), "{report:?}");
    drop(session);
    assert_eq!(world.row("photos").attrs.unwrap()["id"], id.as_str());
}

#[test]
fn an_adoption_whose_resource_is_gone_by_the_apply_creates_it() {
    let world = World::default();
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    fixed(&mut stack);
    let id = existing(&world, "shared", None);
    let options = PlanOptions { adopt: true, ..Default::default() };
    let plan = session.plan_with_options(&stack, &[], options).block_on().unwrap();
    world.cloud.buckets.borrow_mut().remove(&id);
    let report = session.apply(&plan).block_on().unwrap();
    assert!(report.succeeded(), "{report:?}");
    drop(session);
    assert_ne!(world.row("photos").attrs.unwrap()["id"], id.as_str());
    assert_eq!(world.cloud.buckets.borrow().len(), 1);
}

#[test]
fn every_failure_of_an_adopting_deploy_converges_on_the_next_run() {
    let reference = World::default();
    existing(&reference, "shared", None);
    deploy_with(&reference, &fixed, true);
    let calls: Vec<(Op, String)> = {
        let mut calls = reference.cloud.calls.borrow().clone();
        calls.sort_by_key(|(op, fqn)| (format!("{op:?}"), fqn.clone()));
        calls.dedup();
        calls
    };
    assert_eq!(calls.len(), 3, "the probe and two reconciles: {calls:?}");
    let expected = reference.cloud.shape();

    for (op, fqn) in &calls {
        for when in [When::Before, When::After] {
            let world = World::default();
            existing(&world, "shared", None);
            world.cloud.fail(*op, fqn, when);
            let at = format!("{op:?} {fqn} {when:?}");
            if let Ok(plan) = plan(&world, &fixed, true) {
                let engine = world.engine();
                let session = engine.open(&stage()).block_on().unwrap();
                session.apply(&plan).block_on().unwrap();
            }
            let (_, report) = deploy_with(&world, &fixed, true);
            assert!(report.succeeded(), "{at}: {report:?}");
            assert_eq!(world.cloud.shape(), expected, "{at}");
            assert_settled(&world, Some(&fixed));
        }
    }
}
