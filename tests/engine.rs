//! The engine against a fake cloud: plans, ordering, failures, crashes, locking and state files.

mod support;

use gesta_iac::{
    Action, Error, LocalFileStore, MemoryStore, NukeOptions, PlanOptions, Providers, Resource,
    Stack, StageAddress, StateStore, Status, StepResult, StoreError,
};
use pollster::FutureExt as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use support::*;

#[test]
fn legacy_stores_never_alias_another_project_or_invent_a_binding() {
    let root = TempDir::new("project-boundary");
    let store = LocalFileStore::new(&*root);
    let engine = gesta_iac::Engine::new(&store, Providers::new());
    let foreign: StageAddress = "other/app/test".parse().unwrap();
    let default = stage();
    let session = engine.open(&default).block_on().unwrap();
    assert_eq!(session.address().to_string(), "default/app/test");
    assert!(session.binding().is_none());
    assert!(root.join("app/test/.lock").exists());
    for refusal in [
        engine.open(&foreign).block_on().unwrap_err(),
        store.force_unlock(&foreign).block_on().unwrap_err(),
        store.put(&foreign, "photos", b"foreign").block_on().unwrap_err(),
        store.list(&foreign).block_on().unwrap_err(),
    ] {
        assert!(matches!(refusal, StoreError::UnsupportedProject { .. }));
    }
    assert!(store.list(&default).block_on().unwrap().is_empty());
    let mut dev = Stack::for_dev(default.clone());
    let other = dev.project("other").reference("app", "test");
    dev.output("url", other.output::<String>("url"));
    let errors = dev.read_references(&store, &[]).block_on().unwrap_err();
    assert!(errors[0].contains("cannot address other/app/test outside the default project"));
    assert!(matches!(engine.open(&default).block_on(), Err(StoreError::Locked { .. })));
}

fn steps(plan: &gesta_iac::Plan) -> Vec<(&str, Action)> {
    plan.steps().iter().map(|s| (s.fqn.as_str(), s.action)).collect()
}

fn results(report: &gesta_iac::Report) -> Vec<(&str, Action, StepResult)> {
    report.steps.iter().map(|s| (s.fqn.as_str(), s.action, s.result.clone())).collect()
}

// ---- plans and ordering -------------------------------------------------------------------

#[test]
fn deploying_creates_everything_and_a_second_deploy_changes_nothing() {
    let world = World::default();
    let (plan, report) = deploy(&world, &v1);
    assert_eq!(
        steps(&plan),
        [("photos", Action::Create), ("thumbs", Action::Create), ("logs", Action::Create)]
    );
    assert!(report.succeeded(), "{report:#?}");
    assert_eq!(world.cloud.buckets.borrow().len(), 2);
    let thumbs = world.cloud.functions.borrow().values().next().unwrap().clone();
    let photos = world.row("photos").attrs.unwrap();
    assert_eq!(json!(thumbs.bucket), photos["id"]);
    assert_eq!(report.outputs["photos_url"], photos["url"]);

    world.take_log();
    let (plan, report) = deploy(&world, &v1);
    assert!(!plan.has_changes(), "{plan}");
    assert!(plan.to_string().contains("No changes (3 unchanged)"), "{plan}");
    assert_eq!(report.changes().count(), 0);
    assert!(world.log().is_empty(), "{:?}", world.log());
    assert_settled(&world, Some(&v1));
}

#[test]
fn an_update_touches_only_that_resource() {
    let world = World::default();
    deploy(&world, &v1);
    world.take_log();

    // photos' id is a stable attribute, so thumbs is known not to change.
    let tagged = |stack: &mut Stack| {
        let photos = stack.add("photos", Bucket { tags: vec!["x".into()], ..Bucket::new("eu") });
        stack.add("thumbs", Function { bucket: photos.output("id"), memory: 128 });
        stack.add("logs", Bucket::new("us"));
    };
    let (plan, report) = deploy(&world, &tagged);
    assert_eq!(
        steps(&plan),
        [("photos", Action::Update), ("thumbs", Action::Noop), ("logs", Action::Noop)]
    );
    assert!(report.succeeded(), "{report:#?}");
    assert_eq!(world.take_log(), ["update bucket photos"]);
    assert_eq!(world.row("photos").status, Status::Updated);
    assert_eq!(world.row("photos").props["tags"], json!(["x"]));
    assert_settled(&world, Some(&tagged));
}

#[test]
fn a_replace_creates_first_moves_dependents_then_deletes_the_old_copy() {
    let world = World::default();
    deploy(&world, &v1);
    let before = world.row("photos");
    world.take_log();

    let moved = |stack: &mut Stack| {
        let photos = stack.add("photos", Bucket::new("us"));
        stack.add("thumbs", Function { bucket: photos.output("id"), memory: 128 });
        stack.add("logs", Bucket::new("us"));
    };
    let (plan, report) = deploy(&world, &moved);
    assert_eq!(
        steps(&plan),
        [
            ("photos", Action::Replace { delete_first: false }),
            ("thumbs", Action::Update),
            ("logs", Action::Noop)
        ]
    );
    assert!(report.succeeded(), "{report:#?}");
    // The fake refuses to delete a bucket in use, so this order is also enforced, not just seen.
    assert_eq!(
        world.take_log(),
        ["create bucket photos", "update function thumbs", "delete bucket photos"]
    );
    assert_eq!(
        results(&report),
        [
            ("photos", Action::Replace { delete_first: false }, StepResult::Done),
            ("thumbs", Action::Update, StepResult::Done),
            ("logs", Action::Noop, StepResult::Done),
            ("photos", Action::Cleanup { delete: 1, forget: 0 }, StepResult::Done),
        ]
    );
    let after = world.row("photos");
    assert_ne!(after.instance_id, before.instance_id);
    assert_eq!(after.status, Status::Created);
    assert_eq!(
        world.cloud.shape(),
        ["bucket us []", "bucket us []", "function 128 -> bucket in us"]
    );
    assert_settled(&world, Some(&moved));
}

#[test]
fn a_delete_first_replace_deletes_before_creating() {
    let world = World::default();
    let fixed = |region: &'static str| {
        move |stack: &mut Stack| {
            stack.add("archive", Bucket { name: Some("archive".into()), ..Bucket::new(region) });
        }
    };
    deploy(&world, &fixed("eu"));
    world.take_log();
    let (plan, report) = deploy(&world, &fixed("us"));
    assert_eq!(steps(&plan), [("archive", Action::Replace { delete_first: true })]);
    assert!(report.succeeded(), "{report:#?}");
    assert_eq!(world.take_log(), ["delete bucket archive", "create bucket archive"]);
    assert_eq!(world.cloud.shape(), ["bucket us []"]);
    assert_settled(&world, Some(&fixed("us")));
}

#[test]
fn a_resource_no_longer_declared_is_deleted_after_its_dependents_move() {
    let world = World::default();
    deploy(&world, &v1);
    world.take_log();
    // thumbs moves to logs; photos goes.
    let without_photos = |stack: &mut Stack| {
        let logs = stack.add("logs", Bucket::new("us"));
        stack.add("thumbs", Function { bucket: logs.output("id"), memory: 128 });
    };
    let (plan, report) = deploy(&world, &without_photos);
    assert_eq!(
        steps(&plan),
        [("logs", Action::Noop), ("thumbs", Action::Update), ("photos", Action::Delete)]
    );
    assert!(report.succeeded(), "{report:#?}");
    assert_eq!(world.take_log(), ["update function thumbs", "delete bucket photos"]);
    assert_settled(&world, Some(&without_photos));
}

#[test]
fn destroy_works_from_state_alone_and_deletes_dependents_first() {
    let world = World::default();
    deploy(&world, &v1);
    world.take_log();
    // A fresh engine: no program, only the state and the providers.
    let (plan, report) = run(&world.engine(), None).unwrap();
    assert!(plan.is_destroy());
    assert_eq!(plan.steps().iter().map(|s| s.action).collect::<Vec<_>>(), [Action::Delete; 3]);
    assert!(report.succeeded(), "{report:#?}");
    let log = world.take_log();
    let at = |entry: &str| log.iter().position(|l| l == entry).unwrap();
    assert!(at("delete function thumbs") < at("delete bucket photos"), "{log:?}");
    assert!(log.contains(&"delete bucket logs".to_owned()));
    assert!(world.cloud.shape().is_empty());
    assert!(world.rows().is_empty());
}

#[test]
fn a_failure_blocks_its_dependents_and_defers_deletes() {
    let world = World::default();
    deploy(&world, &v1);
    world.take_log();
    let next = |stack: &mut Stack| {
        let photos = stack.add("photos", Bucket { tags: vec!["x".into()], ..Bucket::new("eu") });
        stack.add("thumbs", Function { bucket: photos.output("id"), memory: 256 });
        stack.add("extra", Bucket::new("eu"));
    };
    world.cloud.fail(Op::Reconcile, "photos", When::Before);
    let (_, report) = deploy(&world, &next);
    assert!(!report.succeeded());
    assert_eq!(
        results(&report),
        [
            (
                "photos",
                Action::Update,
                StepResult::Failed("injected Reconcile fault (Before) on photos".into())
            ),
            ("thumbs", Action::Update, StepResult::Blocked { by: "photos".into() }),
            ("extra", Action::Create, StepResult::Done),
            ("logs", Action::Delete, StepResult::Deferred),
        ]
    );
    assert_eq!(world.take_log(), ["create bucket extra"]);
    // The failed update is left in `updating`, with what it was updating from.
    let photos = world.row("photos");
    assert_eq!(photos.status, Status::Updating);
    assert_eq!(photos.prior.unwrap().props["tags"], json!([]));

    let (plan, report) = deploy(&world, &next);
    assert_eq!(plan.steps()[0].resuming, Some(Status::Updating));
    assert!(report.succeeded(), "{report:#?}");
    assert_eq!(
        world.take_log(),
        ["update bucket photos", "update function thumbs", "delete bucket logs"]
    );
    assert_settled(&world, Some(&next));
}

#[test]
fn independent_steps_run_concurrently_up_to_the_limit() {
    let six = |stack: &mut Stack| {
        for i in 0..6 {
            stack.add(&format!("b{i}"), Bucket::new("eu"));
        }
    };
    let world = World::default();
    let (_, report) = run(&world.engine().with_concurrency(2), Some(&six)).unwrap();
    assert!(report.succeeded());
    assert_eq!(world.cloud.max_in_flight.get(), 2);

    let world = World::default();
    let (_, report) = run(&world.engine(), Some(&six)).unwrap();
    assert!(report.succeeded());
    assert_eq!(world.cloud.max_in_flight.get(), 6);
}

#[test]
fn outputs_resolve_after_apply_and_from_state() {
    let world = World::default();
    let (_, report) = deploy(&world, &v1);
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    v1(&mut stack);
    let outputs = session.outputs(&stack).block_on().unwrap();
    assert_eq!(outputs, report.outputs);
    assert!(outputs["photos_url"].as_str().unwrap().starts_with("https://app-test-photos-"));
}

// ---- crashes and faults -------------------------------------------------------------------

#[test]
fn a_crash_after_the_provider_created_something_does_not_duplicate_it() {
    let world = World::default();
    let program = |stack: &mut Stack| {
        stack.add("photos", Bucket::new("eu"));
    };
    // One write succeeds (the `creating` row), the provider creates the bucket, then the write
    // recording `created` fails: the process "dies" with the bucket made but not recorded.
    let crashed = run(&world.engine_on(Crashing::after(&world.store, 1)), Some(&program));
    assert!(matches!(crashed, Err(Error::Store(_))), "{crashed:?}");
    let row = world.row("photos");
    assert_eq!((row.status, row.attrs.clone()), (Status::Creating, None));
    assert_eq!(world.cloud.buckets.borrow().len(), 1);

    let (plan, report) = deploy(&world, &program);
    assert_eq!(plan.steps()[0].resuming, Some(Status::Creating));
    assert!(report.succeeded(), "{report:#?}");
    // Same instance id, so the same name: the provider found the bucket instead of making another.
    assert_eq!(world.row("photos").instance_id, row.instance_id);
    assert_eq!(world.cloud.buckets.borrow().len(), 1);
    assert_eq!(world.log(), ["create bucket photos", "update bucket photos"]);
    assert_settled(&world, Some(&program));
}

fn photos(stack: &mut Stack) {
    stack.add("photos", Bucket::new("eu"));
}

fn assert_refused<T: std::fmt::Debug>(result: Result<T, Error>) {
    let error = result.unwrap_err();
    assert!(matches!(&error, Error::Invalid(_)) && error.to_string().contains("bucket policy"));
}

#[test]
fn preflight_catches_new_missing_and_interrupted_creates() {
    let world = World::default();
    world.cloud.refuse_bucket.set(Some(|v| {
        !v.resolved && v.row.is_none() && v.desired.is_some_and(|p| p.region == "eu")
    }));
    assert_refused(run(&world.engine(), Some(&photos)));
    assert!(world.rows().is_empty());

    world.cloud.refuse_bucket.set(None);
    world.cloud.fail(Op::Reconcile, "photos", When::After);
    assert!(!deploy(&world, &photos).1.succeeded());
    let pending = world.row("photos");
    world.cloud.refuse_bucket.set(Some(|v| {
        v.resolved
            && v.row.is_some_and(|r| r.status == Status::Creating && r.props["region"] == "eu")
    }));
    world.take_log();
    assert!(!deploy(&world, &photos).1.succeeded());
    assert_eq!(world.row("photos"), pending);
    assert!(world.log().is_empty());

    world.cloud.refuse_bucket.set(None);
    assert!(deploy(&world, &photos).1.succeeded());
    world.cloud.buckets.borrow_mut().clear();
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    photos(&mut stack);
    let options = PlanOptions { refresh: true, ..Default::default() };
    world
        .cloud
        .refuse_bucket
        .set(Some(|v| v.operation == Action::Create && v.row.is_some_and(|r| r.attrs.is_some())));
    assert_refused(session.plan_with_options(&stack, &[], options).block_on());
}

#[test]
fn preflight_checks_resolved_references_before_creating_the_row() {
    let world = World::default();
    world
        .cloud
        .refuse_function
        .set(Some(|v| v.resolved && v.desired.is_some_and(|p| p.bucket.get().is_ok())));
    let (_, report) = deploy(&world, &v1);
    assert!(report.steps.iter().any(|s| {
        s.fqn == "thumbs"
            && matches!(&s.result, StepResult::Failed(e) if e.contains("function policy"))
    }));
    assert!(world.rows().iter().all(|r| r.fqn != "thumbs"));
    assert!(world.cloud.functions.borrow().is_empty());
}

#[test]
fn preflight_sees_the_last_success_and_the_pending_update_after_a_lost_ack() {
    let world = World::sealed();
    deploy(&world, &photos);
    let update = |s: &mut Stack| {
        s.add("photos", Bucket { tags: vec!["pending".into()], ..Bucket::new("eu") });
    };
    world.cloud.fail(Op::Reconcile, "photos", When::After);
    assert!(!deploy(&world, &update).1.succeeded());
    let before = world.row("photos");
    world.take_log();
    world.cloud.refuse_bucket.set(Some(|v| {
        v.row.is_some_and(|r| {
            r.props["tags"] == json!(["pending"])
                && r.prior.as_ref().is_some_and(|p| p.props["tags"] == json!([]))
        })
    }));
    assert_refused(run(&world.engine(), Some(&update)));
    world.cloud.refuse_bucket.set(Some(|v| {
        v.resolved && v.row.is_some_and(|r| r.prior.is_some() && r.status == Status::Updating)
    }));
    assert!(!deploy(&world, &photos).1.succeeded());
    assert_eq!(world.row("photos"), before);
    assert!(world.log().is_empty());
    world.cloud.refuse_bucket.set(None);
    assert!(deploy(&world, &update).1.succeeded());
}

#[test]
fn preflight_blocks_resumed_replacement_and_cleanup_before_deleting_any_copy() {
    for (fixed, writes) in [(true, 1), (false, 1), (false, 2)] {
        let world = World::default();
        let program = |region: &'static str| {
            move |s: &mut Stack| {
                let name = fixed.then(|| "archive".into());
                s.add("archive", Bucket { name, ..Bucket::new(region) });
            }
        };
        deploy(&world, &program("eu"));
        let crash = world.engine_on(Crashing::after(&world.store, writes));
        assert!(matches!(run(&crash, Some(&program("us"))), Err(Error::Store(_))));
        let before = world.row("archive");
        world.take_log();
        world.cloud.refuse_bucket.set(Some(|v| {
            v.row.is_some_and(|r| {
                r.props["region"] == "us" && r.old.iter().any(|g| g.props["region"] == "eu")
            })
        }));
        assert_refused(run(&world.engine(), Some(&program("us"))));
        world.cloud.refuse_bucket.set(Some(|v| {
            v.resolved
                && matches!(v.operation, Action::Replace { .. } | Action::Cleanup { .. })
                && v.row.is_some_and(|r| r.old.iter().any(|g| g.props["region"] == "eu"))
        }));
        assert!(!deploy(&world, &program("us")).1.succeeded());
        assert_eq!(world.row("archive"), before);
        assert!(world.log().is_empty());
        world.cloud.refuse_bucket.set(None);
        assert!(deploy(&world, &program("us")).1.succeeded());
        assert_eq!(world.cloud.shape(), ["bucket us []"]);
    }
}

#[test]
fn preflight_covers_removal_destroy_and_redeclaration_during_delete() {
    let world = World::default();
    deploy(&world, &photos);
    let before = world.row("photos");
    world.cloud.refuse_bucket.set(Some(|v| v.desired.is_none() && v.row.is_some()));
    assert_refused(run(&world.engine(), Some(&|_| {})));
    assert_refused(run(&world.engine(), None));
    world.cloud.refuse_bucket.set(Some(|v| v.resolved && v.operation == Action::Delete));
    assert!(!deploy(&world, &|_| {}).1.succeeded());
    assert_eq!(world.row("photos"), before);
    world.cloud.refuse_bucket.set(None);
    world.cloud.fail(Op::Delete, "photos", When::After);
    assert!(!deploy(&world, &|_| {}).1.succeeded());
    let deleting = world.row("photos");
    world.cloud.refuse_bucket.set(Some(|v| v.row.is_some_and(|r| r.status == Status::Deleting)));
    assert_refused(run(&world.engine(), Some(&photos)));
    assert_refused(run(&world.engine(), None));
    assert_eq!(world.row("photos"), deleting);
    world.cloud.refuse_bucket.set(None);
    assert!(run(&world.engine(), None).unwrap().1.succeeded());
    assert!(world.rows().is_empty());
}

#[test]
fn preflight_can_refuse_forgetting_a_retained_row_or_adopting_its_resource() {
    let world = World::default();
    let program = |s: &mut Stack| {
        let bucket = s.add("photos", Bucket { name: Some("fixed".into()), ..Bucket::new("eu") });
        s.retain(&bucket);
    };
    deploy(&world, &program);
    world.cloud.refuse_bucket.set(Some(|v| v.operation == Action::Forget));
    assert_refused(run(&world.engine(), Some(&|_| {})));
    world.cloud.refuse_bucket.set(Some(|v| v.operation == Action::Adopt && !v.resolved));
    assert!(deploy(&world, &|_| {}).1.succeeded());
    world.take_log();
    assert_refused(run(&world.engine(), Some(&program)));
    assert!(world.rows().is_empty());
    assert!(world.log().is_empty());
}

#[test]
fn preflight_checks_nuke_again_before_deleting_rows_or_listed_resources() {
    let world = World::default();
    deploy(&world, &photos);
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    for tracked in [true, false] {
        if !tracked {
            session.forget("photos").block_on().unwrap();
        }
        world.cloud.refuse_bucket.set(Some(|v| v.row.is_some() || v.listed.is_some()));
        assert_refused(session.plan_nuke(NukeOptions::default()).block_on());
        world.cloud.refuse_bucket.set(Some(|v| v.resolved));
        let nuke = session.plan_nuke(NukeOptions::default()).block_on().unwrap();
        assert_refused(session.nuke(&nuke).block_on());
        assert_eq!(world.cloud.buckets.borrow().len(), 1);
    }
}

/// Crash the store at every write of every step of the script, restart, and finish the script.
/// Every recovery must converge to exactly what an uncrashed run builds: nothing duplicated,
/// nothing leaked, and nothing left to do.
#[test]
fn every_crash_point_recovers() {
    // Every write of the script: v1 creates 3 resources (2 writes each: `creating`, `created`);
    // v2 replaces (2), updates (2), creates (2), cleans up the old copy (1) and deletes an orphan
    // (`deleting`, then the row's removal: 2); v3's delete-first replace writes `replacing`, the
    // old copy's removal and `created` (3); destroy deletes 3 resources (2 each). v1 and v2
    // then write the outputs record (v1 publishes `photos_url`, v2 nothing); v3 leaves v2's
    // record alone, as it holds the same; destroy deletes it before its first step.
    assert_eq!(every_crash_point_recovers_in(World::default), (6 + 1) + (9 + 1) + 3 + (1 + 6));
}

/// The same over a sealed store: the first write of the script also seals the stage.
#[test]
fn every_crash_point_recovers_sealed() {
    // Sealed, v1's first write is the keyring of the stage it seals.
    assert_eq!(every_crash_point_recovers_in(World::sealed), (6 + 1) + (9 + 1) + 3 + (1 + 6) + 1);
}

/// Fail every provider call of every step, before it takes effect and after (the answer lost),
/// then rerun: each must converge like an unfaulted run.
#[test]
fn every_provider_failure_recovers_on_the_next_run() {
    // Distinct provider calls: v1 reconciles 3; v2 reconciles 3 and deletes 2 (the old photos
    // copy, logs); v3 reconciles and deletes archive; destroy deletes 3. Each fails two ways.
    assert_eq!(every_provider_failure_recovers_in(World::default), 2 * (3 + 5 + 2 + 3));
}

#[test]
fn every_provider_failure_recovers_on_the_next_run_sealed() {
    assert_eq!(every_provider_failure_recovers_in(World::sealed), 2 * (3 + 5 + 2 + 3));
}

// ---- validation, locking and state --------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Unregistered {}

impl Resource for Unregistered {
    const TYPE: &'static str = "Fake.Unregistered";
    type Attrs = ();
}

#[test]
fn invalid_stacks_are_refused_with_every_problem_at_once() {
    let world = World::default();
    let mut elsewhere = Stack::new(stage());
    let foreign = elsewhere.add("elsewhere", Bucket::new("eu"));
    let bad = |stack: &mut Stack| {
        stack.add("a b", Bucket::new("eu"));
        stack.add("dup", Bucket::new("eu"));
        stack.add("dup", Bucket::new("eu"));
        stack.add("stray", Function { bucket: foreign.output("id"), memory: 1 });
        stack.add("odd", Unregistered {});
    };
    let Err(Error::Invalid(errors)) = run(&world.engine(), Some(&bad)) else {
        panic!("expected an invalid stack");
    };
    let expected = [
        "invalid resource id \"a b\"",
        "\"dup\" is declared twice",
        "references \"elsewhere\" from another evaluation",
        "no provider is registered for Fake.Unregistered",
    ];
    assert_eq!(errors.len(), expected.len(), "{errors:#?}");
    for (error, expected) in errors.iter().zip(expected) {
        assert!(error.contains(expected), "{error:?} lacks {expected:?}");
    }

    // A resource cannot change type under the same id.
    deploy(&world, &|stack: &mut Stack| {
        stack.add("thing", Bucket::new("eu"));
    });
    let retyped = |stack: &mut Stack| {
        let other = stack.add("other", Bucket::new("eu"));
        stack.add("thing", Function { bucket: other.output("id"), memory: 1 });
    };
    let Err(Error::Invalid(errors)) = run(&world.engine(), Some(&retyped)) else {
        panic!("expected an invalid stack");
    };
    assert!(errors[0].contains("is a Fake.Bucket in state but is declared as a Fake.Function"));

    // Deleting needs the provider of the type in state.
    let bare = gesta_iac::Engine::new(&world.store, Providers::new());
    let Err(Error::Invalid(errors)) = run(&bare, None) else {
        panic!("expected a refusal");
    };
    assert!(errors[0].contains("it is needed to delete it"), "{errors:?}");
}

#[test]
fn stale_plans_and_plans_for_other_stages_are_refused() {
    let world = World::default();
    deploy(&world, &v1);
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    v2(&mut stack);
    let plan = session.plan(&stack).block_on().unwrap();
    // Someone changes the state behind the plan's back.
    let mut row = world.row("logs");
    row.props["tags"] = json!(["changed"]);
    world.put_row(&row);
    let stale = pollster::block_on(session.apply(&plan));
    assert!(matches!(stale, Err(Error::StalePlan)), "{stale:?}");

    let other = Stack::new(StageAddress::in_default("app", "other").unwrap());
    assert!(matches!(session.plan(&other).block_on(), Err(Error::WrongStage { .. })));
}

#[test]
fn a_stage_is_locked_while_a_session_is_open() {
    let world = World::default();
    let engine = world.engine();
    let first = engine.open(&stage()).block_on().unwrap();
    match engine.open(&stage()).block_on() {
        Err(StoreError::Locked { holder, .. }) => assert!(holder.starts_with("process ")),
        other => panic!("expected the stage to be locked, got {other:?}"),
    }
    // Other stages are independent.
    let other = StageAddress::in_default("app", "other").unwrap();
    drop(engine.open(&other).block_on().unwrap());
    drop(first);
    assert!(engine.open(&stage()).block_on().is_ok());
}

#[test]
fn local_state_files_round_trip_and_lock_across_stores() {
    let dir = TempDir::new("local");
    let world = World::default();
    let nested = |stack: &mut Stack| {
        let photos = stack.add("media/photos", Bucket::new("eu"));
        stack.add("media/thumbs", Function { bucket: photos.output("id"), memory: 128 });
    };
    let (_, report) = run(&world.engine_on(LocalFileStore::new(&*dir)), Some(&nested)).unwrap();
    assert!(report.succeeded(), "{report:#?}");

    let stage_dir = dir.join("app").join("test");
    let mut files: Vec<String> = std::fs::read_dir(&stage_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(files, [".outputs.json", "media.photos.json", "media.thumbs.json"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode =
            std::fs::metadata(stage_dir.join("media.photos.json")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    // A second store on the same directory sees the same state, and the same lock.
    let (store_a, store_b) = (LocalFileStore::new(&*dir), LocalFileStore::new(&*dir));
    let rows = world.engine_on(&store_b).read(&stage()).block_on().unwrap();
    assert_eq!(
        rows.iter().map(|r| r.fqn.as_str()).collect::<Vec<_>>(),
        ["media/photos", "media/thumbs"]
    );
    assert_eq!(
        store_b.list(&stage()).block_on().unwrap().keys().collect::<Vec<_>>(),
        ["media/photos", "media/thumbs"]
    );
    let lock = store_a.lock(&stage(), "first").block_on().unwrap();
    assert!(stage_dir.join(".lock").exists());
    match store_b.lock(&stage(), "second").block_on() {
        Err(StoreError::Locked { holder, .. }) => assert_eq!(holder, "first"),
        other => panic!("expected a lock conflict, got {other:?}"),
    }
    drop(lock);
    assert!(!stage_dir.join(".lock").exists());

    // A lock left by a run that died can be removed.
    std::mem::forget(store_a.lock(&stage(), "crashed run").block_on().unwrap());
    assert!(store_b.lock(&stage(), "next").block_on().is_err());
    assert_eq!(store_b.force_unlock(&stage()).block_on().unwrap().as_deref(), Some("crashed run"));
    drop(store_b.lock(&stage(), "next").block_on().unwrap());

    let engine = world.engine_on(LocalFileStore::new(&*dir));
    let (plan, _) = run(&engine, Some(&nested)).unwrap();
    assert!(!plan.has_changes(), "{plan}");
    let (_, report) = run(&engine, None).unwrap();
    assert!(report.succeeded());
    assert!(LocalFileStore::new(&*dir).list(&stage()).block_on().unwrap().is_empty());
}

#[test]
fn rows_from_a_newer_format_are_refused() {
    let dir = TempDir::new("format");
    let store = LocalFileStore::new(&*dir);
    let world = World::default();
    run(
        &world.engine_on(&store),
        Some(&|stack: &mut Stack| {
            stack.add("photos", Bucket::new("eu"));
        }),
    )
    .unwrap();
    let path = dir.join("app/test/photos.json");
    let mut row: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    row["format"] = json!(gesta_iac::STATE_FORMAT + 1);
    std::fs::write(&path, row.to_string()).unwrap();
    let refused = world.engine_on(&store).read(&stage()).block_on();
    assert!(matches!(refused, Err(StoreError::Corrupt { .. })), "{refused:?}");
}

#[test]
fn plans_print_what_will_happen() {
    let world = World::default();
    deploy(&world, &v1);
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    v2(&mut stack);
    let text = session.plan(&stack).block_on().unwrap().to_string();
    for line in [
        "Plan for default/app/test:",
        "± replace",
        "~ update                     thumbs   Fake.Function  (known after apply: photos.id)",
        "+ create",
        "- delete",
        "1 to create, 1 to update, 1 to replace, 1 to delete, 0 unchanged.",
    ] {
        assert!(text.contains(line), "{line:?} missing from:\n{text}");
    }
    // Memory stores are per-stage too.
    assert!(MemoryStore::new().list(&stage()).block_on().unwrap().is_empty());
}

// ---- the plan is a ceiling ----------------------------------------------------------------

fn trigger_on(region: &'static str) -> impl Fn(&mut Stack) {
    move |stack: &mut Stack| {
        let photos = stack.add("photos", Bucket::new(region));
        stack.add("on_upload", Trigger { bucket: photos.output("id"), event: "put".into() });
    }
}

#[test]
fn an_update_that_turns_out_to_be_a_replace_is_refused_until_planned() {
    // The trigger provider gives up on a bucket id it cannot see yet, so the plan says update.
    let world = World::default();
    deploy(&world, &trigger_on("eu"));
    let trigger_before = world.row("on_upload");
    world.take_log();

    // photos moves region: a replace, so its new id is only known once it is made.
    let (plan, report) = deploy(&world, &trigger_on("us"));
    assert_eq!(
        steps(&plan),
        [("photos", Action::Replace { delete_first: false }), ("on_upload", Action::Update)]
    );
    let unknown: Vec<String> = plan.steps()[1].unknown.iter().map(ToString::to_string).collect();
    assert_eq!(unknown, ["photos.id"]);
    assert_eq!(
        results(&report),
        [
            ("photos", Action::Replace { delete_first: false }, StepResult::Done),
            (
                "on_upload",
                Action::Update,
                StepResult::ExceedsPlan {
                    needs: Action::Replace { delete_first: false },
                    destroys: Vec::new()
                }
            ),
            ("photos", Action::Cleanup { delete: 1, forget: 0 }, StepResult::Deferred),
        ]
    );
    // The trigger was not touched, and the old bucket it still uses is kept.
    assert_eq!(world.take_log(), ["create bucket photos"]);
    assert_eq!(world.row("on_upload"), trigger_before);
    assert_eq!(
        world.cloud.shape(),
        ["bucket eu []", "bucket us []", "trigger put -> bucket in eu"]
    );

    // The next plan knows the new id and shows the replace.
    let (plan, report) = deploy(&world, &trigger_on("us"));
    assert_eq!(
        steps(&plan),
        [
            ("photos", Action::Noop),
            ("on_upload", Action::Replace { delete_first: false }),
            ("photos", Action::Cleanup { delete: 1, forget: 0 }),
        ]
    );
    assert!(plan.steps()[1].unknown.is_empty());
    assert!(report.succeeded(), "{report:#?}");
    // The fake refuses to delete a bucket a trigger is on, so this order is enforced.
    assert_eq!(
        world.take_log(),
        ["create trigger on_upload", "delete trigger on_upload", "delete bucket photos"]
    );
    assert_eq!(world.cloud.shape(), ["bucket us []", "trigger put -> bucket in us"]);
    assert_settled(&world, Some(&trigger_on("us")));
}

#[test]
fn a_provider_can_plan_a_replace_for_a_value_it_cannot_see_yet() {
    // The trigger provider assumes an id it cannot see yet is a different bucket.
    let world = World::default();
    world.unknowns.set(Unknowns::Replace);
    deploy(&world, &trigger_on("eu"));
    world.take_log();

    let (plan, report) = deploy(&world, &trigger_on("us"));
    assert_eq!(
        steps(&plan),
        [
            ("photos", Action::Replace { delete_first: false }),
            ("on_upload", Action::Replace { delete_first: true }),
        ]
    );
    assert!(report.succeeded(), "{report:#?}");
    // With the id known, the replace no longer needs to delete first: less than planned is fine.
    assert_eq!(
        results(&report)[1],
        ("on_upload", Action::Replace { delete_first: false }, StepResult::Done)
    );
    assert_eq!(
        world.take_log(),
        [
            "create bucket photos",
            "create trigger on_upload",
            "delete trigger on_upload",
            "delete bucket photos"
        ]
    );
    assert_settled(&world, Some(&trigger_on("us")));
}

/// A trigger on the bucket a function writes to. A function's `bucket` attribute is not stable,
/// so while the function is updated the plan cannot know it.
fn chained(memory: u32) -> impl Fn(&mut Stack) {
    move |stack: &mut Stack| {
        let photos = stack.add("photos", Bucket::new("eu"));
        let thumbs = stack.add("thumbs", Function { bucket: photos.output("id"), memory });
        stack.add("on_upload", Trigger { bucket: thumbs.output("bucket"), event: "put".into() });
    }
}

#[test]
fn a_step_can_turn_out_to_need_less_than_planned() {
    let world = World::default();
    world.unknowns.set(Unknowns::Replace);
    deploy(&world, &chained(128));
    world.take_log();

    let (plan, report) = deploy(&world, &chained(256));
    assert_eq!(
        steps(&plan),
        [
            ("photos", Action::Noop),
            ("thumbs", Action::Update),
            ("on_upload", Action::Replace { delete_first: true }),
        ]
    );
    assert!(report.succeeded(), "{report:#?}");
    assert_eq!(results(&report)[2], ("on_upload", Action::Noop, StepResult::Done));
    assert_eq!(world.take_log(), ["update function thumbs"]);
    assert_settled(&world, Some(&chained(256)));
}
