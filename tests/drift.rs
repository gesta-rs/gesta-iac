//! Reading the cloud: `drift` compares each settled row's attributes with what its provider reads
//! back, and `--refresh` plans from what it read.

mod support;

use gesta_iac::{Action, Owner, Stack, Status, Verdict};
use pollster::FutureExt as _;
use support::*;

/// The id `fqn`'s row recorded.
fn id(world: &World, fqn: &str) -> String {
    world.row(fqn).attrs.unwrap()["id"].as_str().unwrap().to_owned()
}

fn drift(world: &World) -> gesta_iac::Drift {
    world.engine().drift(&stage(), &[]).block_on().unwrap()
}

fn verdict(drift: &gesta_iac::Drift, fqn: &str) -> Verdict {
    drift.rows.iter().find(|r| r.fqn == fqn).unwrap().verdict.clone()
}

/// v1, then changes made outside gesta: photos tagged, thumbs given more memory, logs deleted.
fn drifted() -> World {
    let world = World::default();
    deploy(&world, &v1);
    let photos = id(&world, "photos");
    world.cloud.buckets.borrow_mut().get_mut(&photos).unwrap().tags = vec!["x".into()];
    let thumbs = id(&world, "thumbs");
    world.cloud.functions.borrow_mut().get_mut(&thumbs).unwrap().memory = 512;
    world.cloud.buckets.borrow_mut().remove(&id(&world, "logs"));
    world
}

#[test]
fn a_read_after_a_clean_deploy_equals_the_stored_attributes() {
    let world = World::default();
    deploy(&world, &v1);
    world.take_log();
    let drift = drift(&world);
    assert_eq!(drift.rows.len(), 3);
    assert!(drift.rows.iter().all(|r| r.verdict == Verdict::InSync && r.unchecked.is_empty()));
    assert_eq!(drift.exit_code(), 0);
    assert_eq!(
        drift.to_string(),
        "Drift for default/app/test:\n  in sync  logs    Fake.Bucket\n  in sync  photos  Fake.Bucket\n  \
         in sync  thumbs  Fake.Function\n3 in sync.\n"
    );
    // Reading changes nothing.
    assert!(world.take_log().is_empty());
}

#[test]
fn drift_reports_each_change_made_outside_gesta() {
    let world = drifted();
    let drift = drift(&world);
    assert_eq!(drift.exit_code(), 2);
    assert_eq!(verdict(&drift, "logs"), Verdict::Missing);
    assert_eq!(
        drift.to_string(),
        "Drift for default/app/test:\n  \
         missing  logs    Fake.Bucket\n  \
         drifted  photos  Fake.Bucket    tags: [] → [\"x\"]\n  \
         drifted  thumbs  Fake.Function  memory: 128 → 512\n\
         2 drifted, 1 missing. Repair with deploy --refresh.\n"
    );
}

#[test]
fn a_resource_whose_markers_name_someone_else_is_not_ours() {
    let world = World::default();
    deploy(&world, &v1);
    let photos = id(&world, "photos");
    world.cloud.buckets.borrow_mut().get_mut(&photos).unwrap().owner =
        Some("web/prod photos".into());
    let drift = drift(&world);
    assert_eq!(verdict(&drift, "photos"), Verdict::NotOurs(Owner::Other("web/prod photos".into())));
    assert_eq!(drift.exit_code(), 2);
    assert!(
        drift
            .to_string()
            .contains("  not ours  photos  Fake.Bucket    its markers name web/prod photos\n"),
        "{drift}"
    );
}

#[test]
fn unsettled_rows_are_listed_and_not_read() {
    let world = World::default();
    deploy(&world, &v1);
    let mut row = world.row("logs");
    row.status = Status::Creating;
    world.put_row(&row);
    world.cloud.fail(Op::Read, "logs", When::Before);
    let drift = drift(&world);
    assert_eq!(verdict(&drift, "logs"), Verdict::Unsettled(Status::Creating));
    assert_eq!(drift.exit_code(), 3);
    assert!(
        drift.to_string().contains(
            "  unsettled  logs    Fake.Bucket    left creating; the next deploy resumes it\n"
        ),
        "{drift}"
    );
}

#[test]
fn a_failed_read_is_reported_on_its_row_and_the_others_are_still_read() {
    let world = World::default();
    deploy(&world, &v1);
    world.cloud.fail(Op::Read, "photos", When::Before);
    let drift = drift(&world);
    assert!(matches!(verdict(&drift, "photos"), Verdict::Failed(e) if e.contains("injected Read")));
    assert_eq!(verdict(&drift, "thumbs"), Verdict::InSync);
    assert_eq!(drift.exit_code(), 1);
}

#[test]
fn attributes_a_row_has_never_recorded_are_unchecked_not_drifted() {
    // A row written before its provider observed `region` and `tags`.
    let world = World::default();
    deploy(&world, &v1);
    let mut row = world.row("photos");
    let attrs = row.attrs.as_mut().unwrap().as_object_mut().unwrap();
    attrs.remove("region");
    attrs.remove("tags");
    world.put_row(&row);
    let drift = drift(&world);
    let photos = drift.rows.iter().find(|r| r.fqn == "photos").unwrap();
    assert_eq!(
        (photos.verdict.clone(), photos.unchecked.clone()),
        (Verdict::InSync, vec!["region".to_owned(), "tags".to_owned()])
    );
    assert!(
        drift.to_string().contains("  in sync  photos  Fake.Bucket    unchecked: region, tags\n"),
        "{drift}"
    );
    assert_eq!(drift.exit_code(), 0);
}

#[test]
fn drift_takes_no_lock() {
    let world = World::default();
    deploy(&world, &v1);
    let engine = world.engine();
    let _held = engine.open(&stage()).block_on().unwrap();
    assert_eq!(drift(&world).exit_code(), 0);
}

// ---- refresh ------------------------------------------------------------------------------

fn planned(world: &World, program: &dyn Fn(&mut Stack), refresh: bool) -> gesta_iac::Plan {
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    program(&mut stack);
    let options = gesta_iac::PlanOptions { refresh, ..Default::default() };
    session.plan_with_options(&stack, &[], options).block_on().unwrap()
}

#[test]
fn a_plan_without_refresh_reads_nothing_and_sees_no_drift() {
    let world = drifted();
    let plan = planned(&world, &v1, false);
    assert!(!plan.has_changes(), "{plan}");
    assert!(!world.cloud.calls.borrow().iter().any(|(op, _)| *op == Op::Read));
}

#[test]
fn deploy_refresh_repairs_drift_and_recreates_what_is_missing_under_its_instance_id() {
    let world = drifted();
    let logs = world.row("logs").instance_id;
    let plan = planned(&world, &v1, true);
    let text = plan.to_string();
    let line = |fqn: &str| text.lines().find(|l| l.contains(fqn)).unwrap_or_default().to_owned();
    assert!(line("photos").starts_with("  ~ update "), "{text}");
    assert!(line("photos").ends_with(" photos  Fake.Bucket  (drifted: tags)"), "{text}");
    assert!(line("thumbs").ends_with(" thumbs  Fake.Function  (drifted: memory)"), "{text}");
    assert!(line("logs").starts_with("  + create "), "{text}");
    assert!(line("logs").ends_with(" logs    Fake.Bucket  (missing)"), "{text}");
    assert!(text.contains("\n  Refreshed 3 resources: 2 drifted, 1 missing.\n"), "{text}");
    assert_eq!(plan.steps().iter().find(|s| s.fqn == "logs").unwrap().action, Action::Create);

    let report = world.engine().open(&stage()).block_on().unwrap().apply(&plan).block_on().unwrap();
    assert!(report.succeeded(), "{report:?}");
    assert_eq!(world.row("logs").instance_id, logs);
    assert_eq!(drift(&world).exit_code(), 0);
    assert_settled(&world, Some(&v1));
}

#[test]
fn refresh_finds_a_resource_taken_over_by_someone_else_and_refuses_to_plan() {
    let world = World::default();
    deploy(&world, &v1);
    let photos = id(&world, "photos");
    world.cloud.buckets.borrow_mut().get_mut(&photos).unwrap().owner =
        Some("web/prod photos".into());
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    v1(&mut stack);
    let options = gesta_iac::PlanOptions { refresh: true, ..Default::default() };
    let error = session.plan_with_options(&stack, &[], options).block_on().unwrap_err().to_string();
    assert!(
        error.contains(
            "\"photos\" is no longer this stage's: its markers name web/prod photos; deploy with \
             --adopt to take it back"
        ),
        "{error}"
    );
}

#[test]
fn every_failure_of_deploy_refresh_converges_on_the_next_run() {
    // Each provider call of a refreshing deploy fails before and after it takes effect; the
    // next refreshing deploy repairs everything.
    let reference = drifted();
    let plan = planned(&reference, &v1, true);
    reference.engine().open(&stage()).block_on().unwrap().apply(&plan).block_on().unwrap();
    let calls: Vec<(Op, String)> = {
        let mut calls = reference.cloud.calls.borrow().clone();
        calls.sort_by_key(|(op, fqn)| (format!("{op:?}"), fqn.clone()));
        calls.dedup();
        calls
    };
    assert_eq!(calls.len(), 3 + 3, "{calls:?}");
    let expected = reference.cloud.shape();

    for (op, fqn) in &calls {
        for when in [When::Before, When::After] {
            let world = drifted();
            world.cloud.fail(*op, fqn, when);
            let at = format!("{op:?} {fqn} {when:?}");
            let engine = world.engine();
            let session = engine.open(&stage()).block_on().unwrap();
            let mut stack = session.stack().block_on();
            v1(&mut stack);
            let options = gesta_iac::PlanOptions { refresh: true, ..Default::default() };
            if let Ok(plan) = session.plan_with_options(&stack, &[], options).block_on() {
                session.apply(&plan).block_on().unwrap();
            }
            drop(session);
            let plan = planned(&world, &v1, true);
            let report =
                world.engine().open(&stage()).block_on().unwrap().apply(&plan).block_on().unwrap();
            assert!(report.succeeded(), "{at}: {report:?}");
            assert_eq!(world.cloud.shape(), expected, "{at}");
            assert_eq!(drift(&world).exit_code(), 0, "{at}");
        }
    }
}
