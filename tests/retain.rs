//! The removal policy: `retain` forgets a resource instead of deleting it, and `state forget`
//! forgets one row. Rows carry the policy in state format 2.

mod support;

use gesta_iac::{Action, Forgot, Removal, Stack, StateStore, StoreError};
use pollster::FutureExt as _;
use serde_json::json;
use support::*;

fn retained(stack: &mut Stack) {
    let photos = stack.add("photos", Bucket::new("eu"));
    stack.retain(&photos);
    stack.add("logs", Bucket::new("us"));
}

fn action(plan: &gesta_iac::Plan, fqn: &str) -> Action {
    plan.steps().iter().find(|s| s.fqn == fqn).map(|s| s.action).unwrap_or(Action::Noop)
}

/// A row's stored bytes, as JSON (the world is not sealed).
fn raw(world: &World, fqn: &str) -> serde_json::Value {
    let rows = world.store.list(&stage()).block_on().unwrap();
    let (_, bytes) = rows.into_iter().find(|(f, _)| f == fqn).unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn a_retained_resource_no_longer_declared_is_forgotten_not_deleted() {
    let world = World::default();
    deploy(&world, &retained);
    assert_eq!(world.row("photos").removal, Removal::Retain);
    assert_eq!(world.row("logs").removal, Removal::Destroy);
    world.take_log();

    let only_logs = |stack: &mut Stack| {
        stack.add("logs", Bucket::new("us"));
    };
    let (plan, report) = deploy(&world, &only_logs);
    assert_eq!(action(&plan, "photos"), Action::Forget);
    assert!(plan.to_string().contains("- forget"), "{plan}");
    assert!(plan.to_string().contains("1 to forget"), "{plan}");
    assert!(report.succeeded(), "{report:?}");
    // No provider was called, the row is gone, and the bucket is still in the cloud.
    assert!(world.take_log().is_empty());
    assert_eq!(world.rows().iter().map(|r| r.fqn.as_str()).collect::<Vec<_>>(), ["logs"]);
    assert_eq!(world.cloud.shape(), ["bucket eu []", "bucket us []"]);
    assert_settled(&world, Some(&only_logs));
}

#[test]
fn destroy_forgets_retained_resources_and_deletes_the_rest() {
    let world = World::default();
    deploy(&world, &retained);
    let (plan, report) = run(&world.engine(), None).unwrap();
    assert_eq!(action(&plan, "photos"), Action::Forget);
    assert_eq!(action(&plan, "logs"), Action::Delete);
    assert!(report.succeeded(), "{report:?}");
    assert!(world.rows().is_empty());
    assert_eq!(world.cloud.shape(), ["bucket eu []"]);
}

#[test]
fn a_create_first_replace_of_a_retained_resource_forgets_its_old_copy() {
    let world = World::default();
    deploy(&world, &retained);
    world.take_log();
    // Moving the bucket replaces it, new copy first. Dropping `retain` in the same deploy does
    // not change the old copy's fate: it was retained when it was replaced.
    let moved = |stack: &mut Stack| {
        stack.add("photos", Bucket::new("us"));
        stack.add("logs", Bucket::new("us"));
    };
    let (plan, report) = deploy(&world, &moved);
    assert_eq!(action(&plan, "photos"), Action::Replace { delete_first: false });
    assert!(plan.to_string().contains("(forgets the old copy)"), "{plan}");
    assert!(report.succeeded(), "{report:?}");
    let cleanup = report.steps.iter().find(|s| matches!(s.action, Action::Cleanup { .. }));
    assert_eq!(cleanup.map(|s| s.action), Some(Action::Cleanup { delete: 0, forget: 1 }));
    assert!(!world.take_log().iter().any(|e| e.starts_with("delete")), "a copy was deleted");
    assert_eq!(world.cloud.shape(), ["bucket eu []", "bucket us []", "bucket us []"]);
    assert_eq!(world.row("photos").removal, Removal::Destroy);
    assert_settled(&world, Some(&moved));
}

#[test]
fn a_delete_first_replace_of_a_retained_resource_is_refused() {
    let world = World::default();
    let named = |region: &'static str| {
        move |stack: &mut Stack| {
            let photos =
                stack.add("photos", Bucket { name: Some("photos".into()), ..Bucket::new(region) });
            stack.retain(&photos);
        }
    };
    deploy(&world, &named("eu"));
    let error = run(&world.engine(), Some(&named("us"))).unwrap_err().to_string();
    assert!(
        error.contains(
            "\"photos\" is retained, and its change needs a delete-first replace, which deletes \
             its only copy"
        ),
        "{error}"
    );
    assert_eq!(world.cloud.shape(), ["bucket eu []"]);
}

#[test]
fn retain_and_protect_on_one_resource_is_a_stack_error() {
    let world = World::default();
    let both = |stack: &mut Stack| {
        let photos = stack.add("photos", Bucket::new("eu"));
        stack.protect(&photos);
        stack.retain(&photos);
    };
    let error = run(&world.engine(), Some(&both)).unwrap_err().to_string();
    assert!(error.contains("\"photos\" cannot be both protected and retained"), "{error}");
    assert!(world.rows().is_empty());
}

#[test]
fn deploying_without_retain_lifts_it_and_calls_no_provider() {
    let world = World::default();
    deploy(&world, &retained);
    world.take_log();
    let plain = |stack: &mut Stack| {
        stack.add("photos", Bucket::new("eu"));
        stack.add("logs", Bucket::new("us"));
    };
    let (plan, report) = deploy(&world, &plain);
    assert!(plan.has_changes());
    assert!(plan.to_string().contains("  unretain"), "{plan}");
    assert!(report.succeeded(), "{report:?}");
    assert!(world.take_log().is_empty());
    assert_eq!(world.row("photos").removal, Removal::Destroy);
    assert_settled(&world, Some(&plain));

    // And retaining it again is a no-op step too.
    let (plan, _) = deploy(&world, &retained);
    assert!(plan.to_string().contains("  retain "), "{plan}");
    assert!(world.take_log().is_empty());
    assert_eq!(world.row("photos").removal, Removal::Retain);
}

#[test]
fn forgetting_a_row_leaves_its_resources_in_the_cloud() {
    let world = World::default();
    let protected = |stack: &mut Stack| {
        let photos = stack.add("photos", Bucket::new("eu"));
        stack.protect(&photos);
        stack.add("logs", Bucket::new("us"));
    };
    deploy(&world, &protected);
    world.take_log();
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    assert_eq!(session.forget("logs").block_on().unwrap(), Forgot::Forgotten);
    assert_eq!(session.forget("logs").block_on().unwrap(), Forgot::Missing);
    // A protected row is refused: protection says it is never let go of.
    assert_eq!(session.forget("photos").block_on().unwrap(), Forgot::Protected);
    drop(session);
    assert!(world.take_log().is_empty());
    assert_eq!(world.rows().iter().map(|r| r.fqn.as_str()).collect::<Vec<_>>(), ["photos"]);
    assert_eq!(world.cloud.shape(), ["bucket eu []", "bucket us []"]);
}

#[test]
fn rows_are_written_in_format_2_and_a_format_1_protection_reads_as_protect() {
    let world = World::default();
    deploy(&world, &retained);
    assert_eq!(gesta_iac::STATE_FORMAT, 2);
    assert!(world.rows().iter().all(|r| r.format == 2));

    // A row as M6 to M10 wrote it: format 1, with `protected: true`.
    let mut row = serde_json::to_value(world.row("logs")).unwrap();
    let map = row.as_object_mut().unwrap();
    map.remove("removal");
    map.insert("format".into(), json!(1));
    map.insert("protected".into(), json!(true));
    world.store.put(&stage(), "logs", &serde_json::to_vec(&row).unwrap()).block_on().unwrap();
    assert_eq!(world.row("logs").removal, Removal::Protect);
    assert_eq!(world.row("logs").format, 1);

    // A deploy that rewrites it (lifting the protection) writes format 2.
    deploy(&world, &retained);
    let raw = raw(&world, "logs");
    assert_eq!((raw["format"].clone(), raw.get("protected")), (json!(2), None));
    assert_eq!(world.row("logs").removal, Removal::Destroy);
}

#[test]
fn a_rewritten_row_is_always_written_in_the_current_format() {
    // A format-1 row whose policy changes is rewritten as format 2, so an older binary refuses
    // the retain it cannot read rather than dropping it.
    let world = World::default();
    deploy(&world, &|stack: &mut Stack| {
        stack.add("photos", Bucket::new("eu"));
    });
    let mut row = serde_json::to_value(world.row("photos")).unwrap();
    row["format"] = json!(1);
    world.store.put(&stage(), "photos", &serde_json::to_vec(&row).unwrap()).block_on().unwrap();
    deploy(&world, &|stack: &mut Stack| {
        let photos = stack.add("photos", Bucket::new("eu"));
        stack.retain(&photos);
    });
    let raw = raw(&world, "photos");
    assert_eq!((raw["format"].clone(), raw["removal"].clone()), (json!(2), json!("retain")));
}

#[test]
fn every_crash_while_forgetting_converges() {
    // The run forgets the retained bucket's old copy after a create-first replace, and deletes an
    // undeclared one.
    let next = |stack: &mut Stack| {
        let photos = stack.add("photos", Bucket::new("us"));
        stack.retain(&photos);
    };
    let reference = World::default();
    deploy(&reference, &retained);
    deploy(&reference, &next);
    let expected = reference.cloud.shape();
    assert_eq!(expected, ["bucket eu []", "bucket us []"]);

    let mut crashes = 0;
    for writes in 0.. {
        let world = World::default();
        deploy(&world, &retained);
        let crashing = Crashing::after(&world.store, writes);
        match run(&world.engine_on(&crashing), Some(&next)) {
            Ok(_) if crashing.writes_left() > 0 => break,
            Ok(_) => {}
            Err(gesta_iac::Error::Store(StoreError::Io { .. })) => crashes += 1,
            Err(e) => panic!("crash after {writes} writes: {e}"),
        }
        let at = format!("crash after {writes} writes");
        let (_, report) = deploy(&world, &next);
        assert!(report.succeeded(), "{at}: {report:?}");
        assert_eq!(world.cloud.shape(), expected, "{at}");
        assert_settled(&world, Some(&next));

        // Destroy forgets the retained copy too, crashing or not.
        let crashing = Crashing::after(&world.store, writes);
        let _ = run(&world.engine_on(&crashing), None);
        run(&world.engine(), None).unwrap();
        assert!(world.rows().is_empty(), "{at}");
        assert_eq!(world.cloud.shape(), expected, "{at}");
    }
    assert!(crashes >= 3, "only {crashes} crashes");
}
