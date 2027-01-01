//! `state migrate`: a stage moved between stores byte for byte, every crash converging, and runs
//! against the store it left refused.

mod support;

use std::cell::Cell;

use gesta_iac::{Action, LocalFileStore, MemoryStore, Op, StateStore, StoreError, migrate};
use pollster::FutureExt as _;
use support::{
    TempDir, World, deploy, every_crash_while_migrating_converges_in, held, run, stage, v1, v2,
};

const FROM: &str = "memory:a";
const TO: &str = "memory:b";

/// A sealed world deployed to v1: rows, a keyring and an outputs record.
fn deployed() -> World {
    let world = World::sealed();
    deploy(&world, &v1);
    world
}

#[test]
fn a_migrate_moves_the_stage_and_the_source_refuses_runs() {
    let world = deployed();
    let before = held(&world.store);
    let target = MemoryStore::new();
    let moved = migrate(&world.store, FROM, &target, TO, &stage()).block_on().unwrap();
    assert_eq!(moved.rows, before.0.len());
    assert_eq!(held(&target), before, "copied byte for byte");
    assert_eq!(target.moved(&stage()).block_on().unwrap(), None);
    let (rows, _, outputs) = held(&world.store);
    assert!(rows.is_empty() && outputs.is_none(), "the source's state is gone");
    assert_eq!(world.store.moved(&stage()).block_on().unwrap().as_deref(), Some(TO));

    let refused = world.engine().open(&stage()).block_on().unwrap_err();
    assert!(matches!(refused, StoreError::Moved { .. }));
    assert_eq!(refused.to_string(), "default/app/test moved to memory:b; set GESTA_STATE=memory:b");

    // The target's log starts at its migrated entry: nothing before it is restorable.
    let history = target.history(&stage(), None, 100).block_on().unwrap().unwrap();
    let migrated = history.entries.iter().find(|e| e.op == Op::Migrated).unwrap();
    assert_eq!(migrated.bytes.as_deref(), Some(FROM.as_bytes()));
    assert_eq!(history.restorable_from, Some(migrated.seq));
    let engine = world.engine_on(&target);
    let session = engine.open(&stage()).block_on().unwrap();
    let refused = session.plan_restore(migrated.seq - 1).block_on().unwrap_err();
    assert_eq!(
        refused.to_string(),
        format!(
            "the log of default/app/test rebuilds it from seq {} on; seq {} is older than its window",
            migrated.seq,
            migrated.seq - 1
        )
    );
    let restore = session.plan_restore(migrated.seq).block_on().unwrap();
    assert!(restore.is_empty(), "the stage is as it was at its migrated entry");
    session.close().block_on().unwrap();
    drop(engine);

    // The stage carries on in the target: v2 updates what v1 made, in the same cloud.
    let (plan, report) = run(&world.engine_on(&target), Some(&v2)).unwrap();
    assert!(report.succeeded() && plan.has_changes());
    assert!(plan.steps().iter().all(|s| s.action != Action::Create || s.fqn == "archive"));
}

#[test]
fn migrating_back_clears_the_marker() {
    let world = deployed();
    let before = held(&world.store);
    let elsewhere = TempDir::new("migrate-back");
    let local = LocalFileStore::new(elsewhere.join("state"));
    migrate(&world.store, FROM, &local, "local", &stage()).block_on().unwrap();
    assert_eq!(held(&local), before);
    migrate(&local, "local", &world.store, FROM, &stage()).block_on().unwrap();
    assert_eq!(held(&world.store), before);
    assert_eq!(world.store.moved(&stage()).block_on().unwrap(), None);
    assert_eq!(local.moved(&stage()).block_on().unwrap().as_deref(), Some(FROM));
    deploy(&world, &v2);
}

#[test]
fn a_target_that_holds_the_stage_is_refused_and_nothing_changes() {
    let world = deployed();
    let other = World::sealed();
    deploy(&other, &v2);
    let (source, target) = (held(&world.store), held(&other.store));
    let error = migrate(&world.store, FROM, &other.store, TO, &stage()).block_on().unwrap_err();
    assert_eq!(
        error.to_string(),
        "default/app/test already holds state in memory:b; migrate moves a stage only into a store \
         where it holds none"
    );
    assert_eq!((held(&world.store), held(&other.store)), (source, target));
    assert_eq!(world.store.moved(&stage()).block_on().unwrap(), None);
}

#[test]
fn a_stage_with_no_state_is_not_migrated() {
    let error = migrate(&MemoryStore::new(), FROM, &MemoryStore::new(), TO, &stage())
        .block_on()
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "default/app/test holds no state in memory:a; nothing to migrate"
    );
}

/// Crash the migrate after each of its writes, to either store, then run it again.
#[test]
fn every_crash_while_migrating_converges() {
    let rows = held(&deployed().store).0.len();
    let memory = || World::sealed();
    let local_dir = TempDir::new("migrate-crash-local");
    let n = Cell::new(0);
    let local = || {
        n.set(n.get() + 1);
        LocalFileStore::new(local_dir.join(format!("s{}", n.get())))
    };
    // Each write of the migrate: two markers, the keyring, each row, the outputs record, the
    // migrated entry, the cleared marker, then each source row and the outputs record deleted.
    let writes = 7 + 2 * rows;
    let crashes = every_crash_while_migrating_converges_in(memory, FROM, MemoryStore::new, TO);
    assert_eq!(crashes, writes);
    let crashes = every_crash_while_migrating_converges_in(memory, FROM, local, "local");
    assert_eq!(crashes, writes);
    let crashes = every_crash_while_migrating_converges_in(
        || World::sealed_on(local()),
        "local",
        MemoryStore::new,
        TO,
    );
    assert_eq!(crashes, writes);
}
