//! The version log through the engine: history read back, a restore and its undo.

mod support;

use gesta_iac::seal::{Key, StateKey};
use gesta_iac::{Error, Op, StateStore};
use pollster::FutureExt as _;
use support::*;

/// The newest seq of the stage's log.
fn latest(world: &World) -> u64 {
    let history = world.store.history(&stage(), None, 1).block_on().unwrap().unwrap();
    history.entries.first().map_or(0, |e| e.seq)
}

#[test]
fn a_restore_puts_the_rows_back_and_restoring_to_its_undo_seq_reverts_it() {
    for world in World::both() {
        deploy(&world, &v1);
        let (after_v1, at_v1) = (world.rows(), latest(&world));
        deploy(&world, &v2);
        let after_v2 = world.rows();
        let engine = world.engine();
        let session = engine.open(&stage()).block_on().unwrap();
        let restore = session.plan_restore(at_v1).block_on().unwrap();
        assert_eq!(restore.seq, at_v1);
        let changed: Vec<&str> = restore.changes.iter().map(|c| c.fqn.as_str()).collect();
        // v2 replaced photos, updated thumbs, created archive and deleted logs.
        assert_eq!(changed, ["archive", "logs", "photos", "thumbs"]);
        let archive = &restore.changes[0];
        assert!(archive.now.is_some() && archive.then.is_none(), "{archive:?}");
        session.restore(&restore).block_on().unwrap();
        assert_eq!(session.rows().block_on().unwrap(), after_v1);
        // The restore is logged like any write, so it can be undone.
        let undo = session.plan_restore(restore.undo).block_on().unwrap();
        session.restore(&undo).block_on().unwrap();
        assert_eq!(session.rows().block_on().unwrap(), after_v2);
        // Restoring to where the stage already is changes nothing.
        let latest = latest(&world);
        assert!(session.plan_restore(latest).block_on().unwrap().changes.is_empty());
    }
}

#[test]
fn a_restore_never_touches_the_keyring() {
    let world = World::sealed();
    deploy(&world, &v1);
    let at_v1 = latest(&world);
    let engine = world.engine();
    let mut session = engine.open(&stage()).block_on().unwrap();
    session.add_keys(&[&StateKey::new(Key::generate().unwrap())]).block_on().unwrap();
    let keyring = world.store.keyring(&stage()).block_on().unwrap();
    let restore = session.plan_restore(at_v1).block_on().unwrap();
    assert!(restore.changes.is_empty(), "only the keyring changed since: {restore:?}");
    session.restore(&restore).block_on().unwrap();
    assert_eq!(world.store.keyring(&stage()).block_on().unwrap(), keyring);
}

#[test]
fn a_restore_is_refused_outside_the_log_and_when_the_stage_changed() {
    let world = World::default();
    deploy(&world, &v1);
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let beyond = latest(&world) + 1;
    let refused = session.plan_restore(beyond).block_on().unwrap_err().to_string();
    assert!(refused.contains("ends at seq"), "{refused}");
    let refused = session.plan_restore(0).block_on().unwrap_err().to_string();
    assert!(refused.contains("from seq 1 on"), "{refused}");
    let restore = session.plan_restore(2).block_on().unwrap();
    drop(session);
    deploy(&world, &v2);
    let session = engine.open(&stage()).block_on().unwrap();
    assert!(matches!(session.restore(&restore).block_on(), Err(Error::StalePlan)));
}

#[test]
fn a_store_without_a_log_says_so() {
    let dir = TempDir::new("no-history");
    let world = World::default();
    let engine = world.engine_on(gesta_iac::LocalFileStore::new(dir.join("state")));
    let session = engine.open(&stage()).block_on().unwrap();
    assert!(session.history(None, 10).block_on().unwrap().is_none());
    let refused = session.plan_restore(1).block_on().unwrap_err().to_string();
    assert!(refused.contains("keeps no history"), "{refused}");
}

#[test]
fn logged_rows_open_with_the_stages_keys() {
    let world = World::sealed();
    deploy(&world, &v1);
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    let history = session.history(None, 100).block_on().unwrap().unwrap();
    let ops: Vec<Op> = history.entries.iter().map(|e| e.op).collect();
    // Sealed: the keyring first, then `creating` and `created` for each of three rows.
    assert_eq!(ops.last(), Some(&Op::Keyring));
    assert_eq!(ops.iter().filter(|op| **op == Op::Put).count(), 6);
    for entry in history.entries.iter().filter(|e| e.op == Op::Put) {
        let row = session.open_entry(entry).unwrap_or_else(|| panic!("{entry:?} does not open"));
        assert_eq!(Some(row.fqn.as_str()), entry.fqn.as_deref());
    }
}
