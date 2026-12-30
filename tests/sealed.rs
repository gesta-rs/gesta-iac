//! Sealed state through the engine: sealing a stage, refusing what fails authentication, and
//! converging after a crash at every write.

mod support;

use std::collections::BTreeMap;

use gesta_iac::seal::{Key, Passphrase, StateKey};
use gesta_iac::{
    Engine, LocalFileStore, MemoryStore, ResourceState, Sealing, Stack, StageAddress, StateStore,
    StoreError,
};
use pollster::FutureExt as _;
use support::*;

fn app(stack: &mut Stack) {
    let photos = stack.add("photos", Bucket::new("eu"));
    stack.add("thumbs", Function { bucket: photos.output("id"), memory: 128 });
    stack.add("logs", Bucket::new("us"));
}

/// Everything the store holds for the stage: its rows and its keyring, as bytes.
fn snapshot(store: &MemoryStore) -> (BTreeMap<String, Vec<u8>>, Option<Vec<u8>>) {
    (store.list(&stage()).block_on().unwrap(), store.keyring(&stage()).block_on().unwrap())
}

fn sealed_engine<'w>(world: &'w World, key: &Key) -> Engine<&'w MemoryStore> {
    world.engine().with_state_key(StateKey::new(key.clone()))
}

/// The error opening the stage gives, and a check that it wrote nothing.
fn refusal(world: &World, engine: &Engine<&MemoryStore>) -> String {
    let before = snapshot(&world.store);
    let error = engine.open(&stage()).block_on().expect_err("opening should fail");
    assert_eq!(snapshot(&world.store), before, "a refused open wrote: {error}");
    let text = error.to_string();
    assert!(text.contains("app/test"), "the error should name the stage: {text}");
    text
}

#[test]
fn a_key_seals_a_stage_with_rows_only_when_asked() {
    let world = World::default();
    deploy(&world, &app);
    let plain = world.rows();
    assert!(world.store.keyring(&stage()).block_on().unwrap().is_none());

    // A stage that lost its keyring looks like one never sealed: opening it with a key refuses,
    // writing nothing, rather than sealing whatever rows it holds.
    let key = Key::generate().unwrap();
    let engine = sealed_engine(&world, &key);
    let before = snapshot(&world.store);
    let error =
        engine.open(&stage()).block_on().expect_err("sealing rows needs Engine::seal").to_string();
    assert!(
        error.starts_with(
            "the state of default/app/test is not sealed, but a key was given: seal its 3 rows"
        ),
        "{error}"
    );
    assert!(error.contains("state seal"), "{error}");
    assert_eq!(snapshot(&world.store), before);

    let session = engine.seal(&stage()).block_on().unwrap();
    assert_eq!(session.sealing(), Sealing::SealedNow);
    assert_eq!(session.rows().block_on().unwrap(), plain);
    drop(session);

    let (rows, keyring) = snapshot(&world.store);
    assert_eq!(rows.len(), 3);
    for (fqn, bytes) in &rows {
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.starts_with(r#"{"sealed":1,"dek":"d1","#), "{fqn}: {text}");
    }
    let keyring: serde_json::Value = serde_json::from_slice(&keyring.unwrap()).unwrap();
    assert_eq!(keyring["sealing"], false);
    assert_eq!(keyring["data_keys"][0]["wrappings"][0]["wrapper"], StateKey::new(key.clone()).id());

    // Later runs open it, and change nothing more to do so.
    let before = snapshot(&world.store);
    let session = engine.open(&stage()).block_on().unwrap();
    assert_eq!(session.sealing(), Sealing::Sealed);
    drop(session);
    assert_eq!(snapshot(&world.store), before);
    assert_eq!(engine.read(&stage()).block_on().unwrap(), plain);
}

#[test]
fn a_sealed_stage_whose_keyring_was_removed_is_not_sealed_again_with_forged_rows() {
    let dir = TempDir::new("lost-keyring");
    let store = LocalFileStore::new(&*dir);
    let world = World::sealed();
    run(&world.engine_on(&store), Some(&app)).unwrap();
    let rows = world.engine_on(&store).read(&stage()).block_on().unwrap();

    // Someone who can write the state directory removes the keyring, and puts plaintext rows of
    // their own in place of the sealed ones.
    let stage_dir = store.stage_dir(&stage()).unwrap();
    std::fs::remove_file(stage_dir.join(".keyring.json")).unwrap();
    for mut row in rows {
        row.removal = gesta_iac::Removal::Destroy;
        let file = stage_dir.join(format!("{}.json", row.fqn.replace('/', ".")));
        std::fs::write(file, serde_json::to_vec_pretty(&row).unwrap()).unwrap();
    }

    let error =
        world.engine_on(&store).open(&stage()).block_on().expect_err("forged rows").to_string();
    assert!(error.contains("is not sealed, but a key was given"), "{error}");
    assert!(error.contains("its keyring was removed and its rows cannot be trusted"), "{error}");
    assert!(!stage_dir.join(".keyring.json").exists());
}

#[test]
fn a_sealed_world_deploys_and_destroys_like_a_plain_one() {
    let world = World::sealed();
    let (_, report) = deploy(&world, &app);
    assert!(report.succeeded(), "{report:#?}");
    assert_settled(&world, Some(&app));
    let (rows, keyring) = snapshot(&world.store);
    assert!(keyring.is_some());
    assert!(rows.values().all(|r| r.starts_with(br#"{"sealed":1,"#)));
    run(&world.engine(), None).unwrap();
    assert_settled(&world, None);
    assert!(world.cloud.shape().is_empty());
}

#[test]
fn sealed_files_hold_no_known_plaintext() {
    let dir = TempDir::new("sealed-files");
    let store = LocalFileStore::new(&*dir);
    let world = World::sealed();
    let named = |stack: &mut Stack| {
        app(stack);
        stack.add(
            "archive",
            Bucket { name: Some("the-archive-bucket".into()), ..Bucket::new("eu") },
        );
    };
    run(&world.engine_on(&store), Some(&named)).unwrap();
    let rows = world.engine_on(&store).read(&stage()).block_on().unwrap();
    // Whatever the rows hold, other than their fqns (which name the files). Each is long enough
    // that random base64 holds it by chance with negligible probability.
    let mut known: Vec<String> =
        ["Fake.Bucket", "Fake.Function", "the-archive-bucket", "resource_type"]
            .map(String::from)
            .to_vec();
    for row in &rows {
        known.push(row.instance_id.clone());
        let attrs = row.attrs.as_ref().unwrap();
        known.push(attrs["name"].as_str().unwrap().to_owned());
    }
    let stage_dir = store.stage_dir(&stage()).unwrap();
    let mut files = 0;
    for entry in std::fs::read_dir(&stage_dir).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for word in &known {
            assert!(!text.contains(word.as_str()), "{} holds {word:?}:\n{text}", path.display());
        }
        files += 1;
    }
    // Four rows, the outputs record and the keyring; the lock is gone with the session.
    assert_eq!(files, 6);
    assert!(stage_dir.join(".keyring.json").exists());
    assert_eq!(world.engine_on(&store).read(&stage()).block_on().unwrap(), rows);
}

#[test]
fn a_resource_named_like_the_keyring_is_just_a_row() {
    let dir = TempDir::new("keyring-name");
    let store = LocalFileStore::new(&*dir);
    let world = World::sealed();
    let program = |stack: &mut Stack| {
        stack.add("_keyring", Bucket::new("eu"));
    };
    let (_, report) = run(&world.engine_on(&store), Some(&program)).unwrap();
    assert!(report.succeeded(), "{report:#?}");
    let rows = world.engine_on(&store).read(&stage()).block_on().unwrap();
    assert_eq!(rows.iter().map(|r| r.fqn.as_str()).collect::<Vec<_>>(), ["_keyring"]);
    assert!(store.keyring(&stage()).block_on().unwrap().is_some());
}

#[test]
fn a_sealed_stage_needs_a_key_that_opens_its_keyring() {
    let world = World::sealed();
    deploy(&world, &app);
    let ids = StateKey::new(world.key.clone().unwrap()).id().to_owned();

    // Engines with no key, or only others: the world's own engines hold the right one.
    let bare = || Engine::new(&world.store, world.providers());
    let text = refusal(&world, &bare());
    assert!(text.contains("GESTA_STATE_KEY") && text.contains(&ids), "{text}");

    let wrong = Key::generate().unwrap();
    let text = refusal(&world, &bare().with_state_key(StateKey::new(wrong.clone())));
    assert!(text.contains(StateKey::new(wrong).id()) && text.contains(&ids), "{text}");

    let text = refusal(&world, &bare().with_state_key(Passphrase::with_cost("x", 256, 1, 1)));
    assert!(text.contains("passphrase") && text.contains(&ids), "{text}");
}

#[test]
fn rows_that_were_changed_moved_or_left_plaintext_are_refused() {
    let world = World::sealed();
    deploy(&world, &app);
    let (rows, _) = snapshot(&world.store);
    let (photos, logs) = (rows["photos"].clone(), rows["logs"].clone());

    let flipped = {
        let mut envelope: serde_json::Value = serde_json::from_slice(&photos).unwrap();
        let text = envelope["ciphertext"].as_str().unwrap();
        let first = if text.starts_with('A') { "B" } else { "A" };
        envelope["ciphertext"] = format!("{first}{}", &text[1..]).into();
        serde_json::to_vec(&envelope).unwrap()
    };
    let plaintext =
        serde_json::to_vec(&world.engine().read(&stage()).block_on().unwrap()[0]).unwrap();
    let cases: [(&str, &str, Vec<u8>, &str); 3] = [
        ("a changed row", "photos", flipped, "failed authentication"),
        ("a row moved to another fqn", "photos", logs.clone(), "failed authentication"),
        ("a plaintext row", "logs", plaintext, "is plaintext"),
    ];
    for (case, fqn, bytes, expected) in cases {
        world.store.put(&stage(), fqn, &bytes).block_on().unwrap();
        let text = refusal(&world, &world.engine());
        assert!(text.contains(expected) && text.contains(fqn), "{case}: {text}");
        let failed = world.engine().read(&stage()).block_on();
        assert!(matches!(failed, Err(StoreError::Seal(_))), "{case}: {failed:?}");
        world.store.put(&stage(), "photos", &photos).block_on().unwrap();
        world.store.put(&stage(), "logs", &logs).block_on().unwrap();
    }
    world.engine().open(&stage()).block_on().unwrap();
}

#[test]
fn rows_and_keyrings_from_another_stage_are_refused() {
    let world = World::sealed();
    deploy(&world, &app);
    let other = StageAddress::in_default("app", "other").unwrap();
    let engine = world.engine();
    drop(engine.open(&other).block_on().unwrap()); // sealed, with its own data key, under the same key
    let (rows, keyring) = snapshot(&world.store);

    // A row copied from the test stage into the other one.
    world.store.put(&other, "photos", &rows["photos"]).block_on().unwrap();
    let error = engine.open(&other).block_on().err().unwrap().to_string();
    assert!(error.contains("app/other") && error.contains("photos"), "{error}");
    assert!(error.contains("failed authentication"), "{error}");
    world.store.delete(&other, "photos").block_on().unwrap();

    // The test stage's keyring and rows copied whole into the other one.
    world.store.put_keyring(&other, keyring.as_ref().unwrap()).block_on().unwrap();
    for (fqn, bytes) in &rows {
        world.store.put(&other, fqn, bytes).block_on().unwrap();
    }
    let error = engine.open(&other).block_on().err().unwrap().to_string();
    assert!(error.contains("app/other") && error.contains("failed authentication"), "{error}");
}

#[test]
fn a_sealed_row_in_a_stage_without_a_keyring_is_refused() {
    let world = World::sealed();
    deploy(&world, &app);
    let (rows, _) = snapshot(&world.store);
    let plain = World::default();
    for (fqn, bytes) in &rows {
        plain.store.put(&stage(), fqn, bytes).block_on().unwrap();
    }
    let error = plain.engine().open(&stage()).block_on().err().unwrap().to_string();
    assert!(error.contains("sealed") && error.contains("no keyring"), "{error}");
}

/// Crash at every write of sealing a stage that has rows, then open it again: each run ends
/// with every row sealed, the keyring finished, and the rows unchanged.
#[test]
fn every_crash_while_sealing_converges() {
    let mut crashes = 0;
    for writes in 0.. {
        let world = World::default();
        deploy(&world, &app);
        let plain = world.rows();
        let key = Key::generate().unwrap();
        let crashing = Crashing::after(&world.store, writes);
        let crashed = world.engine_on(&crashing).with_state_key(StateKey::new(key.clone()));
        match crashed.seal(&stage()).block_on() {
            Ok(session) => {
                assert_eq!(session.sealing(), Sealing::SealedNow);
                break;
            }
            Err(StoreError::Io { .. }) => crashes += 1,
            Err(e) => panic!("crash after {writes} writes: {e}"),
        }
        let engine = sealed_engine(&world, &key);
        // Before the sealing mark is written the stage is still plaintext, and only an explicit
        // seal seals it; once the mark is written, any run finishes the job.
        let session = if world.store.keyring(&stage()).block_on().unwrap().is_none() {
            assert!(engine.open(&stage()).block_on().is_err());
            engine.seal(&stage()).block_on().unwrap()
        } else {
            engine.open(&stage()).block_on().unwrap()
        };
        let at = format!("crash after {writes} writes");
        assert_eq!(session.rows().block_on().unwrap(), plain, "{at}");
        drop(session);
        let (rows, keyring) = snapshot(&world.store);
        assert!(rows.values().all(|r| r.starts_with(br#"{"sealed":1,"#)), "{at}");
        let record = world.store.outputs(&stage()).block_on().unwrap().unwrap();
        assert!(record.starts_with(br#"{"sealed":1,"#), "{at}: a plaintext outputs record");
        let keyring: serde_json::Value = serde_json::from_slice(&keyring.unwrap()).unwrap();
        assert_eq!(keyring["sealing"], false, "{at}");
        for entry in logged_rows(&world.store) {
            assert!(entry.starts_with(r#"{"sealed":1,"#), "{at}: a plaintext log entry");
        }
    }
    // The sealing mark, three rows, the outputs record, the deploy's seven log entries
    // (`creating` and `created` for each row, then the record), and the finished keyring.
    assert_eq!(crashes, 1 + 3 + 1 + 7 + 1);
}

/// The bytes of every row and outputs record write in the stage's log.
fn logged_rows(store: &MemoryStore) -> Vec<String> {
    use gesta_iac::Op;
    let history = store.history(&stage(), None, usize::MAX).block_on().unwrap().unwrap();
    let puts = history.entries.into_iter().filter(|e| matches!(e.op, Op::Put | Op::Outputs));
    puts.map(|e| String::from_utf8(e.bytes.unwrap()).unwrap()).collect()
}

#[test]
fn an_empty_stage_is_sealed_in_one_write() {
    let world = World::default();
    let key = Key::generate().unwrap();
    let crashing = Crashing::after(&world.store, 1);
    let engine = world.engine_on(&crashing).with_state_key(StateKey::new(key));
    assert_eq!(engine.open(&stage()).block_on().unwrap().sealing(), Sealing::SealedNow);
    assert_eq!(crashing.writes_left(), 0);
}

#[test]
fn a_session_reports_a_plain_stage() {
    let world = World::default();
    deploy(&world, &app);
    let engine = world.engine();
    let session = engine.open(&stage()).block_on().unwrap();
    assert_eq!(session.sealing(), Sealing::Plain);
    let rows: Vec<ResourceState> = session.rows().block_on().unwrap();
    assert_eq!(rows.len(), 3);
}

// ---- changing the keys --------------------------------------------------------------------

/// Whether `key` alone opens the stage.
fn opens(world: &World, key: &dyn KeyWrapperBox) -> bool {
    key.engine(world).open(&stage()).block_on().is_ok()
}

/// A key wrapper that can make an engine holding only itself.
trait KeyWrapperBox {
    fn engine<'w>(&self, world: &'w World) -> Engine<&'w MemoryStore>;
}

impl KeyWrapperBox for Key {
    fn engine<'w>(&self, world: &'w World) -> Engine<&'w MemoryStore> {
        Engine::new(&world.store, world.providers()).with_state_key(StateKey::new(self.clone()))
    }
}

impl KeyWrapperBox for &str {
    fn engine<'w>(&self, world: &'w World) -> Engine<&'w MemoryStore> {
        Engine::new(&world.store, world.providers()).with_state_key(passphrase(self))
    }
}

fn passphrase(text: &str) -> Passphrase {
    Passphrase::with_cost(text, 256, 1, 1)
}

#[test]
fn keys_are_added_removed_and_replaced_in_one_write_each() {
    let world = World::sealed();
    deploy(&world, &app);
    let old = world.key.clone().unwrap();
    let new = Key::generate().unwrap();
    let engine = world.engine();

    // Each change is one keyring write: a crash before it changes nothing.
    let crashing = Crashing::after(&world.store, 0);
    let crashed = world.engine_on(&crashing);
    let mut session = crashed.open(&stage()).block_on().unwrap();
    let failed = session.add_keys(&[&StateKey::new(new.clone())]).block_on();
    assert!(matches!(failed, Err(gesta_iac::Error::Store(StoreError::Io { .. }))), "{failed:?}");
    drop(session);
    assert!(opens(&world, &old) && !opens(&world, &new));

    let mut session = engine.open(&stage()).block_on().unwrap();
    session.add_keys(&[&StateKey::new(new.clone())]).block_on().unwrap();
    drop(session);
    assert!(opens(&world, &old) && opens(&world, &new));

    let mut session = engine.open(&stage()).block_on().unwrap();
    let old_id = StateKey::new(old.clone()).id().to_owned();
    session.remove_key(&old_id).block_on().unwrap();
    assert_eq!(session.keyring().unwrap().wrapper_ids(), [StateKey::new(new.clone()).id()]);
    let last = session.remove_key(StateKey::new(new.clone()).id()).block_on();
    assert!(last.unwrap_err().to_string().contains("the only key"));
    drop(session);
    assert!(!opens(&world, &old) && opens(&world, &new));

    let session_engine = new.engine(&world);
    let mut session = session_engine.open(&stage()).block_on().unwrap();
    session.rekey(&[&passphrase("team passphrase")]).block_on().unwrap();
    drop(session);
    assert!(!opens(&world, &new) && opens(&world, &"team passphrase"));
    assert_eq!("team passphrase".engine(&world).read(&stage()).block_on().unwrap().len(), 3);
}

#[test]
fn a_plain_stage_has_no_keys_to_change() {
    let world = World::default();
    deploy(&world, &app);
    let engine = world.engine();
    let mut session = engine.open(&stage()).block_on().unwrap();
    let refused = session.add_keys(&[&StateKey::new(Key::generate().unwrap())]).block_on();
    assert!(refused.unwrap_err().to_string().contains("not sealed"));
    assert!(world.store.keyring(&stage()).block_on().unwrap().is_none());
}

/// Crash at every write of a data key rotation, then open the stage again: each run ends with
/// every row under the new data key, the old one dropped, and the rows unchanged.
#[test]
fn every_crash_while_rotating_the_data_key_converges() {
    let mut crashes = 0;
    for writes in 0.. {
        let world = World::sealed();
        deploy(&world, &app);
        let rows = world.rows();
        let crashing = Crashing::after(&world.store, writes);
        let crashed = world.engine_on(&crashing);
        let mut session = crashed.open(&stage()).block_on().unwrap();
        match session.rotate_data_key(&[]).block_on() {
            Ok(()) => {
                assert_eq!(session.keyring().unwrap().active, "d2");
                break;
            }
            Err(gesta_iac::Error::Store(StoreError::Io { .. })) => crashes += 1,
            Err(e) => panic!("crash after {writes} writes: {e}"),
        }
        drop(session);
        let at = format!("crash after {writes} writes");
        let engine = world.engine();
        let session = engine.open(&stage()).block_on().unwrap();
        assert_eq!(session.rows().block_on().unwrap(), rows, "{at}");
        let keyring = session.keyring().unwrap().clone();
        drop(session);
        assert_eq!(keyring.data_keys.len(), 1, "{at}");
        let dek = format!(r#""dek":"{}""#, keyring.active);
        for (fqn, bytes) in world.store.list(&stage()).block_on().unwrap() {
            let text = String::from_utf8(bytes).unwrap();
            assert!(text.contains(&dek), "{at}: {fqn} {text}");
        }
        let record = world.store.outputs(&stage()).block_on().unwrap().unwrap();
        assert!(String::from_utf8(record).unwrap().contains(&dek), "{at}: the outputs record");
        for entry in logged_rows(&world.store) {
            assert!(entry.contains(&dek), "{at}: a log entry under the old key");
        }
    }
    // The keyring with the new key, three rows, the outputs record, the deploy's seven log
    // entries, and the keyring without the old one.
    assert_eq!(crashes, 1 + 3 + 1 + 7 + 1);
}

#[test]
fn a_rotation_needs_every_key_that_wraps_the_data_key() {
    let world = World::sealed();
    deploy(&world, &app);
    let engine = world.engine();
    let mut session = engine.open(&stage()).block_on().unwrap();
    session.add_keys(&[&passphrase("team passphrase")]).block_on().unwrap();
    let before = snapshot(&world.store);
    let refused = session.rotate_data_key(&[]).block_on().unwrap_err().to_string();
    assert!(refused.contains("passphrase:"), "{refused}");
    assert_eq!(snapshot(&world.store), before);
    session.rotate_data_key(&[&passphrase("team passphrase")]).block_on().unwrap();
    drop(session);
    assert!(opens(&world, &"team passphrase") && opens(&world, &world.key.clone().unwrap()));
}
