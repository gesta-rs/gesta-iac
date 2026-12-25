//! Generated secrets: made once, kept in sealed state, given to the resources that use them, and
//! replaced only when asked.

mod support;

use std::cell::RefCell;
use std::rc::Rc;

use gesta_iac::seal::{Key, StateKey};
use gesta_iac::{
    Action, Cx, Engine, GeneratedSecret, MemoryStore, Prior, Provider, ProviderError, Resource,
    Secret, Stack, StateStore, StoreError,
};
use pollster::FutureExt as _;
use serde::{Deserialize, Serialize};
use support::*;

/// Something deployed with a secret, such as a Worker given an API key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Holder {
    key: Secret,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct HolderAttrs {
    name: String,
}

impl Resource for Holder {
    const TYPE: &'static str = "Fake.Holder";
    type Attrs = HolderAttrs;
}

/// Records every value a holder was given, in order.
#[derive(Clone, Default)]
struct Holders(Rc<RefCell<Vec<String>>>);

impl Holders {
    fn given(&self) -> Vec<String> {
        self.0.borrow().clone()
    }
}

impl Provider<Holder> for Holders {
    async fn read(
        &self,
        _cx: &Cx,
        _props: &Holder,
        attrs: Option<&HolderAttrs>,
    ) -> Result<gesta_iac::Observed<HolderAttrs>, ProviderError> {
        Ok(match attrs {
            Some(attrs) => {
                gesta_iac::Observed::Found { attrs: attrs.clone(), owner: gesta_iac::Owner::Ours }
            }
            None => gesta_iac::Observed::Gone,
        })
    }

    async fn reconcile(
        &self,
        cx: &Cx,
        news: &Holder,
        _prior: Option<Prior<'_, Holder>>,
    ) -> Result<HolderAttrs, ProviderError> {
        let value = news.key.reveal().map_err(|e| ProviderError::new(e.to_string()))?;
        self.0.borrow_mut().push(value);
        Ok(HolderAttrs { name: cx.physical_name(63) })
    }

    async fn delete(
        &self,
        _cx: &Cx,
        _props: &Holder,
        _attrs: Option<&HolderAttrs>,
    ) -> Result<(), ProviderError> {
        Ok(())
    }
}

fn engine_on<S: StateStore>(
    world: &World,
    store: S,
    holders: &Holders,
    key: Option<&Key>,
) -> Engine<S> {
    let engine = Engine::new(store, world.providers().with::<Holder>(holders.clone()));
    match key {
        Some(key) => engine.with_state_key(StateKey::new(key.clone())),
        None => engine,
    }
}

fn with_key(bytes: usize, rotation: u32) -> impl Fn(&mut Stack) {
    move |stack: &mut Stack| {
        let key = stack.generated_secret("key", GeneratedSecret::bytes(bytes).rotation(rotation));
        stack.add("holder", Holder { key });
    }
}

/// The value the stage's state holds for the generated secret `key`.
fn stored_value<S: StateStore>(engine: &Engine<S>) -> String {
    let row =
        engine.read(&stage()).block_on().unwrap().into_iter().find(|r| r.fqn == "key").unwrap();
    assert_eq!(row.resource_type, "Gesta.GeneratedSecret");
    row.props["value"].as_str().unwrap().to_owned()
}

fn actions(plan: &gesta_iac::Plan) -> Vec<(String, Action)> {
    plan.steps().iter().map(|s| (s.fqn.clone(), s.action)).collect()
}

#[test]
fn a_generated_secret_is_made_once_and_kept_sealed() {
    let world = World::default();
    let store = MemoryStore::new();
    let holders = Holders::default();
    let key = Key::generate().unwrap();
    let engine = engine_on(&world, &store, &holders, Some(&key));
    let program = with_key(32, 0);

    let (plan, report) = run(&engine, Some(&program)).unwrap();
    assert!(report.succeeded(), "{report:?}");
    assert_eq!(
        actions(&plan),
        [("key".to_owned(), Action::Create), ("holder".to_owned(), Action::Create)]
    );
    assert!(!plan.to_string().contains(&stored_value(&engine)), "{plan}");
    let value = stored_value(&engine);
    assert_eq!(value.len(), 43, "32 bytes in base64url: {value}");
    assert!(value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    assert_eq!(holders.given(), std::slice::from_ref(&value));

    // The holder depends on the secret, so the secret's row is written before it is given.
    let holder =
        engine.read(&stage()).block_on().unwrap().into_iter().find(|r| r.fqn == "holder").unwrap();
    assert_eq!(holder.upstream, ["key"]);

    // The value is sealed at rest.
    for (fqn, bytes) in store.list(&stage()).block_on().unwrap() {
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains(&value), "{fqn} holds the value");
    }

    // Later runs are given the same value, so nothing changes.
    for _ in 0..2 {
        let (plan, _) = run(&engine, Some(&program)).unwrap();
        assert!(!plan.has_changes(), "{plan}");
    }
    assert_eq!(stored_value(&engine), value);
    assert_eq!(holders.given(), [value]);
}

#[test]
fn a_rotation_or_a_new_size_replaces_a_generated_secret() {
    let world = World::default();
    let store = MemoryStore::new();
    let holders = Holders::default();
    let key = Key::generate().unwrap();
    let engine = engine_on(&world, &store, &holders, Some(&key));
    run(&engine, Some(&with_key(32, 0))).unwrap();
    let first = stored_value(&engine);

    let (plan, report) = run(&engine, Some(&with_key(32, 1))).unwrap();
    assert!(report.succeeded(), "{report:?}");
    assert_eq!(
        actions(&plan),
        [
            ("key".to_owned(), Action::Replace { delete_first: false }),
            ("holder".to_owned(), Action::Update),
        ]
    );
    let second = stored_value(&engine);
    assert_ne!(second, first);
    assert_eq!(holders.given(), [first.clone(), second.clone()]);
    let (plan, _) = run(&engine, Some(&with_key(32, 1))).unwrap();
    assert!(!plan.has_changes(), "{plan}");

    run(&engine, Some(&with_key(48, 1))).unwrap();
    let third = stored_value(&engine);
    assert_eq!(third.len(), 64, "48 bytes in base64url: {third}");
    assert_eq!(holders.given(), [first, second, third]);

    // Dropping it deletes its row with the holder's.
    let (plan, report) = run(&engine, None).unwrap();
    assert!(report.succeeded(), "{report:?}");
    assert_eq!(plan.summary().delete, 2);
    assert!(engine.read(&stage()).block_on().unwrap().is_empty());
}

/// Crash a run of `program` at every write (after deploying `before`, if given), then run it
/// again: it must converge on one new value, which is the only new one the holder was given.
fn every_crash_converges(before: Option<&dyn Fn(&mut Stack)>, program: &dyn Fn(&mut Stack)) {
    let world = World::default();
    let key = Key::generate().unwrap();
    let mut crashes = 0;
    for writes in 0.. {
        let store = MemoryStore::new();
        let holders = Holders::default();
        let engine = engine_on(&world, &store, &holders, Some(&key));
        let old = before.map(|before| {
            run(&engine, Some(before)).unwrap();
            stored_value(&engine)
        });
        let crashing = Crashing::after(&store, writes);
        let crashed = engine_on(&world, &crashing, &holders, Some(&key));
        match run(&crashed, Some(program)) {
            Ok(_) if crashing.writes_left() > 0 => break,
            Ok(_) => {}
            Err(gesta_iac::Error::Store(StoreError::Io { .. })) => crashes += 1,
            Err(e) => panic!("crash after {writes} writes: {e}"),
        }
        let (_, report) = run(&engine, Some(program)).unwrap();
        let at = format!("crash after {writes} writes");
        assert!(report.succeeded(), "{at}: {report:?}");
        // The holder was only ever given the values the state kept (the new one twice, if its
        // step was repeated after a crash).
        let mut given = holders.given();
        given.dedup();
        let kept: Vec<String> = old.into_iter().chain([stored_value(&engine)]).collect();
        assert_eq!(given, kept, "{at}");
        let (plan, _) = run(&engine, Some(program)).unwrap();
        assert!(!plan.has_changes(), "{at}: {plan}");
        assert_eq!(engine.read(&stage()).block_on().unwrap().len(), 2, "{at}");
    }
    assert!(crashes >= 4, "only {crashes} crashes");
}

#[test]
fn every_crash_while_making_a_generated_secret_converges_on_one_value() {
    every_crash_converges(None, &with_key(32, 0));
}

#[test]
fn every_crash_while_rotating_a_generated_secret_converges_on_one_new_value() {
    every_crash_converges(Some(&with_key(32, 0)), &with_key(32, 1));
}

#[test]
fn generated_secrets_and_secret_outputs_need_a_sealed_stage() {
    let world = World::default();
    let store = MemoryStore::new();
    let holders = Holders::default();
    let engine = engine_on(&world, &store, &holders, None);
    let session = engine.open(&stage()).block_on().unwrap();
    let mut stack = session.stack().block_on();
    assert!(!stack.is_sealed());
    let key = stack.generated_secret("key", GeneratedSecret::default());
    stack.output_secret("key", &key);
    stack.output_secret("token", &Secret::new("TOKEN", "a-token-from-a-source"));
    let error = session.plan(&stack).block_on().unwrap_err().to_string();
    for wanted in [
        "generated secret \"key\" needs sealed state",
        "secret output \"key\" needs sealed state",
        "secret output \"token\" needs sealed state",
    ] {
        assert!(error.contains(wanted), "{wanted:?} not in: {error}");
    }
    drop(session);

    let sealed = engine_on(&world, &store, &holders, Some(&Key::generate().unwrap()));
    let session = sealed.open(&stage()).block_on().unwrap();
    assert!(session.stack().block_on().is_sealed());
}

#[test]
fn a_generated_secret_has_16_to_1024_bytes() {
    let world = World::default();
    let store = MemoryStore::new();
    let holders = Holders::default();
    let engine = engine_on(&world, &store, &holders, Some(&Key::generate().unwrap()));
    let session = engine.open(&stage()).block_on().unwrap();
    for bytes in [0, 15, 1025] {
        let mut stack = session.stack().block_on();
        stack.generated_secret("key", GeneratedSecret::bytes(bytes));
        let error = session.plan(&stack).block_on().unwrap_err().to_string();
        assert!(
            error.contains(&format!(
                "generated secret \"key\" has {bytes} bytes; it needs 16 to 1024"
            )),
            "{error}"
        );
    }
    for bytes in [16, 1024] {
        let mut stack = session.stack().block_on();
        stack.generated_secret("key", GeneratedSecret::bytes(bytes));
        assert!(session.plan(&stack).block_on().is_ok());
    }
}
