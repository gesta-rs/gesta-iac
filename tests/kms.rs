//! Stages sealed under a key service's key: which wrappings open, what a changed keyring does,
//! and what a service that fails at any call leaves behind.

mod support;

use std::rc::Rc;

use gesta_iac::kms::Kms;
use gesta_iac::seal::{
    Context, Key, KeyWrapper, Keyring, OpenKeyring, Passphrase, SealError, StateKey, Wrapping,
};
use gesta_iac::{Engine, Error, MemoryStore, Sealing, StageAddress, StateStore, StoreError};
use pollster::FutureExt as _;
use support::service::Service;
use support::*;

const ROW: &[u8] = br#"{"format":1,"fqn":"photos"}"#;

fn state_key() -> StateKey {
    StateKey::new(Key::generate().unwrap())
}

fn create(wrappers: &[&dyn KeyWrapper]) -> OpenKeyring {
    let mut ring = OpenKeyring::create(&stage(), wrappers).block_on().unwrap();
    ring.finish().unwrap();
    ring
}

fn open(ring: &Keyring, wrappers: &[&dyn KeyWrapper]) -> Result<OpenKeyring, SealError> {
    OpenKeyring::open(&stage(), ring.clone(), wrappers).block_on()
}

fn error(ring: &Keyring, wrappers: &[&dyn KeyWrapper]) -> SealError {
    open(ring, wrappers).err().expect("the keyring should not open")
}

/// The active data key's wrapping by the service.
fn by_service(ring: &mut Keyring) -> &mut Wrapping {
    ring.data_keys[0].wrappings.iter_mut().find(|w| w.kms.is_some()).unwrap()
}

// ---- the adapter --------------------------------------------------------------------------

#[test]
fn a_service_s_key_opens_what_it_wrapped() {
    let service = Rc::new(Service::default());
    let made = create(&[&service.kms("state")]);
    // One call wraps, and one checks that the wrapping opens.
    assert_eq!(service.take_calls(), ["encrypt state", "decrypt state"]);
    let sealed = made.sealer().seal("photos", ROW).unwrap();

    let opened = open(made.keyring(), &[&service.kms("state")]).unwrap();
    assert_eq!(opened.sealer().open("photos", &sealed).unwrap(), ROW);
    assert_eq!(service.take_calls(), ["decrypt state"]);

    let wrapping = by_service(&mut made.keyring().clone()).clone();
    let kms = wrapping.kms.unwrap();
    assert_eq!((kms.key.as_str(), kms.version.as_deref()), ("keys/state", Some("7")));
    let (service_name, id) = wrapping.wrapper.split_once(':').unwrap();
    assert_eq!((service_name, id.len()), ("fake-kms", 16), "{}", wrapping.wrapper);
    assert!(made.keyring().only_key_services());
}

#[test]
fn two_names_of_one_key_share_an_id_so_adding_replaces() {
    let service = Rc::new(Service::default());
    service.aliases.borrow_mut().insert("same".into(), "keys/state".into());
    let mut ring = create(&[&service.kms("state")]);
    let before = ring.keyring().wrapper_ids();
    ring.add(&[&service.kms("same")]).block_on().unwrap();
    assert_eq!(ring.keyring().wrapper_ids(), before);
    ring.add(&[&service.kms("other")]).block_on().unwrap();
    assert_eq!(ring.keyring().wrapper_ids().len(), 2);
}

#[test]
fn a_keyring_is_format_2_only_while_a_service_wraps_it() {
    let service = Rc::new(Service::default());
    let key = state_key();
    let mut ring = create(&[&key]);
    assert_eq!(ring.keyring().format, 1);
    ring.add(&[&service.kms("state")]).block_on().unwrap();
    assert_eq!(ring.keyring().format, 2);
    assert!(!ring.keyring().only_key_services());
    let id = by_service(&mut ring.keyring().clone()).wrapper.clone();
    ring.remove(&id).unwrap();
    assert_eq!(ring.keyring().format, 1);
    open(ring.keyring(), &[&key]).unwrap();

    let mut newer = ring.keyring().clone();
    newer.format = 3;
    let text = error(&newer, &[&key]).to_string();
    assert!(text.contains("is in format 3, but this version reads up to 2"), "{text}");
}

#[test]
fn a_wrapping_moved_to_another_stage_or_data_key_is_refused_whatever_the_service_binds() {
    for binds in [true, false] {
        let service = Rc::new(Service::default());
        service.binds.set(binds);
        let kms = service.kms("state");
        let (dev, prod) = (stage(), StageAddress::in_default("app", "prod").unwrap());
        let key = Key::generate().unwrap();
        let made = Context { stage: &dev, data_key: "d1" };
        let wrapping = kms.wrap(&key, &made).block_on().unwrap();
        let elsewhere =
            [Context { stage: &prod, data_key: "d1" }, Context { stage: &dev, data_key: "d2" }];
        for context in elsewhere {
            // The wrapper that made it, and a new one: what it remembers must not open it either.
            for kms in [&kms, &service.kms("state")] {
                let moved = kms.unwrap(&wrapping, &context).block_on();
                match binds {
                    true => assert!(matches!(moved, Err(SealError::Unavailable(_)))),
                    false => assert!(matches!(moved, Err(SealError::Unauthentic(_)))),
                }
            }
        }
        assert!(kms.unwrap(&wrapping, &made).block_on().unwrap().is_some());
    }
}

#[test]
fn a_plaintext_of_another_length_or_binding_is_tampering() {
    let service = Rc::new(Service::default());
    let ring = create(&[&service.kms("state")]);
    let long = [vec![7; 32], vec![0; 33]].concat();
    for answer in [vec![], vec![7; 32], vec![7; 64], long] {
        *service.answer.borrow_mut() = Some(answer.clone());
        let error = error(ring.keyring(), &[&service.kms("state")]);
        assert!(matches!(error, SealError::Unauthentic(_)), "{answer:?}: {error}");
        assert!(error.to_string().contains("app/test"), "{error}");
    }
}

#[test]
fn another_key_s_wrapping_is_passed_over() {
    let service = Rc::new(Service::default());
    let ring = create(&[&service.kms("state")]);
    service.take_calls();

    // A service that tells keys apart says so; one that does not refuses the ciphertext.
    let text = error(ring.keyring(), &[&service.kms("other")]);
    assert!(matches!(text, SealError::NoKey(_)), "{text}");
    assert!(text.to_string().starts_with("fake key other does not open"), "{text}");
    service.tells_keys_apart.set(false);
    let text = error(ring.keyring(), &[&service.kms("other")]);
    assert!(matches!(text, SealError::Unavailable(_)), "{text}");
    assert!(text.to_string().contains("fake key other refused the wrapping fake-kms:"), "{text}");
    assert_eq!(service.take_calls(), ["decrypt other", "decrypt other"]);

    // Where the program names keys in full, no call is needed to tell.
    let mut other = service.key("other");
    other.named_in_full = true;
    let text = error(ring.keyring(), &[&Kms::new(other)]);
    assert!(matches!(text, SealError::NoKey(_)), "{text}");
    let mut same = service.key("state");
    same.named_in_full = true;
    assert_eq!(service.take_calls(), [""; 0]);
    open(ring.keyring(), &[&Kms::new(same)]).unwrap();

    // Neither a state key's wrapping nor another service's is sent to it.
    let local = create(&[&state_key()]);
    assert!(matches!(error(local.keyring(), &[&service.kms("state")]), SealError::NoKey(_)));
    let mut foreign = ring.keyring().clone();
    let wrapping = by_service(&mut foreign);
    wrapping.wrapper = wrapping.wrapper.replace("fake-kms", "aws-kms");
    service.take_calls();
    assert!(matches!(error(&foreign, &[&service.kms("state")]), SealError::NoKey(_)));
    assert_eq!(service.take_calls(), [""; 0]);
}

/// Someone who can write the store forges a stage: a data key of their own, wrapped under a key
/// of the service that the run could also use, named in the wrapping.
#[test]
fn a_keyring_that_names_another_key_is_not_opened_with_it() {
    let service = Rc::new(Service::default());
    let forged = create(&[&service.kms("other")]);
    assert_eq!(by_service(&mut forged.keyring().clone()).kms.as_ref().unwrap().key, "keys/other");
    service.take_calls();
    assert!(matches!(error(forged.keyring(), &[&service.kms("state")]), SealError::NoKey(_)));
    assert_eq!(service.take_calls(), ["decrypt state"], "asked a key the keyring chose");
}

#[test]
fn every_part_of_a_service_s_wrapping_is_under_the_mac() {
    let service = Rc::new(Service::default());
    let key = state_key();
    let good = create(&[&key, &service.kms("state")]).keyring().clone();
    type Change<'a> = (&'a str, &'a dyn Fn(&mut Wrapping));
    let changes: [Change<'_>; 5] = [
        ("the key", &|w| w.kms.as_mut().unwrap().key = "keys/other".into()),
        ("the version", &|w| w.kms.as_mut().unwrap().version = Some("8".into())),
        ("no version", &|w| w.kms.as_mut().unwrap().version = None),
        ("the ciphertext", &|w| w.ciphertext = "AAAA".into()),
        ("the id", &|w| w.wrapper = "fake-kms:0000000000000000".into()),
    ];
    for (what, change) in changes {
        let mut changed = good.clone();
        change(by_service(&mut changed));
        let refused = error(&changed, &[&key]);
        assert!(matches!(refused, SealError::Unauthentic(_)), "{what}: {refused}");
    }
    // The format is under it too.
    let mut changed = good.clone();
    changed.format = 1;
    assert!(matches!(error(&changed, &[&key]), SealError::Unauthentic(_)));

    // With no other key, a changed ciphertext opens nothing, and the service's word is shown.
    let mut changed = good;
    by_service(&mut changed).ciphertext = "AAAA".into();
    let refused = error(&changed, &[&service.kms("state")]).to_string();
    assert!(refused.contains("the ciphertext is not valid"), "{refused}");
}

#[test]
fn a_service_that_is_down_does_not_keep_other_keys_out() {
    let service = Rc::new(Service::default());
    let (key, pass) = (state_key(), Passphrase::with_cost("team passphrase", 256, 1, 1));
    let locals: [&dyn KeyWrapper; 2] = [&key, &pass];
    for local in locals {
        // Whichever wrapping comes first, and whichever key is tried first.
        let rings =
            [create(&[local, &service.kms("state")]), create(&[&service.kms("state"), local])];
        service.down.set(true);
        for ring in rings {
            open(ring.keyring(), &[&service.kms("state"), local]).unwrap();
            open(ring.keyring(), &[local, &service.kms("state")]).unwrap();
            let text = error(ring.keyring(), &[&service.kms("state"), &state_key()]).to_string();
            assert!(text.starts_with("no key opens the state of default/app/test"), "{text}");
            assert!(text.contains("fake key state could not be asked: no answer"), "{text}");
            assert!(text.contains("is not among them"), "{text}");
        }
        service.down.set(false);
    }
}

#[test]
fn a_local_key_given_first_asks_no_service() {
    let service = Rc::new(Service::default());
    let key = state_key();
    // The service's wrapping comes first in the keyring.
    let ring = create(&[&service.kms("state"), &key]);
    service.take_calls();
    open(ring.keyring(), &[&key, &service.kms("state")]).unwrap();
    assert_eq!(service.take_calls(), [""; 0]);
}

#[test]
fn a_key_that_wraps_but_cannot_unwrap_is_refused() {
    let service = Rc::new(Service::default());
    let key = state_key();
    let mut ring = create(&[&key]);
    let before = ring.keyring().clone();
    service.may_decrypt.set(false);
    let refused = ring.add(&[&service.kms("state")]).block_on().unwrap_err();
    assert!(matches!(refused, SealError::Unavailable(_)), "{refused}");
    let text = refused.to_string();
    assert!(text.contains("cannot unwrap it") && text.contains("not allowed to decrypt"), "{text}");
    assert_eq!(*ring.keyring(), before);

    // One that answers something else is not trusted either.
    service.may_decrypt.set(true);
    *service.answer.borrow_mut() = Some(vec![7; 64]);
    assert!(ring.add(&[&service.kms("state")]).block_on().is_err());
    assert_eq!(*ring.keyring(), before);
}

#[test]
fn a_change_of_keys_that_fails_part_way_changes_nothing() {
    let service = Rc::new(Service::default());
    let key = state_key();
    let mut ring = create(&[&key]);
    let before = ring.keyring().clone();
    service.down.set(true);
    let new = state_key();
    let keys: [&dyn KeyWrapper; 2] = [&new, &service.kms("state")];
    assert!(ring.add(&keys).block_on().is_err());
    assert_eq!(*ring.keyring(), before);
    assert!(ring.replace(&keys).block_on().is_err());
    assert_eq!(*ring.keyring(), before);
    assert!(OpenKeyring::create(&stage(), &keys).block_on().is_err());
}

#[test]
fn a_rotation_needs_the_service_and_asks_it_once_per_wrapping() {
    let service = Rc::new(Service::default());
    let (key, kms) = (state_key(), service.kms("state"));
    let mut ring = create(&[&key, &service.kms("state")]);
    let before = ring.keyring().clone();
    service.down.set(true);
    let refused = ring.rotate(&[&key, &kms]).block_on().unwrap_err();
    assert!(matches!(refused, SealError::Unavailable(_)), "{refused}");
    assert!(refused.to_string().contains("no answer"), "{refused}");
    assert_eq!(*ring.keyring(), before);
    service.down.set(false);

    // Opening the stage already unwrapped the old data key: the rotation does not ask again.
    let mut ring = open(&before, &[&kms]).unwrap();
    service.take_calls();
    ring.rotate(&[&key, &kms]).block_on().unwrap();
    assert_eq!(service.take_calls(), ["encrypt state", "decrypt state"]);
    assert_eq!(ring.keyring().wrapper_ids(), before.wrapper_ids());
    ring.finish().unwrap();
    open(ring.keyring(), &[&service.kms("state")]).unwrap();
}

#[test]
fn errors_name_the_key_and_hide_what_the_run_read() {
    let service = Rc::new(Service::default());
    let ring = create(&[&service.kms("state")]);
    service.aliases.borrow_mut().clear();
    gesta_iac::Secret::new("TOKEN", "there is no key");
    let text = error(ring.keyring(), &[&service.kms("state")]).to_string();
    assert!(text.contains("fake key state could not be asked: [redacted] state"), "{text}");
}

// ---- the engine ---------------------------------------------------------------------------

/// Every stage state of the script, sealed under a service's key alone.
#[test]
fn every_crash_point_recovers_under_a_service_s_key() {
    let crashes = every_crash_point_recovers_in(World::by_service);
    assert!(crashes > 20, "{crashes}");
}

fn engine<'w>(world: &'w World, service: &Rc<Service>, key: &Key) -> Engine<&'w MemoryStore> {
    let engine = Engine::new(&world.store, world.providers());
    engine.with_state_key(StateKey::new(key.clone())).with_state_key(service.kms("state"))
}

/// What the stage holds, as bytes.
fn stored(world: &World) -> impl PartialEq + std::fmt::Debug {
    let rows = world.store.list(&stage()).block_on().unwrap();
    (rows, world.store.keyring(&stage()).block_on().unwrap())
}

fn is_unavailable(error: &Error) -> bool {
    let seal = match error {
        Error::Seal(seal) | Error::Store(StoreError::Seal(seal)) => seal,
        _ => return false,
    };
    matches!(seal, SealError::Unavailable(_))
}

/// Fail each call to the service, before it takes effect and after, in each command that changes
/// the keyring. The command fails, the store is as it was, and running it again finishes it.
#[test]
fn every_service_failure_changes_nothing_and_can_be_run_again() {
    type Step = fn(&World, &Rc<Service>, &Key) -> Result<(), Error>;
    let seal: Step = |world, service, key| {
        engine(world, service, key).seal(&stage()).block_on()?;
        Ok(())
    };
    let add: Step = |world, service, key| {
        let engine = Engine::new(&world.store, world.providers());
        let engine = engine.with_state_key(StateKey::new(key.clone()));
        let mut session = engine.open(&stage()).block_on()?;
        session.add_keys(&[&service.kms("other")]).block_on()
    };
    let replace: Step = |world, service, key| {
        let engine = engine(world, service, key);
        let mut session = engine.open(&stage()).block_on()?;
        session.rekey(&[&service.kms("other"), &StateKey::new(key.clone())]).block_on()
    };
    let rotate: Step = |world, service, key| {
        let engine = engine(world, service, key);
        let mut session = engine.open(&stage()).block_on()?;
        session.rotate_data_key(&[]).block_on()
    };
    let calls =
        [("seal", seal, 2), ("add", add, 2), ("replace", replace, 2), ("rotate", rotate, 3)];
    for (name, step, expected) in calls {
        let mut faults = 0;
        for n in 0.. {
            let mut done = false;
            for when in [When::Before, When::After] {
                let at = format!("{name}, call {n} lost {when:?}");
                let (world, service) = (World::default(), Rc::new(Service::default()));
                let key = Key::generate().unwrap();
                deploy(&world, &v1);
                let plain = world.rows();
                if name != "seal" {
                    seal(&world, &service, &key).unwrap();
                }
                let before = stored(&world);
                service.take_calls();
                service.fail.set(Some((n, when)));
                match step(&world, &service, &key) {
                    Ok(()) => {
                        assert_eq!(service.take_calls().len(), n, "{at}: the fault did not strike");
                        done = true;
                        break;
                    }
                    Err(e) => assert!(is_unavailable(&e), "{at}: {e}"),
                }
                faults += 1;
                assert!(stored(&world) == before, "{at}: the store changed");
                service.fail.set(None);
                step(&world, &service, &key).unwrap();
                let session = engine(&world, &service, &key).open(&stage()).block_on().map(|s| {
                    assert_eq!(s.sealing(), Sealing::Sealed, "{at}");
                    let ring = s.keyring().unwrap();
                    assert_eq!((ring.format, ring.data_keys.len()), (2, 1), "{at}");
                    s.rows().block_on().unwrap()
                });
                assert_eq!(session.unwrap(), plain, "{at}");
            }
            if done {
                break;
            }
        }
        assert_eq!(faults, 2 * expected, "{name}");
    }
}

/// Crash at every write of a rotation under a service's key: the next run converges, and the
/// service's key still opens the stage.
#[test]
fn every_crash_while_rotating_under_a_service_s_key_converges() {
    for writes in 0.. {
        let world = World::by_service();
        deploy(&world, &v1);
        let rows = world.rows();
        let crashing = Crashing::after(&world.store, writes);
        let crashed = world.engine_on(&crashing);
        let mut session = crashed.open(&stage()).block_on().unwrap();
        let done = session.rotate_data_key(&[]).block_on();
        drop(session);
        let engine = world.engine();
        let session = engine.open(&stage()).block_on().unwrap();
        assert_eq!(session.rows().block_on().unwrap(), rows, "crash after {writes} writes");
        assert_eq!(session.keyring().unwrap().data_keys.len(), 1);
        match done {
            Ok(()) => return assert!(writes > 5, "{writes}"),
            Err(Error::Store(StoreError::Io { .. })) => {}
            Err(e) => panic!("crash after {writes} writes: {e}"),
        }
    }
}

#[test]
fn a_stack_reference_reads_a_stage_sealed_under_a_service_s_key() {
    let world = World::by_service();
    let service = world.service.clone().unwrap();
    deploy(&world, &|stack| {
        let photos = stack.add("photos", Bucket::new("eu"));
        stack.output("bucket", photos.output::<String>("name"));
    });
    // The reading stage is plain, and its plan is given the key that opens the other one.
    let engine = Engine::new(&world.store, world.providers());
    let other = StageAddress::in_default("ops", "test").unwrap();
    let session = engine.open(&other).block_on().unwrap();
    let mut stack = session.stack().block_on();
    let name = stack.reference("app", "test").output::<String>("bucket");
    stack.output("name", name);
    session.plan_with(&stack, &[&service.kms("state")]).block_on().unwrap();

    service.down.set(true);
    let error = session.plan_with(&stack, &[&service.kms("state")]).block_on();
    let error = error.unwrap_err().to_string();
    assert!(error.contains("app/test") && error.contains("could not be asked"), "{error}");
}
