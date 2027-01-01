//! A stage sealed by gesta-iac 0.2.0, before key services: it must open for good.

use std::collections::BTreeMap;

use gesta_iac::seal::{Key, KeyWrapper, Keyring, OpenKeyring, Passphrase, StateKey};
use gesta_iac::{Engine, MemoryStore, Providers, StageAddress, StateStore};
use pollster::FutureExt as _;
use serde::Deserialize;

/// Test keys, made for the fixture and used nowhere else.
const KEY: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
const PASSPHRASE: &str = "a fixture passphrase";

#[derive(Deserialize)]
struct Fixture {
    keyring: String,
    rows: BTreeMap<String, String>,
    outputs: String,
    /// The rows as 0.2.0 read them.
    plain: serde_json::Value,
}

fn fixture() -> Fixture {
    serde_json::from_str(include_str!("fixtures/sealed-0.2.0.json")).unwrap()
}

fn stage() -> StageAddress {
    StageAddress::in_default("app", "test").unwrap()
}

fn key() -> StateKey {
    StateKey::new(Key::parse(KEY).unwrap())
}

fn keys() -> [Box<dyn KeyWrapper>; 2] {
    [Box::new(key()), Box::new(Passphrase::new(PASSPHRASE))]
}

#[test]
fn a_stage_sealed_by_0_2_0_opens_with_each_of_its_keys() {
    let fixture = fixture();
    for key in keys() {
        let store = MemoryStore::new();
        store.put_keyring(&stage(), fixture.keyring.as_bytes()).block_on().unwrap();
        for (fqn, row) in &fixture.rows {
            store.put(&stage(), fqn, row.as_bytes()).block_on().unwrap();
        }
        store.put_outputs(&stage(), fixture.outputs.as_bytes()).block_on().unwrap();

        let engine = Engine::new(&store, Providers::new());
        let session = engine.open_with(&stage(), &[&*key]).block_on().unwrap();
        let rows = serde_json::to_value(session.rows().block_on().unwrap()).unwrap();
        assert_eq!(rows, fixture.plain);
        drop(session);
        // Opening it wrote nothing.
        let keyring = store.keyring(&stage()).block_on().unwrap().unwrap();
        assert_eq!(String::from_utf8(keyring).unwrap(), fixture.keyring);
    }
}

#[test]
fn its_keyring_is_written_back_byte_for_byte_and_stays_format_1() {
    let fixture = fixture();
    let parsed = Keyring::parse(&stage(), fixture.keyring.as_bytes()).unwrap();
    assert_eq!(String::from_utf8(parsed.to_bytes().unwrap()).unwrap(), fixture.keyring);

    let mut open = OpenKeyring::open(&stage(), parsed, &[&key()]).block_on().unwrap();
    let new = StateKey::new(Key::generate().unwrap());
    open.add(&[&new]).block_on().unwrap();
    assert_eq!(open.keyring().format, 1);
    let text = String::from_utf8(open.keyring().to_bytes().unwrap()).unwrap();
    assert!(!text.contains("kms"), "{text}");
}

#[test]
fn its_outputs_record_opens() {
    let fixture = fixture();
    let keyring = Keyring::parse(&stage(), fixture.keyring.as_bytes()).unwrap();
    let open = OpenKeyring::open(&stage(), keyring, &[&key()]).block_on().unwrap();
    let opened = open.sealer().open(".outputs", fixture.outputs.as_bytes());
    let record: serde_json::Value = serde_json::from_slice(&opened.unwrap()).unwrap();
    assert!(record.is_object(), "{record}");
}
