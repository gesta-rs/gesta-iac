use std::collections::BTreeMap;

use gesta_iac::legacy::{Error, Proposal, Unknown};
use gesta_iac::seal::{Key, Keyring, OpenKeyring, StateKey};
use gesta_iac::{MemoryStore, Removal, ResourceState, StageAddress, StateStore, StoreError};
use pollster::FutureExt as _;
use serde::Deserialize;
use serde_json::{Value, json};

fn proposal(names: &[&str]) -> Proposal {
    Proposal {
        address: StageAddress::in_default("app", "test").unwrap(),
        locator: "original-object-37".into(),
        stage: "00000000000000000000000000000011".parse().unwrap(),
        ids: names
            .iter()
            .enumerate()
            .map(|(i, name)| (name.to_string(), format!("{i:032x}").parse().unwrap()))
            .collect(),
    }
}

fn row(fqn: &str) -> Value {
    json!({
        "format": 2, "resource_type": "Cloudflare.WorkerScript", "fqn": fqn,
        "instance_id": "i-1", "status": "created", "props": {"name": "original-name"}
    })
}

fn put(store: &MemoryStore, proposal: &Proposal, fqn: &str, value: &Value) {
    let bytes = serde_json::to_vec_pretty(value).unwrap();
    store.put(&proposal.address, fqn, &bytes).block_on().unwrap();
}

const TYPES: &[&str] = &["Cloudflare.WorkerScript"];

#[test]
fn nested_fqns_are_roots_and_each_copy_keeps_its_own_lookup_and_edges() {
    let p = proposal(&["worker", "api/worker", "caller"]);
    let store = MemoryStore::new();
    for name in ["worker", "api/worker"] {
        put(&store, &p, name, &row(name));
    }
    let mut caller = row("caller");
    caller["status"] = json!("updating");
    caller["upstream"] = json!(["api/worker"]);
    caller["prior"] = json!({"props": {"name": "before"}, "attrs": {"id": 42}});
    caller["removal"] = json!("protect");
    caller["old"] = json!([
        {"instance_id": "i-0", "props": {"name": "old"}, "attrs": {"id": 5},
         "upstream": ["worker"], "retained": true},
        {"instance_id": "interrupted", "props": {}, "upstream": ["api/worker", "worker"]}
    ]);
    put(&store, &p, "caller", &caller);
    let before = store.list(&p.address).block_on().unwrap();
    let nested = p.ids["api/worker"];
    let root = p.ids["worker"];
    for _ in 0..2 {
        let mapped = p.read(&store, &[], TYPES).block_on().unwrap();
        assert_eq!(mapped.proposal.locator, "original-object-37");
        assert_eq!(mapped.proposal.address.to_string(), "default/app/test");
        assert_eq!(
            mapped.resources[&nested].path.to_string(),
            "Cloudflare.WorkerScript=api%2Fworker"
        );
        let resource = &mapped.resources[&p.ids["caller"]];
        assert_eq!(resource.upstream, [nested]);
        assert_eq!(resource.old_upstream, [vec![root], vec![nested, root]]);
        assert_eq!(serde_json::to_value(&resource.source).unwrap(), caller);
        assert_eq!(resource.source.removal, Removal::Protect);
        assert!(mapped.unknown.contains(&Unknown::RecordedReferences));
        assert!(mapped.unknown.contains(&Unknown::ExternalReads));
        assert!(mapped.outputs().is_none());
    }
    assert_eq!(store.list(&p.address).block_on().unwrap(), before);
}

#[test]
fn missing_edges_never_match_a_suffix_or_another_stage() {
    let p = proposal(&["api/worker", "caller"]);
    let store = MemoryStore::new();
    let mut other = proposal(&["worker"]);
    other.address = StageAddress::in_default("app", "prod").unwrap();
    put(&store, &other, "worker", &row("worker"));
    put(&store, &p, "api/worker", &row("api/worker"));
    for old in [false, true] {
        let mut caller = row("caller");
        if old {
            caller["old"] = json!([{"instance_id": "old", "props": {}, "upstream": ["worker"]}]);
        } else {
            caller["upstream"] = json!(["worker"]);
        }
        put(&store, &p, "caller", &caller);
        assert!(matches!(p.read(&store, &[], TYPES).block_on(),
            Err(Error::Unresolved { from, to }) if from == "caller" && to == "worker"));
    }
}

#[test]
fn inconsistent_inventory_tokens_and_candidates_are_refused() {
    let store = MemoryStore::new();
    let mut p = proposal(&["worker", "api/worker"]);
    put(&store, &p, "worker", &row("worker"));
    assert!(matches!(p.read(&store, &[], TYPES).block_on(), Err(Error::InventoryMismatch)));
    put(&store, &p, "api/worker", &row("worker"));
    assert!(matches!(
        p.read(&store, &[], TYPES).block_on(),
        Err(Error::Store(StoreError::Corrupt { .. }))
    ));
    let mut invalid = row("api/worker");
    invalid["resource_type"] = json!("invalid/token");
    put(&store, &p, "api/worker", &invalid);
    assert!(matches!(p.read(&store, &[], TYPES).block_on(), Err(Error::Address(_))));
    let mut duplicate = row("api/worker");
    duplicate["old"] = json!([{"instance_id": "i-1", "props": {}}]);
    put(&store, &p, "api/worker", &duplicate);
    assert!(matches!(p.read(&store, &[], TYPES).block_on(), Err(Error::AmbiguousInstance(_))));
    put(&store, &p, "api/worker", &row("api/worker"));
    assert!(matches!(p.read(&store, &[], &[]).block_on(), Err(Error::UnsupportedType(_))));
    p.ids.insert("api/worker".into(), p.ids["worker"]);
    assert!(matches!(p.read(&store, &[], TYPES).block_on(), Err(Error::DuplicateId)));
    p.address = "bank/app/test".parse().unwrap();
    assert!(matches!(
        p.read(&store, &[], TYPES).block_on(),
        Err(Error::Store(StoreError::UnsupportedProject { .. }))
    ));
}

#[test]
fn sealed_legacy_rows_and_outputs_open_without_rewriting_source_or_history() {
    #[derive(Deserialize)]
    struct Fixture {
        keyring: String,
        rows: BTreeMap<String, String>,
        outputs: String,
        plain: Vec<ResourceState>,
    }
    let fixture: Fixture =
        serde_json::from_str(include_str!("fixtures/sealed-0.2.0.json")).unwrap();
    let p = proposal(&["logs", "photos", "thumbs"]);
    let stage = &p.address;
    let store = MemoryStore::new();
    store.put_keyring(stage, fixture.keyring.as_bytes()).block_on().unwrap();
    for (fqn, bytes) in &fixture.rows {
        store.put(stage, fqn, bytes.as_bytes()).block_on().unwrap();
    }
    store.put_outputs(stage, fixture.outputs.as_bytes()).block_on().unwrap();
    let before = store.history(stage, None, 10).block_on().unwrap();
    let key = StateKey::new(Key::parse("BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc").unwrap());
    let types = &["Fake.Bucket", "Fake.Function"];
    assert!(matches!(
        p.read(&store, &[], types).block_on(),
        Err(Error::Store(StoreError::Seal(_)))
    ));
    let mapped = p.read(&store, &[&key], types).block_on().unwrap();
    for source in fixture.plain {
        assert_eq!(mapped.resources[&p.ids[&source.fqn]].source, source);
    }
    assert_eq!(mapped.resources[&p.ids["thumbs"]].upstream, [p.ids["photos"]]);
    assert!(mapped.unknown.contains(&Unknown::OutputProducers));
    let ring = Keyring::parse(stage, fixture.keyring.as_bytes()).unwrap();
    let open = OpenKeyring::open(stage, ring, &[&key]).block_on().unwrap();
    let plain = open.sealer().open(".outputs", fixture.outputs.as_bytes()).unwrap();
    let record: Value = serde_json::from_slice(&plain).unwrap();
    let (timestamp, outputs) = mapped.outputs().unwrap();
    assert_eq!(timestamp, record["deployed_at"]);
    assert_eq!(serde_json::to_value(outputs).unwrap(), record["outputs"]);
    assert_eq!(store.history(stage, None, 10).block_on().unwrap(), before);
    assert_eq!(store.keyring(stage).block_on().unwrap().unwrap(), fixture.keyring.as_bytes());
    assert_eq!(store.outputs(stage).block_on().unwrap().unwrap(), fixture.outputs.as_bytes());
    let after = store.list(stage).block_on().unwrap();
    for (fqn, bytes) in fixture.rows {
        assert_eq!(after[&fqn], bytes.as_bytes());
    }
}
