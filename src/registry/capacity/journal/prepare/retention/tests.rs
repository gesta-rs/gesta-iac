use super::*;
use serde_json::json;
use std::sync::LazyLock;

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/m32-1/v9/", $name))
    };
}
static PAGES: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(fixture!("objects.json")).unwrap());
static VERSIONS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(fixture!("versions.json")).unwrap());
fn case(rows: &str, name: &str) -> Value {
    rows.lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap())
        .find(|v| v["case"] == name)
        .unwrap()
}
fn publish(r: &mut Retention, objects: &mut Objects, head: &Value) {
    let mut pins = Objects::default();
    let mut stack: Vec<_> = roots(head).map(|s| (s.to_owned(), true)).collect();
    while let Some((id, page)) = stack.pop() {
        let bytes = if page {
            transport::encode(&transport::canonical(&PAGES[&id]).unwrap()).unwrap()
        } else {
            VERSIONS[&id].as_str().unwrap().to_owned()
        };
        stack.extend(
            children(&Node { page, references: 1 }, &transport::decode(&bytes).unwrap()).unwrap(),
        );
        pins.insert(id, bytes, Vec::new());
    }
    Additions::build(Some((r, objects)), head, &pins, std::iter::empty())
        .unwrap()
        .install(r, objects, pins);
}
fn drain(r: &mut Retention, objects: &mut Objects, stage: StageId) {
    for _ in 0..16 {
        let Some(t) = r.begin(stage, 1000).unwrap() else {
            return;
        };
        let effect = r.apply(objects, &t).unwrap();
        *r = serde_json::from_slice(&serde_json::to_vec(r).unwrap()).unwrap();
        assert_eq!(r.begin(stage, 1000).unwrap(), Some(t.clone()));
        assert_eq!(r.apply(objects, &t), Ok(effect));
        r.ticket = None;
    }
    panic!("queue did not drain");
}
#[test]
fn cleanup_crash_preserves_the_shared_branch_and_its_payload() {
    let steps = fixture!("steps.jsonl");
    let start = case(steps, "gc-begin")["expect"]["ok"].clone();
    let stage = serde_json::from_value(start["stage"].clone()).unwrap();
    let old = &PAGES[start["parent"].as_str().unwrap()];
    let new_id=case(fixture!("wire.jsonl"),"shared-prepare")["input"]["request"]["body"]["manifest"]["candidate_head"].clone();
    let new = &PAGES[new_id.as_str().unwrap()];
    let mut r = Retention::default();
    let mut objects = Objects::default();
    publish(&mut r, &mut objects, old);
    publish(&mut r, &mut objects, new);
    r.retire(hash(old).unwrap(), old.clone());
    let t = r.begin(stage, 1000).unwrap().unwrap();
    assert_eq!(t.parent, start["parent"]);
    assert_eq!(t.edge, start["edge"]);
    let effect = r.apply(&mut objects, &t).unwrap();
    assert_eq!(json!(effect), case(steps, "gc-edge")["expect"]["ok"]);
    drain(&mut r, &mut objects, stage);
    let expected = &case(steps, "gc-drain")["expect"]["ok"];
    for id in expected["preserved"].as_array().unwrap() {
        let key = id.as_str().unwrap();
        assert!(objects.contains_key(key));
        assert_eq!(r.nodes[key].references, 1);
    }
    for id in expected["retired"].as_array().unwrap() {
        assert!(!objects.contains_key(id.as_str().unwrap()));
    }
    r.retire(hash(new).unwrap(), new.clone());
    drain(&mut r, &mut objects, stage);
    assert!(objects.keys().next().is_none() && r.nodes.is_empty());
}
#[test]
fn retired_objects_stay_charged_until_the_last_edge_is_released() {
    let stage = "00000000000000000000000000000005".parse().unwrap();
    let mut p = Published::initial(stage).unwrap();
    let input = &case(fixture!("publication.jsonl"), "shared-version")["input"];
    let parents = input["parents"].as_array().unwrap();
    let heads = parents.iter().map(|id| json!({"roots":{"resources":id}}));
    for head in heads {
        publish(&mut p.retention, &mut p.objects, &head);
        p.retention.retire(hash(&head).unwrap(), head);
    }
    let objects: u64 =
        p.objects.keys().map(|id| p.objects.read(id).unwrap().len() as u64 + 512).sum();
    assert_eq!(p.retained_bytes().unwrap(), objects + 512 * parents.len() as u64);
    drain(&mut p.retention, &mut p.objects, stage);
    assert_eq!(p.retained_bytes().unwrap(), 0);
}

#[test]
fn distinct_leaves_release_the_same_version_only_once_each() {
    let input = &case(fixture!("publication.jsonl"), "shared-version")["input"];
    let id = input["version"].as_str().unwrap();
    let mut r = Retention::default();
    let mut objects = Objects::default();
    let heads: Vec<_> = input["parents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| json!({"roots":{"resources":p}}))
        .collect();
    for h in &heads {
        publish(&mut r, &mut objects, h);
    }
    assert_eq!(r.nodes[id].references, 2);
    let stage = "00000000000000000000000000000005".parse().unwrap();
    r.retire(hash(&heads[0]).unwrap(), heads[0].clone());
    drain(&mut r, &mut objects, stage);
    assert_eq!(r.nodes[id].references, 1);
    assert_eq!(
        objects.read(id).unwrap(),
        transport::decode(VERSIONS[id].as_str().unwrap()).unwrap()
    );
    r.retire(hash(&heads[1]).unwrap(), heads[1].clone());
    drain(&mut r, &mut objects, stage);
    assert!(objects.keys().next().is_none());
}
