use gesta_iac::{
    capacity::{Error, FrozenPlan},
    record::{MAX_FRAME, transport::canonical},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fmt::Write, sync::LazyLock};

static OBJECTS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("fixtures/m32-1/v9/objects.json")).unwrap());

fn freezes() -> impl Iterator<Item = Value> {
    include_str!("fixtures/m32-1/v9/wire.jsonl")
        .lines()
        .filter(|s| s.contains("/freeze-plan\""))
        .map(|s| serde_json::from_str(s).unwrap())
}

fn leaf(name: &str) -> Value {
    let case = freezes().find(|row| row["case"] == name).unwrap();
    OBJECTS[case["input"]["request"]["body"]["plan_root"].as_str().unwrap()].clone()
}

#[test]
fn v9_freezes_count_blocked_work_and_share_replacement_identity() {
    let mut cases = 0;
    for row in freezes() {
        cases += 1;
        let body = &row["input"]["request"]["body"];
        let stage = body["grant"]["stage"].as_str().unwrap().parse().unwrap();
        let operation = body["operation"].as_str().unwrap().parse().unwrap();
        let expected = &row["expect"]["ok"]["body"];
        let plan = match body["plan_root"].as_str() {
            None => FrozenPlan::empty(stage, operation),
            Some(root) if expected["error"] == "missing_object" => {
                let result = FrozenPlan::verify(stage, operation, root, |_| None);
                assert_eq!(result.unwrap_err(), Error::MissingObject);
                continue;
            }
            Some(root) => {
                let bytes = canonical(&OBJECTS[root]).unwrap();
                FrozenPlan::verify(stage, operation, root, |key| {
                    (key == root).then_some(bytes.as_slice())
                })
                .unwrap()
            }
        };
        assert_eq!(plan.stage(), stage);
        assert_eq!(plan.operation(), operation);
        assert_eq!(plan.root(), expected["plan_root"].as_str());
        let count = match row["case"].as_str().unwrap() {
            "partial-freeze" => 4,
            "local-freeze" => 0,
            _ => 1,
        };
        assert_eq!(plan.resources(), count, "{}", row["case"]);
        if let Some(root) = plan.root() {
            for entry in OBJECTS[root]["entries"].as_array().unwrap() {
                let value = &entry["value"];
                let resource = value["resource"].as_str().unwrap().parse().unwrap();
                let instance = value["instance"].as_str().unwrap().parse().unwrap();
                assert!(plan.contains(resource));
                assert_eq!(
                    plan.approves_create(resource, instance),
                    matches!(
                        value["action"].as_str().unwrap(),
                        "create" | "create_replacement" | "replace_create_first"
                    )
                );
            }
        }
    }
    assert_eq!(cases, 14);
}

fn hash(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

fn verify(root: &str, pages: &[(&str, &[u8])]) -> Result<FrozenPlan, Error> {
    let stage = "00000000000000000000000000000005".parse().unwrap();
    let operation = "0000000000000000000000000000000a".parse().unwrap();
    FrozenPlan::verify(stage, operation, root, |key| {
        pages.iter().find(|(id, _)| *id == key).map(|(_, bytes)| *bytes)
    })
}

fn single(bytes: &[u8]) -> Result<FrozenPlan, Error> {
    let root = hash(bytes);
    verify(&root, &[(&root, bytes)])
}

#[test]
fn content_address_canonical_form_and_page_bounds_are_independent() {
    let mut bytes = canonical(&leaf("first-freeze")).unwrap();
    let root = hash(&bytes);
    bytes.push(b'\n');
    assert_eq!(single(&bytes).unwrap_err(), Error::InvalidPlan);
    let other = canonical(&leaf("update-freeze")).unwrap();
    assert_eq!(verify(&root, &[(&root, &other)]).unwrap_err(), Error::InvalidPlan);
    assert_eq!(single(&vec![b' '; 65_537]).unwrap_err(), Error::TooLarge);
    let children: Vec<_> =
        (0..257).map(|i| json!({"first":format!("{i:032x}"), "page":root})).collect();
    let branch = json!({"kind":"branch", "children":children});
    assert_eq!(single(&canonical(&branch).unwrap()).unwrap_err(), Error::TooLarge);
}

#[test]
fn branch_minima_ranges_and_prerequisites_cross_page_boundaries() {
    let partial = leaf("partial-freeze");
    let entries = partial["entries"].as_array().unwrap();
    let left = canonical(&json!({"kind":"leaf", "entries":&entries[..3]})).unwrap();
    let right = canonical(&json!({"kind":"leaf", "entries":&entries[3..]})).unwrap();
    let a = hash(&left);
    let b = hash(&right);
    let run = |branch: &Value| {
        let bytes = canonical(branch).unwrap();
        let root = hash(&bytes);
        verify(&root, &[(&root, &bytes), (&a, &left), (&b, &right)])
    };
    let mut branch = json!({"kind":"branch", "children":[
        {"first":entries[0]["key"], "page":a}, {"first":entries[3]["key"], "page":b}
    ]});
    let plan = run(&branch).unwrap();
    assert_eq!(plan.resources(), 4);
    let first = entries[0]["value"]["resource"].as_str().unwrap().parse().unwrap();
    let blocked = entries[3]["value"]["instance"].as_str().unwrap().parse().unwrap();
    assert!(!plan.approves_create(first, blocked));
    branch["children"][1]["first"] = entries[2]["key"].clone();
    assert_eq!(run(&branch).unwrap_err(), Error::InvalidPlan);
    branch["children"][1]["first"] = entries[3]["key"].clone();
    branch["children"].as_array_mut().unwrap().reverse();
    assert_eq!(run(&branch).unwrap_err(), Error::InvalidPlan);
}

#[test]
fn dispatch_id_order_does_not_imply_execution_order() {
    let mut page = leaf("partial-freeze");
    let entries = &mut page["entries"];
    entries[3]["value"]["requires"] = Value::Null;
    entries[2]["value"]["requires"] = entries[3]["key"].clone();
    assert_eq!(single(&canonical(&page).unwrap()).unwrap().resources(), 4);
    page["entries"][3]["value"]["requires"] = page["entries"][2]["key"].clone();
    assert_eq!(single(&canonical(&page).unwrap()).unwrap_err(), Error::InvalidPlan);
}

#[test]
fn reject_invalid_public_dispatches_even_under_a_matching_digest() {
    let replacement = leaf("replacement-freeze");
    let first = &replacement["entries"][0];
    let second = &replacement["entries"][1];
    for (path, bad) in [
        ("/0/key", second["key"].clone()),
        ("/0/value/action", json!("delete")),
        ("/0/value/intent/length", json!(0)),
        ("/0/value/intent/length", json!(MAX_FRAME + 1)),
        ("/0/value/intent/version", json!("A".repeat(64))),
        ("/0/value/requires", second["key"].clone()),
        ("/1/value/action", json!("unknown")),
        ("/1/value/instance", first["value"]["instance"].clone()),
        ("/1/value/resource", json!("0".repeat(32))),
        ("/1/value/requires", Value::Null),
        ("/1/value/requires", json!("0".repeat(32))),
    ] {
        let mut page = replacement.clone();
        *page["entries"].pointer_mut(path).unwrap() = bad;
        assert_eq!(single(&canonical(&page).unwrap()).unwrap_err(), Error::InvalidPlan, "{path}");
    }
    let mut page = leaf("first-freeze");
    page["entries"][0]["value"]["props"] = json!({});
    assert_eq!(single(&canonical(&page).unwrap()).unwrap_err(), Error::InvalidPlan);
    let value = page["entries"][0]["value"].as_object_mut().unwrap();
    value.remove("props");
    value.remove("requires");
    assert_eq!(single(&canonical(&page).unwrap()).unwrap_err(), Error::InvalidPlan);
}
