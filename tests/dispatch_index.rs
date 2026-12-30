use gesta_iac::{
    dispatch::{Error, JournalEntry, Resolution, dirty_root, journal_root, resolution_root},
    identity::{DispatchId, ResourceId},
    record::transport::canonical,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write;

fn cases(check: &str) -> impl Iterator<Item = Value> {
    include_str!("fixtures/m32-1/v9/journal.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(move |case| case["check"] == check)
}

fn slot(mut request: Value) -> JournalEntry {
    request.as_object_mut().unwrap().remove("expected").unwrap();
    serde_json::from_value(request).unwrap()
}

#[test]
fn journal_indexes_exclude_cas_arguments() {
    for case in cases("journal_index") {
        let requests = case["input"].as_array().unwrap();
        assert!(serde_json::from_value::<JournalEntry>(requests[0].clone()).is_err());
        let rows: Vec<_> = requests.iter().rev().cloned().map(slot).collect();
        assert_eq!(journal_root(&rows).unwrap().unwrap(), case["expect"]["ok"], "{}", case["case"]);
    }
}

#[test]
fn operation_roots_match_the_public_object_dictionary() {
    let objects: Value =
        serde_json::from_str(include_str!("fixtures/m32-1/v9/objects.json")).unwrap();
    let entries =
        |root: &Value| objects[root.as_str().unwrap()]["entries"].as_array().unwrap().iter().rev();
    for case in cases("operation") {
        let header = &case["input"];
        let root = &header["journal_root"];
        let rows: Vec<JournalEntry> = entries(root)
            .flat_map(|resource| entries(&resource["value"]))
            .map(|entry| serde_json::from_value(entry["value"].clone()).unwrap())
            .collect();
        assert_eq!(journal_root(&rows).unwrap().as_deref(), root.as_str());

        let dirty = &header["dirty"]["root"];
        let members = entries(dirty).map(|entry| entry["key"].as_str().unwrap().parse().unwrap());
        assert_eq!(dirty_root(members).unwrap().as_deref(), dirty.as_str());

        let resolutions = &header["resolution_root"];
        let values: Vec<(DispatchId, Resolution)> = entries(resolutions)
            .map(|entry| {
                let key = entry["key"].as_str().unwrap().parse().unwrap();
                (key, serde_json::from_value(entry["value"].clone()).unwrap())
            })
            .collect();
        let bindings = values.iter().map(|(key, value)| (*key, value));
        assert_eq!(resolution_root(bindings).unwrap().as_deref(), resolutions.as_str());
    }
}

#[test]
fn empty_indexes_are_null() {
    assert_eq!(journal_root([]).unwrap(), None);
    assert_eq!(dirty_root([]).unwrap(), None);
    assert_eq!(resolution_root([]).unwrap(), None);
}

fn pending() -> JournalEntry {
    let case = cases("journal_index").find(|case| case["case"] == "index-create").unwrap();
    slot(case["input"][0].clone())
}

#[test]
fn duplicate_keys_cannot_hide_conflicting_slots() {
    let row = pending();
    let mut other = row.clone();
    other.outcome = "observed".into();
    assert!(matches!(journal_root([&row, &other]), Err(Error::InvalidIndex)));
    other.resource = format!("{:032x}", 42).parse().unwrap();
    assert!(matches!(journal_root([&row, &other]), Err(Error::InvalidIndex)));
    assert!(matches!(dirty_root([row.resource; 2]), Err(Error::InvalidIndex)));
    let value = Resolution {
        action: "create".into(),
        instance: "abcdefghijklmno2".parse().unwrap(),
        intent: row.version,
        mode: "approved".into(),
    };
    assert!(matches!(resolution_root([(row.dispatch, &value); 2]), Err(Error::InvalidIndex)));
}

fn digest(value: Value) -> String {
    let bytes = canonical(&value).unwrap();
    assert!(bytes.len() <= 65_536);
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

fn split(entries: &[Value], at: usize) -> String {
    let children = [&entries[..at], &entries[at..]].map(|part| {
        let page = digest(json!({"kind":"leaf", "entries":part}));
        json!({"first":part[0]["key"], "page":page})
    });
    digest(json!({"kind":"branch", "children":children}))
}

#[test]
fn dirty_pages_split_after_256_members() {
    let ids: Vec<ResourceId> = (0..257).map(|n| format!("{n:032x}").parse().unwrap()).collect();
    let entries: Vec<_> = ids.iter().map(|id| json!({"key":id, "value":true})).collect();
    assert_eq!(dirty_root(ids).unwrap().unwrap(), split(&entries, 256));
}

#[test]
fn dispatch_pages_split_on_encoded_size_before_entry_limit() {
    let base = pending();
    // Each pending entry is 360 bytes plus its separator. The 182nd crosses 65,536.
    let rows: Vec<_> = (0..182)
        .map(|n| JournalEntry { dispatch: format!("{n:032x}").parse().unwrap(), ..base.clone() })
        .collect();
    let entries: Vec<_> = rows.iter().map(|row| json!({"key":row.dispatch, "value":row})).collect();
    let inner = split(&entries, 181);
    let outer = digest(json!({"kind":"leaf", "entries":[{"key":base.resource, "value":inner}]}));
    assert_eq!(journal_root(&rows).unwrap().unwrap(), outer);
}
