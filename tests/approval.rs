use gesta_iac::dispatch::{ResolutionMode, check_intent};
use gesta_iac::record::{Map, Record, RecordKey, Slot, Value, transport};
use gesta_iac::seal::Key;
use serde_json::Value as Json;

const APPROVAL: &str = include_str!("fixtures/m32-1/v9/approval.jsonl");
const VERSIONS: &str = include_str!("fixtures/m32-1/v9/versions.json");

fn cases() -> impl Iterator<Item = Json> {
    APPROVAL
        .lines()
        .map(|line| serde_json::from_str::<Json>(line).unwrap())
        .filter(|case| case["check"] == "check_intent")
}

fn open(versions: &Json, input: &Json) -> Record {
    let approved = &input["approved"];
    let version = approved["version"].as_str().unwrap();
    let frame = transport::decode(versions[version].as_str().unwrap()).unwrap();
    assert_eq!(frame.len() as u64, approved["length"].as_u64().unwrap());
    let key = Key::parse("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8").unwrap();
    let bound = RecordKey::new(
        "00000000000000000000000000000004".parse().unwrap(),
        "00000000000000000000000000000005".parse().unwrap(),
        "test-1",
        &key,
    )
    .unwrap();
    let slot =
        Slot::new("approved_intent", "00000000000000000000000000000006".parse().unwrap(), None)
            .unwrap();
    bound.open(&frame, &slot).unwrap()
}

fn native(value: Json) -> Value {
    match value {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(b),
        Json::Number(n) => Value::Uint(n.as_u64().unwrap()),
        Json::String(s) => Value::Text(s),
        Json::Array(items) => Value::Array(items.into_iter().map(native).collect()),
        Json::Object(map) if map.len() == 1 && map.contains_key("$bytes") => {
            Value::Bytes(transport::decode(map["$bytes"].as_str().unwrap()).unwrap())
        }
        Json::Object(map) => Value::Map(map.into_iter().map(|(k, v)| (k, native(v))).collect()),
    }
}

fn proposal(value: Json) -> Map {
    let Value::Map(map) = native(value) else { unreachable!() };
    map
}

#[test]
fn provider_evidence_is_bound_to_every_pinned_field() {
    use gesta_iac::dispatch::{Correlation, Recovery, Verdict};
    fn correlation(m: &Map) -> Correlation<'_> {
        Correlation {
            dispatch: m["dispatch"].text().unwrap().parse().unwrap(),
            intent: m["intent"].text().unwrap(),
            action: m["action"].text().unwrap(),
            instance: m["instance"].text().unwrap().parse().unwrap(),
            lookup: m["lookup"].bytes().unwrap(),
            scope: m["scope"].bytes().unwrap(),
        }
    }
    let mut count = 0;
    for line in APPROVAL.lines() {
        let mut case: Json = serde_json::from_str(line).unwrap();
        if case["check"] != "provider_evidence" {
            continue;
        }
        count += 1;
        let input = proposal(case["input"].take());
        let evidence = input["evidence"].map().unwrap();
        let proof = match evidence["proof"].text().unwrap() {
            "absent" | "present" => Recovery::Inconclusive,
            "deleted" => Recovery::Deleted,
            "applied" => Recovery::Applied(()),
            "not_applied_final" => Recovery::NotAppliedFinal,
            "refusal_final" => Recovery::RefusedFinal,
            other => panic!("unknown proof {other}"),
        };
        let actual = correlation(&input).check(&correlation(evidence), &proof);
        let result = match actual {
            Ok(v) => serde_json::json!({"ok":match v{
                Verdict::Wait=>"wait",Verdict::Record=>"record",Verdict::RecordDeleted=>"record_deleted",
                Verdict::Retry=>"retry",Verdict::Fail=>"fail",_=>panic!("unknown verdict")
            }}),
            Err(e) => serde_json::json!({"error":e.to_string()}),
        };
        assert_eq!(case["expect"], result, "{}", case["case"]);
    }
    assert_eq!(count, 14);
}

#[test]
fn frozen_approval_ceiling() {
    let versions = serde_json::from_str(VERSIONS).unwrap();
    for mut case in cases() {
        let approved = open(&versions, &case["input"]);
        let proposed = proposal(case["input"]["proposed"].take());
        let result = check_intent(&approved, &proposed);
        let name = case["case"].as_str().unwrap();
        if let Some(code) = case["expect"]["error"].as_str() {
            assert_eq!(result.unwrap_err().to_string(), code, "{name}");
        } else {
            let mode = match name {
                "exact" => ResolutionMode::Approved,
                "replace-update" => ResolutionMode::Reduced,
                "update-noop" | "replace-noop" => ResolutionMode::Satisfied,
                _ => panic!("unclassified approval case: {name}"),
            };
            assert_eq!(result.unwrap(), mode, "{name}");
        }
    }
}

fn field<'a>(map: &'a mut Map, path: &str) -> &'a mut Value {
    let Some((head, tail)) = path.split_once('/') else { return map.get_mut(path).unwrap() };
    let Value::Map(child) = map.get_mut(head).unwrap() else { unreachable!() };
    field(child, tail)
}

#[test]
fn reductions_cannot_reuse_the_reserved_copy_or_change_the_basis() {
    let versions = serde_json::from_str(VERSIONS).unwrap();
    for name in ["replace-update", "replace-noop"] {
        let mut case = cases().find(|case| case["case"] == name).unwrap();
        let approved = open(&versions, &case["input"]);
        let original = approved.payload().unwrap();
        let mut proposed = proposal(case["input"]["proposed"].take());
        let mut reject = |path: &str, replacement: Value| {
            let saved = std::mem::replace(field(&mut proposed, path), replacement);
            assert!(check_intent(&approved, &proposed).is_err(), "{name} {path}");
            *field(&mut proposed, path) = saved;
        };
        reject("instance", original["instance"].clone());
        reject("order", Value::Text("create_first".into()));
        reject("destroys", Value::Array(vec![Value::Text("delete:zyxwvutsrqponmlk".into())]));
        reject("recorded_basis", Value::Text("0".repeat(64)));
        reject("policy/protect", Value::Bool(true));
        reject("preflight/physical_id", Value::Text("different".into()));
        reject("provider_bounds/outcome_bytes", Value::Uint(16384));
        if name == "replace-update" {
            reject("proposal/lookup", Value::Bytes(b"{}".to_vec()));
            reject("proposal/instance", original["instance"].clone());
            reject("proposal/safeguard/protect", Value::Bool(true));
        }
        proposed.insert("proposal".into(), original["proposal"].clone());
        assert!(check_intent(&approved, &proposed).is_err(), "{name}");
    }
}
