use super::*;
use crate::seal::Key;
use serde_json::{Value as Json, json};

const IDENTITY: &str = include_str!("../../tests/fixtures/m32-1/v9/identity.jsonl");
const JOURNAL: &str = include_str!("../../tests/fixtures/m32-1/v9/journal.jsonl");
const CAPACITY: &str = include_str!("../../tests/fixtures/m32-1/v9/capacity.jsonl");

fn text(v: &Json) -> &str {
    v.as_str().unwrap()
}
fn bytes(v: &Json) -> Vec<u8> {
    transport::decode(text(v)).unwrap()
}
fn cases(file: &str) -> impl Iterator<Item = Json> + '_ {
    file.lines().map(|line| serde_json::from_str(line).unwrap())
}

fn project(map: &Map) -> Json {
    fn item(v: &Value) -> Json {
        match v {
            Value::Null => Json::Null,
            Value::Bool(b) => json!(b),
            Value::Uint(n) => json!(n),
            Value::Text(s) => json!(s),
            Value::Bytes(b) => json!({"$bytes":transport::encode(b).unwrap()}),
            Value::Array(a) => Json::Array(a.iter().map(item).collect()),
            Value::Map(m) => project(m),
        }
    }
    Json::Object(map.iter().map(|(k, v)| (k.clone(), item(v))).collect())
}

fn fixture_key<'a>(context: &'a Json, key: &'a Key) -> RecordKey<'a> {
    RecordKey::new(
        text(&context[2]).parse().unwrap(),
        text(&context[3]).parse().unwrap(),
        text(&context[6]),
        key,
    )
    .unwrap()
}

fn opened(input: &Json, index: Option<&JournalIndex>) -> Result<Record> {
    let context = &input["context"];
    let key = Key::parse(text(&input["key"])).unwrap();
    let bound = fixture_key(context, &key);
    let slot = Slot::new(text(&context[4]), text(&context[5]).parse().unwrap(), index)?;
    let record = bound.open(&bytes(&input["record"]), &slot)?;
    assert!(matches!(record.encode(), Err(Error("sealing_required"))));
    let stored = bound.seal(&record, &slot)?;
    let reopened = bound.open(&stored, &slot)?;
    assert!(record.inner == reopened.inner);
    Ok(record)
}

fn check(action: &str, input: &Json) -> Result<Json> {
    match action {
        "parse" => transport::parse(&bytes(input)),
        "base64" => Ok(json!(transport::decode(text(input))?)),
        "counter" => Ok(json!(transport::counter(input)?)),
        "diagnostic" => Ok(json!(transport::diagnostic(str::from_utf8(&bytes(input)).unwrap()))),
        "structural_limits" => {
            validate_structure(&bytes(input))?;
            Ok(json!(true))
        }
        "decode" | "roundtrip" => {
            let data = bytes(input);
            let record = Record::decode(&data)?;
            assert!(record.encode()? == data);
            Ok(project(&record.inner))
        }
        "rewrite_without_extensions" => {
            let mut record = Record::decode(&bytes(input))?;
            record.rewrite(record.payload()?.clone(), Map::new())?;
            Ok(json!(true))
        }
        "validate_inner" => {
            Record::validate(
                cbor::decode(&bytes(&input["inner"]))?,
                input["sealed"].as_bool().unwrap(),
            )?;
            Ok(json!(true))
        }
        "open" => {
            let index = input.get("index").map(|v| serde_json::from_value(v.clone()).unwrap());
            let record = opened(input, index.as_ref())?;
            Ok(json!(transport::encode(&cbor::encode(&record.inner)?)?))
        }
        "aad" => {
            let data = RecordKey::wrapping_context(
                text(&input[2]).parse().unwrap(),
                text(&input[3]).parse().unwrap(),
                text(&input[4]),
            )?;
            Ok(json!(transport::encode(&data)?))
        }
        "validate_outcome" => {
            let context = cases(IDENTITY)
                .find(|c| {
                    c["check"] == "open"
                        && c["input"]["record"] == input["record"]
                        && c["expect"].get("ok").is_some()
                })
                .unwrap();
            let index = serde_json::from_value(input["index"].clone()).unwrap();
            opened(&context["input"], Some(&index))?;
            Ok(json!(true))
        }
        "preflight_count" => {
            preflight_count(text(&input["field"]), input["projected"].as_u64().unwrap() as usize)?;
            Ok(json!(true))
        }
        _ => unreachable!(),
    }
}

#[test]
fn generated_state_cannot_be_copied_to_an_unsealed_stage() {
    let step = cases(include_str!("../../tests/fixtures/m32-1/v9/steps.jsonl"))
        .find(|s| s["case"] == "sealed-state-only")
        .unwrap();
    let input = &step["input"];
    let version = text(&input["version"]);
    let versions: Json =
        serde_json::from_str(include_str!("../../tests/fixtures/m32-1/v9/versions.json")).unwrap();
    let source = cases(IDENTITY).find(|case| case["input"]["record"] == versions[version]).unwrap();
    let record = opened(&source["input"], None).unwrap();
    assert_eq!(
        field(record.payload().unwrap(), "id").unwrap().text().unwrap(),
        text(&input["resource"])
    );
    let result = payload::validate(
        "resource",
        record.payload().unwrap(),
        input["sealed_stage"].as_bool().unwrap(),
    );
    assert_eq!(result.unwrap_err().0, step["expect"]["error"]);
}

#[test]
fn frozen_private_records_and_transport() {
    let mut failures = Vec::new();
    for file in [IDENTITY, JOURNAL, CAPACITY] {
        for case in cases(file) {
            let action = text(&case["check"]);
            if !matches!(
                action,
                "parse"
                    | "base64"
                    | "counter"
                    | "diagnostic"
                    | "structural_limits"
                    | "decode"
                    | "roundtrip"
                    | "rewrite_without_extensions"
                    | "validate_inner"
                    | "open"
                    | "aad"
                    | "validate_outcome"
                    | "preflight_count"
            ) {
                continue;
            }
            let result = check(action, &case["input"]);
            let expected = &case["expect"];
            let matches = match &result {
                Ok(v) => expected.get("ok") == Some(v),
                Err(e) => expected["error"] == e.0,
            };
            if !matches {
                failures.push(format!(
                    "{}: expected {}, got {}",
                    case["case"],
                    expected["error"].as_str().unwrap_or("success"),
                    result.err().map_or("success", |e| e.0)
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn authenticated_journal_needs_the_pinned_slot() {
    let sample = cases(IDENTITY).find(|c| c["case"] == "open-create").unwrap();
    let input = &sample["input"];
    assert!(matches!(opened(input, None), Err(Error("journal_identity"))));
    let index: JournalIndex = serde_json::from_value(input["index"].clone()).unwrap();
    let key = Key::generate().unwrap();
    let context = &input["context"];
    let bound = fixture_key(context, &key);
    let slot = Slot::new("journal", index.resource, Some(&index)).unwrap();
    let record = opened(input, Some(&index)).unwrap();
    let first = bound.seal(&record, &slot).unwrap();
    let mut second = bound.seal(&record, &slot).unwrap();
    assert!(first != second);
    *second.last_mut().unwrap() ^= 1;
    assert!(matches!(bound.open(&second, &slot), Err(Error("unauthentic"))));
}

#[test]
fn opaque_bytes_survive_rewrites_and_sealing_overhead_counts() {
    let sample = cases(IDENTITY).find(|c| c["case"] == "opaque-extension").unwrap();
    let bytes = bytes(&sample["input"]);
    let mut record = Record::decode(&bytes).unwrap();
    let payload = record.payload().unwrap().clone();
    let mut optional = record.inner["extensions"].map().unwrap().clone();
    record.rewrite(payload.clone(), optional.clone()).unwrap();
    assert!(record.encode().unwrap() == bytes);
    *optional.values_mut().next().unwrap() = Value::Bytes(vec![42]);
    assert_eq!(record.rewrite(payload.clone(), optional), Err(Error("lossy_rewrite")));
    assert!(record.encode().unwrap() == bytes);
    let resource = payload["id"].text().unwrap().parse().unwrap();
    let mut record = Record::new("resource", payload, Map::new(), false).unwrap();
    let used = record.encode().unwrap().len();
    let extra = Map::from([("x".into(), Value::Bytes(vec![0; MAX_FRAME - used - 7]))]);
    record.rewrite(record.payload().unwrap().clone(), extra).unwrap();
    assert_eq!(record.encode().unwrap().len(), MAX_FRAME);
    let key = Key::generate().unwrap();
    let bound = RecordKey::new(
        crate::identity::StackId::candidate().unwrap(),
        crate::identity::StageId::candidate().unwrap(),
        "k",
        &key,
    )
    .unwrap();
    let slot = Slot::new("resource", resource, None).unwrap();
    assert!(matches!(bound.seal(&record, &slot), Err(Error("length"))));
}
