use gesta_iac::{StageBinding, identity::BindingError, record::MAX_COUNTER};
use serde::Deserialize;
use serde_json::{Value, json};

fn registry() -> impl Iterator<Item = Value> {
    include_str!("fixtures/m32-1/v9/registry.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
}

fn case(name: &str) -> Value {
    registry().find(|row| row["case"] == name).unwrap()
}

fn round_trip(result: &Value) -> StageBinding {
    let binding = StageBinding::deserialize(result).unwrap();
    assert_eq!(serde_json::to_value(&binding).unwrap(), *result);
    assert_eq!(
        StageBinding::new(
            binding.store(),
            binding.project(),
            binding.stack(),
            binding.stage(),
            binding.address().clone(),
            binding.locator(),
            binding.generation(),
            binding.registered_at(),
        )
        .unwrap(),
        binding
    );
    binding
}

#[test]
fn registration_and_resolution_share_the_v9_result() {
    for row in registry() {
        if matches!(row["check"].as_str(), Some("register" | "resolve_binding"))
            && let Some(result) = row["expect"].get("ok")
        {
            round_trip(result);
        }
    }
    let first = round_trip(&case("register-first")["expect"]["ok"]);
    let other = round_trip(&case("distinct-projects")["expect"]["ok"]);
    assert_eq!(first.store(), other.store());
    assert_ne!(first.project(), other.project());
    assert_ne!(first.stack(), other.stack());
    assert_ne!(first.stage(), other.stage());
    assert_ne!(first.locator(), other.locator());
    assert_eq!(first.address().stack_name(), other.address().stack_name());
    assert_eq!(first.address().stage(), other.address().stage());
}

#[test]
fn replay_preserves_the_original_binding_not_current_membership() {
    let row = case("renamed-replay");
    let replay = round_trip(&row["expect"]["ok"]);
    let current = round_trip(&row["input"]["before"]["binding"]);
    assert_eq!(replay, round_trip(&case("register-first")["expect"]["ok"]));
    assert_eq!(replay, round_trip(&case("retired-replay")["expect"]["ok"]));
    assert_eq!(current, round_trip(&case("current-after-rename")["expect"]["ok"]));
    assert_eq!(replay.stage(), current.stage());
    assert_eq!(replay.locator(), current.locator());
    assert_ne!(replay.address(), current.address());
    assert_eq!((replay.generation(), current.generation()), (1, 2));
    assert_eq!(replay.registered_at(), 3);
    assert_eq!(current.registered_at(), replay.registered_at());
    assert_eq!(row["input"]["before"]["membership_generation"], 4);
}

#[test]
fn rejects_inconsistent_or_incomplete_registration() {
    let result = &case("register-first")["expect"]["ok"];
    let binding = round_trip(result);
    let other = round_trip(&case("second-stage")["expect"]["ok"]);
    assert_eq!(
        StageBinding::new(
            binding.store(),
            binding.project(),
            binding.stack(),
            binding.stage(),
            binding.address().clone(),
            other.locator(),
            binding.generation(),
            binding.registered_at(),
        ),
        Err(BindingError::InvalidLocator)
    );
    for (key, invalid) in [
        ("locator", json!(other.locator())),
        ("locator", json!(binding.stage())),
        ("stack", json!(binding.project())),
        ("address", json!("backend/prod")),
        ("stage", json!("prod")),
        ("binding_generation", json!(0)),
        ("binding_generation", json!(MAX_COUNTER + 1)),
        ("registered_at", json!(0)),
        ("registered_at", json!(MAX_COUNTER + 1)),
        ("membership_generation", json!(4)),
    ] {
        let mut bad = result.clone();
        bad[key] = invalid;
        assert!(StageBinding::deserialize(&bad).is_err(), "{bad}");
    }
    let mut incomplete = result.clone();
    incomplete.as_object_mut().unwrap().remove("registered_at");
    assert!(StageBinding::deserialize(&incomplete).is_err());
    let positional = Value::Array(result.as_object().unwrap().values().cloned().collect());
    assert!(StageBinding::deserialize(&positional).is_err());
}
