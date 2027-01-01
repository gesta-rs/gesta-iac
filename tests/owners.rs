use gesta_iac::{
    ownership::{CleanupPolicy, Disposition, Error, Owner, OwnerFields, OwnerKind, register_type},
    record::MAX_COUNTER,
};
use serde_json::{Value, from_value, json, to_value};

fn case(name: &str) -> Value {
    include_str!("fixtures/m32-1/v9/registry.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|row| row["case"] == name)
        .unwrap_or_else(|| panic!("missing v9 case {name}"))
}

fn active() -> Value {
    case("two-active")["input"].take()
}

#[test]
fn current_and_outstanding_copies_are_claimed_in_order() {
    let mut row = case("two-active");
    let owner: Owner = from_value(row["input"].take()).unwrap();
    let instances: Vec<_> = owner.instances().iter().map(|copy| copy.id).collect();
    assert_eq!(json!({"resource": owner.resource(), "instances": instances}), row["expect"]["ok"]);
    assert_eq!(to_value(&owner).unwrap(), active());
    for instance in instances {
        assert_eq!(owner.match_claim(owner.stage(), owner.generation(), instance), Ok(()));
    }
}

#[test]
fn duplicate_physical_id_is_invalid_even_with_different_evidence() {
    let mut row = case("invalid-owner");
    let fields: OwnerFields = from_value(row["input"].take()).unwrap();
    assert_eq!(Owner::try_from(fields).unwrap_err().to_string(), row["expect"]["error"]);
    let mut value = active();
    value["instances"][1]["id"] = value["instances"][0]["id"].clone();
    assert!(from_value::<Owner>(value).is_err());
}

#[test]
fn match_claim_checks_stage_generation_and_exact_membership() {
    for name in ["authorize-current", "authorize-old", "authorize-foreign", "stale-owner-copy"] {
        let mut row = case(name);
        let input = &mut row["input"];
        let owner: Owner = from_value(input["owner"].take()).unwrap();
        let result = owner.match_claim(
            from_value(input["stage"].take()).unwrap(),
            from_value(input["owner_generation"].take()).unwrap(),
            from_value(input["instance"].take()).unwrap(),
        );
        let actual = match result {
            Ok(()) => json!({"ok": true}),
            Err(error) => json!({"error": error.to_string()}),
        };
        assert_eq!(actual, row["expect"], "{name}");
    }
}

#[test]
fn same_generation_does_not_authorize_stale_cleanup() {
    let current: Owner = from_value(active()).unwrap();
    assert_eq!(current.check_prior(&current), Ok(()));
    let mut changed = active();
    changed["instances"][1]["evidence"] = json!("00000000000000000000000000000030");
    let mut reordered = active();
    reordered["instances"].as_array_mut().unwrap().reverse();
    let mut cleaned = active();
    cleaned["instances"].as_array_mut().unwrap().pop();
    for input in [changed, reordered, cleaned] {
        let other: Owner = from_value(input).unwrap();
        assert_eq!(other.check_prior(&current), Err(Error::StaleOwner));
    }
}

#[test]
fn owner_decoder_rejects_inactive_or_malformed_rows() {
    for (field, bad) in [
        ("owner_generation", json!(0)),
        ("owner_generation", json!(MAX_COUNTER + 1)),
        ("type", json!("Cloudflare..Queue")),
        ("type", json!("Gesta.Secret")),
        ("status", json!("retired")),
        ("instances", json!([])),
        ("kind", json!("component")),
    ] {
        let mut input = active();
        input[field] = bad;
        assert!(from_value::<Owner>(input).is_err(), "{field}");
    }
    let mut input = active();
    input["instances"][0]["attrs"] = json!({});
    assert!(from_value::<Owner>(input).is_err());
}

#[test]
fn component_and_state_claims_have_no_physical_copies() {
    for (kind, token) in [(OwnerKind::Component, "Bank.Queue"), (OwnerKind::State, "Gesta.Secret")]
    {
        let mut input = active();
        input["kind"] = json!(kind);
        input["type"] = json!(token);
        assert!(from_value::<Owner>(input.clone()).is_err());
        let copy = from_value(input["instances"][0]["id"].take()).unwrap();
        input["instances"] = json!([]);
        let owner: Owner = from_value(input.clone()).unwrap();
        assert_eq!(owner.kind(), kind);
        assert_eq!(owner.match_claim(owner.stage(), 1, copy), Err(Error::NonProvider));
        assert_eq!(to_value(owner).unwrap(), input);
    }
}

#[test]
fn owner_accepts_only_the_resource_copy_budget() {
    let mut input = active();
    let mut copy = input["instances"][0].take();
    input["instances"] = json!([]);
    for suffix in 'a'..='q' {
        copy["id"] = json!(format!("abcdefghijklmno{suffix}"));
        input["instances"].as_array_mut().unwrap().push(copy.clone());
    }
    let owner: Owner = from_value(input.clone()).unwrap();
    assert_eq!(owner.instances().len(), 17);
    copy["id"] = json!("abcdefghijklmnor");
    input["instances"].as_array_mut().unwrap().push(copy);
    assert!(from_value::<Owner>(input).is_err());
}

#[test]
fn type_registration_cannot_select_a_second_namespace() {
    let row = case("namespace-conflict");
    let input = &row["input"];
    let token = input["type"].as_str().unwrap().parse().unwrap();
    let registered = input["registered_owner"].as_str().unwrap();
    let proposed = input["proposed_owner"].as_str().unwrap();
    let error = register_type(&token, Some(registered), proposed).unwrap_err();
    assert_eq!(error.to_string(), row["expect"]["error"]);
    assert_eq!(register_type(&token, None, registered), Ok(()));
    assert_eq!(register_type(&token, Some(registered), registered), Ok(()));
    assert_eq!(register_type(&token, Some(proposed), registered), Err(Error::NamespaceConflict));
    assert_eq!(register_type(&token, None, proposed), Err(Error::NamespaceConflict));
}

#[test]
fn neither_policy_can_weaken_the_other() {
    for name in [
        "policy-safe",
        "policy-protected-now",
        "policy-was-protected",
        "policy-retain-now",
        "policy-was-retained",
    ] {
        let mut row = case(name);
        let captured: CleanupPolicy = from_value(row["input"]["captured"].take()).unwrap();
        let effective = from_value(row["input"]["effective"].take()).unwrap();
        assert_eq!(json!(captured.disposition(effective)), row["expect"]["ok"], "{name}");
    }
    let protected: CleanupPolicy = from_value(json!({"protect":true,"removal":"destroy"})).unwrap();
    let retained = from_value(json!({"protect":false,"removal":"retain"})).unwrap();
    assert_eq!(protected.disposition(retained), Disposition::Refuse);
    assert_eq!(retained.disposition(protected), Disposition::Refuse);
    assert!(from_value::<CleanupPolicy>(json!({"protect":false,"removal":"protect"})).is_err());
}
