use gesta_iac::{
    ownership::{Claim, ClaimIndex, ClaimRequest, ClaimStatus, Error, Owner},
    reservation::{self, DeclarationIndex, Row},
};
use serde_json::{Value, json};

fn cases() -> impl Iterator<Item = Value> {
    include_str!("fixtures/m32-1/v9/registry.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
}

fn declaration(key: &Value, request: ClaimRequest) -> Row {
    let row: Row = serde_json::from_value(json!({
        "key":key, "resource":request.resource, "operation":request.operation,
        "instance":request.instance, "status":"reserved"
    }))
    .unwrap();
    assert_eq!(row.stage(), request.stage);
    row
}

fn apply(input: &Value) -> Result<Claim, Error> {
    let request: ClaimRequest = serde_json::from_value(input["request"].clone()).unwrap();
    assert_eq!(serde_json::to_value(request).unwrap(), input["request"]);
    let mut stage = DeclarationIndex::new(request.stage);
    let before = &input["before"];
    let mut registry = if before["status"] == "retired" {
        let retired = serde_json::from_value(before["resource"].clone()).unwrap();
        ClaimIndex::restore([], [retired]).unwrap()
    } else {
        let prior: Option<Claim> = serde_json::from_value(before.clone()).unwrap();
        if let Some(row) = prior {
            stage.reserve(declaration(&input["key"], row.request())).unwrap();
        }
        ClaimIndex::restore(prior, []).unwrap()
    };
    let candidate = declaration(&input["key"], request);
    match input["action"].as_str().unwrap() {
        "reserve" => {
            stage.reserve(candidate).map_err(|error| match error {
                reservation::Error::KeyReserved => Error::Reserved,
                other => panic!("unexpected reservation error: {other}"),
            })?;
            registry.reserve(request)
        }
        action => {
            assert_eq!(stage.lookup(candidate.key()), Some(&candidate));
            match action {
                "dispatch" => registry.dispatch(request),
                "ambiguous" => registry.ambiguous(request),
                "publish" => {
                    registry.check_publication(request, None)?;
                    panic!("published an unobserved copy")
                }
                _ => panic!("unknown claim action: {action}"),
            }
        }
    }
}

#[test]
fn pending_declaration_blocks_a_second_operation_before_it_can_claim_another_id() {
    let step: Value = include_str!("fixtures/m32-1/v9/steps.jsonl")
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|step| step["case"] == "pending-claim")
        .unwrap();
    let mut attempt = step["input"].clone();
    let key = attempt.as_object_mut().unwrap().remove("key").unwrap();
    attempt["stage"] = key["stage"].clone();
    let prior = cases().find(|item| item["case"] == "race").unwrap();
    let result = apply(
        &json!({"action":"reserve","before":prior["input"]["before"],"key":key,"request":attempt}),
    );
    assert_eq!(result.unwrap_err().to_string(), step["expect"]["error"]);
}

#[test]
fn v9_claim_transactions() {
    let mut checked = 0;
    for case in cases().filter(|case| case["check"] == "claim") {
        let actual = match apply(&case["input"]) {
            Ok(row) => json!({"ok":row}),
            Err(error) => json!({"error":error.to_string()}),
        };
        assert_eq!(actual, case["expect"], "{}", case["case"]);
        checked += 1;
    }
    assert_eq!(checked, 6);
}

fn request() -> ClaimRequest {
    let case = cases().find(|case| case["case"] == "initial").unwrap();
    serde_json::from_value(case["input"]["request"].clone()).unwrap()
}

#[test]
fn replay_cannot_rewind_or_retry_a_provider_call() {
    let request = request();
    let mut index = ClaimIndex::default();
    let reserved = index.reserve(request).unwrap();
    assert_eq!(index.reserve(request).unwrap(), reserved);
    assert!(matches!(index.ambiguous(request), Err(Error::InvalidTransition)));
    for changed in [
        ClaimRequest { stage: format!("{:032x}", 41).parse().unwrap(), ..request },
        ClaimRequest { operation: format!("{:032x}", 42).parse().unwrap(), ..request },
        ClaimRequest { instance: None, ..request },
    ] {
        assert!(matches!(index.reserve(changed), Err(Error::Reserved)));
        assert!(index.dispatch(changed).is_err());
        assert!(index.abort(changed).is_err());
    }
    let provisioning = index.dispatch(request).unwrap();
    assert_eq!(index.reserve(request).unwrap(), provisioning);
    assert!(matches!(index.abort(request), Err(Error::OutcomeUnknown)));
    assert!(matches!(index.dispatch(request), Err(Error::InvalidTransition)));
    let recovering = index.ambiguous(request).unwrap();
    let mut restored = ClaimIndex::restore(index.rows().copied(), index.retired()).unwrap();
    assert_eq!(restored.reserve(request).unwrap(), recovering);
    assert!(matches!(restored.dispatch(request), Err(Error::InvalidTransition)));
    assert!(matches!(restored.abort(request), Err(Error::OutcomeUnknown)));
    assert!(matches!(restored.check_publication(request, None), Err(Error::OutcomeUnknown)));
    assert!(restored.rows().eq([&recovering]));
}

#[test]
fn occupied_resources_and_copies_span_stages() {
    let case = cases().find(|case| case["case"] == "two-active").unwrap();
    let owner: Owner = serde_json::from_value(case["input"].clone()).unwrap();
    let mut index = ClaimIndex::restore_with_owners([], [], [&owner]).unwrap();
    let foreign = ClaimRequest {
        stage: format!("{:032x}", 41).parse().unwrap(),
        instance: Some("cccccccccccccccc".parse().unwrap()),
        ..request()
    };
    assert!(matches!(index.reserve(foreign), Err(Error::IdCollision)));
    let new = ClaimRequest { resource: format!("{:032x}", 42).parse().unwrap(), ..foreign };
    for copy in owner.instances() {
        let occupied = ClaimRequest { instance: Some(copy.id), ..new };
        assert!(matches!(index.reserve(occupied), Err(Error::DuplicateInstance)));
    }
    index.reserve(new).unwrap();
    let other = ClaimRequest { resource: format!("{:032x}", 43).parse().unwrap(), ..request() };
    let duplicate = ClaimRequest { instance: new.instance, ..other };
    assert!(matches!(index.reserve(duplicate), Err(Error::DuplicateInstance)));
    let conflict = ClaimRequest { stage: other.stage, ..new };
    assert!(matches!(index.reserve(conflict), Err(Error::Reserved)));
}

#[test]
fn clean_abort_tombstones_the_logical_id_across_restart() {
    let request = ClaimRequest { instance: None, ..request() };
    let mut index = ClaimIndex::default();
    index.reserve(request).unwrap();
    assert!(matches!(index.dispatch(request), Err(Error::NonProvider)));
    index.abort(request).unwrap();
    let mut restored = ClaimIndex::restore(index.rows().copied(), index.retired()).unwrap();
    assert!(matches!(restored.reserve(request), Err(Error::Retired)));
    let foreign = ClaimRequest { stage: format!("{:032x}", 43).parse().unwrap(), ..request };
    assert!(matches!(restored.reserve(foreign), Err(Error::Retired)));
    assert!(restored.rows().next().is_none());
}

#[test]
fn restore_checks_duplicates_and_impossible_states() {
    let row = ClaimIndex::default().reserve(request()).unwrap();
    let other = Claim { resource: format!("{:032x}", 42).parse().unwrap(), ..row };
    assert!(matches!(ClaimIndex::restore([row, row], []), Err(Error::IdCollision)));
    assert!(matches!(ClaimIndex::restore([row, other], []), Err(Error::DuplicateInstance)));
    assert!(matches!(ClaimIndex::restore([row], [row.resource]), Err(Error::Retired)));
    let bad = Claim { instance: None, status: ClaimStatus::Provisioning, ..row };
    assert!(matches!(ClaimIndex::restore([bad], []), Err(Error::NonProvider)));
    let stale = Claim { owner_generation: 2, ..row };
    assert!(matches!(ClaimIndex::restore([stale], []), Err(Error::StaleOwner)));
}

#[test]
fn registry_rejects_stage_keys_and_missing_instances() {
    let case = cases().find(|case| case["case"] == "initial").unwrap();
    let mut request = case["input"]["request"].clone();
    let mut row = case["expect"]["ok"].clone();
    request["key"] = case["input"]["key"].clone();
    row["key"] = case["input"]["key"].clone();
    assert!(serde_json::from_value::<ClaimRequest>(request.clone()).is_err());
    assert!(serde_json::from_value::<Claim>(row.clone()).is_err());
    for value in [&mut request, &mut row] {
        let fields = value.as_object_mut().unwrap();
        fields.remove("key");
        fields.remove("instance");
    }
    assert!(serde_json::from_value::<ClaimRequest>(request).is_err());
    assert!(serde_json::from_value::<Claim>(row).is_err());
}
