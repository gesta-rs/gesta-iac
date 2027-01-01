use gesta_iac::{
    identity::{DispatchId, OperationId},
    registry::{Action, Error, Grant},
};
use serde::Deserialize;
use serde_json::{Value, from_value, json, to_value};

fn publication() -> impl Iterator<Item = Value> {
    include_str!("fixtures/m32-1/v9/publication.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
}

fn input(case: &str) -> Value {
    publication().find(|row| row["case"] == case).unwrap()["input"].take()
}

#[derive(Deserialize)]
struct Scope {
    action: Action,
    operation: OperationId,
    dispatch: Option<DispatchId>,
    approved_next: Option<DispatchId>,
}

#[test]
fn publication_fences_before_authorizing_work() {
    for mut row in publication() {
        let check = row["check"].as_str().unwrap();
        if !matches!(check, "fence" | "authorize") {
            continue;
        }
        let fence = check == "fence";
        let mut input = row["input"].take();
        let active: Grant = from_value(input["active"].take()).unwrap();
        let checked = if fence {
            let presented = from_value(input["presented"].take()).unwrap();
            active.check(&presented, input["now_ms"].as_u64().unwrap())
        } else {
            Ok(())
        };
        let scope: Scope = from_value(input).unwrap();
        let result = checked.and_then(|()| {
            active.authorize(scope.action, scope.operation, scope.dispatch, scope.approved_next)
        });
        let actual = match result {
            Ok(()) => json!({"ok": true}),
            Err(error) => json!({"error": error.to_string()}),
        };
        assert_eq!(actual, row["expect"], "{}", row["case"]);
    }
}

#[test]
fn grant_requires_an_object_with_an_explicit_operation_matching_its_mode() {
    let mut active = input("grant-active")["active"].take();
    let recovery = input("grant-recover")["active"].take();
    for grant in [&active, &recovery] {
        let decoded: Grant = from_value(grant.clone()).unwrap();
        assert_eq!(to_value(decoded).unwrap(), *grant);
    }
    let fields = active.as_object().unwrap().values().cloned().collect();
    assert!(from_value::<Grant>(Value::Array(fields)).is_err());
    for (key, value) in [
        ("operation", recovery["operation"].clone()),
        ("mode", json!("recovery_only")),
        ("mode", json!("unknown")),
        ("mode", json!({"active": null})),
        ("holder", json!("")),
        ("holder", json!("runner\n")),
        ("nonce", json!("invalid")),
        ("writer_generation", json!(-1)),
        ("token", json!(9_007_199_254_740_992_u64)),
        ("expires_ms", json!(1.5)),
        ("extra", Value::Null),
    ] {
        let mut invalid = active.clone();
        invalid[key] = value;
        assert!(from_value::<Grant>(invalid).is_err(), "{key}");
    }
    active.as_object_mut().unwrap().remove("operation");
    assert!(from_value::<Grant>(active).is_err());
}

#[test]
fn active_writers_cannot_override_recovery_safeguards() {
    let mut input = input("grant-active");
    let grant: Grant = from_value(input["active"].take()).unwrap();
    let operation = from_value(input["operation"].take()).unwrap();
    for action in [Action::RaiseCeiling, Action::AbortUnknown, Action::PromoteSelf] {
        assert_eq!(grant.authorize(action, operation, None, None), Err(Error::OutsideScope));
    }
}

#[test]
fn recovery_cannot_change_operations_or_dispatch_without_approval() {
    let mut input = input("recovery-dispatch_next");
    let grant: Grant = from_value(input["active"].take()).unwrap();
    let scope: Scope = from_value(input).unwrap();
    let mut forged = grant.clone();
    forged.operation = Some(grant.nonce);
    assert_eq!(grant.check(&forged, grant.expires_ms - 1), Err(Error::GrantMismatch));
    for (dispatch, approval) in [(None, None), (scope.dispatch, None), (None, scope.approved_next)]
    {
        assert_eq!(
            grant.authorize(Action::DispatchNext, scope.operation, dispatch, approval),
            Err(Error::OutsideScope)
        );
    }
}
