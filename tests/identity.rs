use gesta_iac::identity::{
    AddressError, InstanceId, InvalidId, OperationId, ProjectId, ResourceAddress, ResourceId,
    ResourcePath, ResourceSelector, Segment, StackId, StageAddress, StageId, StoreId, TypeToken,
};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{fmt::Display, str::FromStr};

fn id<T>(s: &str) -> Result<Value, InvalidId>
where
    T: FromStr<Err = InvalidId> + Display + Serialize + DeserializeOwned,
{
    let value = s.parse::<T>();
    let decoded = serde_json::from_str::<T>(&json!(s).to_string());
    assert_eq!(decoded.is_ok(), value.is_ok());
    let value = value?;
    assert_eq!(decoded.unwrap().to_string(), s);
    assert_eq!(value.to_string(), s);
    Ok(serde_json::to_value(value).unwrap())
}

fn address(s: &str) -> Result<Value, AddressError> {
    let address: ResourceAddress = s.parse()?;
    assert_eq!(address.to_string(), s);
    let stage = address.stage();
    let path: Vec<_> = address
        .path()
        .segments()
        .iter()
        .map(|segment| json!({"type":segment.token.as_str(),"name":segment.name.as_str()}))
        .collect();
    assert_eq!(ResourceAddress::new(stage.clone(), address.path().clone())?, address);
    Ok(
        json!({"project":stage.stack().project(),"stack":stage.stack().stack(),"stage":stage.stage(),"path":path}),
    )
}

fn outcome(value: Result<Value, impl Display>) -> Value {
    match value {
        Ok(ok) => json!({"ok":ok}),
        Err(error) => json!({"error":error.to_string()}),
    }
}

#[test]
fn frozen_identity_contract() {
    for line in include_str!("fixtures/m32-1/v9/identity.jsonl").lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let input = &case["input"];
        let actual = match case["check"].as_str().unwrap() {
            "id" => {
                let s = input["text"].as_str().unwrap();
                outcome(match input["kind"].as_str().unwrap() {
                    "store" => id::<StoreId>(s),
                    "project" => id::<ProjectId>(s),
                    "stack" => id::<StackId>(s),
                    "stage" => id::<StageId>(s),
                    "resource" => id::<ResourceId>(s),
                    "instance" => id::<InstanceId>(s),
                    "operation" => id::<OperationId>(s),
                    other => panic!("unrecognized id kind {other}"),
                })
            }
            "address" => outcome(address(input.as_str().unwrap())),
            "component_type" => {
                outcome(input.as_str().unwrap().parse::<TypeToken>().and_then(|token| {
                    token.check_component(["Cloudflare"])?;
                    Ok(json!(token.as_str()))
                }))
            }
            "resolve" => {
                let mut roots: Vec<ResourceAddress> = input["roots"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|s| s.as_str().unwrap().parse().unwrap())
                    .collect();
                roots.reverse();
                let selector: ResourceSelector =
                    input["selector"].as_str().unwrap().parse().unwrap();
                let result = selector.resolve(&roots);
                if let Err(AddressError::Ambiguous(options)) = &result {
                    assert_eq!(json!(options), case["alternatives"]);
                }
                outcome(result.map(|address| json!(address.to_string())))
            }
            _ => continue,
        };
        assert_eq!(actual, case["expect"], "{}", case["case"]);
    }
}

#[test]
fn selectors_respect_stage_parent_type_and_literal_slashes() {
    let entries: Vec<ResourceAddress> = [
        "bank/backend/prod::Bank.Service=public/Cloudflare.Queue=archive",
        "bank/backend/prod::Bank.Service=internal/Cloudflare.Queue=archive",
        "bank/backend/dev::Cloudflare.Queue=archive",
        "bank/backend/prod::Cloudflare.WorkerScript=api%2Fworker",
        "bank/backend/prod::Cloudflare.Queue=archive",
    ]
    .iter()
    .map(|s| s.parse().unwrap())
    .collect();
    let select = |s: &str| s.parse::<ResourceSelector>().unwrap();
    let short = select("bank/backend/prod::archive");
    assert_eq!(short.resolve(&entries[..3]), Err(AddressError::NotFound));
    assert_eq!(short.resolve(&entries).unwrap(), &entries[4]);
    assert_eq!(short.resolve([&entries[4], &entries[4]]), Err(AddressError::Duplicate));
    assert_eq!(select("bank/backend/prod::api%2Fworker").resolve(&entries).unwrap(), &entries[3]);
    assert!("bank/backend/prod::api/worker".parse::<ResourceSelector>().is_err());
    for entry in &entries {
        assert_eq!(select(&entry.to_string()).resolve(&entries).unwrap(), entry);
    }
}

#[test]
fn reserved_component_namespaces_match_the_entire_first_token() {
    for token in ["Gesta.Internal.Task", "Other.Storage.Bucket"] {
        assert_eq!(
            token.parse::<TypeToken>().unwrap().check_component(["Cloudflare", "Other"]),
            Err(AddressError::ReservedNamespace)
        );
    }
    for token in ["GestaApp.Task", "OtherApp.Storage", "App.Other.Storage"] {
        token.parse::<TypeToken>().unwrap().check_component(["Other"]).unwrap();
    }
}

#[test]
fn shorthand_decodes_once_and_checks_each_name_part() {
    let part = "x".repeat(64);
    let stage = StageAddress::in_project(&part, &part, &part).unwrap();
    let select = |name: &str| format!("{stage}::api%2F{name}").parse::<ResourceSelector>();
    let root = format!("{stage}::Fake.Bucket=api%2F{part}").parse::<ResourceAddress>().unwrap();
    assert_eq!(select(&part).unwrap().resolve([&root]), Ok(&root));
    for (name, error) in [
        (format!("{part}x"), AddressError::InvalidName),
        ("a%2".into(), AddressError::InvalidEscape),
        ("a%252Fb".into(), AddressError::InvalidName),
        ("a%FF".into(), AddressError::InvalidUtf8),
        ("a%2fb".into(), AddressError::Noncanonical),
    ] {
        assert_eq!(select(&name), Err(error));
    }
}

#[test]
fn constructors_check_decoded_names_and_encoded_address_size() {
    for part in ["", "a/b", "..", "a.b", &"x".repeat(65)] {
        assert!(format!("project/{part}/stage").parse::<StageAddress>().is_err());
        assert!(format!("project/stack/{part}").parse::<StageAddress>().is_err());
    }
    for token in ["", "A..B", "9bad", "_A", "A.1", "A/Worker", "A."] {
        assert_eq!(token.parse::<TypeToken>(), Err(AddressError::InvalidType));
    }
    assert_eq!(
        "App".parse::<TypeToken>().unwrap().check_component([]),
        Err(AddressError::InvalidType)
    );
    "App.Service".parse::<TypeToken>().unwrap().check_component(["Cloudflare"]).unwrap();
    let node = Segment::new(&"A".repeat(128), "api/worker").unwrap();
    let stage = "project/stack/stage".parse().unwrap();
    let path = ResourcePath::new(vec![node.clone(); 32]).unwrap();
    assert_eq!(ResourceAddress::new(stage, path), Err(AddressError::AddressTooLong));
    assert_eq!(ResourcePath::new(vec![node; 33]), Err(AddressError::TooDeep));
    assert_eq!(ResourcePath::new(vec![]), Err(AddressError::InvalidName));
}
