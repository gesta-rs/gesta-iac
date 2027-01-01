//! Domain checks on bounded, decoded record payloads.

use super::{Error, Map, Result, Value, field, fields};
use crate::identity::{
    AddressError, DispatchId, InstanceId, InvalidId, OperationId, ResourceId, ResourceName,
    StageId, TypeToken,
};
use std::{collections::BTreeSet, str::FromStr};

/// Check projected growth before allocating a candidate or dispatching a provider call.
pub fn preflight_count(field: &str, count: usize) -> Result<()> {
    let limit = match field {
        "dependencies" | "rotations" => 256,
        "old_copies" => 16,
        _ => return Err(Error("unknown_field")),
    };
    if count > limit {
        return Err(Error("domain_limit"));
    }
    Ok(())
}

pub(super) fn validate(kind: &str, payload: &Map, sealed: bool) -> Result<()> {
    match kind {
        "resource" => resource(payload, sealed),
        "journal" => journal(payload),
        "approved_intent" | "evidence" if !sealed => Err(Error("sealing_required")),
        "approved_intent" => intent(payload),
        "evidence" => evidence(payload),
        _ => Err(Error("unsupported_kind")),
    }
}

fn id<T: FromStr<Err = InvalidId>>(value: &Value) -> Result<T> {
    value.text()?.parse().map_err(|_| Error("invalid_id"))
}

fn hex(value: &Value, length: usize) -> Result<&str> {
    let s = value.text()?;
    if s.len() != length || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Error("invalid_id"));
    }
    Ok(s)
}

fn token(map: &Map) -> Result<TypeToken> {
    field(map, "type")?.text()?.parse().map_err(|_| Error("invalid_type"))
}

fn resource(map: &Map, sealed: bool) -> Result<()> {
    let kind = field(map, "kind")?.text()?;
    let expected: &[&str] = match kind {
        "provider" => &[
            "id",
            "parent",
            "kind",
            "namespace",
            "type",
            "name",
            "policy",
            "upstream",
            "current",
            "old",
        ],
        "component" => &["id", "parent", "kind", "namespace", "type", "name", "policy", "upstream"],
        "state" if !sealed => return Err(Error("sealing_required")),
        "state" => &[
            "id",
            "parent",
            "kind",
            "namespace",
            "type",
            "name",
            "policy",
            "upstream",
            "generation",
            "value",
            "settings",
            "rotations",
        ],
        _ => return Err(Error("unsupported_kind")),
    };
    fields(map, expected)?;
    let resource = id::<ResourceId>(field(map, "id")?)?;
    let parent = field(map, "parent")?;
    if !matches!(parent, Value::Null) && id::<ResourceId>(parent)? == resource {
        return Err(Error("parent_cycle"));
    }
    let ty = token(map)?;
    let namespace = field(map, "namespace")?.text()?;
    if ty.as_str().split('.').next() != Some(namespace)
        || (kind == "state") != (namespace == "Gesta")
    {
        return Err(Error("reserved_namespace"));
    }
    field(map, "name")?.text()?.parse::<ResourceName>().map_err(|e| match e {
        AddressError::LocalTooLong => Error("local_too_long"),
        _ => Error("invalid_name"),
    })?;
    policy(field(map, "policy")?)?;
    let upstream = field(map, "upstream")?.array()?;
    preflight_count("dependencies", upstream.len())?;
    let mut seen = BTreeSet::new();
    for entry in upstream {
        let dependency = id::<ResourceId>(entry)?;
        if dependency == resource || !seen.insert(dependency) {
            return Err(Error("invalid_dependency"));
        }
    }
    match kind {
        "provider" => {
            let old = field(map, "old")?.array()?;
            preflight_count("old_copies", old.len())?;
            let mut instances = BTreeSet::new();
            instances.insert(copy(field(map, "current")?, true)?.instance);
            for entry in old {
                if !instances.insert(copy(entry, true)?.instance) {
                    return Err(Error("duplicate_instance"));
                }
            }
            Ok(())
        }
        "state" => generated(map),
        _ => ty.check_component([]).map_err(|_| Error("invalid_type")),
    }
}

fn generated(map: &Map) -> Result<()> {
    field(map, "value")?.bytes()?;
    field(map, "settings")?.bytes()?;
    let rotations = field(map, "rotations")?.array()?;
    preflight_count("rotations", rotations.len())?;
    let mut generation = 1;
    for entry in rotations {
        let rotation = entry.map()?;
        fields(rotation, &["generation", "settings"])?;
        field(rotation, "settings")?.bytes()?;
        if field(rotation, "generation")?.uint()? != generation {
            return Err(Error("invalid_generation"));
        }
        generation += 1;
    }
    if field(map, "generation")?.uint()? != generation {
        return Err(Error("invalid_generation"));
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Policy {
    protect: bool,
    retain: bool,
}

fn policy(value: &Value) -> Result<Policy> {
    let map = value.map()?;
    fields(map, &["protect", "removal"])?;
    let Value::Bool(protect) = field(map, "protect")? else {
        return Err(Error("invalid_policy"));
    };
    let retain = match field(map, "removal")?.text()? {
        "retain" => true,
        "destroy" => false,
        _ => return Err(Error("invalid_policy")),
    };
    Ok(Policy { protect: *protect, retain })
}

// An observation adds attrs to the exact approved copy. Borrow the other fields for comparison.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Physical<'a> {
    instance: InstanceId,
    safeguard: Policy,
    lookup: &'a [u8],
    props: &'a [u8],
}

fn copy(value: &Value, observed: bool) -> Result<Physical<'_>> {
    let map = value.map()?;
    if observed {
        fields(map, &["instance", "lookup", "props", "safeguard", "attrs"])?;
        field(map, "attrs")?.bytes()?;
    } else {
        fields(map, &["instance", "lookup", "props", "safeguard"])?;
    }
    Ok(Physical {
        instance: id(field(map, "instance")?)?,
        safeguard: policy(field(map, "safeguard")?)?,
        lookup: field(map, "lookup")?.bytes()?,
        props: field(map, "props")?.bytes()?,
    })
}

fn optional_copy(value: &Value, observed: bool) -> Result<Option<Physical<'_>>> {
    match value {
        Value::Null => Ok(None),
        _ => copy(value, observed).map(Some),
    }
}

struct Dispatch<'a> {
    action: &'a str,
    prior: Option<Physical<'a>>,
    proposal: Option<Physical<'a>>,
    terminal: &'static str,
}

fn dispatch(map: &Map, approved: Option<Policy>) -> Result<Dispatch<'_>> {
    id::<StageId>(field(map, "stage")?)?;
    id::<OperationId>(field(map, "operation")?)?;
    id::<ResourceId>(field(map, "resource")?)?;
    id::<DispatchId>(field(map, "dispatch")?)?;
    token(map)?;
    let action = field(map, "action")?.text()?;
    let terminal = match action {
        "create" | "update" | "replace_create_first" | "create_replacement" => "observed",
        "replace_delete_first" => "deleted_prior",
        "delete" | "cleanup" => "deleted",
        "retain" if approved.is_some() => "retained",
        _ => return Err(Error("invalid_action")),
    };
    let prior = optional_copy(field(map, "prior")?, true)?;
    if prior.is_none() != (action == "create") {
        return Err(Error("invalid_prior"));
    }
    let proposal_key = if approved.is_some() { "proposal" } else { "proposed" };
    let proposal = optional_copy(field(map, proposal_key)?, false)?;
    if proposal.is_none() != matches!(action, "delete" | "cleanup" | "retain") {
        return Err(Error("invalid_proposal"));
    }
    if let (Some(old), Some(new)) = (prior, proposal) {
        if action == "update" {
            if old.instance != new.instance || old.lookup != new.lookup {
                return Err(Error("invalid_proposal"));
            }
        } else if old.instance == new.instance {
            return Err(Error("duplicate_instance"));
        }
    }
    if let Some(old) = prior
        && matches!(terminal, "deleted" | "deleted_prior" | "retained")
    {
        let effective = approved.unwrap_or(old.safeguard);
        if old.safeguard.protect
            || effective.protect
            || (old.safeguard.retain || effective.retain) != (action == "retain")
        {
            return Err(Error("safeguard"));
        }
    }
    Ok(Dispatch { action, prior, proposal, terminal })
}

fn journal(map: &Map) -> Result<()> {
    fields(
        map,
        &[
            "stage",
            "operation",
            "predecessor",
            "resource",
            "type",
            "dispatch",
            "action",
            "prior",
            "proposed",
            "outcome",
            "observed",
            "cleanup",
            "capacity",
        ],
    )?;
    field(map, "predecessor")?.uint()?;
    let step = dispatch(map, None)?;
    let outcome = field(map, "outcome")?.text()?;
    if outcome != step.terminal && !matches!(outcome, "pending" | "unknown" | "failed") {
        return Err(Error("journal_outcome"));
    }
    let observed = optional_copy(field(map, "observed")?, true)?;
    if observed.is_some() != (outcome == "observed")
        || (observed.is_some() && observed != step.proposal)
    {
        return Err(Error("invalid_observed"));
    }
    let mut cleanup = BTreeSet::new();
    for entry in field(map, "cleanup")?.array()? {
        if !cleanup.insert(id::<InstanceId>(entry)?) {
            return Err(Error("duplicate_instance"));
        }
    }
    let owes_prior = matches!(
        step.action,
        "replace_create_first" | "replace_delete_first" | "cleanup" | "delete"
    ) && !matches!(outcome, "deleted" | "deleted_prior");
    if step.prior.is_some_and(|old| cleanup.contains(&old.instance)) != owes_prior
        || step.proposal.is_some_and(|new| cleanup.contains(&new.instance))
    {
        return Err(Error("invalid_cleanup"));
    }
    let capacity = field(map, "capacity")?.map()?;
    fields(capacity, &["id", "index_bytes", "stage_bytes", "emergency_bytes"])?;
    hex(field(capacity, "id")?, 32)?;
    let emergency = field(capacity, "emergency_bytes")?.uint()?;
    if emergency == 0
        || emergency > field(capacity, "stage_bytes")?.uint()?
        || field(capacity, "index_bytes")?.uint()? == 0
    {
        return Err(Error("capacity"));
    }
    Ok(())
}

fn intent(map: &Map) -> Result<()> {
    fields(
        map,
        &[
            "stage",
            "operation",
            "resource",
            "dispatch",
            "type",
            "scope",
            "prior",
            "proposal",
            "instance",
            "prior_instance",
            "action",
            "maximum",
            "policy",
            "order",
            "destroys",
            "preflight",
            "dependencies",
            "recorded_basis",
            "provider_bounds",
            "owner_generation",
        ],
    )?;
    let step = dispatch(map, Some(policy(field(map, "policy")?)?))?;
    field(map, "scope")?.bytes()?;
    hex(field(map, "recorded_basis")?, 64)?;
    if field(map, "maximum")?.text()? != step.action {
        return Err(Error("plan_ceiling"));
    }
    let order = match step.action {
        "replace_create_first" => Some("create_first"),
        "replace_delete_first" | "create_replacement" => Some("delete_first"),
        _ => None,
    };
    let supplied = match field(map, "order")? {
        Value::Null => None,
        other => Some(other.text()?),
    };
    if supplied != order {
        return Err(Error("replacement_order"));
    }
    let prior_instance = field(map, "prior_instance")?;
    let generation = field(map, "owner_generation")?;
    if let Some(old) = step.prior {
        if id::<InstanceId>(prior_instance)? != old.instance || generation.uint()? == 0 {
            return Err(Error("invalid_prior"));
        }
    } else if !matches!((prior_instance, generation), (Value::Null, Value::Null)) {
        return Err(Error("invalid_prior"));
    }
    let instance = id::<InstanceId>(field(map, "instance")?)?;
    let target = if step.terminal == "observed" { step.proposal } else { step.prior };
    if target.map(|c| c.instance) != Some(instance) {
        return Err(Error("invalid_instance"));
    }
    let destroys = field(map, "destroys")?.array()?;
    match (step.terminal, destroys) {
        ("deleted" | "deleted_prior", [detail]) => {
            let deleted =
                detail.text()?.strip_prefix("delete:").and_then(|s| s.parse::<InstanceId>().ok());
            if deleted != Some(instance) {
                return Err(Error("destructive_detail"));
            }
        }
        ("observed" | "retained", []) => {}
        _ => return Err(Error("destructive_detail")),
    }
    let preflight = field(map, "preflight")?.map()?;
    fields(preflight, &["ownership", "physical_id"])?;
    let absent = matches!(step.action, "create" | "create_replacement");
    match (absent, field(preflight, "ownership")?.text()?, field(preflight, "physical_id")?) {
        (true, "absent", Value::Null) => {}
        (false, "ours", Value::Text(s)) if !s.is_empty() => {}
        _ => return Err(Error("foreign_owner")),
    }
    let dependencies = field(map, "dependencies")?.array()?;
    preflight_count("dependencies", dependencies.len())?;
    let dispatch = id::<DispatchId>(field(map, "dispatch")?)?;
    let mut seen = BTreeSet::new();
    for value in dependencies {
        let dependency = id::<DispatchId>(value)?;
        if dependency == dispatch || !seen.insert(dependency) {
            return Err(Error("invalid_dependency"));
        }
    }
    if step.action == "create_replacement" && dependencies.is_empty() {
        return Err(Error("invalid_dependency"));
    }
    let bounds = field(map, "provider_bounds")?.map()?;
    fields(bounds, &["locator_bytes", "outcome_bytes"])?;
    field(bounds, "locator_bytes")?.uint()?;
    field(bounds, "outcome_bytes")?.uint()?;
    Ok(())
}

fn evidence(map: &Map) -> Result<()> {
    fields(
        map,
        &[
            "stage",
            "resource",
            "evidence",
            "type",
            "scope",
            "lookup",
            "instance",
            "physical_id",
            "owner",
            "owner_generation",
        ],
    )?;
    id::<StageId>(field(map, "stage")?)?;
    id::<ResourceId>(field(map, "resource")?)?;
    id::<InstanceId>(field(map, "instance")?)?;
    hex(field(map, "evidence")?, 32)?;
    token(map)?;
    field(map, "scope")?.bytes()?;
    field(map, "lookup")?.bytes()?;
    if field(map, "physical_id")?.text()?.is_empty()
        || field(map, "owner")?.text()? != "ours"
        || field(map, "owner_generation")?.uint()? == 0
    {
        return Err(Error("foreign_owner"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotations_cannot_leak_old_values_or_drop_history() {
        let mut state = Map::from([
            ("value".into(), Value::Bytes(vec![1])),
            ("settings".into(), Value::Bytes(vec![])),
            ("generation".into(), Value::Uint(2)),
            ("rotations".into(), Value::Array(vec![])),
        ]);
        assert!(matches!(generated(&state), Err(Error("invalid_generation"))));

        let rotation = Map::from([
            ("generation".into(), Value::Uint(1)),
            ("settings".into(), Value::Bytes(vec![])),
            ("value".into(), Value::Bytes(vec![0])),
        ]);
        state.insert("rotations".into(), Value::Array(vec![Value::Map(rotation)]));
        assert!(matches!(generated(&state), Err(Error("unknown_field"))));
    }

    #[test]
    fn observed_copy_cannot_redirect_a_pinned_lookup() {
        let mut proposed = Map::from([
            ("instance".into(), Value::Text("abcdefghijklmnop".into())),
            ("lookup".into(), Value::Bytes(vec![1])),
            ("props".into(), Value::Bytes(vec![])),
            (
                "safeguard".into(),
                Value::Map(Map::from([
                    ("protect".into(), Value::Bool(false)),
                    ("removal".into(), Value::Text("destroy".into())),
                ])),
            ),
        ]);
        let key = || Value::Text("0".repeat(32));
        let mut entry = Map::from([
            ("stage".into(), key()),
            ("operation".into(), key()),
            ("dispatch".into(), key()),
            ("resource".into(), key()),
            ("predecessor".into(), Value::Uint(0)),
            ("type".into(), Value::Text("Example.Queue".into())),
            ("action".into(), Value::Text("create".into())),
            ("prior".into(), Value::Null),
            ("proposed".into(), Value::Map(proposed.clone())),
            ("outcome".into(), Value::Text("observed".into())),
            ("cleanup".into(), Value::Array(vec![])),
            (
                "capacity".into(),
                Value::Map(Map::from([
                    ("id".into(), key()),
                    ("index_bytes".into(), Value::Uint(1024)),
                    ("stage_bytes".into(), Value::Uint(8192)),
                    ("emergency_bytes".into(), Value::Uint(4096)),
                ])),
            ),
        ]);
        proposed.insert("attrs".into(), Value::Bytes(vec![]));
        proposed.insert("lookup".into(), Value::Bytes(vec![2]));
        entry.insert("observed".into(), Value::Map(proposed));
        assert!(matches!(journal(&entry), Err(Error("invalid_observed"))));
    }
}
