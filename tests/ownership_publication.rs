use gesta_iac::{
    ownership::{Error, OwnerChanges, Publication, Shadow},
    record::transport::canonical,
    registry::Grant,
};
use serde_json::{Value, from_value, json, to_value};
use std::{collections::BTreeMap, sync::LazyLock};

static CASES: LazyLock<BTreeMap<String, Value>> = LazyLock::new(|| {
    include_str!("fixtures/m32-1/v9/participants.jsonl")
        .lines()
        .map(|s| {
            let row: Value = serde_json::from_str(s).unwrap();
            (row["case"].as_str().unwrap().to_owned(), row)
        })
        .collect()
});
fn case(key: &str) -> &'static Value {
    &CASES[key]
}
fn message(key: &str) -> &'static Value {
    &case(key)["input"]["message"]
}
fn active(key: &str) -> Grant {
    from_value(case(key)["input"]["before"]["active"].clone()).unwrap()
}
fn expected(key: &str) -> &'static Value {
    &case(key)["expect"]["ok"]
}
fn begin(name: &str) -> Result<Publication, Error> {
    let m = message(name);
    Publication::begin(
        case(name)["input"]["before"]["decision"].clone(),
        m["manifest"].clone(),
        m["ack"].clone(),
        &active(name),
        from_value(m["root_page"].clone()).unwrap(),
    )
}
fn batch(p: &mut Publication, name: &str, existing: &OwnerChanges) -> Result<Value, Error> {
    let bytes = canonical(message(name)).unwrap();
    let grant = active(name);
    let progress = p.apply(&bytes, &grant, grant.expires_ms - 1, |id| {
        existing.get(&id).and_then(Option::as_ref)
    })?;
    Ok(to_value(progress).unwrap())
}

#[test]
fn publication_stays_fenced_until_the_matching_open_receipt() {
    let publications: BTreeMap<String, Value> = include_str!("fixtures/m32-1/v9/publication.jsonl")
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap())
        .filter(|r| r["check"] == "publish_verified_shadow")
        .map(|r| (r["case"].as_str().unwrap().to_owned(), r))
        .collect();
    for prefix in [
        "first",
        "cleanup",
        "replacement",
        "delete",
        "retain",
        "partial",
        "shared",
        "create-first",
        "redeploy",
        "follow",
        "advanced-partial",
        "prior",
    ] {
        let start = format!("{prefix}-begin");
        let flip = format!("{prefix}-owners");
        let mut p = begin(&start).unwrap();
        assert_eq!(to_value(p.progress()).unwrap(), *expected(&start));
        let m = message(&flip);
        let op = from_value(m["operation"].clone()).unwrap();
        let manifest = m["manifest"].as_str().unwrap();
        let n = m["expected_batches"].as_u64().unwrap();
        assert_eq!(p.flip(op, manifest, n), Err(Error::Incomplete));
        for i in 0..n {
            let name = format!("{prefix}-batch-{i}");
            let existing: OwnerChanges = if let Some(row) = publications.get(&flip) {
                from_value(row["input"]["existing"].clone()).unwrap()
            } else if prefix == "follow" {
                from_value(publications["create-first-owners"]["expect"]["ok"]["owners"].clone())
                    .unwrap()
            } else {
                OwnerChanges::new()
            };
            assert_eq!(batch(&mut p, &name, &existing).unwrap(), *expected(&name), "{name}");
            assert_eq!(batch(&mut p, &name, &existing).unwrap(), *expected(&name));
            assert!(p.visible_changes().is_none());
        }
        assert_eq!(p.flip(op, manifest, n + 1), Err(Error::Incomplete));
        let ack = p.flip(op, manifest, n).unwrap();
        assert_eq!(ack, *expected(&flip));
        assert!(p.visible_changes().is_none());
        let release = format!("{prefix}-release");
        let seq = message(&release)["gate_sequence"].as_u64().unwrap();
        assert_eq!(p.open_gate(expected(&release)), Err(Error::Incomplete));
        assert_eq!(p.publish(&ack, seq + 1), Err(Error::AckMismatch));
        let stage = p.publish(&ack, seq).unwrap();
        assert_eq!(stage, *expected(&release));
        assert!(p.visible_changes().is_none());
        let reopen = format!("{prefix}-reopen");
        assert_eq!(p.finish(expected(&reopen)), Err(Error::Incomplete));
        if prefix == "first" {
            for name in ["gate-old", "gate-other-head", "gate-other-epoch"] {
                assert_eq!(p.open_gate(&message(name)["ack"]), Err(Error::AckMismatch));
                assert!(p.visible_changes().is_none());
            }
        }
        let open = p.open_gate(&stage).unwrap();
        assert_eq!(open, *expected(&reopen));
        assert_eq!(p.open_gate(&stage).unwrap(), open);
        if matches!(prefix, "retain" | "delete" | "cleanup") {
            let entry = &message(&format!("{prefix}-batch-0"))["entries"][0];
            assert_eq!(
                to_value(p.disposition(from_value(entry["key"].clone()).unwrap()).unwrap())
                    .unwrap(),
                entry["value"]["disposition"]
            );
        }
        if let Some(row) = publications.get(&flip) {
            assert_eq!(
                to_value(p.visible_changes().unwrap()).unwrap(),
                row["expect"]["ok"]["owners"]
            );
        }
        let terminal = format!("{prefix}-terminal");
        assert_eq!(p.finish(&ack), Err(Error::AckMismatch));
        assert_eq!(p.finish(&open).unwrap(), *expected(&terminal));
        assert_eq!(p.flip(op, manifest, n).unwrap(), ack);
        assert_eq!(p.finish(&open).unwrap(), *expected(&terminal));
        assert_eq!(
            batch(&mut p, "late-owner", &OwnerChanges::new()),
            Err(Error::SupersededOperation)
        );
    }
}

#[test]
fn observed_owner_must_match_the_dispatched_reservation() {
    use gesta_iac::ownership::{ClaimIndex, ClaimRequest, Owner};
    let owner: Owner =
        from_value(message("first-batch-0")["entries"][0]["value"]["after"].clone()).unwrap();
    let request = ClaimRequest {
        stage: owner.stage(),
        operation: owner.operation(),
        resource: owner.resource(),
        instance: Some(owner.instances()[0].id),
    };
    let mut index = ClaimIndex::default();
    index.reserve(request).unwrap();
    assert_eq!(index.check_publication(request, Some(&owner)), Err(Error::InvalidTransition));
    index.dispatch(request).unwrap();
    index.ambiguous(request).unwrap();
    assert_eq!(index.check_publication(request, None), Err(Error::OutcomeUnknown));
    let extra: Owner =
        from_value(message("create-first-batch-0")["entries"][0]["value"]["after"].clone())
            .unwrap();
    assert_eq!(index.check_publication(request, Some(&extra)), Err(Error::WrongInstance));
    assert_eq!(index.check_publication(request, Some(&owner)), Ok(()));
}

#[test]
fn mismatched_install_and_changed_predecessor_never_advance_the_shadow() {
    for name in ["wrong-ack", "first-wrong-sequence", "replacement-wrong-sequence"] {
        assert_eq!(begin(name).unwrap_err().to_string(), case(name)["expect"]["error"]);
    }
    let mut p = begin("cleanup-begin").unwrap();
    let before = p.progress().clone();
    let wrong = include_str!("fixtures/m32-1/v9/publication.jsonl")
        .lines()
        .map(|s| serde_json::from_str::<Value>(s).unwrap())
        .find(|r| r["case"] == "wrong-copy")
        .unwrap();
    assert_eq!(
        batch(&mut p, "cleanup-batch-0", &from_value(wrong["input"]["existing"].clone()).unwrap()),
        Err(Error::StaleOwner)
    );
    assert_eq!(p.progress(), &before);
    let mut manifest = message("cleanup-begin")["manifest"].clone();
    manifest["delta_root"] = json!("0".repeat(64));
    assert_eq!(
        Publication::begin(
            wrong["input"]["decision"].clone(),
            manifest,
            wrong["input"]["stage_ack"].clone(),
            &active("cleanup-begin"),
            None
        )
        .unwrap_err(),
        Error::DecisionMismatch
    );
}

#[test]
fn exact_batch_replay_under_takeover_preserves_the_cursor() {
    let mut p = begin("partial-begin").unwrap();
    let owners = OwnerChanges::new();
    for name in ["owner-substitution", "owner-skip", "owner-wrong-leaf"] {
        assert_eq!(
            batch(&mut p, name, &owners).unwrap_err().to_string(),
            case(name)["expect"]["error"]
        );
        assert_eq!(p.progress().next_batch, 0);
    }
    batch(&mut p, "partial-batch-0", &owners).unwrap();
    assert_eq!(batch(&mut p, "batch-replay", &owners).unwrap(), *expected("batch-replay"));
    assert_eq!(batch(&mut p, "batch-conflict", &owners), Err(Error::BatchConflict));
    assert_eq!(p.progress().next_batch, 1);
}

#[test]
fn count_and_byte_limits_split_a_leaf_without_resending_its_suffix() {
    for suffix in ["", "-bytes"] {
        let first = format!("wide-batch-0{suffix}");
        let m = message(&first);
        let grant = active(&first);
        let mut s = Shadow::new(
            grant.stage,
            from_value(m["operation"].clone()).unwrap(),
            m["manifest"].as_str().unwrap().into(),
            m["leaf"].as_str().unwrap().into(),
        )
        .unwrap();
        for i in 0..2 {
            let name = format!("wide-batch-{i}{suffix}");
            let bytes = canonical(message(&name)).unwrap();
            assert_eq!(
                to_value(s.apply(&bytes, &grant, 2000, |_| None).unwrap()).unwrap(),
                *expected(&name)
            );
        }
        assert!(s.progress().complete);
    }
}
