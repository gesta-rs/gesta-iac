use super::*;
use gesta_iac::{
    dispatch::{
        CheckpointProof, CopyObservation, JournalReader, ObservedCandidate, VerifyInventory,
    },
    ownership::Owner,
    record::Slot,
};

pub(super) fn publish(
    a: &Registry,
    b: &Registry,
    g: &Grant,
    reader: &JournalReader<'_>,
    name: &str,
    versions: &Value,
) {
    let now = || g.expires_ms - 1;
    let plan = reader.plan;
    let op = plan.operation();
    let case = |verb: &str| format!("{name}-{verb}");
    let expected = |verb: &str| &P[&case(verb)]["expect"]["ok"];
    let input = body(&case("prepare"));
    let cp = &input["checkpoint"];
    let manifest = &input["manifest"];
    let id = ok(&case("prepare"))["manifest"].as_str().unwrap();
    let page = |hash: &Value| &OBJECTS[hash.as_str().unwrap()];
    let prior = canonical(page(&manifest["predecessor_head"])).unwrap();
    let head = page(&manifest["candidate_head"]);
    let roots = &head["roots"];
    let inventory = page(&manifest["inventory"]);
    let journal = page(&cp["journal_root"]);
    let mut pages: Vec<_> = inventory["pages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| canonical(page(h)).unwrap())
        .collect();
    pages.push(canonical(journal).unwrap());
    pages.push(canonical(page(&roots["evidence"])).unwrap());
    for row in journal["entries"].as_array().unwrap() {
        pages.push(canonical(page(&row["value"])).unwrap());
    }
    let pages: Vec<_> = pages.iter().map(Vec::as_slice).collect();
    let owners: Vec<Owner> = page(&manifest["delta_root"])["children"]
        .as_array()
        .unwrap()
        .iter()
        .map(|child| {
            from_value(page(&child["page"])["entries"][0]["value"]["after"].clone()).unwrap()
        })
        .collect();
    let frames = |root: &Value| {
        page(root)["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                decode(versions[row["value"]["version"].as_str().unwrap()].as_str().unwrap())
                    .unwrap()
            })
            .collect::<Vec<_>>()
    };
    let resources = frames(&roots["resources"]);
    let evidence = frames(&roots["evidence"]);
    let physical: Vec<_> = owners
        .iter()
        .zip(&evidence)
        .map(|(owner, frame)| {
            reader
                .key
                .open(frame, &Slot::new("evidence", owner.resource(), None).unwrap())
                .unwrap()
                .payload()
                .unwrap()["physical_id"]
                .text()
                .unwrap()
                .to_owned()
        })
        .collect();
    let observations: Vec<_> = evidence
        .iter()
        .zip(&physical)
        .map(|(e, id)| [CopyObservation { evidence: e, physical_id: id }])
        .collect();
    let prepare = |checkpoint: &Value, candidate: &Value, m: &Value, count| {
        let mut m = m.clone();
        m["checkpoint"] = json!(prepare::digest(checkpoint));
        m["candidate_head"] = json!(prepare::digest(candidate));
        let checkpoint = canonical(checkpoint).unwrap();
        let head = canonical(candidate).unwrap();
        let candidates: Vec<_> = owners
            .iter()
            .enumerate()
            .take(count)
            .map(|(i, owner)| ObservedCandidate {
                before: None,
                after: owner,
                proof: CheckpointProof {
                    checkpoint: &checkpoint,
                    head: &head,
                    pages: &pages,
                    resource: &resources[i],
                    cleanup_prior: None,
                    observations: &observations[i],
                },
            })
            .collect();
        a.prepare_observed(g, reader, &prior, &canonical(&m).unwrap(), &candidates, now)
    };
    b.stage_inventory(g, plan, &canonical(inventory).unwrap(), now).unwrap();
    assert_eq!(prepare(cp, head, manifest, 1), Err(D::Blocked.into()));
    let mut success = cp.clone();
    success["result"] = json!("success");
    assert!(prepare(&success, head, manifest, 2).is_err());
    let mut advanced = head.clone();
    advanced["deployment"] = json!(1);
    assert!(prepare(cp, &advanced, manifest, 2).is_err());
    let mut available = head.clone();
    available["roots"]["availability"] = Value::Null;
    let mut missing = cp.clone();
    missing["availability"] = Value::Null;
    assert!(prepare(&missing, &available, manifest, 2).is_err());
    let mut wrong = manifest.clone();
    wrong["delta_root"] = inventory["pages"][1].clone();
    assert!(prepare(cp, head, &wrong, 2).is_err());
    assert_eq!(prepare(cp, head, manifest, 2).unwrap(), *ok(&case("prepare")));
    for version in 0..3 {
        let req = VerifyInventory {
            operation: op,
            manifest: id.into(),
            expected_version: version,
            limit: 2,
        };
        assert_eq!(
            b.verify_inventory(g, &req, now).unwrap(),
            *ok(&case(&format!("verify-{version}")))
        );
    }
    assert_eq!(a.decide_publication(g, op, id, now).unwrap(), *ok(&case("decide")));
    assert_eq!(b.install_publication(g, op, id, now).unwrap(), *expected("install"));
    assert_eq!(to_value(a.begin_ownership(g, op, id, now).unwrap()).unwrap(), *expected("begin"));
    let batch = |grant: &Grant, i: usize| {
        let verb = format!("batch-{i}");
        let mut msg = P[&case(&verb)]["input"]["message"].clone();
        msg["grant"] = json!(grant);
        let progress = b
            .stage_owners(grant, op, id, &canonical(&msg).unwrap(), || grant.expires_ms - 1)
            .unwrap();
        assert_eq!(json!(progress), *expected(&verb));
    };
    batch(g, 0);
    assert_eq!(a.current_base(reader.binding), Err(Error::Fenced));
    assert_eq!(a.publish_owners(g, op, id, 1, now), Err(Error::Incomplete));
    let mut lease = body("takeover");
    lease["nonce"] = json!("0000000000000000000000000000fabc");
    let next = a.acquire(g.stage, from_value(lease).unwrap(), || g.expires_ms).unwrap();
    let g = &next;
    let now = || g.expires_ms - 1;
    assert_eq!(json!(a.begin_ownership(g, op, id, now).unwrap()), *expected("batch-0"));
    batch(g, 0);
    batch(g, 1);
    let ack = a.publish_owners(g, op, id, 2, now).unwrap();
    assert_eq!(ack, *expected("owners"));
    let stage = b.publish_stage(g, op, id, &ack, 1, now).unwrap();
    assert_eq!(a.current_base(reader.binding), Err(Error::Fenced));
    let gate = a.open_gate(g, op, id, &stage, now).unwrap();
    let receipt = b.finish_publication(g, op, id, &gate, now).unwrap();
    assert_eq!(receipt, ok(&case("result"))["receipt"]);
    let base = a.current_base(reader.binding).unwrap();
    assert_eq!(base.head, manifest["candidate_head"]);
    assert_eq!(
        base.dirty,
        Dirty { generation: cp["dirty"]["generation"].as_u64().unwrap() + 1, root: None }
    );
    let active = prepare::promote(a, b, g, &receipt);
    call(a, &active, Step::BeginRelease).unwrap();
    let Receipt::Release(ack) = call(b, &active, Step::ReleaseIndex).unwrap() else { panic!() };
    call(a, &active, Step::FinishRelease(ack)).unwrap();
    assert_eq!(free(b, &active), QUOTA);
    let pin = b.pin_resources(reader.binding, &base, now).unwrap();
    assert_eq!(json!(pin.availability), cp["availability"]);
    assert!(b.pinned_dirty(reader.binding, &pin, None, 256, now).unwrap().is_empty());
    let mut cursor = None;
    for owner in &owners {
        let page = a.pinned_resources(reader.binding, &pin, cursor, 1, now).unwrap();
        assert_eq!(page.entries[0].0, owner.resource());
        assert_eq!(page.unavailable, [owner.resource()].into());
        cursor = page.next;
    }
    assert_eq!(cursor, None);
    for (owner, frame) in owners.iter().zip(resources) {
        assert_eq!(b.pinned_resource(reader.binding, &pin, owner.resource(), now).unwrap(), frame);
    }
    assert_eq!(
        a.obligations(&active, plan, cp["obligations_root"].as_str(), None, 256, now).unwrap()["entries"],
        body("settle-obligations")["entries"]
    );
}
