use super::*;
use gesta_iac::{
    StageBinding,
    dispatch::{CheckpointProof, CopyObservation, JournalReader, ObservedCandidate},
    ownership::Owner,
    record::Slot,
};
use serde_json::json;
use sha2::{Digest, Sha256};

pub(super) fn digest(v: &Value) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(canonical(v).unwrap()) {
        write!(result, "{byte:02x}").unwrap();
    }
    result
}

pub(super) fn check(
    a: &Registry,
    b: &Registry,
    g: &Grant,
    name: &str,
    binding: &StageBinding,
    key: &RecordKey<'_>,
    plan: &FrozenPlan,
) {
    let now = || g.expires_ms - 1;
    let case = format!("{name}-prepare");
    let input = body(&case);
    let mut manifest = input["manifest"].clone();
    let mut cp = input["checkpoint"].clone();
    if name == "reduce-update" {
        cp["dirty"]["generation"] = json!(a.dispatch_roots(g, plan, now).unwrap().dirty.generation);
    }
    let prior = canonical(&OBJECTS[manifest["predecessor_head"].as_str().unwrap()]).unwrap();
    let reader = JournalReader {
        binding,
        key,
        plan,
        predecessor: manifest["predecessor"].as_u64().unwrap(),
        reservation: from_value(cp["capacity"].clone()).unwrap(),
    };
    let head = &OBJECTS[manifest["candidate_head"].as_str().unwrap()];
    let roots = &head["roots"];
    let page = |id: &Value| &OBJECTS[id.as_str().unwrap()];
    let local = manifest["delta_root"].is_null();
    let satisfied = name == "reduce-noop";
    if !satisfied && name != "reduce-update" {
        let roots = a.dispatch_roots(g, plan, now).unwrap();
        let mut entries = Vec::new();
        let load = |id| b.read_dispatch(g, plan, id, now);
        let graph = reader.open_graph(&mut entries, roots.journal_root.as_deref(), load).unwrap();
        assert_eq!(graph.order().len(), plan.dispatch_ids().len());
        let first = graph.order()[0];
        if name == "replacement" {
            assert_eq!(graph.get(first).unwrap().entry().outcome, "deleted_prior");
            assert_eq!(graph.get(graph.order()[1]).unwrap().entry().outcome, "observed");
            assert!(
                reader
                    .open_graph(&mut Vec::new(), roots.journal_root.as_deref(), |_| load(first))
                    .is_err()
            );
        }
        assert!(reader.open_graph(&mut entries, None, load).is_err());
    }
    let source =
        if satisfied || name == "reduce-update" { "prior-prepare" } else { "first-prepare" };
    let delta = if local {
        &W[source]["input"]["request"]["body"]["manifest"]["delta_root"]
    } else {
        &manifest["delta_root"]
    };
    let change = &page(delta)["entries"][0]["value"];
    let after: Owner = from_value(change["after"].clone()).unwrap();
    let before: Option<Owner> =
        if local { Some(after.clone()) } else { from_value(change["before"].clone()).unwrap() };
    // Runtime settlement uses a fresh nonce. Rebuild the two journal pages from the
    // exact stored versions, leaving the candidate and ownership indexes untouched.
    let mut pages = Vec::new();
    if !satisfied {
        let mut outer = page(&cp["journal_root"]).clone();
        let mut inner = page(&outer["entries"][0]["value"]).clone();
        for item in inner["entries"].as_array_mut().unwrap() {
            let id = from_value(item["key"].clone()).unwrap();
            item["value"] = to_value(a.read_dispatch(g, plan, id, now).unwrap().entry).unwrap();
        }
        outer["entries"][0]["value"] = json!(digest(&inner));
        cp["journal_root"] = json!(digest(&outer));
        manifest["checkpoint"] = json!(digest(&cp));
        pages.extend([canonical(&outer).unwrap(), canonical(&inner).unwrap()]);
    }
    let old = &page(&manifest["predecessor_head"])["roots"];
    for id in [
        &roots["ownership"],
        &roots["evidence"],
        &old["evidence"],
        &cp["evidence_root"],
        &manifest["delta_root"],
    ] {
        if !id.is_null() {
            pages.push(canonical(page(id)).unwrap());
        }
    }
    let versions: Value =
        serde_json::from_str(include_str!("../fixtures/m32-1/v9/versions.json")).unwrap();
    let bytes = |row: &Value| {
        decode(versions[row["value"]["version"].as_str().unwrap()].as_str().unwrap()).unwrap()
    };
    let resource = bytes(&page(&roots["resources"])["entries"][0]);
    let prior_resource = (name == "cleanup").then(|| bytes(&page(&old["resources"])["entries"][0]));
    let candidate = gesta_iac::dispatch::ResourceIndexPlan::build(
        old["resources"].as_str(),
        &[(after.resource(), Some(&resource))],
        |id| Ok(canonical(&OBJECTS[id])?),
    )
    .unwrap();
    assert_eq!(candidate.root.as_deref(), roots["resources"].as_str());
    pages.extend(candidate.predecessor.into_values());
    pages.extend(candidate.pages.into_values());
    let pages: Vec<_> = pages.iter().map(Vec::as_slice).collect();
    let evidence: Vec<_> =
        page(&roots["evidence"])["entries"].as_array().unwrap().iter().map(bytes).collect();
    let slot = Slot::new("evidence", after.resource(), None).unwrap();
    let ids: Vec<_> = evidence
        .iter()
        .map(|e| {
            key.open(e, &slot).unwrap().payload().unwrap()["physical_id"].text().unwrap().to_owned()
        })
        .collect();
    let observations: Vec<_> = evidence
        .iter()
        .zip(&ids)
        .map(|(e, id)| CopyObservation { evidence: e, physical_id: id })
        .collect();
    let head = canonical(head).unwrap();
    let prepare = |r: &Registry, cp: &Value, observations: &[CopyObservation<'_>], time| {
        let mut m = manifest.clone();
        m["checkpoint"] = json!(digest(cp));
        let proof = CheckpointProof {
            checkpoint: &canonical(cp).unwrap(),
            head: &head,
            pages: &pages,
            resource: &resource,
            cleanup_prior: prior_resource.as_deref().map(|frame| (prior.as_slice(), frame)),
            observations,
        };
        r.prepare_observed(
            g,
            &reader,
            &prior,
            &canonical(&m).unwrap(),
            &[ObservedCandidate { before: before.as_ref(), after: &after, proof }],
            || time,
        )
    };
    assert_eq!(
        a.prepare_observed(g, &reader, &prior, &canonical(&manifest).unwrap(), &[], now),
        Err(D::Blocked.into())
    );
    let inventory = canonical(page(&manifest["inventory"])).unwrap();
    if name == "first" {
        use gesta_iac::{dispatch::InventoryBuilder, registry::verification::Role};
        let mut builder = InventoryBuilder::default();
        for (role, root) in [
            (Role::Resources, &roots["resources"]),
            (Role::Ownership, &roots["ownership"]),
            (Role::Delta, &manifest["delta_root"]),
        ] {
            let id = root.as_str().unwrap();
            builder
                .index(role, None, Some(id), [(id, canonical(page(root)).unwrap().as_slice())])
                .unwrap();
        }
        let reference = &page(&roots["resources"])["entries"][0]["value"];
        builder.version(reference["version"].as_str().unwrap(), &resource).unwrap();
        let generated = builder.finish().unwrap();
        assert_eq!(generated.root, manifest["inventory"]);
        assert_eq!(generated.pages.as_slice(), std::slice::from_ref(&inventory));
    }
    let missing = json!({"kind":"inventory","pages":[],"versions":[],"next":"0".repeat(64)});
    assert_eq!(
        a.stage_inventory(g, plan, &canonical(&missing).unwrap(), now),
        Err(D::MissingObject.into())
    );
    assert_eq!(a.stage_inventory(g, plan, &inventory, now).unwrap(), manifest["inventory"]);
    assert_eq!(b.stage_inventory(g, plan, &inventory, now).unwrap(), manifest["inventory"]);
    for field in [
        "graph_generation",
        "membership_generation",
        "ownership_epoch",
        "affected",
        "resolution_root",
        "journal_root",
        "obligations_root",
        "dirty",
        "availability",
        "result",
    ] {
        let mut wrong = cp.clone();
        wrong[field] = json!("0".repeat(64));
        assert!(prepare(a, &wrong, &observations, now()).is_err(), "accepted {field}");
    }
    if satisfied {
        let mut candidate = page(&manifest["candidate_head"]).clone();
        candidate["roots"]["resources"] = json!("0".repeat(64));
        let changed = canonical(&candidate).unwrap();
        let mut m = manifest.clone();
        m["candidate_head"] = json!(digest(&candidate));
        let cp = canonical(&cp).unwrap();
        let proof = CheckpointProof {
            checkpoint: &cp,
            head: &changed,
            pages: &pages,
            resource: &resource,
            cleanup_prior: None,
            observations: &observations,
        };
        assert_eq!(
            a.prepare_observed(
                g,
                &reader,
                &prior,
                &canonical(&m).unwrap(),
                &[ObservedCandidate { before: before.as_ref(), after: &after, proof }],
                now
            ),
            Err(D::InventoryMismatch.into())
        );
    }
    if name == "cleanup" {
        let mut wrong = cp.clone();
        wrong["result"] = json!("success");
        assert_eq!(prepare(a, &wrong, &observations, now()), Err(D::StaleJournal.into()));
        let mut advanced = page(&manifest["candidate_head"]).clone();
        advanced["deployment"] = json!(6);
        let mut m = manifest.clone();
        m["candidate_head"] = json!(digest(&advanced));
        let try_cleanup = |head: &[u8], manifest: &Value, previous: Option<&[u8]>| {
            let proof = CheckpointProof {
                checkpoint: &canonical(&cp).unwrap(),
                head,
                pages: &pages,
                resource: &resource,
                observations: &observations,
                cleanup_prior: previous.map(|bytes| (prior.as_slice(), bytes)),
            };
            a.prepare_observed(
                g,
                &reader,
                &prior,
                &canonical(manifest).unwrap(),
                &[ObservedCandidate { before: before.as_ref(), after: &after, proof }],
                now,
            )
        };
        assert_eq!(
            try_cleanup(&canonical(&advanced).unwrap(), &m, prior_resource.as_deref()),
            Err(D::IntentMismatch.into())
        );
        assert_eq!(try_cleanup(&head, &manifest, None), Err(D::IntentMismatch.into()));
        assert_eq!(try_cleanup(&head, &manifest, Some(&resource)), Err(D::InvalidIndex.into()));
    }
    assert!(prepare(a, &cp, &[], now()).is_err());
    assert!(prepare(a, &cp, &observations, g.expires_ms).is_err());
    let mut expected = ok(&case).clone();
    if name != "first" && !satisfied {
        expected["manifest"] = json!(digest(&manifest));
    }
    assert_eq!(prepare(a, &cp, &observations, now()), Ok(expected.clone()), "{name}");
    assert_eq!(
        b.prepare_observed(g, &reader, &prior, &canonical(&manifest).unwrap(), &[], now),
        Ok(expected)
    );
    let mut other = manifest.clone();
    other["inventory"] = json!("0".repeat(64));
    assert_eq!(
        b.prepare_observed(g, &reader, &prior, &canonical(&other).unwrap(), &[], now),
        Err(Error::RequestConflict)
    );
    assert_eq!(
        a.mark_dirty(
            g,
            plan,
            0,
            &[after.resource()],
            gesta_iac::dispatch::dirty_root([after.resource()]).unwrap().as_deref().unwrap(),
            now
        ),
        Err(Error::Reserved)
    );
    let dispatch = a.dispatch_roots(g, plan, now).unwrap();
    assert_eq!(json!(dispatch.journal_root), cp["journal_root"]);
    assert_eq!(json!(dispatch.resolution_root), cp["resolution_root"]);
    let mut request = gesta_iac::dispatch::VerifyInventory {
        operation: plan.operation(),
        manifest: digest(&manifest),
        expected_version: 0,
        limit: 0,
    };
    assert_eq!(a.verify_inventory(g, &request, now), Err(Error::InvalidLimit));
    request.limit = 2;
    assert!(a.verify_inventory(g, &request, || g.expires_ms).is_err());
    let mut wrong = request.clone();
    wrong.manifest = "0".repeat(64);
    assert_eq!(b.verify_inventory(g, &wrong, now), Err(D::StaleCursor.into()));
    let op = plan.operation();
    let before = a.current_base(binding).unwrap();
    assert_eq!(before.head, manifest["predecessor_head"]);
    assert_eq!(to_value(&before.dirty).unwrap(), cp["dirty"]);
    let publish = |r: &Registry, grant: &Grant, id: &str, t| {
        if local {
            r.swap_stage(grant, op, id, || t)
        } else {
            r.decide_publication(grant, op, id, || t)
        }
    };
    loop {
        assert_eq!(publish(b, g, &request.manifest, now()), Err(D::Blocked.into()));
        assert_eq!(a.publication_result(g, op, now), Ok(None));
        assert_eq!(a.current_base(binding), Ok(before.clone()));
        let mut expected = ok(&format!("{name}-verify-{}", request.expected_version)).clone();
        if !matches!(name, "first" | "prior") {
            expected["manifest"] = json!(request.manifest);
            if expected["phase"] == "verified" {
                expected["checkpoint"] = manifest["checkpoint"].clone();
            }
        }
        assert_eq!(a.verify_inventory(g, &request, now), Ok(expected.clone()));
        assert_eq!(b.verify_inventory(g, &request, now), Err(D::StaleCursor.into()));
        assert_eq!(
            b.prepare_observed(g, &reader, &prior, &canonical(&manifest).unwrap(), &[], now),
            Ok(expected.clone())
        );
        request.expected_version += 1;
        if expected["phase"] == "verified" {
            break;
        }
    }
    assert_eq!(a.verify_inventory(g, &request, now), Err(D::StaleCursor.into()));
    let id = &request.manifest;
    if name == "prior" {
        assert_eq!(a.decide_publication(g, op, id, now).unwrap(), *ok("prior-decide"));
        assert_eq!(b.publish_prepared(g, op, now).unwrap(), P["prior-terminal"]["expect"]["ok"]);
        let ack = b.install_publication(g, op, id, now).unwrap();
        a.begin_ownership(g, op, id, now).unwrap();
        let mut batch = P["prior-batch-0"]["input"]["message"].clone();
        batch["grant"] = json!(g);
        assert_eq!(
            b.stage_owners(g, op, id, &canonical(&batch).unwrap(), now),
            Err(Error::SupersededOperation)
        );
        let flipped = a.publish_owners(g, op, id, 1, now).unwrap();
        let stage = b
            .publish_stage(g, op, id, &flipped, ack["gate_sequence"].as_u64().unwrap(), now)
            .unwrap();
        let gate = a.open_gate(g, op, id, &stage, now).unwrap();
        let terminal = b.finish_publication(g, op, id, &gate, now).unwrap();
        assert_eq!(terminal, P["prior-terminal"]["expect"]["ok"]);
        let release = |step| a.capacity_step(g, op, reader.reservation.id, step, now).unwrap();
        release(Step::BeginRelease);
        let Receipt::Release(index) = release(Step::ReleaseIndex) else { panic!() };
        release(Step::FinishRelease(index));
        assert_eq!(free(b, g), QUOTA);
        assert_eq!(b.completed_operation(g, op, now), Ok(Some(terminal)));
        assert!(b.read_dispatch(g, plan, plan.dispatch_ids().next().unwrap(), now).is_err());
        return;
    }
    assert_eq!(a.publication_result(g, op, now), Ok(None));
    assert_eq!(a.install_publication(g, op, id, now), Err(D::Blocked.into()));
    assert_eq!(b.begin_ownership(g, op, id, now), Err(D::Blocked.into()));
    assert!(publish(a, g, id, g.expires_ms).is_err());
    assert_eq!(publish(a, g, &wrong.manifest, now()), Err(Error::DecisionMismatch));
    let wrong_path =
        if local { b.decide_publication(g, op, id, now) } else { b.swap_stage(g, op, id, now) };
    assert_eq!(wrong_path, Err(Error::DecisionMismatch));
    assert_eq!(a.current_base(binding), Ok(before.clone()));
    let verb = if local { "swap" } else { "decide" };
    let mut result = ok(&format!("{name}-{verb}")).clone();
    if name != "first" && !satisfied {
        result["manifest"] = json!(id);
    }
    assert_eq!(publish(a, g, id, now()), Ok(result.clone()));
    let current = if local {
        Ok(Base {
            head: manifest["candidate_head"].as_str().unwrap().into(),
            dirty: Dirty {
                generation: before.dirty.generation + u64::from(!satisfied),
                root: None,
            },
            ..before
        })
    } else {
        assert_eq!(result["gate_sequence"], before.gate_sequence + 1);
        Err(Error::Fenced)
    };
    assert_eq!(b.current_base(binding), current);
    assert_eq!(publish(b, g, &wrong.manifest, now()), Err(Error::DecisionMismatch));
    if local {
        assert_eq!(a.install_publication(g, op, id, now), Err(D::Blocked.into()));
        assert_eq!(b.begin_ownership(g, op, id, now), Err(D::Blocked.into()));
    } else {
        assert_eq!(a.installed_head(g, op, id, now), Ok(None));
        assert_eq!(
            a.install_publication(g, op, &wrong.manifest, now),
            Err(Error::DecisionMismatch)
        );
        assert_eq!(b.begin_ownership(g, op, id, now), Err(D::Blocked.into()));
        assert!(a.install_publication(g, op, id, || g.expires_ms).is_err());
        assert_eq!(b.installed_head(g, op, id, now), Ok(None));
        // Lose the writer at a different durable boundary for each order.
        if name != "first" {
            a.install_publication(g, op, id, now).unwrap();
            assert_eq!(b.current_base(binding), Err(Error::Fenced));
            if name == "create-first" {
                b.begin_ownership(g, op, id, now).unwrap();
            }
        }
    }
    let mut lease = body("takeover");
    lease["nonce"] = json!("0000000000000000000000000000fafa");
    lease["holder"] = json!("recover-decision");
    let later = || g.expires_ms;
    let next = b.acquire(g.stage, from_value(lease).unwrap(), later).unwrap();
    assert_eq!(next.mode, Mode::RecoveryOnly);
    assert!(a.publication_result(g, op, later).is_err());
    assert!(publish(a, g, id, later()).is_err());
    assert_eq!(a.publication_result(&next, op, later), Ok(Some(result.clone())));
    assert_eq!(publish(b, &next, id, later()), Ok(result.clone()));
    assert_eq!(a.current_base(binding), current);
    if local {
        assert_eq!(b.publish_prepared(&next, op, later), Ok(result.clone()));
        assert_eq!(a.publish_owners(&next, op, id, 0, later), Err(D::Blocked.into()));
        let base = current.unwrap();
        assert_eq!(b.dispatch_roots(&next, plan, later).unwrap().dirty, base.dirty);
        let pin = a.pin_resources(binding, &base, later).unwrap();
        assert_eq!(b.pinned_resource(binding, &pin, after.resource(), later).unwrap(), resource);
        cleanup(a, b, binding, &next, &result, false, || {});
        assert_eq!(
            a.pinned_resource(binding, &pin, after.resource(), || pin.expires_ms - 1).unwrap(),
            resource
        );
        b.unpin_resources(binding, pin.id, || pin.expires_ms - 1).unwrap();
        return;
    }
    assert!(a.install_publication(g, op, id, later).is_err());
    assert!(a.begin_ownership(g, op, id, later).is_err());
    let mut ack = P[&format!("{name}-install")]["expect"]["ok"].clone();
    let mut progress = P[&format!("{name}-begin")]["expect"]["ok"].clone();
    if name != "first" {
        ack["manifest"] = json!(id);
        progress["manifest"] = json!(id);
    }
    assert_eq!(a.install_publication(&next, op, id, later), Ok(ack.clone()));
    assert_eq!(
        b.installed_head(&next, op, id, later).unwrap().unwrap(),
        *page(&manifest["candidate_head"])
    );
    assert_eq!(b.current_base(binding), Err(Error::Fenced));
    assert_eq!(b.begin_ownership(&next, op, &wrong.manifest, later), Err(Error::DecisionMismatch));
    assert_eq!(
        a.publish_owners(&next, op, id, 0, later),
        Err(if name == "create-first" { Error::Incomplete } else { D::Blocked.into() })
    );
    for registry in [a, b] {
        assert_eq!(
            to_value(registry.begin_ownership(&next, op, id, later).unwrap()).unwrap(),
            progress
        );
        assert_eq!(registry.install_publication(&next, op, id, later), Ok(ack.clone()));
        assert_eq!(registry.current_base(binding), Err(Error::Fenced));
        assert_eq!(
            to_value(registry.dispatch_roots(&next, plan, later).unwrap().dirty).unwrap(),
            cp["dirty"]
        );
    }
    let case = &P[&format!("{name}-batch-0")];
    let mut batch = case["input"]["message"].clone();
    batch["grant"] = json!(next);
    batch["manifest"] = json!(id);
    let mut done = case["expect"]["ok"].clone();
    done["manifest"] = json!(id);
    let mut flipped = P[&format!("{name}-owners")]["expect"]["ok"].clone();
    flipped["manifest"] = json!(id);
    assert_eq!(b.publish_owners(&next, op, id, 1, later), Err(Error::Incomplete));
    assert_eq!(
        a.expand_owners(&next, op, id, &canonical(page(&manifest["delta_root"])).unwrap(), later),
        Err(Error::WrongPage)
    );
    let send =
        |r: &Registry, m: &Value| r.stage_owners(&next, op, id, &canonical(m).unwrap(), later);
    let mut skipped = batch.clone();
    skipped["offset"] = json!(1);
    assert_eq!(send(a, &skipped), Err(Error::StaleBatch));
    let mut changed = batch.clone();
    changed["entries"][0]["value"]["after"]["owner_generation"] = json!(9);
    assert_eq!(send(b, &changed), Err(Error::BatchConflict));
    assert_eq!(to_value(send(a, &batch).unwrap()).unwrap(), done);
    assert_eq!(send(b, &changed), Err(Error::BatchConflict));
    assert_eq!(b.publish_owners(&next, op, id, 2, later), Err(Error::Incomplete));
    let fixture = |suffix: &str| {
        let mut v = P[&format!("{name}-{suffix}")]["expect"]["ok"].clone();
        v["manifest"] = json!(id);
        v
    };
    let stage = fixture("release");
    let gate = fixture("reopen");
    let terminal = fixture("terminal");
    assert_eq!(a.promote(&next, &terminal, later), Err(Error::Incomplete));
    assert_eq!(call(b, &next, Step::BeginRelease), Err(Error::Reserved));
    let seq = stage["gate_sequence"].as_u64().unwrap();
    assert_eq!(a.publish_stage(&next, op, id, &flipped, seq, later), Err(Error::Incomplete));
    if name == "replacement" {
        assert_eq!(a.publish_owners(&next, op, id, 1, later), Ok(flipped.clone()));
    }
    let mut lease = body("takeover");
    lease["nonce"] = json!("0000000000000000000000000000fafb");
    lease["holder"] = json!("recover-owners");
    let resume = || next.expires_ms;
    let successor = b.acquire(g.stage, from_value(lease).unwrap(), resume).unwrap();
    assert!(a.publish_owners(&next, op, id, 1, resume).is_err());
    assert_eq!(to_value(a.begin_ownership(&successor, op, id, resume).unwrap()).unwrap(), done);
    let retry = |m: &Value| b.stage_owners(&successor, op, id, &canonical(m).unwrap(), resume);
    assert!(retry(&batch).is_err());
    batch["grant"] = json!(successor);
    if name != "replacement" {
        assert_eq!(to_value(retry(&batch).unwrap()).unwrap(), done);
    }
    for r in [a, b] {
        assert_eq!(r.publish_owners(&successor, op, id, 1, resume), Ok(flipped.clone()));
        assert_eq!(r.publish_owners(&successor, op, id, 0, resume), Err(Error::Incomplete));
        assert_eq!(retry(&batch), Err(Error::SupersededOperation));
        assert_eq!(r.current_base(binding), Err(Error::Fenced));
        assert_eq!(
            to_value(r.dispatch_roots(&successor, plan, resume).unwrap().dirty).unwrap(),
            cp["dirty"]
        );
    }
    assert_eq!(b.open_gate(&successor, op, id, &stage, resume), Err(Error::Incomplete));
    assert_eq!(
        a.publish_stage(&successor, op, id, &flipped, seq + 1, resume),
        Err(Error::AckMismatch)
    );
    assert_eq!(a.publish_stage(&successor, op, id, &ack, seq, resume), Err(Error::AckMismatch));
    assert_eq!(
        to_value(b.dispatch_roots(&successor, plan, resume).unwrap().dirty).unwrap(),
        cp["dirty"]
    );
    assert_eq!(a.publish_stage(&successor, op, id, &flipped, seq, resume), Ok(stage.clone()));
    let published = Base {
        head: manifest["candidate_head"].as_str().unwrap().into(),
        gate_sequence: seq + 1,
        ownership_epoch: page(&manifest["candidate_head"])["ownership_epoch"].as_u64().unwrap(),
        dirty: Dirty { generation: cp["dirty"]["generation"].as_u64().unwrap() + 1, root: None },
    };
    assert_eq!(b.dispatch_roots(&successor, plan, resume).unwrap().dirty, published.dirty);
    assert_eq!(b.finish_publication(&successor, op, id, &gate, resume), Err(Error::Incomplete));
    for field in ["installed", "ownership_epoch", "gate_sequence", "manifest"] {
        let mut stale = stage.clone();
        stale[field] = if field == "installed" || field == "manifest" {
            json!("0".repeat(64))
        } else {
            json!(0)
        };
        assert_eq!(b.open_gate(&successor, op, id, &stale, resume), Err(Error::AckMismatch));
        assert_eq!(a.current_base(binding), Err(Error::Fenced));
    }
    assert_eq!(a.pin_resources(binding, &published, resume), Err(Error::Fenced));
    if name != "first" {
        assert_eq!(b.open_gate(&successor, op, id, &stage, resume), Ok(gate.clone()));
        assert_eq!(a.current_base(binding), Ok(published.clone()));
        assert_eq!(a.promote(&successor, &terminal, resume), Err(Error::Incomplete));
        if name == "create-first" {
            let pin = a.pin_resources(binding, &published, resume).unwrap();
            assert_eq!(
                b.pinned_resource(binding, &pin, after.resource(), resume).unwrap(),
                resource
            );
            b.unpin_resources(binding, pin.id, resume).unwrap();
            assert_eq!(
                a.pinned_resource(binding, &pin, after.resource(), resume),
                Err(Error::Restart)
            );
        }
        assert_eq!(b.completed_operation(&successor, op, resume), Ok(None));
        if name == "create-first" {
            assert_eq!(
                a.finish_publication(&successor, op, id, &gate, resume),
                Ok(terminal.clone())
            );
        }
    }
    let mut lease = body("takeover");
    lease["nonce"] = json!("0000000000000000000000000000fafc");
    lease["holder"] = json!("recover-terminal");
    let last = || successor.expires_ms;
    let writer = b.acquire(g.stage, from_value(lease).unwrap(), last).unwrap();
    assert!(a.publish_stage(&successor, op, id, &flipped, seq, last).is_err());
    assert!(a.open_gate(&successor, op, id, &stage, last).is_err());
    assert!(a.finish_publication(&successor, op, id, &gate, last).is_err());
    assert_eq!(a.publish_prepared(&writer, op, last), Ok(terminal.clone()));
    for r in [a, b] {
        assert_eq!(r.publish_stage(&writer, op, id, &flipped, seq, last), Ok(stage.clone()));
        assert_eq!(r.open_gate(&writer, op, id, &stage, last), Ok(gate.clone()));
        assert_eq!(r.finish_publication(&writer, op, id, &stage, last), Err(Error::AckMismatch));
        assert_eq!(r.finish_publication(&writer, op, id, &gate, last), Ok(terminal.clone()));
        assert_eq!(r.current_base(binding), Ok(published.clone()));
        assert_eq!(r.dispatch_roots(&writer, plan, last).unwrap().dirty, published.dirty);
    }
    let read = if matches!(name, "first" | "create-first" | "cleanup") {
        let pin = b.pin_resources(binding, &published, last).unwrap();
        assert_eq!(a.pinned_resource(binding, &pin, after.resource(), last).unwrap(), resource);
        let replay =
            b.plan_resources(binding, &pin, &[(after.resource(), Some(&resource))], last).unwrap();
        assert_eq!(replay.root.as_deref(), roots["resources"].as_str());
        assert!(replay.pages.is_empty() && replay.versions.is_empty());
        assert!(a.pinned_dirty(binding, &pin, None, 256, last).unwrap().is_empty());
        let page = b.pinned_resources(binding, &pin, None, 1, last).unwrap();
        assert_eq!(page.entries[0].0, after.resource());
        assert_eq!(page.entries[0].1, resource);
        assert_eq!(page.next, None);
        for limit in [0, 257] {
            assert_eq!(
                a.pinned_resources(binding, &pin, None, limit, last),
                Err(Error::InvalidLimit)
            );
        }
        Some(pin)
    } else {
        None
    };
    cleanup(a, b, binding, &writer, &terminal, name == "first", || {
        if name != "first" {
            return;
        }
        let snapshot = b.deployment_snapshot(binding, key).unwrap();
        let id = after.resource();
        let copy = after.instances()[0].evidence;
        let base = b.current_base(binding).unwrap();
        let basis = b.dispatch_basis(binding, &base, &[(id, copy), (id, copy)]).unwrap();
        assert_eq!(basis.generation(id), Some(after.generation()));
        basis
            .prior(id, copy, |proof| {
                assert_eq!(proof.resource, resource);
                assert_eq!(proof.evidence, evidence[0]);
                assert_eq!(proof.pages.len(), 3);
                assert_eq!(digest(&serde_json::from_slice(proof.head).unwrap()), base.head);
            })
            .unwrap();
        let other = gesta_iac::identity::EvidenceId::candidate().unwrap();
        assert!(matches!(
            b.dispatch_basis(binding, &base, &[(id, other)]),
            Err(Error::Dispatch(D::StaleOwner))
        ));
        assert_eq!(
            snapshot.declarations().rows().find(|r| r.resource() == id).unwrap().instance(),
            Some(after.instances()[0].id)
        );
        assert_eq!(
            snapshot.resource(id).unwrap().payload().unwrap()["id"].text().unwrap(),
            id.to_string()
        );
        let wrong = Key::generate().unwrap();
        let wrong = RecordKey::new(binding.stack(), binding.stage(), "test-1", &wrong).unwrap();
        assert!(matches!(
            b.deployment_snapshot(binding, &wrong),
            Err(Error::Dispatch(gesta_iac::dispatch::Error::Record(_)))
        ));
    });
    if let Some(pin) = read {
        assert!(matches!(
            a.plan_resources(binding, &pin, &[], || pin.expires_ms),
            Err(Error::Restart)
        ));
        let page = a.pinned_resources(binding, &pin, None, 256, || pin.expires_ms - 1).unwrap();
        assert_eq!(page.entries[0].1, resource);
        assert_eq!(
            b.pinned_resources(binding, &pin, None, 1, || pin.expires_ms),
            Err(Error::Restart)
        );
        assert_eq!(
            b.pinned_resource(binding, &pin, after.resource(), || pin.expires_ms - 1).unwrap(),
            resource
        );
        assert_eq!(
            a.pinned_resource(binding, &pin, after.resource(), || pin.expires_ms),
            Err(Error::Restart)
        );
    }
}

pub(super) fn deletion(
    a: &Registry,
    b: &Registry,
    g: &Grant,
    c: &gesta_iac::dispatch::Existing<'_>,
    action: &str,
) {
    use gesta_iac::dispatch::{DeletionProof, VerifyInventory};
    let now = || 3000;
    let op = c.plan.operation();
    let mut input = body("delete-prepare");
    let mut cp = input["checkpoint"].take();
    let mut manifest = input["manifest"].take();
    let reader = JournalReader {
        binding: c.binding,
        key: c.key,
        plan: c.plan,
        predecessor: 7,
        reservation: from_value(cp["capacity"].clone()).unwrap(),
    };
    let roots = a.dispatch_roots(g, c.plan, now).unwrap();
    cp["journal_root"] = json!(roots.journal_root);
    cp["resolution_root"] = json!(roots.resolution_root);
    cp["plan_root"] = json!(c.plan.root());
    let old: Value = serde_json::from_slice(c.prior.head).unwrap();
    manifest["predecessor_head"] = json!(digest(&old));
    cp["predecessor_head"] = manifest["predecessor_head"].clone();
    cp["evidence_root"] = old["roots"]["evidence"].clone();
    manifest["checkpoint"] = json!(digest(&cp));
    let page = |id: &Value| &OBJECTS[id.as_str().unwrap()];
    let delta = page(&manifest["delta_root"]);
    let before: Owner = from_value(delta["entries"][0]["value"]["before"].clone()).unwrap();
    let head = page(&manifest["candidate_head"]);
    let mut pages = c.prior.pages.to_vec();
    let delta_bytes = canonical(delta).unwrap();
    pages.push(&delta_bytes);
    let prepare = |r: &Registry, owner: &Owner, candidate: &Value, paths: &[&[u8]]| {
        let mut m = manifest.clone();
        m["candidate_head"] = json!(digest(candidate));
        r.prepare_deleted(
            g,
            &reader,
            c.prior.head,
            &canonical(&m).unwrap(),
            DeletionProof {
                before: std::slice::from_ref(owner),
                checkpoint: &canonical(&cp).unwrap(),
                head: &canonical(candidate).unwrap(),
                pages: paths,
            },
            now,
        )
    };
    a.stage_inventory(g, c.plan, &canonical(page(&manifest["inventory"])).unwrap(), now).unwrap();
    if action == "cleanup" {
        assert_eq!(prepare(a, &before, head, &pages), Err(D::Blocked.into()));
        check(a, b, g, "cleanup", c.binding, c.key, c.plan);
        return;
    }
    let mut wrong = to_value(&before).unwrap();
    wrong["owner_generation"] = json!(2);
    assert_eq!(prepare(a, &from_value(wrong).unwrap(), head, &pages), Err(D::StaleOwner.into()));
    assert_eq!(prepare(a, &before, head, c.prior.pages), Err(D::MissingObject.into()));
    for field in ["ownership", "resources", "evidence"] {
        let mut retained = head.clone();
        retained["roots"][field] = old["roots"][field].clone();
        assert_eq!(prepare(b, &before, &retained, &pages), Err(D::InventoryMismatch.into()));
    }
    let id = digest(&manifest);
    let mut cursor = ok("delete-prepare").clone();
    cursor["manifest"] = json!(id);
    assert_eq!(prepare(a, &before, head, &pages), Ok(cursor.clone()));
    assert_eq!(prepare(b, &before, head, &pages), Ok(cursor));
    let request =
        VerifyInventory { operation: op, manifest: id.clone(), expected_version: 0, limit: 2 };
    let mut verified = ok("delete-verify-0").clone();
    verified["manifest"] = json!(id);
    verified["checkpoint"] = manifest["checkpoint"].clone();
    assert_eq!(b.verify_inventory(g, &request, now), Ok(verified));
    let mut decision = ok("delete-decide").clone();
    decision["manifest"] = json!(id);
    assert_eq!(a.decide_publication(g, op, &id, now), Ok(decision));
    assert_eq!(b.current_base(c.binding), Err(Error::Fenced));
    let ack = b.install_publication(g, op, &id, now).unwrap();
    a.begin_ownership(g, op, &id, now).unwrap();
    let mut batch = P["delete-batch-0"]["input"]["message"].clone();
    batch["manifest"] = json!(id);
    batch["grant"] = json!(g);
    let message = canonical(&batch).unwrap();
    for r in [a, b] {
        assert!(r.stage_owners(g, op, &id, &message, now).unwrap().complete);
    }
    let flipped = a.publish_owners(g, op, &id, 1, now).unwrap();
    let stage =
        b.publish_stage(g, op, &id, &flipped, ack["gate_sequence"].as_u64().unwrap(), now).unwrap();
    let gate = a.open_gate(g, op, &id, &stage, now).unwrap();
    let receipt = b.finish_publication(g, op, &id, &gate, now).unwrap();
    let mut expected = P["delete-terminal"]["expect"]["ok"].clone();
    expected["manifest"] = json!(id);
    assert_eq!(receipt, expected);
    call(a, g, Step::BeginRelease).unwrap();
    let Receipt::Release(index) = call(b, g, Step::ReleaseIndex).unwrap() else { panic!() };
    let released = call(a, g, Step::FinishRelease(index)).unwrap();
    assert_eq!(call(b, g, Step::FinishRelease(index)), Ok(released));
    let base = b.current_base(c.binding).unwrap();
    assert_eq!(base.ownership_epoch, 2);
    let pin = a.pin_resources(c.binding, &base, now).unwrap();
    assert!(b.pinned_resources(c.binding, &pin, None, 256, now).unwrap().entries.is_empty());
    assert_eq!(b.completed_operation(g, op, now), Ok(Some(receipt)));
    assert_eq!(free(b, g), QUOTA);
}

pub(super) fn promote(a: &Registry, b: &Registry, g: &Grant, receipt: &Value) -> Grant {
    let now = || g.expires_ms - 1;
    let mut expected = g.clone();
    expected.operation = None;
    expected.mode = Mode::Active;
    assert_eq!(a.activate(&expected, now), Err(Error::Incomplete));
    assert_eq!(b.promote(g, &Value::Null, now), Err(Error::AckMismatch));
    let proposal = a.promote(g, receipt, now).unwrap();
    assert_eq!(proposal, expected);
    assert_eq!(b.promote(g, receipt, now), Ok(expected.clone()));
    assert_eq!(a.check_writer(&proposal, now), Err(Error::GrantMismatch));
    assert_eq!(call(a, g, Step::BeginRelease), Err(Error::RecoveryOnly));
    let mut changed = proposal.clone();
    changed.token += 1;
    assert!(b.activate(&changed, now).is_err());
    assert_eq!(b.activate(&proposal, now), Ok(expected.clone()));
    assert_eq!(a.activate(&proposal, now), Ok(expected));
    assert_eq!(b.check_writer(g, now), Err(Error::GrantMismatch));
    proposal
}

fn cleanup(
    a: &Registry,
    b: &Registry,
    binding: &StageBinding,
    g: &Grant,
    receipt: &Value,
    takeover: bool,
    after_release: impl FnOnce(),
) {
    let op = g.operation.unwrap();
    let base = a.current_base(binding).unwrap();
    assert_eq!(b.completed_operation(g, op, || g.expires_ms - 1), Ok(Some(receipt.clone())));
    let mut active = promote(a, b, g, receipt);
    call(a, &active, Step::BeginRelease).unwrap();
    let Receipt::Release(ack) = call(b, &active, Step::ReleaseIndex).unwrap() else { panic!() };
    assert_eq!(free(a, &active), Quota { opening: 0, stage: 0, index: QUOTA.index });
    if takeover {
        let mut lease = body("takeover");
        lease["nonce"] = json!("0000000000000000000000000000fafd");
        let next = a.acquire(g.stage, from_value(lease).unwrap(), || active.expires_ms).unwrap();
        assert_eq!(b.activate(&active, || active.expires_ms), Err(Error::StaleWriter));
        assert_eq!(next.operation, Some(op));
        active = promote(b, a, &next, receipt);
    }
    let mut bad = ack;
    bad.phase = gesta_iac::capacity::Phase::Released;
    assert_eq!(call(b, &active, Step::FinishRelease(bad)), Err(C::AckMismatch.into()));
    let closed = call(a, &active, Step::FinishRelease(ack)).unwrap();
    after_release();
    let now = || active.expires_ms - 1;
    assert_eq!(free(b, &active), QUOTA);
    assert_eq!(b.current_base(binding), Ok(base.clone()));
    assert_eq!(call(b, &active, Step::FinishRelease(ack)), Ok(closed.clone()));
    assert_eq!(call(a, &active, Step::ChargeIndex), Err(C::Released.into()));
    assert_eq!(a.completed_operation(&active, op, now), Ok(Some(receipt.clone())));
    assert_eq!(b.completed_obligations_root(&active, op, now), Ok(None));
    assert_eq!(
        a.obligations(&active, op, None, None, 1, now).unwrap(),
        json!({"entries":[],"next":null})
    );
    let mut fresh = open();
    fresh.predecessor = base.head.clone();
    assert_eq!(
        a.open_operation(&active, fresh.clone(), base.clone(), now),
        Err(C::Released.into())
    );
    fresh.operation = from_value(json!("0000000000000000000000000000fafe")).unwrap();
    assert_eq!(
        a.open_operation(&active, fresh.clone(), base.clone(), now),
        Err(Error::IdCollision)
    );
    fresh.requested_capacity = from_value(json!("0000000000000000000000000000faff")).unwrap();
    let mut stale = base.clone();
    stale.dirty.generation += 1;
    assert_eq!(a.open_operation(&active, fresh.clone(), stale, now), Err(C::StalePlan.into()));
    b.open_operation(&active, fresh, base.clone(), now).unwrap();
    assert_eq!(call(a, &active, Step::FinishRelease(ack)), Ok(closed));
    assert_eq!(free(a, &active), Quota { opening: 0, ..QUOTA });
    assert_eq!(a.completed_operation(&active, op, now), Ok(Some(receipt.clone())));
    assert_eq!(a.current_base(binding), Ok(base));
}
