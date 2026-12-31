use super::*;
use gesta_iac::dispatch::ObligationUpdate;
use serde_json::json;
#[path = "partial.rs"]
mod partial;

fn update(name: &str) -> ObligationUpdate {
    let mut v = body(name);
    v.as_object_mut().unwrap().remove("grant");
    from_value(v).unwrap()
}

#[test]
fn only_observed_work_leaves_the_outstanding_set() {
    partial_trace(false);
}

#[test]
fn partial_publication_clears_only_the_extended_dirty_generation() {
    partial_trace(true);
}

fn partial_trace(advanced: bool) {
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        charge(a, b, &g, "reserve-capacity");
        let plan = plan(&g, "partial-freeze");
        call(a, &g, Step::Freeze(&plan)).unwrap();
        let Receipt::Admitted(ack) = call(b, &g, Step::Admit).unwrap() else { panic!() };
        call(a, &g, Step::ConfirmBounds(&ack)).unwrap();
        let now = || 3000;
        let steps = OBJECTS[plan.root().unwrap()]["entries"].as_array().unwrap();
        for (i, step) in steps.iter().enumerate() {
            let mut declaration = to_value(row()).unwrap();
            declaration["key"]["name"] = json!(format!("queue-{i}"));
            declaration["resource"] = step["value"]["resource"].clone();
            declaration["instance"] = step["value"]["instance"].clone();
            let r: Row = from_value(declaration).unwrap();
            a.reserve_declaration(&g, r.clone(), now).unwrap();
            b.reserve_owner(&g, &r, &plan, now).unwrap();
        }
        let mark = body("partial-mark");
        let members: Vec<_> = from_value(mark["members"].clone()).unwrap();
        if advanced {
            let first = &members[..1];
            a.mark_dirty(
                &g,
                &plan,
                0,
                first,
                &gesta_iac::dispatch::dirty_root(first.iter().copied()).unwrap().unwrap(),
                now,
            )
            .unwrap();
        }
        a.mark_dirty(&g, &plan, u64::from(advanced), &members, mark["root"].as_str().unwrap(), now)
            .unwrap();
        let secret = Key::parse("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8").unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let versions: Value =
            serde_json::from_str(include_str!("../fixtures/m32-1/v9/versions.json")).unwrap();
        let predecessor = canonical(&OBJECTS[&base().head]).unwrap();
        let write = |writer: &Grant, i: usize, name: &str, time| {
            let step = &steps[i];
            let intent = decode(
                versions[step["value"]["intent"]["version"].as_str().unwrap()].as_str().unwrap(),
            )
            .unwrap();
            let dispatch = from_value(step["key"].clone()).unwrap();
            let c = Create {
                binding: &binding,
                plan: &plan,
                key: &key,
                dispatch,
                predecessor: &predecessor,
                intent: &intent,
            };
            let v = body(name);
            let frame = decode(v["record"].as_str().unwrap()).unwrap();
            let request = JournalWrite {
                frame: &frame,
                expected: v["expected"].as_str(),
                dirty_generation: v["dirty_generation"].as_u64(),
            };
            let entry = a.record_create(writer, &c, request, || time).unwrap();
            assert_eq!(entry.version, ok(name)["version"]);
            if entry.outcome == "pending" {
                let approval = plan.open_intent(&binding, &key, dispatch, &intent).unwrap();
                b.admit_create(
                    writer,
                    &c,
                    approval.payload().unwrap(),
                    &entry.version,
                    v["dirty_generation"].as_u64().unwrap(),
                    || time,
                )
                .unwrap();
            }
        };
        for i in 0..3 {
            let suffix = if advanced { "-generation-2" } else { "" };
            write(&g, i, &format!("record-multi-start-{i}{suffix}"), now());
            write(&g, i, &format!("record-multi-end-{i}"), now());
        }
        let later = || g.expires_ms;
        let stack = gesta_iac::Stack::new(binding.address().clone());
        let preview = a.bind_references(g.store, &stack).unwrap();
        let session = b
            .acquire_session(&preview, &stack, from_value(body("takeover")).unwrap(), later)
            .unwrap();
        assert_eq!(session.binding(), &binding);
        assert_eq!(session.grant().mode, Mode::RecoveryOnly);
        let next = session.grant().clone();
        let recovered = b.recover_plan(&next, later).unwrap();
        let initial = update("recovery-obligations");
        let before = a.dispatch_roots(&next, &recovered, later).unwrap();
        assert_eq!(before.journal_root, initial.expected_journal);
        assert_eq!(json!(before.resolution_root), ok("recover-pre-obligations")["resolution_root"]);
        assert!(a.record_obligations(&g, &plan, &initial, later).is_err());
        for i in 0..3 {
            let mut bad = update("recovery-obligations");
            bad.entries.remove(i);
            assert_eq!(
                a.record_obligations(&next, &recovered, &bad, later),
                Err(D::InvalidObligations.into())
            );
        }
        let mut bad = update("recovery-obligations");
        bad.entries.swap(0, 1);
        assert_eq!(
            b.record_obligations(&next, &plan, &bad, later),
            Err(D::InvalidObligations.into())
        );
        assert_eq!(a.dispatch_roots(&next, &plan, later).unwrap(), before);
        let root = b.record_obligations(&next, &recovered, &initial, later).unwrap();
        assert_eq!(json!(root), ok("recovery-obligations")["root"]);
        assert_eq!(
            a.record_obligations(&next, &plan, &initial, later),
            Err(D::StaleObligations.into())
        );
        let page = |name: &str| {
            let req = body(name);
            a.obligations(
                &next,
                plan.operation(),
                req["root"].as_str(),
                from_value(req["after"].clone()).unwrap(),
                2,
                later,
            )
        };
        for name in ["recover-obligations-0", "recover-obligations-1"] {
            assert_eq!(page(name).unwrap(), *ok(name));
        }
        let resolution = body("partial-checkpoint")["checkpoint"]["resolution_root"]
            .as_str()
            .unwrap()
            .to_owned();
        let resolved = b.resolutions(&next, &plan, Some(&resolution), None, 4, later).unwrap();
        assert_eq!(resolved["entries"], OBJECTS[&resolution]["entries"]);
        let name = if advanced { "advanced-partial" } else { "partial" };
        let input = body(&format!("{name}-prepare"));
        let reader = gesta_iac::dispatch::JournalReader {
            plan: &recovered,
            binding: &binding,
            key: &key,
            predecessor: 0,
            reservation: from_value(input["checkpoint"]["capacity"].clone()).unwrap(),
        };
        let premature = || {
            a.prepare_observed(
                &next,
                &reader,
                &predecessor,
                &canonical(&input["manifest"]).unwrap(),
                &[],
                later,
            )
        };
        assert_eq!(premature(), Err(D::Blocked.into()));
        write(&next, 1, "record-multi-resolved", later());
        assert_eq!(premature(), Err(D::Blocked.into()));
        assert_eq!(page("recover-obligations-0").unwrap(), *ok("recover-obligations-0"));
        for name in ["stale-phase", "stale-expected_root", "stale-expected_journal"] {
            assert_eq!(
                a.record_obligations(&next, &plan, &update(name), later),
                Err(D::StaleObligations.into())
            );
        }
        let settled =
            a.record_obligations(&next, &plan, &update("settle-obligations"), later).unwrap();
        assert_eq!(json!(settled), ok("settle-obligations")["root"]);
        assert_eq!(page("recover-obligations-1"), Err(D::StaleCursor.into()));
        let roots = b.dispatch_roots(&next, &plan, later).unwrap();
        assert_eq!(roots.obligations_root, settled);
        assert_eq!(roots.resolution_root, Some(resolution));
        assert_eq!(
            json!(roots.journal_root),
            body("partial-checkpoint")["checkpoint"]["journal_root"]
        );
        assert_eq!(
            b.obligations(&next, plan.operation(), settled.as_deref(), None, 256, later).unwrap(),
            json!({"entries":body("settle-obligations")["entries"],"next":null})
        );
        partial::publish(a, b, &next, &reader, name, &versions);
    });
}
