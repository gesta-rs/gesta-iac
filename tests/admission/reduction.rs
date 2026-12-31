use super::*;
use gesta_iac::{
    dispatch::{InstanceRelease, ReleaseState},
    record::{Map, Value as Field},
};

fn proposal(approval: &Record, diff: Diff) -> Map {
    let mut fields = approval.payload().unwrap().clone();
    fields.insert("instance".into(), fields["prior_instance"].clone());
    fields.insert("order".into(), Field::Null);
    fields.insert("destroys".into(), Field::Array(vec![]));
    if diff == Diff::Noop {
        fields.insert("action".into(), Field::Text("noop".into()));
        fields.insert("proposal".into(), Field::Null);
    } else {
        fields.insert("action".into(), Field::Text("update".into()));
        let mut update = fields["proposal"].map().unwrap().clone();
        for key in ["instance", "lookup"] {
            update.insert(key.into(), fields["prior"].map().unwrap()[key].clone());
        }
        fields.insert("proposal".into(), Field::Map(update));
    }
    fields
}

#[derive(Clone, Copy)]
pub(super) enum Writer {
    Active,
    LostUpdate,
    BeforeRelease,
    AfterRelease,
}

pub(super) fn check(
    a: &Registry,
    b: &Registry,
    g: &Grant,
    c: &Existing<'_>,
    diff: Diff,
    writer: Writer,
) {
    let name = if diff == Diff::Update { "reduce-update" } else { "reduce-noop" };
    let now = || 3000;
    let plan = c.plan;
    let approval = plan.open_intent(c.binding, c.key, c.dispatch, c.intent).unwrap();
    let proposed = proposal(&approval, diff);
    let other = proposal(&approval, if diff == Diff::Update { Diff::Noop } else { Diff::Update });
    let account = Account {
        approval,
        version: OBJECTS[plan.root().unwrap()]["entries"][0]["value"]["intent"]["version"]
            .as_str()
            .unwrap(),
        physical: proposed["preflight"].map().unwrap()["physical_id"].text().unwrap().into(),
        diff,
        lose_reply: matches!(writer, Writer::LostUpdate),
        observed: Cell::new(false),
        absent: Cell::new(false),
        sent: Cell::new(false),
        recovered: Cell::new(false),
    };
    assert_eq!(a.resolve_dispatch(g, c, &account, &other, None, now), Err(D::PlanCeiling.into()));
    assert_eq!(
        a.resolve_dispatch(g, c, &account, &proposed, Some(&"0".repeat(64)), now),
        Err(D::StaleJournal.into())
    );
    let pending = a.resolve_dispatch(g, c, &account, &proposed, None, now).unwrap();
    let expected = ok(&format!("{name}-resolve"));
    assert_eq!(to_value(&pending).unwrap(), expected["release"]);
    assert_eq!(b.resolve_dispatch(g, c, &account, &proposed, None, now), Ok(pending.clone()));
    assert_eq!(
        a.resolve_dispatch(g, c, &account, &other, None, now),
        Err(D::DispatchConflict.into())
    );
    assert_eq!(b.reserve_replacement(g, c, None, now), Err(D::DispatchConflict.into()));
    let roots = b.dispatch_roots(g, plan, now).unwrap();
    assert_eq!(to_value(&roots.resolution_root).unwrap(), expected["root"]);
    assert_eq!(roots.journal_root, None);
    let generation = roots.dirty.generation;
    assert_eq!(generation, if account.lose_reply { 2 } else { 0 });
    let root = roots.resolution_root.as_deref();
    assert_eq!(a.resolutions(g, plan, None, None, 16, now), Err(D::StaleCursor.into()));
    assert_eq!(
        a.resolutions(g, plan, root, None, 16, now).unwrap(),
        *ok(&format!("{name}-read-resolution"))
    );
    let receipt: InstanceRelease =
        from_value(P[&format!("{name}-unused")]["expect"]["ok"]["receipt"].clone()).unwrap();
    assert_eq!(a.confirm_instance_release(g, plan, &receipt, now), Err(Error::Incomplete));
    let mark = body("create-first-mark");
    let dirty = |r: &Registry, writer: &Grant, time| {
        r.mark_dirty(
            writer,
            plan,
            generation,
            &[row().resource()],
            mark["root"].as_str().unwrap(),
            || time,
        )
    };
    assert_eq!(dirty(a, g, now()), Err(D::Blocked.into()));
    if matches!(writer, Writer::Active | Writer::LostUpdate) {
        let answer = b.release_instance(g, plan, &pending, now).unwrap();
        assert_eq!(dirty(a, g, now()), Err(D::Blocked.into()));
        a.confirm_instance_release(g, plan, &answer, now).unwrap();
        match diff {
            Diff::Update => {
                assert_eq!(dirty(b, g, now()).unwrap().generation, generation + 1);
                update(a, b, g, c, &account, &proposed);
                return;
            }
            Diff::Noop => {
                assert_eq!(dirty(b, g, now()), Err(D::Blocked.into()));
                prepare::check(a, b, g, "reduce-noop", c.binding, c.key, plan);
            }
            _ => unreachable!(),
        }
        assert!(!account.sent.get());
        return;
    }
    let lost = matches!(writer, Writer::AfterRelease);
    if lost {
        assert_eq!(b.release_instance(g, plan, &pending, now), Ok(receipt.clone()));
    }
    let later = || g.expires_ms;
    let next = b.acquire(g.stage, from_value(body("takeover")).unwrap(), later).unwrap();
    assert_eq!(next.mode, Mode::RecoveryOnly);
    assert!(a.release_instance(g, plan, &pending, later).is_err());
    let recovered = a.recover_plan(&next, later).unwrap();
    let page = b.resolutions(&next, &recovered, root, None, 1, later).unwrap();
    assert_eq!(page["releases"][0], to_value(if lost { &receipt } else { &pending }).unwrap());
    assert_eq!(a.release_instance(&next, &recovered, &pending, later), Ok(receipt.clone()));
    let mut wrong = receipt.clone();
    wrong.operation = from_value(serde_json::json!("f".repeat(32))).unwrap();
    assert_eq!(b.confirm_instance_release(&next, plan, &wrong, later), Err(Error::AckMismatch));
    assert_eq!(dirty(b, &next, later()), Err(D::Blocked.into()));
    let mut confirmed = receipt.clone();
    confirmed.state = ReleaseState::Confirmed;
    for r in [a, b] {
        assert_eq!(r.confirm_instance_release(&next, plan, &receipt, later), Ok(confirmed.clone()));
        assert_eq!(r.release_instance(&next, plan, &pending, later), Ok(receipt.clone()));
        assert_eq!(
            r.resolutions(&next, plan, root, None, 1, later).unwrap()["releases"][0],
            P[&format!("{name}-confirm")]["expect"]["ok"]
        );
    }
    assert_eq!(
        dirty(b, &next, later()),
        Err(if diff == Diff::Update { Error::RecoveryOnly } else { D::Blocked.into() })
    );
    if diff == Diff::Noop {
        prepare::check(a, b, &next, "reduce-noop", c.binding, c.key, &recovered);
    }
    assert!(!account.sent.get());
}

fn update(
    a: &Registry,
    b: &Registry,
    g: &Grant,
    c: &Existing<'_>,
    account: &Account,
    proposed: &Map,
) {
    let now = || 3000;
    let frame = |name| decode(body(name)["record"].as_str().unwrap()).unwrap();
    let generation = a.dispatch_roots(g, c.plan, now).unwrap().dirty.generation;
    assert_eq!(
        a.record_existing(g, c, &frame("record-create-first"), generation, now),
        Err(D::IntentMismatch.into())
    );
    let bytes = frame("reduce-update-pending");
    let entry = a.record_existing(g, c, &bytes, generation, now).unwrap();
    assert_eq!(entry.version, ok("reduce-update-pending")["version"]);
    assert_eq!(b.record_existing(g, c, &bytes, generation, now), Ok(entry.clone()));
    let roots = b.dispatch_roots(g, c.plan, now).unwrap();
    assert_eq!(roots.resolution_root.as_deref(), ok("reduce-update-resolve")["root"].as_str());
    let page = b.resolutions(g, c.plan, roots.resolution_root.as_deref(), None, 1, now).unwrap();
    assert!(page["next"].is_null());
    assert_eq!(page["entries"], ok("reduce-update-read-resolution")["entries"]);
    assert_eq!(page["releases"][0]["state"], "confirmed");
    let run = |r: &Registry, p| r.execute_existing(g, c, account, p, generation, now).block_on();
    assert_eq!(run(a, account.approval.payload().unwrap()), Err(D::PlanCeiling.into()));
    assert!(!account.sent.get());
    let result = run(b, proposed);
    assert!(account.sent.get());
    assert!(!account.absent.get());
    let next;
    let g = if account.lose_reply {
        assert_eq!(result, Ok(Outcome::Unknown));
        next = b.acquire(g.stage, from_value(body("takeover")).unwrap(), || g.expires_ms).unwrap();
        let later = || g.expires_ms;
        let plan = a.recover_plan(&next, later).unwrap();
        let input = b.recover_existing_input(&next, &plan, c.dispatch, later).unwrap();
        assert_eq!(input.intent, c.intent);
        let restored =
            Existing { plan: &plan, intent: &input.intent, prior: PriorProof { ..c.prior }, ..*c };
        assert_eq!(
            a.recover_existing(&next, &restored, account, later).block_on(),
            Ok(Outcome::Observed)
        );
        assert!(account.recovered.get());
        &next
    } else {
        assert_eq!(result, Ok(Outcome::Observed));
        g
    };
    assert!(run(a, proposed).is_err());
    let end = b.read_dispatch(g, c.plan, c.dispatch, || g.expires_ms - 1).unwrap();
    let index = JournalIndex::new(
        g.stage,
        c.plan.operation(),
        entry.resource,
        c.dispatch,
        entry.predecessor,
    );
    let slot = Slot::new("journal", entry.resource, Some(&index)).unwrap();
    let actual = c.key.open(&end.frame, &slot).unwrap();
    let expected = c.key.open(&frame("reduce-update-observed"), &slot).unwrap();
    assert!(actual.payload().unwrap() == expected.payload().unwrap());
    prepare::check(a, b, g, "reduce-update", c.binding, c.key, c.plan);
}

#[test]
fn lost_reduced_update_recovers_the_prior_instance() {
    replacement("create-first", false, false, Some((Diff::Update, Writer::LostUpdate)));
}

#[test]
fn reductions_recover_before_and_after_unused_instance_release() {
    for diff in [Diff::Update, Diff::Noop] {
        for writer in [Writer::Active, Writer::BeforeRelease, Writer::AfterRelease] {
            replacement("create-first", false, false, Some((diff, writer)));
        }
    }
}
