#[path = "admission/existing.rs"]
mod existing;
#[path = "admission/obligations.rs"]
mod obligations;
#[path = "admission/prepare.rs"]
mod prepare;
#[path = "admission/program.rs"]
mod program;
#[path = "admission/provider.rs"]
mod provider;
#[path = "admission/replacement.rs"]
mod replacement;
mod support;
use gesta_iac::{
    capacity::{
        Admission, Base, Bounds, Costs, Dirty, Error as C, FrozenPlan, Open, Quota, Receipt,
        Reservation, Step,
    },
    record::transport::canonical,
    registry::{Error, Grant, Lease, Mode, Registry},
    reservation::Row,
};
use serde_json::{Value, from_value, to_value};
use std::{collections::BTreeMap, sync::LazyLock};
use support::TempDir;

const QUOTA: Quota = Quota { opening: 4096, stage: 655360, index: 65536 };
// Corpus estimator only. The store supplies the cost model, never the lease holder.
const COSTS: Costs = Costs {
    stage_overhead: 131072,
    cache_per_resource: 2048,
    cache_slots: 32,
    shadow_per_resource: 6144,
    receipts_per_resource: 2048,
    frontier: 8192,
    overhead: 16384,
};
type Cases = BTreeMap<String, Value>;
fn cases(rows: &str) -> Cases {
    rows.lines()
        .map(|s| {
            let r: Value = serde_json::from_str(s).unwrap();
            (r["case"].as_str().unwrap().to_owned(), r)
        })
        .collect()
}
static W: LazyLock<Cases> = LazyLock::new(|| cases(include_str!("fixtures/m32-1/v9/wire.jsonl")));
static P: LazyLock<Cases> =
    LazyLock::new(|| cases(include_str!("fixtures/m32-1/v9/participants.jsonl")));
static R: LazyLock<Cases> =
    LazyLock::new(|| cases(include_str!("fixtures/m32-1/v9/registry.jsonl")));
static OBJECTS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("fixtures/m32-1/v9/objects.json")).unwrap());
fn body(name: &str) -> Value {
    W[name]["input"]["request"]["body"].clone()
}
fn ok(name: &str) -> &'static Value {
    &W[name]["expect"]["ok"]["body"]
}
fn registration(name: &str) -> Value {
    R[name]["input"]["request"].clone()
}
fn setup(r: &Registry, quota: Quota, two: bool) -> Grant {
    let store = r.initialize(from_value(registration("bootstrap-fresh")).unwrap()).unwrap().store;
    let mut create = body("create-project");
    create["request"] = W["create-project"]["input"]["request"]["headers"]["gesta-request"].clone();
    r.create_project(from_value(create).unwrap()).unwrap();
    let stage = r.register(from_value(registration("register-first")).unwrap()).unwrap().stage();
    let mut lease: Lease = from_value(body("initial-lease")).unwrap();
    if two {
        lease.membership_generation =
            r.register(from_value(registration("second-stage")).unwrap()).unwrap().registered_at();
    }
    r.configure_capacity(store, quota, COSTS).unwrap();
    r.acquire(stage, lease, || 1000).unwrap()
}
fn both(quota: Quota, test: impl Fn(&Registry, &Registry, Grant)) {
    both_roots(quota, |a, b, g, _| test(a, b, g));
}
fn both_roots(quota: Quota, test: impl Fn(&Registry, &Registry, Grant, Option<&std::path::Path>)) {
    let m = Registry::memory();
    test(&m, &m, setup(&m, quota, false), None);
    let dir = TempDir::new(&format!("capacity-{:?}", std::thread::current().id()));
    let a = Registry::local(&*dir);
    let b = Registry::local(&*dir);
    test(&a, &b, setup(&a, quota, false), Some(&dir));
}
fn open() -> Open {
    let mut value = body("first-open");
    value.as_object_mut().unwrap().remove("grant");
    from_value(value).unwrap()
}
fn base() -> Base {
    Base {
        head: open().predecessor,
        gate_sequence: 0,
        ownership_epoch: 0,
        dirty: Dirty { generation: 0, root: None },
    }
}
#[test]
fn registration_publishes_an_empty_head_before_the_first_lease() {
    let check = |a: &Registry, b: &Registry| {
        let store =
            a.initialize(from_value(registration("bootstrap-fresh")).unwrap()).unwrap().store;
        let mut create = body("create-project");
        create["request"] =
            W["create-project"]["input"]["request"]["headers"]["gesta-request"].clone();
        a.create_project(from_value(create).unwrap()).unwrap();
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        assert_eq!(b.current_base(&binding).unwrap(), base());
        let empty = b.dispatch_basis(&binding, &base(), &[]).unwrap();
        assert_eq!(prepare::digest(&serde_json::from_slice(empty.head()).unwrap()), base().head);
        let mut stale = base();
        stale.gate_sequence += 1;
        assert!(matches!(
            b.dispatch_basis(&binding, &stale, &[]),
            Err(Error::Capacity(C::StalePlan))
        ));
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), binding.stage(), "preview", &secret).unwrap();
        let stack = gesta_iac::Stack::new(binding.address().clone());
        let providers = gesta_iac::Providers::new();
        let snapshot = b.deployment_snapshot(&binding, &key).unwrap();
        a.configure_capacity(store, QUOTA, COSTS).unwrap();
        let pin = a.pin_resources(&binding, &base(), || 1000).unwrap();
        let read = |p: &gesta_iac::registry::ReadPin| {
            gesta_iac::registered::Snapshot::from_pinned(
                &binding,
                snapshot.pin().membership_generation,
                p,
                &serde_json::from_slice(empty.head()).unwrap(),
                [],
                &key,
                |_| Err(gesta_iac::dispatch::Error::MissingObject),
            )
        };
        assert_eq!(read(&pin).unwrap().pin(), snapshot.pin());
        for path in ["/dirty", ""] {
            let mut malformed = to_value(&pin).unwrap();
            let field = if path.is_empty() { "availability" } else { "root" };
            malformed.pointer_mut(path).unwrap().as_object_mut().unwrap().remove(field);
            assert!(from_value::<gesta_iac::registry::ReadPin>(malformed).is_err());
        }
        let mut changed = pin.clone();
        changed.revision += 1;
        assert!(read(&changed).is_err());
        changed = pin.clone();
        changed.dirty.root = Some("a".repeat(64));
        assert!(read(&changed).is_err());
        b.unpin_resources(&binding, pin.id, || 1001).unwrap();
        let (preview, rows) = snapshot.plan(&stack, &providers, BTreeMap::new()).unwrap();
        assert!(preview.steps().is_empty());
        assert_eq!(rows.rows().count(), 0);
        assert_eq!(preview.pin().membership_generation, binding.registered_at());
        let mut lease: Lease = from_value(body("initial-lease")).unwrap();
        lease.membership_generation -= 1;
        assert_eq!(b.acquire(binding.stage(), lease.clone(), || 1000), Err(Error::StaleMembership));
        assert_eq!(a.resolve(store, binding.address()).unwrap().as_ref(), Some(&binding));
        let pin = b.pin_resources(&binding, &base(), || 1100).unwrap();
        assert_eq!(pin.revision, 0);
        lease.membership_generation += 1;
        let grant = a.acquire(binding.stage(), lease, || 1200).unwrap();
        assert_eq!(grant.token, 1);
        a.open_operation(&grant, open(), base(), || 1300).unwrap();
        let page = b.pinned_resources(&binding, &pin, None, 256, || 1400).unwrap();
        assert!(matches!(b.deployment_snapshot(&binding, &key), Err(Error::Recovery)));
        assert!(matches!(b.dispatch_basis(&binding, &base(), &[]), Err(Error::Recovery)));
        assert!(page.entries.is_empty() && page.next.is_none());
        assert_eq!(b.current_base(&binding).unwrap(), base());
    };
    let memory = Registry::memory();
    check(&memory, &memory);
    let root = TempDir::new("revision-zero");
    check(&Registry::local(&*root), &Registry::local(&*root));
}

fn reserve(name: &str) -> Step<'static> {
    let mut req = body(name);
    Step::Begin {
        request: from_value(W[name]["input"]["request"]["headers"]["gesta-request"].clone())
            .unwrap(),
        bounds: from_value(req["bounds"].take()).unwrap(),
        reservation: from_value(req["reservation"].take()).unwrap(),
    }
}
fn call(r: &Registry, g: &Grant, step: Step<'_>) -> Result<Receipt, Error> {
    let o = open();
    r.capacity_step(g, o.operation, o.requested_capacity, step, || g.expires_ms - 1)
}
fn free(r: &Registry, g: &Grant) -> Quota {
    r.available_capacity(g.store, g.stage).unwrap()
}
fn plan(g: &Grant, name: &str) -> FrozenPlan {
    let b = body(name);
    let Some(root) = b["plan_root"].as_str() else {
        return FrozenPlan::empty(g.stage, open().operation);
    };
    let bytes = canonical(&OBJECTS[root]).unwrap();
    FrozenPlan::verify(g.stage, open().operation, root, |h| (h == root).then_some(bytes.as_slice()))
        .unwrap()
}
fn charge(a: &Registry, b: &Registry, g: &Grant, quote: &str) {
    assert_eq!(a.open_operation(g, open(), base(), || 2000).unwrap(), *ok("first-open"));
    let first = call(a, g, reserve(quote)).unwrap();
    assert_eq!(to_value(&first).unwrap(), *ok("stage-charge"));
    assert_eq!(free(b, g), Quota { opening: 0, stage: 0, index: 65536 });
    assert_eq!(call(b, g, Step::Confirm(None)), Err(C::MissingCharge.into()));
    let both = call(b, g, Step::ChargeIndex).unwrap();
    assert_eq!(to_value(&both).unwrap(), P["index-charge"]["expect"]["ok"]);
    assert_eq!(call(a, g, Step::ChargeIndex).unwrap(), both);
    let Receipt::Charge(ack) = both else { panic!() };
    let wrong = from_value(P["confirm-wrong-capacity"]["input"]["message"]["ack"].clone()).unwrap();
    assert_eq!(call(a, g, Step::Confirm(Some(wrong))), Err(C::ReservationMismatch.into()));
    let ready = call(a, g, Step::Confirm(Some(ack))).unwrap();
    assert_eq!(to_value(&ready).unwrap(), P["stage-confirm"]["expect"]["ok"]);
    assert_eq!(call(b, g, Step::Confirm(Some(ack))).unwrap(), ready);
    assert_eq!(call(b, g, reserve(quote)).unwrap(), first);
    assert_eq!(free(a, g), Quota { opening: 0, stage: 0, index: 0 });
}
fn unwind(a: &Registry, b: &Registry, g: &Grant) {
    assert_eq!(to_value(call(a, g, Step::BeginRelease).unwrap()).unwrap(), *ok("begin-release"));
    let release = call(b, g, Step::ReleaseIndex).unwrap();
    assert_eq!(release, call(a, g, Step::ReleaseIndex).unwrap());
    assert_eq!(to_value(&release).unwrap(), P["release-index"]["expect"]["ok"]);
    assert_eq!(free(b, g).index, QUOTA.index);
    assert_eq!(call(a, g, Step::ChargeIndex), Err(C::Released.into()));
    let Receipt::Release(ack) = release else { panic!() };
    let result = call(b, g, Step::FinishRelease(ack)).unwrap();
    assert_eq!(to_value(&result).unwrap(), P["finish-release"]["expect"]["ok"]);
    assert_eq!(call(a, g, Step::FinishRelease(ack)).unwrap(), result);
    assert_eq!(free(a, g), Quota { opening: 0, ..QUOTA });
    assert_eq!(call(b, g, Step::Admit), Err(C::Released.into()));
}
fn row() -> Row {
    from_value(ok("reserve-owner")["declaration"].clone()).unwrap()
}
fn admission() -> Admission {
    from_value(P["bounds-first"]["expect"]["ok"].clone()).unwrap()
}

use gesta_iac::{
    dispatch::{Create, Error as D, JournalWrite},
    record::{RecordKey, transport::decode},
    seal::Key,
};

fn compare_pending(c: &Create<'_>, expected: &[u8]) {
    use gesta_iac::record::{JournalIndex, Slot};
    let Step::Begin { reservation, .. } = reserve("reserve-capacity") else { panic!() };
    let revision =
        serde_json::from_slice::<Value>(c.predecessor).unwrap()["revision"].as_u64().unwrap();
    let generated =
        c.plan.pending(c.binding, c.key, c.dispatch, c.intent, revision, reservation).unwrap();
    let id = row().resource();
    let index = JournalIndex::new(c.plan.stage(), c.plan.operation(), id, c.dispatch, revision);
    let slot = Slot::new("journal", id, Some(&index)).unwrap();
    let actual = c.key.open(&generated, &slot).unwrap();
    let reference = c.key.open(expected, &slot).unwrap();
    let payload = actual.payload().unwrap();
    let expected_payload = reference.payload().unwrap();
    assert_eq!(payload.len(), expected_payload.len());
    for (name, value) in expected_payload {
        assert!(payload.get(name) == Some(value), "mismatch in {name}");
    }
    assert!(c.plan.pending(c.binding, c.key, c.dispatch, expected, revision, reservation).is_err());
}
fn compare_existing(c: &gesta_iac::dispatch::Existing<'_>, expected: &[u8]) {
    compare_pending(
        &Create {
            binding: c.binding,
            plan: c.plan,
            key: c.key,
            dispatch: c.dispatch,
            predecessor: c.prior.head,
            intent: c.intent,
        },
        expected,
    );
}

fn initial_create(test: impl Fn(&Registry, &Registry, Grant, Create<'_>)) {
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        charge(a, b, &g, "reserve-capacity");
        let plan = plan(&g, "first-freeze");
        call(a, &g, Step::Freeze(&plan)).unwrap();
        call(b, &g, Step::Admit).unwrap();
        call(a, &g, Step::ConfirmBounds(&admission())).unwrap();
        let r = row();
        b.reserve_declaration(&g, r.clone(), || 3000).unwrap();
        a.reserve_owner(&g, &r, &plan, || 3000).unwrap();
        let fixture: Value =
            serde_json::from_str(include_str!("fixtures/m32-1/v9/versions.json")).unwrap();
        let intent_id = OBJECTS[plan.root().unwrap()]["entries"][0]["value"]["intent"]["version"]
            .as_str()
            .unwrap();
        let intent = decode(fixture[intent_id].as_str().unwrap()).unwrap();
        let key = Key::parse("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8").unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &key).unwrap();
        let c = Create {
            binding: &binding,
            plan: &plan,
            key: &key,
            dispatch: from_value(body("record-create")["dispatch"].clone()).unwrap(),
            predecessor: &canonical(&OBJECTS[&base().head]).unwrap(),
            intent: &intent,
        };
        test(a, b, g, c);
    });
}

#[test]
fn sealed_approvals_preserve_call_order_across_sorted_pages() {
    use gesta_iac::{
        dispatch::Approvals,
        identity::DispatchId,
        record::{Map, Record, Value as Field},
    };
    initial_create(|_, _, _, c| {
        let record = c.plan.open_intent(c.binding, c.key, c.dispatch, c.intent).unwrap();
        let make = |n: usize, dependency: Option<usize>| {
            let mut p = record.payload().unwrap().clone();
            p.insert("dispatch".into(), Field::Text(format!("{n:032x}")));
            p.insert("resource".into(), Field::Text(format!("{:032x}", n + 1024)));
            p.insert(
                "dependencies".into(),
                Field::Array(
                    dependency.map(|d| Field::Text(format!("{d:032x}"))).into_iter().collect(),
                ),
            );
            Record::new("approved_intent", p, Map::new(), true).unwrap()
        };
        let op = c.plan.operation();
        assert!(Approvals::seal(c.binding, c.key, op, [make(2, Some(1)), make(1, None)]).is_err());
        assert!(Approvals::seal(c.binding, c.key, op, [make(2, None), make(2, None)]).is_err());
        let batch = Approvals::seal(
            c.binding,
            c.key,
            op,
            (1..=257).rev().map(|n| make(n, (n < 257).then_some(n + 1))),
        )
        .unwrap();
        let pages = batch.pages().unwrap();
        let mut staged = BTreeMap::new();
        for (id, bytes) in pages {
            let page: Value = serde_json::from_slice(bytes).unwrap();
            if let Some(children) = page["children"].as_array() {
                assert!(
                    children.iter().all(|edge| staged.contains_key(edge["page"].as_str().unwrap()))
                );
            }
            staged.insert(id, bytes);
        }
        let plan = FrozenPlan::verify(c.binding.stage(), op, batch.plan().root().unwrap(), |id| {
            staged.get(id).copied()
        })
        .unwrap();
        assert_eq!(plan.resources(), 257);
        let first: DispatchId = format!("{:032x}", 257).parse().unwrap();
        let last: DispatchId = format!("{:032x}", 1).parse().unwrap();
        assert_eq!(batch.order().first(), Some(&first));
        assert_eq!(batch.order().last(), Some(&last));
        let bytes = batch.intent(first).unwrap();
        plan.open_intent(c.binding, c.key, first, bytes).unwrap();
        assert!(plan.open_intent(c.binding, c.key, last, bytes).is_err());
    });
}

#[test]
fn create_journal_is_durable_but_not_a_replayable_dispatch_permit() {
    initial_create(|a, b, g, c| {
        let Create { binding, plan, key, intent, .. } = c;
        let r = row();
        let bytes = |name| decode(body(name)["record"].as_str().unwrap()).unwrap();
        let pending = bytes("record-create");
        compare_pending(&c, &pending);
        let start = || JournalWrite { frame: &pending, expected: None, dirty_generation: Some(1) };
        let now = || 3000;
        assert_eq!(a.record_create(&g, &c, start(), now), Err(D::MissingDirty.into()));
        let mark = body("first-mark");
        let root = mark["root"].as_str().unwrap();
        assert_eq!(
            a.mark_dirty(&g, plan, 0, &[r.resource()], &base().head, now),
            Err(D::StaleDirty.into())
        );
        let dirty = a.mark_dirty(&g, plan, 0, &[r.resource()], root, now).unwrap();
        assert_eq!(b.mark_dirty(&g, plan, 0, &[r.resource()], root, now).unwrap(), dirty);
        assert_eq!(dirty.generation, 1);
        assert_eq!(
            b.record_create(&g, &Create { intent: &pending, ..c }, start(), now),
            Err(D::IntentMismatch.into())
        );
        assert!(a.record_create(&g, &c, JournalWrite { frame: intent, ..start() }, now).is_err());
        assert_eq!(b.dispatch_roots(&g, plan, now).unwrap().journal_root, None);
        let first = a.record_create(&g, &c, start(), now).unwrap();
        assert_eq!(first.version, ok("record-create")["version"]);
        assert_eq!(b.record_create(&g, &c, start(), now).unwrap(), first);
        let roots = b.dispatch_roots(&g, plan, now).unwrap();
        assert_eq!(
            roots.journal_root.as_deref(),
            Some("a7bb69b05b79c72089a7586b1b0096286022ffe8e41975ec0a0326276c6fc0f7")
        );
        assert_eq!(
            roots.resolution_root.unwrap(),
            body("first-checkpoint")["checkpoint"]["resolution_root"]
        );
        let proposed = plan.open_intent(binding, key, c.dispatch, intent).unwrap();
        let proposed = proposed.payload().unwrap();
        assert_eq!(
            b.admit_create(&g, &c, proposed, &first.version, 0, now),
            Err(D::StaleDirty.into())
        );
        assert_eq!(
            a.admit_create(&g, &c, proposed, &base().head, 1, now),
            Err(D::StaleJournal.into())
        );
        let unknown = bytes("record-create-unknown");
        let uncertain = || JournalWrite {
            frame: &unknown,
            expected: Some(&first.version),
            dirty_generation: None,
        };
        assert_eq!(a.record_create(&g, &c, uncertain(), now), Err(D::DispatchConflict.into()));
        b.admit_create(&g, &c, proposed, &first.version, 1, now).unwrap();
        assert_eq!(
            a.admit_create(&g, &c, proposed, &first.version, 1, now),
            Err(D::DispatchConflict.into())
        );
        let ambiguous = a.record_create(&g, &c, uncertain(), now).unwrap();
        assert_eq!(ambiguous.version, ok("record-create-unknown")["version"]);
        assert_eq!(b.record_create(&g, &c, start(), now), Err(D::StaleJournal.into()));
        let successor =
            b.acquire(g.stage, from_value(body("takeover")).unwrap(), || g.expires_ms).unwrap();
        let later = || g.expires_ms;
        let snapshot = b.read_dispatch(&successor, plan, c.dispatch, later).unwrap();
        assert!(snapshot.admitted);
        assert_eq!(snapshot.entry, ambiguous);
        assert_eq!(snapshot.intent, intent);
        assert_eq!(snapshot.frame, unknown);
        assert!(a.admit_create(&g, &c, proposed, &first.version, 1, later).is_err());
        assert!(b.admit_create(&successor, &c, proposed, &ambiguous.version, 1, later).is_err());
        let observed = bytes("record-create-recovered");
        let recover = || JournalWrite {
            frame: &observed,
            expected: Some(&ambiguous.version),
            dirty_generation: None,
        };
        let result = a.record_create(&successor, &c, recover(), later).unwrap();
        assert_eq!(result.version, ok("record-create-recovered")["version"]);
        assert_eq!(b.record_create(&successor, &c, recover(), later).unwrap(), result);
        assert_eq!(
            a.record_create(&successor, &c, uncertain(), later),
            Err(D::StaleJournal.into())
        );
        assert_eq!(
            b.dispatch_roots(&successor, plan, later).unwrap().journal_root.unwrap(),
            body("first-checkpoint")["checkpoint"]["journal_root"]
        );
        prepare::check(a, b, &successor, "first", binding, key, plan);
    });
}

#[test]
fn confirmed_bounds_and_the_exact_stage_row_precede_owner_reservation() {
    both(QUOTA, |a, b, g| {
        charge(a, b, &g, "reserve-capacity");
        assert_eq!(call(b, &g, reserve("retry-changed")), Err(C::RequestConflict.into()));
        assert_eq!(call(b, &g, reserve("changed-quote")), Err(C::ReservationConflict.into()));
        let plan = plan(&g, "first-freeze");
        let r = row();
        let freeze = call(a, &g, Step::Freeze(&plan)).unwrap();
        assert_eq!(to_value(&freeze).unwrap(), *ok("first-freeze"));
        assert_eq!(call(b, &g, Step::ConfirmBounds(&admission())), Err(C::Incomplete.into()));
        assert_eq!(call(b, &g, Step::Admit).unwrap(), Receipt::Admitted(admission()));
        assert_eq!(a.reserve_declaration(&g, r.clone(), || 3000), Err(C::BoundsPending.into()));
        assert_eq!(a.reserve_owner(&g, &r, &plan, || 3000), Err(C::BoundsPending.into()));
        let wrong = from_value(P["bounds-wrong-plan"]["input"]["message"]["ack"].clone()).unwrap();
        assert_eq!(call(a, &g, Step::ConfirmBounds(&wrong)), Err(C::AckMismatch.into()));
        let reserved = call(a, &g, Step::ConfirmBounds(&admission())).unwrap();
        assert_eq!(to_value(&reserved).unwrap(), *ok("admit-plan"));
        assert_eq!(call(b, &g, Step::ConfirmBounds(&admission())).unwrap(), reserved);
        assert_eq!(a.reserve_owner(&g, &r, &plan, || 3000), Err(Error::ReservationMismatch));
        assert!(b.reserve_declaration(&g, r.clone(), || 3000).unwrap());
        let different = FrozenPlan::empty(g.stage, open().operation);
        assert_eq!(a.reserve_owner(&g, &r, &different, || 3000), Err(C::StalePlan.into()));
        let claim = a.reserve_owner(&g, &r, &plan, || 3000).unwrap();
        assert_eq!(to_value(claim).unwrap(), R["initial"]["expect"]["ok"]);
        assert_eq!(b.reserve_owner(&g, &r, &plan, || 3000).unwrap(), claim);
        assert_eq!(call(b, &g, Step::BeginRelease), Err(Error::Reserved));
        let next =
            b.acquire(g.stage, from_value(body("takeover")).unwrap(), || g.expires_ms).unwrap();
        assert_eq!(
            a.reserve_owner(&next, &r, &plan, || next.expires_ms - 1),
            Err(Error::RecoveryOnly)
        );
    });
}

#[test]
fn equal_totals_do_not_cover_a_short_cache() {
    both(QUOTA, |a, b, g| {
        charge(a, b, &g, "reserve-short-cache");
        call(a, &g, Step::Freeze(&plan(&g, "first-freeze"))).unwrap();
        assert_eq!(call(b, &g, Step::Admit), Err(C::Underquoted.into()));
        assert_eq!(b.reserve_declaration(&g, row(), || 4000), Err(C::BoundsPending.into()));
        unwind(a, b, &g);
        assert_eq!(call(a, &g, Step::ConfirmBounds(&admission())), Err(C::Released.into()));
    });
}

#[test]
fn interrupted_freeze_admission_and_confirmation_survive_takeover() {
    for boundary in 0..=3 {
        both(QUOTA, |a, b, g| {
            charge(a, b, &g, "reserve-capacity");
            let plan = plan(&g, "first-freeze");
            if boundary >= 1 {
                call(a, &g, Step::Freeze(&plan)).unwrap();
            }
            if boundary >= 2 {
                call(b, &g, Step::Admit).unwrap();
            }
            if boundary >= 3 {
                call(a, &g, Step::ConfirmBounds(&admission())).unwrap();
            }
            let next =
                b.acquire(g.stage, from_value(body("takeover")).unwrap(), || g.expires_ms).unwrap();
            assert_eq!(next.mode, Mode::RecoveryOnly);
            assert_eq!(next.operation, Some(open().operation));
            assert_eq!(call(a, &g, reserve("reserve-capacity")), Err(Error::StaleWriter));
            if boundary == 0 {
                assert_eq!(call(a, &next, Step::Freeze(&plan)), Err(C::RecoveryOnly.into()));
            } else {
                assert_eq!(call(a, &next, Step::Admit).unwrap(), Receipt::Admitted(admission()));
                let receipt = call(b, &next, Step::ConfirmBounds(&admission())).unwrap();
                assert_eq!(to_value(receipt).unwrap(), *ok("resume-plan"));
            }
            unwind(b, a, &next);
        });
    }
}

#[test]
fn insufficient_room_does_not_spend_an_unavailable_pool() {
    both(Quota { opening: 4095, ..QUOTA }, |a, b, g| {
        assert_eq!(a.open_operation(&g, open(), base(), || 2000), Err(C::Capacity.into()));
        assert_eq!(free(b, &g).opening, 4095);
        let next =
            b.acquire(g.stage, from_value(body("takeover")).unwrap(), || g.expires_ms).unwrap();
        assert_eq!(next.mode, Mode::Active);
    });
    both(Quota { stage: QUOTA.stage - 1, ..QUOTA }, |a, b, g| {
        a.open_operation(&g, open(), base(), || 2000).unwrap();
        assert_eq!(call(b, &g, reserve("reserve-capacity")), Err(C::Capacity.into()));
        assert_eq!(free(a, &g).stage, QUOTA.stage - 1);
    });
    both(Quota { index: QUOTA.index - 1, ..QUOTA }, |a, b, g| {
        a.open_operation(&g, open(), base(), || 2000).unwrap();
        call(a, &g, reserve("reserve-capacity")).unwrap();
        assert_eq!(call(b, &g, Step::ChargeIndex), Err(C::Capacity.into()));
        assert_eq!(free(a, &g), Quota { opening: 0, stage: 0, index: QUOTA.index - 1 });
        call(b, &g, Step::BeginRelease).unwrap();
        let Receipt::Release(ack) = call(a, &g, Step::ReleaseIndex).unwrap() else { panic!() };
        assert_eq!(call(b, &g, Step::ChargeIndex), Err(C::Released.into()));
        call(a, &g, Step::FinishRelease(ack)).unwrap();
        assert_eq!(free(b, &g), Quota { opening: 0, index: QUOTA.index - 1, ..QUOTA });
    });
}

#[test]
fn stage_pools_are_independent_but_registry_debits_compete() {
    let dir = TempDir::new("shared-index");
    let a = Registry::local(&*dir);
    let b = Registry::local(&*dir);
    let first = setup(&a, QUOTA, true);
    let mut lease: Lease = from_value(body("initial-lease")).unwrap();
    lease.membership_generation = 4;
    let stage = from_value(registration("second-stage")["stage"].clone()).unwrap();
    let second = b.acquire(stage, lease, || 1000).unwrap();
    a.open_operation(&first, open(), base(), || 2000).unwrap();
    assert_eq!(b.open_operation(&second, open(), base(), || 2000), Err(Error::IdCollision));
    let mut other = open();
    other.requested_capacity = "00000000000000000000000000000777".parse().unwrap();
    b.open_operation(&second, other.clone(), base(), || 2000).unwrap();
    call(&a, &first, reserve("reserve-capacity")).unwrap();
    call(&a, &first, Step::ChargeIndex).unwrap();
    assert_eq!(free(&b, &second).stage, QUOTA.stage);
    let advance =
        |step| b.capacity_step(&second, other.operation, other.requested_capacity, step, || 3000);
    let bounds: Bounds = from_value(body("reserve-capacity")["bounds"].clone()).unwrap();
    let reservation: Reservation =
        bounds.quote(other.requested_capacity, COSTS.stage_overhead).unwrap();
    advance(Step::Begin { request: other.operation, bounds, reservation }).unwrap();
    assert_eq!(advance(Step::ChargeIndex), Err(C::Capacity.into()));
    call(&a, &first, Step::BeginRelease).unwrap();
    call(&a, &first, Step::ReleaseIndex).unwrap();
    advance(Step::ChargeIndex).unwrap();
    call(&a, &first, Step::ReleaseIndex).unwrap();
    assert_eq!(free(&a, &first).index, 0);
}
