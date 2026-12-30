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
    let m = Registry::memory();
    test(&m, &m, setup(&m, quota, false));
    let dir = TempDir::new("capacity");
    let a = Registry::local(&*dir);
    let b = Registry::local(&*dir);
    test(&a, &b, setup(&a, quota, false));
}
fn open() -> Open {
    let mut value = body("first-open");
    value.as_object_mut().unwrap().remove("grant");
    from_value(value).unwrap()
}
fn base() -> Base {
    Base {
        head: open().predecessor,
        ownership_epoch: 0,
        dirty: Dirty { generation: 0, root: None },
    }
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
