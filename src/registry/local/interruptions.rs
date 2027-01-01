use super::{ADMIN, Error, tests::Root};
use crate::{
    capacity::{Base, Costs, Dirty, FrozenPlan, Open, Quota, Receipt, Step},
    record::transport::canonical,
    registry::{Grant, Registry},
};
use serde_json::{Value, from_value};
use std::{cell::Cell, fs, sync::LazyLock};

mod deployment;
thread_local! {
    static STOP:Cell<Option<usize>>=const{Cell::new(None)};
    static TRANSACTION:Cell<Option<usize>>=const{Cell::new(None)};
}
pub(in crate::registry) fn transaction() -> Result<(), Error> {
    interrupt(&TRANSACTION)
}
pub(super) fn boundary() -> Result<(), Error> {
    interrupt(&STOP)
}
fn interrupt(stop: &'static std::thread::LocalKey<Cell<Option<usize>>>) -> Result<(), Error> {
    if let Some(n) = stop.get() {
        stop.set(n.checked_sub(1));
        if n == 0 {
            return Err(Error::Io);
        }
    }
    Ok(())
}
macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/m32-1/v9/", $name))
    };
}
static REQUESTS: LazyLock<Value> = LazyLock::new(|| {
    let mut requests = Value::Object(Default::default());
    for line in fixture!("registry.jsonl").lines().chain(fixture!("wire.jsonl").lines()) {
        let v: Value = serde_json::from_str(line).unwrap();
        if let Some(req) = v["input"].get("request") {
            requests[v["case"].as_str().unwrap()] = req.clone();
        }
    }
    requests
});
fn body(name: &str) -> Value {
    REQUESTS[name]["body"].clone()
}
fn registered(r: &Registry) -> Grant {
    let store =
        r.initialize(from_value(REQUESTS["bootstrap-fresh"].clone()).unwrap()).unwrap().store;
    let mut project = body("create-project");
    project["request"] = REQUESTS["create-project"]["headers"]["gesta-request"].clone();
    r.create_project(from_value(project).unwrap()).unwrap();
    let stage =
        r.register(from_value(REQUESTS["register-first"].clone()).unwrap()).unwrap().stage();
    r.configure_capacity(
        store,
        Quota { opening: 4096, stage: 655360, index: 65536 },
        Costs {
            stage_overhead: 131072,
            cache_per_resource: 2048,
            cache_slots: 32,
            shadow_per_resource: 6144,
            receipts_per_resource: 2048,
            frontier: 8192,
            overhead: 16384,
        },
    )
    .unwrap();
    r.acquire(stage, from_value(body("initial-lease")).unwrap(), || 1000).unwrap()
}
fn setup(r: &Registry) -> (Grant, Open, FrozenPlan, Vec<u8>) {
    let g = registered(r);
    let stage = g.stage;
    let mut request = body("first-open");
    request.as_object_mut().unwrap().remove("grant");
    let o: Open = from_value(request).unwrap();
    let base = Base {
        head: o.predecessor.clone(),
        gate_sequence: 0,
        ownership_epoch: 0,
        dirty: Dirty { generation: 0, root: None },
    };
    r.open_operation(&g, o.clone(), base, || 2000).unwrap();
    let charge =
        |step| r.capacity_step(&g, o.operation, o.requested_capacity, step, || 2000).unwrap();
    let mut reserve = body("reserve-capacity");
    charge(Step::Begin {
        request: from_value(REQUESTS["reserve-capacity"]["headers"]["gesta-request"].clone())
            .unwrap(),
        bounds: from_value(reserve["bounds"].take()).unwrap(),
        reservation: from_value(reserve["reservation"].take()).unwrap(),
    });
    let Receipt::Charge(ack) = charge(Step::ChargeIndex) else { panic!() };
    charge(Step::Confirm(Some(ack)));
    let objects: Value = serde_json::from_str(fixture!("objects.json")).unwrap();
    let root = body("first-freeze")["plan_root"].as_str().unwrap().to_owned();
    let bytes = canonical(&objects[&root]).unwrap();
    let plan = FrozenPlan::verify(stage, o.operation, &root, |id| {
        (id == root).then_some(bytes.as_slice())
    })
    .unwrap();
    charge(Step::Freeze(&plan));
    let Receipt::Admitted(ack) = charge(Step::Admit) else { panic!() };
    charge(Step::ConfirmBounds(&ack));
    let inventory =
        canonical(&objects[body("first-prepare")["manifest"]["inventory"].as_str().unwrap()])
            .unwrap();
    (g, o, plan, inventory)
}

#[test]
fn retry_after_each_sync_converges_for_staging_and_removal() {
    let original = Root::new();
    let (g, o, plan, bytes) = setup(&Registry::local(&original.0));
    let inventory = body("first-prepare")["manifest"]["inventory"].as_str().unwrap().to_owned();
    for removing in [false, true] {
        let mut stopped = 0;
        for step in 0..64 {
            let root = Root::new();
            let dir = root.0.join(ADMIN);
            fs::create_dir(&dir).unwrap();
            for entry in fs::read_dir(original.0.join(ADMIN)).unwrap() {
                let entry = entry.unwrap();
                fs::copy(entry.path(), dir.join(entry.file_name())).unwrap();
            }
            let r = Registry::local(&root.0);
            let stage = || r.stage_inventory(&g, &plan, &bytes, || 3000);
            let call = |step| r.capacity_step(&g, o.operation, o.requested_capacity, step, || 3000);
            let release = if removing {
                stage().unwrap();
                call(Step::BeginRelease).unwrap();
                let Receipt::Release(ack) = call(Step::ReleaseIndex).unwrap() else { panic!() };
                Some(ack)
            } else {
                None
            };
            let run = || match release {
                Some(ack) => call(Step::FinishRelease(ack)).map(|_| ()),
                None => stage().map(|id| assert_eq!(id, inventory)),
            };
            STOP.set(Some(step));
            let result = run();
            STOP.set(None);
            if result == Err(Error::Io) {
                stopped += 1;
            } else {
                result.unwrap();
            }
            run().unwrap();
            let path = dir.join(format!("objects-{}", g.stage));
            assert_eq!(fs::read_dir(&path).unwrap().count(), usize::from(!removing));
            if !removing {
                assert_eq!(fs::read(path.join(&inventory)).unwrap(), bytes);
            }
            assert!(!dir.join("object-changes").exists());
            if result.is_ok() {
                break;
            }
        }
        assert!((1..64).contains(&stopped));
        println!(
            "{}: {stopped} interrupted sync boundaries",
            if removing { "removal" } else { "staging" }
        );
    }
}
