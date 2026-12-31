mod support;

use gesta_iac::{
    identity::StageBinding,
    registry::{CreateProject, Error, Initialize, Register, Registry},
};
use serde::de::DeserializeOwned;
use serde_json::{Value, from_value, to_value};
use std::{fs, path::Path, sync::Barrier, thread};
use support::TempDir;

fn case(rows: &str, name: &str) -> Value {
    rows.lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|row| row["case"] == name)
        .unwrap_or_else(|| panic!("missing v9 case {name}"))
}

fn registry(name: &str) -> Value {
    case(include_str!("fixtures/m32-1/v9/registry.jsonl"), name)
}

fn wire(name: &str) -> Value {
    case(include_str!("fixtures/m32-1/v9/wire.jsonl"), name)
}

fn request<T: DeserializeOwned>(name: &str) -> T {
    from_value(registry(name)["input"]["request"].take()).unwrap()
}

fn wire_request<T: DeserializeOwned>(name: &str) -> T {
    let mut req = wire(name)["input"]["request"].take();
    let mut body = req["body"].take();
    body["request"] = req["headers"]["gesta-request"].take();
    from_value(body).unwrap()
}

// Independent local handles must see each other's commits, including receipts.
fn both(test: impl Fn(&Registry, &Registry)) {
    let memory = Registry::memory();
    test(&memory, &memory);
    let dir = TempDir::new("registry");
    test(&Registry::local(&*dir), &Registry::local(&*dir));
}

fn with_bank(reg: &Registry) {
    reg.initialize(request("bootstrap-fresh")).unwrap();
    reg.create_project(wire_request("create-project")).unwrap();
}

#[test]
fn only_explicit_bootstrap_and_project_creation_admit_registration() {
    both(|reg, other| {
        let init: Initialize = request("bootstrap-fresh");
        let store = init.store;
        let create: CreateProject = wire_request("create-project");
        let mut first: Register = request("register-first");
        assert_eq!(reg.discover(None), Err(Error::Uninitialized));
        assert_eq!(reg.discover(Some(store)), Err(Error::PinMismatch));
        assert_eq!(reg.register(first.clone()), Err(Error::Uninitialized));
        assert_eq!(reg.create_project(create.clone()), Err(Error::Uninitialized));
        assert_eq!(other.discover(None), Err(Error::Uninitialized));

        let initial = reg.initialize(init).unwrap();
        assert_eq!(to_value(&initial).unwrap(), registry("bootstrap-fresh")["expect"]["ok"]);
        assert_eq!(other.discover(Some(store)).unwrap(), initial);
        assert_eq!(other.initialize(request("bootstrap-competing")), Err(Error::AlreadyReady));
        first.expected_membership_generation = 1;
        assert_eq!(reg.register(first), Err(Error::MissingProject));
        assert_eq!(other.discover(None).unwrap(), initial);

        let bank = reg.create_project(create.clone()).unwrap();
        assert_eq!(to_value(&bank).unwrap(), wire("create-project")["expect"]["ok"]["body"]);
        let address = "bank/backend/prod".parse().unwrap();
        assert_eq!(other.resolve(store, &address), Ok(None));
        assert!(reg.list(store, None, 1, None).unwrap().items.is_empty());
        let binding = other.register(wire_request("binding-new")).unwrap();
        assert_eq!(reg.resolve(store, &address), Ok(Some(binding)));
        assert_eq!(reg.initialize(request("bootstrap-repeat")).unwrap(), initial);
        assert_eq!(other.create_project(create.clone()).unwrap(), bank);
        let changed = CreateProject { name: "other".into(), ..create };
        assert_eq!(reg.create_project(changed), Err(Error::RequestConflict));
        assert_eq!(other.discover(None).unwrap().membership_generation, 3);
    });
}

#[test]
fn wrong_store_is_rejected_even_on_replay() {
    both(|reg, other| {
        with_bank(reg);
        let first: Register = request("register-first");
        let binding = reg.register(first.clone()).unwrap();
        let wrong = request::<Initialize>("bootstrap-competing").store;
        let create = CreateProject { store: wrong, ..wire_request("create-project") };
        assert_eq!(other.discover(Some(wrong)), Err(Error::PinMismatch));
        assert_eq!(other.resolve(wrong, binding.address()), Err(Error::PinMismatch));
        assert_eq!(other.list(wrong, None, 1, None), Err(Error::PinMismatch));
        assert_eq!(other.create_project(create), Err(Error::PinMismatch));
        assert_eq!(other.register(Register { store: wrong, ..first }), Err(Error::PinMismatch));
        assert_eq!(reg.discover(Some(binding.store())).unwrap().membership_generation, 3);
    });
}

#[test]
fn v9_registration_replays_before_preconditions_and_reuses_the_stack() {
    both(|reg, other| {
        with_bank(reg);
        assert_eq!(reg.register(request("register-collision")), Err(Error::IdCollision));
        let prod = other.register(request("register-first")).unwrap();
        assert_eq!(to_value(&prod).unwrap(), registry("register-first")["expect"]["ok"]);
        assert_eq!(reg.register(request("register-conflict")), Err(Error::RequestConflict));
        assert_eq!(reg.register(request("register-stale")), Err(Error::StaleMembership));
        let second: Register = request("second-stage");
        let cross_kind = Register {
            request: wire_request::<CreateProject>("create-project").request,
            ..second.clone()
        };
        assert_eq!(reg.register(cross_kind), Err(Error::RequestConflict));
        let wrong_stack = request::<Register>("register-stale").stack;
        let stale = Register { stack: wrong_stack, ..second.clone() };
        assert_eq!(reg.register(stale), Err(Error::StaleParent));
        let duplicate = Register { stage_name: "prod".into(), ..second.clone() };
        assert_eq!(reg.register(duplicate), Err(Error::AlreadyRegistered));
        let existing = Register {
            expected_membership_generation: 3,
            request: second.request,
            ..request("register-first")
        };
        assert_eq!(reg.register(existing).unwrap(), prod);

        // Neither the rejected requests nor the existing-binding lookup spent this request id.
        let test = other.register(second).unwrap();
        assert_eq!(to_value(&test).unwrap(), registry("second-stage")["expect"]["ok"]);
        assert_eq!(reg.register(request("register-replay")).unwrap(), prod);
        assert_eq!(other.register(wire_request("binding-replay")).unwrap(), prod);
        assert_eq!(reg.resolve(test.store(), test.address()), Ok(Some(test)));
        assert_eq!(other.discover(None).unwrap().membership_generation, 4);
    });
}

#[test]
fn v9_cursor_pins_filter_and_generation() {
    both(|reg, other| {
        with_bank(reg);
        let prod = reg.register(request("register-first")).unwrap();
        let test = reg.register(request("second-stage")).unwrap();
        let store = prod.store();
        assert_eq!(reg.list(store, None, 0, None), Err(Error::InvalidLimit));
        // The wire snapshot also has a second item after bank/backend/prod at generation 4.
        let page = reg.list(store, None, 1, None).unwrap();
        assert_eq!(to_value(&page).unwrap(), wire("list-first")["expect"]["ok"]["body"]);
        let cursor = Some(page.next.as_deref().unwrap());
        let last = other.list(store, None, 1, cursor).unwrap();
        assert_eq!(last.items, [test]);
        assert_eq!(last.next, None);
        assert_eq!(other.list(store, Some("bank"), 1, cursor), Err(Error::Restart));
        let filtered = reg.list(store, Some("bank"), 1, None).unwrap();
        let bank_cursor = Some(filtered.next.as_deref().unwrap());
        assert_eq!(other.list(store, None, 1, bank_cursor), Err(Error::Restart));

        let third = Register {
            expected_membership_generation: 4,
            stack: prod.stack(),
            stage_name: "dev".into(),
            ..request("register-stale")
        };
        let dev = other.register(third).unwrap();
        assert_eq!(reg.list(store, None, 1, cursor), Err(Error::Restart));
        assert_eq!(reg.list(store, Some("bank"), 1, bank_cursor), Err(Error::Restart));
        assert_eq!(reg.list(store, None, 1, None).unwrap().items, [dev]);
    });
}

#[test]
fn equal_stack_and_stage_names_in_distinct_projects_resolve_independently() {
    both(|reg, other| {
        with_bank(reg);
        let bank = reg.register(request("register-first")).unwrap();
        let expected: StageBinding =
            from_value(registry("distinct-projects")["expect"]["ok"].take()).unwrap();
        let store = bank.store();
        other
            .create_project(CreateProject {
                request: request::<Initialize>("bootstrap-competing").request,
                store,
                name: expected.address().project().into(),
                project: expected.project(),
                expected_membership_generation: 3,
            })
            .unwrap();
        let shop = reg
            .register(Register {
                project: expected.project(),
                stack: expected.stack(),
                stage: expected.stage(),
                expected_membership_generation: 4,
                ..request("register-stale")
            })
            .unwrap();
        assert_eq!(shop.address(), expected.address());
        assert_eq!(shop.locator(), expected.locator());
        assert_ne!(shop.locator(), bank.locator());
        let mut program = gesta_iac::Stack::new("bank/ops/test".parse().unwrap());
        let local = program.reference("backend", "prod");
        let explicit = program.project("bank").reference("backend", "prod");
        let foreign = program.project("shop").reference("backend", "prod");
        program.add("thumbs", support::Function { bucket: local.output("bucket.id"), memory: 128 });
        program.output("same", local.output::<String>("bucket.id"));
        program.output("qualified", explicit.output::<String>("bucket.id"));
        program.output("access", foreign.output::<gesta_iac::Secret>("key"));
        let snapshot = other.bind_references(store, &program).unwrap();
        assert_eq!(snapshot.consumer.binding, None);
        assert_eq!(snapshot.consumer.project, Some(bank.project()));
        assert_eq!(snapshot.consumer.metadata.membership_generation, shop.registered_at());
        let [first, second] = snapshot.producers.as_slice() else { panic!() };
        assert_eq!(first.binding, bank);
        assert_eq!(second.binding, shop);
        assert_eq!(
            first.references.iter().map(|r| r.fqn.as_str()).collect::<Vec<_>>(),
            ["@backend/prod", "@bank/backend/prod"]
        );
        assert_eq!(first.references[0].path, ["bucket", "id"]);
        assert!(second.references[0].secret);
        assert_eq!(reg.check_references(&snapshot, &program), Ok(()));
        let mut reordered = gesta_iac::Stack::new(program.stage().clone());
        reordered.output("a", explicit.output::<String>("bucket.id"));
        reordered.output("b", local.output::<String>("bucket.id"));
        reordered.output("c", foreign.output::<gesta_iac::Secret>("key"));
        assert_eq!(reg.check_references(&snapshot, &reordered), Ok(()));
        let mut redirected = snapshot.clone();
        redirected.producers[0].binding = shop.clone();
        assert_eq!(other.check_references(&redirected, &program), Err(Error::StaleBinding));
        program.output("extra", foreign.output::<String>("region"));
        assert_eq!(reg.check_references(&snapshot, &program), Err(Error::StaleBinding));
        assert_eq!(reg.resolve(store, program.stage()), Ok(None));
        for binding in [shop, bank] {
            let address = binding.address();
            assert_eq!(other.resolve(store, address).unwrap().as_ref(), Some(&binding));
            let page = other.list(store, Some(address.project()), 10, None).unwrap();
            assert_eq!(page.items, [binding]);
        }
    });
}

fn race<T: Send>(
    left: impl FnOnce() -> Result<T, Error> + Send,
    right: impl FnOnce() -> Result<T, Error>,
) -> (Result<T, Error>, Result<T, Error>) {
    let start = Barrier::new(2);
    thread::scope(|scope| {
        let worker = scope.spawn(|| {
            start.wait();
            left()
        });
        start.wait();
        let result = right();
        (worker.join().unwrap(), result)
    })
}

#[test]
fn concurrent_initializers_publish_one_identity_and_its_receipt() {
    both(|reg, other| {
        let a: Initialize = request("bootstrap-fresh");
        let b: Initialize = request("bootstrap-competing");
        let results = race(|| reg.initialize(a.clone()), || other.initialize(b.clone()));
        let (winner, metadata) = match results {
            (Ok(m), Err(Error::AlreadyReady)) => (a, m),
            (Err(Error::AlreadyReady), Ok(m)) => (b, m),
            unexpected => panic!("unexpected initialization results: {unexpected:?}"),
        };
        assert_eq!(metadata.store, winner.store);
        assert_eq!(metadata.default_project, winner.default_project);
        assert_eq!(other.discover(Some(winner.store)).unwrap(), metadata);
        assert_eq!(reg.initialize(winner).unwrap(), metadata);
    });
}

#[test]
fn concurrent_first_registrations_publish_one_binding() {
    both(|reg, other| {
        with_bank(reg);
        let a: Register = request("register-first");
        let b: Register = request("register-stale");
        let results = race(|| reg.register(a.clone()), || other.register(b.clone()));
        let (winner, binding) = match results {
            (Ok(m), Err(Error::StaleMembership)) => (a, m),
            (Err(Error::StaleMembership), Ok(m)) => (b, m),
            unexpected => panic!("unexpected registration results: {unexpected:?}"),
        };
        assert_eq!(binding.stack(), winner.stack);
        assert_eq!(binding.stage(), winner.stage);
        assert_eq!(reg.register(winner).unwrap(), binding);
        let store = binding.store();
        let address = "bank/backend/prod".parse().unwrap();
        assert_eq!(other.resolve(store, &address).unwrap().as_ref(), Some(&binding));
        assert_eq!(other.list(store, None, 10, None).unwrap().items, [binding]);
        assert_eq!(reg.discover(None).unwrap().membership_generation, 3);
    });
}

#[test]
fn preview_of_a_new_stage_observes_its_stack_without_registering_it() {
    both(|reg, other| {
        with_bank(reg);
        let prod = reg.register(request("register-first")).unwrap();
        let address = "bank/backend/test".parse().unwrap();
        let lookup = other.lookup(prod.store(), &address).unwrap();
        assert_eq!(lookup.project, Some(prod.project()));
        assert_eq!(lookup.stack, Some(prod.stack()));
        assert_eq!(lookup.binding, None);
        assert_eq!(lookup.metadata.membership_generation, 3);
        assert_eq!(
            reg.project(prod.store(), "default").unwrap().unwrap().project,
            lookup.metadata.default_project
        );
        assert_eq!(reg.list(prod.store(), None, 257, None), Err(Error::InvalidLimit));
        assert_eq!(reg.list(prod.store(), None, 256, Some("not:a:cursor")), Err(Error::Restart));
        let test = reg.register(request("second-stage")).unwrap();
        let newer = other.lookup(prod.store(), prod.address()).unwrap();
        assert_eq!(newer.metadata.membership_generation, test.registered_at());
        assert_eq!(newer.binding, Some(prod));
    });
}

#[test]
fn catalog_preview_cannot_lease_a_later_registration() {
    use gesta_iac::registry::{
        Lease, ReferenceBindings,
        catalog::Catalog,
        intent::{Intent, Reply, Request},
    };
    both(|reg, other| {
        pollster::block_on(async {
            with_bank(reg);
            let prod = reg.register(request("register-first")).unwrap();
            let catalog = other.catalog(prod.store(), || 1000);
            let mut stack = gesta_iac::Stack::new("bank/backend/test".parse().unwrap());
            let source = stack.reference("backend", "prod");
            stack.output("region", source.output::<String>("region"));
            let old = ReferenceBindings::preview(&catalog, &stack).await.unwrap();
            assert!(old.consumer.binding.is_none());
            let dir = TempDir::new("catalog-intent");
            fs::create_dir(&*dir).unwrap();
            let stage = request::<Register>("second-stage");
            let intent = Intent::prepare(dir.join("register"), Request::Register(stage)).unwrap();
            let Reply::Registered(binding) = catalog.send(intent).await.unwrap() else { panic!() };
            let mut lease: Lease =
                from_value(wire("initial-lease")["input"]["request"]["body"].clone()).unwrap();
            assert_eq!(old.admit(&catalog, &stack, &lease).await, Err(Error::StaleMembership));
            lease.membership_generation = binding.registered_at();
            let fresh = ReferenceBindings::preview(&catalog, &stack).await.unwrap();
            assert_eq!(fresh.producers[0].binding, prod);
            let grant = fresh.admit(&catalog, &stack, &lease).await.unwrap();
            assert_eq!(grant.stage, binding.stage());
            assert_eq!(grant.writer_generation, 1);
            catalog.release(&grant, lease.nonce).await.unwrap();
        })
    });
}

#[test]
fn binding_references_never_registers_missing_producers_or_trusts_old_membership() {
    both(|reg, other| {
        with_bank(reg);
        let prod = reg.register(request("register-first")).unwrap();
        let store = prod.store();
        let mut stack = gesta_iac::Stack::new("bank/backend/test".parse().unwrap());
        let source = stack.reference("backend", "prod");
        stack.output("region", source.output::<String>("region"));
        let snapshot = reg.bind_references(store, &stack).unwrap();
        assert_eq!(snapshot.consumer.stack, Some(prod.stack()));
        assert_eq!(snapshot.consumer.binding, None);
        let wrong = request::<Initialize>("bootstrap-competing").store;
        assert_eq!(other.bind_references(wrong, &stack), Err(Error::PinMismatch));
        for (project, error) in
            [("unknown", Error::MissingProject), ("default", Error::UnknownStage)]
        {
            let mut consumer = gesta_iac::Stack::new(prod.address().clone());
            let missing = consumer.project(project).reference("backend", "prod");
            consumer.output("key", missing.output::<String>("key"));
            assert_eq!(other.bind_references(store, &consumer), Err(error));
        }
        assert_eq!(reg.project(store, "unknown"), Ok(None));
        assert_eq!(other.discover(None).unwrap(), snapshot.consumer.metadata);
        let registered = other.register(request("second-stage")).unwrap();
        assert_eq!(reg.check_references(&snapshot, &stack), Err(Error::StaleMembership));
        let current = reg.bind_references(store, &stack).unwrap();
        assert_eq!(current.consumer.binding, Some(registered));
        assert_eq!(current.producers[0].binding, prod);
        assert_eq!(other.check_references(&current, &stack), Ok(()));
    });
}

#[test]
fn registry_and_first_legacy_write_cannot_both_claim_a_pristine_root() {
    use gesta_iac::{LocalFileStore, StateStore};
    use pollster::FutureExt as _;
    let dir = TempDir::new("legacy-bootstrap-race");
    let reg = Registry::local(&*dir);
    let legacy = LocalFileStore::new(&*dir);
    let (registered, legacy_write) = race(
        || reg.initialize(request("bootstrap-fresh")).map(|_| ()),
        || {
            legacy
                .put(&support::stage(), "photos", b"{}")
                .block_on()
                .map_err(|_| Error::UpgradeRequired)
        },
    );
    assert!(matches!(
        (registered, legacy_write),
        (Ok(()), Err(Error::UpgradeRequired)) | (Err(Error::UpgradeRequired), Ok(()))
    ));
    if registered.is_ok() {
        assert!(!dir.join("app").exists());
        assert!(legacy.lock(&support::stage(), "next").block_on().is_err());
        assert!(legacy.put_outputs(&support::stage(), b"{}").block_on().is_err());
    } else {
        assert_eq!(fs::read(dir.join("app/test/photos.json")).unwrap(), b"{}");
        assert_eq!(reg.discover(None), Err(Error::UpgradeRequired));
    }
}

#[test]
fn bootstrap_refuses_legacy_rows_without_overwriting_them() {
    let dir = TempDir::new("legacy-registry");
    let stage = dir.join("app/test");
    fs::create_dir_all(&stage).unwrap();
    let row = stage.join("photos.json");
    fs::write(&row, b"{}").unwrap();
    let reg = Registry::local(&*dir);
    assert_eq!(reg.discover(None), Err(Error::UpgradeRequired));
    assert_eq!(reg.initialize(request("bootstrap-legacy")), Err(Error::UpgradeRequired));
    assert_eq!(fs::read(row).unwrap(), b"{}");
}

fn copy_tree(source: &Path, dest: &Path) {
    fs::create_dir(dest).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = dest.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn local_moves_keep_identity_but_copies_cannot_be_used_together() {
    let dir = TempDir::new("registry-move");
    let original = dir.join("original");
    let moved = dir.join("moved");
    let copy = dir.join("copy");
    let reg = Registry::local(&original);
    with_bank(&reg);
    let binding = reg.register(request("register-first")).unwrap();
    let metadata = reg.discover(None).unwrap();
    drop(reg);
    fs::rename(original, &moved).unwrap();
    let current = Registry::local(&moved);
    assert_eq!(current.discover(Some(binding.store())).unwrap(), metadata);
    assert_eq!(current.register(request("register-replay")).unwrap(), binding);
    #[cfg(unix)]
    {
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&moved, &alias).unwrap();
        let alias = Registry::local(alias);
        assert_eq!(current.check_distinct(&alias), Ok(()));
        assert_eq!(alias.resolve(binding.store(), binding.address()), Ok(Some(binding)));
    }
    copy_tree(&moved, &copy);
    let backup = Registry::local(copy);
    assert_eq!(backup.discover(None).unwrap(), metadata);
    assert_eq!(current.check_distinct(&backup), Err(Error::CopiedRoot));
    let independent = Registry::local(dir.join("independent"));
    independent.initialize(request("bootstrap-competing")).unwrap();
    assert_eq!(current.check_distinct(&independent), Ok(()));
}
