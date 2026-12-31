use super::*;
use gesta_iac::registered::{Budget, Error as Preparation};

#[test]
fn a_physical_id_must_fit_the_locator_quote_even_after_retry() {
    use pollster::FutureExt;
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let mut stack = Stack::new(binding.address().clone());
        stack.add("mail", queue(1));
        let (plan, _) = a
            .deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(&stack, &providers, BTreeMap::new())
            .unwrap();
        let w = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        let run = plan
            .compile(&w, open().operation, |d| {
                let mut q = quote(d)?;
                q.locator_bytes = q.lookup.len() as u64;
                Ok(q)
            })
            .unwrap()
            .prepare(&w, Budget { publication_bytes: 131072, emergency_bytes: 4096 })
            .unwrap();
        for registry in [a, b] {
            assert!(matches!(
                run.execute(&Writer { registry, ..w }).block_on(),
                Err(Preparation::Dispatch(gesta_iac::dispatch::Error::Capacity))
            ));
            assert_eq!(sends.get(), 1);
            let approvals = run.batch().approvals();
            let saved = registry
                .read_dispatch(&g, approvals.plan(), approvals.order()[0], w.clock)
                .unwrap();
            assert_eq!(saved.entry.outcome, "observed");
            assert_eq!(registry.current_base(&binding).unwrap().head, base().head);
        }
    });
}

#[test]
fn historical_storage_blocks_dispatch_until_reclaimed() {
    use gesta_iac::{identity::OperationId, registered::Execution};
    use pollster::FutureExt;
    use sha2::{Digest, Sha256};
    use std::{fmt::Write, fs};

    let dir = TempDir::new("retention-pressure");
    let registry = Registry::local(&*dir);
    let g = setup(&registry, QUOTA, false);
    let binding = registry.register(from_value(registration("register-first")).unwrap()).unwrap();
    let secret = Key::generate().unwrap();
    let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
    let sends = Rc::new(Cell::new(0));
    let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
    let w = Writer { registry: &registry, grant: &g, key: &key, clock: &|| 2000 };
    let [create, update, next] = [1, 2, 3].map(|delay| {
        let mut stack = Stack::new(binding.address().clone());
        stack.add("mail", queue(delay));
        stack
    });
    let plan = |stack| {
        registry
            .deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(stack, &providers, BTreeMap::new())
            .unwrap()
            .0
    };
    let budget = || Budget { publication_bytes: 131072, emergency_bytes: 8192 };
    let deploy = |stack| {
        let preview = plan(stack);
        let run = preview
            .compile(&w, OperationId::candidate().unwrap(), quote)
            .unwrap()
            .prepare(&w, budget())
            .unwrap();
        assert!(matches!(run.execute(&w).block_on().unwrap(), Execution::Published(_)));
    };
    deploy(&create);
    let first = registry.current_base(&binding).unwrap();
    let pin = registry.pin_resources(&binding, &first, w.clock).unwrap();
    deploy(&update);
    let reopened = Registry::local(&*dir);
    let w = Writer { registry: &reopened, ..w };
    let page = reopened.pinned_resources(&binding, &pin, None, 1, w.clock).unwrap();
    let mut version = String::with_capacity(64);
    for byte in Sha256::digest(&page.entries[0].1) {
        write!(version, "{byte:02x}").unwrap();
    }
    let path = dir.join(".registry").join(format!("objects-{}", g.stage)).join(version);
    let preview = plan(&next);
    let run = preview
        .compile(&w, OperationId::candidate().unwrap(), quote)
        .unwrap()
        .prepare(&w, budget())
        .unwrap();
    let saved = dir.join("saved");
    fs::rename(&path, &saved).unwrap();
    assert!(matches!(run.execute(&w).block_on(), Err(Preparation::Registry(Error::Recovery))));
    fs::rename(&saved, &path).unwrap();
    // Model a large retired frame without generating hundreds of deployments.
    let bytes = 4 * QUOTA.stage - run.reservation().stage_bytes;
    fs::OpenOptions::new().write(true).open(&path).unwrap().set_len(bytes).unwrap();
    let refused = || {
        assert!(matches!(
            run.execute(&w).block_on(),
            Err(Preparation::Registry(Error::Capacity(C::Capacity)))
        ));
        assert_eq!(free(&registry, &g).stage, QUOTA.stage);
        assert_eq!(free(&registry, &g).index, QUOTA.index);
        assert_eq!(sends.get(), 2);
    };
    refused();
    registry.unpin_resources(&binding, pin.id, w.clock).unwrap();
    refused();
    while let Some(ticket) = registry.begin_reclamation(&binding, w.clock).unwrap() {
        reopened.release_edge(&binding, &ticket).unwrap();
        registry.acknowledge_reclamation(&binding, &ticket).unwrap();
    }
    assert!(!path.exists());
    assert!(matches!(run.execute(&w).block_on().unwrap(), Execution::Published(_)));
    assert_eq!(sends.get(), 3);
}

#[test]
fn underfunded_deployments_never_open_or_send() {
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let w = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        let mut stack = Stack::new(binding.address().clone());
        stack.add("mail", queue(1));
        let (plan, _) = a
            .deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(&stack, &providers, BTreeMap::new())
            .unwrap();
        let compile = || plan.compile(&w, open().operation, quote).unwrap();
        let underquoted = |result| {
            assert!(matches!(result, Err(Preparation::Registry(Error::Capacity(C::Underquoted)))))
        };
        for (publication_bytes, emergency_bytes) in
            [(0, 8192), (4096, 8192), (131072, 1), (131072, 4095)]
        {
            let budget = || Budget { publication_bytes, emergency_bytes };
            underquoted(compile().prepare(&w, budget()));
            underquoted(compile().prepare_remote(&g, &key, budget(), COSTS));
        }
        // A protocol-sized slot is still short if the pending lookup itself fills it.
        let long = plan
            .compile(&w, open().operation, |_| {
                Ok(Quote { lookup: vec![1; 4096], locator_bytes: 4096, outcome_bytes: 8192 })
            })
            .unwrap();
        underquoted(long.prepare(&w, Budget { publication_bytes: 131072, emergency_bytes: 4096 }));
        let normal = || Budget { publication_bytes: 131072, emergency_bytes: 4096 };
        let larger = plan
            .compile(&w, open().operation, |d| Ok(Quote { outcome_bytes: 131072, ..quote(d)? }))
            .unwrap();
        underquoted(larger.prepare(&w, normal()));
        assert!(matches!(
            compile().prepare(&w, Budget { publication_bytes: u64::MAX, ..normal() }),
            Err(Preparation::Registry(Error::Capacity(C::Overflow)))
        ));
        let remote = compile().prepare_remote(&g, &key, normal(), COSTS).unwrap();
        let exact = normal().publication_bytes + (QUOTA.stage - remote.reservation().stage_bytes);
        assert!(matches!(
            compile().prepare(&w, Budget { publication_bytes: exact + 1, ..normal() }),
            Err(Preparation::Registry(Error::Capacity(C::Capacity)))
        ));
        let run = compile().prepare(&w, Budget { publication_bytes: exact, ..normal() }).unwrap();
        assert_eq!(b.current_base(&binding).unwrap(), base());
        assert_eq!(free(b, &g), QUOTA);
        assert_eq!(sends.get(), 0);
        let pending = run.pending(run.batch().approvals().order()[0]).unwrap();
        assert!(run.bounds().provider_outcomes >= 2 * pending.len() as u64 + 8192);
        run.admit(&w).unwrap();
        assert_eq!(free(b, &g).stage, 0);
        assert_eq!(free(b, &g).index, QUOTA.index - run.reservation().index_bytes);
        assert_eq!(sends.get(), 0);
    });
}
