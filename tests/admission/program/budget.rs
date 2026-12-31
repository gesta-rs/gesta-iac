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
