use super::*;
use gesta_iac::{
    dispatch::{Create, Existing, JournalWrite},
    identity::OperationId,
    registered::{Budget, Execution, Outcome},
};
use pollster::FutureExt;

#[test]
fn takeover_settles_an_earlier_attempt_then_admits_recorded_calls_once() {
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        let budget = || Budget { publication_bytes: 131072, emergency_bytes: 8192 };
        let mut initial = Stack::new(binding.address().clone());
        initial.add("existing", queue(1));
        let (plan, _) = a
            .deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(&initial, &providers, BTreeMap::new())
            .unwrap();
        let first = plan
            .compile(&writer, OperationId::candidate().unwrap(), quote)
            .unwrap()
            .prepare(&writer, budget())
            .unwrap();
        assert!(matches!(first.execute(&writer).block_on().unwrap(), Execution::Published(_)));
        let (lost, create, update, missing) = {
            let mut desired = Stack::new(binding.address().clone());
            desired.add("existing", queue(2));
            desired.add("lost", queue(9));
            desired.add("create", queue(3));
            desired.add("missing", queue(4));
            let (plan, _) = a
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&desired, &providers, BTreeMap::new())
                .unwrap();
            let run = plan
                .compile(&writer, open().operation, quote)
                .unwrap()
                .prepare(&writer, budget())
                .unwrap();
            let dirty = run.admit(&writer).unwrap();
            let batch = run.batch();
            let approvals = batch.approvals();
            let plan = approvals.plan();
            let calls = run.calls(&key).unwrap();
            let by_name = |name: &str| {
                let resource = batch
                    .declarations()
                    .iter()
                    .find(|row| row.key().segment.name.as_str() == name)
                    .unwrap()
                    .resource();
                *approvals
                    .order()
                    .iter()
                    .find(|&&id| calls.step(id).unwrap().resource == resource)
                    .unwrap()
            };
            let lost = by_name("lost");
            let create = by_name("create");
            let missing = by_name("missing");
            let update = *approvals
                .order()
                .iter()
                .find(|&&id| calls.step(id).unwrap().action == "update")
                .unwrap();
            assert_eq!(run.dispatch(&writer, lost).block_on().unwrap(), Outcome::Unknown);
            let c = Create {
                binding: &binding,
                key: &key,
                plan,
                dispatch: create,
                intent: approvals.intent(create).unwrap(),
                predecessor: batch.basis().head(),
            };
            a.record_create(
                &g,
                &c,
                JournalWrite {
                    frame: run.pending(create).unwrap(),
                    expected: None,
                    dirty_generation: Some(dirty.generation),
                },
                writer.clock,
            )
            .unwrap();
            batch
                .basis()
                .prior(
                    calls.step(update).unwrap().resource,
                    batch.evidence(update).unwrap(),
                    |prior| {
                        let c = Existing {
                            binding: &binding,
                            key: &key,
                            plan,
                            dispatch: update,
                            intent: approvals.intent(update).unwrap(),
                            prior,
                        };
                        a.record_existing(
                            &g,
                            &c,
                            run.pending(update).unwrap(),
                            dirty.generation,
                            writer.clock,
                        )
                        .unwrap();
                    },
                )
                .unwrap();
            (lost, create, update, missing)
        };
        let later = || g.expires_ms;
        let successor = b.acquire(g.stage, from_value(body("takeover")).unwrap(), later).unwrap();
        let next = Writer { registry: b, grant: &successor, key: &key, clock: &later };
        let plan = b.recover_plan(&successor, later).unwrap();
        let resume = |id| next.recover(&binding, &providers, &plan, id).block_on();
        for id in [create, update] {
            assert!(resume(id).is_err());
            assert!(!b.read_dispatch(&successor, &plan, id, later).unwrap().admitted);
        }
        assert_eq!(sends.get(), 2);
        assert_eq!(resume(lost).unwrap(), Outcome::Observed);
        assert!(resume(missing).is_err());
        assert!(writer.recover(&binding, &providers, &plan, create).block_on().is_err());
        for id in [create, update] {
            assert_eq!(resume(id).unwrap(), Outcome::Observed);
            assert_eq!(resume(id).unwrap(), Outcome::Observed);
            assert_eq!(b.read_dispatch(&successor, &plan, id, later).unwrap().attempt, 1);
        }
        assert_eq!(sends.get(), 4);
    });
}
