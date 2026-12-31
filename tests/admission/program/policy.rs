use super::*;
use gesta_iac::{
    identity::OperationId,
    record::Value as Field,
    registered::{Budget, Error, Execution},
};
use pollster::FutureExt;

#[test]
fn a_policy_only_revision_protects_the_live_copy_without_a_dispatch() {
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        let deploy = |stack: &Stack, metadata: bool| {
            let (plan, _) = a
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(stack, &providers, BTreeMap::new())
                .unwrap();
            let batch = plan
                .compile(&writer, OperationId::candidate().unwrap(), |d| {
                    assert!(!metadata, "policy change requested a provider quote");
                    quote(d)
                })
                .unwrap();
            if metadata {
                assert!(batch.approvals().order().is_empty());
            }
            let run = batch
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            run.execute(&writer).block_on().unwrap()
        };
        let mut stack = Stack::new(binding.address().clone());
        let mail = stack.add("mail", queue(7));
        deploy(&stack, false);
        let prior = b.deployment_snapshot(&binding, &key).unwrap();
        let id = prior.declarations().rows().next().unwrap().resource();
        let roots = || {
            let base = b.current_base(&binding).unwrap();
            let basis = b.dispatch_basis(&binding, &base, &[]).unwrap();
            let head: Value = serde_json::from_slice(basis.head()).unwrap();
            (base, head["roots"].clone())
        };
        let (before, original) = roots();
        stack.protect(&mail);
        assert!(matches!(deploy(&stack, true), Execution::Published(_)));
        let (after, protected) = roots();
        assert_ne!(original["resources"], protected["resources"]);
        assert_eq!(original["ownership"], protected["ownership"]);
        assert_eq!(original["evidence"], protected["evidence"]);
        assert_eq!(before.dirty, after.dirty);
        assert_eq!(before.gate_sequence, after.gate_sequence);
        let snapshot = b.deployment_snapshot(&binding, &key).unwrap();
        assert_eq!(snapshot.owner(id), prior.owner(id));
        let row = snapshot.resource(id).unwrap().payload().unwrap();
        assert!(row["policy"].map().unwrap()["protect"] == Field::Bool(true));
        assert!(row["current"].map().unwrap()["safeguard"] == row["policy"]);
        let empty = Stack::new(binding.address().clone());
        assert!(
            matches!(snapshot.plan(&empty, &providers, BTreeMap::new()), Err(Error::Invalid(msg)) if msg.contains("protected"))
        );
        deploy(&stack, true);
        assert_eq!(roots().1, protected, "unchanged policy rewrote the graph");
        assert_eq!(sends.get(), 1);

        // The separate policy revision applies to this instance. A future
        // replacement must keep its own safeguard and retain only the old copy.
        let mut retained = Stack::new(binding.address().clone());
        let mail = retained.add("mail", queue(7));
        retained.retain(&mail);
        deploy(&retained, true);
        let mut replacement = Stack::new(binding.address().clone());
        replacement.add("mail", queue(11));
        deploy(&replacement, false);
        let snapshot = b.deployment_snapshot(&binding, &key).unwrap();
        let row = snapshot.resource(id).unwrap().payload().unwrap();
        fn safeguard(copy: &Field) -> &str {
            copy.map().unwrap()["safeguard"].map().unwrap()["removal"].text().unwrap()
        }
        assert_eq!(safeguard(&row["current"]), "destroy");
        assert_eq!(safeguard(&row["old"].array().unwrap()[0]), "retain");
        assert!(matches!(deploy(&replacement, false), Execution::Maintenance(_)));
        assert_eq!(sends.get(), 2, "cleanup deleted the retained instance");
        let mut mixed = Stack::new(binding.address().clone());
        let mail = mixed.add("mail", queue(11));
        mixed.protect(&mail);
        mixed.add("other", queue(3));
        assert!(matches!(deploy(&mixed, false), Execution::Published(_)));
        let snapshot = b.deployment_snapshot(&binding, &key).unwrap();
        let row = snapshot.resource(id).unwrap().payload().unwrap();
        assert!(row["policy"].map().unwrap()["protect"] == Field::Bool(true));
        assert!(row["current"].map().unwrap()["safeguard"] == row["policy"]);
        assert_eq!(sends.get(), 3);
        assert_eq!(free(b, &g), QUOTA);
    });
}
