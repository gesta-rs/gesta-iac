use super::*;
use gesta_iac::{
    Cx, Observed, Owner, Prior, Provider, ProviderError, Providers, Resource, Stack,
    dispatch::{CreateProvider, ExistingProvider, RecoveryRequest},
    registered::{Destination, Quote, Writer},
};
use std::{cell::Cell, rc::Rc};

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
struct Queue {
    delay: u32,
}
impl Resource for Queue {
    const TYPE: &'static str = "Cloudflare.Queue";
    type Attrs = Value;
}
type Request<'a> = RecoveryRequest<'a, Queue, Value>;
struct Account {
    sends: Rc<Cell<usize>>,
    live: std::cell::RefCell<BTreeMap<gesta_iac::identity::InstanceId, String>>,
}
impl Account {
    fn new(sends: Rc<Cell<usize>>) -> Self {
        Self { sends, live: Default::default() }
    }
}
impl Provider<Queue> for Account {
    fn diff(&self, news: &Queue, olds: &Queue, _: Option<&Value>) -> gesta_iac::Diff {
        if news.delay == olds.delay {
            gesta_iac::Diff::Noop
        } else if news.delay >= 10 {
            gesta_iac::Diff::Replace { delete_first: news.delay == 10 }
        } else {
            gesta_iac::Diff::Update
        }
    }
    async fn read(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<&Value>,
    ) -> Result<Observed<Value>, ProviderError> {
        panic!("legacy read")
    }
    async fn reconcile(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<Prior<'_, Queue>>,
    ) -> Result<Value, ProviderError> {
        panic!("legacy reconcile")
    }
    async fn delete(&self, _: &Cx, _: &Queue, _: Option<&Value>) -> Result<(), ProviderError> {
        panic!("legacy delete")
    }
    async fn recover(
        &self,
        cx: &Cx,
        r: Request<'_>,
    ) -> Result<gesta_iac::dispatch::Recovery<Value>, ProviderError> {
        assert_eq!(cx.resource_id(), Some(r.resource));
        assert_eq!(self.live.borrow().get(&r.instance).map(String::as_str), Some(cx.fqn()));
        assert_eq!(r.lookup, r.instance.to_string().as_bytes());
        Ok(gesta_iac::dispatch::Recovery::Applied(serde_json::json!({"delay":r.props.delay})))
    }
}
impl CreateProvider<Queue> for Account {
    fn scope(&self) -> &[u8] {
        b"test-account"
    }
    async fn absent(&self, cx: &Cx, r: &Request<'_>) -> Result<bool, ProviderError> {
        assert_eq!(cx.resource_id(), Some(r.resource));
        Ok(!self.live.borrow().contains_key(&r.instance))
    }
    async fn create(&self, cx: &Cx, r: &Request<'_>) -> Result<Value, ProviderError> {
        assert_eq!(cx.address().stage(), cx.stage());
        assert_eq!(r.lookup, r.instance.to_string().as_bytes());
        self.sends.set(self.sends.get() + 1);
        assert!(self.live.borrow_mut().insert(r.instance, cx.fqn().to_owned()).is_none());
        if r.props.delay == 9 {
            return Err(ProviderError::new("lost create reply"));
        }
        Ok(serde_json::json!({"delay":r.props.delay}))
    }
}
impl ExistingProvider<Queue> for Account {
    async fn observe_copy(
        &self,
        cx: &Cx,
        r: &Request<'_>,
    ) -> Result<(Owner, String), ProviderError> {
        assert_eq!(cx.resource_id(), Some(r.resource));
        assert_eq!(cx.instance_id(), r.instance.to_string());
        assert_eq!(r.lookup, cx.instance_id().as_bytes());
        assert_eq!(self.live.borrow().get(&r.instance).map(String::as_str), Some(cx.fqn()));
        Ok((Owner::Ours, format!("queue-{}", r.instance)))
    }
    async fn update_copy(&self, cx: &Cx, r: &Request<'_>) -> Result<Value, ProviderError> {
        assert_eq!(self.live.borrow().get(&r.instance).map(String::as_str), Some(cx.fqn()));
        self.sends.set(self.sends.get() + 1);
        Ok(serde_json::json!({"delay":r.props.delay}))
    }
    async fn delete_copy(&self, cx: &Cx, r: &Request<'_>) -> Result<(), ProviderError> {
        assert_eq!(self.live.borrow_mut().remove(&r.instance).as_deref(), Some(cx.fqn()));
        self.sends.set(self.sends.get() + 1);
        Ok(())
    }
}
fn quote(d: Destination<'_>) -> Result<Quote, gesta_iac::registered::Error> {
    assert_eq!(d.scope, b"test-account");
    if let Some(pinned) = d.pinned {
        assert_eq!(pinned, d.instance.to_string().as_bytes());
    }
    Ok(Quote {
        lookup: d.instance.to_string().into_bytes(),
        locator_bytes: 256,
        outcome_bytes: 8192,
    })
}
#[test]
fn a_program_reserves_before_its_create_and_recovers_the_result() {
    use gesta_iac::{
        dispatch::CreateResult,
        registered::{Budget, Dispatcher},
    };
    use pollster::FutureExt;
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let mut stack = Stack::new(binding.address().clone());
        stack.add("mail", Queue { delay: 7 });
        let (preview, _) = a
            .deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(&stack, &providers, BTreeMap::new())
            .unwrap();
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        let compile = || preview.compile(&writer, open().operation, quote).unwrap();
        assert!(
            compile()
                .prepare(&writer, Budget { publication_bytes: QUOTA.stage, emergency_bytes: 8192 })
                .is_err()
        );
        assert_eq!(free(b, &g), QUOTA);
        let deployment = compile()
            .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
            .unwrap();
        let batch = deployment.batch();
        let approvals = batch.approvals();
        let plan = approvals.plan();
        let dispatch = approvals.order()[0];
        let intent = approvals.intent(dispatch).unwrap();
        let c = Create {
            binding: &binding,
            plan,
            key: &key,
            dispatch,
            predecessor: batch.basis().head(),
            intent,
        };
        let record = plan.open_intent(&binding, &key, dispatch, intent).unwrap();
        let approved = record.payload().unwrap();
        let driver = Dispatcher::new(&providers, Queue::TYPE, b, &g, &|| 2000).unwrap();
        assert!(driver.create(&c, approved, 1).block_on().is_err());
        let dirty = deployment.admit(&writer).unwrap();
        let balance = free(b, &g);
        let replay = deployment.admit(&Writer { registry: b, ..writer }).unwrap();
        assert_eq!(replay, dirty);
        assert_eq!(free(a, &g), balance);
        assert_eq!(balance.stage, QUOTA.stage - deployment.reservation().stage_bytes);
        assert_eq!(balance.index, QUOTA.index - deployment.reservation().index_bytes);
        assert_eq!(sends.get(), 0);
        assert_eq!(
            deployment.dispatch(&writer, dispatch).block_on().unwrap(),
            gesta_iac::registered::Outcome::Observed
        );
        assert_eq!(
            deployment.dispatch(&Writer { registry: b, ..writer }, dispatch).block_on().unwrap(),
            gesta_iac::registered::Outcome::Observed
        );
        assert_eq!(driver.recover_create(&c).block_on().unwrap(), CreateResult::Observed);
        assert_eq!(
            writer.observe(&binding, &providers, plan, dispatch).block_on().unwrap(),
            format!("queue-{}", batch.declarations()[0].instance().unwrap())
        );
        assert!(driver.create(&c, approved, dirty.generation).block_on().is_err());
        assert_eq!(sends.get(), 1);
        assert_eq!(
            a.read_dispatch(&g, plan, dispatch, writer.clock).unwrap().entry.outcome,
            "observed"
        );
        let checkpoint = deployment.checkpoint(&writer).block_on().unwrap();
        let staged = checkpoint.stage(&writer).unwrap();
        assert_eq!(checkpoint.stage(&Writer { registry: b, ..writer }).unwrap(), staged);
        let op = plan.operation();
        let (active, receipt) = b.finish_deployment(&g, op, writer.clock).unwrap();
        assert_eq!(a.finish_deployment(&active, op, writer.clock).unwrap().1, receipt);
        assert_eq!(free(b, &active), QUOTA);
        let snapshot = b.deployment_snapshot(&binding, &key).unwrap();
        let id = batch.declarations()[0].resource();
        assert_eq!(
            snapshot.owner(id).unwrap().instances()[0].id,
            batch.declarations()[0].instance().unwrap()
        );
        let (next, _) = snapshot.plan(&stack, &providers, BTreeMap::new()).unwrap();
        assert_eq!(next.steps()[0].existing, Some(id));
        assert_eq!(next.steps()[0].action, gesta_iac::Action::Noop);
        assert_eq!(sends.get(), 1);
        let mut updated = Stack::new(binding.address().clone());
        updated.add("mail", Queue { delay: 8 });
        let current = a.deployment_snapshot(&binding, &key).unwrap();
        let owner = current.owner(id).unwrap().clone();
        let (change, _) = current.plan(&updated, &providers, BTreeMap::new()).unwrap();
        assert_eq!(change.steps()[0].action, gesta_iac::Action::Update);
        let operation = gesta_iac::identity::OperationId::candidate().unwrap();
        let batch = change.compile(&writer, operation, quote).unwrap();
        let run = batch
            .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
            .unwrap();
        run.admit(&writer).unwrap();
        let id2 = run.batch().approvals().order()[0];
        assert_eq!(
            run.dispatch(&writer, id2).block_on().unwrap(),
            gesta_iac::registered::Outcome::Observed
        );
        let cp = run.checkpoint(&writer).block_on().unwrap();
        cp.stage(&writer).unwrap();
        b.finish_deployment(&active, operation, writer.clock).unwrap();
        let result = a.deployment_snapshot(&binding, &key).unwrap();
        assert_eq!(result.owner(id), Some(&owner));
        let (next, _) = result.plan(&updated, &providers, BTreeMap::new()).unwrap();
        assert_eq!(next.steps()[0].action, gesta_iac::Action::Noop);
        assert_eq!(sends.get(), 2);
        for (remaining, delay, cleanup) in [
            (Some("mail"), 10, false),
            (Some("mail"), 11, true),
            (Some("mail"), 11, false),
            (Some("new"), 4, false),
            (None, 0, false),
        ] {
            let mut desired = Stack::new(binding.address().clone());
            if let Some(name) = remaining {
                desired.add(name, Queue { delay });
            }
            let snapshot = a.deployment_snapshot(&binding, &key).unwrap();
            let (plan, _) = snapshot.plan(&desired, &providers, BTreeMap::new()).unwrap();
            let op = gesta_iac::identity::OperationId::candidate().unwrap();
            let run = plan
                .compile(&writer, op, quote)
                .unwrap()
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            run.admit(&writer).unwrap();
            for &d in run.batch().approvals().order() {
                let outcome = run.dispatch(&writer, d).block_on().unwrap();
                assert!(matches!(
                    outcome,
                    gesta_iac::registered::Outcome::Observed
                        | gesta_iac::registered::Outcome::Deleted
                        | gesta_iac::registered::Outcome::DeletedPrior
                ));
            }
            run.checkpoint(&writer).block_on().unwrap().stage(&writer).unwrap();
            b.finish_deployment(&active, op, writer.clock).unwrap();
            let published = b.deployment_snapshot(&binding, &key).unwrap();
            if remaining == Some("mail") {
                let after = published.owner(id).unwrap();
                assert_eq!(after.generation(), owner.generation());
                assert_eq!(after.instances().len(), if cleanup { 2 } else { 1 });
                assert_ne!(after.instances()[0].id, owner.instances()[0].id);
                assert_ne!(after.instances()[0].evidence, owner.instances()[0].evidence);
            } else {
                assert!(published.owner(id).is_none());
            }
            let (next, _) = published.plan(&desired, &providers, BTreeMap::new()).unwrap();
            if cleanup {
                assert_eq!(next.steps().len(), 2);
                assert_eq!(
                    next.steps()[1].action,
                    gesta_iac::Action::Cleanup { delete: 1, forget: 0 }
                );
                continue;
            }
            assert_eq!(next.steps().len(), usize::from(remaining.is_some()));
            assert!(next.steps().iter().all(|s| s.action == gesta_iac::Action::Noop));
            assert_eq!(free(a, &active), QUOTA);
        }
        assert_eq!(sends.get(), 9);
        use gesta_iac::registered::Execution;
        let fresh = gesta_iac::identity::OperationId::candidate().unwrap();
        assert!(matches!(
            preview.compile(&writer, fresh, quote),
            Err(gesta_iac::registered::Error::Stale)
        ));
        let (recreate, _) = a
            .deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(&stack, &providers, BTreeMap::new())
            .unwrap();
        let prepare = || {
            recreate
                .compile(&writer, fresh, quote)
                .unwrap()
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap()
        };
        let first = prepare();
        let collision = prepare();
        let replacement = &first.batch().declarations()[0];
        assert_ne!(replacement.resource(), id);
        assert_ne!(replacement.instance(), Some(owner.instances()[0].id));
        let result = first.execute(&writer).block_on().unwrap();
        assert!(matches!(result, Execution::Published(_)));
        let other = Writer { registry: b, ..writer };
        assert_eq!(first.execute(&other).block_on().unwrap(), result);
        assert!(collision.execute(&other).block_on().is_err());
        assert_eq!(sends.get(), 10);
        assert_eq!(free(a, &active), QUOTA);
    });
}

#[test]
fn a_successor_needs_no_program_to_settle_a_lost_create_reply() {
    use gesta_iac::registered::{Budget, Outcome};
    use pollster::FutureExt;
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        let dispatch = {
            let mut stack = Stack::new(binding.address().clone());
            stack.add("mail", Queue { delay: 9 });
            let (preview, _) = a
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&stack, &providers, BTreeMap::new())
                .unwrap();
            let deployment = preview
                .compile(&writer, open().operation, quote)
                .unwrap()
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            let id = deployment.batch().approvals().order()[0];
            assert_eq!(
                deployment.execute(&writer).block_on().unwrap(),
                gesta_iac::registered::Execution::Stopped {
                    dispatch: id,
                    outcome: Outcome::Unknown
                }
            );
            id
        };
        let later = || g.expires_ms;
        let successor = b.acquire(g.stage, from_value(body("takeover")).unwrap(), later).unwrap();
        let next = Writer { registry: b, grant: &successor, key: &key, clock: &later };
        let plan = b.recover_plan(&successor, later).unwrap();
        assert!(next.observe(&binding, &providers, &plan, dispatch).block_on().is_err());
        assert!(writer.recover(&binding, &providers, &plan, dispatch).block_on().is_err());
        assert_eq!(
            next.recover(&binding, &providers, &plan, dispatch).block_on().unwrap(),
            Outcome::Observed
        );
        assert_eq!(
            a.read_dispatch(&successor, &plan, dispatch, later).unwrap().entry.outcome,
            "observed"
        );
        assert!(
            next.observe(&binding, &providers, &plan, dispatch)
                .block_on()
                .unwrap()
                .starts_with("queue-")
        );
        assert_eq!(sends.get(), 1);
    });
}

#[test]
fn fresh_approvals_bind_typed_children_without_changing_the_store() {
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let key = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &key).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let mut stack = Stack::new(binding.address().clone());
        for name in ["left", "right"] {
            let p = stack.add(name, Queue { delay: 1 });
            stack.children(&p, |scope| scope.add("child", Queue { delay: 2 }));
        }
        let (preview, _) = a
            .deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(&stack, &providers, BTreeMap::new())
            .unwrap();
        let writer = Writer { registry: b, grant: &g, key: &key, clock: &|| 2000 };
        let batch = preview.compile(&writer, open().operation, quote).unwrap();
        let approvals = batch.approvals();
        let mut lookups = std::collections::BTreeSet::new();
        let mut children = std::collections::BTreeSet::new();
        for &id in approvals.order() {
            let record = approvals
                .plan()
                .open_intent(&binding, &key, id, approvals.intent(id).unwrap())
                .unwrap();
            let p = record.payload().unwrap();
            let row = batch
                .declarations()
                .iter()
                .find(|r| r.resource().to_string() == p["resource"].text().unwrap())
                .unwrap();
            let copy = p["proposal"].map().unwrap();
            assert_eq!(p["action"].text().unwrap(), "create");
            assert_eq!(
                copy["lookup"].bytes().unwrap(),
                row.instance().unwrap().to_string().as_bytes()
            );
            assert!(lookups.insert(row.instance().unwrap()));
            if let Some(parent) = row.key().parent {
                assert!(children.insert(parent));
                assert_eq!(copy["props"].bytes().unwrap(), br#"{"delay":2}"#);
            }
        }
        assert_eq!(lookups.len(), 4);
        assert_eq!(children.len(), 2);
        assert!(
            preview
                .compile(&writer, open().operation, |d| Ok(Quote { locator_bytes: 1, ..quote(d)? }))
                .is_err()
        );
        assert!(
            preview
                .compile(&Writer { clock: &|| g.expires_ms, ..writer }, open().operation, quote)
                .is_err()
        );
        assert_eq!(sends.get(), 0);
        assert_eq!(free(a, &g), QUOTA);
        assert_eq!(a.deployment_snapshot(&binding, &key).unwrap().declarations().rows().count(), 0);
        use gesta_iac::registered::{Budget, Outcome};
        use pollster::FutureExt;
        let op = open().operation;
        let deployment = batch
            .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
            .unwrap();
        deployment.admit(&writer).unwrap();
        for &id in deployment.batch().approvals().order() {
            assert_eq!(deployment.dispatch(&writer, id).block_on().unwrap(), Outcome::Observed);
        }
        let cursor = deployment.checkpoint(&writer).block_on().unwrap().stage(&writer).unwrap();
        assert_eq!(cursor["phase"], "inventory");
        drop(deployment);
        drop(preview);
        let later = || g.expires_ms;
        let next = a.acquire(g.stage, from_value(body("takeover")).unwrap(), later).unwrap();
        assert_eq!(next.mode, Mode::RecoveryOnly);
        let (active, receipt) = b.finish_deployment(&next, op, later).unwrap();
        assert_eq!(active.mode, Mode::Active);
        assert_eq!(a.completed_operation(&active, op, later).unwrap(), Some(receipt));
        assert_eq!(free(a, &active), QUOTA);
        let published = a.deployment_snapshot(&binding, &key).unwrap();
        let actual: std::collections::BTreeSet<_> =
            published.declarations().rows().map(|r| r.instance().unwrap()).collect();
        assert_eq!(actual, lookups);
        let (planned, _) = published.plan(&stack, &providers, BTreeMap::new()).unwrap();
        assert_eq!(planned.steps().len(), 4);
        assert!(planned.steps().iter().all(|s| s.action == gesta_iac::Action::Noop));
        assert_eq!(sends.get(), 4);
    });
}
