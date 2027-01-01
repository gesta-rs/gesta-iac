use super::*;
use gesta_iac::{
    Cx, Observed, Owner, Prior, Provider, ProviderError, Providers, Resource, Stack,
    dispatch::{CreateProvider, ExistingProvider, RecoveryRequest},
    registered::{Destination, Quote, Writer},
};
use std::{cell::Cell, rc::Rc};

#[path = "program/budget.rs"]
mod budget;
#[path = "program/edges.rs"]
mod edges;
#[path = "program/pending.rs"]
mod pending;
#[path = "program/policy.rs"]
mod policy;

#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
struct Queue {
    delay: gesta_iac::Input<u32>,
}
fn queue(delay: u32) -> Queue {
    Queue { delay: delay.into() }
}
impl Resource for Queue {
    const TYPE: &'static str = "Cloudflare.Queue";
    type Attrs = Value;
}
type Request<'a> = RecoveryRequest<'a, Queue, Value>;
struct Account {
    sends: Rc<Cell<usize>>,
    rediff: Rc<Cell<Option<gesta_iac::Diff>>>,
    live: std::cell::RefCell<BTreeMap<gesta_iac::identity::InstanceId, String>>,
}
impl Account {
    fn new(sends: Rc<Cell<usize>>) -> Self {
        Self { sends, live: Default::default(), rediff: Default::default() }
    }
}
impl Provider<Queue> for Account {
    const STABLE_ATTRS: &'static [&'static str] = &["route"];
    fn diff(&self, news: &Queue, olds: &Queue, _: Option<&Value>) -> gesta_iac::Diff {
        if let Some(diff) = self.rediff.get() {
            return diff;
        }
        let delay = *news.delay.get().unwrap();
        if delay == *olds.delay.get().unwrap() {
            gesta_iac::Diff::Noop
        } else if delay >= 10 {
            gesta_iac::Diff::Replace { delete_first: delay == 10 }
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
        if matches!(*r.props.delay.get().unwrap(), 6 | 13) {
            return Ok(gesta_iac::dispatch::Recovery::RefusedFinal);
        }
        assert_eq!(cx.resource_id(), Some(r.resource));
        assert_eq!(self.live.borrow().get(&r.instance).map(String::as_str), Some(cx.fqn()));
        assert_eq!(r.lookup, r.instance.to_string().as_bytes());
        Ok(gesta_iac::dispatch::Recovery::Applied(
            serde_json::json!({"delay":r.props.delay,"route":3}),
        ))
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
        if *r.props.delay.get().unwrap() == 13 {
            return Err(ProviderError::new("refused"));
        }
        assert!(self.live.borrow_mut().insert(r.instance, cx.fqn().to_owned()).is_none());
        if *r.props.delay.get().unwrap() == 9 {
            return Err(ProviderError::new("lost create reply"));
        }
        Ok(serde_json::json!({"delay":r.props.delay,"route":3}))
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
        if *r.props.delay.get().unwrap() == 6 {
            return Err(ProviderError::new("refused update"));
        }
        Ok(serde_json::json!({"delay":r.props.delay,"route":3}))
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
#[ignore = "release-mode deployment and retention measurement"]
fn deployment_scale() {
    use gesta_iac::{
        identity::OperationId,
        registered::{Budget, Execution},
    };
    use pollster::FutureExt;
    use std::time::Instant;
    let count =
        std::env::var("GESTA_SCALE_RESOURCES").map_or(10_000, |s| s.parse::<usize>().unwrap());
    let registry = Registry::memory();
    let quota = Quota { opening: 4096, stage: 1 << 30, index: 1 << 29 };
    let grant = setup(&registry, quota, false);
    let binding = registry.register(from_value(registration("register-first")).unwrap()).unwrap();
    let secret = Key::generate().unwrap();
    let key = RecordKey::new(binding.stack(), grant.stage, "scale", &secret).unwrap();
    let sends = Rc::new(Cell::new(0));
    let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
    let writer = Writer { registry: &registry, grant: &grant, key: &key, clock: &|| 2000 };
    let deploy = |update: bool, expected_versions: usize| {
        let start = Instant::now();
        let mut stack = Stack::new(binding.address().clone());
        for i in 0..count {
            stack.add(&format!("queue-{i}"), queue(if update && i == 0 { 2 } else { 1 }));
        }
        let (plan, _) = registry
            .deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(&stack, &providers, BTreeMap::new())
            .unwrap();
        let run = plan
            .compile(&writer, OperationId::candidate().unwrap(), quote)
            .unwrap()
            .prepare(
                &writer,
                Budget {
                    publication_bytes: 64 * 1024 * if update { 64 } else { count as u64 },
                    emergency_bytes: 8192,
                },
            )
            .unwrap();
        let prepared = start.elapsed();
        let reservation = run.reservation();
        run.admit(&writer).unwrap();
        for &id in run.batch().approvals().order() {
            assert_eq!(
                run.dispatch(&writer, id).block_on().unwrap(),
                gesta_iac::registered::Outcome::Observed
            );
        }
        let ck = run.checkpoint(&writer).block_on().unwrap();
        let (mut versions, mut pages) = (0, 0);
        for bytes in &ck.inventory().pages {
            let page = gesta_iac::record::transport::parse(bytes).unwrap();
            versions += page["versions"].as_array().unwrap().len();
            pages += page["pages"].as_array().unwrap().len();
        }
        assert_eq!(versions, expected_versions);
        if update {
            // One fixed-size entry changes. No split or ownership change.
            if versions == 0 { assert_eq!(pages, 0) } else { assert!((1..=16).contains(&pages)) }
        }
        ck.stage(&writer).unwrap();
        assert!(matches!(run.execute(&writer).block_on().unwrap(), Execution::Published(_)));
        let elapsed = start.elapsed();
        assert_eq!(free(&registry, &grant), quota);
        assert_eq!(sends.get(), count + usize::from(update));
        eprintln!(
            "resources={count} versions={versions} pages={pages} stage_quote={} index_quote={} prepare={prepared:?} total={elapsed:?}",
            reservation.stage_bytes, reservation.index_bytes
        );
        registry.current_base(&binding).unwrap()
    };
    let first = deploy(false, count);
    let pin = registry.pin_resources(&binding, &first, writer.clock).unwrap();
    let second = deploy(true, 1);
    let third = deploy(true, 0);
    assert_eq!(second.ownership_epoch, third.ownership_epoch);
    assert_eq!(second.gate_sequence, third.gate_sequence);
    assert_eq!(first.ownership_epoch, second.ownership_epoch);
    assert_eq!(first.gate_sequence, second.gate_sequence);
    let start = Instant::now();
    let mut cursor = None;
    let (mut rows, mut pages, mut bytes) = (0, 0, 0);
    loop {
        let page = registry.pinned_resources(&binding, &pin, cursor, 256, writer.clock).unwrap();
        assert!(page.unavailable.is_empty());
        pages += 1;
        rows += page.entries.len();
        bytes += page.entries.iter().map(|(_, v)| v.len()).sum::<usize>();
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(rows, count);
    registry.unpin_resources(&binding, pin.id, writer.clock).unwrap();
    let mut edges = 0;
    while let Some(ticket) = registry.begin_reclamation(&binding, writer.clock).unwrap() {
        registry.release_edge(&binding, &ticket).unwrap();
        registry.acknowledge_reclamation(&binding, &ticket).unwrap();
        edges += 1;
    }
    assert!(edges > 0);
    eprintln!(
        "historical_pages={pages} resource_bytes={bytes} release_edges={edges} read_and_reclaim={:?}",
        start.elapsed()
    );
}

#[test]
fn a_stale_program_cannot_take_the_next_writer_slot() {
    use gesta_iac::{
        identity::OperationId,
        registered::{Budget, Execution},
    };
    use pollster::FutureExt;
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let mut stack = Stack::new(binding.address().clone());
        stack.add("mail", queue(3));
        let preview = || {
            a.deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&stack, &providers, BTreeMap::new())
                .unwrap()
                .0
        };
        let plan = preview();
        let lease = || Lease {
            nonce: OperationId::candidate().unwrap(),
            ..from_value(body("initial-lease")).unwrap()
        };
        let clock = || 2000;
        b.release(&g, clock).unwrap();
        let session = plan.acquire(b, lease(), clock).unwrap();
        let writer = session.writer(&key, &clock).unwrap();
        let run = plan
            .compile(&writer, open().operation, quote)
            .unwrap()
            .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
            .unwrap();
        assert!(matches!(run.execute(&writer).block_on().unwrap(), Execution::Published(_)));
        let closed = session.release(clock).unwrap();
        assert!(matches!(
            plan.acquire(a, lease(), clock),
            Err(gesta_iac::registered::Error::Registry(Error::Capacity(
                gesta_iac::capacity::Error::StalePlan
            )))
        ));
        let fresh = preview().acquire(b, lease(), clock).unwrap();
        assert_eq!(fresh.grant().writer_generation, closed + 1);
        fresh.release(clock).unwrap();
        assert_eq!(sends.get(), 1);
    });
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
        stack.add("mail", queue(7));
        let (preview, _) = a
            .deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(&stack, &providers, BTreeMap::new())
            .unwrap();
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        let pin = b.pin_resources(&binding, &base(), writer.clock).unwrap();
        let head = serde_json::from_slice(b.dispatch_basis(&binding, &base(), &[]).unwrap().head())
            .unwrap();
        let bindings = b.bind_references(g.store, &stack).unwrap();
        let read = |_: &str| Err(gesta_iac::dispatch::Error::MissingObject);
        let remote = gesta_iac::registered::PinnedWriter {
            grant: &g,
            key: &key,
            bindings: &bindings,
            pin: &pin,
            head: &head,
            read: &read,
        };
        let compile = || {
            let current = gesta_iac::registered::Snapshot::from_pinned(
                &binding,
                g.membership_generation,
                &pin,
                &head,
                [],
                &key,
                read,
            )
            .unwrap();
            preview.compile_pinned(&remote, current, open().operation, quote).unwrap()
        };
        let mut stale = g.clone();
        stale.membership_generation += 1;
        assert!(matches!(
            compile().prepare_remote(
                &stale,
                &key,
                Budget { publication_bytes: 131072, emergency_bytes: 8192 },
                COSTS
            ),
            Err(gesta_iac::registered::Error::Stale)
        ));
        assert!(
            compile()
                .prepare(&writer, Budget { publication_bytes: QUOTA.stage, emergency_bytes: 8192 })
                .is_err()
        );
        let deployment = compile()
            .prepare_remote(
                &g,
                &key,
                Budget { publication_bytes: 131072, emergency_bytes: 8192 },
                COSTS,
            )
            .unwrap();
        b.unpin_resources(&binding, pin.id, writer.clock).unwrap();
        assert_eq!(free(b, &g), QUOTA);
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
        updated.add("mail", queue(8));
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
                desired.add(name, queue(delay));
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
fn deleting_a_replaced_resource_releases_its_old_copy_in_a_separate_revision() {
    use gesta_iac::{
        identity::OperationId,
        registered::{Budget, Execution},
    };
    use pollster::FutureExt;
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        let mut current = None;
        for (revision, delay) in [(1, Some(1)), (2, Some(11)), (3, None), (4, None)] {
            let mut stack = Stack::new(binding.address().clone());
            if let Some(delay) = delay {
                stack.add("mail", queue(delay));
            } else {
                stack.add("other", queue(1));
            }
            let (plan, _) = a
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&stack, &providers, BTreeMap::new())
                .unwrap();
            let batch = plan.compile(&writer, OperationId::candidate().unwrap(), quote).unwrap();
            assert_eq!(batch.maintenance(), revision == 3);
            if revision == 3 {
                assert!(batch.declarations().is_empty());
            }
            let run = batch
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            let outcome = run.execute(&writer).block_on().unwrap();
            assert_eq!(matches!(outcome, Execution::Maintenance(_)), revision == 3);
            assert_eq!(run.execute(&writer).block_on().unwrap(), outcome);
            let snapshot = b.deployment_snapshot(&binding, &key).unwrap();
            assert_eq!(snapshot.declarations().rows().count(), 1);
            let row = snapshot.declarations().rows().next().unwrap();
            let copies = snapshot.owner(row.resource()).unwrap().instances();
            if revision == 2 {
                assert_eq!(copies.len(), 2);
                current = Some(copies[0]);
            }
            if revision == 3 {
                assert_eq!(copies, std::slice::from_ref(current.as_ref().unwrap()));
                assert_eq!(row.key().segment.name.as_str(), "mail");
                assert_eq!(sends.get(), 3);
            }
            if revision == 4 {
                assert_eq!(row.key().segment.name.as_str(), "other");
            }
        }
        assert_eq!(sends.get(), 5);
    });
}

#[test]
fn a_smaller_rediff_releases_the_copy_before_using_the_prior() {
    use gesta_iac::{
        Diff,
        identity::OperationId,
        registered::{Budget, Execution},
    };
    use pollster::FutureExt;
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let account = Account::new(sends.clone());
        let rediff = account.rediff.clone();
        let providers = Providers::new().with_registered::<Queue>(account);
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        let mut prior = None;
        for (delay, diff, effects) in
            [(1, None, 1), (11, Some(Diff::Noop), 1), (12, Some(Diff::Update), 2)]
        {
            rediff.set(None);
            let mut stack = Stack::new(binding.address().clone());
            stack.add("source", queue(delay));
            let (plan, _) = a
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&stack, &providers, BTreeMap::new())
                .unwrap();
            let batch = plan.compile(&writer, OperationId::candidate().unwrap(), quote).unwrap();
            let row = batch.bound().entries().next().unwrap();
            let id = row.resource;
            rediff.set(diff);
            let run = batch
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            let dirty = run.admit(&writer).unwrap();
            assert_eq!(dirty.root.is_none(), diff == Some(Diff::Noop));
            assert_eq!(run.admit(&Writer { registry: b, ..writer }).unwrap(), dirty);
            let result = run.execute(&writer).block_on().unwrap();
            assert!(matches!(result, Execution::Published(_)));
            assert_eq!(run.execute(&writer).block_on().unwrap(), result);
            let current = b.deployment_snapshot(&binding, &key).unwrap();
            let owner = current.owner(id).unwrap();
            assert_eq!(owner.instances().len(), 1);
            assert_eq!(prior.get_or_insert(owner.instances()[0]), &owner.instances()[0]);
            assert_eq!(sends.get(), effects);
            assert_eq!(free(a, &g), QUOTA);
        }
    });
}

#[test]
fn a_refused_update_blocks_consumers_without_journaling_them() {
    use gesta_iac::{
        identity::OperationId,
        registered::{Budget, Execution, Outcome},
    };
    use pollster::FutureExt;
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        for delay in [1, 6, 8] {
            let mut stack = Stack::new(binding.address().clone());
            let source = stack.add("source", queue(delay));
            if delay != 1 {
                stack.add("consumer", Queue { delay: source.output("route") });
                stack.add("ambiguous", queue(9));
                stack.add("sent", queue(7));
            }
            let (plan, _) = a
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&stack, &providers, BTreeMap::new())
                .unwrap();
            let op = OperationId::candidate().unwrap();
            let run = plan
                .compile(&writer, op, quote)
                .unwrap()
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            let result = run.execute(&writer).block_on().unwrap();
            if delay != 6 {
                assert!(matches!(result, Execution::Published(_)));
                continue;
            }
            assert!(matches!(result, Execution::Stopped { outcome: Outcome::Unknown, .. }));
            assert_eq!(sends.get(), 4);
            let Execution::Partial { obligations, .. } =
                run.execute(&Writer { registry: b, ..writer }).block_on().unwrap()
            else {
                panic!("expected partial")
            };
            let outstanding =
                b.obligations(&g, op, Some(&obligations), None, 256, writer.clock).unwrap();
            let rows = outstanding["entries"].as_array().unwrap();
            assert_eq!(rows.len(), 2);
            assert!(
                rows.iter()
                    .any(|r| r["value"]["reason"] == "blocked" && r["value"]["dispatch"].is_null())
            );
            assert!(rows.iter().any(|r| r["value"]["reason"] == "failed"));
            assert_eq!(sends.get(), 4);
        }
        assert_eq!(sends.get(), 6);
        let empty = Stack::new(binding.address().clone());
        let (plan, _) = a
            .deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(&empty, &providers, BTreeMap::new())
            .unwrap();
        let run = plan
            .compile(&writer, OperationId::candidate().unwrap(), quote)
            .unwrap()
            .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
            .unwrap();
        run.admit(&writer).unwrap();
        let approvals = run.batch().approvals();
        let source = *approvals
            .order()
            .iter()
            .find(|&&id| {
                let approval = approvals
                    .plan()
                    .open_intent(&binding, &key, id, approvals.intent(id).unwrap())
                    .unwrap();
                !approval.payload().unwrap()["dependencies"].array().unwrap().is_empty()
            })
            .unwrap();
        assert!(matches!(
            run.dispatch(&writer, source).block_on(),
            Err(gesta_iac::registered::Error::Registry(Error::Dispatch(D::Blocked)))
        ));
        assert_eq!(sends.get(), 6);
        assert!(matches!(run.execute(&writer).block_on().unwrap(), Execution::Published(_)));
        assert_eq!(sends.get(), 10);
    });
}

#[test]
fn independent_dispatches_finish_before_recovering_lost_answers() {
    use gesta_iac::registered::{Budget, Execution, Outcome};
    use pollster::FutureExt;
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        let mut stack = Stack::new(binding.address().clone());
        stack.add("ambiguous", queue(9));
        stack.add("refused", queue(13));
        stack.add("sent", queue(7));
        let (plan, _) = a
            .deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(&stack, &providers, BTreeMap::new())
            .unwrap();
        let run = plan
            .compile(&writer, open().operation, quote)
            .unwrap()
            .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
            .unwrap();
        assert!(matches!(
            run.execute(&writer).block_on().unwrap(),
            Execution::Stopped { outcome: Outcome::Unknown, .. }
        ));
        assert_eq!(sends.get(), 3);
        let frozen = run.batch().approvals().plan();
        let roots = b.dispatch_roots(&g, frozen, writer.clock).unwrap();
        let pending = roots.obligations_root.unwrap();
        let outstanding =
            b.obligations(&g, frozen.operation(), Some(&pending), None, 256, writer.clock).unwrap();
        let rows = outstanding["entries"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row["value"]["reason"] == "unknown"));
        let Execution::Partial { obligations, .. } =
            run.execute(&Writer { registry: b, ..writer }).block_on().unwrap()
        else {
            panic!("expected partial result")
        };
        let remaining = a
            .obligations(&g, frozen.operation(), Some(&obligations), None, 256, writer.clock)
            .unwrap();
        assert_eq!(remaining["entries"].as_array().unwrap().len(), 1);
        assert_eq!(remaining["entries"][0]["value"]["reason"], "failed");
        let base = a.current_base(&binding).unwrap();
        let pin = b.pin_resources(&binding, &base, writer.clock).unwrap();
        let page = a.pinned_resources(&binding, &pin, None, 256, writer.clock).unwrap();
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.unavailable.len(), 2);
        assert_eq!(sends.get(), 3);
    });
}

#[test]
fn partial_deployments_keep_proven_effects_and_refusals_separate() {
    use gesta_iac::{
        identity::OperationId,
        registered::{Budget, Execution, Outcome},
    };
    use pollster::FutureExt;
    for success in [true, false] {
        both(QUOTA, |a, b, g| {
            let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
            let secret = Key::generate().unwrap();
            let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
            let sends = Rc::new(Cell::new(0));
            let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
            let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
            let mut stack = Stack::new(binding.address().clone());
            stack.add("refused", queue(13));
            if success {
                stack.add("accepted", queue(7));
            }
            let op = OperationId::candidate().unwrap();
            let (plan, _) = a
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&stack, &providers, BTreeMap::new())
                .unwrap();
            let run = plan
                .compile(&writer, op, quote)
                .unwrap()
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            let Execution::Stopped { dispatch, outcome: Outcome::Unknown } =
                run.execute(&writer).block_on().unwrap()
            else {
                panic!("expected lost acknowledgement")
            };
            let other = Writer { registry: b, ..writer };
            let result = run.execute(&other).block_on().unwrap();
            assert_eq!(run.execute(&writer).block_on().unwrap(), result);
            let Execution::Partial { obligations, .. } = result else {
                panic!("expected partial publication")
            };
            let rows = a.obligations(&g, op, Some(&obligations), None, 256, writer.clock).unwrap();
            assert_eq!(rows["entries"][0]["value"]["dispatch"], dispatch.to_string());
            assert_eq!(rows["entries"][0]["value"]["reason"], "failed");
            let base = a.current_base(&binding).unwrap();
            let pin = b.pin_resources(&binding, &base, writer.clock).unwrap();
            assert!(pin.availability.is_some());
            let page = a.pinned_resources(&binding, &pin, None, 256, writer.clock).unwrap();
            assert_eq!(page.entries.len(), usize::from(success));
            assert_eq!(page.unavailable.len(), usize::from(success));
            assert_eq!(sends.get(), 1 + usize::from(success));
            assert_eq!(free(a, &g), QUOTA);
            let (plan, _) = b
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&stack, &providers, BTreeMap::new())
                .unwrap();
            let repeated = plan
                .compile(&writer, OperationId::candidate().unwrap(), quote)
                .unwrap()
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            assert!(matches!(
                repeated.execute(&writer).block_on().unwrap(),
                Execution::Stopped { outcome: Outcome::Unknown, .. }
            ));
            assert!(matches!(
                repeated.execute(&other).block_on().unwrap(),
                Execution::Partial { .. }
            ));
            let second = b
                .pin_resources(&binding, &b.current_base(&binding).unwrap(), writer.clock)
                .unwrap();
            assert_eq!(second.revision, pin.revision + 1);
            assert_ne!(second.availability, pin.availability);
            assert_eq!(
                b.pinned_resources(&binding, &second, None, 256, writer.clock).unwrap().unavailable,
                page.unavailable
            );
            let mut retry = Stack::new(binding.address().clone());
            if success {
                retry.add("refused", queue(8));
            }
            if success {
                retry.add("accepted", queue(7));
            }
            let (plan, _) = b
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&retry, &providers, BTreeMap::new())
                .unwrap();
            let resumed = plan
                .compile(&writer, OperationId::candidate().unwrap(), quote)
                .unwrap()
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            assert!(matches!(resumed.execute(&other).block_on().unwrap(), Execution::Published(_)));
            assert_eq!(sends.get(), 2 + 2 * usize::from(success));
            let current = b.current_base(&binding).unwrap();
            let new = b.pin_resources(&binding, &current, writer.clock).unwrap();
            assert!(new.availability.is_none());
            let page = b.pinned_resources(&binding, &new, None, 256, writer.clock).unwrap();
            assert!(page.unavailable.is_empty());
            assert_eq!(page.entries.len(), 2 * usize::from(success));
            assert_eq!(
                a.pinned_resources(&binding, &pin, None, 256, writer.clock)
                    .unwrap()
                    .unavailable
                    .len(),
                usize::from(success)
            );
            assert_eq!(free(a, &g), QUOTA);
        });
    }
}

#[test]
fn no_op_deployments_advance_revisions_without_rewriting_the_graph() {
    use gesta_iac::{
        identity::OperationId,
        registered::{Budget, Execution},
    };
    use pollster::FutureExt;
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        let mut stack = Stack::new(binding.address().clone());
        for rev in 1..=3 {
            if rev == 2 {
                stack.add("mail", queue(5));
            }
            let base = a.current_base(&binding).unwrap();
            let prior = serde_json::from_slice::<Value>(
                a.dispatch_basis(&binding, &base, &[]).unwrap().head(),
            )
            .unwrap();
            let (preview, _) = a
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&stack, &providers, BTreeMap::new())
                .unwrap();
            let deployment = preview
                .compile(&writer, OperationId::candidate().unwrap(), quote)
                .unwrap()
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            let outcome = deployment.execute(&writer).block_on().unwrap();
            assert!(matches!(outcome, Execution::Published(_)));
            assert_eq!(deployment.execute(&writer).block_on().unwrap(), outcome);
            let next = b.current_base(&binding).unwrap();
            let head = serde_json::from_slice::<Value>(
                b.dispatch_basis(&binding, &next, &[]).unwrap().head(),
            )
            .unwrap();
            assert_eq!(head["revision"], rev);
            assert_eq!(head["deployment"], rev);
            if rev != 2 {
                assert_eq!(prior["roots"], head["roots"]);
                assert_eq!(next.ownership_epoch, base.ownership_epoch);
                assert_eq!(next.gate_sequence, base.gate_sequence);
                assert_eq!(next.dirty, base.dirty);
            }
            assert_eq!(free(b, &g), QUOTA);
        }
        assert_eq!(sends.get(), 1);
    });
}

#[test]
fn retention_pins_evidence_after_reclaiming_the_old_head() {
    use gesta_iac::{
        identity::OperationId,
        ownership::CopyDisposition,
        registered::{Budget, Execution, Outcome},
    };
    use pollster::FutureExt;
    for old in [false, true] {
        both(QUOTA, |a, b, g| {
            let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
            let secret = Key::generate().unwrap();
            let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
            let sends = Rc::new(Cell::new(0));
            let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
            let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
            fn run<'a>(
                stack: &'a Stack,
                providers: &'a Providers,
                writer: &Writer<'_>,
                binding: &gesta_iac::StageBinding,
            ) -> gesta_iac::registered::Deployment<'a> {
                let (plan, _) = writer
                    .registry
                    .deployment_snapshot(binding, writer.key)
                    .unwrap()
                    .plan(stack, providers, BTreeMap::new())
                    .unwrap();
                let op = OperationId::candidate().unwrap();
                plan.compile(writer, op, quote)
                    .unwrap()
                    .prepare(writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                    .unwrap()
            }
            let mut initial = Stack::new(binding.address().clone());
            let handle = initial.add("mail", queue(7));
            if !old {
                initial.retain(&handle);
            }
            let create = run(&initial, &providers, &writer, &binding);
            let id = create.batch().declarations()[0].resource();
            assert!(matches!(create.execute(&writer).block_on().unwrap(), Execution::Published(_)));
            let mut desired = Stack::new(binding.address().clone());
            if old {
                let mail = desired.add("mail", queue(11));
                assert!(matches!(
                    run(&desired, &providers, &writer, &binding)
                        .execute(&writer)
                        .block_on()
                        .unwrap(),
                    Execution::Published(_)
                ));
                desired.retain(&mail);
            }
            let before = b.deployment_snapshot(&binding, &key).unwrap();
            let copy = &before.owner(id).unwrap().instances()[usize::from(old)];
            let release = run(&desired, &providers, &writer, &binding);
            let batch = release.batch();
            let plan = batch.approvals().plan();
            let dispatch = batch.approvals().order()[0];
            let original = batch.basis().prior(id, copy.evidence, |p| p.evidence.to_vec()).unwrap();
            assert!(release.pending(dispatch).is_none());
            release.admit(&writer).unwrap();
            for _ in 0..2 {
                assert_eq!(
                    release.dispatch(&writer, dispatch).block_on().unwrap(),
                    Outcome::Retained
                );
            }
            let roots = b.dispatch_roots(&g, plan, writer.clock).unwrap();
            assert!(roots.journal_root.is_none());
            assert!(roots.resolution_root.is_some());
            release.checkpoint(&writer).block_on().unwrap().stage(&writer).unwrap();
            b.finish_deployment(&g, plan.operation(), writer.clock).unwrap();
            assert_eq!(sends.get(), if old { 2 } else { 1 });
            let after = a.deployment_snapshot(&binding, &key).unwrap();
            if old {
                assert_eq!(
                    after.owner(id).unwrap().instances(),
                    &before.owner(id).unwrap().instances()[..1]
                );
            } else {
                assert!(after.owner(id).is_none());
            }
            let mut edges = 0;
            while let Some(ticket) = a.begin_reclamation(&binding, || 70000).unwrap() {
                assert!(edges < 64);
                b.release_edge(&binding, &ticket).unwrap();
                a.acknowledge_reclamation(&binding, &ticket).unwrap();
                edges += 1;
            }
            assert!(edges > 0);
            let (disposition, frame) = b.retained_copy(&binding, copy.evidence).unwrap().unwrap();
            assert_eq!(frame, original);
            assert!(
                matches!(disposition,CopyDisposition::Retained{operation,instance,resource,..} if operation==plan.operation()&&instance==copy.id&&resource==id)
            );
        });
    }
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
            stack.add("mail", queue(9));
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
            let p = stack.add(name, queue(1));
            stack.children(&p, |scope| scope.add("child", queue(2)));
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
