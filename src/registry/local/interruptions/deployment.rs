use super::{Registry, Root, TRANSACTION, registered};
use crate::{
    Action, Cx, Diff, Observed, Owner, Prior, Provider, ProviderError, Providers, Resource, Stack,
    dispatch::{
        Create, CreateProvider, CreateResult, ExistingProvider, Recovery, RecoveryRequest, Retry,
    },
    identity::{DispatchId, OperationId},
    record::RecordKey,
    registered::{Budget, Dispatcher, Execution, Outcome, Quote, Writer},
    seal::Key,
};
use pollster::FutureExt;
use std::{cell::Cell, collections::BTreeMap, rc::Rc};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Queue {
    delay: u32,
}
impl Resource for Queue {
    const TYPE: &'static str = "Cloudflare.Queue";
    type Attrs = Queue;
}
type Call<'a> = RecoveryRequest<'a, Queue, Queue>;
struct Account(Rc<Cell<Option<DispatchId>>>);
impl Provider<Queue> for Account {
    fn diff(&self, n: &Queue, o: &Queue, _: Option<&Queue>) -> Diff {
        if n.delay == o.delay { Diff::Noop } else { Diff::Update }
    }
    async fn read(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<&Queue>,
    ) -> Result<Observed<Queue>, ProviderError> {
        unreachable!()
    }
    async fn reconcile(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<Prior<'_, Queue>>,
    ) -> Result<Queue, ProviderError> {
        unreachable!()
    }
    async fn delete(&self, _: &Cx, _: &Queue, _: Option<&Queue>) -> Result<(), ProviderError> {
        unreachable!()
    }
    async fn recover(&self, _: &Cx, r: Call<'_>) -> Result<Recovery<Queue>, ProviderError> {
        // The fake commits synchronously. No outstanding send can complete later.
        Ok(match self.0.get() {
            Some(id) => {
                assert_eq!(id, r.dispatch);
                Recovery::Applied(r.props.clone())
            }
            None => Recovery::NotAppliedFinal,
        })
    }
}
impl CreateProvider<Queue> for Account {
    fn scope(&self) -> &[u8] {
        b"local-test"
    }
    async fn absent(&self, _: &Cx, _: &Call<'_>) -> Result<bool, ProviderError> {
        Ok(self.0.get().is_none())
    }
    async fn create(&self, _: &Cx, r: &Call<'_>) -> Result<Queue, ProviderError> {
        assert!(self.0.replace(Some(r.dispatch)).is_none());
        Ok(r.props.clone())
    }
}
impl ExistingProvider<Queue> for Account {
    async fn observe_copy(&self, _: &Cx, r: &Call<'_>) -> Result<(Owner, String), ProviderError> {
        assert_eq!(self.0.get(), Some(r.dispatch));
        Ok((Owner::Ours, r.instance.to_string()))
    }
    async fn update_copy(&self, _: &Cx, _: &Call<'_>) -> Result<Queue, ProviderError> {
        unreachable!()
    }
    async fn delete_copy(&self, _: &Cx, _: &Call<'_>) -> Result<(), ProviderError> {
        unreachable!()
    }
}

fn interrupted(local: bool, at: usize) -> bool {
    let dir = local.then(Root::new);
    let first = dir.as_ref().map_or_else(Registry::memory, |d| Registry::local(&d.0));
    let g = registered(&first);
    let quota = first.available_capacity(g.store, g.stage).unwrap();
    let binding = first
        .register(serde_json::from_value(super::REQUESTS["register-first"].clone()).unwrap())
        .unwrap();
    let secret = Key::generate().unwrap();
    let key = RecordKey::new(binding.stack(), g.stage, "crash", &secret).unwrap();
    let mut stack = Stack::new(binding.address().clone());
    stack.add("mail", Queue { delay: 2 });
    let effect = Rc::new(Cell::new(None));
    let providers = Providers::new().with_registered::<Queue>(Account(effect.clone()));
    let preview = |r: &Registry| {
        r.deployment_snapshot(&binding, &key)
            .unwrap()
            .plan(&stack, &providers, BTreeMap::new())
            .unwrap()
            .0
    };
    let clock = || 2000;
    let w = Writer { registry: &first, grant: &g, key: &key, clock: &clock };
    let operation = OperationId::candidate().unwrap();
    let plan = preview(&first);
    let d = plan
        .compile(&w, operation, |dest| {
            Ok(Quote {
                lookup: dest.instance.to_string().into_bytes(),
                locator_bytes: 256,
                outcome_bytes: 8192,
            })
        })
        .unwrap()
        .prepare(&w, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
        .unwrap();
    let approvals = d.batch().approvals();
    let dispatch = approvals.order()[0];
    TRANSACTION.set(Some(at));
    let result = d.execute(&w).block_on();
    let hit = TRANSACTION.replace(None).is_none();
    if !hit {
        assert!(matches!(result.unwrap(), Execution::Published(_)))
    }
    let reopened = dir.as_ref().map(|d| Registry::local(&d.0));
    let registry = reopened.as_ref().unwrap_or(&first);
    let writer = Writer { registry, ..w };
    let execute = || {
        d.execute(&writer)
            .block_on()
            .unwrap_or_else(|e| panic!("local={local} boundary={at}: {e:?}"))
    };
    let mut result = execute();
    if let Execution::Stopped { dispatch: id, outcome: Outcome::NotAppliedFinal } = result {
        assert_eq!(id, dispatch);
        assert!(effect.get().is_none());
        let plan = approvals.plan();
        let predecessor = registry.recover_predecessor(&g, plan, clock).unwrap();
        let intent = approvals.intent(id).unwrap();
        let input = Create {
            binding: &binding,
            key: &key,
            plan,
            dispatch: id,
            intent,
            predecessor: &predecessor,
        };
        let record = plan.open_intent(&binding, &key, id, intent).unwrap();
        let retry = Retry {
            attempt: 1,
            dirty_generation: registry.dispatch_generation(&g, plan, clock).unwrap(),
            proposed: record.payload().unwrap(),
        };
        let driver = Dispatcher::new(&providers, Queue::TYPE, registry, &g, &clock).unwrap();
        assert_eq!(driver.retry_create(&input, retry).block_on().unwrap(), CreateResult::Observed);
        result = execute();
    }
    let Execution::Published(receipt) = result else { panic!("boundary {at} failed to converge") };
    assert_eq!(registry.completed_operation(&g, operation, clock).unwrap(), Some(receipt));
    assert_eq!(effect.get(), Some(dispatch));
    assert_eq!(registry.available_capacity(g.store, g.stage).unwrap(), quota);
    assert_eq!(preview(registry).steps()[0].action, Action::Noop);
    hit
}
#[test]
fn first_deployment_recovers_before_and_after_every_transaction() {
    for local in [false, true] {
        let count = (0..256).find(|&n| !interrupted(local, n)).expect("unbounded deployment");
        assert!(count > 0 && count % 2 == 0);
        println!("local={local}: {count} interrupted deployment boundaries");
    }
}
