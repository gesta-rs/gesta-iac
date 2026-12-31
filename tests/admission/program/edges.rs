use super::*;
use gesta_iac::{
    dispatch::Recovery,
    identity::{DispatchId, OperationId},
    registered::{Budget, Execution, Outcome},
};
use pollster::FutureExt;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct Route {
    version: u32,
    sources: Vec<gesta_iac::Input<u32>>,
}
impl Resource for Route {
    const TYPE: &'static str = "Test.Route";
    type Attrs = Value;
}
type RouteRequest<'a> = RecoveryRequest<'a, Route, Value>;
struct Routes {
    refused: Rc<Cell<Option<DispatchId>>>,
    sends: Rc<Cell<usize>>,
}
impl Routes {
    fn attrs(r: &RouteRequest<'_>) -> Value {
        serde_json::json!({"route": 3, "version": r.props.version})
    }
}
impl Provider<Route> for Routes {
    const STABLE_ATTRS: &'static [&'static str] = &["route"];
    async fn read(
        &self,
        _: &Cx,
        _: &Route,
        _: Option<&Value>,
    ) -> Result<Observed<Value>, ProviderError> {
        panic!("legacy read")
    }
    async fn reconcile(
        &self,
        _: &Cx,
        _: &Route,
        _: Option<Prior<'_, Route>>,
    ) -> Result<Value, ProviderError> {
        panic!("legacy reconcile")
    }
    async fn delete(&self, _: &Cx, _: &Route, _: Option<&Value>) -> Result<(), ProviderError> {
        panic!("legacy delete")
    }
    async fn recover(&self, _: &Cx, r: RouteRequest<'_>) -> Result<Recovery<Value>, ProviderError> {
        Ok(if Some(r.dispatch) == self.refused.get() {
            Recovery::RefusedFinal
        } else {
            Recovery::Applied(Self::attrs(&r))
        })
    }
}
impl CreateProvider<Route> for Routes {
    fn scope(&self) -> &[u8] {
        b"test-account"
    }
    async fn absent(&self, _: &Cx, r: &RouteRequest<'_>) -> Result<bool, ProviderError> {
        assert!(r.props.sources.is_empty(), "blocked consumer reached provider");
        Ok(true)
    }
    async fn create(&self, _: &Cx, r: &RouteRequest<'_>) -> Result<Value, ProviderError> {
        self.sends.set(self.sends.get() + 1);
        Ok(Self::attrs(r))
    }
}
impl ExistingProvider<Route> for Routes {
    async fn observe_copy(
        &self,
        _: &Cx,
        r: &RouteRequest<'_>,
    ) -> Result<(Owner, String), ProviderError> {
        Ok((Owner::Ours, format!("route-{}", r.instance)))
    }
    async fn update_copy(&self, _: &Cx, r: &RouteRequest<'_>) -> Result<Value, ProviderError> {
        self.sends.set(self.sends.get() + 1);
        if Some(r.dispatch) == self.refused.get() {
            return Err(ProviderError::new("refused update"));
        }
        Ok(Self::attrs(r))
    }
    async fn delete_copy(&self, _: &Cx, _: &RouteRequest<'_>) -> Result<(), ProviderError> {
        panic!("unexpected deletion")
    }
}

#[test]
fn refusal_on_second_edge_publishes_independent_work() {
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let refused = Rc::new(Cell::new(None));
        let providers = Providers::new()
            .with_registered::<Route>(Routes { refused: refused.clone(), sends: sends.clone() });
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        for version in [1, 2] {
            let mut stack = Stack::new(binding.address().clone());
            let route = || Route { version, sources: Vec::new() };
            let left = stack.add("left", route());
            let right = stack.add("right", route());
            if version == 2 {
                stack.add(
                    "consumer",
                    Route { version, sources: vec![left.output("route"), right.output("route")] },
                );
                stack.add("independent", route());
            }
            let (plan, _) = a
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&stack, &providers, BTreeMap::new())
                .unwrap();
            let op = OperationId::candidate().unwrap();
            let deployment = plan
                .compile(&writer, op, quote)
                .unwrap()
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            if version == 1 {
                assert!(matches!(
                    deployment.execute(&writer).block_on().unwrap(),
                    Execution::Published(_)
                ));
                continue;
            }
            let calls = deployment.calls(&key).unwrap();
            let ids = deployment.batch().approvals().order();
            let consumer =
                *ids.iter().find(|&&id| calls.step(id).unwrap().requires.is_some()).unwrap();
            let deps = calls.dependencies(consumer).unwrap();
            let [primary, secondary] = deps.as_slice() else {
                panic!("expected two prerequisites")
            };
            assert_eq!(calls.step(consumer).unwrap().requires, Some(*primary));
            refused.set(Some(*secondary));
            let independent =
                *ids.iter().find(|&&id| id != consumer && !deps.contains(&id)).unwrap();
            assert!(matches!(
                deployment.execute(&writer).block_on().unwrap(),
                Execution::Stopped { outcome: Outcome::Unknown, .. }
            ));
            let other = Writer { registry: b, ..writer };
            let result = deployment.execute(&other).block_on().unwrap();
            assert_eq!(deployment.execute(&writer).block_on().unwrap(), result);
            let Execution::Partial { obligations, .. } = result else { panic!("expected partial") };
            let page = b.obligations(&g, op, Some(&obligations), None, 256, writer.clock).unwrap();
            let rows = page["entries"].as_array().unwrap();
            let blocked = calls.step(consumer).unwrap().resource;
            assert_eq!(rows.len(), 2);
            assert!(rows.contains(
                &serde_json::json!({"key":blocked,"value":{"dispatch":null,"reason":"blocked"}})
            ));
            assert!(rows.contains(&serde_json::json!({"key":calls.step(*secondary).unwrap().resource,"value":{"dispatch":secondary,"reason":"failed"}})));
            let published = b.deployment_snapshot(&binding, &key).unwrap();
            assert!(published.owner(calls.step(independent).unwrap().resource).is_some());
            assert!(published.owner(blocked).is_none());
            assert_eq!(sends.get(), 5);
        }
    });
}

#[test]
fn retention_orders_removal_in_both_directions_without_a_provider_journal() {
    for retain_source in [false, true] {
        both(QUOTA, |a, b, g| {
            let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
            let secret = Key::generate().unwrap();
            let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
            let sends = Rc::new(Cell::new(0));
            let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
            let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
            for revision in 1..=3 {
                let mut stack = Stack::new(binding.address().clone());
                if revision != 3 {
                    let source = stack.add("source", queue(1));
                    if retain_source {
                        stack.retain(&source);
                    }
                    if revision == 2 {
                        let consumer =
                            stack.add("dependent", Queue { delay: source.output("route") });
                        if !retain_source {
                            stack.retain(&consumer);
                        }
                    }
                }
                let (plan, _) = a
                    .deployment_snapshot(&binding, &key)
                    .unwrap()
                    .plan(&stack, &providers, BTreeMap::new())
                    .unwrap();
                let batch =
                    plan.compile(&writer, OperationId::candidate().unwrap(), quote).unwrap();
                let d = batch
                    .prepare(&writer, Budget { publication_bytes: 262144, emergency_bytes: 8192 })
                    .unwrap();
                if revision == 3 {
                    d.admit(&writer).unwrap();
                    let last = d.batch().approvals().order()[1];
                    assert!(d.dispatch(&writer, last).block_on().is_err());
                    assert_eq!(sends.get(), 2);
                }
                let result = d.execute(&writer).block_on().unwrap();
                assert!(matches!(result, Execution::Published(_)));
                assert_eq!(
                    d.execute(&Writer { registry: b, ..writer }).block_on().unwrap(),
                    result
                );
                assert_eq!(sends.get(), revision);
            }
        });
    }
}

#[test]
fn retention_only_replay_reports_maintenance() {
    both(QUOTA, |a, b, g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let secret = Key::generate().unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let sends = Rc::new(Cell::new(0));
        let providers = Providers::new().with_registered::<Queue>(Account::new(sends.clone()));
        let writer = Writer { registry: a, grant: &g, key: &key, clock: &|| 2000 };
        for create in [true, false] {
            let mut stack = Stack::new(binding.address().clone());
            if create {
                let mail = stack.add("mail", queue(7));
                stack.retain(&mail);
            }
            let (plan, _) = a
                .deployment_snapshot(&binding, &key)
                .unwrap()
                .plan(&stack, &providers, BTreeMap::new())
                .unwrap();
            let deployment = plan
                .compile(&writer, OperationId::candidate().unwrap(), quote)
                .unwrap()
                .prepare(&writer, Budget { publication_bytes: 131072, emergency_bytes: 8192 })
                .unwrap();
            let result = deployment.execute(&writer).block_on().unwrap();
            if !create {
                assert!(matches!(result, Execution::Maintenance(_)));
                assert_eq!(
                    deployment.execute(&Writer { registry: b, ..writer }).block_on().unwrap(),
                    result
                );
            }
        }
        assert_eq!(sends.get(), 1);
    });
}
