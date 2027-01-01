mod support;

use gesta_iac::{
    Action, Cx, Input, Observed, Prior, Provider, ProviderError, Resource, Stack,
    identity::{InstanceId, OperationId, ResourceId, ResourceKey, Segment},
    record::{Map, Value},
    registered::{Error, plan},
    registry::{Initialize, Lease, Register, Registry},
    reservation::{DeclarationIndex, Pin, Row},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use support::{Bucket, Function, World};

fn id<T: std::str::FromStr>(n: u8) -> T
where
    T::Err: std::fmt::Debug,
{
    format!("{n:032x}").parse().unwrap()
}

fn registered() -> (Registry, Pin, DeclarationIndex) {
    let registry = Registry::memory();
    let meta = registry
        .initialize(Initialize { request: id(1), store: id(2), default_project: id(3) })
        .unwrap();
    let binding = registry
        .register(Register {
            request: id(4),
            store: meta.store,
            expected_membership_generation: meta.membership_generation,
            project: meta.default_project,
            stack: id(5),
            stack_name: "api".into(),
            stage: id(6),
            stage_name: "prod".into(),
        })
        .unwrap();
    let index = DeclarationIndex::new(binding.stage());
    let pin = Pin {
        membership_generation: binding.registered_at(),
        binding,
        head: [42; 32],
        ownership_epoch: 1,
    };
    (registry, pin, index)
}

fn instance(n: u8) -> InstanceId {
    char::from(b'a' + n).to_string().repeat(16).parse().unwrap()
}

fn bucket(
    pin: &Pin,
    index: &mut DeclarationIndex,
    n: u8,
    parent: Option<ResourceId>,
    name: &str,
) -> (ResourceId, Map) {
    let resource = id(n);
    let operation: OperationId = id(10);
    let key = ResourceKey::new(parent, Segment::new(Bucket::TYPE, name).unwrap());
    let row = Row::reserved(pin.binding.stage(), key, operation, resource, Some(instance(n)));
    index.reserve(row).unwrap();
    index.publish(operation, resource).unwrap();
    let policy = Value::Map(Map::from([
        ("protect".into(), Value::Bool(false)),
        ("removal".into(), Value::Text("destroy".into())),
    ]));
    let attrs = json!({"id":format!("cloud-{n}"),"region":"eu","url":"url","name":name});
    let current = Value::Map(Map::from([
        ("instance".into(), Value::Text(instance(n).to_string())),
        ("lookup".into(), Value::Bytes(vec![n])),
        ("safeguard".into(), policy.clone()),
        ("props".into(), Value::Bytes(serde_json::to_vec(&Bucket::new("eu")).unwrap())),
        ("attrs".into(), Value::Bytes(serde_json::to_vec(&attrs).unwrap())),
    ]));
    let payload = Map::from([
        ("id".into(), Value::Text(resource.to_string())),
        ("parent".into(), parent.map_or(Value::Null, |id| Value::Text(id.to_string()))),
        ("kind".into(), Value::Text("provider".into())),
        ("namespace".into(), Value::Text("Fake".into())),
        ("type".into(), Value::Text(Bucket::TYPE.into())),
        ("name".into(), Value::Text(name.into())),
        ("policy".into(), policy),
        ("upstream".into(), Value::Array(vec![])),
        ("current".into(), current),
        ("old".into(), Value::Array(vec![])),
    ]);
    (resource, payload)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Audit {
    last: Input<Option<String>>,
}

impl Resource for Audit {
    const TYPE: &'static str = "Fake.Audit";
    type Attrs = ();
}

struct Audits;

impl Provider<Audit> for Audits {
    async fn read(&self, _: &Cx, _: &Audit, _: Option<&()>) -> Result<Observed<()>, ProviderError> {
        panic!("planning must not probe")
    }

    async fn reconcile(
        &self,
        _: &Cx,
        _: &Audit,
        _: Option<Prior<'_, Audit>>,
    ) -> Result<(), ProviderError> {
        panic!("planning must not reconcile")
    }

    async fn delete(&self, _: &Cx, _: &Audit, _: Option<&()>) -> Result<(), ProviderError> {
        panic!("planning must not delete")
    }
}

#[test]
fn typed_forward_reads_use_the_pinned_copy_and_do_not_order_execution() {
    let (_, pin, mut index) = registered();
    let providers = World::default().providers().with::<Audit>(Audits);
    let previous = BTreeMap::from([
        bucket(&pin, &mut index, 11, None, "a"),
        bucket(&pin, &mut index, 12, Some(id(11)), "shared"),
        bucket(&pin, &mut index, 13, None, "b"),
        bucket(&pin, &mut index, 14, Some(id(13)), "shared"),
    ]);
    let mut stack = Stack::new(pin.binding.address().clone());
    let mut handles = vec![];
    for parent in ["b", "a"] {
        let outer = stack.handle::<Bucket>(parent);
        handles.push(stack.children(&outer, |scope| {
            let future = scope.handle::<Bucket>("shared");
            let audit = scope.add("shared", Audit { last: future.recorded("id") });
            let source = scope.add("shared", Bucket::new("us"));
            let reader = scope.add("shared", Function { bucket: source.output("id"), memory: 1 });
            (audit, source, reader)
        }));
        stack.add(parent, Bucket::new("eu"));
    }
    let plan = plan(&stack, &providers, &pin, &index, previous, BTreeMap::new()).unwrap();
    assert_eq!(index.rows().count(), 4);
    let mut candidate = 15;
    let bound = plan
        .declarations(&index)
        .unwrap()
        .reserve_with(
            &mut index,
            &pin,
            id(9),
            |_| {
                candidate += 1;
                Ok((id(candidate), instance(candidate)))
            },
            |_| Ok(()),
        )
        .unwrap();
    let current =
        BTreeMap::from([(id(12), json!({"id":"new-a"})), (id(14), json!({"id":"new-b"}))]);
    for ((audit, source, reader), (n, live)) in handles.iter().zip([(14, "new-b"), (12, "new-a")]) {
        let audit = audit.path().unwrap();
        let source = source.path().unwrap();
        let reader = reader.path().unwrap();
        let pos = |path| plan.steps().iter().position(|s| &s.path == path).unwrap();
        assert!(pos(audit) < pos(source) && pos(source) < pos(reader));
        assert!(bound.get(audit).unwrap().upstream.is_empty());
        assert_eq!(bound.get(reader).unwrap().upstream, [id::<ResourceId>(n)]);
        assert_eq!(plan.steps()[pos(source)].action, Action::Replace { delete_first: false });
        assert_eq!(plan.steps()[pos(source)].existing, Some(id(n)));
        assert_eq!(plan.steps()[pos(reader)].unknown.len(), 1);
        assert_eq!(plan.props(&bound, audit, &current).unwrap()["last"], format!("cloud-{n}"));
        assert_eq!(plan.resolve(&bound, reader, &current).unwrap().1["bucket"], live);
        assert!(plan.props(&bound, reader, &BTreeMap::new()).is_err());
    }
}

#[test]
fn updates_pin_stable_fields_but_defer_other_values_and_refuse_scope_drift() {
    let (registry, pin, mut index) = registered();
    let providers = World::default().providers();
    let previous = BTreeMap::from([bucket(&pin, &mut index, 11, None, "db")]);
    let mut stack = Stack::new(pin.binding.address().clone());
    let mut props = Bucket::new("eu");
    props.tags.push("new".into());
    let db = stack.add("db", props);
    let stable = stack.add("id", Function { bucket: db.output("id"), memory: 1 });
    let moving = stack.add("tags", Function { bucket: db.output("tags.0"), memory: 1 });
    stack.output("tag", db.output::<String>("tags.0"));
    let preview = plan(&stack, &providers, &pin, &index, previous, BTreeMap::new()).unwrap();
    let stable = stable.path().unwrap();
    let moving = moving.path().unwrap();
    let steps = preview.steps();
    let known = steps.iter().find(|s| &s.path == stable).unwrap();
    assert_eq!(known.props.as_ref().unwrap()["bucket"], "cloud-11");
    assert_eq!(steps.iter().find(|s| &s.path == moving).unwrap().unknown.len(), 1);
    let bound = preview
        .declarations(&index)
        .unwrap()
        .reserve_with(
            &mut index,
            &pin,
            id(9),
            |path| {
                let n = if path == stable { 12 } else { 13 };
                Ok((id(n), instance(n)))
            },
            |_| Ok(()),
        )
        .unwrap();
    let current = BTreeMap::from([(id(11), json!({"id":"other","tags":["new"]}))]);
    assert!(preview.resolve(&bound, stable, &current).is_err());
    assert_eq!(preview.outputs(&bound, &current).unwrap()["tag"], "new");
    let lease = Lease {
        store: pin.binding.store(),
        holder: "tester".into(),
        ttl_ms: 30000,
        nonce: id(7),
        binding_generation: pin.binding.generation(),
        membership_generation: pin.membership_generation,
        graph_generation: 1,
    };
    let grant = registry.acquire(pin.binding.stage(), lease, || 1000).unwrap();
    preview.check_scope(&registry, &grant, &pin, id(9), || 1001).unwrap();
    let moved = Pin { head: [7; 32], ..pin.clone() };
    assert!(matches!(
        preview.check_scope(&registry, &grant, &moved, id(9), || 1001),
        Err(Error::Stale)
    ));
    assert!(preview.check_scope(&registry, &grant, &pin, id(9), || grant.expires_ms).is_err());
}

#[test]
fn destruction_uses_the_old_graph_and_refuses_missing_rows_or_captured_protection() {
    let (_, pin, mut index) = registered();
    let providers = World::default().providers();
    let stack = Stack::new(pin.binding.address().clone());
    let (data, prior) = bucket(&pin, &mut index, 14, None, "db");
    let (dependent, mut child) = bucket(&pin, &mut index, 11, None, "app");
    child.insert("upstream".into(), Value::Array(vec![Value::Text(data.to_string())]));
    let mut previous = BTreeMap::from([(dependent, child)]);
    let preview = |rows| plan(&stack, &providers, &pin, &index, rows, BTreeMap::new());
    assert!(matches!(preview(previous.clone()), Err(Error::Inventory)));
    previous.insert(data, prior);
    let deletion = preview(previous.clone()).unwrap();
    let steps: Vec<_> = deletion.steps().iter().map(|s| (s.existing, s.action)).collect();
    assert_eq!(steps, [(Some(dependent), Action::Delete), (Some(data), Action::Delete)]);
    let Value::Map(copy) = previous.get_mut(&data).unwrap().get_mut("current").unwrap() else {
        unreachable!()
    };
    let Value::Map(policy) = copy.get_mut("safeguard").unwrap() else { unreachable!() };
    policy.insert("protect".into(), Value::Bool(true));
    assert!(
        matches!(preview(previous), Err(Error::Invalid(message)) if message.contains("protected"))
    );
}
