mod support;

use gesta_iac::{
    Input, Removal, Resource, Stack,
    identity::{ResourceId, ResourceKey, Segment},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use support::{Bucket, Function, stage};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Queue {
    previous: Input<Option<String>>,
}
impl Resource for Queue {
    const TYPE: &'static str = "Fake.Queue";
    type Attrs = ();
}

fn id(n: u8) -> ResourceId {
    format!("{n:032x}").parse().unwrap()
}
fn key(parent: Option<ResourceId>, name: &str) -> ResourceKey {
    ResourceKey::new(parent, Segment::new(Bucket::TYPE, name).unwrap())
}

#[test]
fn a_reordered_evaluation_matches_the_pinned_tree_not_slots_or_root_names() {
    let mut previous = BTreeMap::from([
        (key(None, "a"), id(1)),
        (key(Some(id(1)), "data"), id(2)),
        (key(None, "data"), id(3)),
    ]);
    let evaluate = |order: [&str; 2], tree: &BTreeMap<_, _>| {
        let mut stack = Stack::new(stage());
        for name in order {
            let parent = stack.handle::<Bucket>(name);
            stack.children(&parent, |scope| {
                let child = scope.handle::<Bucket>("data");
                scope.add("data", Queue { previous: child.recorded("name") });
                scope.add("data", Bucket::new(if name == "a" { "eu" } else { "us" }));
                scope.add("reader", Function { bucket: child.output("id"), memory: 1 });
            });
            stack.add(name, Bucket::new("eu"));
        }
        assert!(stack.check_legacy_layout().is_err());
        for (parent, region) in [("a", "eu"), ("b", "us")] {
            let path = format!("Fake.Bucket={parent}/Fake.Bucket=data").parse().unwrap();
            let bucket = stack.declared(&path).unwrap();
            assert_eq!(bucket.resource_type, Bucket::TYPE);
            assert_eq!(bucket.props["region"], region);
        }
        let matches = stack.match_declarations(tree).unwrap();
        matches
            .into_iter()
            .map(|item| {
                let props = &item.resource.props;
                if let Some(parent) = item.parent {
                    let target = format!("{parent}/Fake.Bucket=data");
                    if item.resource.resource_type == Queue::TYPE {
                        assert!(item.upstream.is_empty());
                        assert_eq!(props["previous"]["$gesta:ref"]["target"], target);
                    } else if item.resource.resource_type == Function::TYPE {
                        assert_eq!(props["bucket"]["$gesta:ref"]["target"], target);
                        assert_eq!(item.upstream, &[target.parse().unwrap()]);
                    }
                }
                (item.path.to_string(), (item.existing, props.clone()))
            })
            .collect::<BTreeMap<_, _>>()
    };
    let first = evaluate(["a", "b"], &previous);
    assert_eq!(first, evaluate(["b", "a"], &previous));
    assert_eq!(first["Fake.Bucket=a/Fake.Bucket=data"].0, Some(id(2)));
    assert_eq!(first["Fake.Bucket=b/Fake.Bucket=data"].0, None);
    assert_eq!(first["Fake.Bucket=a/Fake.Queue=data"].0, None);
    previous.insert(key(None, "b"), id(4));
    previous.insert(key(Some(id(4)), "data"), id(5));
    let retry = evaluate(["b", "a"], &previous);
    assert_eq!(retry["Fake.Bucket=b/Fake.Bucket=data"].0, Some(id(5)));
    assert_eq!(retry["Fake.Bucket=a/Fake.Bucket=data"], first["Fake.Bucket=a/Fake.Bucket=data"]);
}

#[test]
fn same_named_parents_match_children_by_parent_id_and_reject_only_exact_duplicates() {
    let mut stack = Stack::new(stage());
    let bucket = stack.add("root", Bucket::new("eu"));
    let queue = stack.add("root", Queue { previous: bucket.recorded("name") });
    stack.children(&queue, |scope| scope.add("data", Bucket::new("us")));
    stack.children(&bucket, |scope| scope.add("data", Bucket::new("eu")));

    let previous = BTreeMap::from([
        (key(None, "root"), id(1)),
        (ResourceKey::new(None, Segment::new(Queue::TYPE, "root").unwrap()), id(2)),
        (key(Some(id(1)), "data"), id(3)),
        (key(Some(id(2)), "data"), id(4)),
    ]);
    let matches = stack.match_declarations(&previous).unwrap();
    let children: BTreeMap<_, _> = matches
        .iter()
        .filter_map(|item| Some((item.parent?.to_string(), item.existing)))
        .collect();
    assert_eq!(children["Fake.Bucket=root"], Some(id(3)));
    assert_eq!(children["Fake.Queue=root"], Some(id(4)));

    stack.children(&queue, |scope| scope.add("data", Bucket::new("eu")));
    let errors = stack.match_declarations(&previous).unwrap_err();
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("declared twice at Fake.Queue=root/Fake.Bucket=data"));
}

#[test]
fn abandoning_a_program_invalidates_every_use_of_its_handles() {
    let stale = Stack::new(stage()).add("data", Bucket::new("eu"));
    let mut stack = Stack::new(stage());
    stack.add("data", Bucket::new("eu"));
    stack.protect(&stale);
    stack.retain(&stale);
    stack.output("old", stale.output::<String>("id"));
    stack.add("reader", Function { bucket: stale.output("id"), memory: 1 });
    stack.add("queue", Queue { previous: stale.recorded("name") });
    stack.children(&stale, |scope| scope.add("orphan", Bucket::new("eu")));
    assert_eq!(stack.resources().len(), 1);
    assert_eq!(stack.resources()[0].removal, Removal::Destroy);
    let errors = stack.match_declarations(&BTreeMap::new()).unwrap_err();
    assert_eq!(errors.len(), 6, "{errors:?}");
    assert!(errors.iter().all(|e| e.contains("foreign") || e.contains("another evaluation")));
}

#[test]
fn same_named_roots_have_distinct_policies_and_forward_slots() {
    let mut stack = Stack::new(stage());
    let future = stack.handle::<Bucket>("api/log");
    let queue = stack.add("api/log", Queue { previous: future.recorded("name") });
    let path = "Fake.Bucket=api%2Flog".parse().unwrap();
    assert!(stack.declared(&path).is_none());
    assert!(stack.check_legacy_layout().is_err());
    assert!(
        stack.match_declarations(&BTreeMap::new()).unwrap_err()[0]
            .contains("Fake.Bucket=api%2Flog")
    );
    stack.add("api/log", Bucket::new("eu"));
    stack.protect(&future);
    stack.retain(&queue);
    assert_eq!(stack.declared(&path).unwrap().removal, Removal::Protect);
    let matches = stack.match_declarations(&BTreeMap::new()).unwrap();
    assert_eq!(matches[0].resource.removal, Removal::Protect);
    assert_eq!(matches[1].resource.removal, Removal::Retain);
    assert!(stack.check_legacy_layout().is_err());
    stack.add("api/log", Bucket::new("us"));
    assert!(stack.match_declarations(&BTreeMap::new()).unwrap_err()[0].contains("declared twice"));
}

#[test]
fn a_forward_child_cannot_read_a_legacy_root_with_the_same_name() {
    let mut stack = Stack::new(stage());
    let parent = stack.add("a", Bucket::new("eu"));
    stack.add("data", Bucket::new("us"));
    stack.check_legacy_layout().unwrap();
    let child = stack.children(&parent, |scope| scope.handle::<Bucket>("data"));
    stack.add("queue", Queue { previous: child.recorded("name") });
    assert!(stack.check_legacy_layout().is_err());
}

#[test]
fn a_nested_scope_cannot_extend_a_different_subtree() {
    let mut stack = Stack::new(stage());
    let a = stack.add("a", Bucket::new("eu"));
    let b = stack.add("b", Bucket::new("eu"));
    stack.children(&a, |scope| {
        let child = scope.add("data", Bucket::new("eu"));
        scope.children(&child, |nested| nested.add("allowed", Bucket::new("eu")));
        scope.children(&b, |nested| nested.add("escape", Bucket::new("eu")));
    });
    assert!(stack.errors()[0].contains("escape"));
    assert!(stack.resources().iter().any(|r| r.fqn == "allowed"));
    assert!(!stack.resources().iter().any(|r| r.fqn == "escape"));
}
