mod support;

use gesta_iac::{
    Input, Resource, Stack, StoreError,
    identity::{InstanceId, OperationId, ResourceId, ResourceKey, ResourcePath, Segment},
    reservation::{DeclarationIndex, Error, Pin, Row, Status},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, fs, io::Write};
use support::{Bucket, TempDir};

fn cases() -> impl Iterator<Item = Value> {
    include_str!("fixtures/m32-1/v9/registry.jsonl")
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
}
fn pin() -> Pin {
    let first = cases().find(|case| case["case"] == "register-first").unwrap();
    Pin {
        binding: serde_json::from_value(first["expect"]["ok"].clone()).unwrap(),
        head: [4; 32],
        membership_generation: 3,
        ownership_epoch: 1,
    }
}
fn op(n: u8) -> OperationId {
    format!("{n:032x}").parse().unwrap()
}
fn id(n: u8) -> ResourceId {
    format!("{n:032x}").parse().unwrap()
}
fn instance(n: u8) -> InstanceId {
    char::from(b'a' + n).to_string().repeat(16).parse().unwrap()
}
fn row(value: &Value) -> Row {
    serde_json::from_value(value.clone()).unwrap()
}

#[test]
fn stage_transitions_follow_v9_registry_rows() {
    let mut checked = 0;
    for case in cases() {
        let input = &case["input"];
        let expected = &case["expect"];
        let mut index = DeclarationIndex::new(pin().binding.stage());
        let result = match case["check"].as_str().unwrap() {
            "reserve_declaration" => {
                for parent in input["parents"].as_array().unwrap() {
                    let parent = Row::reserved(
                        pin().binding.stage(),
                        ResourceKey::new(None, Segment::new("Bank.Service", "parent").unwrap()),
                        op(10),
                        serde_json::from_value(parent.clone()).unwrap(),
                        None,
                    );
                    index.reserve(parent).unwrap();
                }
                index.reserve(row(&input["existing"])).unwrap();
                let candidate = row(&input["candidate"]);
                index.reserve(candidate.clone()).map(|inserted| {
                    assert!(inserted);
                    assert!(!index.reserve(candidate.clone()).unwrap());
                    serde_json::to_value(index.lookup(candidate.key()).unwrap()).unwrap()
                })
            }
            "publish_declaration" | "retire_declaration" => {
                let saved = row(&input["reserved"]);
                index.reserve(saved.clone()).unwrap();
                let operation = serde_json::from_value(input["operation"].clone()).unwrap();
                let resource = serde_json::from_value(input["resource"].clone()).unwrap();
                if case["check"] == "publish_declaration" {
                    index
                        .publish(operation, resource)
                        .map(|value| serde_json::to_value(value).unwrap())
                } else {
                    let answer = index.abort(operation, resource);
                    if answer.is_err() {
                        assert_eq!(index.lookup(saved.key()), Some(&saved));
                    }
                    answer.map(|()| {
                        assert!(index.lookup(saved.key()).is_none());
                        let (retired, owner) = index.retired().next().unwrap();
                        assert_eq!(owner, operation);
                        json!({"key":null,"retired":retired})
                    })
                }
            }
            _ => continue,
        };
        let actual = match result {
            Ok(value) => json!({"ok":value}),
            Err(error) => json!({"error":error.to_string()}),
        };
        assert_eq!(&actual, expected, "{}", case["case"]);
        checked += 1;
    }
    assert_eq!(checked, 6);
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Queue {
    current: Input<String>,
    before: Input<Option<String>>,
}
impl Resource for Queue {
    const TYPE: &'static str = "Fake.Queue";
    type Attrs = ();
}

fn tree(reverse: bool) -> Stack {
    let mut stack = Stack::new(pin().binding.address().clone());
    let mut children = Vec::new();
    for name in if reverse { ["b", "a"] } else { ["a", "b"] } {
        let parent = stack.handle::<Bucket>(name);
        let bucket = stack.children(&parent, |scope| scope.add("data", Bucket::new("eu")));
        stack.add(name, Bucket::new("us"));
        children.push((name, bucket));
    }
    children.sort_by_key(|(name, _)| *name);
    stack.add(
        "data",
        Queue { current: children[1].1.output("id"), before: children[0].1.recorded("id") },
    );
    stack
}

#[test]
fn reopen_before_and_after_every_write_preserves_parent_and_instance_ids() {
    let pin = pin();
    for cut in 0..5 {
        for after in [false, true] {
            let dir = TempDir::new("reservations");
            fs::create_dir(&*dir).unwrap();
            let mut index = DeclarationIndex::new(pin.binding.stage());
            let stack = tree(false);
            let preview = index.plan(&pin, &stack).unwrap();
            assert_eq!(preview.declarations().len(), 5);
            assert_eq!(index.rows().count(), 0);
            let mut written = 0;
            let crash = || StoreError::Io { at: "stage".into(), message: "interrupted".into() };
            let result = preview.reserve(&mut index, &pin, op(1), |entry| {
                if written == cut && !after {
                    return Err(crash());
                }
                let mut file =
                    fs::File::create_new(dir.join(entry.resource().to_string())).unwrap();
                file.write_all(&serde_json::to_vec(entry).unwrap()).unwrap();
                file.sync_all().unwrap();
                written += 1;
                if written == cut + 1 && after {
                    return Err(crash());
                }
                Ok(())
            });
            assert!(matches!(result, Err(Error::Store(_))));
            drop(index);
            let saved: Vec<Row> = fs::read_dir(&*dir)
                .unwrap()
                .map(|entry| {
                    serde_json::from_slice(&fs::read(entry.unwrap().path()).unwrap()).unwrap()
                })
                .collect();
            assert_eq!(saved.len(), cut + usize::from(after));
            let mut reopened =
                DeclarationIndex::restore(pin.binding.stage(), saved.iter().cloned(), []).unwrap();
            let retry = tree(true);
            let bound = reopened
                .plan(&pin, &retry)
                .unwrap()
                .reserve(&mut reopened, &pin, op(1), |entry| {
                    fs::File::create_new(dir.join(entry.resource().to_string()))
                        .unwrap()
                        .write_all(&serde_json::to_vec(entry).unwrap())
                        .unwrap();
                    Ok(())
                })
                .unwrap();
            assert_eq!(fs::read_dir(&*dir).unwrap().count(), 5);
            assert_eq!(bound.entries().count(), 5);
            for original in &saved {
                assert_eq!(reopened.lookup(original.key()), Some(original));
            }
            let parent = bound.get(&"Fake.Bucket=b".parse().unwrap()).unwrap();
            let child = bound.get(&"Fake.Bucket=b/Fake.Bucket=data".parse().unwrap()).unwrap();
            assert_eq!(child.parent, Some(parent.resource));
            let queue: ResourcePath = "Fake.Queue=data".parse().unwrap();
            assert_eq!(bound.get(&queue).unwrap().upstream, [child.resource]);
            let current = BTreeMap::from([(child.resource, json!({"id":"right"}))]);
            assert_eq!(
                bound.props(&queue, &BTreeMap::new(), &current, |_| None).unwrap(),
                json!({"current":"right","before":null})
            );
            let again = reopened
                .plan(&pin, &retry)
                .unwrap()
                .reserve_with(
                    &mut reopened,
                    &pin,
                    op(1),
                    |_| panic!("replay allocated"),
                    |_| panic!("replay wrote"),
                )
                .unwrap();
            assert_eq!(again.get(&queue).unwrap().instance, bound.get(&queue).unwrap().instance);
        }
    }
}

#[test]
fn recorded_attributes_read_only_the_previous_logical_resource() {
    let pin = pin();
    let mut index = DeclarationIndex::new(pin.binding.stage());
    let stack = tree(false);
    let first =
        index.plan(&pin, &stack).unwrap().reserve(&mut index, &pin, op(1), |_| Ok(())).unwrap();
    for item in first.entries() {
        index.publish(op(1), item.resource).unwrap();
    }
    let second = index
        .plan(&pin, &stack)
        .unwrap()
        .reserve(&mut index, &pin, op(2), |_| panic!("existing keys were reserved again"))
        .unwrap();
    let a = second.get(&"Fake.Bucket=a/Fake.Bucket=data".parse().unwrap()).unwrap().resource;
    let b = second.get(&"Fake.Bucket=b/Fake.Bucket=data".parse().unwrap()).unwrap().resource;
    let attrs = |x, y| BTreeMap::from([(a, json!({"id":x})), (b, json!({"id":y}))]);
    let queue = "Fake.Queue=data".parse().unwrap();
    assert_eq!(
        second.props(&queue, &attrs("a0", "b0"), &attrs("a1", "b1"), |_| None).unwrap(),
        json!({"before":"a0","current":"b1"})
    );
    assert!(matches!(
        second.props(&queue, &attrs("a0", "b0"), &BTreeMap::new(), |_| None),
        Err(Error::Unresolved(_))
    ));
}

#[test]
fn stale_pins_and_candidate_collisions_fail_before_any_write() {
    let original = pin();
    let mut index = DeclarationIndex::new(original.binding.stage());
    let stack = tree(false);
    for field in 0..4 {
        let mut changed = original.clone();
        match field {
            0 => changed.head[0] ^= 1,
            1 => changed.ownership_epoch += 1,
            2 => changed.membership_generation += 1,
            _ => {
                let mut binding = json!(changed.binding);
                binding["binding_generation"] = json!(2);
                changed.binding = serde_json::from_value(binding).unwrap();
            }
        }
        let plan = index.plan(&original, &stack).unwrap();
        assert_eq!(
            plan.reserve_with(
                &mut index,
                &changed,
                op(2),
                |_| panic!("allocated"),
                |_| panic!("wrote")
            )
            .unwrap_err(),
            Error::Stale
        );
    }
    for duplicate_id in [true, false] {
        let mut n = 0;
        let result = index.plan(&original, &stack).unwrap().reserve_with(
            &mut index,
            &original,
            op(2),
            |_| {
                n += 1;
                Ok(if duplicate_id { (id(1), instance(n)) } else { (id(n), instance(2)) })
            },
            |_| panic!("wrote"),
        );
        assert_eq!(result.unwrap_err(), Error::Collision);
        assert_eq!(index.rows().count(), 0);
    }
}

#[test]
fn wrong_parents_and_incomplete_rows_cannot_enter_the_index() {
    let stage = pin().binding.stage();
    let make = |parent, n, operation| {
        Row::reserved(
            stage,
            ResourceKey::new(parent, Segment::new("Fake.Bucket", "data").unwrap()),
            op(operation),
            id(n),
            Some(instance(n)),
        )
    };
    let root = make(None, 1, 1);
    let child = make(Some(id(1)), 2, 1);
    let mut index = DeclarationIndex::new(stage);
    assert_eq!(index.reserve(child.clone()), Err(Error::Parent));
    index.reserve(root.clone()).unwrap();
    assert_eq!(index.reserve(make(Some(id(1)), 2, 2)), Err(Error::Parent));
    index.reserve(child.clone()).unwrap();
    assert_eq!(index.publish(op(1), id(2)), Err(Error::Parent));
    assert_eq!(index.abort(op(1), id(1)), Err(Error::Parent));
    assert_eq!(
        DeclarationIndex::restore(stage, [make(Some(id(2)), 1, 1), child.clone()], []).unwrap_err(),
        Error::Parent
    );
    let mut restored = DeclarationIndex::restore(stage, [child, root.clone()], []).unwrap();
    restored.abort(op(1), id(2)).unwrap();
    assert_eq!(restored.publish(op(1), id(1)), Err(Error::Retired));
    restored.abort(op(1), id(1)).unwrap();
    assert!(restored.rows().next().is_none());
    for field in ["instance", "parent"] {
        let mut bad = json!(root);
        let object = if field == "parent" { &mut bad["key"] } else { &mut bad };
        object.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<Row>(bad).is_err());
    }
}

#[test]
fn abort_tombstones_survive_reopen_and_never_release_a_reused_key() {
    let stage = pin().binding.stage();
    let key = ResourceKey::new(None, Segment::new("Cloudflare.Queue", "archive").unwrap());
    let mut index = DeclarationIndex::new(stage);
    let row = |opn, n| Row::reserved(stage, key.clone(), op(opn), id(n), Some(instance(n)));
    index.reserve(row(1, 1)).unwrap();
    index.abort(op(1), id(1)).unwrap();
    let mut index = DeclarationIndex::restore(stage, [], index.retired()).unwrap();
    assert_eq!(index.reserve(row(2, 1)), Err(Error::Retired));
    assert_eq!(index.reserve(row(1, 2)), Err(Error::Retired));
    index.reserve(row(2, 2)).unwrap();
    index.abort(op(1), id(1)).unwrap();
    assert_eq!(index.abort(op(1), id(2)), Err(Error::Mismatch));
    assert_eq!(index.lookup(&key), Some(&row(2, 2)));
    assert_eq!(index.publish(op(2), id(2)).unwrap().status(), Status::Published);
    assert_eq!(index.abort(op(2), id(2)), Err(Error::Mismatch));
}
