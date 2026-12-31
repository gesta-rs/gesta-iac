use super::*;
use crate::registry::capacity::journal::version;
use serde_json::json;
use std::cell::Cell;

fn id(n: usize) -> ResourceId {
    format!("{n:032x}").parse().unwrap()
}
fn pin() -> PinId {
    "00000000000000000000000000000037".parse().unwrap()
}
fn put(objects: &mut BTreeMap<String, Vec<u8>>, page: Value) -> Value {
    let bytes = transport::canonical(&page).unwrap();
    let hash = version(&bytes);
    objects.insert(hash.clone(), bytes);
    Value::String(hash)
}
fn row(n: usize, bytes: &[u8]) -> Value {
    json!({"key":id(n),"value":{"length":bytes.len(),"version":version(bytes)}})
}

#[test]
fn seeks_across_leaf_boundaries_without_reading_the_prefix() {
    let mut objects = BTreeMap::new();
    let mut children = Vec::new();
    for first in (0usize..1024).step_by(64) {
        let entries = (first..first + 64)
            .map(|n| {
                let bytes = n.to_be_bytes();
                objects.insert(version(&bytes), bytes.to_vec());
                row(n, &bytes)
            })
            .collect::<Vec<_>>();
        let page = put(&mut objects, json!({"kind":"leaf","entries":entries}));
        children.push(json!({"first":id(first),"page":page}));
    }
    let root = put(&mut objects, json!({"kind":"branch","children":children}));
    let reads = Cell::new(0);
    let read = |key: &str| {
        reads.set(reads.get() + 1);
        Ok(objects[key].clone())
    };
    let page = resource_page(&root, pin(), Some(id(702)), 256, read).unwrap();
    assert_eq!(reads.get(), 1 + 5 + 256);
    assert_eq!(page.entries.len(), 256);
    for (i, (key, bytes)) in page.entries.iter().enumerate() {
        assert_eq!(*key, id(i + 703));
        assert_eq!(bytes.as_slice(), (i + 703).to_be_bytes());
    }
    let next = page.next.unwrap();
    assert_eq!(next, ResourceCursor { pin: pin(), after: id(958) });
    let last = resource_page(&root, next.pin, Some(next.after), 1, read).unwrap();
    assert_eq!(last.entries[0].0, id(959));
    let tail = resource_page(&root, pin(), Some(last.next.unwrap().after), 64, read).unwrap();
    assert_eq!(tail.entries.first().unwrap().0, id(960));
    assert_eq!(tail.entries.last().unwrap().0, id(1023));
    assert_eq!(tail.next, None);
    assert!(resource_page(&root, pin(), Some(id(1023)), 1, read).unwrap().entries.is_empty());
    assert!(resource_page(&Value::Null, pin(), None, 1, |_| panic!()).unwrap().entries.is_empty());
}

#[test]
fn sparse_availability_skips_unrelated_subtrees_and_requires_authentic_marks() {
    let mut objects = BTreeMap::new();
    let leaf = |n| json!({"kind":"leaf","entries":[{"key":id(n),"value":true}]});
    let first = put(&mut objects, leaf(2));
    let last = put(&mut objects, leaf(8));
    let omitted = version(b"unrelated");
    let root = put(
        &mut objects,
        json!({"kind":"branch","children":[
            {"first":id(2),"page":first},{"first":id(5),"page":omitted},{"first":id(8),"page":last}
        ]}),
    );
    let entries = [1, 2, 3, 8, 9].map(|n| (id(n), ()));
    let mut reads = 0;
    let mut marks = Vec::new();
    dispatch::visit_unavailable(
        &root,
        &entries,
        |hash| {
            reads += 1;
            Ok(objects[hash].clone())
        },
        |id| marks.push(id),
    )
    .unwrap();
    assert_eq!(marks, [id(2), id(8)]);
    assert_eq!(reads, 3);
    let invalid = put(&mut objects, json!({"kind":"leaf","entries":[{"key":id(2),"value":false}]}));
    for bad in [&invalid, &first] {
        assert_eq!(
            dispatch::visit_unavailable(
                bad,
                &entries,
                |_| Ok(objects[invalid.as_str().unwrap()].clone()),
                |_| panic!()
            ),
            Err(Denied::InvalidIndex)
        );
    }
}

#[test]
fn byte_limit_defers_the_next_frame_without_fetching_it() {
    let mut objects = BTreeMap::new();
    let large = vec![7; MAX_FRAME - 1];
    let root = put(
        &mut objects,
        json!({"kind":"leaf","entries":[row(1,&large),row(2,b"ab"),row(3,b"z")]}),
    );
    objects.insert(version(&large), large);
    let page = resource_page(&root, pin(), None, 256, |key| Ok(objects[key].clone())).unwrap();
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.entries[0].1.len(), MAX_FRAME - 1);
    objects.insert(version(b"ab"), b"ab".to_vec());
    objects.insert(version(b"z"), b"z".to_vec());
    let tail = resource_page(&root, pin(), Some(page.next.unwrap().after), 256, |key| {
        Ok(objects[key].clone())
    })
    .unwrap();
    assert_eq!(tail.entries, [(id(2), b"ab".to_vec()), (id(3), b"z".to_vec())]);
    assert_eq!(tail.next, None);
}

#[test]
fn refuses_substitution_and_a_child_crossing_its_separator() {
    let mut objects = BTreeMap::new();
    objects.insert(version(b"x"), b"x".to_vec());
    let leaf = put(&mut objects, json!({"kind":"leaf","entries":[row(1,b"x"),row(3,b"x")]}));
    let root = put(
        &mut objects,
        json!({"kind":"branch","children":[{"first":id(1),"page":leaf},{"first":id(3),"page":leaf}]}),
    );
    assert_eq!(
        resource_page(&root, pin(), None, 1, |k| Ok(objects[k].clone())),
        Err(Denied::InvalidIndex)
    );
    assert_eq!(
        resource_page(&leaf, pin(), None, 1, |_| Ok(b"{}".to_vec())),
        Err(Denied::InvalidIndex)
    );
    objects.insert(version(b"x"), b"y".to_vec());
    assert_eq!(
        resource_page(&leaf, pin(), None, 1, |k| Ok(objects[k].clone())),
        Err(Denied::InvalidIndex)
    );
}
