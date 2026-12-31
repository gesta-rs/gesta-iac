use super::*;
fn key(n: usize) -> ResourceId {
    format!("{n:032x}").parse().unwrap()
}
fn insert(n: usize) -> Change<'static> {
    (key(n), Some(b"resource"))
}
fn seed(n: usize) -> ResourceIndexPlan<'static> {
    ResourceIndexPlan::build(None, &(1..=n).map(insert).collect::<Vec<_>>(), |_| panic!()).unwrap()
}
fn apply(prior: &ResourceIndexPlan<'_>, batch: &[Change<'static>]) -> ResourceIndexPlan<'static> {
    ResourceIndexPlan::build(prior.root.as_deref(), batch, |id| Ok(prior.pages[id].clone()))
        .unwrap()
}
#[test]
fn split_merge_and_empty_root_preserve_order() {
    let original = seed(256);
    let split = apply(&original, &[insert(257)]);
    assert_eq!(split.pages.len(), 3);
    assert_eq!(split.root, seed(257).root);
    let merged = apply(&split, &[(key(257), None)]);
    assert_eq!(merged.root, original.root);
    assert_eq!(merged.removed, BTreeSet::from([key(257)]));
    assert_eq!(merged.pages.len(), 1);
    assert!(merged.versions.is_empty());
    let empty = apply(&split, &(1..=258).map(|n| (key(n), None)).collect::<Vec<_>>());
    assert_eq!(empty.removed.len(), 257);
    assert!(empty.root.is_none() && empty.pages.is_empty());
}
#[test]
fn moved_separator_proves_the_unchanged_left_neighbor() {
    let original = seed(768);
    let changed = apply(&original, &[(key(257), None), insert(769)]);
    assert_eq!(changed.predecessor.len(), 4);
    let mut keys = Vec::new();
    assert!(
        !super::super::visit_range(
            &json!(changed.root),
            None,
            |id| Ok(changed.pages.get(id).unwrap_or_else(|| &original.pages[id]).clone()),
            |id, _, _| {
                keys.push(id);
                Ok(true)
            }
        )
        .unwrap()
    );
    assert_eq!(keys, (1..=769).filter(|&n| n != 257).map(key).collect::<Vec<_>>());
}
#[test]
fn reject_ambiguous_batches_and_corrupt_predecessors() {
    for batch in [[insert(1), insert(1)], [insert(2), insert(1)]] {
        assert!(matches!(
            ResourceIndexPlan::build(None, &batch, |_| panic!()),
            Err(Error::InvalidIndex)
        ));
    }
    let old = seed(1);
    assert!(matches!(
        ResourceIndexPlan::build(old.root.as_deref(), &[insert(2)], |_| Ok(vec![])),
        Err(Error::InvalidIndex)
    ));
    let unchanged = apply(&old, &[(key(2), None)]);
    assert_eq!(unchanged.root, old.root);
    assert!(unchanged.removed.is_empty());
}
