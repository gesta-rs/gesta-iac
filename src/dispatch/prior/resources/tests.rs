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

fn evidence(n: usize) -> EvidenceId {
    format!("{n:032x}").parse().unwrap()
}

fn assert_shared_right(old: &IndexPlan, new: &IndexPlan) {
    let branch =
        |plan: &IndexPlan| transport::parse(&plan.pages[plan.root.as_ref().unwrap()]).unwrap();
    let before = branch(old);
    let after = branch(new);
    let right = digest(&before["children"][1]["page"]).unwrap();
    assert_eq!(before["children"][1], after["children"][1]);
    assert_ne!(before["children"][0], after["children"][0]);
    assert!(!new.predecessor.contains_key(right));
    assert!(!new.pages.contains_key(right));
}

#[test]
fn point_changes_share_untouched_ownership_and_evidence_pages() {
    let owners: Vec<_> = (1..=512).map(|n| (key(n), Some(1))).collect();
    let old = ownership_index(None, &owners, |_| panic!()).unwrap();
    let new =
        ownership_index(old.root.as_deref(), &[(key(2), Some(2))], |id| Ok(old.pages[id].clone()))
            .unwrap();
    assert_shared_right(&old, &new);
    let frames: Vec<_> = (1..=512).map(|n| (evidence(n), Some(b"sealed".as_slice()))).collect();
    let old = evidence_index(None, &frames, |_| panic!()).unwrap();
    let new =
        evidence_index(old.root.as_deref(), &[(evidence(2), None)], |id| Ok(old.pages[id].clone()))
            .unwrap();
    assert_shared_right(&old, &new);
    let restored = evidence_index(new.root.as_deref(), &[(evidence(2), Some(b"sealed"))], |id| {
        Ok(new.pages[id].clone())
    })
    .unwrap();
    assert_eq!(restored.root, old.root);
}

#[test]
fn removing_last_binding_clears_each_root() {
    let owners = ownership_index(None, &[(key(1), Some(7))], |_| panic!()).unwrap();
    let empty = ownership_index(owners.root.as_deref(), &[(key(1), None)], |id| {
        Ok(owners.pages[id].clone())
    })
    .unwrap();
    assert!(empty.root.is_none() && empty.pages.is_empty());
    let frames = evidence_index(None, &[(evidence(1), Some(b"sealed"))], |_| panic!()).unwrap();
    let empty = evidence_index(frames.root.as_deref(), &[(evidence(1), None)], |id| {
        Ok(frames.pages[id].clone())
    })
    .unwrap();
    assert!(empty.root.is_none() && empty.pages.is_empty());
}

fn prior_page(page: Value) -> (String, Vec<u8>) {
    let bytes = transport::canonical(&page).unwrap();
    (finish(Sha256::new(), &bytes), bytes)
}

#[test]
fn reject_bad_values_even_on_unmodified_rows_of_loaded_leaves() {
    for generation in [json!(0), json!("7")] {
        let (id, bytes) = prior_page(json!({
            "kind":"leaf","entries":[{"key":key(1),"value":generation}]
        }));
        assert!(ownership_index(Some(&id), &[(key(2), Some(1))], |_| Ok(bytes.clone())).is_err());
    }
    let hash = finish(Sha256::new(), b"sealed");
    for value in [
        json!({"length":0,"version":hash}),
        json!({"length":MAX_FRAME + 1,"version":hash}),
        json!({"length":6,"version":"bad"}),
        json!({"length":6,"version":hash,"extra":true}),
    ] {
        let (id, bytes) = prior_page(json!({
            "kind":"leaf","entries":[{"key":evidence(1),"value":value}]
        }));
        assert!(matches!(
            evidence_index(Some(&id), &[(evidence(2), Some(b"sealed"))], |_| Ok(bytes.clone())),
            Err(Error::InvalidIndex)
        ));
    }
}

#[test]
fn reject_loaded_child_crossing_next_separator() {
    let (leaf, bytes) = prior_page(json!({"kind":"leaf","entries":[
        {"key":key(1),"value":1},{"key":key(3),"value":1}
    ]}));
    let (root, branch) = prior_page(json!({"kind":"branch","children":[
        {"first":key(1),"page":leaf},{"first":key(3),"page":finish(Sha256::new(), b"other")}
    ]}));
    assert!(matches!(
        ownership_index(Some(&root), &[(key(2), Some(2))], |id| {
            Ok(if id == root { branch.clone() } else { bytes.clone() })
        }),
        Err(Error::InvalidIndex)
    ));
}
