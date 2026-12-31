use super::*;
use crate::registry::local::tests::Root;
use serde_json::json;
use sha2::{Digest, Sha256};

fn hash(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut id = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(id, "{byte:02x}").unwrap();
    }
    id
}
fn put(set: &mut Objects, bytes: &[u8]) -> String {
    let id = hash(bytes);
    set.insert(id.clone(), transport::encode(bytes).unwrap(), Vec::new());
    id
}

// Submit just the changed path, as a copy-on-write uploader does. The other
// leaves are represented by their original digests, not 10,000 file writes.
fn path(revision: u8) -> (Objects, String) {
    let mut objects = Objects::default();
    let mut branches = Vec::new();
    let mut changed = String::new();
    for first in (0usize..10_000).step_by(256) {
        let mut touched = false;
        let mut rows = Vec::new();
        for n in first..(first + 256).min(10_000) {
            let mut bytes = n.to_be_bytes().to_vec();
            bytes.push(if n == 5000 { revision } else { 0 });
            let version = if n == 5000 {
                touched = true;
                changed = put(&mut objects, &bytes);
                changed.clone()
            } else {
                hash(&bytes)
            };
            rows.push(
                json!({"key":format!("{n:032x}"),"value":{"length":bytes.len(),"version":version}}),
            );
        }
        let leaf = transport::canonical(&json!({"kind":"leaf","entries":rows})).unwrap();
        let page = if touched { put(&mut objects, &leaf) } else { hash(&leaf) };
        branches.push(json!({"first":format!("{first:032x}"),"page":page}));
    }
    put(
        &mut objects,
        &transport::canonical(&json!({"kind":"branch","children":branches})).unwrap(),
    );
    (objects, changed)
}

#[test]
fn repeated_path_writes_no_immutable_files() {
    let root = Root::new();
    let stage = "00000000000000000000000000000005".parse().unwrap();
    let mut live = std::collections::BTreeSet::new();
    for (revision, expected) in [(0, 3), (1, 3), (1, 0)] {
        let (uploads, version) = path(revision);
        let changes =
            prepare_sets(&root.0, std::iter::once((stage, &uploads)), |_, id| live.contains(id))
                .unwrap();
        let files = directory(&root.0, stage);
        let added = fs::read_dir(&files)
            .unwrap()
            .map(|file| file.unwrap().file_name().into_string().unwrap())
            .filter(|id| !live.contains(id))
            .collect::<Vec<_>>();
        assert_eq!(added.len(), expected);
        assert_eq!(added.contains(&version), expected > 0);
        assert_eq!(changes.is_some(), expected > 0);
        if changes.is_some() {
            fs::remove_file(root.0.join(JOURNAL)).unwrap();
        }
        live.extend(added);
        println!(
            "revision {revision}: {} payload and {} index writes",
            usize::from(expected > 0),
            expected.saturating_sub(1)
        );
    }
}
