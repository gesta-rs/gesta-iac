use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fmt::Write, fs, path::Path};

const PIN: &str = "31a3ac73575215f9f51b3d734c42977a015072e5f2d637ef935fa582c3aca248";

fn sha256(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(64);
    for byte in Sha256::digest(bytes) {
        write!(hex, "{byte:02x}").unwrap();
    }
    hex
}

#[test]
fn frozen_m32_core() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/m32-1/v9");
    let bytes = fs::read(dir.join("manifest.json")).unwrap();
    assert_eq!(sha256(&bytes), PIN);
    let manifest: Value = serde_json::from_slice(&bytes).unwrap();
    let files = manifest["files"].as_object().unwrap();
    let mut cases = BTreeSet::new();
    let mut references = Vec::new();
    assert_eq!(fs::read_dir(&dir).unwrap().count(), files.len() + 1);
    for (name, spec) in files {
        let data = fs::read_to_string(dir.join(name)).unwrap();
        assert_eq!(sha256(data.as_bytes()), spec["sha256"], "{name}");
        if let Some(group) = name.strip_suffix(".jsonl") {
            let start = cases.len();
            for line in data.lines() {
                let case: Value = serde_json::from_str(line).unwrap();
                let id = format!("{group}/{}", case["case"].as_str().unwrap());
                if group == "scenarios" {
                    for step in case["input"]["steps"].as_array().unwrap() {
                        if let Some(target) = step.get("run") {
                            references.push((id.clone(), target.as_str().unwrap().to_owned()));
                        }
                    }
                }
                assert!(cases.insert(id));
            }
            assert_eq!(spec["cases"], cases.len() - start, "{name}");
        } else {
            let table: Value = serde_json::from_str(&data).unwrap();
            assert_eq!(spec["objects"], table.as_object().unwrap().len(), "{name}");
        }
    }
    for (source, target) in references {
        assert!(cases.contains(&target), "{source}: unknown case {target}");
    }
}
