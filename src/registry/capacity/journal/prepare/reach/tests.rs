use super::super::{Candidates, inventory::Walk};
use super::*;
use crate::dispatch::{CheckpointProof, CopyObservation, DeletionProof, ordered_root};
use serde_json::json;

fn owner(n: u8) -> Owner {
    serde_json::from_value(json!({
        "kind":"provider","type":"Cloudflare.Queue","owner_generation":n,
        "resource":format!("{n:032x}"),"stage":format!("{:032x}",5),"operation":format!("{:032x}",10),
        "instances":[{"id":format!("abcdefghijklmno{n}"),"evidence":format!("{:032x}",n+40)}]
    })).unwrap()
}
fn reference(bytes: &[u8]) -> Value {
    json!({"length":bytes.len(),"version":version(bytes)})
}
fn leaf(p: &mut Prepared, rows: Vec<Value>) -> Value {
    let bytes = transport::canonical(&json!({"kind":"leaf","entries":rows})).unwrap();
    let mut remaining = u64::MAX;
    p.pin(&bytes, &mut remaining).unwrap();
    json!(version(&bytes))
}

#[test]
fn interleaved_deletions_and_update_share_one_inventory() {
    let left = owner(2);
    let kept = owner(3);
    let right = owner(4);
    let owners = [&left, &kept, &right];
    let mut p = Prepared {
        retained: Default::default(),
        manifest: Value::Null,
        checkpoint: Value::Null,
        head: Value::Null,
        walk: Walk::new(&version(b"inventory")),
        verified: None,
        swap: None,
        installed: None,
        published_dirty: None,
        prior_owners: BTreeMap::new(),
        pins: Default::default(),
        readers: BTreeMap::new(),
    };
    let row = |o: &Owner, v: Value| json!({"key":o.resource(),"value":v});
    let evidence = |o: &Owner| json!({"key":o.instances()[0].evidence,"value":reference(&[o.generation() as u8])});
    let old_evidence = leaf(&mut p, owners.iter().map(|o| evidence(o)).collect());
    let base = json!({"roots":{
        "availability":null,"evidence":old_evidence,
        "ownership":leaf(&mut p,owners.iter().map(|o|row(o,json!(o.generation()))).collect()),
        "resources":leaf(&mut p,owners.iter().map(|o|row(o,reference(b"old"))).collect())
    }});
    let new_resources = leaf(&mut p, vec![row(&kept, reference(b"changed"))]);
    let new_ownership = leaf(&mut p, vec![row(&kept, json!(3))]);
    let new_evidence = leaf(&mut p, vec![evidence(&kept)]);
    p.head = json!({"roots":{"resources":new_resources,"ownership":new_ownership,"evidence":new_evidence,"availability":null}});
    p.checkpoint = json!({"evidence_root":old_evidence});
    let delta = leaf(
        &mut p,
        vec![
            row(&left, json!({"before":left,"after":null})),
            row(&right, json!({"before":right,"after":null})),
        ],
    );
    p.manifest = json!({"delta_root":delta});
    let observed = [ObservedCandidate {
        before: Some(&kept),
        after: &kept,
        proof: CheckpointProof {
            head: &[],
            checkpoint: &[],
            pages: &[],
            cleanup_prior: None,
            resource: b"changed",
            observations: &[CopyObservation { evidence: &[3], physical_id: "queue" }],
        },
    }];
    let members = owners.iter().map(|o| o.resource()).collect();
    let affected = |before: &[Owner]| {
        Candidates {
            registered: None,
            observed: &observed,
            deleted: Some(DeletionProof { before, head: &[], checkpoint: &[], pages: &[] }),
        }
        .affected(&members, &BTreeMap::new())
    };
    assert_eq!(affected(&[right.clone(), left.clone()]), Err(Denied::Blocked));
    assert_eq!(affected(&[left.clone(), kept.clone()]), Err(Denied::Blocked));
    let expected = ordered_root(owners.iter().map(|o| (o.resource(), o.generation()))).unwrap();
    let deleted = [left, right];
    assert_eq!(affected(&deleted), Ok(expected));
    let reach = collect(&base, &p, &observed, &deleted, &BTreeMap::new(), None).unwrap();
    let mut pages = [new_resources, new_ownership, delta].map(|id| id.as_str().unwrap().to_owned());
    pages.sort();
    assert_eq!(reach.pages, pages);
    assert_eq!(reach.versions, [version(b"changed")]);
    for name in ["resources", "ownership", "evidence"] {
        let saved = p.head["roots"][name].take();
        p.head["roots"][name] = base["roots"][name].clone();
        assert!(matches!(
            collect(&base, &p, &observed, &deleted, &BTreeMap::new(), None),
            Err(Denied::InventoryMismatch)
        ));
        p.head["roots"][name] = saved;
    }
    p.checkpoint["evidence_root"] = new_evidence;
    assert!(matches!(
        collect(&base, &p, &observed, &deleted, &BTreeMap::new(), None),
        Err(Denied::EvidenceMismatch)
    ));
}
