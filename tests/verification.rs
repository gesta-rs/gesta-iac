use gesta_iac::{
    dispatch::VerifyInventory,
    identity::{ResourceId, StageId},
    ownership::Owner,
    record::transport::{canonical, decode},
    registry::verification::{Admission, Approved, Dictionary, Error, Role, Verification},
};
use serde_json::{Value, from_value, json};
use sha2::{Digest, Sha256};
use std::{cell::Cell, collections::BTreeMap, sync::LazyLock};

static OBJECTS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("fixtures/m32-1/v9/objects.json")).unwrap());
static VERSIONS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("fixtures/m32-1/v9/versions.json")).unwrap()
});
static CASES: LazyLock<BTreeMap<String, Value>> = LazyLock::new(|| {
    include_str!("fixtures/m32-1/v9/publication.jsonl")
        .lines()
        .map(|s| {
            let row: Value = serde_json::from_str(s).unwrap();
            (row["case"].as_str().unwrap().to_owned(), row)
        })
        .collect()
});
static WIRE: LazyLock<BTreeMap<String, Value>> = LazyLock::new(|| {
    include_str!("fixtures/m32-1/v9/wire.jsonl")
        .lines()
        .filter(|s| s.contains("-verify-"))
        .map(|s| {
            let row: Value = serde_json::from_str(s).unwrap();
            (row["case"].as_str().unwrap().to_owned(), row)
        })
        .collect()
});

fn object(id: &Value) -> &'static Value {
    &OBJECTS[id.as_str().unwrap()]
}

fn hash(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut digest = String::new();
    for byte in Sha256::digest(bytes) {
        write!(digest, "{byte:02x}").unwrap();
    }
    digest
}

type Index = BTreeMap<String, Value>;

struct Pinned {
    stage: StageId,
    objects: BTreeMap<(Role, String), Vec<u8>>,
    versions: BTreeMap<(Role, String), usize>,
    owners: BTreeMap<ResourceId, Option<Owner>>,
    reads: Cell<usize>,
    refs: Cell<usize>,
}

impl Dictionary for Pinned {
    fn object(&self, stage: StageId, role: Role, id: &str) -> Result<Vec<u8>, Error> {
        self.reads.set(self.reads.get() + 1);
        if stage != self.stage {
            return Err(Error::WrongStage);
        }
        self.objects.get(&(role, id.into())).cloned().ok_or(Error::Incomplete)
    }
    fn version_length(&self, stage: StageId, role: Role, id: &str) -> Result<usize, Error> {
        self.refs.set(self.refs.get() + 1);
        if stage != self.stage {
            return Err(Error::WrongStage);
        }
        self.versions.get(&(role, id.into())).copied().ok_or(Error::Incomplete)
    }
    fn owner(&self, stage: StageId, key: ResourceId) -> Result<Option<Owner>, Error> {
        if stage != self.stage {
            return Err(Error::WrongStage);
        }
        self.owners.get(&key).cloned().ok_or(Error::Incomplete)
    }
}

impl Pinned {
    // Admit only the supplied closures, not every digest in the fixture file.
    fn seed(&mut self, role: Role, id: &Value) {
        let Some(key) = id.as_str() else { return };
        if self.objects.contains_key(&(role, key.into())) {
            return;
        }
        let page = object(id);
        if let Some(children) = page["children"].as_array() {
            for child in children {
                self.seed(role, &child["page"]);
            }
        }
        if matches!(role, Role::Resources | Role::Evidence)
            && let Some(entries) = page["entries"].as_array()
        {
            for entry in entries {
                let version = entry["value"]["version"].as_str().unwrap();
                let bytes = decode(VERSIONS[version].as_str().unwrap()).unwrap();
                assert_eq!(hash(&bytes), version);
                self.versions.insert((role, version.into()), bytes.len());
            }
        }
        let bytes = canonical(page).unwrap();
        assert_eq!(hash(&bytes), key);
        self.objects.insert((role, key.into()), bytes);
    }

    fn new(name: &str) -> Self {
        let input = &CASES[&format!("{name}-prepare")]["input"];
        let m = &input["manifest"];
        let mut store = Self {
            stage: from_value(m["stage"].clone()).unwrap(),
            owners: CASES.get(&format!("{name}-owners")).map_or_else(BTreeMap::new, |row| {
                from_value(row["input"]["existing"].clone()).unwrap()
            }),
            objects: BTreeMap::new(),
            versions: BTreeMap::new(),
            reads: Cell::new(0),
            refs: Cell::new(0),
        };
        for id in [&m["predecessor_head"], &m["candidate_head"]] {
            let roots = &object(id)["roots"];
            store.seed(Role::Resources, &roots["resources"]);
            store.seed(Role::Ownership, &roots["ownership"]);
            store.seed(Role::Evidence, &roots["evidence"]);
            store.seed(Role::Availability, &roots["availability"]);
            store.seed(Role::Head, id);
        }
        let cp = object(&m["checkpoint"]);
        store.seed(Role::Affected, &cp["affected"]);
        store.seed(Role::Evidence, &cp["evidence_root"]);
        store.seed(Role::Checkpoint, &m["checkpoint"]);
        store.seed(Role::Delta, &m["delta_root"]);
        store.seed(Role::Inventory, &m["inventory"]);
        store
    }

    fn admit(&mut self, role: Role, value: &Value) -> Value {
        let bytes = canonical(value).unwrap();
        let digest = hash(&bytes);
        self.objects.insert((role, digest.clone()), bytes);
        Value::String(digest)
    }

    fn bounded(&self) {
        assert!(self.reads.replace(0) <= 4);
        assert!(self.refs.replace(0) <= 256);
    }

    fn prepare(&self, name: &str, proposal: &Value) -> Result<(Verification, Index), Error> {
        self.admit_proposal(
            &CASES[&format!("{name}-prepare")]["input"]["header"],
            manifest(name),
            proposal,
        )
    }

    fn admit_proposal(
        &self,
        header: &Value,
        expected: &Value,
        proposal: &Value,
    ) -> Result<(Verification, Index), Error> {
        let approved = Approved {
            checkpoint: expected["checkpoint"].as_str().unwrap(),
            candidate_head: expected["candidate_head"].as_str().unwrap(),
            delta_root: expected["delta_root"].as_str(),
        };
        let mut state = Admission::begin(self, header, approved, proposal)?;
        self.bounded();
        let mut index = Index::new();
        loop {
            let complete = state.step(self, &mut index)?;
            self.bounded();
            state = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
            if complete {
                return Ok((state.finish()?, index));
            }
        }
    }
}

fn manifest(name: &str) -> &'static Value {
    &CASES[&format!("{name}-prepare")]["input"]["manifest"]
}

fn request(row: &Value) -> VerifyInventory {
    let mut body = row["input"]["request"]["body"].clone();
    body.as_object_mut().unwrap().remove("grant");
    from_value(body).unwrap()
}

#[test]
fn every_publication_resumes_at_the_exact_wire_cursor_and_finishes_once() {
    for (key, prepare) in CASES.iter().filter(|(_, row)| row["check"] == "prepare") {
        let name = key.strip_suffix("-prepare").unwrap();
        let store = Pinned::new(name);
        let (mut walk, index) = store.prepare(name, manifest(name)).unwrap();
        assert_eq!(walk.receipt(), &prepare["expect"]["ok"], "{name}");
        for number in 0.. {
            let wire = &WIRE[&format!("{name}-verify-{number}")];
            walk = serde_json::from_slice(&serde_json::to_vec(&walk).unwrap()).unwrap();
            walk.validate(&store, &wire["input"]["before"]["cursor"]).unwrap();
            store.bounded();
            let req = request(wire);
            let result = walk.advance(&store, &index, &req).unwrap();
            assert_eq!(result, &wire["expect"]["ok"]["body"], "{name}-{number}");
            store.bounded();
            assert_eq!(walk.advance(&store, &index, &req), Err(Error::StaleCursor));
            if walk.complete() {
                break;
            }
        }
        let proof = &CASES[&format!("{name}-verify")]["expect"]["ok"];
        assert_eq!(walk.receipt(), proof);
        walk.validate(&store, proof).unwrap();
    }
}

#[test]
fn reachability_precedes_inventory_even_when_the_dictionary_has_extra_objects() {
    for row in CASES.values().filter(|row| row["check"] == "start_verify") {
        let mut store = Pinned::new("first");
        let proposal = object(&row["input"]["manifest"]);
        store.seed(Role::Inventory, &proposal["inventory"]);
        let err = store.prepare("first", proposal).err().unwrap();
        assert_eq!(err.to_string(), row["expect"]["error"]);
    }
}

#[test]
fn missing_foreign_substituted_and_mistyped_objects_cannot_back_a_proof() {
    for row in
        CASES.values().filter(|row| row["check"] == "verify" && row["expect"]["error"].is_string())
    {
        let mut store = Pinned::new("first");
        let input = &row["input"];
        for id in input["missing"].as_array().into_iter().flatten() {
            store.objects.retain(|(_, k), _| k != id);
            store.versions.retain(|(_, k), _| k != id);
        }
        if let Some(subs) = input["substitute"].as_object() {
            for (id, value) in subs {
                store.objects.insert((Role::Resources, id.clone()), canonical(value).unwrap());
            }
        }
        if let Some(foreign) = input["only_in_stage"].as_object() {
            for (id, stage) in foreign {
                assert_ne!(from_value::<StageId>(stage.clone()).unwrap(), store.stage);
                store.objects.remove(&(Role::Resources, id.clone())).unwrap();
            }
        }
        let error = if let Some(kind) = input["expected_kind"].as_str() {
            let (walk, index) = store.prepare("first", manifest("first")).unwrap();
            walk.page(&store, &index, Role::Resources, input["page"].as_str().unwrap(), kind)
                .unwrap_err()
        } else {
            store.prepare("first", manifest("first")).err().unwrap()
        };
        assert_eq!(error.to_string(), row["expect"]["error"]);
    }
}

#[test]
fn a_pinned_publication_cannot_read_detached_pages_or_reinterpret_an_admitted_role() {
    let mut store = Pinned::new("first");
    let detached = &object(&manifest("update")["candidate_head"])["roots"]["resources"];
    store.seed(Role::Resources, detached);
    let (mut walk, index) = store.prepare("first", manifest("first")).unwrap();
    walk.advance(&store, &index, &request(&WIRE["first-verify-0"])).unwrap();
    walk.advance(&store, &index, &request(&WIRE["first-verify-1"])).unwrap();
    let root = &object(&manifest("first")["candidate_head"])["roots"]["ownership"];
    let id = root.as_str().unwrap();
    assert_eq!(walk.page(&store, &index, Role::Ownership, id, "leaf").unwrap(), *object(root));
    assert_eq!(walk.page(&store, &index, Role::Affected, id, "leaf"), Err(Error::NotReachable));
    assert_eq!(
        walk.page(&store, &index, Role::Resources, detached.as_str().unwrap(), "leaf"),
        Err(Error::NotReachable)
    );
    store.objects.insert((Role::Ownership, id.into()), canonical(object(detached)).unwrap());
    assert_eq!(
        walk.page(&store, &index, Role::Ownership, id, "leaf"),
        Err(Error::ImmutableConflict)
    );
}

#[test]
fn a_different_head_delta_ack_or_prior_copy_cannot_be_published() {
    for field in ["candidate_head", "delta_root", "acks", "checkpoint"] {
        let mut proposed = manifest("first").clone();
        proposed[field] = manifest("local")[field].clone();
        let err = Pinned::new("first").prepare("first", &proposed).err().unwrap();
        assert_eq!(
            err,
            if field == "checkpoint" { Error::CheckpointMismatch } else { Error::DecisionMismatch }
        );
    }
    let mut store = Pinned::new("cleanup");
    store.owners = from_value(CASES["wrong-copy"]["input"]["existing"].clone()).unwrap();
    assert_eq!(store.prepare("cleanup", manifest("cleanup")).err(), Some(Error::StaleOwner));
}

#[test]
fn a_dirty_generation_change_invalidates_preparation_without_a_new_head() {
    let mut header = CASES["first-prepare"]["input"]["header"].clone();
    header["dirty"]["generation"] = json!(2);
    let m = manifest("first");
    assert_eq!(
        Pinned::new("first").admit_proposal(&header, m, m).err(),
        Some(Error::CheckpointMismatch)
    );
}

#[test]
fn checkpoint_evidence_cannot_replace_a_surviving_binding_or_omit_a_new_one() {
    let mut store = Pinned::new("first");
    let mut m = manifest("first").clone();
    let mut head = object(&m["candidate_head"]).clone();
    head["roots"]["evidence"] = Value::Null;
    m["candidate_head"] = store.admit(Role::Head, &head);
    let header = &CASES["first-prepare"]["input"]["header"];
    assert_eq!(store.admit_proposal(header, &m, &m).err(), Some(Error::EvidenceMismatch));

    let mut store = Pinned::new("cleanup");
    let mut m = manifest("cleanup").clone();
    let mut head = object(&m["candidate_head"]).clone();
    head["roots"]["evidence"] = object(&m["predecessor_head"])["roots"]["evidence"].clone();
    m["candidate_head"] = store.admit(Role::Head, &head);
    let header = &CASES["cleanup-prepare"]["input"]["header"];
    assert_eq!(store.admit_proposal(header, &m, &m).err(), Some(Error::EvidenceMismatch));
}

#[test]
fn shared_payload_counts_once_and_inventory_continuations_survive_reopen() {
    let mut store = Pinned::new("partial");
    let mut m = manifest("partial").clone();
    let mut head = object(&m["candidate_head"]).clone();
    let old = head["roots"]["resources"].clone();
    let mut resources = object(&old).clone();
    let shared = resources["entries"][0]["value"].clone();
    resources["entries"][1]["value"] = shared.clone();
    let root = store.admit(Role::Resources, &resources);
    head["roots"]["resources"] = root.clone();
    m["candidate_head"] = store.admit(Role::Head, &head);
    let mut pages = object(&m["inventory"])["pages"].as_array().unwrap().clone();
    pages.retain(|id| *id != old);
    pages.push(root);
    pages.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    let tail = store.admit(
        Role::Inventory,
        &json!({
            "kind":"inventory", "next":null, "pages":&pages[2..], "versions":[shared["version"]]
        }),
    );
    m["inventory"] = store.admit(
        Role::Inventory,
        &json!({
            "kind":"inventory", "next":tail, "pages":&pages[..2], "versions":[]
        }),
    );
    let header = &CASES["partial-prepare"]["input"]["header"];
    let (mut walk, index) = store.admit_proposal(header, &m, &m).unwrap();
    let mut req = request(&WIRE["partial-verify-0"]);
    req.manifest = walk.receipt()["manifest"].as_str().unwrap().into();
    for step in 0..3 {
        req.expected_version = step;
        let receipt = walk.advance(&store, &index, &req).unwrap().clone();
        store.bounded();
        walk = from_value(serde_json::to_value(&walk).unwrap()).unwrap();
        walk.validate(&store, &receipt).unwrap();
        store.bounded();
        assert_eq!(walk.complete(), step == 2);
    }
    m["inventory"] = store.admit(
        Role::Inventory,
        &json!({
            "kind":"inventory", "next":tail, "pages":&pages[..3], "versions":[]
        }),
    );
    assert_eq!(store.admit_proposal(header, &m, &m).err(), Some(Error::InventoryMismatch));
}

#[test]
fn recovery_refuses_corrupt_progress_and_substitution_between_commits() {
    let mut store = Pinned::new("first");
    let (mut walk, index) = store.prepare("first", manifest("first")).unwrap();
    walk.advance(&store, &index, &request(&WIRE["first-verify-0"])).unwrap();
    for row in CASES.values().filter(|row| row["check"] == "validate_server_cursor") {
        let mut stored = serde_json::to_value(&walk).unwrap();
        stored["receipt"] = row["input"]["stored"].clone();
        let bad: Verification = from_value(stored).unwrap();
        assert_eq!(bad.validate(&store, &row["input"]["last_committed"]), Err(Error::Recovery));
    }
    let id = object(&manifest("first")["candidate_head"])["roots"]["resources"].as_str().unwrap();
    store.objects.insert((Role::Resources, id.into()), canonical(&json!({})).unwrap());
    let req = request(&WIRE["first-verify-1"]);
    assert_eq!(walk.advance(&store, &index, &req), Err(Error::ImmutableConflict));
    assert_eq!(walk.receipt(), &WIRE["first-verify-0"]["expect"]["ok"]["body"]);
}
