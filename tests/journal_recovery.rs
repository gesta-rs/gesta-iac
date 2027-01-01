use gesta_iac::{
    StageBinding,
    capacity::FrozenPlan,
    dispatch::{Error, JournalEntry, JournalReader, Recovery, VerifiedJournal, check_transition},
    record::{
        JournalIndex, Record, RecordKey, Slot,
        transport::{canonical, decode},
    },
    seal::Key,
};
use serde_json::{Value, from_value};
use std::{collections::BTreeMap, sync::LazyLock};

type Cases = BTreeMap<String, Value>;
fn cases(file: &str) -> Cases {
    file.lines()
        .map(|line| {
            let v: Value = serde_json::from_str(line).unwrap();
            (v["case"].as_str().unwrap().into(), v)
        })
        .collect()
}
static JOURNAL: LazyLock<Cases> =
    LazyLock::new(|| cases(include_str!("fixtures/m32-1/v9/journal.jsonl")));
static WIRE: LazyLock<Cases> =
    LazyLock::new(|| cases(include_str!("fixtures/m32-1/v9/wire.jsonl")));
static OBJECTS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("fixtures/m32-1/v9/objects.json")).unwrap());
static VERSIONS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("fixtures/m32-1/v9/versions.json")).unwrap()
});
fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}

#[test]
fn every_v9_transition_respects_terminal_classes() {
    for case in JOURNAL.values().filter(|c| c["check"] == "transition") {
        let p = &case["input"];
        let result = check_transition(text(&p["action"]), text(&p["previous"]), text(&p["next"]));
        if let Some(error) = case["expect"]["error"].as_str() {
            assert_eq!(result.unwrap_err().to_string(), error);
        } else {
            result.unwrap();
            assert_eq!(p["next"], case["expect"]["ok"]);
        }
    }
}
fn with_reader(name: &str, test: impl FnOnce(&JournalReader<'_>)) {
    let registry = cases(include_str!("fixtures/m32-1/v9/registry.jsonl"));
    let binding: StageBinding =
        from_value(registry["register-first"]["expect"]["ok"].clone()).unwrap();
    let secret = Key::parse("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8").unwrap();
    let key = RecordKey::new(binding.stack(), binding.stage(), "test-1", &secret).unwrap();
    let freeze = &WIRE[&format!("{name}-freeze")]["input"]["request"]["body"];
    let root = text(&freeze["plan_root"]);
    let bytes = canonical(&OBJECTS[root]).unwrap();
    let open = &WIRE[&format!("{name}-open")]["input"]["request"]["body"];
    let plan = FrozenPlan::verify(
        binding.stage(),
        from_value(open["operation"].clone()).unwrap(),
        root,
        |h| (h == root).then_some(bytes.as_slice()),
    )
    .unwrap();
    test(&JournalReader {
        binding: &binding,
        key: &key,
        plan: &plan,
        predecessor: OBJECTS[text(&open["predecessor"])]["revision"].as_u64().unwrap(),
        reservation: from_value(WIRE["record-update"]["input"]["before"]["capacity"].clone())
            .unwrap(),
    });
}
struct Frame {
    entry: JournalEntry,
    intent: Vec<u8>,
    bytes: Vec<u8>,
}
impl Frame {
    fn new(reader: &JournalReader<'_>, name: &str) -> Self {
        let wire = &WIRE[&format!("record-{name}")];
        let body = &wire["input"]["request"]["body"];
        let version = &wire["expect"]["ok"]["body"];
        let step = OBJECTS[reader.plan.root().unwrap()]["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["key"] == body["dispatch"])
            .unwrap();
        let entry = JournalEntry {
            stage: reader.binding.stage(),
            operation: from_value(body["operation"].clone()).unwrap(),
            dispatch: from_value(body["dispatch"].clone()).unwrap(),
            resource: from_value(body["resource"].clone()).unwrap(),
            predecessor: reader.predecessor,
            outcome: text(&body["outcome"]).into(),
            length: version["length"].as_u64().unwrap(),
            version: text(&version["version"]).into(),
        };
        Self {
            entry,
            intent: decode(text(&VERSIONS[text(&step["value"]["intent"]["version"])])).unwrap(),
            bytes: decode(text(&body["record"])).unwrap(),
        }
    }
    fn open<'a>(
        &'a self,
        reader: &'a JournalReader<'a>,
        deps: &[&VerifiedJournal<'_>],
    ) -> Result<VerifiedJournal<'a>, Error> {
        reader.open(&self.entry, &self.intent, &self.bytes, deps)
    }
    fn decrypt(&self, reader: &JournalReader<'_>, bytes: &[u8]) -> Record {
        let e = &self.entry;
        let mut index =
            JournalIndex::new(e.stage, e.operation, e.resource, e.dispatch, e.predecessor);
        index.outcome = Some(e.outcome.clone());
        reader.key.open(bytes, &Slot::new("journal", e.resource, Some(&index)).unwrap()).unwrap()
    }
}
fn settle(
    reader: &JournalReader<'_>,
    opened: &VerifiedJournal<'_>,
    target: &str,
    deps: &[&VerifiedJournal<'_>],
) {
    let end = Frame::new(reader, target);
    let completed = end.open(reader, deps).unwrap();
    let expected = end.decrypt(reader, &end.bytes);
    let payload = expected.payload().unwrap();
    let proof = match end.entry.outcome.as_str() {
        "observed" => {
            Recovery::Applied(payload["observed"].map().unwrap()["attrs"].bytes().unwrap().to_vec())
        }
        "deleted" | "deleted_prior" => Recovery::Deleted,
        "unknown" => Recovery::Inconclusive,
        other => panic!("unexpected outcome {other}"),
    };
    let bytes = opened.settle(&opened.correlation().unwrap(), proof).unwrap().unwrap();
    let actual = end.decrypt(reader, &bytes);
    assert!(actual.payload().unwrap() == payload, "{target}");
    if end.entry.outcome != "unknown" {
        assert_eq!(
            completed.settle(&completed.correlation().unwrap(), Recovery::RefusedFinal),
            Err(Error::TerminalOutcome)
        );
    }
}

#[test]
fn recovery_preserves_exact_copies_and_cleanup_obligations() {
    for (plan, start, end) in [
        ("update", "update", "update-done"),
        ("create-first", "create-first", "cf-observed"),
        ("delete", "delete", "deleted"),
        ("cleanup", "cleanup", "cleanup-done"),
    ] {
        with_reader(plan, |reader| {
            let frame = Frame::new(reader, start);
            let opened = frame.open(reader, &[]).unwrap();
            settle(reader, &opened, end, &[]);
            let mut wrong = opened.correlation().unwrap();
            wrong.lookup = b"other";
            assert_eq!(opened.settle(&wrong, Recovery::RefusedFinal), Err(Error::EvidenceMismatch));
            let mut substituted = frame.entry.clone();
            substituted.version = "0".repeat(64);
            assert!(matches!(
                reader.open(&substituted, &frame.intent, &frame.bytes, &[]),
                Err(Error::JournalIdentity)
            ));
        });
    }
}

#[test]
fn observed_copies_require_both_checkpoint_and_head_evidence() {
    use gesta_iac::{
        dispatch::{CheckpointProof, CopyObservation},
        ownership::Owner,
    };
    for (name, end) in [
        ("first", "create-observed"),
        ("create-first", "cf-observed"),
        ("replacement", "replacement-observed"),
        ("update", "update-done"),
    ] {
        with_reader(name, |r| {
            let body = &WIRE[&format!("{name}-prepare")]["input"]["request"]["body"];
            let m = &body["manifest"];
            let cp = &body["checkpoint"];
            let head = &OBJECTS[text(&m["candidate_head"])];
            let roots = &head["roots"];
            let manifest = if name == "update" {
                &WIRE["first-prepare"]["input"]["request"]["body"]["manifest"]
            } else {
                m
            };
            let owner: Owner = from_value(
                OBJECTS[text(&manifest["delta_root"])]["entries"][0]["value"]["after"].clone(),
            )
            .unwrap();
            let journal = &OBJECTS[text(&cp["journal_root"])];
            let page_ids = [
                &cp["journal_root"],
                &journal["entries"][0]["value"],
                &roots["resources"],
                &roots["ownership"],
                &roots["evidence"],
                &cp["evidence_root"],
            ];
            let pages = page_ids.map(|id| canonical(&OBJECTS[text(id)]).unwrap());
            let frame =
                |row: &Value| decode(text(&VERSIONS[text(&row["value"]["version"])])).unwrap();
            let resource = frame(&OBJECTS[text(&roots["resources"])]["entries"][0]);
            let frames: Vec<_> = OBJECTS[text(&roots["evidence"])]["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(frame)
                .collect();
            let slot = Slot::new("evidence", owner.resource(), None).unwrap();
            let ids: Vec<_> = frames
                .iter()
                .map(|f| {
                    r.key.open(f, &slot).unwrap().payload().unwrap()["physical_id"]
                        .text()
                        .unwrap()
                        .to_owned()
                })
                .collect();
            let mut observations: Vec<_> = frames
                .iter()
                .zip(&ids)
                .map(|(f, id)| CopyObservation { evidence: f, physical_id: id })
                .collect();
            let gap = (name == "replacement").then(|| Frame::new(r, "delete-first-gap"));
            let deleted = gap.as_ref().map(|f| f.open(r, &[]).unwrap());
            let observed = Frame::new(r, end);
            let opened = observed.open(r, &deleted.iter().collect::<Vec<_>>()).unwrap();
            let checkpoint = canonical(cp).unwrap();
            let candidate = canonical(head).unwrap();
            let pages = pages.each_ref().map(Vec::as_slice);
            let verify = |observations: &[CopyObservation<'_>], pages: &[&[u8]], head: &[u8]| {
                opened.verify_checkpoint(
                    text(&m["checkpoint"]),
                    text(&m["candidate_head"]),
                    &owner,
                    &CheckpointProof {
                        checkpoint: &checkpoint,
                        head,
                        pages,
                        resource: &resource,
                        cleanup_prior: None,
                        observations,
                    },
                )
            };
            assert_eq!(verify(&observations, &pages, &candidate), Ok(()), "{name}");
            assert_eq!(verify(&observations, &pages, &checkpoint), Err(Error::InvalidIndex));
            assert_eq!(verify(&observations, &pages[1..], &candidate), Err(Error::MissingObject));
            if name == "replacement" {
                assert_eq!(
                    verify(&observations, &pages[..5], &candidate),
                    Err(Error::MissingObject)
                );
            }
            if name == "create-first" {
                assert_eq!(
                    verify(&observations[..1], &pages, &candidate),
                    Err(Error::EvidenceMismatch)
                );
                observations.swap(0, 1);
                assert_eq!(verify(&observations, &pages, &candidate), Err(Error::InvalidIndex));
                observations.swap(0, 1);
            }
            observations[0].physical_id = "another copy";
            assert_eq!(verify(&observations, &pages, &candidate), Err(Error::EvidenceMismatch));
        });
    }
}

#[test]
fn deletion_proof_must_precede_replacement_even_on_recovery() {
    with_reader("replacement", |reader| {
        let deletion = Frame::new(reader, "delete-first");
        let deleting = deletion.open(reader, &[]).unwrap();
        let creation = Frame::new(reader, "replacement-create");
        assert!(matches!(creation.open(reader, &[]), Err(Error::Blocked)));
        assert!(matches!(creation.open(reader, &[&deleting]), Err(Error::Blocked)));
        assert_eq!(
            deleting.settle(&deleting.correlation().unwrap(), Recovery::Applied(vec![])),
            Err(Error::InvalidRecovery)
        );
        settle(reader, &deleting, "delete-first-gap", &[]);
        let gap = Frame::new(reader, "delete-first-gap");
        let deleted = gap.open(reader, &[]).unwrap();
        let deps = [&deleted];
        let creating = creation.open(reader, &deps).unwrap();
        assert_ne!(
            creating.correlation().unwrap().instance,
            deleting.correlation().unwrap().instance
        );
        settle(reader, &creating, "replacement-unknown", &deps);
        settle(reader, &creating, "replacement-observed", &deps);
        let lost = Frame::new(reader, "replacement-unknown");
        let unresolved = lost.open(reader, &deps).unwrap();
        assert!(
            unresolved
                .settle(&unresolved.correlation().unwrap(), Recovery::Inconclusive)
                .unwrap()
                .is_none()
        );
        settle(reader, &unresolved, "replacement-recovered", &deps);
    });
}
