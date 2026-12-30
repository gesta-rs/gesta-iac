use super::*;
use gesta_iac::{
    Cx, Diff, Observed, Owner, Prior, Provider, ProviderError, Resource,
    dispatch::{
        CreateProvider, Existing, ExistingProvider, ExistingResult as Outcome, PriorProof,
        Recovery, RecoveryRequest,
    },
    record::{JournalIndex, Record, Slot},
};
use pollster::FutureExt as _;
use std::cell::Cell;

static VERSIONS: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../fixtures/m32-1/v9/versions.json")).unwrap()
});

fn frame(reference: &Value) -> Vec<u8> {
    decode(VERSIONS[reference["version"].as_str().unwrap()].as_str().unwrap()).unwrap()
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Queue(Value);
impl Resource for Queue {
    const TYPE: &'static str = "Cloudflare.Queue";
    type Attrs = Value;
}

type Request<'a> = RecoveryRequest<'a, Queue, Value>;
struct Account {
    approval: Record,
    version: &'static str,
    physical: String,
    delete_first: bool,
    lose_reply: bool,
    observed: Cell<bool>,
    absent: Cell<bool>,
    sent: Cell<bool>,
    recovered: Cell<bool>,
}

impl Account {
    fn check(&self, cx: &Cx, r: &Request<'_>, target: &str) {
        let p = self.approval.payload().unwrap();
        let copy = p[target].map().unwrap();
        let prior = p["prior"].map().unwrap();
        let json = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
        assert_eq!(r.attempt, 1);
        assert_eq!(r.intent, self.version);
        assert_eq!(r.action, p["action"].text().unwrap());
        assert_eq!(r.dispatch.to_string(), p["dispatch"].text().unwrap());
        assert_eq!(r.operation.to_string(), p["operation"].text().unwrap());
        assert_eq!(r.stage.to_string(), p["stage"].text().unwrap());
        assert_eq!(r.resource, row().resource());
        assert_eq!(cx.instance_id(), r.instance.to_string());
        assert!(r.instance.to_string() == copy["instance"].text().unwrap());
        assert!(r.scope == self.scope());
        assert!(r.lookup == copy["lookup"].bytes().unwrap());
        assert!(r.props.0 == json(copy["props"].bytes().unwrap()));
        assert!(r.prior == Some(&json(prior["attrs"].bytes().unwrap())));
    }

    fn send(&self) -> Result<(), ProviderError> {
        assert!(!self.sent.replace(true), "duplicate mutation");
        if self.lose_reply { Err(ProviderError::new("lost reply")) } else { Ok(()) }
    }
}

impl Provider<Queue> for Account {
    fn diff(&self, _: &Queue, _: &Queue, _: Option<&Value>) -> Diff {
        Diff::Replace { delete_first: self.delete_first }
    }
    async fn read(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<&Value>,
    ) -> Result<Observed<Value>, ProviderError> {
        panic!("must observe the pinned prior")
    }
    async fn reconcile(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<Prior<'_, Queue>>,
    ) -> Result<Value, ProviderError> {
        panic!("must create at the approved lookup")
    }
    async fn delete(&self, _: &Cx, _: &Queue, _: Option<&Value>) -> Result<(), ProviderError> {
        panic!("must delete the pinned prior")
    }
    async fn recover(&self, cx: &Cx, r: Request<'_>) -> Result<Recovery<Value>, ProviderError> {
        assert!(self.sent.get());
        assert!(!self.recovered.replace(true), "duplicate recovery probe");
        if r.action == "replace_delete_first" {
            self.check(cx, &r, "prior");
            Ok(Recovery::Deleted)
        } else {
            self.check(cx, &r, "proposal");
            Ok(Recovery::Applied(serde_json::json!({"name":"archive"})))
        }
    }
}

impl CreateProvider<Queue> for Account {
    fn scope(&self) -> &[u8] {
        self.approval.payload().unwrap()["scope"].bytes().unwrap()
    }
    async fn absent(&self, cx: &Cx, r: &Request<'_>) -> Result<bool, ProviderError> {
        assert_ne!(r.action, "replace_delete_first");
        self.check(cx, r, "proposal");
        self.absent.set(true);
        Ok(true)
    }
    async fn create(&self, cx: &Cx, r: &Request<'_>) -> Result<Value, ProviderError> {
        self.check(cx, r, "proposal");
        assert!(self.absent.get());
        assert_eq!(self.observed.get(), r.action == "replace_create_first");
        self.send()?;
        Ok(serde_json::json!({"name":"archive"}))
    }
}

impl ExistingProvider<Queue> for Account {
    async fn observe_copy(
        &self,
        cx: &Cx,
        r: &Request<'_>,
    ) -> Result<(Owner, String), ProviderError> {
        assert_ne!(r.action, "create_replacement");
        self.check(cx, r, "prior");
        self.observed.set(true);
        Ok((Owner::Ours, self.physical.to_owned()))
    }
    async fn update_copy(&self, _: &Cx, _: &Request<'_>) -> Result<Value, ProviderError> {
        panic!("replacement cannot update in place")
    }
    async fn delete_copy(&self, cx: &Cx, r: &Request<'_>) -> Result<(), ProviderError> {
        assert_eq!(r.action, "replace_delete_first");
        self.check(cx, r, "prior");
        assert!(self.observed.get());
        self.send()
    }
}

fn replacement(name: &str, lose_reply: bool, short_budget: bool) {
    both(QUOTA, |a, b, mut g| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let mut opening = body(&format!("{name}-open"));
        opening.as_object_mut().unwrap().remove("grant");
        let opening: Open = from_value(opening).unwrap();
        let head = &OBJECTS[&opening.predecessor];
        let mark = body(&format!("{name}-mark"));
        let generation = mark["expected_generation"].as_u64().unwrap();
        let base = Base {
            head: opening.predecessor.clone(),
            gate_sequence: 14,
            ownership_epoch: head["ownership_epoch"].as_u64().unwrap(),
            dirty: Dirty { generation, root: None },
        };
        let mut now = 3000;
        a.open_operation(&g, opening, base, || now).unwrap();
        let mut debit = reserve("reserve-capacity");
        if short_budget && let Step::Begin { bounds, .. } = &mut debit {
            bounds.engine_bytes += bounds.provider_outcomes - 8192;
            bounds.provider_outcomes = 8192;
        }
        call(a, &g, debit).unwrap();
        let Receipt::Charge(ack) = call(b, &g, Step::ChargeIndex).unwrap() else { panic!() };
        call(a, &g, Step::Confirm(Some(ack))).unwrap();
        let plan = plan(&g, &format!("{name}-freeze"));
        call(a, &g, Step::Freeze(&plan)).unwrap();
        let Receipt::Admitted(ack) = call(b, &g, Step::Admit).unwrap() else { panic!() };
        call(a, &g, Step::ConfirmBounds(&ack)).unwrap();

        let secret = Key::parse("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8").unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
        let root = |name: &str| &OBJECTS[head["roots"][name].as_str().unwrap()];
        let pages =
            ["resources", "ownership", "evidence"].map(|name| canonical(root(name)).unwrap());
        let entry = &root("evidence")["entries"][0];
        let evidence = frame(&entry["value"]);
        let slot = Slot::new("evidence", row().resource(), None).unwrap();
        let proof = key.open(&evidence, &slot).unwrap();
        let physical = proof.payload().unwrap()["physical_id"].text().unwrap();
        let steps = OBJECTS[plan.root().unwrap()]["entries"].as_array().unwrap();
        let first = Existing {
            binding: &binding,
            plan: &plan,
            key: &key,
            dispatch: from_value(steps[0]["key"].clone()).unwrap(),
            intent: &frame(&steps[0]["value"]["intent"]),
            prior: PriorProof {
                head: &canonical(head).unwrap(),
                pages: &pages.each_ref().map(Vec::as_slice),
                resource: &frame(&root("resources")["entries"][0]["value"]),
                evidence: &evidence,
                evidence_id: from_value(entry["key"].clone()).unwrap(),
            },
        };
        let next_intent = steps.get(1).map(|step| frame(&step["value"]["intent"]));
        let successor = next_intent.as_deref().map(|intent| Existing {
            dispatch: from_value(steps[1]["key"].clone()).unwrap(),
            intent,
            prior: PriorProof { ..first.prior },
            ..first
        });
        let successor = successor.as_ref();
        let delete_first = name == "replacement";
        if let Some(next) = successor {
            assert!(a.reserve_replacement(&g, &first, None, || now).is_err());
            assert!(b.reserve_replacement(&g, next, Some(&first), || now).is_err());
        } else {
            assert!(a.reserve_replacement(&g, &first, Some(&first), || now).is_err());
        }
        if short_budget {
            assert_eq!(
                a.reserve_replacement(&g, &first, successor, || now),
                Err(D::Capacity.into())
            );
            assert!(call(b, &g, Step::BeginRelease).is_ok());
            return;
        }
        a.reserve_replacement(&g, &first, successor, || now).unwrap();
        b.reserve_replacement(&g, &first, successor, || now).unwrap();
        assert_eq!(call(a, &g, Step::BeginRelease), Err(Error::Reserved));
        assert_eq!(b.reserve_declaration(&g, row(), || now), Err(Error::Reserved));
        let dirty = b
            .mark_dirty(
                &g,
                &plan,
                generation,
                &[row().resource()],
                mark["root"].as_str().unwrap(),
                || now,
            )
            .unwrap();
        assert_eq!(dirty.generation, if delete_first { 3 } else { 1 });

        for (i, c) in std::iter::once(&first).chain(successor).enumerate() {
            let action = steps[i]["value"]["action"].as_str().unwrap();
            let (record, outcome, label) = match action {
                "replace_delete_first" => {
                    ("record-delete-first", Outcome::DeletedPrior, "deleted_prior")
                }
                "replace_create_first" => ("record-create-first", Outcome::Observed, "observed"),
                "create_replacement" => {
                    ("record-replacement-create", Outcome::Observed, "observed")
                }
                _ => panic!("unexpected replacement action"),
            };
            let bytes = decode(body(record)["record"].as_str().unwrap()).unwrap();
            let pending = a.record_existing(&g, c, &bytes, dirty.generation, || now).unwrap();
            assert_eq!(pending.version, ok(record)["version"]);
            let blocked = |grant: &Grant, time| {
                if let Some(next) = successor.filter(|_| i == 0) {
                    let bytes =
                        decode(body("record-replacement-create")["record"].as_str().unwrap())
                            .unwrap();
                    let before = a.dispatch_roots(grant, &plan, || time).unwrap();
                    assert!(
                        b.record_existing(grant, next, &bytes, dirty.generation, || time).is_err()
                    );
                    assert_eq!(a.dispatch_roots(grant, &plan, || time).unwrap(), before);
                }
            };
            blocked(&g, now);
            let approval = plan.open_intent(&binding, &key, c.dispatch, c.intent).unwrap();
            let mut account = Account {
                approval,
                version: steps[i]["value"]["intent"]["version"].as_str().unwrap(),
                physical: physical.into(),
                delete_first: !delete_first,
                lose_reply,
                observed: Cell::new(false),
                absent: Cell::new(false),
                sent: Cell::new(false),
                recovered: Cell::new(false),
            };
            let execute = |r: &Registry, grant: &Grant, p: &Account, time| {
                let approved = p.approval.payload().unwrap();
                r.execute_existing(grant, c, p, approved, dirty.generation, || time).block_on()
            };
            assert!(execute(b, &g, &account, now).is_err());
            assert!(!account.sent.get());
            assert!(!a.read_dispatch(&g, &plan, c.dispatch, || now).unwrap().admitted);
            account.delete_first = delete_first;
            account.observed.set(false);
            account.absent.set(false);
            let result = execute(a, &g, &account, now);
            assert!(account.sent.get());
            if lose_reply {
                assert_eq!(result, Ok(Outcome::Unknown));
                let unknown = b.read_dispatch(&g, &plan, c.dispatch, || now).unwrap();
                assert_eq!(unknown.entry.outcome, "unknown");
                now = g.expires_ms;
                let takeover = if i == 0 { "takeover" } else { "second-takeover" };
                let next = b.acquire(g.stage, from_value(body(takeover)).unwrap(), || now).unwrap();
                assert!(a.recover_existing(&g, c, &account, || now).block_on().is_err());
                assert!(!account.recovered.get());
                g = next;
                blocked(&g, now);
                assert!(execute(a, &g, &account, now).is_err());
                assert_eq!(b.recover_existing(&g, c, &account, || now).block_on(), Ok(outcome));
                assert!(account.recovered.get());
            } else {
                assert_eq!(result, Ok(outcome));
            }
            assert!(execute(b, &g, &account, now).is_err());
            assert_eq!(a.recover_existing(&g, c, &account, || now).block_on(), Ok(outcome));
            assert_eq!(account.recovered.get(), lose_reply);
            let end = b.read_dispatch(&g, &plan, c.dispatch, || now).unwrap();
            assert_eq!(end.entry.outcome, label);
            let mut index = JournalIndex::new(
                g.stage,
                plan.operation(),
                row().resource(),
                c.dispatch,
                head["revision"].as_u64().unwrap(),
            );
            index.outcome = Some(label.into());
            let slot = Slot::new("journal", row().resource(), Some(&index)).unwrap();
            let journal = key.open(&end.frame, &slot).unwrap();
            let payload = journal.payload().unwrap();
            let approved = account.approval.payload().unwrap();
            assert!(payload["prior"] == approved["prior"]);
            let cleanup = payload["cleanup"].array().unwrap();
            if delete_first {
                assert!(cleanup.is_empty());
            } else {
                assert!(cleanup == std::slice::from_ref(&approved["prior_instance"]));
            }
            if outcome == Outcome::Observed {
                let copy = payload["observed"].map().unwrap();
                assert!(copy["instance"] == approved["instance"]);
                assert!(copy["attrs"].bytes().unwrap() == br#"{"name":"archive"}"#);
            }
        }
        prepare::check(a, b, &g, name, &binding, &key, &plan);
    });
}

#[test]
fn create_first_preserves_prior_cleanup_after_success_or_takeover() {
    replacement("create-first", false, false);
    replacement("create-first", true, false);
}

#[test]
fn delete_first_requires_deleted_prior_even_after_takeover() {
    replacement("replacement", false, false);
    replacement("replacement", true, false);
}

#[test]
fn delete_first_must_cover_both_outcomes_before_reserving() {
    replacement("replacement", false, true);
}
