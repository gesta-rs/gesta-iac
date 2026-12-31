use super::*;
use gesta_iac::{
    Cx, Observed, Owner, Prior, Provider, ProviderError, Resource,
    dispatch::{
        CreateProvider, Existing, ExistingProvider, ExistingResult as Outcome, PriorProof,
        Recovery, RecoveryRequest,
    },
    record::{JournalIndex, Map, Slot},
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
    approved: Map,
    version: &'static str,
    physical: String,
    owner: Owner,
    lose_reply: bool,
    sends: Cell<u32>,
    probes: Cell<u32>,
    now: Cell<u64>,
    expire_on_read: Option<u64>,
    expire_on_send: Option<u64>,
}

impl Account {
    fn check(&self, cx: &Cx, r: &Request<'_>) {
        let p = &self.approved;
        let prior = p["prior"].map().unwrap();
        let target = if r.action == "update" { p["proposal"].map().unwrap() } else { prior };
        let json = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
        assert_eq!(r.attempt, 1);
        assert_eq!(r.intent, self.version);
        assert_eq!(r.stage.to_string(), p["stage"].text().unwrap());
        assert_eq!(r.operation.to_string(), p["operation"].text().unwrap());
        assert_eq!(r.dispatch.to_string(), p["dispatch"].text().unwrap());
        assert_eq!(r.resource, row().resource());
        assert_eq!(cx.resource_id(), Some(r.resource));
        assert_eq!(r.action, p["action"].text().unwrap());
        assert_eq!(cx.instance_id(), r.instance.to_string());
        assert!(r.instance.to_string() == prior["instance"].text().unwrap());
        assert!(r.lookup == prior["lookup"].bytes().unwrap());
        assert!(r.scope == self.scope());
        assert!(r.prior == Some(&json(prior["attrs"].bytes().unwrap())));
        assert!(r.props.0 == json(target["props"].bytes().unwrap()));
    }

    fn send(&self, cx: &Cx, r: &Request<'_>) -> Result<(), ProviderError> {
        self.check(cx, r);
        self.sends.set(self.sends.get() + 1);
        if let Some(t) = self.expire_on_send {
            self.now.set(t);
        }
        if self.lose_reply { Err(ProviderError::new("lost reply")) } else { Ok(()) }
    }
}

impl Provider<Queue> for Account {
    async fn read(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<&Value>,
    ) -> Result<Observed<Value>, ProviderError> {
        panic!("ordinary read cannot prove ownership or finality")
    }
    async fn reconcile(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<Prior<'_, Queue>>,
    ) -> Result<Value, ProviderError> {
        panic!("must update the pinned copy")
    }
    async fn delete(&self, _: &Cx, _: &Queue, _: Option<&Value>) -> Result<(), ProviderError> {
        panic!("must delete the pinned copy")
    }
    async fn recover(&self, cx: &Cx, r: Request<'_>) -> Result<Recovery<Value>, ProviderError> {
        self.check(cx, &r);
        self.probes.set(self.probes.get() + 1);
        Ok(if r.action == "update" {
            Recovery::Applied(Value::from("updated"))
        } else {
            Recovery::Deleted
        })
    }
}

impl CreateProvider<Queue> for Account {
    fn scope(&self) -> &[u8] {
        self.approved["scope"].bytes().unwrap()
    }
    async fn absent(&self, _: &Cx, _: &Request<'_>) -> Result<bool, ProviderError> {
        panic!("unexpected creation probe")
    }
    async fn create(&self, _: &Cx, _: &Request<'_>) -> Result<Value, ProviderError> {
        panic!("unexpected creation")
    }
}
impl ExistingProvider<Queue> for Account {
    async fn observe_copy(
        &self,
        cx: &Cx,
        r: &Request<'_>,
    ) -> Result<(Owner, String), ProviderError> {
        self.check(cx, r);
        if let Some(t) = self.expire_on_read {
            self.now.set(t);
        }
        Ok((self.owner.clone(), self.physical.to_owned()))
    }
    async fn update_copy(&self, cx: &Cx, r: &Request<'_>) -> Result<Value, ProviderError> {
        assert_eq!(r.action, "update");
        self.send(cx, r)?;
        Ok(serde_json::json!({"delivery_delay":1,"name":"archive"}))
    }
    async fn delete_copy(&self, cx: &Cx, r: &Request<'_>) -> Result<(), ProviderError> {
        assert!(matches!(r.action, "delete" | "cleanup"));
        self.send(cx, r)
    }
}

fn prepared(action: &str, test: impl Fn(&Registry, &Registry, Grant, Existing<'_>, Account)) {
    both(QUOTA, |a, b, g| {
        let now = || 3000;
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let mut opening = body(&format!("{action}-open"));
        opening.as_object_mut().unwrap().remove("grant");
        let opening: Open = from_value(opening).unwrap();
        let head = &OBJECTS[&opening.predecessor];
        let base = Base {
            head: opening.predecessor.clone(),
            gate_sequence: 14,
            ownership_epoch: head["ownership_epoch"].as_u64().unwrap(),
            ..base()
        };
        a.open_operation(&g, opening, base, now).unwrap();
        call(a, &g, reserve("reserve-capacity")).unwrap();
        let Receipt::Charge(ack) = call(b, &g, Step::ChargeIndex).unwrap() else { panic!() };
        call(a, &g, Step::Confirm(Some(ack))).unwrap();
        let plan = plan(&g, &format!("{action}-freeze"));
        call(a, &g, Step::Freeze(&plan)).unwrap();
        let Receipt::Admitted(ack) = call(b, &g, Step::Admit).unwrap() else { panic!() };
        call(a, &g, Step::ConfirmBounds(&ack)).unwrap();

        let key = Key::parse("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8").unwrap();
        let key = RecordKey::new(binding.stack(), g.stage, "test-1", &key).unwrap();
        let record = format!("record-{action}");
        let pending = body(&record);
        let dispatch = from_value(pending["dispatch"].clone()).unwrap();
        let step = &OBJECTS[plan.root().unwrap()]["entries"][0]["value"];
        let intent = frame(&step["intent"]);
        let approval = plan.open_intent(&binding, &key, dispatch, &intent).unwrap();
        let approved = approval.payload().unwrap();
        let root = |name: &str| &OBJECTS[head["roots"][name].as_str().unwrap()];
        let pages =
            ["resources", "ownership", "evidence"].map(|name| canonical(root(name)).unwrap());
        let resource = frame(&root("resources")["entries"][0]["value"]);
        let entries = root("evidence")["entries"].as_array().unwrap();
        let slot = Slot::new("evidence", row().resource(), None).unwrap();
        let (entry, evidence, proof) = entries
            .iter()
            .find_map(|entry| {
                let bytes = frame(&entry["value"]);
                let proof = key.open(&bytes, &slot).unwrap();
                let instance = proof.payload().unwrap()["instance"].text().unwrap();
                (instance == step["instance"].as_str().unwrap()).then_some((entry, bytes, proof))
            })
            .unwrap();
        let c = Existing {
            binding: &binding,
            plan: &plan,
            key: &key,
            dispatch,
            intent: &intent,
            prior: PriorProof {
                head: &canonical(head).unwrap(),
                pages: &pages.each_ref().map(Vec::as_slice),
                resource: &resource,
                evidence: &evidence,
                evidence_id: from_value(entry["key"].clone()).unwrap(),
            },
        };
        let missing = Existing { prior: PriorProof { pages: &[], ..c.prior }, ..c };
        assert!(a.bind_existing(&g, &missing, now).is_err());
        if action == "cleanup" {
            // The active copy is authentic but is not the cleanup target.
            let active = &entries[0];
            assert_ne!(active["key"], entry["key"]);
            let wrong = Existing {
                prior: PriorProof {
                    evidence: &frame(&active["value"]),
                    evidence_id: from_value(active["key"].clone()).unwrap(),
                    ..c.prior
                },
                ..c
            };
            assert!(b.bind_existing(&g, &wrong, now).is_err());
        }
        a.bind_existing(&g, &c, now).unwrap();
        let mark = body(&format!("{action}-mark"));
        b.mark_dirty(&g, &plan, 0, &[row().resource()], mark["root"].as_str().unwrap(), now)
            .unwrap();
        let bytes = decode(pending["record"].as_str().unwrap()).unwrap();
        compare_existing(&c, &bytes);
        let first = a.record_existing(&g, &c, &bytes, 1, now).unwrap();
        assert_eq!(first.version, ok(&record)["version"]);
        assert_eq!(b.record_existing(&g, &c, &bytes, 1, now).unwrap(), first);
        assert!(call(b, &g, Step::BeginRelease).is_err());
        let account = Account {
            approved: approved.clone(),
            version: step["intent"]["version"].as_str().unwrap(),
            physical: proof.payload().unwrap()["physical_id"].text().unwrap().into(),
            owner: Owner::Ours,
            lose_reply: false,
            sends: Cell::new(0),
            probes: Cell::new(0),
            now: Cell::new(3000),
            expire_on_read: None,
            expire_on_send: None,
        };
        test(a, b, g, c, account);
    });
}

#[test]
fn dispatch_by_token_requires_one_journaled_provider() {
    use gesta_iac::{Providers, registered::Dispatcher};
    prepared("update", |a, b, g, c, account| {
        let now = || 3000;
        let ordinary = Providers::new().with::<Queue>(account);
        assert!(Dispatcher::new(&ordinary, Queue::TYPE, a, &g, &now).is_err());
        assert!(!b.read_dispatch(&g, c.plan, c.dispatch, now).unwrap().admitted);
    });
    prepared("update", |a, b, g, c, account| {
        let now = || 3000;
        let approved = account.approved.clone();
        let registered = Providers::new().with_registered::<Queue>(account);
        let driver = Dispatcher::new(&registered, Queue::TYPE, a, &g, &now).unwrap();
        assert_eq!(driver.scope(), approved["scope"].bytes().unwrap());
        assert_eq!(driver.existing(&c, &approved, 1).block_on().unwrap(), Outcome::Observed);
        assert!(driver.existing(&c, &approved, 1).block_on().is_err());
        assert_eq!(b.read_dispatch(&g, c.plan, c.dispatch, now).unwrap().entry.outcome, "observed");
    });
}

#[test]
fn only_the_observed_owned_copy_can_be_updated_or_deleted() {
    for action in ["update", "delete", "cleanup"] {
        prepared(action, |a, b, g, c, mut account| {
            let now = || 3000;
            let execute = |r: &Registry, p: &Account| {
                r.execute_existing(&g, &c, p, &p.approved, 1, now).block_on()
            };
            account.owner = Owner::Unmarked;
            assert!(execute(a, &account).is_err());
            account.owner = Owner::Ours;
            let physical = std::mem::replace(&mut account.physical, "different-copy".into());
            assert!(execute(b, &account).is_err());
            account.physical = physical;
            assert_eq!(account.sends.get(), 0);
            assert!(!b.read_dispatch(&g, c.plan, c.dispatch, now).unwrap().admitted);
            let (outcome, label) = if action == "update" {
                (Outcome::Observed, "observed")
            } else {
                (Outcome::Deleted, "deleted")
            };
            assert_eq!(execute(a, &account), Ok(outcome));
            assert!(execute(b, &account).is_err());
            assert_eq!(account.sends.get(), 1);
            let end = b.read_dispatch(&g, c.plan, c.dispatch, now).unwrap();
            assert_eq!(end.entry.outcome, label);
            let mut index =
                JournalIndex::new(g.stage, c.plan.operation(), row().resource(), c.dispatch, 7);
            index.outcome = Some(label.into());
            let slot = Slot::new("journal", row().resource(), Some(&index)).unwrap();
            let journal = c.key.open(&end.frame, &slot).unwrap();
            let payload = journal.payload().unwrap();
            assert!(payload["prior"] == account.approved["prior"]);
            assert!(payload["cleanup"].array().unwrap().is_empty());
            if action == "update" {
                let copy = payload["observed"].map().unwrap();
                assert!(
                    copy["attrs"].bytes().unwrap() == br#"{"delivery_delay":1,"name":"archive"}"#
                );
                prepare::check(a, b, &g, "update", c.binding, c.key, c.plan);
            } else {
                prepare::deletion(a, b, &g, &c, action);
            }
        });
    }
}

#[test]
fn expiration_fences_admission_and_settlement_separately() {
    prepared("update", |a, b, g, c, mut account| {
        account.expire_on_read = Some(g.expires_ms);
        assert!(
            a.execute_existing(&g, &c, &account, &account.approved, 1, || account.now.get())
                .block_on()
                .is_err()
        );
        assert_eq!(account.sends.get(), 0);
        let later = || g.expires_ms;
        let next = b.acquire(g.stage, from_value(body("takeover")).unwrap(), later).unwrap();
        assert!(!b.read_dispatch(&next, c.plan, c.dispatch, later).unwrap().admitted);
        assert!(a.recover_existing(&next, &c, &account, later).block_on().is_err());
        assert_eq!(account.probes.get(), 0);
    });
    prepared("delete", |a, b, g, c, mut account| {
        account.expire_on_send = Some(g.expires_ms);
        assert!(
            a.execute_existing(&g, &c, &account, &account.approved, 1, || account.now.get())
                .block_on()
                .is_err()
        );
        let later = || g.expires_ms;
        let next = b.acquire(g.stage, from_value(body("takeover")).unwrap(), later).unwrap();
        let sent = b.read_dispatch(&next, c.plan, c.dispatch, later).unwrap();
        assert!(sent.admitted);
        assert_eq!(sent.entry.outcome, "pending");
        assert_eq!(a.recover_existing(&next, &c, &account, later).block_on(), Ok(Outcome::Deleted));
        assert_eq!(account.sends.get(), 1);
    });
}

#[test]
fn takeover_recovers_the_original_attempt_without_sending_again() {
    for action in ["update", "delete", "cleanup"] {
        prepared(action, |a, b, g, c, mut account| {
            account.lose_reply = true;
            let p = &account.approved;
            assert_eq!(
                a.execute_existing(&g, &c, &account, p, 1, || 3000).block_on(),
                Ok(Outcome::Unknown)
            );
            assert!(call(b, &g, Step::BeginRelease).is_err());
            let later = || g.expires_ms;
            let next = b.acquire(g.stage, from_value(body("takeover")).unwrap(), later).unwrap();
            let pending = a.read_dispatch(&next, c.plan, c.dispatch, later).unwrap();
            assert_eq!(pending.entry.outcome, "unknown");
            assert!(a.recover_existing(&g, &c, &account, later).block_on().is_err());
            assert_eq!(account.probes.get(), 0);
            assert!(b.execute_existing(&next, &c, &account, p, 1, later).block_on().is_err());
            let expected = if action == "update" { Outcome::Observed } else { Outcome::Deleted };
            assert_eq!(b.recover_existing(&next, &c, &account, later).block_on(), Ok(expected));
            assert_eq!(a.recover_existing(&next, &c, &account, later).block_on(), Ok(expected));
            assert_eq!(account.probes.get(), 1);
            assert_eq!(account.sends.get(), 1);
        });
    }
}
