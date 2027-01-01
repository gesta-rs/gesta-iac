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
    diff: Diff,
    lose_reply: bool,
    observed: Cell<bool>,
    absent: Cell<bool>,
    sent: Cell<bool>,
    recovered: Cell<bool>,
}

impl Account {
    fn check(&self, cx: &Cx, r: &Request<'_>, target: &str) {
        assert_eq!(cx.resource_id(), Some(r.resource));
        let p = self.approval.payload().unwrap();
        let copy = p[target].map().unwrap();
        let prior = p["prior"].map().unwrap();
        let json = |bytes: &[u8]| serde_json::from_slice::<Value>(bytes).unwrap();
        assert_eq!(r.attempt, 1);
        assert_eq!(r.intent, self.version);
        if self.diff == Diff::Update {
            assert_eq!(r.action, "update");
            assert_eq!(target, "prior");
        } else {
            assert_eq!(r.action, p["action"].text().unwrap());
        }
        assert_eq!(r.dispatch.to_string(), p["dispatch"].text().unwrap());
        assert_eq!(r.operation.to_string(), p["operation"].text().unwrap());
        assert_eq!(r.stage.to_string(), p["stage"].text().unwrap());
        assert_eq!(r.resource, row().resource());
        assert_eq!(cx.instance_id(), r.instance.to_string());
        assert!(r.instance.to_string() == copy["instance"].text().unwrap());
        assert!(r.scope == self.scope());
        assert!(r.lookup == copy["lookup"].bytes().unwrap());
        let desired = if r.action == "update" { p["proposal"].map().unwrap() } else { copy };
        assert!(r.props.0 == json(desired["props"].bytes().unwrap()));
        assert!(r.prior == Some(&json(prior["attrs"].bytes().unwrap())));
    }

    fn send(&self) -> Result<(), ProviderError> {
        assert!(!self.sent.replace(true), "duplicate mutation");
        if self.lose_reply { Err(ProviderError::new("lost reply")) } else { Ok(()) }
    }
}

impl Provider<Queue> for Account {
    fn diff(&self, _: &Queue, _: &Queue, _: Option<&Value>) -> Diff {
        self.diff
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
            self.check(cx, &r, if r.action == "update" { "prior" } else { "proposal" });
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
    async fn update_copy(&self, cx: &Cx, r: &Request<'_>) -> Result<Value, ProviderError> {
        self.check(cx, r, "prior");
        assert_eq!(r.action, "update");
        assert!(self.observed.get());
        assert!(!self.absent.get());
        self.send()?;
        Ok(serde_json::json!({"name":"archive"}))
    }
    async fn delete_copy(&self, cx: &Cx, r: &Request<'_>) -> Result<(), ProviderError> {
        assert_eq!(r.action, "replace_delete_first");
        self.check(cx, r, "prior");
        assert!(self.observed.get());
        self.send()
    }
}

fn publish_prior(a: &Registry, b: &Registry, g: &Grant, binding: &gesta_iac::StageBinding) {
    let now = || 2000;
    let mut request = body("prior-open");
    request.as_object_mut().unwrap().remove("grant");
    let opening: Open = from_value(request).unwrap();
    let op = opening.operation;
    let capacity = opening.requested_capacity;
    let predecessor = canonical(&OBJECTS[&opening.predecessor]).unwrap();
    let base = Base {
        head: opening.predecessor.clone(),
        gate_sequence: 12,
        ownership_epoch: 0,
        dirty: Dirty { generation: 0, root: None },
    };
    a.open_operation(g, opening, base, now).unwrap();
    let root = body("prior-freeze")["plan_root"].as_str().unwrap().to_owned();
    let bytes = canonical(&OBJECTS[&root]).unwrap();
    let plan =
        FrozenPlan::verify(g.stage, op, &root, |id| (id == root).then_some(bytes.as_slice()))
            .unwrap();
    let charge = |step| b.capacity_step(g, op, capacity, step, now).unwrap();
    charge(reserve("prior-capacity"));
    let Receipt::Charge(ack) = charge(Step::ChargeIndex) else { panic!() };
    charge(Step::Confirm(Some(ack)));
    charge(Step::Freeze(&plan));
    let Receipt::Admitted(ack) = charge(Step::Admit) else { panic!() };
    charge(Step::ConfirmBounds(&ack));
    let row: Row = from_value(ok("prior-reserve")["declaration"].clone()).unwrap();
    a.reserve_declaration(g, row.clone(), now).unwrap();
    b.reserve_owner(g, &row, &plan, now).unwrap();
    a.mark_dirty(g, &plan, 0, &[row.resource()], body("prior-mark")["root"].as_str().unwrap(), now)
        .unwrap();
    let secret = Key::parse("ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8").unwrap();
    let key = RecordKey::new(binding.stack(), g.stage, "test-1", &secret).unwrap();
    let dispatch = plan.dispatch_ids().next().unwrap();
    let intent = frame(&OBJECTS[&root]["entries"][0]["value"]["intent"]);
    let c = Create {
        binding,
        plan: &plan,
        key: &key,
        dispatch,
        predecessor: &predecessor,
        intent: &intent,
    };
    let pending = decode(body("prior-record-pending")["record"].as_str().unwrap()).unwrap();
    let entry = a
        .record_create(
            g,
            &c,
            JournalWrite { frame: &pending, expected: None, dirty_generation: Some(1) },
            now,
        )
        .unwrap();
    let approval = plan.open_intent(binding, &key, dispatch, &intent).unwrap();
    b.admit_create(g, &c, approval.payload().unwrap(), &entry.version, 1, now).unwrap();
    let observed = decode(body("prior-record-observed")["record"].as_str().unwrap()).unwrap();
    a.record_create(
        g,
        &c,
        JournalWrite { frame: &observed, expected: Some(&entry.version), dirty_generation: None },
        now,
    )
    .unwrap();
    prepare::check(a, b, g, "prior", binding, &key, &plan);
}

#[path = "reduction.rs"]
mod reduction;

fn replacement(
    name: &str,
    lose_reply: bool,
    short_budget: bool,
    reduction: Option<(Diff, reduction::Writer)>,
) {
    both_roots(QUOTA, |a, b, mut g, local| {
        let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
        let fresh = name == "replacement" && lose_reply
            || matches!(reduction, Some((_, reduction::Writer::LostUpdate)));
        if fresh {
            publish_prior(a, b, &g, &binding);
        }
        let mut opening = body(&format!("{name}-open"));
        opening.as_object_mut().unwrap().remove("grant");
        let opening: Open = from_value(opening).unwrap();
        let head = &OBJECTS[&opening.predecessor];
        let mark = body(&format!("{name}-mark"));
        let generation = if fresh {
            b.current_base(&binding).unwrap().dirty.generation
        } else {
            mark["expected_generation"].as_u64().unwrap()
        };
        let base = Base {
            head: opening.predecessor.clone(),
            gate_sequence: 14,
            ownership_epoch: head["ownership_epoch"].as_u64().unwrap(),
            dirty: Dirty { generation, root: None },
        };
        let mut now = 3000;
        let deadline = 900_000;
        let clean = fresh.then(|| {
            assert_eq!(b.current_base(&binding), Ok(base.clone()));
            a.retain_history(&g, &base, deadline, || now).unwrap();
            b.retain_history(&g, &base, deadline - 1, || now).unwrap();
            b.pin_resources(&binding, &base, || now).unwrap()
        });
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
        if let Some((diff, writer)) = reduction {
            reduction::check(a, b, &g, &first, diff, writer);
            return;
        }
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
        if let Some(clean) = clean {
            let base = a.current_base(&binding).unwrap();
            let marked = b.pin_resources(&binding, &base, || now).unwrap();
            assert_eq!(clean.head, marked.head);
            assert_ne!(clean.dirty, marked.dirty);
            assert!(a.pinned_dirty(&binding, &clean, None, 1, || now).unwrap().is_empty());
            assert_eq!(
                a.pinned_dirty(&binding, &marked, None, 1, || now).unwrap(),
                [row().resource()]
            );
            let mut forged = clean.clone();
            forged.dirty = marked.dirty.clone();
            assert_eq!(b.pinned_dirty(&binding, &forged, None, 1, || now), Err(Error::Restart));
            b.unpin_resources(&binding, marked.id, || now).unwrap();
            a.unpin_resources(&binding, clean.id, || now).unwrap();
        }

        for (i, c) in std::iter::once(&first).chain(successor).enumerate() {
            let recovered;
            let recovered_pages;
            let restored;
            let new_plan;
            let c = if fresh && i == 1 {
                new_plan = b.recover_plan(&g, || now).unwrap();
                let dispatch = new_plan.dispatch_ids().nth(1).unwrap();
                recovered = b.recover_existing_input(&g, &new_plan, dispatch, || now).unwrap();
                recovered_pages = recovered.pages.iter().map(Vec::as_slice).collect::<Vec<_>>();
                restored = Existing {
                    binding: &binding,
                    plan: &new_plan,
                    key: &key,
                    dispatch,
                    intent: &recovered.intent,
                    prior: PriorProof {
                        head: &recovered.head,
                        pages: &recovered_pages,
                        resource: &recovered.resource,
                        evidence: &recovered.evidence,
                        evidence_id: recovered.evidence_id,
                    },
                };
                &restored
            } else {
                c
            };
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
            compare_existing(c, &bytes);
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
                diff: Diff::Replace { delete_first: !delete_first },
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
            account.diff = Diff::Replace { delete_first };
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
                if fresh {
                    let resumed = b.recover_plan(&g, || now).unwrap();
                    assert_eq!(resumed.root().unwrap(), body("recover-replacement-plan")["root"]);
                    let dispatch = resumed.dispatch_ids().nth(i).unwrap();
                    let input = b.recover_existing_input(&g, &resumed, dispatch, || now).unwrap();
                    assert_eq!(
                        input.evidence,
                        decode(ok("recover-prior-evidence")["record"].as_str().unwrap()).unwrap()
                    );
                    let paths = input.pages.iter().map(Vec::as_slice).collect::<Vec<_>>();
                    let prior = PriorProof {
                        head: &input.head,
                        pages: &paths,
                        resource: &input.resource,
                        evidence: &input.evidence,
                        evidence_id: input.evidence_id,
                    };
                    let resumed_call = Existing {
                        binding: &binding,
                        plan: &resumed,
                        key: &key,
                        dispatch,
                        intent: &input.intent,
                        prior,
                    };
                    assert_eq!(
                        b.recover_existing(&g, &resumed_call, &account, || now).block_on(),
                        Ok(outcome)
                    );
                } else {
                    assert_eq!(b.recover_existing(&g, c, &account, || now).block_on(), Ok(outcome));
                }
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
        let reader = fresh.then(|| {
            let snapshot = a.current_base(&binding).unwrap();
            let mut stale = snapshot.clone();
            stale.dirty.generation += 1;
            assert_eq!(b.pin_resources(&binding, &stale, || now), Err(Error::Restart));
            let pin = a.pin_resources(&binding, &snapshot, || now).unwrap();
            assert_eq!(pin.dirty, snapshot.dirty);
            let old = b.pinned_resource(&binding, &pin, row().resource(), || now).unwrap();
            assert_eq!(old, first.prior.resource);
            (pin, old)
        });
        prepare::check(a, b, &g, name, &binding, &key, &plan);
        if let Some((pin, old)) = reader {
            let before = || pin.expires_ms - 1;
            let expired = || pin.expires_ms;
            assert_eq!(a.begin_reclamation(&binding, before), Ok(None));
            assert_eq!(
                b.pinned_resource(&binding, &pin, row().resource(), before),
                Ok(old.clone())
            );
            let current = a.current_base(&binding).unwrap();
            let live = b.pin_resources(&binding, &current, before).unwrap();
            let new = a.pinned_resource(&binding, &live, row().resource(), before).unwrap();
            assert_ne!(new, old);
            assert_eq!(
                a.pinned_resources(&binding, &pin, None, 1, before).unwrap().unavailable,
                [row().resource()].into()
            );
            assert!(
                b.pinned_resources(&binding, &live, None, 1, before)
                    .unwrap()
                    .unavailable
                    .is_empty()
            );
            assert_eq!(
                b.pinned_resource(&binding, &pin, row().resource(), expired),
                Err(Error::Restart)
            );
            assert_eq!(
                b.pinned_dirty(&binding, &pin, None, 256, before).unwrap(),
                [row().resource()]
            );
            assert!(
                a.pinned_dirty(&binding, &pin, Some(row().resource()), 1, before)
                    .unwrap()
                    .is_empty()
            );
            assert_eq!(b.pinned_dirty(&binding, &pin, None, 257, before), Err(Error::InvalidLimit));
            assert_eq!(a.pinned_dirty(&binding, &pin, None, 1, expired), Err(Error::Restart));
            assert_eq!(a.begin_reclamation(&binding, expired), Ok(None));
            let history = a.pin_history(&binding, &pin.head, || deadline - 1).unwrap();
            assert_eq!(history.head, pin.head);
            assert!(history.dirty.root.is_none());
            assert_eq!(b.pin_history(&binding, &pin.head, || deadline), Err(Error::Restart));
            assert_eq!(a.begin_reclamation(&binding, || deadline), Ok(None));
            assert_eq!(
                b.pinned_resource(&binding, &history, row().resource(), || deadline).unwrap(),
                old
            );
            let page = a.pinned_resources(&binding, &history, None, 1, || deadline).unwrap();
            assert_eq!(page.entries[0].1, old);
            let foreign =
                gesta_iac::registry::ResourceCursor { pin: pin.id, after: row().resource() };
            assert_eq!(
                b.pinned_resources(&binding, &history, Some(foreign), 1, || deadline),
                Err(Error::Restart)
            );
            b.unpin_resources(&binding, history.id, || deadline).unwrap();
            let expired = || deadline;
            let live = a.pin_resources(&binding, &current, expired).unwrap();
            let ticket = a.begin_reclamation(&binding, expired).unwrap().unwrap();
            assert_eq!(ticket.parent, pin.head);
            assert_eq!(b.acknowledge_reclamation(&binding, &ticket), Err(Error::AckMismatch));
            let mut wrong = ticket.clone();
            wrong.edge = live.head.clone();
            assert_eq!(a.release_edge(&binding, &wrong), Err(Error::AckMismatch));
            let files = local.map(|dir| dir.join(".registry").join(format!("objects-{}", g.stage)));
            if let Some(dir) = &files {
                assert!(dir.join(&ticket.edge).is_file());
            }
            let effect = b.release_edge(&binding, &ticket).unwrap();
            assert_eq!(effect.remaining, 0);
            if let Some(dir) = &files {
                assert!(!dir.join(&ticket.edge).exists());
            }
            assert_eq!(a.begin_reclamation(&binding, expired), Ok(Some(ticket.clone())));
            assert_eq!(a.release_edge(&binding, &ticket), Ok(effect));
            b.acknowledge_reclamation(&binding, &ticket).unwrap();
            for _ in 0..16 {
                let Some(next) = b.begin_reclamation(&binding, expired).unwrap() else {
                    break;
                };
                assert_eq!(a.release_edge(&binding, &ticket), Err(Error::AckMismatch));
                a.release_edge(&binding, &next).unwrap();
                b.acknowledge_reclamation(&binding, &next).unwrap();
            }
            assert_eq!(a.begin_reclamation(&binding, expired), Ok(None));
            if let Some(dir) = files {
                let old_version =
                    root("resources")["entries"][0]["value"]["version"].as_str().unwrap();
                assert!(!dir.join(old_version).exists());
                assert_eq!(
                    b.pinned_resources(&binding, &live, None, 1, expired).unwrap().entries[0].1,
                    new
                );
            }
            assert_eq!(b.pinned_resource(&binding, &live, row().resource(), expired), Ok(new));
            b.unpin_resources(&binding, live.id, expired).unwrap();
            assert_eq!(
                a.pinned_resource(&binding, &live, row().resource(), expired),
                Err(Error::Restart)
            );
        }
    });
}

#[test]
fn local_ranges_follow_the_committed_catalog_after_a_move_and_interrupted_cleanup() {
    use std::fs;
    let dir = TempDir::new("published-files");
    fs::create_dir(&*dir).unwrap();
    let root = dir.join("original");
    let a = Registry::local(&root);
    let g = setup(&a, QUOTA, false);
    let binding = a.register(from_value(registration("register-first")).unwrap()).unwrap();
    publish_prior(&a, &a, &g, &binding);
    let base = a.current_base(&binding).unwrap();
    let moved = dir.join("moved");
    fs::rename(&root, &moved).unwrap();
    let admin = moved.join(".registry");
    let files = admin.join(format!("objects-{}", g.stage));
    let roots = &OBJECTS[&base.head]["roots"];
    let leaf = roots["resources"].as_str().unwrap();
    let entry = &OBJECTS[leaf]["entries"][0]["value"];
    let version = entry["version"].as_str().unwrap();
    let bytes = frame(entry);
    let path = files.join(version);
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert_eq!(fs::read(files.join(leaf)).unwrap(), canonical(&OBJECTS[leaf]).unwrap());
    for file in fs::read_dir(&admin).unwrap() {
        let file = file.unwrap().path();
        if file.extension().is_some_and(|ext| ext == "json") {
            assert!(
                !fs::read_to_string(file).unwrap().contains(VERSIONS[version].as_str().unwrap())
            );
        }
    }
    #[cfg(unix)]
    let inode = {
        use std::os::unix::fs::MetadataExt;
        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o077, 0);
        meta.ino()
    };
    let b = Registry::local(&moved);
    let pin = b.pin_resources(&binding, &base, || 3000).unwrap();
    let journal = admin.join("object-changes");
    let orphan = "f".repeat(64);
    let lost = "a".repeat(64);
    let changes = BTreeMap::from([(g.stage, [version, &orphan, &lost])]);
    let write_private = |path: &std::path::Path, bytes: &[u8]| {
        use std::io::Write;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options.open(path).unwrap().write_all(bytes).unwrap();
    };
    // A live file, an interrupted write and an already completed unlink.
    write_private(&journal, &serde_json::to_vec(&changes).unwrap());
    write_private(&files.join(&orphan), b"partial");
    let read = || b.pinned_resources(&binding, &pin, None, 1, || 3001);
    assert_eq!(read().unwrap().entries[0].1, bytes);
    assert!(!journal.exists() && !files.join(&orphan).exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, symlink};
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
        let saved = moved.join("saved");
        fs::rename(&path, &saved).unwrap();
        symlink(&saved, &path).unwrap();
        assert!(read().is_err());
        fs::remove_file(&path).unwrap();
        fs::rename(saved, &path).unwrap();
    }
    let unrelated = files.join(roots["evidence"].as_str().unwrap());
    fs::remove_file(unrelated).unwrap();
    assert_eq!(read().unwrap().entries[0].1, bytes);
    fs::write(&path, vec![0; bytes.len()]).unwrap();
    assert_eq!(read(), Err(D::InvalidIndex.into()));
    fs::remove_file(&path).unwrap();
    assert!(read().is_err());
}

#[test]
fn create_first_preserves_prior_cleanup_after_success_or_takeover() {
    replacement("create-first", false, false, None);
    replacement("create-first", true, false, None);
}

#[test]
fn delete_first_requires_deleted_prior_even_after_takeover() {
    replacement("replacement", false, false, None);
    replacement("replacement", true, false, None);
}

#[test]
fn delete_first_must_cover_both_outcomes_before_reserving() {
    replacement("replacement", false, true, None);
}
