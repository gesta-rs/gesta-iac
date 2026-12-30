use super::*;
use gesta_iac::{
    Cx, Observed, Prior, Provider, ProviderError, Resource,
    dispatch::{CreateProvider, CreateResult as Outcome, Recovery, RecoveryRequest},
    record::{JournalIndex, Map, Slot},
};
use pollster::FutureExt as _;
use std::cell::{Cell, RefCell};

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct Queue(Value);
impl Resource for Queue {
    const TYPE: &'static str = "Cloudflare.Queue";
    type Attrs = String;
}

type Request<'a> = RecoveryRequest<'a, Queue, String>;
#[derive(Default)]
struct Account {
    scope: Vec<u8>,
    calls: Cell<u32>,
    probes: Cell<u32>,
    occupied: Cell<bool>,
    correlation: RefCell<Option<Value>>,
    reply: RefCell<Option<String>>,
    proof: RefCell<Option<Recovery<String>>>,
    clock: Cell<u64>,
    expire_at: Cell<Option<u64>>,
}
fn correlation(cx: &Cx, r: &Request<'_>) -> Value {
    assert!(!cx.fresh());
    assert_eq!(cx.instance_id(), r.instance.to_string());
    assert_eq!(r.action, "create");
    assert!(r.prior.is_none());
    serde_json::json!([
        r.stage,
        r.operation,
        r.resource,
        r.dispatch,
        r.intent,
        r.instance,
        r.scope,
        r.lookup,
        r.props
    ])
}
struct Legacy;
impl Provider<Queue> for Legacy {
    async fn read(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<&String>,
    ) -> Result<Observed<String>, ProviderError> {
        Ok(Observed::Gone)
    }
    async fn reconcile(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<Prior<'_, Queue>>,
    ) -> Result<String, ProviderError> {
        panic!("no legacy retry")
    }
    async fn delete(&self, _: &Cx, _: &Queue, _: Option<&String>) -> Result<(), ProviderError> {
        panic!("no legacy delete")
    }
}
impl Provider<Queue> for Account {
    async fn read(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<&String>,
    ) -> Result<Observed<String>, ProviderError> {
        panic!("ordinary reads cannot prove finality")
    }
    async fn reconcile(
        &self,
        _: &Cx,
        _: &Queue,
        _: Option<Prior<'_, Queue>>,
    ) -> Result<String, ProviderError> {
        panic!("must use the pinned lookup")
    }
    async fn delete(&self, _: &Cx, _: &Queue, _: Option<&String>) -> Result<(), ProviderError> {
        panic!("recovery cannot delete")
    }
    async fn recover(&self, cx: &Cx, r: Request<'_>) -> Result<Recovery<String>, ProviderError> {
        self.probes.set(self.probes.get() + 1);
        assert_eq!(self.correlation.borrow().as_ref(), Some(&correlation(cx, &r)));
        match self.proof.take() {
            Some(Recovery::Inconclusive) => Legacy.recover(cx, r).await,
            Some(proof) => Ok(proof),
            None => Err(ProviderError::new("transport")),
        }
    }
}
impl CreateProvider<Queue> for Account {
    fn scope(&self) -> &[u8] {
        &self.scope
    }
    async fn absent(&self, _: &Cx, _: &Request<'_>) -> Result<bool, ProviderError> {
        Ok(!self.occupied.get())
    }
    async fn create(&self, cx: &Cx, r: &Request<'_>) -> Result<String, ProviderError> {
        self.calls.set(self.calls.get() + 1);
        self.correlation.replace(Some(correlation(cx, r)));
        if let Some(expiry) = self.expire_at.get() {
            self.clock.set(expiry);
        }
        self.reply.take().ok_or_else(|| ProviderError::new("lost reply"))
    }
}
fn prepared(test: impl Fn(&Registry, &Registry, Grant, Create<'_>, &Map, Account)) {
    initial_create(|a, b, g, c| {
        let mark = body("first-mark");
        a.mark_dirty(&g, c.plan, 0, &[row().resource()], mark["root"].as_str().unwrap(), || 3000)
            .unwrap();
        let pending = decode(body("record-create")["record"].as_str().unwrap()).unwrap();
        b.record_create(
            &g,
            &c,
            JournalWrite { frame: &pending, expected: None, dirty_generation: Some(1) },
            || 3000,
        )
        .unwrap();
        let approval = c.plan.open_intent(c.binding, c.key, c.dispatch, c.intent).unwrap();
        let p = approval.payload().unwrap();
        let account = Account {
            scope: p["scope"].bytes().unwrap().to_vec(),
            clock: Cell::new(3000),
            ..Default::default()
        };
        test(a, b, g, c, p, account);
    });
}

#[test]
fn lost_reply_and_late_success_never_send_a_second_create() {
    prepared(|a, b, g, c, p, account| {
        let now = || account.clock.get();
        account.reply.replace(Some("late".into()));
        account.expire_at.set(Some(g.expires_ms));
        assert!(a.execute_create(&g, &c, &account, p, 1, now).block_on().is_err());
        let next = b.acquire(g.stage, from_value(body("takeover")).unwrap(), now).unwrap();
        let before = a.read_dispatch(&next, c.plan, c.dispatch, now).unwrap();
        assert!(before.admitted);
        assert_eq!(before.entry.outcome, "pending");
        assert!(a.recover_create(&g, &c, &account, now).block_on().is_err());
        assert_eq!(account.probes.get(), 0);
        assert_eq!(b.recover_create(&next, &c, &account, now).block_on(), Ok(Outcome::Unknown));
        let ambiguous = a.read_dispatch(&next, c.plan, c.dispatch, now).unwrap();
        assert_eq!(ambiguous.entry.outcome, "unknown");
        for proof in
            [Recovery::Inconclusive, Recovery::Deleted, Recovery::Applied("x".repeat(100_000))]
        {
            let invalid = matches!(proof, Recovery::Deleted);
            account.proof.replace(Some(proof));
            let result = a.recover_create(&next, &c, &account, now).block_on();
            assert_eq!(
                result,
                if invalid { Err(D::InvalidRecovery.into()) } else { Ok(Outcome::Unknown) }
            );
            assert_eq!(
                b.read_dispatch(&next, c.plan, c.dispatch, now).unwrap().entry,
                ambiguous.entry
            );
        }
        account.proof.replace(Some(Recovery::Applied("late".into())));
        assert_eq!(b.recover_create(&next, &c, &account, now).block_on(), Ok(Outcome::Observed));
        let probes = account.probes.get();
        assert_eq!(a.recover_create(&next, &c, &account, now).block_on(), Ok(Outcome::Observed));
        assert_eq!(account.probes.get(), probes);
        let end = b.read_dispatch(&next, c.plan, c.dispatch, now).unwrap();
        let mut index =
            JournalIndex::new(g.stage, c.plan.operation(), row().resource(), c.dispatch, 0);
        index.outcome = Some("observed".into());
        let record = c
            .key
            .open(&end.frame, &Slot::new("journal", row().resource(), Some(&index)).unwrap())
            .unwrap();
        assert_eq!(
            record.payload().unwrap()["observed"].map().unwrap()["attrs"].bytes().unwrap(),
            br#""late""#
        );
        assert_eq!(account.calls.get(), 1);
    });
}

#[test]
fn validate_before_create_and_settle_once() {
    prepared(|a, b, g, c, p, mut account| {
        let now = || 3000;
        account.scope.push(0);
        assert_eq!(
            a.execute_create(&g, &c, &account, p, 1, now).block_on(),
            Err(D::ScopeChanged.into())
        );
        account.scope.pop();
        account.occupied.set(true);
        assert_eq!(
            a.execute_create(&g, &c, &account, p, 1, now).block_on(),
            Err(D::ForeignOwner.into())
        );
        account.occupied.set(false);
        assert_eq!(
            a.execute_create(&g, &c, &account, p, 0, now).block_on(),
            Err(D::StaleDirty.into())
        );
        assert_eq!(account.calls.get(), 0);
        account.reply.replace(Some("created".into()));
        assert_eq!(a.execute_create(&g, &c, &account, p, 1, now).block_on(), Ok(Outcome::Observed));
        assert_eq!(
            b.execute_create(&g, &c, &account, p, 1, now).block_on(),
            Err(D::DispatchConflict.into())
        );
        assert_eq!(account.calls.get(), 1);
    });
}

#[test]
fn oversized_success_and_transport_failure_keep_the_reservation() {
    for oversized in [false, true] {
        prepared(|a, b, g, c, p, account| {
            let now = || 3000;
            if oversized {
                account.reply.replace(Some("x".repeat(100_000)));
            }
            let quota = free(a, &g);
            assert_eq!(
                a.execute_create(&g, &c, &account, p, 1, now).block_on(),
                Ok(Outcome::Unknown)
            );
            let snapshot = b.read_dispatch(&g, c.plan, c.dispatch, now).unwrap();
            assert_eq!(snapshot.entry.outcome, "unknown");
            assert!(snapshot.frame.len() < 4096);
            assert_eq!(free(b, &g), quota);
            if oversized {
                account.proof.replace(Some(Recovery::Applied("small".into())));
                assert_eq!(
                    b.recover_create(&g, &c, &account, now).block_on(),
                    Ok(Outcome::Observed)
                );
            } else {
                account.proof.replace(Some(Recovery::NotAppliedFinal));
                assert_eq!(
                    b.recover_create(&g, &c, &account, now).block_on(),
                    Ok(Outcome::NotAppliedFinal)
                );
                assert_eq!(
                    a.read_dispatch(&g, c.plan, c.dispatch, now).unwrap().entry,
                    snapshot.entry
                );
                assert!(b.execute_create(&g, &c, &account, p, 1, now).block_on().is_err());
                account.proof.replace(Some(Recovery::RefusedFinal));
                assert_eq!(a.recover_create(&g, &c, &account, now).block_on(), Ok(Outcome::Failed));
                assert_eq!(
                    b.read_dispatch(&g, c.plan, c.dispatch, now).unwrap().entry.outcome,
                    "failed"
                );
            }
            assert_eq!(account.calls.get(), 1);
        });
    }
}
