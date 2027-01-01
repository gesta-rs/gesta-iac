use super::*;
use gesta_iac::{
    Cx, Observed, Prior, Provider, ProviderError, Resource,
    dispatch::{CreateProvider, CreateResult as Outcome, Recovery, RecoveryRequest, Retry},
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
    delay_next: Cell<bool>,
}
fn correlation(cx: &Cx, r: &Request<'_>) -> Value {
    assert!(!cx.fresh());
    assert_eq!(cx.resource_id(), Some(r.resource));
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
        assert_eq!(r.attempt, u64::from(self.calls.get()));
        let proof = self.proof.take();
        if self.delay_next.replace(false) {
            let mut waiting = true;
            std::future::poll_fn(|cx| {
                if std::mem::take(&mut waiting) {
                    cx.waker().wake_by_ref();
                    std::task::Poll::Pending
                } else {
                    std::task::Poll::Ready(())
                }
            })
            .await;
        }
        match proof {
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
        assert_eq!(r.attempt, u64::from(self.calls.get()));
        let current = correlation(cx, r);
        if let Some(original) = self.correlation.replace(Some(current.clone())) {
            assert_eq!(original, current);
        }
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
fn only_one_retry_consumes_a_durable_final_proof_after_takeover() {
    prepared(|a, b, g, c, p, account| {
        let retry = |number| Retry { attempt: number, dirty_generation: 1, proposed: p };
        let now = || 3000;
        assert_eq!(a.execute_create(&g, &c, &account, p, 1, now).block_on(), Ok(Outcome::Unknown));
        assert_eq!(
            b.retry_create(&g, &c, &account, retry(1), now).block_on(),
            Err(D::Inconclusive.into())
        );
        account.proof.replace(Some(Recovery::NotAppliedFinal));
        assert_eq!(
            a.recover_create(&g, &c, &account, now).block_on(),
            Ok(Outcome::NotAppliedFinal)
        );
        let later = || g.expires_ms;
        let successor = b.acquire(g.stage, from_value(body("takeover")).unwrap(), later).unwrap();
        let stored = b.read_dispatch(&successor, c.plan, c.dispatch, later).unwrap();
        assert_eq!(stored.attempt, 1);
        assert!(stored.not_applied_final);
        assert_eq!(
            b.recover_create(&successor, &c, &account, later).block_on(),
            Ok(Outcome::NotAppliedFinal)
        );
        assert_eq!(account.probes.get(), 1);
        assert!(a.retry_create(&g, &c, &account, retry(1), later).block_on().is_err());
        assert_eq!(
            b.retry_create(
                &successor,
                &c,
                &account,
                Retry { dirty_generation: 0, ..retry(1) },
                later
            )
            .block_on(),
            Err(D::StaleDirty.into())
        );
        account.occupied.set(true);
        assert_eq!(
            b.retry_create(&successor, &c, &account, retry(1), later).block_on(),
            Err(D::ForeignOwner.into())
        );
        account.occupied.set(false);
        assert_eq!(account.calls.get(), 1);
        account.reply.replace(Some("retried".into()));
        assert_eq!(
            a.retry_create(&successor, &c, &account, retry(1), later).block_on(),
            Ok(Outcome::Observed)
        );
        assert_eq!(
            b.retry_create(&successor, &c, &account, retry(1), later).block_on(),
            Err(D::DispatchConflict.into())
        );
        let settled = b.read_dispatch(&successor, c.plan, c.dispatch, later).unwrap();
        assert_eq!(settled.entry.outcome, "observed");
        assert_eq!(settled.attempt, 2);
        assert!(!settled.not_applied_final);
        assert_eq!(account.calls.get(), 2);
    });
}

#[test]
fn late_proof_cannot_authorize_another_call_under_the_same_unknown_digest() {
    use std::task::{Context, Waker};
    prepared(|a, b, g, c, p, account| {
        let now = || 3000;
        let retry = |number| Retry { attempt: number, dirty_generation: 1, proposed: p };
        assert_eq!(a.execute_create(&g, &c, &account, p, 1, now).block_on(), Ok(Outcome::Unknown));
        let before = b.read_dispatch(&g, c.plan, c.dispatch, now).unwrap();
        account.proof.replace(Some(Recovery::NotAppliedFinal));
        account.delay_next.set(true);
        let mut delayed = std::pin::pin!(a.recover_create(&g, &c, &account, now));
        assert!(delayed.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_pending());
        account.proof.replace(Some(Recovery::NotAppliedFinal));
        assert_eq!(
            b.recover_create(&g, &c, &account, now).block_on(),
            Ok(Outcome::NotAppliedFinal)
        );
        assert_eq!(
            b.retry_create(&g, &c, &account, retry(1), now).block_on(),
            Ok(Outcome::Unknown)
        );
        assert_eq!(delayed.block_on(), Err(D::StaleJournal.into()));
        let second = a.read_dispatch(&g, c.plan, c.dispatch, now).unwrap();
        assert_eq!(second.entry, before.entry);
        assert_eq!(second.attempt, 2);
        assert!(!second.not_applied_final);
        assert_eq!(
            b.retry_create(&g, &c, &account, retry(2), now).block_on(),
            Err(D::Inconclusive.into())
        );
        account.proof.replace(Some(Recovery::NotAppliedFinal));
        assert_eq!(
            a.recover_create(&g, &c, &account, now).block_on(),
            Ok(Outcome::NotAppliedFinal)
        );
        assert_eq!(
            b.retry_create(&g, &c, &account, retry(1), now).block_on(),
            Err(D::DispatchConflict.into())
        );
        assert_eq!(account.calls.get(), 2);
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
