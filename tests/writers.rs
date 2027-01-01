mod support;

use gesta_iac::{
    identity::StageId,
    registry::{Error, Grant, Lease, Registry},
};
use serde_json::{Value, from_value, to_value};
use std::{sync::Barrier, thread};
use support::TempDir;

fn case(rows: &str, name: &str) -> Value {
    rows.lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|row| row["case"] == name)
        .unwrap_or_else(|| panic!("missing v9 case {name}"))
}

fn wire(name: &str) -> Value {
    case(include_str!("fixtures/m32-1/v9/wire.jsonl"), name)
}

fn setup(reg: &Registry) -> StageId {
    let request = |name| {
        case(include_str!("fixtures/m32-1/v9/registry.jsonl"), name)["input"]["request"].take()
    };
    reg.initialize(from_value(request("bootstrap-fresh")).unwrap()).unwrap();
    let mut create = wire("create-project")["input"]["request"].take();
    create["body"]["request"] = create["headers"]["gesta-request"].take();
    reg.create_project(from_value(create["body"].take()).unwrap()).unwrap();
    reg.register(from_value(request("register-first")).unwrap()).unwrap().stage()
}

fn both(test: impl Fn(&Registry, &Registry, StageId, Lease)) {
    let lease: Lease =
        from_value(wire("initial-lease")["input"]["request"]["body"].take()).unwrap();
    let memory = Registry::memory();
    test(&memory, &memory, setup(&memory), lease.clone());
    let dir = TempDir::new("writers");
    let local = Registry::local(&*dir);
    test(&local, &Registry::local(&*dir), setup(&local), lease);
}

fn successor(lease: Lease) -> Lease {
    Lease {
        holder: "second".into(),
        nonce: "00000000000000000000000000000036".parse().unwrap(),
        ..lease
    }
}

#[test]
fn v9_initial_lease_replays_only_the_original_request() {
    both(|reg, other, stage, lease| {
        let grant = reg.acquire(stage, lease.clone(), || 1000).unwrap();
        assert_eq!(
            to_value(&grant).unwrap(),
            wire("initial-lease")["expect"]["ok"]["body"]["grant"]
        );
        for changed in [
            Lease { holder: "second".into(), ..lease.clone() },
            Lease { ttl_ms: lease.ttl_ms + 1, ..lease.clone() },
        ] {
            assert_eq!(other.acquire(stage, changed, || 2000), Err(Error::RequestConflict));
        }
        assert_eq!(other.acquire(stage, lease, || 3000).unwrap(), grant);
        assert_eq!(reg.check_writer(&grant, || 3000), Ok(()));
    });
}

#[test]
fn admission_requires_an_existing_stage_and_current_permits() {
    both(|reg, other, stage, lease| {
        let unknown = "00000000000000000000000000000047".parse().unwrap();
        assert_eq!(reg.acquire(unknown, lease.clone(), || 1000), Err(Error::UnknownStage));
        assert_eq!(reg.break_writer(lease.store, unknown, 0), Err(Error::UnknownStage));
        let page = other.list(lease.store, None, 10, None).unwrap();
        assert_eq!(page.items.len(), 1);
        assert_eq!(page.items[0].stage(), stage);
        let wrong = "000000000000000000000000000000ff".parse().unwrap();
        for (bad, error) in [
            (Lease { store: wrong, ..lease.clone() }, Error::WrongStore),
            (Lease { binding_generation: 2, ..lease.clone() }, Error::StaleBinding),
            (Lease { membership_generation: 4, ..lease.clone() }, Error::StaleMembership),
            (Lease { graph_generation: 2, ..lease.clone() }, Error::StalePermit),
        ] {
            assert_eq!(reg.acquire(stage, bad, || 1000), Err(error));
        }
        let first = other.acquire(stage, lease, || 1000).unwrap();
        assert_eq!((first.writer_generation, first.token), (1, 1));
    });
}

#[test]
fn session_checks_the_preview_before_issuing_a_token() {
    use gesta_iac::Stack;
    both(|reg, other, stage, mut lease| {
        let request = |name| {
            from_value(
                case(include_str!("fixtures/m32-1/v9/registry.jsonl"), name)["input"]["request"]
                    .take(),
            )
            .unwrap()
        };
        let mut stack = Stack::new("bank/backend/prod".parse().unwrap());
        let old = reg.bind_references(lease.store, &stack).unwrap();
        let missing = Stack::new("bank/backend/test".parse().unwrap());
        let preview = other.bind_references(lease.store, &missing).unwrap();
        assert!(matches!(
            reg.acquire_session(&preview, &missing, lease.clone(), || 1000),
            Err(Error::UnknownStage)
        ));
        let producer = other.register(request("second-stage")).unwrap();
        let replay = reg.register(request("register-first")).unwrap();
        assert_eq!(replay.registered_at(), lease.membership_generation);
        lease.membership_generation = producer.registered_at();
        assert!(matches!(
            other.acquire_session(&old, &stack, lease.clone(), || 1000),
            Err(Error::StaleMembership)
        ));

        let source = stack.reference("backend", "test");
        stack.output("url", source.output::<String>("url"));
        let current = reg.bind_references(lease.store, &stack).unwrap();
        let mut redirected = current.clone();
        redirected.producers[0].binding = replay.clone();
        assert!(matches!(
            other.acquire_session(&redirected, &stack, lease.clone(), || 1000),
            Err(Error::StaleBinding)
        ));
        let bad = Lease { binding_generation: lease.binding_generation + 1, ..lease.clone() };
        assert!(matches!(
            reg.acquire_session(&current, &stack, bad, || 1000),
            Err(Error::StaleBinding)
        ));
        let bad = Lease { graph_generation: 2, ..lease.clone() };
        assert!(matches!(
            reg.acquire_session(&current, &stack, bad, || 1000),
            Err(Error::StalePermit)
        ));

        let mut session = other.acquire_session(&current, &stack, lease.clone(), || 1000).unwrap();
        assert_eq!(session.address(), stack.stage());
        assert_eq!(session.binding(), &replay);
        assert_eq!(session.producers()[0].binding, producer);
        assert_eq!((session.grant().stage, session.grant().token), (stage, 1));
        let retry = reg.acquire_session(&current, &stack, lease, || 1500).unwrap();
        assert_eq!(session.grant(), retry.grant());
        session.renew(60_000, || 2000).unwrap();
        assert_eq!(retry.release(|| 3000), Err(Error::GrantMismatch));
        reg.check_writer(session.grant(), || 3000).unwrap();
        let closed = session.release(|| 3000).unwrap();
        assert_eq!(session.release(|| 4000), Ok(closed));
        assert_eq!(reg.check_writer(session.grant(), || 4000), Err(Error::StaleWriter));
    });
}

#[test]
fn ttl_bounds_apply_to_acquisition_and_renewal() {
    both(|reg, other, stage, lease| {
        for ttl_ms in [999, 600_001] {
            let bad = Lease { ttl_ms, ..lease.clone() };
            assert_eq!(reg.acquire(stage, bad, || 1000), Err(Error::BadRequest));
        }
        let short = Lease { ttl_ms: 1000, ..lease.clone() };
        let first = reg.acquire(stage, short, || 1000).unwrap();
        assert_eq!(first.expires_ms, 2000);
        for ttl_ms in [999, 600_001] {
            assert_eq!(other.renew(&first, ttl_ms, || 1500), Err(Error::BadRequest));
        }
        let renewed = other.renew(&first, 1000, || 1500).unwrap();
        assert_eq!(renewed.expires_ms, 2500);
        let extended = reg.renew(&renewed, 600_000, || 2000).unwrap();
        assert_eq!(extended.expires_ms, 602_000);
        let long = Lease { ttl_ms: 600_000, ..successor(lease) };
        let next = other.acquire(stage, long, || extended.expires_ms).unwrap();
        assert_eq!(next.expires_ms, 1_202_000);
    });
}

#[test]
fn concurrent_claims_admit_only_one_writer() {
    both(|reg, other, stage, lease| {
        let rival = successor(lease.clone());
        let start = Barrier::new(2);
        let (left, right) = thread::scope(|scope| {
            let worker = scope.spawn(|| {
                start.wait();
                reg.acquire(stage, lease.clone(), || 1000)
            });
            start.wait();
            let result = other.acquire(stage, rival.clone(), || 1000);
            (worker.join().unwrap(), result)
        });
        let (winner, request) = match (left, right) {
            (Ok(grant), Err(Error::LeaseBusy)) => (grant, lease),
            (Err(Error::LeaseBusy), Ok(grant)) => (grant, rival),
            result => panic!("unexpected acquisition results: {result:?}"),
        };
        assert_eq!(winner.nonce, request.nonce);
        assert_eq!(other.acquire(stage, request, || 2000).unwrap(), winner);
        assert_eq!(reg.check_writer(&winner, || 2000), Ok(()));
    });
}

#[test]
fn forged_grants_cannot_write_extend_or_close_a_live_lease() {
    both(|reg, other, stage, lease| {
        let grant = reg.acquire(stage, lease.clone(), || 1000).unwrap();
        for (forged, error) in [
            (Grant { token: grant.token + 1, ..grant.clone() }, Error::LeaseLost),
            (Grant { expires_ms: grant.expires_ms + 1, ..grant.clone() }, Error::GrantMismatch),
            (Grant { holder: "second".into(), ..grant.clone() }, Error::GrantMismatch),
            (Grant { nonce: successor(lease).nonce, ..grant.clone() }, Error::GrantMismatch),
            (
                Grant { writer_generation: grant.writer_generation + 1, ..grant.clone() },
                Error::StaleWriter,
            ),
        ] {
            assert_eq!(other.check_writer(&forged, || 2000), Err(error));
            assert_eq!(other.renew(&forged, 60_000, || 2000), Err(error));
            assert_eq!(other.release(&forged, || 2000), Err(error));
        }
        assert_eq!(reg.check_writer(&grant, || 2000), Ok(()));
    });
}

#[test]
fn lost_renew_response_replays_without_extending_again() {
    both(|reg, other, stage, lease| {
        let first = reg.acquire(stage, lease.clone(), || 1000).unwrap();
        let renewed = reg.renew(&first, lease.ttl_ms, || 2000).unwrap();
        assert_eq!(renewed, Grant { expires_ms: 62_000, ..first.clone() });
        assert_eq!(other.check_writer(&first, || 3000), Err(Error::GrantMismatch));
        assert_eq!(other.renew(&first, lease.ttl_ms + 1, || 3000), Err(Error::GrantMismatch));
        assert_eq!(other.renew(&first, lease.ttl_ms, || 4000).unwrap(), renewed);
        assert_eq!(reg.check_writer(&renewed, || first.expires_ms), Ok(()));
        assert_eq!(reg.check_writer(&renewed, || renewed.expires_ms), Err(Error::LeaseLost));
    });
}

#[test]
fn expiry_fences_the_previous_writer_at_the_deadline() {
    both(|reg, other, stage, lease| {
        let first = reg.acquire(stage, lease.clone(), || 1000).unwrap();
        let next = successor(lease);
        let end = first.expires_ms;
        assert_eq!(reg.check_writer(&first, || end - 1), Ok(()));
        assert_eq!(other.acquire(stage, next.clone(), || end - 1), Err(Error::LeaseBusy));
        assert_eq!(reg.check_writer(&first, || end), Err(Error::LeaseLost));
        assert_eq!(reg.renew(&first, next.ttl_ms, || end), Err(Error::LeaseLost));
        let second = other.acquire(stage, next, || end).unwrap();
        assert!(second.writer_generation > first.writer_generation);
        assert!(second.token > first.token);
        assert_eq!(reg.check_writer(&first, || end), Err(Error::StaleWriter));
        assert_eq!(reg.renew(&first, 60_000, || end), Err(Error::StaleWriter));
        assert_eq!(reg.release(&first, || end), Err(Error::StaleWriter));
        assert_eq!(reg.check_writer(&second, || end), Ok(()));
    });
}

#[test]
fn release_replays_and_break_requires_the_current_generation() {
    both(|reg, other, stage, lease| {
        let first = reg.acquire(stage, lease.clone(), || 1000).unwrap();
        let closed = reg.release(&first, || 2000).unwrap();
        assert_eq!(closed, first.writer_generation + 1);
        assert_eq!(other.release(&first, || 3000), Ok(closed));
        assert_eq!(other.check_writer(&first, || 3000), Err(Error::StaleWriter));
        let second = other.acquire(stage, successor(lease), || 3000).unwrap();
        assert_eq!(second.writer_generation, closed + 1);
        assert!(second.token > first.token);
        assert_eq!(reg.break_writer(second.store, stage, closed), Err(Error::StaleWriter));
        assert_eq!(reg.check_writer(&second, || 3000), Ok(()));
        let generation = second.writer_generation;
        assert_eq!(reg.break_writer(second.store, stage, generation), Ok(generation + 1));
        assert_eq!(other.check_writer(&second, || 3000), Err(Error::StaleWriter));
    });
}

#[test]
fn takeover_inherits_durable_stage_work_and_cannot_extend_the_reservation() {
    use gesta_iac::{registry::Mode, reservation::Row};
    let input =
        case(include_str!("fixtures/m32-1/v9/registry.jsonl"), "typed-other-type")["input"].take();
    let original: Row = from_value(input["existing"].clone()).unwrap();
    let other_key: Row = from_value(input["candidate"].clone()).unwrap();
    both(|reg, other, stage, lease| {
        let first = reg.acquire(stage, lease.clone(), || 1000).unwrap();
        assert_eq!(reg.reserve_declaration(&first, original.clone(), || 2000), Ok(true));
        assert_eq!(other.reserve_declaration(&first, original.clone(), || 3000), Ok(false));
        let end = first.expires_ms;
        assert_eq!(
            reg.reserve_declaration(&first, other_key.clone(), || end),
            Err(Error::LeaseLost)
        );
        let second = other.acquire(stage, successor(lease), || end).unwrap();
        assert_eq!(second.mode, Mode::RecoveryOnly);
        assert_eq!(second.operation, Some(original.operation()));
        assert_eq!(
            reg.reserve_declaration(&first, original.clone(), || end),
            Err(Error::StaleWriter)
        );
        assert_eq!(reg.reserve_declaration(&second, original.clone(), || end), Ok(false));
        assert_eq!(
            reg.reserve_declaration(&second, other_key.clone(), || end),
            Err(Error::RecoveryOnly)
        );
        let mut wrong = input["existing"].clone();
        wrong["operation"] = serde_json::json!("0000000000000000000000000000004d");
        assert_eq!(
            reg.reserve_declaration(&second, from_value(wrong).unwrap(), || end),
            Err(Error::WrongOperation)
        );
        let forged = Grant { mode: Mode::Active, operation: None, ..second.clone() };
        assert_eq!(
            reg.reserve_declaration(&forged, other_key.clone(), || end),
            Err(Error::GrantMismatch)
        );
        reg.release(&second, || end).unwrap();
        let next: Lease = from_value(wire("takeover")["input"]["request"]["body"].take()).unwrap();
        let third = other.acquire(stage, next, || end + 1).unwrap();
        assert_eq!(third.operation, second.operation);
        assert_eq!(third.mode, Mode::RecoveryOnly);
    });
}

#[test]
fn membership_change_fences_existing_grants_but_not_inventory_reads() {
    both(|reg, other, stage, lease| {
        let first = reg.acquire(stage, lease.clone(), || 1000).unwrap();
        let req=case(include_str!("fixtures/m32-1/v9/registry.jsonl"),"second-stage")["input"]["request"].take();
        other.register(from_value(req).unwrap()).unwrap();
        assert_eq!(reg.check_writer(&first, || 2000), Err(Error::StaleMembership));
        assert_eq!(reg.renew(&first, 60_000, || 2000), Err(Error::StaleMembership));
        let mut next = successor(lease);
        next.membership_generation = 4;
        let current = other.acquire(stage, next, || 2000).unwrap();
        assert_eq!(current.writer_generation, 2);
        assert_eq!(reg.list(first.store, None, 10, None).unwrap().items.len(), 2);
    });
}

#[test]
fn an_unrepresentable_expiry_does_not_consume_a_generation() {
    both(|reg, other, stage, lease| {
        let max = gesta_iac::record::MAX_COUNTER;
        let now = max - lease.ttl_ms;
        assert_eq!(reg.acquire(stage, lease.clone(), || now + 1), Err(Error::CounterExhausted));
        let g = other.acquire(stage, lease.clone(), || now).unwrap();
        assert_eq!((g.expires_ms, g.writer_generation), (max, 1));
        assert_eq!(reg.renew(&g, lease.ttl_ms, || now + 1), Err(Error::CounterExhausted));
        assert_eq!(other.check_writer(&g, || max - 1), Ok(()));
    });
}

#[test]
fn reopening_preserves_renewal_and_break_fences() {
    let dir = TempDir::new("writers-reopen");
    let open = || Registry::local(&*dir);
    let stage = setup(&open());
    let lease: Lease =
        from_value(wire("initial-lease")["input"]["request"]["body"].take()).unwrap();
    let first = open().acquire(stage, lease.clone(), || 1000).unwrap();
    let renewed = open().renew(&first, lease.ttl_ms, || 2000).unwrap();
    assert_eq!(open().renew(&first, lease.ttl_ms, || 3000).unwrap(), renewed);
    let closed = open().break_writer(lease.store, stage, renewed.writer_generation).unwrap();
    let next = open().acquire(stage, successor(lease), || 3000).unwrap();
    assert_eq!(next.writer_generation, closed + 1);
    assert!(next.token > renewed.token);
    assert_eq!(open().check_writer(&renewed, || 3000), Err(Error::StaleWriter));
    assert_eq!(open().check_writer(&next, || 3000), Ok(()));
}
