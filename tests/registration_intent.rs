mod support;

use gesta_iac::registry::{
    CreateProject, Error, Initialize, Register, Registry,
    intent::{Intent, Request},
};
use std::{fs, str::FromStr, sync::Barrier, thread};
use support::TempDir;

fn id<T: FromStr>(value: u8) -> T {
    format!("{value:032x}").parse().unwrap_or_else(|_| panic!("invalid test id"))
}

fn client_dir(name: &str) -> TempDir {
    let dir = TempDir::new(name);
    fs::create_dir(&*dir).unwrap();
    dir
}

fn bootstrap() -> Request {
    Request::Initialize(Initialize { request: id(1), store: id(2), default_project: id(3) })
}

fn project() -> Request {
    Request::CreateProject(CreateProject {
        request: id(4),
        store: id(2),
        expected_membership_generation: 1,
        name: "bank".into(),
        project: id(5),
    })
}

fn register() -> Register {
    Register {
        request: id(6),
        store: id(2),
        expected_membership_generation: 2,
        project: id(5),
        stack: id(7),
        stack_name: "backend".into(),
        stage: id(8),
        stage_name: "prod".into(),
    }
}

#[test]
fn recover_before_dispatch_and_replay_lost_replies_after_membership_changes() {
    fn exercise(first: &Registry, reopened: &Registry) {
        let client = client_dir("registration-client");
        let operations = [bootstrap(), project(), Request::Register(register())];
        let mut results = Vec::new();
        for (i, request) in operations.into_iter().enumerate() {
            let slot = client.join(i.to_string());
            Intent::prepare(&slot, request.clone()).unwrap();
            assert_eq!(Intent::reopen(&slot).unwrap().into_request(), request);
            let original = Intent::reopen(&slot).unwrap().send(first).unwrap();
            results.push((slot, request, original));
        }
        first
            .register(Register {
                request: id(9),
                stage: id(10),
                stage_name: "dev".into(),
                expected_membership_generation: 3,
                ..register()
            })
            .unwrap();
        for (slot, request, original) in results {
            assert_eq!(Intent::reopen(&slot).unwrap().send(reopened).unwrap(), original);
            assert_eq!(Intent::prepare(&slot, request).unwrap().send(reopened).unwrap(), original);
        }
        assert_eq!(reopened.discover(Some(id(2))).unwrap().membership_generation, 4);
    }
    let memory = Registry::memory();
    exercise(&memory, &memory);
    let root = TempDir::new("registration-registry");
    exercise(&Registry::local(&*root), &Registry::local(&*root));
}

#[test]
fn changed_inputs_never_overwrite_a_pending_request() {
    let client = client_dir("registration-conflict");
    let slot = client.join("operation");
    Intent::prepare(&slot, Request::Register(register())).unwrap();
    for changed in [
        Register { request: id(11), ..register() },
        Register { store: id(11), ..register() },
        Register { expected_membership_generation: 3, ..register() },
        Register { project: id(11), ..register() },
        Register { stack: id(11), ..register() },
        Register { stage: id(11), ..register() },
        Register { stack_name: "other".into(), ..register() },
        Register { stage_name: "other".into(), ..register() },
    ] {
        assert_eq!(
            Intent::prepare(&slot, Request::Register(changed)).unwrap_err(),
            Error::RequestConflict
        );
    }
    let other =
        Request::Initialize(Initialize { request: id(6), store: id(2), default_project: id(3) });
    assert_eq!(Intent::prepare(&slot, other).unwrap_err(), Error::RequestConflict);
    assert_eq!(Intent::reopen(&slot).unwrap().into_request(), Request::Register(register()));
}

#[test]
fn concurrent_proposals_can_only_send_one_set_of_candidates() {
    let client = client_dir("registration-race");
    let slot = client.join("operation");
    let barrier = Barrier::new(2);
    let propose = |stage| {
        barrier.wait();
        Intent::prepare(&slot, Request::Register(Register { stage: id(stage), ..register() }))
    };
    let (a, b) = thread::scope(|scope| {
        let a = scope.spawn(|| propose(11));
        let b = propose(12);
        (a.join().unwrap(), b)
    });
    let winner = match (a, b) {
        (Ok(intent), Err(Error::RequestConflict)) | (Err(Error::RequestConflict), Ok(intent)) => {
            intent
        }
        other => panic!("unexpected registration race: {other:?}"),
    };
    assert_eq!(Intent::reopen(&slot).unwrap().into_request(), winner.into_request());
}

#[test]
fn missing_torn_or_corrupted_files_require_rediscovery() {
    let client = client_dir("registration-recovery");
    let slot = client.join("operation");
    let path = slot.join("request");
    assert_eq!(Intent::reopen(&slot).unwrap_err(), Error::Recovery);
    assert!(!slot.exists());
    Intent::prepare(&slot, Request::Register(register())).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    let name = bytes.windows(4).position(|s| s == b"prod").unwrap();
    bytes[name] = b'b';
    fs::write(&path, &bytes).unwrap();
    assert_eq!(Intent::reopen(&slot).unwrap_err(), Error::Recovery);
    fs::write(&path, &bytes[..16]).unwrap();
    assert_eq!(Intent::reopen(&slot).unwrap_err(), Error::Recovery);
    fs::remove_file(&path).unwrap();
    assert_eq!(Intent::reopen(&slot).unwrap_err(), Error::Recovery);
    assert_eq!(Intent::prepare(&slot, bootstrap()).unwrap_err(), Error::Recovery);
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn reject_links_and_public_permissions_without_touching_the_target() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let client = client_dir("registration-private");
    let slot = client.join("operation");
    let path = slot.join("request");
    Intent::prepare(&slot, bootstrap()).unwrap();
    let bytes = fs::read(&path).unwrap();
    assert_eq!(slot.metadata().unwrap().permissions().mode() & 0o077, 0);
    assert_eq!(path.metadata().unwrap().permissions().mode() & 0o077, 0);
    fs::set_permissions(&slot, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(Intent::reopen(&slot).unwrap_err(), Error::Recovery);
    fs::set_permissions(&slot, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(Intent::reopen(&slot).unwrap_err(), Error::Recovery);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let alias = client.join("alias");
    symlink(&slot, &alias).unwrap();
    assert_eq!(Intent::prepare(&alias, bootstrap()).unwrap_err(), Error::Recovery);
    let target = client.join("target");
    fs::hard_link(&path, &target).unwrap();
    assert_eq!(Intent::reopen(&slot).unwrap_err(), Error::Recovery);
    fs::remove_file(&path).unwrap();
    symlink(&target, &path).unwrap();
    assert_eq!(Intent::prepare(&slot, bootstrap()).unwrap_err(), Error::Recovery);
    assert_eq!(fs::read(target).unwrap(), bytes);
}
