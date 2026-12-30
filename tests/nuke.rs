//! `nuke`: every resource a stage made, found by its providers' `list` and by the stage's state,
//! deleted without the program. A dry run unless told to delete; protected and retained resources
//! are kept, and rows whose resources are all gone are removed.

mod support;

use gesta_iac::{
    Engine, Evidence, MemoryStore, Nuke, NukeOptions, NukeReport, Stack, StageAddress, StateStore,
};
use pollster::FutureExt as _;
use support::*;

/// A stage whose names do not share app/test's prefix.
fn staging() -> StageAddress {
    StageAddress::in_default("app", "staging").unwrap()
}

/// Plan a nuke of `stage` with `engine`, and delete if `yes`.
fn nuke_with<T: StateStore>(
    engine: &Engine<T>,
    stage: &StageAddress,
    yes: bool,
) -> (Nuke, Option<NukeReport>) {
    nuke_opts(engine, stage, NukeOptions::default(), yes)
}

fn nuke_opts<T: StateStore>(
    engine: &Engine<T>,
    stage: &StageAddress,
    options: NukeOptions,
    yes: bool,
) -> (Nuke, Option<NukeReport>) {
    async {
        let session = engine.open(stage).await.unwrap();
        let nuke = session.plan_nuke(options).await.unwrap();
        let report = if yes { Some(session.nuke(&nuke).await.unwrap()) } else { None };
        session.close().await.unwrap();
        (nuke, report)
    }
    .block_on()
}

fn nuke(world: &World, yes: bool) -> (Nuke, Option<NukeReport>) {
    nuke_with(&world.engine(), &stage(), yes)
}

/// Deploy `program` to `stage` on `world`.
fn deploy_to(world: &World, stage: &StageAddress, program: &dyn Fn(&mut Stack)) {
    let engine = world.engine();
    let report = async {
        let session = engine.open(stage).await.unwrap();
        let mut stack = session.stack().await;
        program(&mut stack);
        let plan = session.plan(&stack).await.unwrap();
        let report = session.apply(&plan).await.unwrap();
        session.close().await.unwrap();
        report
    }
    .block_on();
    assert!(report.succeeded(), "{report:#?}");
}

/// Lines of a rendered nuke, without the header and footer.
fn lines(nuke: &Nuke) -> Vec<String> {
    nuke.to_string().lines().filter(|l| l.starts_with("  ")).map(str::to_owned).collect()
}

/// A bucket made outside gesta, with no marker.
fn outside(world: &World, name: &str) {
    world.cloud.buckets.borrow_mut().insert(
        format!("x-{name}"),
        CloudBucket { name: name.into(), region: "eu".into(), tags: Vec::new(), owner: None },
    );
}

#[test]
fn a_dry_run_lists_what_the_stage_made_and_changes_nothing() {
    let world = World::default();
    deploy(&world, &v1);
    deploy_to(&world, &staging(), &v1);
    outside(&world, "unrelated");
    let shape = world.cloud.shape();
    let before = held(&world.store);
    world.take_log();

    let (nuke, _) = nuke(&world, false);
    let rendered = nuke.to_string();
    assert!(rendered.starts_with("Nuke for default/app/test (state: 3 rows):\n"), "{rendered}");
    assert_eq!(
        lines(&nuke),
        [
            "  - delete  app-test-thumbs-i0000002  Fake.Function  name, state",
            "  - delete  app-test-logs-i0000003    Fake.Bucket    tags, state",
            "  - delete  app-test-photos-i0000001  Fake.Bucket    tags, state",
        ]
    );
    assert!(
        rendered.ends_with(
            "Dry run: nothing was deleted. Run again with --yes to delete 3 resources.\n"
        ),
        "{rendered}"
    );
    assert_eq!(nuke.deletes(), 3);
    // Reads only: the cloud and the state are as they were.
    assert!(world.take_log().is_empty());
    assert_eq!(world.cloud.shape(), shape);
    assert_eq!(held(&world.store), before);
}

#[test]
fn nuke_deletes_by_rank_and_removes_the_rows_it_emptied() {
    let world = World::default();
    deploy(&world, &v1);
    deploy_to(&world, &staging(), &v1);
    outside(&world, "unrelated");
    world.take_log();

    let (_, report) = nuke(&world, true);
    let report = report.unwrap();
    assert!(report.succeeded(), "{report}");
    // The function goes first: a bucket in use cannot be deleted.
    assert_eq!(
        world.take_log(),
        ["delete function thumbs", "delete bucket logs", "delete bucket photos"]
    );
    assert_eq!(report.to_string(), "Deleted 3 resources and removed 3 rows.\n");
    let (rows, _, outputs) = held(&world.store);
    assert!(rows.is_empty() && outputs.is_none(), "{rows:?} {outputs:?}");
    // The other stage and the unrelated bucket are untouched.
    assert_eq!(
        world.cloud.shape(),
        ["bucket eu []", "bucket eu []", "bucket us []", "function 128 -> bucket in eu"]
    );
    // Nothing is left to find.
    let (again, _) = nuke(&world, false);
    assert_eq!(again.deletes(), 0);
    assert_eq!(again.to_string(), "Nothing found for default/app/test.\n");
}

#[test]
fn protected_and_retained_resources_are_kept_with_their_rows() {
    let world = World::default();
    let guarded = |stack: &mut Stack| {
        let photos = stack.add("photos", Bucket::new("eu"));
        stack.protect(&photos);
        stack.add("thumbs", Function { bucket: photos.output("id"), memory: 128 });
        let logs = stack.add("logs", Bucket::new("us"));
        stack.retain(&logs);
    };
    deploy(&world, &guarded);
    world.take_log();

    let (nuke, report) = nuke(&world, true);
    assert_eq!(
        lines(&nuke),
        [
            "  - delete  app-test-thumbs-i0000002  Fake.Function  name, state",
            "    keep    app-test-logs-i0000003    Fake.Bucket    state: retained",
            "    keep    app-test-photos-i0000001  Fake.Bucket    state: protected",
        ]
    );
    assert!(report.unwrap().succeeded());
    assert_eq!(world.take_log(), ["delete function thumbs"]);
    let mut kept: Vec<String> = world.rows().into_iter().map(|r| r.fqn).collect();
    kept.sort();
    assert_eq!(kept, ["logs", "photos"]);
    // Something went, so references no longer see the stage's last outputs.
    assert!(held(&world.store).2.is_none());
}

#[test]
fn an_unmarked_resource_under_a_name_state_records_is_kept() {
    let world = World::default();
    deploy(&world, &|stack: &mut Stack| {
        stack.add("photos", Bucket { name: Some("shared".into()), ..Bucket::new("eu") });
    });
    // The stage's bucket is deleted outside gesta, and someone else's takes its name.
    let recorded = world.row("photos").attrs.unwrap()["id"].as_str().unwrap().to_owned();
    world.cloud.buckets.borrow_mut().remove(&recorded);
    outside(&world, "shared");
    world.take_log();

    let (nuke, report) = nuke(&world, true);
    assert_eq!(
        lines(&nuke),
        ["    keep    shared  Fake.Bucket  not this stage's: it has no gesta markers"]
    );
    assert_eq!(nuke.deletes(), 0);
    assert!(report.unwrap().succeeded());
    assert!(!world.take_log().iter().any(|op| op.starts_with("delete")));
    assert!(world.cloud.buckets.borrow().contains_key("x-shared"));
    // Its row stays, as for a resource whose markers name someone else.
    assert_eq!(world.rows().iter().map(|r| r.fqn.as_str()).collect::<Vec<_>>(), ["photos"]);
}

#[test]
fn without_state_what_the_markers_and_name_shapes_show_is_deleted() {
    let world = World::default();
    deploy(&world, &v2);
    deploy_to(&world, &staging(), &v1);
    outside(&world, "app-test-photos-abcdefgh");
    outside(&world, "app-test-notes");
    // The stage's state is lost.
    let lost = MemoryStore::new();
    let engine = world.engine_on(&lost);
    world.take_log();

    let (nuke, report) = nuke_with(&engine, &stage(), true);
    assert!(nuke.to_string().starts_with("Nuke for default/app/test (no state):\n"), "{nuke}");
    assert_eq!(
        lines(&nuke),
        [
            "  - delete  app-test-thumbs-i0000002  Fake.Function  name",
            "  - delete  app-test-photos-abcdefgh  Fake.Bucket    name",
            "  - delete  app-test-photos-i0000001  Fake.Bucket    tags",
            "  - delete  archive                   Fake.Bucket    tags",
        ]
    );
    assert!(report.unwrap().succeeded());
    // A name of the stage's shape is taken as the stage's: without state nothing says otherwise.
    // One without an instance suffix is not.
    assert_eq!(
        world.cloud.shape(),
        ["bucket eu []", "bucket eu []", "bucket us []", "function 128 -> bucket in eu"]
    );
    assert!(world.cloud.buckets.borrow().contains_key("x-app-test-notes"));
}

#[test]
fn a_failed_delete_is_reported_and_its_row_kept_until_a_rerun_deletes_it() {
    for when in [When::Before, When::After] {
        let world = World::default();
        deploy(&world, &v1);
        world.cloud.fail(Op::Delete, "photos", when);
        let (_, report) = nuke(&world, true);
        let report = report.unwrap();
        assert!(!report.succeeded(), "{report}");
        let rendered = report.to_string();
        assert!(rendered.contains("app-test-photos-i0000001: injected Delete fault"), "{rendered}");
        assert_eq!(world.rows().iter().map(|r| r.fqn.as_str()).collect::<Vec<_>>(), ["photos"]);

        let (_, report) = nuke(&world, true);
        assert!(report.unwrap().succeeded(), "{when:?}");
        assert!(world.rows().is_empty() && world.cloud.shape().is_empty(), "{when:?}");
    }
}

#[test]
fn every_state_write_of_nuke_is_crashed_and_the_rerun_converges() {
    let writes = {
        let world = World::default();
        deploy(&world, &v1);
        let counting = Crashing::after(&world.store, 1_000);
        nuke_with(&world.engine_on(&counting), &stage(), true);
        1_000 - counting.writes_left()
    };
    // The outputs record, then a row per resource.
    assert_eq!(writes, 4);
    for crash in 0..writes {
        let world = World::default();
        deploy(&world, &v1);
        let crashing = Crashing::after(&world.store, crash);
        let engine = world.engine_on(&crashing);
        let crashed = async {
            let session = engine.open(&stage()).await?;
            let nuke = session.plan_nuke(NukeOptions::default()).await?;
            session.nuke(&nuke).await
        }
        .block_on();
        assert!(crashed.is_err(), "crash at write {crash}");
        let (_, report) = nuke(&world, true);
        assert!(report.unwrap().succeeded(), "crash at write {crash}");
        assert!(world.rows().is_empty(), "crash at write {crash}");
        assert!(world.cloud.shape().is_empty(), "crash at write {crash}");
        assert!(held(&world.store).2.is_none(), "crash at write {crash}");
    }
}

#[test]
fn evidence_reads_as_the_lines_show_it() {
    assert_eq!(Evidence::Tags.to_string(), "tags");
    assert_eq!(Evidence::Name.to_string(), "name");
    assert_eq!(Evidence::State.to_string(), "state");
}

#[test]
fn what_a_provider_keeps_holds_its_row_until_it_lets_nuke_delete_it() {
    let world = World::default();
    deploy(&world, &v1);
    let photos = world.row("photos").attrs.unwrap()["id"].as_str().unwrap().to_owned();
    // The fake's stand-in for a bucket that holds objects.
    world.cloud.buckets.borrow_mut().get_mut(&photos).unwrap().tags = vec!["full".into()];

    let (nuke, report) = nuke(&world, true);
    assert_eq!(
        lines(&nuke),
        [
            "  - delete  app-test-thumbs-i0000002  Fake.Function  name, state",
            "  - delete  app-test-logs-i0000003    Fake.Bucket    tags, state",
            "    keep    app-test-photos-i0000001  Fake.Bucket    not empty; empty_buckets deletes its objects",
        ]
    );
    assert_eq!(report.unwrap().to_string(), "Deleted 2 resources and removed 2 rows.\n");
    assert_eq!(world.rows().iter().map(|r| r.fqn.as_str()).collect::<Vec<_>>(), ["photos"]);

    let empty = NukeOptions { empty_buckets: true };
    let (nuke, report) = nuke_opts(&world.engine(), &stage(), empty, true);
    assert_eq!(
        lines(&nuke),
        ["  - delete  app-test-photos-i0000001  Fake.Bucket  tags, state  with its objects"]
    );
    assert_eq!(report.unwrap().to_string(), "Deleted 1 resource and removed 1 row.\n");
    assert!(world.rows().is_empty() && world.cloud.buckets.borrow().is_empty());
}
