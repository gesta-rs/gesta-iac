//! The shared command line, driven through injected arguments, environment and terminal.

mod support;

use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::rc::Rc;

use gesta_iac::kms::{Encrypted, KeyService, ServiceError, Zeroizing};
use gesta_iac::seal::{Context, Key, KeyWrapper, Keyring, KeysFn, StateKey};
use gesta_iac::secrets::{Command, DotEnv, Env, LocalBoxFuture, SecretSource, redact, setting};
use gesta_iac::{Cli, GeneratedSecret, Removal, Stack, StageAddress, StateStore};
use pollster::FutureExt as _;
use support::service::{FakeKey, Service};
use support::*;

fn program(stack: &mut Stack) {
    let photos = stack.add("photos", Bucket::new("eu"));
    stack.add("thumbs", Function { bucket: photos.output("id"), memory: 128 });
    stack.add("logs", Bucket::new("us"));
    stack.output("photos_url", photos.output::<String>("url"));
}

/// Run `args` with `answer` typed at any prompt and `USER=test` in the environment.
fn cli(world: &World, args: &str, answer: &str) -> (u8, String) {
    cli_with(world, &program, args, answer)
}

fn cli_with(world: &World, program: &dyn Fn(&mut Stack), args: &str, answer: &str) -> (u8, String) {
    run_cli(world, program, args, Opts { answer, ..Opts::default() })
}

/// Run `args` with `env` (plus `USER=test`) as the whole environment, writing to a terminal or not.
fn cli_styled(world: &World, args: &str, env: &[(&str, &str)], terminal: bool) -> (u8, String) {
    run_cli(world, &program, args, Opts { env, terminal, ..Opts::default() })
}

type Sources = dyn Fn(&StageAddress) -> Vec<Box<dyn SecretSource>>;

/// How a test runs the command line.
#[derive(Default)]
struct Opts<'a> {
    /// Typed at any prompt.
    answer: &'a str,
    /// The whole environment, plus `USER=test`.
    env: &'a [(&'a str, &'a str)],
    terminal: bool,
    sources: Option<&'a Sources>,
    /// The key wrappers the program configures.
    keys: Option<&'a KeysFn>,
    without_env: bool,
    /// Someone at a terminal, to ask for a passphrase.
    typist: Option<&'a Typist>,
}

/// Someone at a terminal: types `answers` in order at passphrase prompts, and remembers what
/// was asked.
#[derive(Default)]
struct Typist {
    answers: RefCell<VecDeque<String>>,
    asked: RefCell<Vec<String>>,
}

impl Typist {
    fn new(answers: &[&str]) -> Self {
        let answers = answers.iter().map(|a| (*a).to_owned()).collect();
        Self { answers: RefCell::new(answers), asked: RefCell::default() }
    }

    fn type_answer(&self, question: &str) -> std::io::Result<String> {
        self.asked.borrow_mut().push(question.to_owned());
        let answer = self.answers.borrow_mut().pop_front();
        answer.ok_or_else(|| std::io::Error::other("nothing more to type"))
    }

    fn asked(&self) -> Vec<String> {
        self.asked.borrow().clone()
    }
}

fn run_cli(world: &World, program: &dyn Fn(&mut Stack), args: &str, opts: Opts) -> (u8, String) {
    let engine = world.engine();
    let mut cli = Cli::new("app", &engine, program).terminal(opts.terminal);
    if let Some(sources) = opts.sources {
        cli = cli.secrets(sources);
    }
    if let Some(keys) = opts.keys {
        cli = cli.key_wrappers(keys);
    }
    if opts.without_env {
        cli = cli.without_env();
    }
    let prompt = opts.typist.map(|typist| move |question: &str| typist.type_answer(question));
    if let Some(prompt) = &prompt {
        cli = cli.passphrase_prompt(prompt);
    }
    let args: Vec<String> = args.split_whitespace().map(str::to_owned).collect();
    let env: Vec<(String, String)> =
        opts.env.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
    let env = move |name: &str| {
        let found = env.iter().find(|(key, _)| key == name).map(|(_, value)| value.clone());
        found.or_else(|| (name == "USER").then(|| "test".to_owned()))
    };
    let mut input = std::io::Cursor::new(opts.answer.as_bytes().to_vec());
    let mut out = Vec::new();
    let code = pollster::block_on(cli.run(&args, env, &mut input, &mut out));
    (code, String::from_utf8(out).unwrap())
}

/// A fresh directory for one test's files.
fn scratch(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("gesta-cli-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const TOKEN: &str = "GESTA_TEST_TOKEN";

/// Run `args` with a program that only looks up [`TOKEN`]; returns the exit code, the output, and
/// what the lookup gave the program (its value, or its error), if the program ran.
fn token(world: &World, args: &str, opts: Opts) -> (u8, String, Option<Result<String, String>>) {
    let seen = RefCell::new(None);
    let program = |stack: &mut Stack| {
        let found = stack.secret(TOKEN).map(|s| s.reveal().unwrap()).map_err(|e| e.to_string());
        *seen.borrow_mut() = Some(found);
    };
    let (code, out) = run_cli(world, &program, args, opts);
    (code, out, seen.into_inner())
}

#[test]
fn the_environment_comes_first_then_the_sources_in_order() {
    let world = World::default();
    let file = scratch("order").join(".env");
    std::fs::write(&file, format!("{TOKEN}=from-file\n")).unwrap();
    let sources = move |_: &StageAddress| -> Vec<Box<dyn SecretSource>> {
        let other = Env::from_fn(|key| (key == TOKEN).then(|| "from-other".to_owned()));
        vec![DotEnv::file(&file).into(), other.into()]
    };
    let env = &[(TOKEN, "from-env")];
    let opts = || Opts { env, sources: Some(&sources), ..Opts::default() };

    let (code, out, seen) = token(&world, "plan --stage test", opts());
    assert_eq!((code, seen), (0, Some(Ok("from-env".into()))), "{out}");
    let (_, _, seen) = token(&world, "plan --stage test", Opts { without_env: true, ..opts() });
    assert_eq!(seen, Some(Ok("from-file".into())));
}

#[test]
fn each_stage_builds_its_own_sources() {
    let world = World::default();
    let sources = |stage: &StageAddress| -> Vec<Box<dyn SecretSource>> {
        let value = format!("for-{}", stage.stage());
        vec![Env::from_fn(move |key| (key == TOKEN).then(|| value.clone())).into()]
    };
    for stage in ["a", "b"] {
        let opts = Opts { sources: Some(&sources), ..Opts::default() };
        let (_, out, seen) = token(&world, &format!("plan --stage {stage}"), opts);
        assert_eq!(seen, Some(Ok(format!("for-{stage}"))), "{out}");
    }
}

#[test]
fn a_secret_no_source_holds_names_every_source_tried() {
    let world = World::default();
    let (_, _, seen) = token(&world, "plan --stage test", Opts::default());
    let error = seen.unwrap().unwrap_err();
    assert_eq!(error, format!("no secret source holds {TOKEN} (tried: env)"));
}

#[test]
fn a_source_that_fails_to_load_stops_the_run_before_the_program() {
    let world = World::default();
    let file = scratch("broken").join(".env");
    std::fs::write(&file, "OK=1\nnot a line with hunter2\n").unwrap();
    let sources =
        move |_: &StageAddress| -> Vec<Box<dyn SecretSource>> { vec![DotEnv::file(&file).into()] };
    let opts = || Opts { sources: Some(&sources), ..Opts::default() };

    let (code, out, seen) = token(&world, "plan --stage test", opts());
    assert_eq!((code, seen), (1, None), "{out}");
    assert!(out.starts_with("error: dotenv ") && out.contains(".env: line 2: "), "{out}");
    assert!(!out.contains("hunter2"), "{out}");
    // Unlocking needs no secrets.
    let (code, out, _) = token(&world, "unlock --stage test", opts());
    assert_eq!(code, 0, "{out}");
}

/// `text` without its ANSI colour sequences.
fn strip_ansi(text: &str) -> String {
    let mut plain = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            chars.by_ref().find(|c| *c == 'm');
        } else {
            plain.push(c);
        }
    }
    plain
}

#[test]
fn colour_follows_the_flag_then_the_environment_then_the_terminal() {
    let world = World::default();
    let coloured = |args: &str, env: &[(&str, &str)], terminal: bool| {
        let (code, out) = cli_styled(&world, args, env, terminal);
        assert_eq!(code, 0, "{args} {env:?}: {out}");
        out.contains('\u{1b}')
    };
    let plan = "plan --stage test";
    assert!(!coloured(plan, &[], false), "auto, not a terminal");
    assert!(coloured(plan, &[], true), "auto, a terminal");
    assert!(!coloured(plan, &[("TERM", "dumb")], true), "a dumb terminal");
    assert!(!coloured(plan, &[("NO_COLOR", "1")], true), "NO_COLOR");
    assert!(coloured(plan, &[("NO_COLOR", "")], true), "an empty NO_COLOR is unset");
    assert!(coloured(plan, &[("FORCE_COLOR", "1")], false), "FORCE_COLOR");
    assert!(coloured(plan, &[("CLICOLOR_FORCE", "1")], false), "CLICOLOR_FORCE");
    assert!(!coloured(plan, &[("FORCE_COLOR", "0")], false), "FORCE_COLOR=0 forces nothing");
    assert!(!coloured(plan, &[("NO_COLOR", "1"), ("FORCE_COLOR", "1")], true), "NO_COLOR wins");
    assert!(
        coloured("plan --stage test --color always", &[("NO_COLOR", "1")], false),
        "the flag wins"
    );
    assert!(!coloured("plan --stage test --color never", &[("FORCE_COLOR", "1")], true));
    assert!(coloured("plan --stage test --color=always", &[], false));
    assert!(coloured("plan --stage test --color auto", &[], true));
}

#[test]
fn a_coloured_plan_is_the_plain_plan_with_escapes() {
    let world = World::default();
    let (_, plain) = cli_styled(&world, "plan --stage test", &[], false);
    let (_, coloured) = cli_styled(&world, "plan --stage test --color always", &[], false);
    assert_eq!(strip_ansi(&coloured), plain);
    assert!(coloured.contains("\u{1b}[32m+ create"), "creates are green: {coloured:?}");
}

#[test]
fn a_coloured_report_is_the_plain_report_with_escapes() {
    let deploy = |args: &str| {
        let world = World::default();
        world.cloud.fail(Op::Reconcile, "logs", When::Before);
        cli_styled(&world, args, &[], false)
    };
    let (code, plain) = deploy("deploy --stage test --yes");
    assert_eq!(code, 1, "{plain}");
    let (_, coloured) = deploy("deploy --stage test --yes --color always");
    assert_eq!(strip_ansi(&coloured), plain);
    assert!(coloured.contains("\u{1b}[31mFAILED"), "failures are red: {coloured:?}");
}

#[test]
fn an_unknown_colour_is_bad_usage() {
    for args in ["plan --stage test --color sometimes", "plan --stage test --color"] {
        let (code, out) = cli_styled(&World::default(), args, &[], false);
        assert_eq!(code, 2, "{args}: {out}");
        assert!(out.contains("--color"), "{args}: {out}");
    }
}

#[test]
fn plan_shows_the_changes_and_makes_none() {
    let world = World::default();
    let (code, out) = cli(&world, "plan --stage test", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("+ create") && out.contains("3 to create"), "{out}");
    assert!(world.cloud.shape().is_empty());
}

#[test]
fn deploy_asks_first_and_reports_what_it_did() {
    let world = World::default();
    let (code, out) = cli(&world, "deploy --stage test", "n\n");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Deploy default/app/test? [y/N]") && out.contains("Cancelled"), "{out}");
    assert!(world.cloud.shape().is_empty());

    // No --stage: the stage comes from $USER.
    let (code, out) = cli(&world, "deploy", "y\n");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("3 done, 0 failed, 0 blocked, 0 deferred."), "{out}");
    assert!(out.contains("photos_url = \"https://app-test-photos-"), "{out}");
    assert_eq!(world.cloud.shape().len(), 3);

    // Nothing to do: no question asked.
    let (code, out) = cli(&world, "deploy --stage=test", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("No changes") && !out.contains("[y/N]"), "{out}");
}

#[test]
fn yes_skips_the_question_and_a_failed_step_exits_1() {
    let world = World::default();
    world.cloud.fail(Op::Reconcile, "logs", When::Before);
    let (code, out) = cli(&world, "deploy --stage test --yes", "");
    assert_eq!(code, 1, "{out}");
    assert!(!out.contains("[y/N]"), "{out}");
    assert!(out.contains("FAILED: injected Reconcile fault (Before) on logs"), "{out}");
    assert!(out.contains("2 done, 1 failed"), "{out}");
}

#[test]
fn destroy_says_how_many_resources_it_deletes() {
    let world = World::default();
    cli(&world, "deploy --stage test -y", "");
    let (code, out) = cli(&world, "destroy --stage test", "y\n");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Destroy default/app/test? This deletes 3 resource(s). [y/N]"), "{out}");
    assert!(world.cloud.shape().is_empty());
    assert!(world.rows().is_empty());
}

#[test]
fn outputs_come_from_state_and_unlock_frees_a_stuck_stage() {
    let world = World::default();
    cli(&world, "deploy --stage test -y", "");
    let (code, out) = cli(&world, "outputs --stage test", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("Outputs:\n  photos_url = \"https://"), "{out}");

    // A run that died without releasing its lock.
    let engine = world.engine();
    std::mem::forget(engine.open(&stage()).block_on().unwrap());
    let (code, out) = cli(&world, "plan --stage test", "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("is locked by process"), "{out}");
    let (code, out) = cli(&world, "unlock --stage test", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("Unlocked default/app/test, held by process "), "{out}");
    assert_eq!(cli(&world, "plan --stage test", "").0, 0);
    assert_eq!(cli(&world, "unlock --stage test", "").1, "default/app/test was not locked.\n");
}

#[test]
fn bad_usage_exits_2_with_help() {
    let world = World::default();
    for args in [
        "",
        "deploy --stage",
        "deploy --bogus",
        "deploy extra",
        "launch --stage test",
        "plan --stage a/b",
    ] {
        let (code, out) = cli(&world, args, "");
        assert_eq!(code, 2, "{args:?}: {out}");
    }
    assert!(cli(&world, "", "").1.contains("usage: <program> <command>"));
}

fn trigger_on(region: &'static str) -> impl Fn(&mut Stack) {
    move |stack: &mut Stack| {
        let photos = stack.add("photos", Bucket::new(region));
        stack.add("on_upload", Trigger { bucket: photos.output("id"), event: "put".into() });
    }
}

#[test]
fn a_step_that_would_exceed_its_plan_is_not_done_and_exits_1() {
    let world = World::default();
    let (_, out) = cli_with(&world, &trigger_on("eu"), "deploy --stage test -y", "");
    // A create cannot turn into anything else, so what it cannot know yet is not called out.
    assert!(!out.contains("known after apply"), "{out}");

    let (code, out) = cli_with(&world, &trigger_on("us"), "deploy --stage test", "y\n");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("on_upload  Fake.Trigger  (known after apply: photos.id)"), "{out}");
    assert!(out.contains("NOT DONE: it would replace, which the plan did not show"), "{out}");
    assert!(out.contains("1 done, 0 failed, 0 blocked, 1 deferred, 1 need a new plan."), "{out}");

    let (code, out) = cli_with(&world, &trigger_on("us"), "plan --stage test", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("± replace                    on_upload"), "{out}");
}

fn protected(stack: &mut Stack) {
    let photos = stack.add("photos", Bucket::new("eu"));
    stack.protect(&photos);
    stack.add("logs", Bucket::new("us"));
}

#[test]
fn a_protected_resource_is_never_deleted_or_replaced_until_unprotected() {
    let world = World::default();
    let (code, out) = cli_with(&world, &protected, "deploy --stage test -y", "");
    assert_eq!(code, 0, "{out}");
    assert_eq!(world.row("photos").removal, Removal::Protect);
    assert_eq!(world.row("logs").removal, Removal::Destroy);

    // Destroy refuses, naming it, and deletes nothing (not even what is unprotected).
    let (code, out) = cli_with(&world, &protected, "destroy --stage test -y", "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("\"photos\" is protected, and would be destroyed"), "{out}");
    assert_eq!(world.cloud.shape().len(), 2);
    // Dropping its declaration does not delete it either, nor does a change needing a replace.
    let only_logs = |stack: &mut Stack| {
        stack.add("logs", Bucket::new("us"));
    };
    let (code, out) = cli_with(&world, &only_logs, "deploy --stage test -y", "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("\"photos\" is protected, and is no longer declared"), "{out}");
    let moved = |stack: &mut Stack| {
        let photos = stack.add("photos", Bucket::new("us"));
        stack.protect(&photos);
        stack.add("logs", Bucket::new("us"));
    };
    let (code, out) = cli_with(&world, &moved, "plan --stage test", "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("needs a replace"), "{out}");
    assert_eq!(world.cloud.shape().len(), 2);

    // Deploying it without `protect` lifts the protection, calling no provider.
    world.take_log();
    let unprotected = |stack: &mut Stack| {
        stack.add("photos", Bucket::new("eu"));
        stack.add("logs", Bucket::new("us"));
    };
    let (code, out) = cli_with(&world, &unprotected, "deploy --stage test -y", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("  unprotect") && out.contains("photos"), "{out}");
    assert!(world.take_log().is_empty());
    assert_eq!(world.row("photos").removal, Removal::Destroy);
    assert!(cli_with(&world, &unprotected, "plan --stage test", "").1.contains("No changes"));

    // Protected again; then `unprotect` lifts it in state, and destroy goes ahead.
    cli_with(&world, &protected, "deploy --stage test -y", "");
    assert_eq!(world.row("photos").removal, Removal::Protect);
    let (code, out) = cli_with(&world, &protected, "unprotect logs --stage test -y", "");
    assert_eq!(
        (code, out.as_str()),
        (1, "logs is not a protected resource of default/app/test; nothing changed.\n")
    );
    let (code, out) = cli_with(&world, &protected, "unprotect photos --stage test", "y\n");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Unprotected photos in default/app/test."), "{out}");
    let (code, out) = cli_with(&world, &protected, "destroy --stage test -y", "");
    assert_eq!(code, 0, "{out}");
    assert!(world.cloud.shape().is_empty());
    assert_eq!(cli_with(&world, &protected, "unprotect --stage test", "").0, 2);
}

fn retained(stack: &mut Stack) {
    let photos = stack.add("photos", Bucket::new("eu"));
    stack.retain(&photos);
    stack.add("logs", Bucket::new("us"));
}

#[test]
fn destroy_forgets_a_retained_resource_and_asks_only_about_deletes() {
    let world = World::default();
    let (code, out) = cli_with(&world, &retained, "deploy --stage test -y", "");
    assert_eq!(code, 0, "{out}");
    let (code, out) = cli_with(&world, &retained, "destroy --stage test", "y\n");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("  - forget                     photos  Fake.Bucket\n"), "{out}");
    assert!(out.contains("  - delete                     logs    Fake.Bucket\n"), "{out}");
    assert!(
        out.contains(
            "0 to create, 0 to update, 0 to replace, 1 to delete, 1 to forget, 0 unchanged.\n"
        ),
        "{out}"
    );
    assert!(out.contains("Destroy default/app/test? This deletes 1 resource(s). [y/N]"), "{out}");
    assert!(out.contains("  - forget                     photos  done\n"), "{out}");
    assert_eq!(world.cloud.shape(), ["bucket eu []"]);
}

#[test]
fn state_forget_removes_one_row_and_leaves_the_cloud_alone() {
    let world = World::default();
    cli_with(&world, &protected, "deploy --stage test -y", "");
    world.take_log();

    let (code, out) = cli_with(&world, &protected, "state forget logs --stage test", "n\n");
    assert_eq!((code, out.contains("Cancelled; nothing changed.")), (1, true), "{out}");
    let (code, out) = cli_with(&world, &protected, "state forget logs --stage test", "y\n");
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out,
        "Forget logs in default/app/test? Its resources stay in the cloud, out of gesta's reach. \
         [y/N] Forgot logs in default/app/test. Its resources are still in the cloud.\n"
    );
    assert_eq!(
        cli_with(&world, &protected, "state forget logs --stage test -y", ""),
        (1, "logs is not a resource of default/app/test; nothing changed.\n".to_owned())
    );
    let (code, out) = cli_with(&world, &protected, "state forget photos --stage test -y", "");
    assert_eq!(
        (code, out.as_str()),
        (1, "photos is protected; unprotect it before forgetting it. Nothing changed.\n")
    );
    assert_eq!(cli_with(&world, &protected, "state forget --stage test", "").0, 2);
    assert!(world.take_log().is_empty());
    assert_eq!(world.rows().len(), 1);
    assert_eq!(world.cloud.shape().len(), 2);
}

// ---- sealed state -------------------------------------------------------------------------

fn new_key() -> String {
    Key::generate().unwrap().encode()
}

fn key_id(key: &str) -> String {
    StateKey::new(Key::parse(key).unwrap()).id().to_owned()
}

fn with_env<'a>(env: &'a [(&'a str, &'a str)]) -> Opts<'a> {
    Opts { env, ..Opts::default() }
}

fn sealed_rows(world: &World) -> bool {
    let rows = world.store.list(&stage()).block_on().unwrap();
    !rows.is_empty() && rows.values().all(|r| r.starts_with(br#"{"sealed":1,"#))
}

#[test]
fn a_state_key_seals_a_stage_with_rows_only_through_state_seal() {
    let world = World::default();
    cli(&world, "deploy --stage test -y", "");
    let key = new_key();
    let env = [("GESTA_STATE_KEY", key.as_str())];
    let (code, out) = run_cli(&world, &program, "plan --stage test", with_env(&env));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.starts_with(
            "error: the state of default/app/test is not sealed, but a key was given: seal its 3 rows \
             explicitly, with state seal."
        ),
        "{out}"
    );
    assert!(world.store.keyring(&stage()).block_on().unwrap().is_none());

    let (code, out) = run_cli(&world, &program, "state seal --stage test", with_env(&env));
    assert_eq!(code, 0, "{out}");
    let notice = format!(
        "Sealed the state of default/app/test (3 rows); its keyring holds {}.\n",
        key_id(&key)
    );
    assert_eq!(out, notice);
    assert!(sealed_rows(&world));

    // Without the key, every command but unlock and keygen is refused before the program runs.
    let ran = std::cell::Cell::new(false);
    let watched = |stack: &mut Stack| {
        ran.set(true);
        program(stack);
    };
    for command in
        ["plan", "deploy -y", "destroy -y", "outputs", "unprotect photos -y", "state show"]
    {
        let (code, out) = cli_with(&world, &watched, &format!("{command} --stage test"), "");
        assert_eq!(code, 1, "{command}: {out}");
        assert!(
            out.starts_with(
                "error: the state of default/app/test is sealed, and no key was given: set \
                 GESTA_STATE_KEY or GESTA_STATE_PASSPHRASE"
            ),
            "{command}: {out}"
        );
    }
    assert!(!ran.get());
    assert_eq!(cli(&world, "unlock --stage test", "").0, 0);
    assert_eq!(cli(&world, "state keygen", "").0, 0);

    // The key can come from any source, not only the environment.
    let file = scratch("state-key").join(".env");
    std::fs::write(&file, format!("GESTA_STATE_KEY={key}\n")).unwrap();
    let sources =
        move |_: &StageAddress| -> Vec<Box<dyn SecretSource>> { vec![DotEnv::file(&file).into()] };
    let opts = Opts { sources: Some(&sources), ..Opts::default() };
    let (code, out) = run_cli(&world, &program, "plan --stage test", opts);
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("Plan for default/app/test"), "{out}");
}

fn with_secret_output(stack: &mut Stack) {
    let key = stack.generated_secret("key", GeneratedSecret::default());
    stack.output_secret("access_key", &key);
}

#[test]
fn a_secret_output_is_shown_only_with_reveal_and_state_show_hides_it() {
    let world = World::default();
    let key = new_key();
    let env = [("GESTA_STATE_KEY", key.as_str())];
    let run = |args: &str| run_cli(&world, &with_secret_output, args, with_env(&env));

    // Before a deploy, the generated secret has no value to show.
    let (code, out) = run("outputs --reveal --stage test");
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("access_key"), "{out}");

    let (code, out) = run("deploy --stage test -y");
    assert_eq!(code, 0, "{out}");
    assert!(out.ends_with("Outputs:\n  access_key = (secret)\n"), "{out}");
    let engine = world.engine().with_state_key(StateKey::new(Key::parse(&key).unwrap()));
    let row =
        engine.read(&stage()).block_on().unwrap().into_iter().find(|r| r.fqn == "key").unwrap();
    let value = row.props["value"].as_str().unwrap().to_owned();
    assert!(!out.contains(&value), "{out}");

    let (code, out) = run("outputs --stage test");
    assert_eq!((code, out.as_str()), (0, "Outputs:\n  access_key = (secret)\n"));
    let (code, out) = run("outputs --reveal --stage test");
    assert_eq!((code, out), (0, format!("Outputs:\n  access_key = \"{value}\"\n")));

    for args in ["state show --stage test", "state show key --stage test"] {
        let (code, out) = run(args);
        assert_eq!(code, 0, "{out}");
        assert!(!out.contains(&value), "{out}");
        assert!(out.contains("\"value\": \"(secret)\""), "{out}");
    }

    let (code, out) = run("plan --reveal --stage test");
    assert_eq!(code, 2, "{out}");
    assert!(out.starts_with("--reveal is an option of outputs"), "{out}");
}

#[test]
fn a_state_key_that_is_not_a_key_is_refused_without_showing_it() {
    let world = World::default();
    cli(&world, "deploy --stage test -y", "");
    let env = [("GESTA_STATE_KEY", "c2hvcnQta2V5LXZhbHVl")];
    let (code, out) = run_cli(&world, &program, "plan --stage test", with_env(&env));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("GESTA_STATE_KEY is not a key") && out.contains("32 bytes"), "{out}");
    assert!(!out.contains("c2hvcnQta2V5LXZhbHVl"), "{out}");
    assert!(world.store.keyring(&stage()).block_on().unwrap().is_none());
}

#[test]
fn a_command_source_limited_to_its_keys_is_not_asked_for_the_state_key() {
    let world = World::default();
    let sources = |_: &StageAddress| -> Vec<Box<dyn SecretSource>> {
        vec![Command::new("sh", ["-c", "exit 1"]).keys(["SOMETHING_ELSE"]).into()]
    };
    let opts = Opts { sources: Some(&sources), ..Opts::default() };
    let (code, out) = run_cli(&world, &program, "plan --stage test", opts);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn a_sealed_stage_asks_for_its_passphrase_at_a_terminal() {
    let world = World::default();
    let env = [("GESTA_STATE_PASSPHRASE", "correct horse battery")];
    let (code, out) = run_cli(&world, &program, "deploy --stage test -y", with_env(&env));
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with(
        "Sealed the state of default/app/test (0 rows); its keyring holds passphrase:"
    ));

    let typist = Typist::new(&["correct horse battery"]);
    let opts = Opts { typist: Some(&typist), ..Opts::default() };
    let (code, out) = run_cli(&world, &program, "plan --stage test", opts);
    assert_eq!(code, 0, "{out}");
    assert_eq!(typist.asked(), ["Passphrase for default/app/test: "]);

    let typist = Typist::new(&["wrong horse"]);
    let opts = Opts { typist: Some(&typist), ..Opts::default() };
    let (code, out) = run_cli(&world, &program, "plan --stage test", opts);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("the passphrase does not open the keyring of default/app/test"), "{out}");
    assert!(!out.contains("wrong horse"), "{out}");
}

#[test]
fn a_stage_sealed_with_only_a_key_does_not_ask_for_a_passphrase() {
    let world = World::default();
    let key = new_key();
    let env = [("GESTA_STATE_KEY", key.as_str())];
    run_cli(&world, &program, "deploy --stage test -y", with_env(&env));
    let typist = Typist::new(&["anything"]);
    let opts = Opts { typist: Some(&typist), ..Opts::default() };
    let (code, out) = run_cli(&world, &program, "plan --stage test", opts);
    assert_eq!(code, 1, "{out}");
    assert!(typist.asked().is_empty());
}

#[test]
fn state_keygen_prints_a_key_or_appends_one_to_a_dotenv_file() {
    let world = World::default();
    let (code, out) = cli(&world, "state keygen", "");
    assert_eq!(code, 0, "{out}");
    let key = out.trim_end().to_owned();
    assert_eq!(out, format!("{key}\n"));
    Key::parse(&key).unwrap();
    assert_ne!(cli(&world, "state keygen", "").1, out);

    let dir = scratch("keygen");
    let file = dir.join(".env.prod");
    std::fs::write(&file, "OTHER=1").unwrap();
    let args = format!("state keygen --write {}", file.display());
    let (code, out) = cli(&world, &args, "");
    assert_eq!(code, 0, "{out}");
    let text = std::fs::read_to_string(&file).unwrap();
    let written = text.strip_prefix("OTHER=1\nGESTA_STATE_KEY=").unwrap().trim_end();
    let expected = format!(
        "Wrote a new state key ({}) to {}. Keep a copy: without it, a stage sealed with it \
         cannot be read.\n",
        key_id(written),
        file.display()
    );
    assert_eq!(out, expected);

    // A second key would replace the first: refused.
    let (code, out) = cli(&world, &args, "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("already sets GESTA_STATE_KEY; nothing written"), "{out}");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);

    // A new file is readable only by its owner.
    let fresh = dir.join("fresh.env");
    assert_eq!(cli(&world, &format!("state keygen --write {}", fresh.display()), "").0, 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&fresh).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn state_seal_asks_for_a_new_passphrase_twice() {
    let world = World::default();
    cli(&world, "deploy --stage test -y", "");
    for answers in [["long enough one", "long enough two"], ["short", "short"]] {
        let typist = Typist::new(&answers);
        let opts = Opts { typist: Some(&typist), ..Opts::default() };
        let (code, out) = run_cli(&world, &program, "state seal --stage test", opts);
        assert_eq!(code, 1, "{out}");
        assert!(world.store.keyring(&stage()).block_on().unwrap().is_none(), "{out}");
    }
    let typist = Typist::new(&["long enough one", "long enough one"]);
    let opts = Opts { typist: Some(&typist), ..Opts::default() };
    let (code, out) = run_cli(&world, &program, "state seal --stage test", opts);
    assert_eq!(code, 0, "{out}");
    assert_eq!(typist.asked(), ["New passphrase for default/app/test: ", "Again: "]);
    assert!(
        out.starts_with(
            "Sealed the state of default/app/test (3 rows); its keyring holds passphrase:"
        ),
        "{out}"
    );
    assert!(sealed_rows(&world));

    let typist = Typist::new(&["long enough one"]);
    let opts = Opts { typist: Some(&typist), ..Opts::default() };
    let (code, out) = run_cli(&world, &program, "state seal --stage test", opts);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.starts_with("The state of default/app/test is already sealed; its keyring holds"),
        "{out}"
    );

    // With no key and nobody at a terminal, there is nothing to seal with.
    let plain = World::default();
    let (code, out) = cli(&plain, "state seal --stage test", "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("no key to seal default/app/test with"), "{out}");
}

#[test]
fn state_rekey_adds_removes_and_replaces_keys() {
    let world = World::default();
    let (a, b) = (new_key(), new_key());
    let (id_a, id_b) = (key_id(&a), key_id(&b));
    run_cli(&world, &program, "deploy --stage test -y", with_env(&[("GESTA_STATE_KEY", &a)]));

    let env = [("GESTA_STATE_KEY", a.as_str()), ("GESTA_NEW_STATE_KEY", b.as_str())];
    let (code, out) = run_cli(&world, &program, "state rekey --add --stage test", with_env(&env));
    assert_eq!(code, 0, "{out}");
    assert_eq!(out, format!("The keyring of default/app/test holds {id_a}, {id_b}.\n"));
    let with_b = [("GESTA_STATE_KEY", b.as_str())];
    assert_eq!(run_cli(&world, &program, "plan --stage test", with_env(&with_b)).0, 0);

    // Removing asks first.
    let args = format!("state rekey --remove {id_a} --stage test");
    let (code, out) = run_cli(&world, &program, &args, Opts { answer: "n\n", ..with_env(&with_b) });
    assert_eq!(code, 1, "{out}");
    let (code, out) = run_cli(&world, &program, &args, Opts { answer: "y\n", ..with_env(&with_b) });
    assert_eq!(code, 0, "{out}");
    assert!(out.contains(&format!("Remove {id_a} from the keyring of default/app/test?")), "{out}");
    assert!(out.ends_with(&format!("The keyring of default/app/test holds {id_b}.\n")), "{out}");
    let with_a = [("GESTA_STATE_KEY", a.as_str())];
    assert_eq!(run_cli(&world, &program, "plan --stage test", with_env(&with_a)).0, 1);
    let args = format!("state rekey --remove {id_b} --stage test -y");
    let (code, out) = run_cli(&world, &program, &args, with_env(&with_b));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("is the only key that opens the state of default/app/test"), "{out}");

    // Replacing every key with a new passphrase, typed twice; it asks first.
    let typist = Typist::new(&["team passphrase", "team passphrase"]);
    let opts = Opts { answer: "y\n", typist: Some(&typist), ..with_env(&with_b) };
    let (code, out) = run_cli(&world, &program, "state rekey --stage test", opts);
    assert_eq!(code, 0, "{out}");
    assert_eq!(typist.asked(), ["New passphrase for default/app/test: ", "Again: "]);
    assert!(
        out.contains("Replace every key that opens default/app/test with the new passphrase?"),
        "{out}"
    );
    assert_eq!(run_cli(&world, &program, "plan --stage test", with_env(&with_b)).0, 1);
    let team = [("GESTA_STATE_PASSPHRASE", "team passphrase")];
    assert_eq!(run_cli(&world, &program, "plan --stage test", with_env(&team)).0, 0);
}

#[test]
fn state_rekey_can_rotate_the_data_key() {
    let world = World::default();
    let key = new_key();
    let env = [("GESTA_STATE_KEY", key.as_str())];
    run_cli(&world, &program, "deploy --stage test -y", with_env(&env));
    let before = world.store.list(&stage()).block_on().unwrap();
    let args = "state rekey --rotate-data-key --stage test";
    let (code, out) = run_cli(&world, &program, args, with_env(&env));
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out,
        "Sealed the 3 rows of default/app/test under a new data key, d2, and dropped d1.\n"
    );
    let after = world.store.list(&stage()).block_on().unwrap();
    assert!(after.values().all(|r| String::from_utf8_lossy(r).contains(r#""dek":"d2""#)));

    // A row from before no longer opens.
    world.store.put(&stage(), "photos", &before["photos"]).block_on().unwrap();
    let (code, out) = run_cli(&world, &program, "plan --stage test", with_env(&env));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("photos") && out.contains("d1"), "{out}");
}

#[test]
fn state_show_prints_the_rows_opened() {
    let world = World::default();
    let key = new_key();
    let env = [("GESTA_STATE_KEY", key.as_str())];
    run_cli(&world, &program, "deploy --stage test -y", with_env(&env));
    let (code, out) = run_cli(&world, &program, "state show --stage test", with_env(&env));
    assert_eq!(code, 0, "{out}");
    let shown: serde_json::Value = serde_json::from_str(&out).unwrap();
    let fqns: Vec<&String> = shown.as_object().unwrap().keys().collect();
    assert_eq!(fqns, ["logs", "photos", "thumbs"]);
    assert_eq!(shown["photos"]["resource_type"], "Fake.Bucket");
    assert_eq!(shown["photos"]["props"]["region"], "eu");

    let (code, out) = run_cli(&world, &program, "state show photos --stage test", with_env(&env));
    assert_eq!(code, 0, "{out}");
    let row: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(row, shown["photos"]);

    let (code, out) = run_cli(&world, &program, "state show nope --stage test", with_env(&env));
    assert_eq!((code, out.as_str()), (1, "error: default/app/test has no row nope\n"));
}

#[test]
fn state_commands_check_their_usage() {
    let world = World::default();
    for args in [
        "state",
        "state launch",
        "state keygen --write",
        "state rekey --remove",
        "state rekey --add --rotate-data-key",
        "state show a b",
        "plan --add",
    ] {
        let (code, out) = cli(&world, args, "");
        assert_eq!(code, 2, "{args:?}: {out}");
    }
}

#[test]
fn state_history_lists_the_log_and_state_restore_asks_then_says_how_to_undo() {
    let world = World::default();
    deploy(&world, &program);
    let (code, out) = cli(&world, "state history --limit 2", "");
    assert_eq!(code, 0, "{out}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(lines[0].starts_with("The version log of default/app/test, newest first:"), "{out}");
    // The outputs record is written after every step; thumbs is the last row: it waits for
    // photos. Instance ids are minted when planning, in declaration order.
    assert!(lines[1].contains("     7  ") && lines[1].contains("outputs  .outputs"), "{out}");
    assert!(lines[2].contains("put      thumbs  created i0000002"), "{out}");
    assert!(lines[2].contains(" UTC  ") && lines[2].contains("by process "), "{out}");
    let (code, out) = cli(&world, "state history photos", "");
    assert_eq!(code, 0, "{out}");
    assert_eq!(out.lines().filter(|l| l.contains(" photos ")).count(), 2, "{out}");

    // Deleting thumbs and logs writes `deleting` and removes each (seq 8 to 11), then the
    // record without `photos_url` (seq 12).
    deploy(&world, &|stack: &mut Stack| {
        stack.add("photos", Bucket::new("eu"));
    });
    let (code, out) = cli(&world, "state restore --to 7", "n\n");
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains(
            "Restoring default/app/test to seq 7 changes 2 row(s) and the outputs record:"
        ),
        "{out}"
    );
    assert!(out.contains("  logs: (none) -> created i"), "{out}");
    assert!(out.contains("  the outputs record: written 20"), "{out}");
    assert!(out.contains("Cancelled; nothing changed."), "{out}");
    let (code, out) = cli(&world, "state restore --to 7 --yes", "");
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains(
            "Restored default/app/test to seq 7: 2 row(s) and the outputs record. To undo, restore to \
             seq 12."
        ),
        "{out}"
    );
    let (code, out) = cli(&world, "outputs", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("photos_url"), "{out}");
    let (code, out) = cli(&world, "state restore --to 7", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("already as it was at seq 7"), "{out}");
    let (code, out) = cli(&world, "state restore", "");
    assert_eq!(code, 2, "{out}");
    let (code, out) = cli(&world, "plan --to 3", "");
    assert_eq!(code, 2, "{out}");
}

// ---- drift, --refresh and --adopt ---------------------------------------------------------

/// The id `fqn`'s row recorded.
fn recorded_id(world: &World, fqn: &str) -> String {
    world.row(fqn).attrs.unwrap()["id"].as_str().unwrap().to_owned()
}

#[test]
fn drift_reads_without_the_program_and_exits_with_its_verdict() {
    let world = World::default();
    cli(&world, "deploy --stage test -y", "");
    let (code, out) = cli(&world, "drift --stage test", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.ends_with("3 in sync.\n"), "{out}");

    let photos = recorded_id(&world, "photos");
    world.cloud.buckets.borrow_mut().get_mut(&photos).unwrap().tags = vec!["x".into()];
    let (code, out) = cli(&world, "drift --stage test", "");
    assert_eq!(code, 2, "{out}");
    assert!(out.contains("  drifted  photos  Fake.Bucket    tags: [] → [\"x\"]\n"), "{out}");
    assert!(out.ends_with("1 drifted, 2 in sync. Repair with deploy --refresh.\n"), "{out}");
    assert_eq!(world.cloud.buckets.borrow()[&photos].tags, ["x"], "drift changes nothing");
}

#[test]
fn refresh_shows_drift_in_the_plan_and_deploy_refresh_repairs_it() {
    let world = World::default();
    cli(&world, "deploy --stage test -y", "");
    let photos = recorded_id(&world, "photos");
    world.cloud.buckets.borrow_mut().get_mut(&photos).unwrap().tags = vec!["x".into()];

    let (code, out) = cli(&world, "plan --stage test", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("No changes"), "without --refresh nothing is read: {out}");

    let (code, out) = cli(&world, "plan --stage test --refresh", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Refreshed 3 resources: 1 drifted.") && out.contains("(drifted: tags)"));

    let (code, out) = cli(&world, "deploy --stage test --refresh -y", "");
    assert_eq!(code, 0, "{out}");
    assert!(world.cloud.buckets.borrow()[&photos].tags.is_empty());
    assert_eq!(cli(&world, "drift --stage test", "").0, 0);
}

fn fixed_name(stack: &mut Stack) {
    stack.add("photos", Bucket { name: Some("shared".into()), ..Bucket::new("eu") });
    stack.add("logs", Bucket::new("us"));
}

#[test]
fn adopt_is_needed_to_take_over_what_is_not_ours_and_the_question_counts_it() {
    let world = World::default();
    world.cloud.buckets.borrow_mut().insert(
        "ext-1".into(),
        CloudBucket { name: "shared".into(), region: "eu".into(), tags: Vec::new(), owner: None },
    );
    let (code, out) = cli_with(&world, &fixed_name, "deploy --stage test", "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("deploy with --adopt to take it over"), "{out}");

    let (code, out) = cli_with(&world, &fixed_name, "deploy --stage test --adopt", "n\n");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Deploy default/app/test? This takes over 1 resource(s). [y/N]"), "{out}");
    assert!(world.rows().is_empty());

    let (code, out) = cli_with(&world, &fixed_name, "deploy --stage test --adopt", "y\n");
    assert_eq!(code, 0, "{out}");
    assert_eq!(recorded_id(&world, "photos"), "ext-1");
}

#[test]
fn refresh_and_adopt_belong_to_plan_and_deploy() {
    let world = World::default();
    for args in ["drift --refresh", "destroy --adopt", "outputs --refresh"] {
        let (code, out) = cli(&world, args, "");
        assert_eq!(code, 2, "{args}: {out}");
        assert!(out.contains("are for plan and deploy"), "{args}: {out}");
    }
}

#[test]
fn nuke_lists_without_the_program_and_deletes_only_with_yes() {
    let world = World::default();
    cli(&world, "deploy --stage test -y", "");
    world.take_log();
    let (code, out) = cli(&world, "nuke --stage test", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.starts_with("Nuke for default/app/test (state: 3 rows):\n"), "{out}");
    assert!(out.ends_with("Run again with --yes to delete 3 resources.\n"), "{out}");
    assert!(world.take_log().is_empty(), "a dry run deletes nothing");
    assert_eq!(world.rows().len(), 3);

    let (code, out) = cli(&world, "nuke --stage test --yes", "");
    assert_eq!(code, 0, "{out}");
    assert!(out.ends_with("Deleted 3 resources and removed 3 rows.\n"), "{out}");
    assert!(world.rows().is_empty() && world.cloud.shape().is_empty());
}

#[test]
fn a_nuke_that_fails_a_delete_exits_1() {
    let world = World::default();
    cli(&world, "deploy --stage test -y", "");
    world.cloud.fail(Op::Delete, "logs", When::Before);
    let (code, out) = cli(&world, "nuke --stage test -y", "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Could not delete app-test-logs-i0000003: injected"), "{out}");
    assert_eq!(cli(&world, "nuke --stage test -y", "").0, 0);
}

#[test]
fn empty_buckets_belongs_to_nuke() {
    let world = World::default();
    for args in ["destroy --empty-buckets", "plan --empty-buckets"] {
        let (code, out) = cli(&world, args, "");
        assert_eq!(code, 2, "{args}: {out}");
        assert!(out.contains("--empty-buckets is for nuke"), "{args}: {out}");
    }
    assert_eq!(cli(&world, "nuke --empty-buckets", "").0, 0);
}

// ---- a key service's keys -----------------------------------------------------------------

/// Options for a program that configures the service's key `state`.
fn with_service<'a>(service: &'a KeysFn, env: &'a [(&'a str, &'a str)]) -> Opts<'a> {
    Opts { keys: Some(service), ..with_env(env) }
}

fn keys_of(service: &Rc<Service>) -> impl Fn(&StageAddress) -> Vec<Box<dyn KeyWrapper>> + 'static {
    let service = service.clone();
    move |_: &StageAddress| vec![service.key("state").into()]
}

fn ids(world: &World) -> Vec<String> {
    let bytes = world.store.keyring(&stage()).block_on().unwrap().unwrap();
    Keyring::parse(&stage(), &bytes).unwrap().wrapper_ids()
}

#[test]
fn a_new_stage_is_sealed_under_a_configured_key_and_later_runs_open_it() {
    let (world, service) = (World::default(), Rc::new(Service::default()));
    let keys = keys_of(&service);
    let (code, out) = run_cli(&world, &program, "deploy --stage test -y", with_service(&keys, &[]));
    assert_eq!(code, 0, "{out}");
    assert!(
        out.starts_with(
            "Sealed the state of default/app/test (0 rows); its keyring holds fake-kms:"
        ),
        "{out}"
    );
    assert!(out.contains("Only a key service opens it"), "{out}");
    assert!(sealed_rows(&world));

    service.take_calls();
    for args in ["plan", "outputs", "drift", "state show", "state history"] {
        let args = format!("{args} --stage test");
        let (code, out) = run_cli(&world, &program, &args, with_service(&keys, &[]));
        assert_eq!(code, 0, "{args}: {out}");
        assert_eq!(service.take_calls(), ["decrypt state"], "{args}");
    }
    let (_, out) = run_cli(&world, &program, "state seal --stage test", with_service(&keys, &[]));
    assert!(out.contains("is already sealed") && out.contains("Only a key service"), "{out}");

    // Without it, the error names what the keyring holds.
    let (code, out) = cli(&world, "plan --stage test", "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains(&ids(&world)[0]), "{out}");
}

#[test]
fn a_run_seals_a_new_stage_under_every_key_it_holds() {
    let (world, service) = (World::default(), Rc::new(Service::default()));
    let (keys, key) = (keys_of(&service), new_key());
    let env = [("GESTA_STATE_KEY", key.as_str())];
    let (code, out) =
        run_cli(&world, &program, "deploy --stage test -y", with_service(&keys, &env));
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("Only a key service"), "{out}");
    let held = ids(&world);
    assert_eq!(held.len(), 2, "{held:?}");
    assert_eq!(held[0], key_id(&key));

    // Whoever holds the state key asks no service, whether or not it answers.
    service.take_calls();
    let (code, out) = run_cli(&world, &program, "plan --stage test", with_service(&keys, &env));
    assert_eq!(code, 0, "{out}");
    assert_eq!(service.take_calls(), [""; 0]);

    // While it does not, a new stage is not sealed under fewer keys than it should be.
    service.down.set(true);
    let (code, out) =
        run_cli(&world, &program, "deploy --stage fresh -y", with_service(&keys, &env));
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("fake key state could not be asked: no answer"), "{out}");
    let fresh = StageAddress::in_default("app", "fresh").unwrap();
    assert!(world.store.keyring(&fresh).block_on().unwrap().is_none());
}

#[test]
fn commands_that_need_no_key_build_none() {
    let world = World::default();
    let keys = |_: &StageAddress| -> Vec<Box<dyn KeyWrapper>> { panic!("built a key wrapper") };
    for args in ["unlock --stage test", "state keygen"] {
        let (code, out) = run_cli(&world, &program, args, with_service(&keys, &[]));
        assert_eq!(code, 0, "{args}: {out}");
    }
}

#[test]
fn a_stage_moves_from_a_state_key_to_a_key_service() {
    let (world, service) = (World::default(), Rc::new(Service::default()));
    let (keys, key) = (keys_of(&service), new_key());
    let env = [("GESTA_STATE_KEY", key.as_str())];
    run_cli(&world, &program, "deploy --stage test -y", with_env(&env));

    // A run never adds a key on its own.
    let (code, out) = run_cli(&world, &program, "plan --stage test", with_service(&keys, &env));
    assert_eq!(code, 0, "{out}");
    assert_eq!(ids(&world), [key_id(&key)]);

    let add = "state rekey --add --stage test";
    let (code, out) = run_cli(&world, &program, add, with_service(&keys, &env));
    assert_eq!(code, 0, "{out}");
    let held = ids(&world);
    assert_eq!(held.len(), 2, "{held:?}");
    assert_eq!(out, format!("The keyring of default/app/test holds {}, {}.\n", held[0], held[1]));
    // Again, it replaces its own wrapping.
    run_cli(&world, &program, add, with_service(&keys, &env));
    assert_eq!(ids(&world), held);

    let args = format!("state rekey --remove {} --stage test -y", held[0]);
    let (code, out) = run_cli(&world, &program, &args, with_service(&keys, &[]));
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Only a key service opens it"), "{out}");
    assert_eq!(ids(&world), held[1..]);
    let args = "state rekey --rotate-data-key --stage test";
    let (code, out) = run_cli(&world, &program, args, with_service(&keys, &[]));
    assert_eq!(code, 0, "{out}");
    assert_eq!(ids(&world), held[1..]);
}

#[test]
fn a_named_key_is_added_without_the_service() {
    let (world, service) = (World::default(), Rc::new(Service::default()));
    let (keys, new) = (keys_of(&service), new_key());
    let pass = ("GESTA_STATE_PASSPHRASE", "correct horse battery");
    run_cli(&world, &program, "deploy --stage test -y", with_service(&keys, &[pass]));
    let before = ids(&world);
    service.down.set(true);
    service.take_calls();
    let env = [pass, ("GESTA_NEW_STATE_KEY", new.as_str())];
    let (code, out) =
        run_cli(&world, &program, "state rekey --add --stage test", with_service(&keys, &env));
    assert_eq!(code, 0, "{out}");
    assert_eq!(service.take_calls(), [""; 0]);
    assert_eq!(ids(&world), [before, vec![key_id(&new)]].concat());
}

#[test]
fn replacing_every_key_keeps_the_configured_ones() {
    let (world, service) = (World::default(), Rc::new(Service::default()));
    let (keys, old, new) = (keys_of(&service), new_key(), new_key());
    run_cli(&world, &program, "deploy --stage test -y", with_env(&[("GESTA_STATE_KEY", &old)]));
    let env = [("GESTA_STATE_KEY", old.as_str()), ("GESTA_NEW_STATE_KEY", new.as_str())];
    let opts = Opts { answer: "y\n", ..with_service(&keys, &env) };
    let (code, out) = run_cli(&world, &program, "state rekey --stage test", opts);
    assert_eq!(code, 0, "{out}");
    let question = format!(
        "Replace every key that opens default/app/test with {} and fake key state?",
        key_id(&new)
    );
    assert!(out.contains(&question), "{out}");
    let held = ids(&world);
    assert_eq!((held.len(), &held[0]), (2, &key_id(&new)), "{held:?}");

    // With no new key named, the configured ones are all that is left, and nothing is asked.
    let typist = Typist::new(&[]);
    let env = [("GESTA_STATE_KEY", new.as_str())];
    let opts = Opts { typist: Some(&typist), ..with_service(&keys, &env) };
    let (code, out) = run_cli(&world, &program, "state rekey --stage test -y", opts);
    assert_eq!(code, 0, "{out}");
    assert_eq!(ids(&world), held[1..]);
}

#[test]
fn a_passphrase_is_asked_for_when_no_other_key_opens_the_stage() {
    let (world, service) = (World::default(), Rc::new(Service::default()));
    let keys = keys_of(&service);
    let env = [("GESTA_STATE_PASSPHRASE", "correct horse battery")];
    run_cli(&world, &program, "deploy --stage test -y", with_service(&keys, &env));

    // The service opens it: nothing is asked, and it is called once.
    service.take_calls();
    let typist = Typist::new(&["correct horse battery"]);
    let opts = Opts { typist: Some(&typist), ..with_service(&keys, &[]) };
    let (code, out) = run_cli(&world, &program, "plan --stage test", opts);
    assert_eq!(code, 0, "{out}");
    assert!(typist.asked().is_empty());
    assert_eq!(service.take_calls(), ["decrypt state"]);

    // It does not: the passphrase opens it, and the service is not asked again.
    service.down.set(true);
    let opts = Opts { typist: Some(&typist), ..with_service(&keys, &[]) };
    let (code, out) = run_cli(&world, &program, "plan --stage test", opts);
    assert_eq!(code, 0, "{out}");
    assert_eq!(typist.asked(), ["Passphrase for default/app/test: "]);
    assert_eq!(service.take_calls(), ["decrypt state"]);

    // With nobody to ask, the error says what every key answered.
    let wrong = new_key();
    let env = [("GESTA_STATE_KEY", wrong.as_str())];
    let (code, out) = run_cli(&world, &program, "plan --stage test", with_service(&keys, &env));
    assert_eq!(code, 1, "{out}");
    assert!(
        out.starts_with("error: no key opens the state of default/app/test (its keyring"),
        "{out}"
    );
    assert!(out.contains(&format!("{} is not among them", key_id(&wrong))), "{out}");
    assert!(out.contains("fake key state could not be asked: no answer"), "{out}");
}

#[test]
fn a_configured_key_reads_its_credentials_from_the_secret_sources() {
    struct Prepared(FakeKey, Rc<RefCell<Vec<Option<String>>>>);
    impl KeyService for Prepared {
        fn service(&self) -> &'static str {
            self.0.service()
        }
        fn describe(&self) -> String {
            self.0.describe()
        }
        fn prepare(&mut self, secrets: &dyn Fn(&str) -> Option<String>) {
            self.1
                .borrow_mut()
                .extend([secrets("SERVICE_TOKEN"), setting(secrets, "SERVICE_ROLE")]);
        }
        fn encrypt<'a>(
            &'a self,
            plaintext: &'a [u8],
            context: &'a Context<'a>,
        ) -> LocalBoxFuture<'a, Result<Encrypted, ServiceError>> {
            self.0.encrypt(plaintext, context)
        }
        fn decrypt<'a>(
            &'a self,
            encrypted: &'a Encrypted,
            context: &'a Context<'a>,
        ) -> LocalBoxFuture<'a, Result<Option<Zeroizing<Vec<u8>>>, ServiceError>> {
            self.0.decrypt(encrypted, context)
        }
    }

    let dir = scratch("service-credentials");
    let file = dir.join(".env");
    std::fs::write(&file, "SERVICE_TOKEN=a-token-from-the-file\n").unwrap();
    let sources =
        move |_: &StageAddress| -> Vec<Box<dyn SecretSource>> { vec![DotEnv::file(&file).into()] };
    let (world, service) = (World::default(), Rc::new(Service::default()));
    let read = Rc::new(RefCell::new(Vec::new()));
    let (seen, key) = (read.clone(), service.clone());
    let keys = move |_: &StageAddress| -> Vec<Box<dyn KeyWrapper>> {
        vec![Prepared(key.key("state"), seen.clone()).into()]
    };
    let env = [("SERVICE_ROLE", "photos")];
    let opts = Opts { sources: Some(&sources), ..with_service(&keys, &env) };
    let (code, out) = run_cli(&world, &program, "deploy --stage test -y", opts);
    assert_eq!(code, 0, "{out}");
    assert_eq!(*read.borrow(), [Some("a-token-from-the-file".into()), Some("photos".into())]);
    // The token is hidden from what a run prints, and the role is not: it is also a row's name.
    assert_eq!(redact("a-token-from-the-file photos"), "[redacted] photos");
}
