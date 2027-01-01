//! Choosing where a run keeps its state (`--state`, `GESTA_STATE`, the program's default,
//! `local`), and `state migrate`, through the command line.

mod support;

use std::path::{Path, PathBuf};

use gesta_iac::secrets::{DotEnv, SecretSource, Secrets};
use gesta_iac::{
    BoxFuture, Cli, DynStore, Error, LocalFileStore, SelectedStore, Stack, StageAddress,
    StateStore, StoreBackend, StoreChoice, StoreOpener,
};
use pollster::FutureExt as _;
use support::*;

fn program(stack: &mut Stack) {
    let photos = stack.add("photos", Bucket::new("eu"));
    stack.add("thumbs", Function { bucket: photos.output("id"), memory: 128 });
    stack.add("logs", Bucket::new("us"));
    stack.output("photos_url", photos.output::<String>("url"));
}

const TOKEN: &str = "GESTA_STATE_TOKEN";

type Sources = dyn Fn(&StageAddress) -> Vec<Box<dyn SecretSource>>;

/// Open each store as a directory. Backend commands work before a token exists.
struct DirOpener {
    root: PathBuf,
    scheme: &'static str,
    commands: &'static [&'static str],
}

impl StoreBackend for DirOpener {
    fn scheme(&self) -> &'static str {
        self.scheme
    }

    fn validate(&self, choice: &StoreChoice) -> Result<(), String> {
        match choice {
            StoreChoice::Named { scheme, name } if scheme == self.scheme => {
                if name.as_ref().is_some_and(|n| {
                    n.is_empty()
                        || !n
                            .bytes()
                            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                }) {
                    return Err("invalid directory name".into());
                }
                Ok(())
            }
            StoreChoice::Url(_) if self.scheme == "url" => Ok(()),
            _ => Err("wrong backend".into()),
        }
    }

    fn commands(&self) -> &'static [&'static str] {
        self.commands
    }

    fn command<'a>(
        &'a self,
        choice: &'a StoreChoice,
        secrets: &'a Secrets,
        args: &'a [String],
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let source = secrets.get("SOURCE").map_err(|e| e.to_string())?.unwrap_or_default();
            let record =
                format!("{} {} {} {}", self.scheme, choice.describe(), args.join(" "), source);
            std::fs::write(self.root.with_extension("command"), record).map_err(|e| e.to_string())
        })
    }
}

impl StoreOpener for DirOpener {
    fn open<'a>(
        &'a self,
        choice: &'a StoreChoice,
        secrets: &'a Secrets,
    ) -> BoxFuture<'a, Result<Box<dyn DynStore>, Error>> {
        Box::pin(async move {
            secrets.secret(TOKEN)?;
            let dir = self.root.join(choice.describe().replace([':', ' '], "-"));
            Ok(Box::new(LocalFileStore::new(dir)) as Box<dyn DynStore>)
        })
    }
}

/// A fresh directory for one test's files.
fn scratch(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("gesta-select-{}-{test}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// One test's world: its cloud, a local state directory and the opener's root.
struct Place {
    world: World,
    root: PathBuf,
}

impl Place {
    fn new(test: &str) -> Self {
        Self { world: World::default(), root: scratch(test) }
    }

    /// The store a choice names, read directly.
    fn store(&self, choice: &str) -> LocalFileStore {
        match choice {
            "local" => LocalFileStore::new(self.root.join("local")),
            other => LocalFileStore::new(self.root.join("remote").join(other.replace(':', "-"))),
        }
    }

    fn rows(&self, choice: &str) -> usize {
        self.store(choice).list(&stage()).block_on().unwrap().len()
    }

    fn backend(&self, scheme: &'static str, commands: &'static [&'static str]) -> DirOpener {
        DirOpener { root: self.root.join("remote"), scheme, commands }
    }

    fn selector(&self) -> SelectedStore {
        SelectedStore::new(self.root.join("local"))
            .backend(self.backend("cloudflare", &["list"]))
            .backend(self.backend("archive", &["list", "init"]))
            .backend(self.backend("url", &["list"]))
    }

    /// Run `args` with a fresh selection (default `default`), `env` as the environment (plus
    /// `USER=test`), `sources` after it, and `answer` typed at any prompt.
    fn run(
        &self,
        args: &str,
        env: &[(&str, &str)],
        sources: Option<&Sources>,
        default: Option<StoreChoice>,
        answer: &str,
    ) -> (u8, String) {
        let mut selected = self.selector();
        if let Some(default) = default {
            selected = selected.default(default);
        }
        let engine = self.world.engine_on(&selected);
        let mut cli = Cli::new("app", &engine, &program).selector(&selected);
        if let Some(sources) = sources {
            cli = cli.secrets(sources);
        }
        cli_run(&cli, args, env, answer)
    }

    /// Run `args` with a token in the environment and nothing else.
    fn with_token(&self, args: &str, more: &[(&str, &str)]) -> (u8, String) {
        let mut env = vec![(TOKEN, "t0ken")];
        env.extend_from_slice(more);
        self.run(args, &env, None, None, "")
    }
}

fn cli_run<S: StateStore>(
    cli: &Cli<'_, S>,
    args: &str,
    env: &[(&str, &str)],
    answer: &str,
) -> (u8, String) {
    let args: Vec<String> = args.split_whitespace().map(str::to_owned).collect();
    let env: Vec<(String, String)> =
        env.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
    let env = move |name: &str| {
        let found = env.iter().find(|(key, _)| key == name).map(|(_, value)| value.clone());
        found.or_else(|| (name == "USER").then(|| "test".to_owned()))
    };
    let mut input = std::io::Cursor::new(answer.as_bytes().to_vec());
    let mut out = Vec::new();
    let code = cli.run(&args, env, &mut input, &mut out).block_on();
    (code, String::from_utf8(out).unwrap())
}

fn dotenv(dir: &Path, text: &str) -> impl Fn(&StageAddress) -> Vec<Box<dyn SecretSource>> + use<> {
    let file = dir.join(".env");
    std::fs::write(&file, text).unwrap();
    move |_: &StageAddress| -> Vec<Box<dyn SecretSource>> { vec![DotEnv::file(&file).into()] }
}

#[test]
fn a_choice_parses_and_describes_itself_without_its_url() {
    let parsed = |text: &str| text.parse::<StoreChoice>();
    assert_eq!(parsed("local"), Ok(StoreChoice::Local));
    assert_eq!(parsed("cloudflare"), Ok(StoreChoice::named("cloudflare", None)));
    assert_eq!(
        parsed("cloudflare:team-1"),
        Ok(StoreChoice::named("cloudflare", Some("team-1".into())))
    );
    let url = "https://gesta-state.example.workers.dev";
    assert_eq!(parsed(url), Ok(StoreChoice::Url(url.into())));
    assert!(parsed("http://127.0.0.1:8797").is_ok() && parsed("http://localhost:8797").is_ok());
    assert!(parsed("http://[::1]:8797").is_ok());
    let describe = |text: &str| parsed(text).unwrap().describe();
    assert_eq!(
        [describe("local"), describe("cloudflare"), describe("cloudflare:team-1"), describe(url)],
        ["local", "cloudflare", "cloudflare:team-1", "a remote store"]
    );
    for invalid in [
        "local:team",
        "url",
        "url:team",
        "http",
        "https:team",
        "s3://bucket/key",
        "https://",
        "https://user:private@host",
        "http://state.example.com",
    ] {
        let error = parsed(invalid).unwrap_err();
        assert!(!error.contains(invalid), "{error}");
    }
    assert!(!format!("{:?}", StoreChoice::url(url).unwrap()).contains(url));
}

#[test]
fn the_store_is_the_flag_then_gesta_state_then_the_programs_then_local() {
    let place = Place::new("order");
    let deploy = "deploy --stage test -y";
    let (code, out) = place.run(deploy, &[], None, None, "");
    assert_eq!((code, place.rows("local")), (0, 3), "{out}");

    let team = Some(StoreChoice::named("cloudflare", Some("team".into())));
    let (code, out) = place.run(deploy, &[(TOKEN, "t")], None, team.clone(), "");
    assert_eq!((code, place.rows("cloudflare:team")), (0, 3), "{out}");

    let env = [(TOKEN, "t"), ("GESTA_STATE", "cloudflare:env")];
    let (code, out) = place.run(deploy, &env, None, team.clone(), "");
    assert_eq!((code, place.rows("cloudflare:env")), (0, 3), "{out}");

    let sources = dotenv(&place.root, "GESTA_STATE=cloudflare:dotenv\nGESTA_STATE_TOKEN=t\n");
    let (code, out) = place.run(deploy, &[], Some(&sources), team.clone(), "");
    assert_eq!((code, place.rows("cloudflare:dotenv")), (0, 3), "{out}");

    let flag = "deploy --stage test -y --state cloudflare:flag";
    let (code, out) = place.run(flag, &env, None, team, "");
    assert_eq!((code, place.rows("cloudflare:flag")), (0, 3), "{out}");
    let (code, out) = place.run("plan --stage test --state=local", &env, None, None, "");
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("No changes"), "{out}");
}

#[test]
fn a_bad_or_unopenable_choice_stops_the_run_before_the_program() {
    let place = Place::new("bad");
    for bad in ["clouflare", "archive:", "archive:Private"] {
        let (code, out) = place.with_token("deploy --stage test --yes", &[("GESTA_STATE", bad)]);
        assert_eq!(code, 1, "{out}");
        assert!(!out.contains("Private"), "{out}");
    }
    let (code, out) = place.run(
        "deploy --stage test --yes",
        &[(TOKEN, "t")],
        None,
        Some(StoreChoice::Url("http://private.example".into())),
        "",
    );
    assert_eq!(code, 1, "{out}");
    assert!(!out.contains("private.example"));
    let (code, out) = place.run("plan --stage test --state cloudflare", &[], None, None, "");
    assert_eq!(code, 1);
    assert_eq!(out, format!("error: no secret source holds {TOKEN} (tried: env)\n"));
    assert!(place.world.cloud.calls.borrow().is_empty());
    assert!(!place.root.join("local").exists());
    assert!(!place.root.join("remote").exists());
}

#[test]
fn conflicting_registrations_stop_even_local_runs_before_sources() {
    let place = Place::new("conflicts");
    for backend in [
        place.backend("local", &[]),
        place.backend("http", &[]),
        place.backend("https", &[]),
        place.backend("url", &[]),
        place.backend("archive", &["other"]),
        place.backend("other", &["list", "list"]),
        place.backend("other", &["restore"]),
        place.backend("other", &["migrate"]),
        place.backend("other", &["history"]),
        place.backend("other", &["forget"]),
    ] {
        let selected = place.selector().backend(backend);
        let engine = place.world.engine_on(&selected);
        let cli = Cli::new("app", &engine, &program)
            .selector(&selected)
            .secrets(&|_| panic!("read sources"));
        let (code, out) = cli_run(&cli, "deploy --state local --yes", &[], "");
        assert_eq!(code, 1, "{out}");
    }
    assert!(place.world.cloud.calls.borrow().is_empty());
    assert!(!place.root.join("local").exists());
}

#[test]
fn selected_project_reaches_sources_but_cannot_open_default_files() {
    let place = Place::new("project");
    let selected = place.selector();
    let engine = place.world.engine_on(&selected);
    let sources = |stage: &StageAddress| -> Vec<Box<dyn SecretSource>> {
        assert_eq!(stage.to_string(), "bank/app/prod");
        let address = stage.to_string();
        vec![
            gesta_iac::secrets::Env::from_fn(move |key| (key == "SOURCE").then(|| address.clone()))
                .into(),
        ]
    };
    let cli = Cli::new("app", &engine, &program)
        .project("bank")
        .selector(&selected)
        .secrets(&sources)
        .without_env();
    let (code, out) = cli_run(&cli, "state list --stage prod --state archive:team", &[], "");
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        std::fs::read_to_string(place.root.join("remote.command")).unwrap(),
        "archive archive:team list bank/app/prod"
    );
    let (code, out) = cli_run(&cli, "deploy --stage prod --state local --yes", &[], "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("cannot address bank/app/prod outside the default project"), "{out}");
    assert!(!place.root.join("local").exists());
    assert!(place.world.cloud.calls.borrow().is_empty());
}

#[test]
fn invalid_project_is_rejected_before_reading_sources() {
    let world = World::default();
    let engine = world.engine();
    for name in ["", "bank/ops", "bad name"] {
        let cli =
            Cli::new("app", &engine, &program).project(name).secrets(&|_| panic!("read sources"));
        let (code, out) = cli_run(&cli, "plan --stage prod", &[], "");
        assert_eq!(code, 2, "{out}");
        assert!(out.contains("invalid_name"), "{out}");
    }
}

#[test]
fn backend_commands_use_stage_sources_and_dispatch_before_open() {
    let place = Place::new("backend");
    let sources = dotenv(&place.root, "GESTA_STATE=archive:team\nSOURCE=file\n");
    let sources = move |id: &StageAddress| {
        assert_eq!(id, &stage());
        sources(id)
    };
    let selected = place.selector();
    let engine = place.world.engine_on(&selected);
    let cli =
        Cli::new("app", &engine, &program).selector(&selected).secrets(&sources).without_env();
    let env = [("GESTA_STATE", "local"), ("SOURCE", "env")];
    let record = place.root.join("remote.command");
    for (args, expected) in [
        (
            "state init --stage test --write file --color=never --yes",
            "archive archive:team init --write file --yes file",
        ),
        ("state --stage=test list", "archive archive:team list file"),
        ("--state cloudflare state list --stage test", "cloudflare cloudflare list file"),
        ("state list --stage test --state=https://private.example", "url a remote store list file"),
    ] {
        let (code, out) = cli_run(&cli, args, &env, "");
        assert_eq!(code, 0, "{out}");
        assert_eq!(std::fs::read_to_string(&record).unwrap(), expected);
        std::fs::remove_file(&record).unwrap();
    }
    for choice in ["local", "cloudflare", "https://private.example"] {
        let (code, out) =
            cli_run(&cli, &format!("state init --stage test --state {choice}"), &env, "");
        assert_eq!(code, 1, "{out}");
        assert!(out.contains("not supported") && !out.contains("private.example"), "{out}");
        assert!(!record.exists());
    }
    assert!(selected.chosen().is_none());
    assert!(!place.root.join("local").exists());
}

#[test]
fn migration_validates_the_target_before_opening_or_printing_it() {
    let place = Place::new("target");
    for target in ["unknown:Private", "archive:Private", "https://private.example"] {
        let (code, out) = place.run(
            &format!("state migrate --state https://source.example --to {target} --yes"),
            &[],
            None,
            None,
            "",
        );
        assert_eq!(code, 1, "{out}");
        assert!(
            !out.contains("Private") && !out.contains("example") && !out.contains(TOKEN),
            "{out}"
        );
        assert!(
            out.contains("registered")
                || out.contains("invalid directory")
                || out.contains("two URLs"),
            "{out}"
        );
    }
    assert!(!place.root.join("local").exists());
}

#[test]
fn a_cli_that_cannot_choose_refuses_state_and_migrate() {
    let world = World::default();
    let engine = world.engine();
    let cli = Cli::new("app", &engine, &program);
    let refused = "error: this program keeps its state in one store: --state and state migrate \
                   need a program run by gesta_iac::Runner\n";
    assert_eq!(cli_run(&cli, "plan --stage test --state local", &[], ""), (1, refused.into()));
    let migrate = "state migrate --to local --stage test --yes";
    assert_eq!(cli_run(&cli, migrate, &[], ""), (1, refused.into()));
}

#[test]
fn migrate_moves_the_stage_and_runs_follow_it() {
    let place = Place::new("migrate");
    place.with_token("deploy --stage test -y", &[]);
    let before = place.store("local").list(&stage()).block_on().unwrap();

    let (code, out) = place.with_token("state migrate --to cloudflare:team --stage test", &[]);
    assert_eq!(code, 1, "asked, and nothing typed: {out}");
    assert!(
        out.contains(
            "Move the state of default/app/test from local to cloudflare:team? Runs against local are \
             refused afterwards. [y/N]"
        ),
        "{out}"
    );
    assert_eq!((place.rows("local"), place.rows("cloudflare:team")), (3, 0));

    let (code, out) = place.with_token("state migrate --to cloudflare:team --stage test -y", &[]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out,
        "Moved default/app/test from local to cloudflare:team: 3 rows and the outputs record. Set \
         GESTA_STATE=cloudflare:team for its runs.\n"
    );
    assert_eq!(place.store("cloudflare:team").list(&stage()).block_on().unwrap(), before);
    assert_eq!(place.rows("local"), 0);

    let (code, out) = place.with_token("plan --stage test", &[]);
    assert_eq!(code, 1);
    assert_eq!(
        out,
        "error: default/app/test moved to cloudflare:team; set GESTA_STATE=cloudflare:team\n"
    );
    // Removing the backend cannot make the old local stage writable again.
    let local = SelectedStore::new(place.root.join("local"));
    let engine = place.world.engine_on(&local);
    let cli = Cli::new("app", &engine, &program).selector(&local);
    let (code, out) = cli_run(&cli, "deploy --stage test --yes", &[], "");
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("moved to cloudflare:team"), "{out}");
    assert_eq!(place.rows("local"), 0);
    let team = [("GESTA_STATE", "cloudflare:team")];
    let (code, out) = place.with_token("plan --stage test", &team);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("No changes"), "{out}");

    let (code, out) = place.with_token("state migrate --to cloudflare:team --stage test", &team);
    assert_eq!(
        (code, out.as_str()),
        (1, "error: default/app/test is already in cloudflare:team\n")
    );
    let (code, out) = place.with_token("state migrate --to local --stage test -y", &team);
    assert_eq!(code, 0, "{out}");
    assert_eq!(place.store("local").list(&stage()).block_on().unwrap(), before);
    let (code, out) = place.with_token("plan --stage test", &[]);
    assert!(code == 0 && out.contains("No changes"), "{out}");
}

#[test]
fn unlock_reads_the_sources_only_to_find_the_store() {
    let place = Place::new("unlock");
    let broken = dotenv(&place.root, "not a line\n");
    let (code, out) = place.run("unlock --stage test --state local", &[], Some(&broken), None, "");
    assert_eq!((code, out.as_str()), (0, "default/app/test was not locked.\n"));
    let env = [("GESTA_STATE", "local")];
    let (code, out) = place.run("unlock --stage test", &env, Some(&broken), None, "");
    assert_eq!((code, out.as_str()), (0, "default/app/test was not locked.\n"));
    // Unsettled, the sources might hold GESTA_STATE: they are read, and this one fails.
    let (code, out) = place.run("unlock --stage test", &[], Some(&broken), None, "");
    assert_eq!(code, 1);
    assert!(out.starts_with("error: dotenv "), "{out}");
}
