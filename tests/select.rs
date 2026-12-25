//! Choosing where a run keeps its state (`--state`, `GESTA_STATE`, the program's default,
//! `local`), and `state migrate`, through the command line.

mod support;

use std::path::{Path, PathBuf};

use gesta_iac::secrets::{DotEnv, SecretSource, Secrets};
use gesta_iac::{
    BoxFuture, Cli, DynStore, Error, LocalFileStore, SelectedStore, Stack, StageId, StateStore,
    StoreChoice, StoreOpener,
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

type Sources = dyn Fn(&StageId) -> Vec<Box<dyn SecretSource>>;

/// Opens `cloudflare[:NAME]` and URLs as directories of their own under `root`, and wants a
/// token from the secret sources, as a remote store does.
struct DirOpener {
    root: PathBuf,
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
        let opener = DirOpener { root: self.root.join("remote") };
        let mut selected = SelectedStore::new(self.root.join("local")).opener(opener);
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

fn dotenv(dir: &Path, text: &str) -> impl Fn(&StageId) -> Vec<Box<dyn SecretSource>> + use<> {
    let file = dir.join(".env");
    std::fs::write(&file, text).unwrap();
    move |_: &StageId| -> Vec<Box<dyn SecretSource>> { vec![DotEnv::file(&file).into()] }
}

#[test]
fn a_choice_parses_and_describes_itself_without_its_url() {
    let parsed = |text: &str| text.parse::<StoreChoice>();
    assert_eq!(parsed("local"), Ok(StoreChoice::Local));
    assert_eq!(parsed("cloudflare"), Ok(StoreChoice::Cloudflare(None)));
    assert_eq!(parsed("cloudflare:team-1"), Ok(StoreChoice::Cloudflare(Some("team-1".into()))));
    let url = "https://gesta-state.example.workers.dev";
    assert_eq!(parsed(url), Ok(StoreChoice::Url(url.into())));
    assert!(parsed("http://127.0.0.1:8797").is_ok() && parsed("http://localhost:8797").is_ok());
    assert!(parsed("http://[::1]:8797").is_ok());
    let describe = |text: &str| parsed(text).unwrap().describe();
    assert_eq!(
        [describe("local"), describe("cloudflare"), describe("cloudflare:team-1"), describe(url)],
        ["local", "cloudflare", "cloudflare:team-1", "a remote store"]
    );
    let forms = "GESTA_STATE is local, cloudflare, cloudflare:NAME or the https URL of a state \
                 Worker";
    assert_eq!(parsed("clouflare"), Err(format!("{forms}; got \"clouflare\"")));
    assert_eq!(parsed("s3://bucket/key"), Err(format!("{forms}; got another URL")));
    assert_eq!(
        parsed("http://state.example.com"),
        Err(format!("{forms}; plain http only reaches this machine (localhost)"))
    );
    for name in ["", "Team", "a_b", "-a", "a-", &"a".repeat(49)] {
        assert_eq!(
            parsed(&format!("cloudflare:{name}")),
            Err(format!(
                "cloudflare:NAME takes a name of up to 48 lowercase letters, digits and '-', \
                 neither first nor last; got {name:?}"
            ))
        );
    }
}

#[test]
fn the_store_is_the_flag_then_gesta_state_then_the_programs_then_local() {
    let place = Place::new("order");
    let deploy = "deploy --stage test -y";
    let (code, out) = place.run(deploy, &[], None, None, "");
    assert_eq!((code, place.rows("local")), (0, 3), "{out}");

    let team = Some(StoreChoice::Cloudflare(Some("team".into())));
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
    let (code, out) = place.run("plan --stage test --state clouflare", &[], None, None, "");
    assert_eq!(code, 1);
    assert!(out.starts_with("error: GESTA_STATE is local, cloudflare,"), "{out}");
    let (code, out) = place.run("plan --stage test --state cloudflare", &[], None, None, "");
    assert_eq!(code, 1);
    assert_eq!(out, format!("error: no secret source holds {TOKEN} (tried: env)\n"));
    assert_eq!(place.world.cloud.shape().len(), 0);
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
            "Move the state of app/test from local to cloudflare:team? Runs against local are \
             refused afterwards. [y/N]"
        ),
        "{out}"
    );
    assert_eq!((place.rows("local"), place.rows("cloudflare:team")), (3, 0));

    let (code, out) = place.with_token("state migrate --to cloudflare:team --stage test -y", &[]);
    assert_eq!(code, 0, "{out}");
    assert_eq!(
        out,
        "Moved app/test from local to cloudflare:team: 3 rows and the outputs record. Set \
         GESTA_STATE=cloudflare:team for its runs.\n"
    );
    assert_eq!(place.store("cloudflare:team").list(&stage()).block_on().unwrap(), before);
    assert_eq!(place.rows("local"), 0);

    let (code, out) = place.with_token("plan --stage test", &[]);
    assert_eq!(code, 1);
    assert_eq!(out, "error: app/test moved to cloudflare:team; set GESTA_STATE=cloudflare:team\n");
    let team = [("GESTA_STATE", "cloudflare:team")];
    let (code, out) = place.with_token("plan --stage test", &team);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("No changes"), "{out}");

    let (code, out) = place.with_token("state migrate --to cloudflare:team --stage test", &team);
    assert_eq!((code, out.as_str()), (1, "error: app/test is already in cloudflare:team\n"));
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
    assert_eq!((code, out.as_str()), (0, "app/test was not locked.\n"));
    let env = [("GESTA_STATE", "local")];
    let (code, out) = place.run("unlock --stage test", &env, Some(&broken), None, "");
    assert_eq!((code, out.as_str()), (0, "app/test was not locked.\n"));
    // Unsettled, the sources might hold GESTA_STATE: they are read, and this one fails.
    let (code, out) = place.run("unlock --stage test", &[], Some(&broken), None, "");
    assert_eq!(code, 1);
    assert!(out.starts_with("error: dotenv "), "{out}");
}
