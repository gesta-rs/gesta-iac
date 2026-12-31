//! The command line every infra program shares: `plan`, `deploy`, `destroy`, `outputs`,
//! `unprotect`, `unlock`, and the `state` commands that seal state and change its keys.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::rc::Rc;

use crate::StageAddress;
use crate::apply::Report;
use crate::engine::{Engine, Error, Forgot, PlanOptions};
use crate::nuke::NukeOptions;
use crate::plan::{Action, Plan};
use crate::resource::Providers;
use crate::seal::{
    Key, KeyWrapper, Keyring, KeysFn, NEW_STATE_KEY, NEW_STATE_PASSPHRASE, OpenKeyring, Passphrase,
    STATE_KEY, STATE_PASSPHRASE, SealError, Sealing, StateKey, configured_keys, key_from,
};
use crate::secret;
use crate::secrets::{Env, Lookup, SecretSource, Secrets, SourcesFn};
use crate::select::{STATE_CHOICE, SelectedStore, StoreBackend, StoreChoice};
use crate::stack::Stack;
use crate::state::{KeyringSummary, Op, StateStore, StoreError, moved_hint};
use crate::style::{self, ColorChoice, Role, Styles};

/// Where [`run`] keeps state, relative to the working directory.
pub const STATE_DIR: &str = ".gesta/state";

const USAGE: &str = "\
usage: <program> <command> [--stage STAGE] [--state STORE] [--yes] [--color WHEN]

commands:
  plan           show what a deploy would change
  deploy         apply the program's resources (asks first unless --yes)
  destroy        delete everything this stage deployed (asks first unless --yes)
  drift          read every resource in the stage's state and compare it with that state, without
                 the program; exits 0 in sync, 2 drifted, missing or not ours, 1 a read failed,
                 3 unsettled
  outputs        print the stack's outputs from the current state (--reveal: secret ones too)
  nuke           list every resource the stage made, found by its markers, by names of its shape
                 and in its state, without the program; --yes deletes them, keeping protected and
                 retained ones, and removes the rows it emptied. --empty-buckets deletes what a
                 non-empty bucket holds so it can go too
  unprotect ID   let plans delete or replace a protected resource (asks first unless --yes)
  unlock         remove the stage's lock after a run that died

  plan and deploy take --refresh: read each resource in state first, so the plan creates what is
  missing (under its instance id) and updates what drifted. They take --adopt: take over a
  resource found under a declared resource's name that is not this stage's. One whose gesta
  markers name this stage is taken over without it.

  state keygen [--write FILE]    print a new state key, or append it to a dotenv file
  state seal                     seal the stage's state now
  state rekey                    replace every key that opens it (asks first unless --yes)
  state rekey --add              add a key that opens it
  state rekey --remove ID        remove a key (asks first unless --yes; never the last)
  state rekey --rotate-data-key  seal every row again under a new data key
  state show [ID]                print the state's rows (or one), opened, as JSON
  state history [ID] [--limit N] list the stage's version log (or one row's), newest first
  state restore --to SEQ         put the rows back as they were at log entry SEQ (asks first
                                 unless --yes); restoring to the seq it prints undoes it
  state migrate --to STORE       move the stage's state to another store, byte for byte (asks
                                 first unless --yes); runs against the old store are refused
  state forget ID                remove a resource's row and leave the resource in the cloud
                                 (asks first unless --yes; never a protected one)

The stage is --stage, else $GESTA_STAGE, else $USER.

The store is --state, else GESTA_STATE from the environment or any secret source, else the
program's default, else local (files under .gesta/state). Remote stores use a registered
scheme[:NAME] or a service URL (https, or http on this machine). Extra state commands
depend on the selected backend.
unlock reads the secret sources only to find the store: --state local skips them.

State is sealed (encrypted) with GESTA_STATE_KEY or GESTA_STATE_PASSPHRASE, from the
environment or any secret source. With one set, a stage with no state is sealed by its first run,
and a stage with state only by state seal: other commands refuse it until then. Once sealed, every
run needs one of them. At a terminal, a sealed stage asks for its passphrase, and state seal asks
for a new one when neither is set. state rekey takes the new key from GESTA_NEW_STATE_KEY or
GESTA_NEW_STATE_PASSPHRASE, or asks for a new passphrase. unlock and state keygen need no key.

A program may also configure a key service's keys (Runner::key_wrappers). They seal a new stage
beside the keys above, and open one when those do not. state rekey keeps them. state rekey --add
adds them, unless a GESTA_NEW_STATE_ variable names a key: then it adds that key only.

--color is auto (the default), always or never. Under auto, output is coloured when it goes to a
terminal whose TERM is not dumb; a non-empty NO_COLOR turns colour off, and CLICOLOR_FORCE or
FORCE_COLOR (non-empty, not 0) turns it on.";

/// A [`Runner`] with no secret sources but the environment: `Runner::new(stack,
/// providers).run(program)`.
pub async fn run(stack: &str, providers: Providers, program: impl Fn(&mut Stack)) -> ExitCode {
    Runner::new(stack, providers).run(program).await
}

/// The command line of an infra binary, with state under [`STATE_DIR`]. It reads the process's
/// arguments, environment and terminal. Build one in `main`:
///
/// ```ignore
/// #[tokio::main]
/// async fn main() -> std::process::ExitCode {
///     gesta_iac::Runner::new("bank", providers())
///         .secrets(|_stage| vec![DotEnv::file(".env").optional().into()])
///         .run(|stack| { /* stack.add(...) */ })
///         .await
/// }
/// ```
///
/// Interrupting a deploy is safe: the next run resumes from the state written ahead of each
/// provider call (after `unlock`, since the interrupted run could not release its lock).
pub struct Runner {
    stack: String,
    project: String,
    providers: Providers,
    sources: Option<Box<SourcesFn>>,
    keys: Option<Box<KeysFn>>,
    env_source: bool,
    selector: SelectedStore,
}

impl Runner {
    pub fn new(stack: impl Into<String>, providers: Providers) -> Self {
        Self {
            stack: stack.into(),
            project: StageAddress::DEFAULT_PROJECT.into(),
            providers,
            sources: None,
            keys: None,
            env_source: true,
            selector: SelectedStore::new(STATE_DIR),
        }
    }

    /// Select the stack's project, `default` unless set. This does not create
    /// a project. Legacy stage commands refuse any other project.
    pub fn project(mut self, project: impl Into<String>) -> Self {
        self.project = project.into();
        self
    }

    /// Where state lives when neither `--state` nor `GESTA_STATE` says: `local` unless set.
    pub fn state(mut self, choice: StoreChoice) -> Self {
        self.selector = self.selector.default(choice);
        self
    }

    /// Register a remote store and its `state` commands without changing the default.
    pub fn backend(mut self, backend: impl StoreBackend + 'static) -> Self {
        self.selector = self.selector.backend(backend);
        self
    }

    /// Replace the selector, including its default, registrations and local directory.
    pub fn selector(mut self, selector: SelectedStore) -> Self {
        self.selector = selector;
        self
    }

    /// Where [`Stack::secret`] looks after the environment: `sources` builds a stage's list, in
    /// order. A source may read its own credentials from the ones before it.
    pub fn secrets(
        mut self,
        sources: impl Fn(&StageAddress) -> Vec<Box<dyn SecretSource>> + 'static,
    ) -> Self {
        self.sources = Some(Box::new(sources));
        self
    }

    /// Keys that open a sealed stage besides `GESTA_STATE_KEY` and `GESTA_STATE_PASSPHRASE`: a key
    /// service's, usually. `keys` builds a stage's list, and each reads its credentials from the
    /// secret sources. A new stage is sealed under every one of them.
    ///
    /// ```ignore
    /// .key_wrappers(|_stage| vec![AwsKms::new("alias/gesta-state").into()])
    /// ```
    pub fn key_wrappers(
        mut self,
        keys: impl Fn(&StageAddress) -> Vec<Box<dyn KeyWrapper>> + 'static,
    ) -> Self {
        self.keys = Some(Box::new(keys));
        self
    }

    /// Leave the process environment out of the secret sources.
    pub fn without_env(mut self) -> Self {
        self.env_source = false;
        self
    }

    /// Run the command the process's arguments name, and return its exit code.
    pub async fn run(self, program: impl Fn(&mut Stack)) -> ExitCode {
        let engine = Engine::new(&self.selector, self.providers);
        let args: Vec<String> = std::env::args().skip(1).collect();
        let mut cli = Cli::new(&self.stack, &engine, &program)
            .project(&self.project)
            .terminal(std::io::stdout().is_terminal())
            .selector(&self.selector);
        if let Some(sources) = &self.sources {
            cli = cli.secrets(sources.as_ref());
        }
        if let Some(keys) = &self.keys {
            cli = cli.key_wrappers(keys.as_ref());
        }
        let prompt = |question: &str| rpassword::prompt_password(question);
        if std::io::stdin().is_terminal() {
            cli = cli.passphrase_prompt(&prompt);
        }
        if !self.env_source {
            cli = cli.without_env();
        }
        let code = cli
            .run(
                &args,
                |name| std::env::var(name).ok(),
                // A backend can prompt before the engine reads any input.
                &mut std::io::BufReader::new(std::io::stdin()),
                &mut std::io::stdout(),
            )
            .await;
        ExitCode::from(code)
    }
}

/// Asks for a passphrase without echoing it, showing the question given.
pub type PromptFn<'a> = dyn Fn(&str) -> std::io::Result<String> + 'a;

/// The command line over any engine, with its inputs and outputs injected (for tests, or for
/// embedding in a larger tool).
pub struct Cli<'a, S> {
    stack: &'a str,
    project: &'a str,
    engine: &'a Engine<S>,
    program: &'a dyn Fn(&mut Stack),
    terminal: bool,
    sources: Option<&'a SourcesFn>,
    keys: Option<&'a KeysFn>,
    env_source: bool,
    prompt: Option<&'a PromptFn<'a>>,
    selector: Option<&'a SelectedStore>,
}

impl<'a, S> Cli<'a, S> {
    /// The command line for stack `stack`, deploying `program` with `engine`.
    pub fn new(stack: &'a str, engine: &'a Engine<S>, program: &'a dyn Fn(&mut Stack)) -> Self {
        Self {
            stack,
            project: StageAddress::DEFAULT_PROJECT,
            engine,
            program,
            terminal: false,
            sources: None,
            keys: None,
            env_source: true,
            prompt: None,
            selector: None,
        }
    }

    /// Select the project before resolving stage-specific sources and keys.
    /// See [`Runner::project`].
    pub fn project(mut self, project: &'a str) -> Self {
        self.project = project;
        self
    }

    /// Choose the store with `--state`, `GESTA_STATE` and `selector`'s default, once the
    /// secret sources are read: give the same selection the engine was built over. Without one,
    /// the engine's store is the only one, and `--state` and `state migrate` are refused.
    pub fn selector(mut self, selector: &'a SelectedStore) -> Self {
        self.selector = Some(selector);
        self
    }

    /// How to ask someone at a terminal for a passphrase: to open a stage that a passphrase opens
    /// when no other key given does, and for a new one in `state seal` and `state rekey`. Without
    /// it (the default), nothing is asked.
    pub fn passphrase_prompt(mut self, prompt: &'a PromptFn<'a>) -> Self {
        self.prompt = Some(prompt);
        self
    }

    /// Where [`Stack::secret`] looks after the environment: `sources` builds a stage's list, in
    /// order. Every command but `unlock` prepares them before it reads state.
    pub fn secrets(mut self, sources: &'a SourcesFn) -> Self {
        self.sources = Some(sources);
        self
    }

    /// Keys that open a sealed stage besides those in the secret sources. See
    /// [`Runner::key_wrappers`]. Commands that don't open stage records (`unlock`, `state
    /// keygen`, `state migrate` and backend commands) don't build them.
    pub fn key_wrappers(mut self, keys: &'a KeysFn) -> Self {
        self.keys = Some(keys);
        self
    }

    /// Leave the environment out of the secret sources.
    pub fn without_env(mut self) -> Self {
        self.env_source = false;
        self
    }

    /// Whether the output [`Cli::run`] writes to is a terminal, which `--color auto` colours.
    /// Default: not a terminal.
    pub fn terminal(mut self, terminal: bool) -> Self {
        self.terminal = terminal;
        self
    }
}

struct Args {
    command: String,
    /// The resource `unprotect` names.
    target: Option<String>,
    /// What `state` does.
    state: Option<StateCommand>,
    stage: Option<String>,
    /// `--state`: the store.
    store: Option<String>,
    yes: bool,
    color: ColorChoice,
    /// `outputs --reveal`: print secret outputs' values.
    reveal: bool,
    /// `plan` and `deploy`: `--refresh` and `--adopt`.
    options: PlanOptions,
    /// `nuke`: `--empty-buckets`.
    nuke: NukeOptions,
}

enum StateCommand {
    Keygen { write: Option<PathBuf> },
    Seal,
    Rekey(Rekey),
    Show(Option<String>),
    History { fqn: Option<String>, limit: usize },
    Restore { to: u64 },
    Migrate { to: String },
    Forget(String),
    Backend(Vec<String>),
}

/// Entries `state history` lists unless `--limit` says otherwise.
const HISTORY_LIMIT: usize = 20;

enum Rekey {
    Replace,
    Add,
    Remove(String),
    Rotate,
}

const COMMANDS: [&str; 9] =
    ["plan", "deploy", "destroy", "drift", "nuke", "outputs", "unprotect", "unlock", "state"];

pub(crate) const STATE_COMMANDS: &[&str] =
    &["keygen", "seal", "rekey", "show", "history", "restore", "migrate", "forget"];

fn parse(args: &[String]) -> Result<Args, String> {
    let (mut stage, mut yes, mut color, mut reveal) = (None, false, ColorChoice::Auto, false);
    let (mut write, mut add, mut remove, mut rotate) = (None, false, None, false);
    let (mut limit, mut to): (Option<usize>, Option<String>) = (None, None);
    let mut store = None;
    let mut options = PlanOptions::default();
    let mut nuke = NukeOptions::default();
    let mut positional: Vec<String> = Vec::new();
    let mut backend = Vec::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--stage" => {
                stage = Some(iter.next().ok_or("--stage needs a value")?.clone());
            }
            other if other.starts_with("--stage=") => {
                stage = other.strip_prefix("--stage=").map(str::to_owned);
            }
            "--state" => store = Some(iter.next().ok_or("--state needs a store")?.clone()),
            other if other.starts_with("--state=") => {
                store = other.strip_prefix("--state=").map(str::to_owned);
            }
            "--color" => color = iter.next().ok_or("--color needs a value")?.parse()?,
            other if other.starts_with("--color=") => {
                color = other.trim_start_matches("--color=").parse()?;
            }
            // Once a backend command starts, only the common options above belong to us.
            other if !backend.is_empty() => backend.push(other.to_owned()),
            "--yes" | "-y" => yes = true,
            other
                if !other.starts_with('-')
                    && positional == ["state"]
                    && !STATE_COMMANDS.contains(&other) =>
            {
                backend.push(other.to_owned());
                if yes {
                    backend.push("--yes".to_owned());
                }
            }
            "--write" => write = Some(PathBuf::from(iter.next().ok_or("--write needs a file")?)),
            "--add" => add = true,
            "--remove" => {
                remove = Some(iter.next().ok_or("--remove needs the id of a key")?.clone())
            }
            "--rotate-data-key" => rotate = true,
            "--limit" => {
                let value = iter.next().ok_or("--limit needs a number")?;
                limit = Some(value.parse().ok().filter(|n| *n > 0).ok_or("--limit is a number")?);
            }
            "--to" => to = Some(iter.next().ok_or("--to needs a value")?.clone()),
            "--reveal" => reveal = true,
            "--refresh" => options.refresh = true,
            "--adopt" => options.adopt = true,
            "--empty-buckets" => nuke.empty_buckets = true,
            other if other.starts_with('-') => return Err(format!("unknown option {other}")),
            other => positional.push(other.to_owned()),
        }
    }
    let mut positional = positional.into_iter();
    let command = positional.next().ok_or("no command given")?;
    if !COMMANDS.contains(&command.as_str()) {
        return Err(format!("unknown command {command}"));
    }
    if options != PlanOptions::default() && !matches!(command.as_str(), "plan" | "deploy") {
        return Err("--refresh and --adopt are for plan and deploy".into());
    }
    if nuke != NukeOptions::default() && command != "nuke" {
        return Err("--empty-buckets is for nuke".into());
    }
    let mut target = None;
    let mut state = (!backend.is_empty()).then_some(StateCommand::Backend(backend));
    if command == "unprotect" {
        target = Some(positional.next().ok_or("unprotect needs the id of a resource")?);
    }
    if command == "state" && state.is_none() {
        let sub = positional.next().ok_or(
            "state needs a command: keygen, seal, rekey, show, history, restore, migrate or forget",
        )?;
        state = Some(match sub.as_str() {
            "keygen" => StateCommand::Keygen { write: write.take() },
            "seal" => StateCommand::Seal,
            "rekey" => StateCommand::Rekey(match (add, remove.take(), rotate) {
                (false, None, false) => Rekey::Replace,
                (true, None, false) => Rekey::Add,
                (false, Some(id), false) => Rekey::Remove(id),
                (false, None, true) => Rekey::Rotate,
                _ => {
                    return Err(
                        "state rekey takes one of --add, --remove and --rotate-data-key".into()
                    );
                }
            }),
            "show" => StateCommand::Show(positional.next()),
            "history" => StateCommand::History {
                fqn: positional.next(),
                limit: limit.take().unwrap_or(HISTORY_LIMIT),
            },
            "restore" => {
                let seq = to.take().ok_or("state restore needs --to SEQ")?;
                StateCommand::Restore {
                    to: seq.parse().map_err(|_| "--to is a seq from state history")?,
                }
            }
            "migrate" => {
                StateCommand::Migrate { to: to.take().ok_or("state migrate needs --to STORE")? }
            }
            "forget" => StateCommand::Forget(
                positional.next().ok_or("state forget needs the id of a resource")?,
            ),
            other => return Err(format!("unknown state command {other}")),
        });
        (add, rotate) = (false, false);
    }
    if let Some(extra) = positional.next() {
        return Err(format!("unexpected argument {extra}"));
    }
    if write.is_some() {
        return Err("--write is an option of state keygen".into());
    }
    if add || rotate || remove.is_some() {
        return Err("--add, --remove and --rotate-data-key are options of state rekey".into());
    }
    if reveal && command != "outputs" {
        return Err("--reveal is an option of outputs".into());
    }
    if limit.is_some() {
        return Err("--limit is an option of state history".into());
    }
    if to.is_some() {
        return Err("--to is an option of state restore and state migrate".into());
    }
    Ok(Args { command, target, state, stage, store, yes, color, reveal, options, nuke })
}

fn print_report(out: &mut dyn Write, report: &Report, styles: Styles) {
    let _ = write!(out, "{}", report.render(styles));
    print_outputs(out, &report.outputs, styles, false);
}

/// Print `outputs`, secret ones as `(secret)` unless `reveal`.
fn print_outputs(
    out: &mut dyn Write,
    outputs: &std::collections::BTreeMap<String, serde_json::Value>,
    styles: Styles,
    reveal: bool,
) {
    if outputs.is_empty() {
        return;
    }
    let _ = writeln!(out, "{}", styles.paint(Role::Heading, "Outputs:"));
    for (name, value) in outputs {
        let shown = match secret::secret_in(value) {
            None => value.to_string(),
            Some(secret) if reveal => match secret.reveal() {
                Ok(value) => serde_json::Value::String(value).to_string(),
                Err(_) => "(secret, not known to this run)".to_owned(),
            },
            Some(_) => "(secret)".to_owned(),
        };
        let _ = writeln!(out, "  {name} = {shown}");
    }
}

fn confirm(input: &mut dyn BufRead, out: &mut dyn Write, question: &str) -> bool {
    let _ = write!(out, "{question} [y/N] ");
    let _ = out.flush();
    let mut answer = String::new();
    input.read_line(&mut answer).is_ok() && matches!(answer.trim(), "y" | "Y" | "yes")
}

/// Keys and passphrases, with how to name them in a question.
#[derive(Default)]
struct Keys {
    /// From the secret sources, or typed.
    local: Vec<Box<dyn KeyWrapper>>,
    labels: Vec<String>,
    passphrase: bool,
    /// What the program configures. Tried last, so a run that holds a local key asks no service.
    configured: Vec<Box<dyn KeyWrapper>>,
}

impl Keys {
    /// What `key_var` and `passphrase_var` hold, in the secret sources.
    fn from_sources(secrets: &Secrets, key_var: &str, pass_var: &str) -> Result<Self, Error> {
        let mut keys = Self::default();
        if let Some(key) = key_from(secrets, key_var)? {
            keys.labels.push(key.id().to_owned());
            keys.local.push(Box::new(key));
        }
        if let Some(text) = secrets.get(pass_var)? {
            keys.push_passphrase(text);
        }
        Ok(keys)
    }

    fn push_passphrase(&mut self, text: String) {
        secret::remember(&text);
        self.local.push(Box::new(Passphrase::new(text)));
        self.labels.push("the new passphrase".into());
        self.passphrase = true;
    }

    /// Take the keys the program configures out of `from`.
    fn take_configured(&mut self, from: &mut Self) {
        self.configured = std::mem::take(&mut from.configured);
        self.labels.extend(self.configured.iter().map(|k| k.describe()));
    }

    fn is_empty(&self) -> bool {
        self.local.is_empty() && self.configured.is_empty()
    }

    fn refs(&self) -> Vec<&dyn KeyWrapper> {
        self.local.iter().chain(&self.configured).map(|k| &**k as &dyn KeyWrapper).collect()
    }
}

fn ask(prompt: &PromptFn<'_>, question: &str) -> Result<String, SealError> {
    prompt(question).map_err(|e| SealError::Invalid(format!("cannot read a passphrase: {e}")))
}

/// Whether one of `keys` opens `keyring`. The keys remember what they opened, so opening the
/// stage with them afterwards asks no service again.
async fn opens(stage: &StageAddress, keyring: &Keyring, keys: &Keys) -> Result<bool, SealError> {
    match OpenKeyring::open(stage, keyring.clone(), &keys.refs()).await {
        Ok(_) => Ok(true),
        Err(SealError::NoKey(_) | SealError::Unavailable(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// A new passphrase, typed twice.
fn new_passphrase(prompt: &PromptFn<'_>, stage: &StageAddress) -> Result<String, SealError> {
    let first = ask(prompt, &format!("New passphrase for {stage}: "))?;
    secret::remember(&first);
    if ask(prompt, "Again: ")? != first {
        return Err(SealError::Refused("the passphrases differ; nothing changed".into()));
    }
    Ok(first)
}

fn holds(keyring: Option<&Keyring>) -> String {
    keyring.map(|k| k.wrapper_ids().join(", ")).unwrap_or_default()
}

/// What the keyring of `session`'s stage holds, after a change to it.
fn print_keyring<S: StateStore>(session: &crate::engine::Session<'_, S>, out: &mut dyn Write) {
    let (stage, keyring) = (session.address(), session.keyring());
    let warning = only_services(keyring);
    let _ = writeln!(out, "The keyring of {stage} holds {}.{warning}", holds(keyring));
}

/// A warning for a stage that only key services open, on its own line.
fn only_services(keyring: Option<&Keyring>) -> &'static str {
    match keyring.is_some_and(Keyring::only_key_services) {
        true => {
            "\nOnly a key service opens it: if its key is lost, so is the state. Add a key you keep \
             yourself: state rekey --add with GESTA_NEW_STATE_KEY or GESTA_NEW_STATE_PASSPHRASE set."
        }
        false => "",
    }
}

/// `state keygen`: print a new key, or append it to the dotenv file `write`.
fn keygen(write: Option<&Path>, out: &mut dyn Write) -> Result<(), SealError> {
    let key = Key::generate()?;
    let Some(path) = write else {
        let _ = writeln!(out, "{}", key.encode());
        return Ok(());
    };
    let shown = path.display();
    crate::secrets::append_to_dotenv(path, STATE_KEY, &key.encode()).map_err(SealError::Refused)?;
    let _ = writeln!(
        out,
        "Wrote a new state key ({}) to {shown}. Keep a copy: without it, a stage sealed with it \
         cannot be read.",
        StateKey::new(key).id()
    );
    Ok(())
}

impl<S: StateStore> Cli<'_, S> {
    /// Run one command; returns the exit code: 0 success, 1 failure or cancelled, 2 bad usage.
    /// `env` is the environment: it picks the stage and colour, and is the first secret source.
    pub async fn run(
        &self,
        args: &[String],
        env: impl Fn(&str) -> Option<String> + 'static,
        input: &mut dyn BufRead,
        out: &mut dyn Write,
    ) -> u8 {
        if let Some(selector) = self.selector
            && let Err(e) = selector.check()
        {
            let _ = writeln!(out, "error: {e}");
            return 1;
        }
        let env: Rc<Lookup> = Rc::new(env);
        let args = match parse(args) {
            Ok(args) => args,
            Err(e) => {
                let _ = writeln!(out, "{e}\n\n{USAGE}");
                return 2;
            }
        };
        if let Some(StateCommand::Backend(command)) = &args.state
            && !self.selector.is_some_and(|s| s.supports(command))
        {
            let _ = writeln!(out, "unknown state command\n\n{USAGE}");
            return 2;
        }
        if let Some(StateCommand::Keygen { write }) = &args.state {
            let styles = Styles::new(args.color.enabled(&*env, self.terminal));
            return match keygen(write.as_deref(), out) {
                Ok(()) => 0,
                Err(e) => {
                    let _ = writeln!(out, "{} {e}", styles.paint(Role::Error, "error:"));
                    1
                }
            };
        }
        let Some(stage) = args.stage.clone().or_else(|| env("GESTA_STAGE")).or_else(|| env("USER"))
        else {
            let _ = writeln!(out, "no stage: pass --stage, or set GESTA_STAGE\n\n{USAGE}");
            return 2;
        };
        let stage = match StageAddress::in_project(self.project, self.stack, &stage) {
            Ok(stage) => stage,
            Err(e) => {
                let _ = writeln!(out, "{e}");
                return 2;
            }
        };
        style::set_children(args.color);
        let styles = Styles::new(args.color.enabled(&*env, self.terminal));
        match self.command(&args, &stage, &env, input, out, styles).await {
            Ok(code) => code,
            Err(e) => {
                let _ = writeln!(out, "{} {e}", styles.paint(Role::Error, "error:"));
                1
            }
        }
    }

    async fn command(
        &self,
        args: &Args,
        stage: &StageAddress,
        env: &Rc<Lookup>,
        input: &mut dyn BufRead,
        out: &mut dyn Write,
        styles: Styles,
    ) -> Result<u8, Error> {
        let migrating = matches!(args.state, Some(StateCommand::Migrate { .. }));
        if self.selector.is_none() && (args.store.is_some() || migrating) {
            return Err(Error::Choice(
                "this program keeps its state in one store: --state and state migrate need a \
                 program run by gesta_iac::Runner"
                    .into(),
            ));
        }
        let env_source = self.env_source.then(|| {
            let env = env.clone();
            Env::from_fn(move |key| env(key))
        });
        // unlock needs no key, and reads the secret sources only to find the store: when
        // neither --state nor the environment settles it as local.
        let settled_local = || match args.store.as_deref() {
            Some(store) => store == "local",
            None => self.env_source && env(STATE_CHOICE).as_deref() == Some("local"),
        };
        let read_sources =
            args.command != "unlock" || (self.selector.is_some() && !settled_local());
        let sources = if read_sources { self.sources } else { None };
        let secrets = Rc::new(Secrets::for_stage(stage, env_source, sources).await?);
        if let Some(selector) = self.selector {
            let choice = selector.resolve(args.store.as_deref(), |key| secrets.get(key))?;
            if let Some(StateCommand::Backend(command)) = &args.state {
                selector.command(&choice, &secrets, command).await?;
                return Ok(0);
            }
            if let Some(StateCommand::Migrate { to }) = &args.state {
                return self
                    .migrate(selector, choice, to, stage, &secrets, args.yes, input, out)
                    .await;
            }
            selector.select(choice, &secrets).await?;
        }
        if args.command == "unlock" {
            let removed = self.engine.store().force_unlock(stage).await?;
            let _ = writeln!(
                out,
                "{}",
                match removed {
                    Some(holder) => format!("Unlocked {stage}, held by {holder}."),
                    None => format!("{stage} was not locked."),
                }
            );
            return Ok(0);
        }
        let mut keys = Keys::from_sources(&secrets, STATE_KEY, STATE_PASSPHRASE)?;
        keys.configured = configured_keys(&secrets, stage, self.keys);
        let keyring = match self.engine.store().keyring(stage).await? {
            Some(bytes) => Some(Keyring::parse(stage, &bytes)?),
            None => None,
        };
        let sealing = matches!(args.state, Some(StateCommand::Seal));
        if let (Some(keyring), Some(prompt)) = (&keyring, self.prompt)
            && keyring.has_passphrase()
            && !keys.passphrase
            && !opens(stage, keyring, &keys).await?
        {
            keys.push_passphrase(ask(prompt, &format!("Passphrase for {stage}: "))?);
        }
        if keys.is_empty() {
            match (&keyring, self.prompt) {
                (None, Some(prompt)) if sealing => {
                    keys.push_passphrase(new_passphrase(prompt, stage)?);
                }
                (None, None) if sealing => {
                    return Err(SealError::NoKey(format!(
                        "no key to seal {stage} with: set {STATE_KEY} (state keygen makes one) or \
                         {STATE_PASSPHRASE}, or run at a terminal to type a passphrase"
                    ))
                    .into());
                }
                _ => {}
            }
        }
        if args.command == "drift" {
            let drift = self.engine.drift(stage, &keys.refs()).await?;
            let _ = write!(out, "{}", drift.render(styles));
            return Ok(drift.exit_code());
        }
        let mut session = if sealing {
            self.engine.seal_with(stage, &keys.refs()).await?
        } else {
            self.engine.open_with(stage, &keys.refs()).await?
        };
        if session.sealing() == Sealing::SealedNow {
            let _ = writeln!(
                out,
                "Sealed the state of {stage} ({} rows); its keyring holds {}.{}",
                session.rows().await?.len(),
                holds(session.keyring()),
                only_services(session.keyring())
            );
        }
        // The lock is released however the command ends; a release that fails after a command
        // that worked is reported.
        let result =
            self.in_session(args, stage, &mut session, secrets, keys, input, out, styles).await;
        let closed = session.close().await;
        let code = result?;
        closed?;
        Ok(code)
    }

    #[allow(clippy::too_many_arguments)]
    async fn in_session(
        &self,
        args: &Args,
        stage: &StageAddress,
        session: &mut crate::engine::Session<'_, S>,
        secrets: Rc<Secrets>,
        keys: Keys,
        input: &mut dyn BufRead,
        out: &mut dyn Write,
        styles: Styles,
    ) -> Result<u8, Error> {
        if let Some(state) = &args.state {
            return self
                .state_command(state, args.yes, session, &secrets, keys, input, out, styles)
                .await;
        }
        if let Some(fqn) = args.target.as_deref().filter(|_| args.command == "unprotect") {
            let question = format!("Let plans delete or replace {fqn} in {stage}?");
            if !args.yes && !confirm(input, out, &question) {
                let _ = writeln!(out, "Cancelled; nothing changed.");
                return Ok(1);
            }
            let done = session.unprotect(fqn).await?;
            let _ = writeln!(
                out,
                "{}",
                if done {
                    format!("Unprotected {fqn} in {stage}. A deploy that protects it again will.")
                } else {
                    format!("{fqn} is not a protected resource of {stage}; nothing changed.")
                }
            );
            return Ok(if done { 0 } else { 1 });
        }
        if args.command == "nuke" {
            let nuke = session.plan_nuke(args.nuke).await?;
            if !args.yes || nuke.deletes() == 0 {
                let _ = write!(out, "{}", nuke.render(styles));
                return Ok(0);
            }
            let _ = write!(out, "{}", nuke.render_list(styles));
            let report = session.nuke(&nuke).await?;
            let _ = write!(out, "{}", report.render(styles));
            return Ok(if report.succeeded() { 0 } else { 1 });
        }
        let mut stack = session.stack().await.with_secrets(secrets);
        (self.program)(&mut stack);
        let plan: Plan = match args.command.as_str() {
            "plan" | "deploy" => {
                session.plan_with_options(&stack, &keys.refs(), args.options).await?
            }
            "destroy" => session.plan_destroy().await?,
            "outputs" => {
                let outputs = session.outputs_with(&stack, &keys.refs()).await?;
                print_outputs(out, &outputs, styles, args.reveal);
                return Ok(0);
            }
            other => {
                let _ = writeln!(out, "unknown command {other}\n\n{USAGE}");
                return Ok(2);
            }
        };
        let _ = write!(out, "{}", plan.render(styles));
        if args.command == "plan" || !plan.has_changes() {
            return Ok(0);
        }
        let verb = if plan.is_destroy() { "Destroy" } else { "Deploy" };
        let count = |action| plan.steps().iter().filter(|s| s.action == action).count();
        let question = match (count(Action::Delete), count(Action::Adopt)) {
            (0, 0) => format!("{verb} {stage}?"),
            (deletes, 0) => format!("{verb} {stage}? This deletes {deletes} resource(s)."),
            (0, adopts) => format!("{verb} {stage}? This takes over {adopts} resource(s)."),
            (deletes, adopts) => format!(
                "{verb} {stage}? This deletes {deletes} resource(s) and takes over {adopts}."
            ),
        };
        if !args.yes && !confirm(input, out, &question) {
            let _ = writeln!(out, "Cancelled; nothing changed.");
            return Ok(1);
        }
        let report = session.apply(&plan).await?;
        print_report(out, &report, styles);
        Ok(if report.succeeded() { 0 } else { 1 })
    }

    /// `state migrate --to STORE`: move the stage from the store `from` to `to`. Needs no key:
    /// sealed bytes open in any store.
    #[allow(clippy::too_many_arguments)]
    async fn migrate(
        &self,
        selector: &SelectedStore,
        from: StoreChoice,
        to: &str,
        stage: &StageAddress,
        secrets: &Secrets,
        yes: bool,
        input: &mut dyn BufRead,
        out: &mut dyn Write,
    ) -> Result<u8, Error> {
        let to = selector.resolve(Some(to), |key| secrets.get(key))?;
        let (from_name, to_name) = (from.describe(), to.describe());
        if from == to {
            return Err(Error::Migrate(format!("{stage} is already in {to_name}")));
        }
        if from_name == to_name {
            return Err(Error::Migrate(format!(
                "both stores are {to_name}; migration needs distinct store names, not two URLs"
            )));
        }
        let question = format!(
            "Move the state of {stage} from {from_name} to {to_name}? Runs against {from_name} \
             are refused afterwards."
        );
        if !yes && !confirm(input, out, &question) {
            let _ = writeln!(out, "Cancelled; nothing changed.");
            return Ok(1);
        }
        selector.select(from, secrets).await?;
        let target = selector.open(&to, secrets).await?;
        let moved = crate::migrate::migrate(selector, &from_name, &target, &to_name, stage).await?;
        let mut parts = vec![match moved.rows {
            1 => "1 row".to_owned(),
            n => format!("{n} rows"),
        }];
        if moved.keyring {
            parts.push("the keyring".to_owned());
        }
        if moved.outputs {
            parts.push("the outputs record".to_owned());
        }
        let moved_what = match parts.split_last() {
            Some((last, rest)) if !rest.is_empty() => format!("{} and {last}", rest.join(", ")),
            _ => parts.concat(),
        };
        let hint = moved_hint(&to_name);
        let hint = hint.strip_prefix("set").unwrap_or(&hint);
        let _ = writeln!(
            out,
            "Moved {stage} from {from_name} to {to_name}: {moved_what}. Set{hint} for its runs."
        );
        Ok(0)
    }

    /// The keys `state rekey` and `state rekey --add` (`adding`) wrap the data key under: those
    /// the `GESTA_NEW_STATE_` variables hold, and those the program configures, taken out of
    /// `opening`. Adding a named key adds only that one, so it asks no service: whoever can open
    /// the stage can add a key, with or without the cloud.
    fn new_keys(
        &self,
        secrets: &Secrets,
        stage: &StageAddress,
        opening: &mut Keys,
        adding: bool,
    ) -> Result<Keys, Error> {
        let mut keys = Keys::from_sources(secrets, NEW_STATE_KEY, NEW_STATE_PASSPHRASE)?;
        if !adding || keys.is_empty() {
            keys.take_configured(opening);
        }
        if keys.is_empty() {
            let Some(prompt) = self.prompt else {
                return Err(SealError::NoKey(format!(
                    "no new key: set {NEW_STATE_KEY} or {NEW_STATE_PASSPHRASE}, or run at a \
                     terminal to type a passphrase"
                ))
                .into());
            };
            keys.push_passphrase(new_passphrase(prompt, stage)?);
        }
        Ok(keys)
    }

    #[allow(clippy::too_many_arguments)]
    async fn state_command(
        &self,
        command: &StateCommand,
        yes: bool,
        session: &mut crate::engine::Session<'_, S>,
        secrets: &Secrets,
        mut keys: Keys,
        input: &mut dyn BufRead,
        out: &mut dyn Write,
        styles: Styles,
    ) -> Result<u8, Error> {
        let stage = session.address().clone();
        match command {
            // Handled before a session is opened.
            StateCommand::Keygen { .. }
            | StateCommand::Migrate { .. }
            | StateCommand::Backend(_) => Ok(2),
            StateCommand::Seal => {
                if session.sealing() == Sealing::Sealed {
                    let _ = writeln!(
                        out,
                        "The state of {stage} is already sealed; its keyring holds {}.{}",
                        holds(session.keyring()),
                        only_services(session.keyring())
                    );
                }
                Ok(0)
            }
            StateCommand::Forget(fqn) => {
                let question = format!(
                    "Forget {fqn} in {stage}? Its resources stay in the cloud, out of gesta's \
                     reach."
                );
                if !yes && !confirm(input, out, &question) {
                    let _ = writeln!(out, "Cancelled; nothing changed.");
                    return Ok(1);
                }
                let (code, text) = match session.forget(fqn).await? {
                    Forgot::Forgotten => (
                        0,
                        format!("Forgot {fqn} in {stage}. Its resources are still in the cloud."),
                    ),
                    Forgot::Missing => {
                        (1, format!("{fqn} is not a resource of {stage}; nothing changed."))
                    }
                    Forgot::Protected => (
                        1,
                        format!(
                            "{fqn} is protected; unprotect it before forgetting it. Nothing changed."
                        ),
                    ),
                };
                let _ = writeln!(out, "{text}");
                Ok(code)
            }
            StateCommand::Show(id) => {
                let mut rows = session.rows().await?;
                rows.iter_mut().for_each(crate::generated::redact_row);
                let shown = match id {
                    None => serde_json::Value::Object(
                        rows.iter()
                            .map(|r| (r.fqn.clone(), serde_json::to_value(r).unwrap_or_default()))
                            .collect(),
                    ),
                    Some(id) => match rows.iter().find(|r| &r.fqn == id) {
                        Some(row) => serde_json::to_value(row).unwrap_or_default(),
                        None => {
                            let error = styles.paint(Role::Error, "error:");
                            let _ = writeln!(out, "{error} {stage} has no row {id}");
                            return Ok(1);
                        }
                    },
                };
                let text = serde_json::to_string_pretty(&shown).unwrap_or_default();
                let _ = writeln!(out, "{}", secret::redact(&text));
                Ok(0)
            }
            StateCommand::Rekey(Rekey::Remove(id)) => {
                let question = format!("Remove {id} from the keyring of {stage}?");
                if !yes && !confirm(input, out, &question) {
                    let _ = writeln!(out, "Cancelled; nothing changed.");
                    return Ok(1);
                }
                session.remove_key(id).await?;
                print_keyring(session, out);
                Ok(0)
            }
            StateCommand::Rekey(Rekey::Add) => {
                let new = self.new_keys(secrets, &stage, &mut keys, true)?;
                session.add_keys(&new.refs()).await?;
                print_keyring(session, out);
                Ok(0)
            }
            StateCommand::Rekey(Rekey::Replace) => {
                let new = self.new_keys(secrets, &stage, &mut keys, false)?;
                let question = format!(
                    "Replace every key that opens {stage} with {}?",
                    new.labels.join(" and ")
                );
                if !yes && !confirm(input, out, &question) {
                    let _ = writeln!(out, "Cancelled; nothing changed.");
                    return Ok(1);
                }
                session.rekey(&new.refs()).await?;
                print_keyring(session, out);
                Ok(0)
            }
            StateCommand::History { fqn, limit } => {
                print_history(session, fqn.as_deref(), *limit, out, styles).await
            }
            StateCommand::Restore { to } => {
                let restore = session.plan_restore(*to).await?;
                if restore.is_empty() {
                    let _ =
                        writeln!(out, "{stage} is already as it was at seq {to}; nothing changed.");
                    return Ok(0);
                }
                let n = restore.changes.len();
                let also = if restore.outputs.is_some() { " and the outputs record" } else { "" };
                let _ = writeln!(out, "Restoring {stage} to seq {to} changes {n} row(s){also}:");
                for change in &restore.changes {
                    let _ = writeln!(
                        out,
                        "  {}: {} -> {}",
                        change.fqn,
                        row_at(change.now.as_ref()),
                        row_at(change.then.as_ref())
                    );
                }
                if let Some(change) = &restore.outputs {
                    let written = |at: Option<u64>| {
                        at.map_or_else(|| "none".to_owned(), |ms| format!("written {}", utc(ms)))
                    };
                    let (now, then) = (written(change.now), written(change.then));
                    let _ = writeln!(out, "  the outputs record: {now} -> {then}");
                }
                if !yes && !confirm(input, out, &format!("Restore {stage} to seq {to}?")) {
                    let _ = writeln!(out, "Cancelled; nothing changed.");
                    return Ok(1);
                }
                session.restore(&restore).await?;
                let _ = writeln!(
                    out,
                    "Restored {stage} to seq {to}: {n} row(s){also}. To undo, restore to seq \
                     {}. Plan next: it shows what the restored state means for the cloud.",
                    restore.undo
                );
                Ok(0)
            }
            StateCommand::Rekey(Rekey::Rotate) => {
                // The new data key is wrapped like the old one: a passphrase wrapping needs it.
                let wants = session.keyring().is_some_and(Keyring::has_passphrase);
                if let Some(prompt) = self.prompt.filter(|_| wants && !keys.passphrase) {
                    keys.push_passphrase(ask(prompt, &format!("Passphrase for {stage}: "))?);
                }
                let old = session.keyring().map(|k| k.active.clone()).unwrap_or_default();
                session.rotate_data_key(&keys.refs()).await?;
                let new = session.keyring().map(|k| k.active.clone()).unwrap_or_default();
                let _ = writeln!(
                    out,
                    "Sealed the {} rows of {stage} under a new data key, {new}, and dropped {old}.",
                    session.rows().await?.len()
                );
                Ok(0)
            }
        }
    }
}

/// `state history`: up to `limit` entries (of `fqn` only, if given), newest first.
async fn print_history<S: StateStore>(
    session: &crate::engine::Session<'_, S>,
    fqn: Option<&str>,
    limit: usize,
    out: &mut dyn Write,
    styles: Styles,
) -> Result<u8, Error> {
    let stage = session.address();
    let (mut shown, mut before) = (0usize, None);
    let _ = writeln!(out, "The version log of {stage}, newest first:");
    while shown < limit {
        let Some(page) = session.history(before, crate::history::PAGE).await? else {
            return Err(StoreError::NoHistory { stage: stage.to_string() }.into());
        };
        let wanted =
            page.entries.iter().filter(|e| fqn.is_none_or(|f| e.fqn.as_deref() == Some(f)));
        for entry in wanted.take(limit - shown) {
            shown += 1;
            let name = entry.fqn.as_deref().unwrap_or("-");
            let what = match entry.op {
                Op::Put => session.open_entry(entry).map_or_else(
                    || "(does not open)".to_owned(),
                    |row| row_at(Some(&crate::history::RowAt::of(&row))),
                ),
                Op::Outputs => "the outputs record".to_owned(),
                Op::Keyring => entry
                    .bytes
                    .as_deref()
                    .and_then(|b| serde_json::from_slice::<KeyringSummary>(b).ok())
                    .map(|k| format!("{} under {}", k.active, k.wrappers.join(", ")))
                    .unwrap_or_default(),
                _ => String::new(),
            };
            let seq = styles.paint(Role::Dim, format!("{:>6}", entry.seq));
            let _ = writeln!(
                out,
                "{seq}  {}  {:<8} {name}  {what}  by {}",
                utc(entry.at_ms),
                entry.op.as_str(),
                entry.holder
            );
        }
        match page.next {
            Some(next) => before = Some(next),
            None => break,
        }
    }
    if shown == 0 {
        let _ = writeln!(out, "  (no entries)");
    }
    Ok(0)
}

/// A row's status and instance id, or `(none)`.
fn row_at(row: Option<&crate::history::RowAt>) -> String {
    match row {
        Some(row) => format!("{} {}", status_name(row.status), row.instance_id),
        None => "(none)".to_owned(),
    }
}

fn status_name(status: crate::state::Status) -> String {
    serde_json::to_value(status)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default()
}

/// `ms` since the Unix epoch as `YYYY-MM-DD HH:MM:SS UTC`.
pub(crate) fn utc(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil_from_days, for days since 1970-01-01.
    let z = i64::try_from(days).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02} UTC",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}
