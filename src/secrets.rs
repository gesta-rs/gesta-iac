//! Secret sources: where [`Stack::secret`](crate::Stack::secret) finds values.
//!
//! A run asks its sources in order, and the first that holds a key wins. [`Env`] comes first
//! unless the runner leaves it out; a [`DotEnv`] file, a [`Command`] (a password manager's CLI,
//! say) or a remote store follow. Values never appear in logs, plans or errors.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

pub use futures_util::future::LocalBoxFuture;

use crate::StageAddress;
pub use crate::secret::redact;
use crate::secret::{self, Secret, SecretError};

/// Builds the secret sources a stage's run asks after the environment, in order.
pub type SourcesFn = dyn Fn(&StageAddress) -> Vec<Box<dyn SecretSource>>;

/// Looks a name up, as `std::env::var` does.
pub(crate) type Lookup = dyn Fn(&str) -> Option<String>;

/// Somewhere secret values come from.
pub trait SecretSource {
    /// What it is, for errors and logs: `env`, `dotenv .env`, `command op read …`.
    fn describe(&self) -> String;

    /// Load what can be loaded up front, before any [`get`](Self::get). `earlier` looks a key up
    /// in the sources before this one, so a source can find its own credentials there.
    fn prepare<'a>(
        &'a mut self,
        earlier: &'a dyn Fn(&str) -> Option<String>,
    ) -> LocalBoxFuture<'a, Result<(), SecretError>> {
        let _ = earlier;
        Box::pin(std::future::ready(Ok(())))
    }

    /// The value of `key`, or `None` when this source does not hold it.
    fn get(&self, key: &str) -> Result<Option<String>, SecretError>;
}

impl<T: SecretSource + 'static> From<T> for Box<dyn SecretSource> {
    fn from(source: T) -> Self {
        Box::new(source)
    }
}

/// A run's prepared sources, asked in order.
pub struct Secrets {
    sources: Vec<Box<dyn SecretSource>>,
}

impl Secrets {
    /// Prepare `sources` in order, each able to read the ones before it.
    pub async fn prepare(mut sources: Vec<Box<dyn SecretSource>>) -> Result<Self, SecretError> {
        for i in 0..sources.len() {
            let (before, rest) = sources.split_at_mut(i);
            let earlier = |key: &str| first(before, key).ok().flatten();
            if let Some(source) = rest.first_mut() {
                source.prepare(&earlier).await?;
            }
        }
        Ok(Self { sources })
    }

    /// A stage's sources, prepared: `env` first when given, then what `sources` builds for it.
    pub async fn for_stage(
        stage: &StageAddress,
        env: Option<Env>,
        sources: Option<&SourcesFn>,
    ) -> Result<Self, SecretError> {
        let mut all: Vec<Box<dyn SecretSource>> = env.into_iter().map(Into::into).collect();
        all.extend(sources.map(|build| build(stage)).unwrap_or_default());
        Self::prepare(all).await
    }

    /// Only the process environment.
    pub fn env() -> Self {
        Self { sources: vec![Box::new(Env::process())] }
    }

    /// The value of `key` from the first source that holds it. An empty value counts as absent.
    pub fn get(&self, key: &str) -> Result<Option<String>, SecretError> {
        first(&self.sources, key)
    }

    /// The secret `key` holds, registered so that providers can [`reveal`](Secret::reveal) it.
    pub fn secret(&self, key: &str) -> Result<Secret, SecretError> {
        match self.get(key)? {
            Some(value) => Ok(Secret::new(key, value)),
            None => Err(SecretError::NotFound {
                key: key.to_owned(),
                tried: self.sources.iter().map(|s| s.describe()).collect(),
            }),
        }
    }
}

fn first(sources: &[Box<dyn SecretSource>], key: &str) -> Result<Option<String>, SecretError> {
    for source in sources {
        if let Some(value) = source.get(key)?.filter(|v| !v.is_empty()) {
            secret::remember(&value);
            return Ok(Some(value));
        }
    }
    Ok(None)
}

impl fmt::Debug for Secrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.sources.iter().map(|s| s.describe())).finish()
    }
}

/// The secrets in a JSON object, for a source whose store keeps several values in one: a string as
/// it is, a number or a boolean as its JSON text. An object, a list or `null` is left out.
pub fn json_values(object: serde_json::Map<String, serde_json::Value>) -> BTreeMap<String, String> {
    use serde_json::Value;
    let text = |value| match value {
        Value::String(text) => Some(text),
        Value::Number(_) | Value::Bool(_) => Some(value.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    };
    object.into_iter().filter_map(|(key, value)| Some((key, text(value)?))).collect()
}

/// Hide `value` from what this run prints ([`redact`]). For a credential a source or a key service
/// obtained itself: every value read through the run's sources is hidden already.
pub fn hide(value: &str) {
    secret::remember(value);
}

/// Read a setting that is not a secret (a region, an address, a role's name) through `secrets`.
///
/// Every value a run reads from its sources is hidden from what it prints ([`redact`]), because
/// any of them may be a credential. A setting is not one, and hiding `bank` or `eu-west-1`
/// wherever it appears would only make output unreadable. An address with a user or a password in
/// it (`https://user:password@host`) stays hidden.
pub fn setting(secrets: &dyn Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    let value = secrets(key)?;
    let names_a_user = value.split_once('@').is_some_and(|(before, _)| before.contains(':'));
    if !names_a_user {
        secret::show(&value);
    }
    Some(value)
}

/// Environment variables, read when asked for. An empty value counts as absent.
pub struct Env {
    read: Box<Lookup>,
}

impl Env {
    /// The process's environment.
    pub fn process() -> Self {
        Self::from_fn(|key| std::env::var(key).ok())
    }

    /// An environment read through `read` (for tests, or a CLI given its environment).
    pub fn from_fn(read: impl Fn(&str) -> Option<String> + 'static) -> Self {
        Self { read: Box::new(read) }
    }
}

impl SecretSource for Env {
    fn describe(&self) -> String {
        "env".into()
    }

    fn get(&self, key: &str) -> Result<Option<String>, SecretError> {
        Ok((self.read)(key).filter(|v| !v.is_empty()))
    }
}

/// A dotenv file, read when the run starts. It never changes the process environment.
///
/// Lines are `KEY=value`, with an optional `export ` prefix; `#` starts a comment line. Double
/// quotes take the escapes `\n`, `\t`, `\"` and `\\`; single quotes are literal; an unquoted value
/// is trimmed, and ` #` starts a comment. Later lines win.
pub struct DotEnv {
    path: PathBuf,
    optional: bool,
    vars: BTreeMap<String, String>,
}

impl DotEnv {
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into(), optional: false, vars: BTreeMap::new() }
    }

    /// A missing file holds nothing, rather than being an error.
    pub fn optional(mut self) -> Self {
        self.optional = true;
        self
    }

    fn fail(&self, message: String) -> SecretError {
        SecretError::Failed { origin: self.describe(), message }
    }
}

impl SecretSource for DotEnv {
    fn describe(&self) -> String {
        format!("dotenv {}", self.path.display())
    }

    fn prepare<'a>(
        &'a mut self,
        _earlier: &'a dyn Fn(&str) -> Option<String>,
    ) -> LocalBoxFuture<'a, Result<(), SecretError>> {
        let result = match std::fs::read_to_string(&self.path) {
            Ok(text) => parse_dotenv(&text).map(|vars| self.vars = vars).map_err(|e| self.fail(e)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && self.optional => Ok(()),
            Err(e) => Err(self.fail(format!("cannot read it: {e}"))),
        };
        Box::pin(std::future::ready(result))
    }

    fn get(&self, key: &str) -> Result<Option<String>, SecretError> {
        Ok(self.vars.get(key).cloned())
    }
}

/// Parse dotenv text. An error names the line, never its content (which may be a secret).
pub(crate) fn parse_dotenv(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut vars = BTreeMap::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let (key, value) = parse_line(line).map_err(|e| format!("line {}: {e}", n + 1))?;
        vars.insert(key.to_owned(), value);
    }
    Ok(vars)
}

fn parse_line(line: &str) -> Result<(&str, String), &'static str> {
    let (key, raw) = line.split_once('=').ok_or("expected KEY=value")?;
    let key = key.trim_end();
    let valid = key.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        return Err("a key is letters, digits and underscores, not starting with a digit");
    }
    let raw = raw.trim_start();
    let (value, rest) = if let Some(quoted) = raw.strip_prefix('"') {
        double_quoted(quoted)?
    } else if let Some(quoted) = raw.strip_prefix('\'') {
        let end = quoted.find('\'').ok_or("a single quote is not closed")?;
        (quoted[..end].to_owned(), &quoted[end + 1..])
    } else {
        let end = raw
            .char_indices()
            .find(|&(i, c)| c == '#' && raw[..i].ends_with(char::is_whitespace))
            .map_or(raw.len(), |(i, _)| i);
        return Ok((key, raw[..end].trim_end().to_owned()));
    };
    let rest = rest.trim_start();
    if !rest.is_empty() && !rest.starts_with('#') {
        return Err("only a comment may follow a quoted value");
    }
    Ok((key, value))
}

/// The value of a double-quoted string whose opening quote is gone, and what follows it.
fn double_quoted(text: &str) -> Result<(String, &str), &'static str> {
    let mut value = String::new();
    let mut chars = text.char_indices();
    while let Some((i, c)) = chars.next() {
        match c {
            '"' => return Ok((value, &text[i + 1..])),
            '\\' => value.push(match chars.next().map(|(_, c)| c) {
                Some('n') => '\n',
                Some('t') => '\t',
                Some('"') => '"',
                Some('\\') => '\\',
                _ => return Err("an unknown escape (only \\n, \\t, \\\" and \\\\ are known)"),
            }),
            c => value.push(c),
        }
    }
    Err("a double quote is not closed")
}

/// A command that prints a secret, run once per key: `op read op://infra/bank/{key}`,
/// `vault kv get -field={key} secret/bank`, and so on.
///
/// `{key}` in any argument is replaced by the key. Standard output, less one trailing newline,
/// is the value. A non-zero exit is an error that shows the command's standard error with every
/// secret value seen so far replaced by `[redacted]`.
///
/// Every run asks its sources for `GESTA_STATE_KEY` and `GESTA_STATE_PASSPHRASE` (see
/// [`crate::seal`]). A command that fails for a name it does not hold should be limited to the
/// names it does, with [`Command::keys`].
pub struct Command {
    program: String,
    args: Vec<String>,
    timeout: Duration,
    keys: Option<Vec<String>>,
    cache: RefCell<BTreeMap<String, String>>,
}

/// Standard error shown from a failed command, at most.
const MAX_STDERR: usize = 4096;

impl Command {
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            timeout: Duration::from_secs(30),
            keys: None,
            cache: RefCell::default(),
        }
    }

    /// Ask this command only for `keys`: for any other key it holds nothing, and is not run.
    pub fn keys(mut self, keys: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.keys = Some(keys.into_iter().map(Into::into).collect());
        self
    }

    /// How long one run may take before it is killed. Default: 30 s.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn fail(&self, message: String) -> SecretError {
        SecretError::Failed { origin: self.describe(), message }
    }

    fn run(&self, key: &str) -> Result<String, SecretError> {
        let mut child = std::process::Command::new(&self.program)
            .args(self.args.iter().map(|a| a.replace("{key}", key)))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| self.fail(format!("cannot run it: {e}")))?;
        // Read both pipes on threads, so a chatty command cannot block on a full pipe.
        let stdout = read_on_thread(child.stdout.take());
        let stderr = read_on_thread(child.stderr.take());
        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    // The readers are left behind: a grandchild may still hold the pipes open.
                    return Err(
                        self.fail(format!("timed out after {:?} looking up {key}", self.timeout))
                    );
                }
                Err(e) => return Err(self.fail(format!("cannot wait for it: {e}"))),
            }
        };
        let stdout = stdout.join().unwrap_or_default();
        if !status.success() {
            let stderr = stderr.join().unwrap_or_default();
            let stderr = secret::redact(String::from_utf8_lossy(&stderr).trim());
            let stderr: String = stderr.chars().take(MAX_STDERR).collect();
            return Err(self.fail(format!("looking up {key}, it exited with {status}: {stderr}")));
        }
        let mut value = String::from_utf8(stdout)
            .map_err(|_| self.fail(format!("its output for {key} is not UTF-8")))?;
        if value.ends_with('\n') {
            value.pop();
            if value.ends_with('\r') {
                value.pop();
            }
        }
        secret::remember(&value);
        Ok(value)
    }
}

fn read_on_thread(pipe: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = pipe {
            let _ = pipe.read_to_end(&mut bytes);
        }
        bytes
    })
}

impl SecretSource for Command {
    /// The command line, with any secret value in it redacted.
    fn describe(&self) -> String {
        let line: Vec<&str> =
            std::iter::once(&self.program).chain(&self.args).map(String::as_str).collect();
        let only = match &self.keys {
            Some(keys) => format!(" (for {})", keys.join(", ")),
            None => String::new(),
        };
        secret::redact(&format!("command {}{only}", line.join(" ")))
    }

    fn get(&self, key: &str) -> Result<Option<String>, SecretError> {
        if self.keys.as_ref().is_some_and(|keys| !keys.iter().any(|k| k == key)) {
            return Ok(None);
        }
        if let Some(value) = self.cache.borrow().get(key) {
            return Ok(Some(value.clone()));
        }
        let value = self.run(key)?;
        self.cache.borrow_mut().insert(key.to_owned(), value.clone());
        Ok(Some(value))
    }
}

/// Append `KEY=value` to the dotenv file `path`, made `0600` if it is new. A file that does not
/// parse, or already sets `key`, is refused, and nothing is written. Errors never hold the value.
pub fn append_to_dotenv(path: &Path, key: &str, value: &str) -> Result<(), String> {
    let shown = path.display();
    let failed = |e: std::io::Error| format!("{shown}: {e}; nothing written");
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(failed(e)),
    };
    let vars = parse_dotenv(&existing).map_err(|e| format!("{shown}: {e}; nothing written"))?;
    if vars.contains_key(key) {
        return Err(format!("{shown} already sets {key}; nothing written"));
    }
    let mut options = std::fs::OpenOptions::new();
    options.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(failed)?;
    let separator = if existing.is_empty() || existing.ends_with('\n') { "" } else { "\n" };
    let line = format!("{separator}{key}={value}\n");
    std::io::Write::write_all(&mut file, line.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(failed)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use pollster::block_on;

    use super::*;
    use crate::secret::Secret;

    fn parsed(text: &str) -> BTreeMap<String, String> {
        parse_dotenv(text).unwrap()
    }

    /// A fresh directory for one test's files.
    fn scratch(test: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("gesta-secrets-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn dotenv_reads_plain_exported_and_commented_lines() {
        let vars =
            parsed("# a comment\n\nA=1\nexport B=two\n  C = three  \nD=four # note\nE=fi#ve\nF=\n");
        assert_eq!(vars["A"], "1");
        assert_eq!(vars["B"], "two");
        assert_eq!(vars["C"], "three");
        assert_eq!(vars["D"], "four");
        assert_eq!(vars["E"], "fi#ve");
        assert_eq!(vars["F"], "");
        assert_eq!(vars.len(), 6);
    }

    #[test]
    fn dotenv_double_quotes_take_escapes_and_single_quotes_are_literal() {
        let vars = parsed(
            "A=\"x\\ny\\t\\\"q\\\" \\\\\"\nB='raw \\n # kept'\nC=\"has # inside\" # comment\n",
        );
        assert_eq!(vars["A"], "x\ny\t\"q\" \\");
        assert_eq!(vars["B"], "raw \\n # kept");
        assert_eq!(vars["C"], "has # inside");
    }

    #[test]
    fn dotenv_later_lines_win() {
        assert_eq!(parsed("A=1\nA=2\n")["A"], "2");
    }

    #[test]
    fn dotenv_errors_name_the_line_never_the_value() {
        for (text, line) in [
            ("A=1\nB=\"hunter2-secret\n", 2),
            ("A=1\nnot a line\n", 2),
            ("=hunter2-secret\n", 1),
            ("A='hunter2-secret\n", 1),
            ("A=\"x\" trailing-hunter2-secret\n", 1),
            ("A=\"bad \\q hunter2-secret\"\n", 1),
        ] {
            let error = parse_dotenv(text).unwrap_err();
            assert!(error.starts_with(&format!("line {line}:")), "{text:?}: {error}");
            assert!(!error.contains("hunter2"), "{text:?}: {error}");
        }
    }

    #[test]
    fn a_missing_dotenv_file_is_an_error_unless_optional() {
        let missing = scratch("missing").join("nope.env");
        let mut required = DotEnv::file(&missing);
        let error = block_on(required.prepare(&|_| None)).unwrap_err().to_string();
        assert!(error.contains("nope.env"), "{error}");

        let mut optional = DotEnv::file(&missing).optional();
        block_on(optional.prepare(&|_| None)).unwrap();
        assert_eq!(optional.get("A").unwrap(), None);
    }

    #[test]
    fn a_dotenv_file_is_read_when_prepared() {
        let path = scratch("read").join(".env");
        std::fs::write(&path, "TOKEN=abc\n").unwrap();
        let mut source = DotEnv::file(&path);
        block_on(source.prepare(&|_| None)).unwrap();
        assert_eq!(source.get("TOKEN").unwrap().as_deref(), Some("abc"));
        assert_eq!(source.get("OTHER").unwrap(), None);
        assert!(source.describe().contains(".env"), "{}", source.describe());
    }

    /// A source holding fixed values.
    struct Fixed(&'static str, Vec<(&'static str, &'static str)>);

    impl SecretSource for Fixed {
        fn describe(&self) -> String {
            self.0.to_owned()
        }

        fn get(&self, key: &str) -> Result<Option<String>, SecretError> {
            Ok(self.1.iter().find(|(k, _)| *k == key).map(|(_, v)| (*v).to_owned()))
        }
    }

    fn secrets(sources: Vec<Box<dyn SecretSource>>) -> Secrets {
        block_on(Secrets::prepare(sources)).unwrap()
    }

    #[test]
    fn the_first_source_holding_a_key_wins_and_empty_values_count_as_absent() {
        let secrets = secrets(vec![
            Box::new(Fixed("a", vec![("K", "")])),
            Box::new(Fixed("b", vec![("K", "from-b")])),
            Box::new(Fixed("c", vec![("K", "from-c")])),
        ]);
        assert_eq!(secrets.get("K").unwrap().as_deref(), Some("from-b"));
    }

    #[test]
    fn a_missing_key_names_every_source_tried() {
        let secrets = secrets(vec![Box::new(Fixed("a", vec![])), Box::new(Fixed("b", vec![]))]);
        let error = secrets.secret("NOPE").unwrap_err();
        assert_eq!(
            error,
            SecretError::NotFound { key: "NOPE".into(), tried: vec!["a".into(), "b".into()] }
        );
        let text = error.to_string();
        assert!(text.contains("NOPE") && text.contains("a, b"), "{text}");
        let none = self::secrets(vec![]).secret("NOPE").unwrap_err().to_string();
        assert_eq!(none, "no secret source holds NOPE (there are no sources)");
    }

    #[test]
    fn secrets_register_their_values_for_providers() {
        let secrets =
            secrets(vec![Box::new(Fixed("a", vec![("REGISTERED", "value-for-providers")]))]);
        let secret = secrets.secret("REGISTERED").unwrap();
        assert_eq!(secret.name(), "REGISTERED");
        assert_eq!(secret.reveal().unwrap(), "value-for-providers");
    }

    /// A source that reads a credential from the sources before it, and reports it as `SEEN`.
    struct NeedsToken(Option<String>);

    impl SecretSource for NeedsToken {
        fn describe(&self) -> String {
            "needs-token".into()
        }

        fn prepare<'a>(
            &'a mut self,
            earlier: &'a dyn Fn(&str) -> Option<String>,
        ) -> LocalBoxFuture<'a, Result<(), SecretError>> {
            self.0 = earlier("TOKEN");
            Box::pin(std::future::ready(Ok(())))
        }

        fn get(&self, key: &str) -> Result<Option<String>, SecretError> {
            Ok(self.0.clone().filter(|_| key == "SEEN"))
        }
    }

    #[test]
    fn a_source_prepares_with_the_keys_of_the_sources_before_it() {
        let secrets = secrets(vec![
            Box::new(Fixed("first", vec![("TOKEN", "t-1")])),
            Box::new(NeedsToken(None)),
            Box::new(Fixed("later", vec![("TOKEN", "t-2")])),
        ]);
        assert_eq!(secrets.get("SEEN").unwrap().as_deref(), Some("t-1"));
    }

    #[test]
    fn the_env_source_reads_its_function_and_empty_values_are_absent() {
        let env = Env::from_fn(|key| match key {
            "SET" => Some("value".into()),
            "EMPTY" => Some(String::new()),
            _ => None,
        });
        assert_eq!(env.describe(), "env");
        let secrets = secrets(vec![Box::new(env)]);
        assert_eq!(secrets.get("SET").unwrap().as_deref(), Some("value"));
        assert_eq!(secrets.get("EMPTY").unwrap(), None);
    }

    /// A command running `script` with the key as `$1`.
    #[cfg(unix)]
    fn sh(script: &str) -> Command {
        Command::new("sh", ["-c", script, "sh", "{key}"])
    }

    #[cfg(unix)]
    #[test]
    fn a_command_prints_the_value_and_runs_once_per_key() {
        let counter = scratch("counter").join("runs");
        let source =
            sh(&format!("echo run >> '{}'; printf 'value-of-%s\\n' \"$1\"", counter.display()));
        assert_eq!(source.get("A").unwrap().as_deref(), Some("value-of-A"));
        assert_eq!(source.get("A").unwrap().as_deref(), Some("value-of-A"));
        assert_eq!(source.get("B").unwrap().as_deref(), Some("value-of-B"));
        assert_eq!(std::fs::read_to_string(&counter).unwrap().lines().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_command_limited_to_some_keys_is_not_run_for_others() {
        let counter = scratch("limited").join("runs");
        let source = sh(&format!("echo run >> '{}'; exit 1", counter.display())).keys(["A"]);
        assert_eq!(source.get("GESTA_STATE_KEY").unwrap(), None);
        assert!(!counter.exists());
        assert!(source.get("A").is_err());
        assert_eq!(std::fs::read_to_string(&counter).unwrap().lines().count(), 1);
        assert!(source.describe().ends_with(" (for A)"), "{}", source.describe());
    }

    #[cfg(unix)]
    #[test]
    fn a_command_fills_every_placeholder() {
        let source = Command::new("echo", ["{key}-{key}"]);
        assert_eq!(source.get("K").unwrap().as_deref(), Some("K-K"));
        assert!(source.describe().contains("echo"), "{}", source.describe());
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_command_names_itself_and_redacts_known_values() {
        let _known = Secret::new("KNOWN", "hunter2-known-value");
        let source = sh("echo \"cannot read $1 (hunter2-known-value)\" >&2; exit 3");
        let error = source.get("A").unwrap_err().to_string();
        assert!(error.contains("sh") && error.contains('3'), "{error}");
        assert!(error.contains("cannot read A ([redacted])"), "{error}");
        assert!(!error.contains("hunter2"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn a_slow_command_times_out() {
        let source = sh("sleep 5").timeout(Duration::from_millis(200));
        let started = Instant::now();
        let error = source.get("A").unwrap_err().to_string();
        assert!(error.contains("timed out"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    }
}
