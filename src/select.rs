//! Choosing where a run keeps its state: `local` files or a registered [`StoreBackend`].
//!
//! A run takes `--state`, else `GESTA_STATE` from the environment or any secret source, else
//! the program's default ([`Runner::state`](crate::Runner::state)), else `local`. The choice is
//! made once the secret sources are read, since `GESTA_STATE` and a remote store's token may
//! come from them; [`SelectedStore`] is the store an engine is built over before then.

use std::cell::OnceCell;
use std::collections::BTreeMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;

use crate::StageAddress;
use crate::engine::Error;
use crate::secret::SecretError;
use crate::secrets::Secrets;
use crate::state::{History, LocalFileStore, Lock, StateStore, StoreError};

/// The variable, in the environment or any secret source, that names a run's store.
pub const STATE_CHOICE: &str = "GESTA_STATE";

/// A boxed future, as [`DynStore`] and [`StoreOpener`] return.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Where a run keeps its state, as `--state` or `GESTA_STATE` names it.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreChoice {
    /// `local`: files under the working directory's `.gesta/state`.
    Local,
    /// A service URL: `https`, or plain `http` to this machine.
    Url(String),
    /// A backend's scheme, optionally followed by `:NAME`.
    Named { scheme: String, name: Option<String> },
}

impl std::fmt::Debug for StoreChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Names have not necessarily passed the backend's validation yet.
        f.write_str(match self {
            Self::Local => "Local",
            Self::Url(_) => "Url(..)",
            Self::Named { .. } => "Named { .. }",
        })
    }
}

fn valid_scheme(scheme: &str) -> bool {
    scheme.starts_with(|c: char| c.is_ascii_lowercase())
        && scheme.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !matches!(scheme, "local" | "http" | "https" | "url")
}

impl FromStr for StoreChoice {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        if text == "local" {
            return Ok(Self::Local);
        }
        if text.contains("://") {
            validate_url(text)?;
            return Ok(Self::Url(text.to_owned()));
        }
        let (scheme, name) = match text.split_once(':') {
            Some((scheme, name)) => (scheme, Some(name.to_owned())),
            None => (text, None),
        };
        if !valid_scheme(scheme) {
            return Err(
                "GESTA_STATE needs local, a registered scheme[:NAME] or a service URL".into()
            );
        }
        Ok(Self::named(scheme, name))
    }
}

fn validate_url(text: &str) -> Result<(), String> {
    if let Some(rest) = text.strip_prefix("https://") {
        return host(rest).map(|_| ()).ok_or_else(|| "invalid https state store host".into());
    }
    if let Some(rest) = text.strip_prefix("http://") {
        return match host(rest) {
            Some("localhost" | "127.0.0.1" | "[::1]") => Ok(()),
            _ => Err("plain http only reaches this machine (localhost)".into()),
        };
    }
    Err("a state store URL needs https or local http".into())
}

/// The host of a URL's remainder after `scheme://`, without its port.
fn host(rest: &str) -> Option<&str> {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return None;
    }
    let host = match authority.strip_prefix('[') {
        Some(v6) => authority.get(..v6.find(']')? + 2)?,
        None => authority.split(':').next().unwrap_or_default(),
    };
    (!host.is_empty()).then_some(host)
}

impl StoreChoice {
    /// A named default. The registered backend validates the name if this choice wins.
    pub fn named(scheme: impl Into<String>, name: Option<String>) -> Self {
        Self::Named { scheme: scheme.into(), name }
    }

    /// A service URL subject to the same restrictions as `--state`.
    pub fn url(url: impl Into<String>) -> Result<Self, String> {
        let url = url.into();
        validate_url(&url)?;
        Ok(Self::Url(url))
    }

    /// Name a validated choice for diagnostics and moved markers. Call this only after
    /// [`SelectedStore::resolve`] or [`StoreBackend::validate`]. URLs are never printed.
    pub fn describe(&self) -> String {
        match self {
            Self::Local => "local".to_owned(),
            Self::Named { scheme, name: None } => scheme.clone(),
            Self::Named { scheme, name: Some(name) } => format!("{scheme}:{name}"),
            Self::Url(_) => "a remote store".to_owned(),
        }
    }
}

/// Opens the stores a [`StoreChoice`] names, other than `local`.
pub trait StoreOpener {
    /// Open `choice`, reading what it needs (a token, an account) from `secrets`.
    fn open<'a>(
        &'a self,
        choice: &'a StoreChoice,
        secrets: &'a Secrets,
    ) -> BoxFuture<'a, Result<Box<dyn DynStore>, Error>>;
}

/// One remote selector and its optional `state` commands. Resource providers are independent:
/// installing a backend does not change the stack or the default store.
pub trait StoreBackend: StoreOpener {
    /// A lowercase scheme starting with a letter, then letters, digits or hyphens.
    /// `url` handles explicit service URLs only. `local`, `http` and `https` are reserved.
    fn scheme(&self) -> &'static str;

    /// Validate without opening the store. For named choices, accepting the name certifies
    /// that `scheme[:NAME]` is stable and safe to print and persist in moved markers.
    /// Reject secrets and account identifiers without quoting them in errors.
    fn validate(&self, choice: &StoreChoice) -> Result<(), String>;

    /// Subcommands this scheme supports, without the leading `state`.
    fn commands(&self) -> &'static [&'static str];

    /// Run without opening a session. `args` starts with the subcommand, followed by its
    /// arguments, including `--yes` but excluding `--state`, `--stage` and `--color`.
    /// Open a store only if needed. Keep errors free of URLs and credentials.
    fn command<'a>(
        &'a self,
        choice: &'a StoreChoice,
        secrets: &'a Secrets,
        args: &'a [String],
    ) -> BoxFuture<'a, Result<(), String>>;
}

/// The store a run chose. Build an [`Engine`](crate::Engine) over `&SelectedStore` and give the
/// same one to [`Cli::selector`](crate::Cli::selector): the command line chooses once it has read
/// the secret sources, and every call then reaches the chosen store. Before that, calls fail.
pub struct SelectedStore {
    local: PathBuf,
    default: StoreChoice,
    backends: BTreeMap<&'static str, Box<dyn StoreBackend>>,
    registration_error: Option<String>,
    chosen: OnceCell<(StoreChoice, Box<dyn DynStore>)>,
}

impl SelectedStore {
    /// A selection whose `local` store keeps its files under `local`, and whose default is
    /// `local`.
    pub fn new(local: impl Into<PathBuf>) -> Self {
        Self {
            local: local.into(),
            default: StoreChoice::Local,
            backends: BTreeMap::new(),
            registration_error: None,
            chosen: OnceCell::new(),
        }
    }

    /// The store a run uses when neither `--state` nor `GESTA_STATE` names one.
    pub fn default(mut self, choice: StoreChoice) -> Self {
        self.default = choice;
        self
    }

    /// Register a selector and its commands. A conflict invalidates the whole registry,
    /// including runs that would otherwise choose local files.
    pub fn backend(mut self, backend: impl StoreBackend + 'static) -> Self {
        let scheme = backend.scheme();
        let commands = backend.commands();
        if scheme != "url" && !valid_scheme(scheme) {
            self.registration_error = Some("invalid or reserved state store scheme".into());
        } else if self.backends.contains_key(scheme) {
            self.registration_error = Some(format!("duplicate state store scheme {scheme}"));
        } else if let Some((_, command)) = commands.iter().enumerate().find(|&(i, command)| {
            command.is_empty()
                || command.starts_with('-')
                || command.contains(char::is_whitespace)
                || crate::cli::STATE_COMMANDS.contains(command)
                || commands.iter().take(i).any(|earlier| earlier == command)
        }) {
            self.registration_error =
                Some(format!("invalid or conflicting state command {command} for {scheme}"));
        } else {
            self.backends.insert(scheme, Box::new(backend));
        }
        self
    }

    /// Check registration before loading any secret sources.
    pub fn check(&self) -> Result<(), Error> {
        match &self.registration_error {
            Some(message) => Err(Error::Choice(message.clone())),
            None => Ok(()),
        }
    }

    fn handler(&self, choice: &StoreChoice) -> Result<Option<&dyn StoreBackend>, Error> {
        self.check()?;
        let scheme = match choice {
            StoreChoice::Local => return Ok(None),
            StoreChoice::Url(url) => {
                validate_url(url).map_err(Error::Choice)?;
                "url"
            }
            StoreChoice::Named { scheme, name } => {
                if !valid_scheme(scheme)
                    || name.as_deref().is_some_and(|n| {
                        n.contains("://")
                            || n.contains(char::is_whitespace)
                            || n.contains(char::is_control)
                    })
                {
                    return Err(Error::Choice("invalid named state store".into()));
                }
                scheme.as_str()
            }
        };
        let backend = self.backends.get(scheme).ok_or_else(|| {
            Error::Choice(
                "this program has no backend registered for the selected state store".into(),
            )
        })?;
        backend.validate(choice).map_err(Error::Choice)?;
        Ok(Some(backend.as_ref()))
    }

    pub(crate) fn supports(&self, args: &[String]) -> bool {
        args.first().is_some_and(|command| {
            self.backends.values().any(|backend| backend.commands().contains(&command.as_str()))
        })
    }

    pub(crate) async fn command(
        &self,
        choice: &StoreChoice,
        secrets: &Secrets,
        args: &[String],
    ) -> Result<(), Error> {
        let command =
            args.first().ok_or_else(|| Error::Choice("missing state command".into()))?.as_str();
        let backend =
            self.handler(choice)?.filter(|b| b.commands().contains(&command)).ok_or_else(|| {
                Error::Choice(format!("state {command} is not supported for {}", choice.describe()))
            })?;
        backend.command(choice, secrets, args).await.map_err(Error::Choice)
    }

    /// What `flag` (`--state`) names, else `GESTA_STATE` as `lookup` finds it, else the
    /// default.
    pub fn resolve(
        &self,
        flag: Option<&str>,
        lookup: impl Fn(&str) -> Result<Option<String>, SecretError>,
    ) -> Result<StoreChoice, Error> {
        self.check()?;
        let choice = match flag {
            Some(text) => text.parse().map_err(Error::Choice)?,
            None => match lookup(STATE_CHOICE)? {
                Some(text) => text.parse().map_err(Error::Choice)?,
                None => self.default.clone(),
            },
        };
        self.handler(&choice)?;
        Ok(choice)
    }

    /// Open the store `choice` names.
    pub async fn open(
        &self,
        choice: &StoreChoice,
        secrets: &Secrets,
    ) -> Result<Box<dyn DynStore>, Error> {
        match self.handler(choice)? {
            None => Ok(Box::new(LocalFileStore::new(&self.local))),
            Some(backend) => backend.open(choice, secrets).await,
        }
    }

    /// Open `choice` and make it the store every call reaches. A selection chooses once: a
    /// second choice is refused.
    pub async fn select(&self, choice: StoreChoice, secrets: &Secrets) -> Result<(), Error> {
        if self.chosen.get().is_some() {
            return Err(Error::Choice("this run's store is already chosen".into()));
        }
        let store = self.open(&choice, secrets).await?;
        self.chosen
            .set((choice, store))
            .map_err(|_| Error::Choice("this run's store is already chosen".into()))
    }

    /// The choice made, once made.
    pub fn chosen(&self) -> Option<&StoreChoice> {
        self.chosen.get().map(|(choice, _)| choice)
    }

    fn store(&self) -> Result<&dyn DynStore, StoreError> {
        match self.chosen.get() {
            Some((_, store)) => Ok(store.as_ref()),
            None => Err(StoreError::Io {
                at: "state".into(),
                message: "no state store has been chosen yet".into(),
            }),
        }
    }
}

/// A [`StateStore`] that can live behind a pointer (`Box<dyn DynStore>`), as an opener returns
/// it. Every store is one, and `Box<dyn DynStore>` is a `StateStore` again. Its methods are
/// [`StateStore`]'s, boxed and prefixed `dyn_` so that importing both traits stays unambiguous.
pub trait DynStore {
    fn dyn_lock(
        &self,
        stage: StageAddress,
        holder: String,
    ) -> BoxFuture<'_, Result<Lock<'_>, StoreError>>;
    fn dyn_list<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<BTreeMap<String, Vec<u8>>, StoreError>>;
    fn dyn_put<'a>(
        &'a self,
        stage: &'a StageAddress,
        fqn: &'a str,
        row: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_delete<'a>(
        &'a self,
        stage: &'a StageAddress,
        fqn: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_keyring<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>>;
    fn dyn_put_keyring<'a>(
        &'a self,
        stage: &'a StageAddress,
        keyring: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_outputs<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>>;
    fn dyn_put_outputs<'a>(
        &'a self,
        stage: &'a StageAddress,
        record: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_delete_outputs<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_force_unlock<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<Option<String>, StoreError>>;
    fn dyn_moved<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<Option<String>, StoreError>>;
    fn dyn_set_moved<'a>(
        &'a self,
        stage: &'a StageAddress,
        to: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_migrated<'a>(
        &'a self,
        stage: &'a StageAddress,
        from: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_history<'a>(
        &'a self,
        stage: &'a StageAddress,
        before: Option<u64>,
        limit: usize,
    ) -> BoxFuture<'a, Result<Option<History>, StoreError>>;
    fn dyn_reseal_entry<'a>(
        &'a self,
        stage: &'a StageAddress,
        seq: u64,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>>;
}

impl<S: StateStore> DynStore for S {
    fn dyn_lock(
        &self,
        stage: StageAddress,
        holder: String,
    ) -> BoxFuture<'_, Result<Lock<'_>, StoreError>> {
        Box::pin(async move { StateStore::lock(self, &stage, &holder).await })
    }
    fn dyn_list<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<BTreeMap<String, Vec<u8>>, StoreError>> {
        Box::pin(StateStore::list(self, stage))
    }
    fn dyn_put<'a>(
        &'a self,
        stage: &'a StageAddress,
        fqn: &'a str,
        row: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::put(self, stage, fqn, row))
    }
    fn dyn_delete<'a>(
        &'a self,
        stage: &'a StageAddress,
        fqn: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::delete(self, stage, fqn))
    }
    fn dyn_keyring<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>> {
        Box::pin(StateStore::keyring(self, stage))
    }
    fn dyn_put_keyring<'a>(
        &'a self,
        stage: &'a StageAddress,
        keyring: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::put_keyring(self, stage, keyring))
    }
    fn dyn_outputs<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>> {
        Box::pin(StateStore::outputs(self, stage))
    }
    fn dyn_put_outputs<'a>(
        &'a self,
        stage: &'a StageAddress,
        record: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::put_outputs(self, stage, record))
    }
    fn dyn_delete_outputs<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::delete_outputs(self, stage))
    }
    fn dyn_force_unlock<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<Option<String>, StoreError>> {
        Box::pin(StateStore::force_unlock(self, stage))
    }
    fn dyn_moved<'a>(
        &'a self,
        stage: &'a StageAddress,
    ) -> BoxFuture<'a, Result<Option<String>, StoreError>> {
        Box::pin(StateStore::moved(self, stage))
    }
    fn dyn_set_moved<'a>(
        &'a self,
        stage: &'a StageAddress,
        to: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::set_moved(self, stage, to))
    }
    fn dyn_migrated<'a>(
        &'a self,
        stage: &'a StageAddress,
        from: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::migrated(self, stage, from))
    }
    fn dyn_history<'a>(
        &'a self,
        stage: &'a StageAddress,
        before: Option<u64>,
        limit: usize,
    ) -> BoxFuture<'a, Result<Option<History>, StoreError>> {
        Box::pin(StateStore::history(self, stage, before, limit))
    }
    fn dyn_reseal_entry<'a>(
        &'a self,
        stage: &'a StageAddress,
        seq: u64,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::reseal_entry(self, stage, seq, bytes))
    }
}

impl StateStore for Box<dyn DynStore> {
    async fn lock(&self, stage: &StageAddress, holder: &str) -> Result<Lock<'_>, StoreError> {
        DynStore::dyn_lock(self.as_ref(), stage.clone(), holder.to_owned()).await
    }
    async fn list(&self, stage: &StageAddress) -> Result<BTreeMap<String, Vec<u8>>, StoreError> {
        DynStore::dyn_list(self.as_ref(), stage).await
    }
    async fn put(&self, stage: &StageAddress, fqn: &str, row: &[u8]) -> Result<(), StoreError> {
        DynStore::dyn_put(self.as_ref(), stage, fqn, row).await
    }
    async fn delete(&self, stage: &StageAddress, fqn: &str) -> Result<(), StoreError> {
        DynStore::dyn_delete(self.as_ref(), stage, fqn).await
    }
    async fn keyring(&self, stage: &StageAddress) -> Result<Option<Vec<u8>>, StoreError> {
        DynStore::dyn_keyring(self.as_ref(), stage).await
    }
    async fn put_keyring(&self, stage: &StageAddress, keyring: &[u8]) -> Result<(), StoreError> {
        DynStore::dyn_put_keyring(self.as_ref(), stage, keyring).await
    }
    async fn outputs(&self, stage: &StageAddress) -> Result<Option<Vec<u8>>, StoreError> {
        DynStore::dyn_outputs(self.as_ref(), stage).await
    }
    async fn put_outputs(&self, stage: &StageAddress, record: &[u8]) -> Result<(), StoreError> {
        DynStore::dyn_put_outputs(self.as_ref(), stage, record).await
    }
    async fn delete_outputs(&self, stage: &StageAddress) -> Result<(), StoreError> {
        DynStore::dyn_delete_outputs(self.as_ref(), stage).await
    }
    async fn force_unlock(&self, stage: &StageAddress) -> Result<Option<String>, StoreError> {
        DynStore::dyn_force_unlock(self.as_ref(), stage).await
    }
    async fn moved(&self, stage: &StageAddress) -> Result<Option<String>, StoreError> {
        DynStore::dyn_moved(self.as_ref(), stage).await
    }
    async fn set_moved(&self, stage: &StageAddress, to: Option<&str>) -> Result<(), StoreError> {
        DynStore::dyn_set_moved(self.as_ref(), stage, to).await
    }
    async fn migrated(&self, stage: &StageAddress, from: &str) -> Result<(), StoreError> {
        DynStore::dyn_migrated(self.as_ref(), stage, from).await
    }
    async fn history(
        &self,
        stage: &StageAddress,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Option<History>, StoreError> {
        DynStore::dyn_history(self.as_ref(), stage, before, limit).await
    }
    async fn reseal_entry(
        &self,
        stage: &StageAddress,
        seq: u64,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        DynStore::dyn_reseal_entry(self.as_ref(), stage, seq, bytes).await
    }
}

impl StateStore for SelectedStore {
    async fn lock(&self, stage: &StageAddress, holder: &str) -> Result<Lock<'_>, StoreError> {
        DynStore::dyn_lock(self.store()?, stage.clone(), holder.to_owned()).await
    }
    async fn list(&self, stage: &StageAddress) -> Result<BTreeMap<String, Vec<u8>>, StoreError> {
        self.store()?.dyn_list(stage).await
    }
    async fn put(&self, stage: &StageAddress, fqn: &str, row: &[u8]) -> Result<(), StoreError> {
        self.store()?.dyn_put(stage, fqn, row).await
    }
    async fn delete(&self, stage: &StageAddress, fqn: &str) -> Result<(), StoreError> {
        self.store()?.dyn_delete(stage, fqn).await
    }
    async fn keyring(&self, stage: &StageAddress) -> Result<Option<Vec<u8>>, StoreError> {
        self.store()?.dyn_keyring(stage).await
    }
    async fn put_keyring(&self, stage: &StageAddress, keyring: &[u8]) -> Result<(), StoreError> {
        self.store()?.dyn_put_keyring(stage, keyring).await
    }
    async fn outputs(&self, stage: &StageAddress) -> Result<Option<Vec<u8>>, StoreError> {
        self.store()?.dyn_outputs(stage).await
    }
    async fn put_outputs(&self, stage: &StageAddress, record: &[u8]) -> Result<(), StoreError> {
        self.store()?.dyn_put_outputs(stage, record).await
    }
    async fn delete_outputs(&self, stage: &StageAddress) -> Result<(), StoreError> {
        self.store()?.dyn_delete_outputs(stage).await
    }
    async fn force_unlock(&self, stage: &StageAddress) -> Result<Option<String>, StoreError> {
        self.store()?.dyn_force_unlock(stage).await
    }
    async fn moved(&self, stage: &StageAddress) -> Result<Option<String>, StoreError> {
        self.store()?.dyn_moved(stage).await
    }
    async fn set_moved(&self, stage: &StageAddress, to: Option<&str>) -> Result<(), StoreError> {
        self.store()?.dyn_set_moved(stage, to).await
    }
    async fn migrated(&self, stage: &StageAddress, from: &str) -> Result<(), StoreError> {
        self.store()?.dyn_migrated(stage, from).await
    }
    async fn history(
        &self,
        stage: &StageAddress,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Option<History>, StoreError> {
        self.store()?.dyn_history(stage, before, limit).await
    }
    async fn reseal_entry(
        &self,
        stage: &StageAddress,
        seq: u64,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        self.store()?.dyn_reseal_entry(stage, seq, bytes).await
    }
}
