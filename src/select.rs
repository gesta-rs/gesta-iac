//! Choosing where a run keeps its state: `local` files, or a remote store a [`StoreOpener`]
//! opens (`gesta-iac-cloudflare` opens `cloudflare[:NAME]` and state Worker URLs).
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

use crate::engine::Error;
use crate::names::StageId;
use crate::secret::SecretError;
use crate::secrets::Secrets;
use crate::state::{History, LocalFileStore, Lock, StateStore, StoreError};

/// The variable, in the environment or any secret source, that names a run's store.
pub const STATE_CHOICE: &str = "GESTA_STATE";

/// A boxed future, as [`DynStore`] and [`StoreOpener`] return.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Where a run keeps its state, as `--state` or `GESTA_STATE` names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreChoice {
    /// `local`: files under the working directory's `.gesta/state`.
    Local,
    /// `cloudflare` or `cloudflare:NAME`: the state Worker `gesta-state[-NAME]` on the
    /// account `CLOUDFLARE_ACCOUNT_ID` names.
    Cloudflare(Option<String>),
    /// A state Worker's URL: `https`, or plain `http` to this machine.
    Url(String),
}

/// The longest `NAME` in `cloudflare:NAME`: `gesta-state-NAME` stays within a Worker name's
/// 63 characters.
const MAX_NAME: usize = 48;

impl FromStr for StoreChoice {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let forms = "GESTA_STATE is local, cloudflare, cloudflare:NAME or the https URL of a \
                     state Worker";
        if let Some(name) = text.strip_prefix("cloudflare:") {
            let ok = (1..=MAX_NAME).contains(&name.len())
                && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !name.starts_with('-')
                && !name.ends_with('-');
            if !ok {
                return Err(format!(
                    "cloudflare:NAME takes a name of up to {MAX_NAME} lowercase letters, digits \
                     and '-', neither first nor last; got {name:?}"
                ));
            }
            return Ok(Self::Cloudflare(Some(name.to_owned())));
        }
        match text {
            "local" => return Ok(Self::Local),
            "cloudflare" => return Ok(Self::Cloudflare(None)),
            _ => {}
        }
        if let Some(rest) = text.strip_prefix("https://") {
            return match host(rest) {
                Some(_) => Ok(Self::Url(text.to_owned())),
                None => Err(format!("{forms}; got an https URL with no host")),
            };
        }
        if let Some(rest) = text.strip_prefix("http://") {
            return match host(rest) {
                Some("localhost" | "127.0.0.1" | "[::1]") => Ok(Self::Url(text.to_owned())),
                _ => Err(format!("{forms}; plain http only reaches this machine (localhost)")),
            };
        }
        // A URL may carry credentials: never echo one.
        if text.contains("://") {
            return Err(format!("{forms}; got another URL"));
        }
        Err(format!("{forms}; got {text:?}"))
    }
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
    /// How markers, errors and output name the store: `local`, `cloudflare`, `cloudflare:NAME`,
    /// or "a remote store" for a URL, which may be private and is never printed.
    pub fn describe(&self) -> String {
        match self {
            Self::Local => "local".to_owned(),
            Self::Cloudflare(None) => "cloudflare".to_owned(),
            Self::Cloudflare(Some(name)) => format!("cloudflare:{name}"),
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

impl StoreOpener for Box<dyn StoreOpener> {
    fn open<'a>(
        &'a self,
        choice: &'a StoreChoice,
        secrets: &'a Secrets,
    ) -> BoxFuture<'a, Result<Box<dyn DynStore>, Error>> {
        self.as_ref().open(choice, secrets)
    }
}

/// The store a run chose. Build an [`Engine`](crate::Engine) over `&SelectedStore` and give the
/// same one to [`Cli::selector`](crate::Cli::selector): the command line chooses once it has read
/// the secret sources, and every call then reaches the chosen store. Before that, calls fail.
pub struct SelectedStore {
    local: PathBuf,
    default: StoreChoice,
    opener: Option<Box<dyn StoreOpener>>,
    chosen: OnceCell<(StoreChoice, Box<dyn DynStore>)>,
}

impl SelectedStore {
    /// A selection whose `local` store keeps its files under `local`, and whose default is
    /// `local`.
    pub fn new(local: impl Into<PathBuf>) -> Self {
        Self {
            local: local.into(),
            default: StoreChoice::Local,
            opener: None,
            chosen: OnceCell::new(),
        }
    }

    /// The store a run uses when neither `--state` nor `GESTA_STATE` names one.
    pub fn default(mut self, choice: StoreChoice) -> Self {
        self.default = choice;
        self
    }

    /// How to open every store but `local`. Without one, choosing another is an error.
    pub fn opener(mut self, opener: impl StoreOpener + 'static) -> Self {
        self.opener = Some(Box::new(opener));
        self
    }

    /// What `flag` (`--state`) names, else `GESTA_STATE` as `lookup` finds it, else the
    /// default.
    pub fn resolve(
        &self,
        flag: Option<&str>,
        lookup: impl Fn(&str) -> Result<Option<String>, SecretError>,
    ) -> Result<StoreChoice, Error> {
        let named = match flag {
            Some(flag) => Some(flag.to_owned()),
            None => lookup(STATE_CHOICE)?,
        };
        match named {
            Some(text) => text.parse().map_err(Error::Choice),
            None => Ok(self.default.clone()),
        }
    }

    /// Open the store `choice` names.
    pub async fn open(
        &self,
        choice: &StoreChoice,
        secrets: &Secrets,
    ) -> Result<Box<dyn DynStore>, Error> {
        match (choice, &self.opener) {
            (StoreChoice::Local, _) => Ok(Box::new(LocalFileStore::new(&self.local))),
            (_, Some(opener)) => opener.open(choice, secrets).await,
            (_, None) => Err(Error::Choice(format!(
                "this program opens only local state; it cannot open {}",
                choice.describe()
            ))),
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
        stage: StageId,
        holder: String,
    ) -> BoxFuture<'_, Result<Lock<'_>, StoreError>>;
    fn dyn_list<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<BTreeMap<String, Vec<u8>>, StoreError>>;
    fn dyn_put<'a>(
        &'a self,
        stage: &'a StageId,
        fqn: &'a str,
        row: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_delete<'a>(
        &'a self,
        stage: &'a StageId,
        fqn: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_keyring<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>>;
    fn dyn_put_keyring<'a>(
        &'a self,
        stage: &'a StageId,
        keyring: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_outputs<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>>;
    fn dyn_put_outputs<'a>(
        &'a self,
        stage: &'a StageId,
        record: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_delete_outputs<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_force_unlock<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<Option<String>, StoreError>>;
    fn dyn_moved<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<Option<String>, StoreError>>;
    fn dyn_set_moved<'a>(
        &'a self,
        stage: &'a StageId,
        to: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_migrated<'a>(
        &'a self,
        stage: &'a StageId,
        from: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>>;
    fn dyn_history<'a>(
        &'a self,
        stage: &'a StageId,
        before: Option<u64>,
        limit: usize,
    ) -> BoxFuture<'a, Result<Option<History>, StoreError>>;
    fn dyn_reseal_entry<'a>(
        &'a self,
        stage: &'a StageId,
        seq: u64,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>>;
}

impl<S: StateStore> DynStore for S {
    fn dyn_lock(
        &self,
        stage: StageId,
        holder: String,
    ) -> BoxFuture<'_, Result<Lock<'_>, StoreError>> {
        Box::pin(async move { StateStore::lock(self, &stage, &holder).await })
    }
    fn dyn_list<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<BTreeMap<String, Vec<u8>>, StoreError>> {
        Box::pin(StateStore::list(self, stage))
    }
    fn dyn_put<'a>(
        &'a self,
        stage: &'a StageId,
        fqn: &'a str,
        row: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::put(self, stage, fqn, row))
    }
    fn dyn_delete<'a>(
        &'a self,
        stage: &'a StageId,
        fqn: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::delete(self, stage, fqn))
    }
    fn dyn_keyring<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>> {
        Box::pin(StateStore::keyring(self, stage))
    }
    fn dyn_put_keyring<'a>(
        &'a self,
        stage: &'a StageId,
        keyring: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::put_keyring(self, stage, keyring))
    }
    fn dyn_outputs<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<Option<Vec<u8>>, StoreError>> {
        Box::pin(StateStore::outputs(self, stage))
    }
    fn dyn_put_outputs<'a>(
        &'a self,
        stage: &'a StageId,
        record: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::put_outputs(self, stage, record))
    }
    fn dyn_delete_outputs<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::delete_outputs(self, stage))
    }
    fn dyn_force_unlock<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<Option<String>, StoreError>> {
        Box::pin(StateStore::force_unlock(self, stage))
    }
    fn dyn_moved<'a>(
        &'a self,
        stage: &'a StageId,
    ) -> BoxFuture<'a, Result<Option<String>, StoreError>> {
        Box::pin(StateStore::moved(self, stage))
    }
    fn dyn_set_moved<'a>(
        &'a self,
        stage: &'a StageId,
        to: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::set_moved(self, stage, to))
    }
    fn dyn_migrated<'a>(
        &'a self,
        stage: &'a StageId,
        from: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::migrated(self, stage, from))
    }
    fn dyn_history<'a>(
        &'a self,
        stage: &'a StageId,
        before: Option<u64>,
        limit: usize,
    ) -> BoxFuture<'a, Result<Option<History>, StoreError>> {
        Box::pin(StateStore::history(self, stage, before, limit))
    }
    fn dyn_reseal_entry<'a>(
        &'a self,
        stage: &'a StageId,
        seq: u64,
        bytes: &'a [u8],
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(StateStore::reseal_entry(self, stage, seq, bytes))
    }
}

impl StateStore for Box<dyn DynStore> {
    async fn lock(&self, stage: &StageId, holder: &str) -> Result<Lock<'_>, StoreError> {
        DynStore::dyn_lock(self.as_ref(), stage.clone(), holder.to_owned()).await
    }
    async fn list(&self, stage: &StageId) -> Result<BTreeMap<String, Vec<u8>>, StoreError> {
        DynStore::dyn_list(self.as_ref(), stage).await
    }
    async fn put(&self, stage: &StageId, fqn: &str, row: &[u8]) -> Result<(), StoreError> {
        DynStore::dyn_put(self.as_ref(), stage, fqn, row).await
    }
    async fn delete(&self, stage: &StageId, fqn: &str) -> Result<(), StoreError> {
        DynStore::dyn_delete(self.as_ref(), stage, fqn).await
    }
    async fn keyring(&self, stage: &StageId) -> Result<Option<Vec<u8>>, StoreError> {
        DynStore::dyn_keyring(self.as_ref(), stage).await
    }
    async fn put_keyring(&self, stage: &StageId, keyring: &[u8]) -> Result<(), StoreError> {
        DynStore::dyn_put_keyring(self.as_ref(), stage, keyring).await
    }
    async fn outputs(&self, stage: &StageId) -> Result<Option<Vec<u8>>, StoreError> {
        DynStore::dyn_outputs(self.as_ref(), stage).await
    }
    async fn put_outputs(&self, stage: &StageId, record: &[u8]) -> Result<(), StoreError> {
        DynStore::dyn_put_outputs(self.as_ref(), stage, record).await
    }
    async fn delete_outputs(&self, stage: &StageId) -> Result<(), StoreError> {
        DynStore::dyn_delete_outputs(self.as_ref(), stage).await
    }
    async fn force_unlock(&self, stage: &StageId) -> Result<Option<String>, StoreError> {
        DynStore::dyn_force_unlock(self.as_ref(), stage).await
    }
    async fn moved(&self, stage: &StageId) -> Result<Option<String>, StoreError> {
        DynStore::dyn_moved(self.as_ref(), stage).await
    }
    async fn set_moved(&self, stage: &StageId, to: Option<&str>) -> Result<(), StoreError> {
        DynStore::dyn_set_moved(self.as_ref(), stage, to).await
    }
    async fn migrated(&self, stage: &StageId, from: &str) -> Result<(), StoreError> {
        DynStore::dyn_migrated(self.as_ref(), stage, from).await
    }
    async fn history(
        &self,
        stage: &StageId,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Option<History>, StoreError> {
        DynStore::dyn_history(self.as_ref(), stage, before, limit).await
    }
    async fn reseal_entry(
        &self,
        stage: &StageId,
        seq: u64,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        DynStore::dyn_reseal_entry(self.as_ref(), stage, seq, bytes).await
    }
}

impl StateStore for SelectedStore {
    async fn lock(&self, stage: &StageId, holder: &str) -> Result<Lock<'_>, StoreError> {
        DynStore::dyn_lock(self.store()?, stage.clone(), holder.to_owned()).await
    }
    async fn list(&self, stage: &StageId) -> Result<BTreeMap<String, Vec<u8>>, StoreError> {
        self.store()?.dyn_list(stage).await
    }
    async fn put(&self, stage: &StageId, fqn: &str, row: &[u8]) -> Result<(), StoreError> {
        self.store()?.dyn_put(stage, fqn, row).await
    }
    async fn delete(&self, stage: &StageId, fqn: &str) -> Result<(), StoreError> {
        self.store()?.dyn_delete(stage, fqn).await
    }
    async fn keyring(&self, stage: &StageId) -> Result<Option<Vec<u8>>, StoreError> {
        self.store()?.dyn_keyring(stage).await
    }
    async fn put_keyring(&self, stage: &StageId, keyring: &[u8]) -> Result<(), StoreError> {
        self.store()?.dyn_put_keyring(stage, keyring).await
    }
    async fn outputs(&self, stage: &StageId) -> Result<Option<Vec<u8>>, StoreError> {
        self.store()?.dyn_outputs(stage).await
    }
    async fn put_outputs(&self, stage: &StageId, record: &[u8]) -> Result<(), StoreError> {
        self.store()?.dyn_put_outputs(stage, record).await
    }
    async fn delete_outputs(&self, stage: &StageId) -> Result<(), StoreError> {
        self.store()?.dyn_delete_outputs(stage).await
    }
    async fn force_unlock(&self, stage: &StageId) -> Result<Option<String>, StoreError> {
        self.store()?.dyn_force_unlock(stage).await
    }
    async fn moved(&self, stage: &StageId) -> Result<Option<String>, StoreError> {
        self.store()?.dyn_moved(stage).await
    }
    async fn set_moved(&self, stage: &StageId, to: Option<&str>) -> Result<(), StoreError> {
        self.store()?.dyn_set_moved(stage, to).await
    }
    async fn migrated(&self, stage: &StageId, from: &str) -> Result<(), StoreError> {
        self.store()?.dyn_migrated(stage, from).await
    }
    async fn history(
        &self,
        stage: &StageId,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Option<History>, StoreError> {
        self.store()?.dyn_history(stage, before, limit).await
    }
    async fn reseal_entry(
        &self,
        stage: &StageId,
        seq: u64,
        bytes: &[u8],
    ) -> Result<(), StoreError> {
        self.store()?.dyn_reseal_entry(stage, seq, bytes).await
    }
}
