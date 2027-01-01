//! Sealed state: rows encrypted at rest under a stage's data key.
//!
//! A sealed stage has a **keyring**: one or more random 256-bit **data keys**, each wrapped by
//! one or more **key-encryption keys** ([`KeyWrapper`]s: a [`StateKey`], a [`Passphrase`], or a
//! key service's key through [`Kms`](crate::kms::Kms)). The user keeps the key-encryption keys;
//! the keyring keeps only wrapped data keys. A [`Sealer`]
//! seals each row with the active data key (XChaCha20-Poly1305, a random 24-byte nonce), with the
//! stack, stage and fqn as associated data, so a row cannot be moved to another resource or
//! stage. The keyring's own marks (`active`, `sealing`, its wrappings) are authenticated with the
//! active data key, so they cannot be edited either.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::StageAddress;
use crate::engine::Error;
use crate::secret;
use crate::secrets::{LocalBoxFuture, Secrets};
use crate::state::{Codec, OUTPUTS_NAME, Op, ResourceState, StateStore, StoreError};

/// The variable holding a stage's state key (32 bytes, base64url).
pub const STATE_KEY: &str = "GESTA_STATE_KEY";
/// The variable holding a stage's state passphrase.
pub const STATE_PASSPHRASE: &str = "GESTA_STATE_PASSPHRASE";
/// The key `state rekey` wraps the data key under.
pub const NEW_STATE_KEY: &str = "GESTA_NEW_STATE_KEY";
/// The passphrase `state rekey` wraps the data key under.
pub const NEW_STATE_PASSPHRASE: &str = "GESTA_NEW_STATE_PASSPHRASE";

/// The newest keyring format this version reads. A newer one is refused, not misread.
///
/// A keyring is written in format 2 only while a key service wraps one of its data keys, and in
/// format 1 otherwise, so a version that reads only format 1 still opens every keyring it can.
pub const KEYRING_FORMAT: u32 = 2;
/// The format of a keyring that no key service wraps.
const LOCAL_KEYRING_FORMAT: u32 = 1;
/// The sealed-row format this version writes.
const ENVELOPE_FORMAT: u32 = 1;

/// Sealing or opening failed. Messages never hold a key, a passphrase or a row's content.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SealError {
    #[error("{0}")]
    Invalid(String),
    #[error(
        "{0} failed authentication: a wrong key, a changed file, or one moved from another \
         resource or stage"
    )]
    Unauthentic(String),
    #[error("{0} is plaintext, but the stage is sealed: it was written by hand, or tampered with")]
    Plaintext(String),
    #[error("{0}")]
    NoKey(String),
    /// A wrapper could not do its part: it could not be asked (no credentials, no permission, an
    /// outage), or its service refused the wrapping. It proves no tampering, so another key may
    /// still open the stage.
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Refused(String),
    #[error("cannot make random bytes: {0}")]
    Random(String),
}

fn random<const N: usize>() -> Result<[u8; N], SealError> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(|e| SealError::Random(e.to_string()))?;
    Ok(bytes)
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn unb64(text: &str, what: &str) -> Result<Vec<u8>, SealError> {
    URL_SAFE_NO_PAD
        .decode(text.trim_end_matches('='))
        .map_err(|_| SealError::Invalid(format!("{what} is not base64url")))
}

/// The first 16 hex digits of SHA-256 over `domain` and `bytes`.
pub(crate) fn fingerprint(domain: &[u8], bytes: &[u8]) -> String {
    let digest = Sha256::new().chain_update(domain).chain_update(bytes).finalize();
    digest.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// A 256-bit key, wiped from memory when dropped.
#[derive(Clone)]
pub struct Key(Zeroizing<[u8; 32]>);

impl Key {
    /// A new random key.
    pub fn generate() -> Result<Self, SealError> {
        Ok(Self(Zeroizing::new(random()?)))
    }

    /// A key written as 32 bytes in base64url, with or without padding.
    pub fn parse(text: &str) -> Result<Self, SealError> {
        let bytes = Zeroizing::new(unb64(text.trim(), "the key")?);
        let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            SealError::Invalid("a key is 32 bytes in base64url (43 characters)".into())
        })?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// The key in base64url, without padding: what [`Key::parse`] reads.
    pub fn encode(&self) -> String {
        b64(self.0.as_slice())
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<(String, String), SealError> {
        let nonce: [u8; 24] = random()?;
        let cipher = XChaCha20Poly1305::new(&(*self.0).into());
        let ciphertext = cipher
            .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad })
            .map_err(|_| SealError::Invalid("encryption failed".into()))?;
        Ok((b64(&nonce), b64(&ciphertext)))
    }

    fn open(
        &self,
        nonce: &str,
        ciphertext: &str,
        aad: &[u8],
        what: &str,
    ) -> Result<Vec<u8>, SealError> {
        let unauthentic = || SealError::Unauthentic(what.to_owned());
        let nonce: [u8; 24] = unb64(nonce, what)?.try_into().map_err(|_| unauthentic())?;
        let ciphertext = unb64(ciphertext, what)?;
        let cipher = XChaCha20Poly1305::new(&(*self.0).into());
        cipher
            .decrypt(&XNonce::from(nonce), Payload { msg: &ciphertext, aad })
            .map_err(|_| unauthentic())
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key(..)")
    }
}

/// How a passphrase was stretched into a key-encryption key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Argon2id {
    pub salt: String,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// The key service's key that made a wrapping, as the service names it. Not secret.
///
/// It is a record for people and for skipping other keys' wrappings. No request is ever made with
/// it: a run asks only the key its program names (see [`crate::kms`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct KmsKey {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

impl KmsKey {
    pub fn new(key: impl Into<String>, version: Option<String>) -> Self {
        Self { key: key.into(), version }
    }
}

/// A data key wrapped by one key-encryption key.
///
/// The keyring's `mac` covers how this serializes, so a field that one kind of wrapper adds must
/// serialize to nothing for the others.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Wrapping {
    /// The wrapper's id: `key:…`, `passphrase:…`, or a key service's, such as `aws-kms:…`. Not
    /// secret.
    pub wrapper: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argon2id: Option<Argon2id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms: Option<KmsKey>,
    /// Empty (and left out) for a key service, which keeps its own inside the ciphertext.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub nonce: String,
    pub ciphertext: String,
}

impl Wrapping {
    /// A wrapping made by wrapper `wrapper`, with its nonce and ciphertext as text.
    pub fn new(
        wrapper: impl Into<String>,
        nonce: impl Into<String>,
        ciphertext: impl Into<String>,
    ) -> Self {
        Self {
            wrapper: wrapper.into(),
            argon2id: None,
            kms: None,
            nonce: nonce.into(),
            ciphertext: ciphertext.into(),
        }
    }
}

/// What a wrapping is bound to: one data key of one stage. A wrapping copied to another stage, or
/// under another data key, must not open.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    pub stage: &'a StageAddress,
    /// The data key's id in its keyring: `d1`.
    pub data_key: &'a str,
}

impl Context<'_> {
    /// The context as associated data: `gesta-keyring-v1\0{stack}\0{stage}\0{data key}`.
    pub fn aad(&self) -> Vec<u8> {
        let (stack, stage) = (self.stage.stack_name(), self.stage.stage());
        format!("gesta-keyring-v1\0{stack}\0{stage}\0{}", self.data_key).into_bytes()
    }
}

/// A key-encryption key: it wraps a stage's data keys, and unwraps them to open the stage.
///
/// Implement it for a key that is neither a [`StateKey`] nor a [`Passphrase`]. For the key of a
/// key service, implement [`KeyService`](crate::kms::KeyService) instead: [`Kms`](crate::kms::Kms)
/// makes a wrapper of it.
pub trait KeyWrapper {
    /// What it is, for errors: `key:3f9a…`, `the passphrase`, `AWS KMS key alias/gesta-state`.
    fn describe(&self) -> String;

    /// Read credentials and settings from the run's secret sources, before the first use. It does
    /// no other I/O and cannot fail: a wrapper that lacks what it needs fails when it is used.
    fn prepare(&mut self, secrets: &dyn Fn(&str) -> Option<String>) {
        let _ = secrets;
    }

    /// Wrap `data_key`, bound to `context`.
    fn wrap<'a>(
        &'a self,
        data_key: &'a Key,
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Wrapping, SealError>>;

    /// The data key in `wrapping`, or `Ok(None)` if the wrapping is not this wrapper's.
    ///
    /// [`SealError::Unauthentic`] means it is this wrapper's and proves tampering: it stops the
    /// run. [`SealError::Unavailable`] proves nothing, and the next key is tried.
    fn unwrap<'a>(
        &'a self,
        wrapping: &'a Wrapping,
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Option<Key>, SealError>>;
}

/// Builds the key wrappers a program configures for a stage
/// ([`Runner::key_wrappers`](crate::Runner::key_wrappers)).
pub type KeysFn = dyn Fn(&StageAddress) -> Vec<Box<dyn KeyWrapper>>;

/// The keys a run opens `stage` with: `GESTA_STATE_KEY` and `GESTA_STATE_PASSPHRASE` from
/// `secrets`, then what `configured` builds, prepared. Local keys come first, so a run that holds
/// one asks no key service.
pub fn state_keys(
    secrets: &Secrets,
    stage: &StageAddress,
    configured: Option<&KeysFn>,
) -> Result<Vec<Box<dyn KeyWrapper>>, Error> {
    let mut keys: Vec<Box<dyn KeyWrapper>> = Vec::new();
    if let Some(key) = key_from(secrets, STATE_KEY)? {
        keys.push(Box::new(key));
    }
    if let Some(text) = secrets.get(STATE_PASSPHRASE)? {
        secret::remember(&text);
        keys.push(Box::new(Passphrase::new(text)));
    }
    keys.extend(configured_keys(secrets, stage, configured));
    Ok(keys)
}

/// The state key that variable `var` holds in the secret sources.
pub(crate) fn key_from(secrets: &Secrets, var: &str) -> Result<Option<StateKey>, Error> {
    let Some(text) = secrets.get(var)? else { return Ok(None) };
    let key =
        Key::parse(&text).map_err(|e| SealError::Invalid(format!("{var} is not a key: {e}")))?;
    Ok(Some(StateKey::new(key)))
}

/// What `configured` builds for `stage`, each prepared with `secrets`.
pub(crate) fn configured_keys(
    secrets: &Secrets,
    stage: &StageAddress,
    configured: Option<&KeysFn>,
) -> Vec<Box<dyn KeyWrapper>> {
    let mut keys = configured.map(|build| build(stage)).unwrap_or_default();
    let look = |key: &str| secrets.get(key).ok().flatten();
    keys.iter_mut().for_each(|key| key.prepare(&look));
    keys
}

/// A random 256-bit key-encryption key, as `GESTA_STATE_KEY` holds. Its id is `key:` and 16
/// hex digits of a hash of the key.
pub struct StateKey {
    key: Key,
    id: String,
}

impl StateKey {
    pub fn new(key: Key) -> Self {
        let id = format!("key:{}", fingerprint(b"gesta-state-kek-v1\0", key.0.as_slice()));
        Self { key, id }
    }

    pub fn id(&self) -> &str {
        &self.id
    }
}

impl KeyWrapper for StateKey {
    fn describe(&self) -> String {
        self.id.clone()
    }

    fn wrap<'a>(
        &'a self,
        data_key: &'a Key,
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Wrapping, SealError>> {
        Box::pin(async move {
            let (nonce, ciphertext) = self.key.seal(data_key.bytes(), &context.aad())?;
            Ok(Wrapping::new(&self.id, nonce, ciphertext))
        })
    }

    fn unwrap<'a>(
        &'a self,
        wrapping: &'a Wrapping,
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Option<Key>, SealError>> {
        Box::pin(async move {
            if wrapping.wrapper != self.id {
                return Ok(None);
            }
            let what = format!("the keyring's wrapping {}", self.id);
            let aad = context.aad();
            let bytes = self.key.open(&wrapping.nonce, &wrapping.ciphertext, &aad, &what)?;
            data_key(&Zeroizing::new(bytes), &what).map(Some)
        })
    }
}

/// The data key `bytes` are.
pub(crate) fn data_key(bytes: &[u8], what: &str) -> Result<Key, SealError> {
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| SealError::Invalid(format!("{what} does not hold a 32-byte key")))?;
    Ok(Key(Zeroizing::new(bytes)))
}

/// The fewest characters a new passphrase may have. Opening a stage checks only the passphrase.
pub const MIN_PASSPHRASE_CHARS: usize = 8;

/// The most memory, passes and lanes a stored Argon2id cost may ask for: a changed keyring must
/// not be able to exhaust the machine.
const MAX_COST: (u32, u32, u32) = (1 << 20, 16, 16);

/// A passphrase, as `GESTA_STATE_PASSPHRASE` holds, stretched into a key-encryption key with
/// Argon2id (64 MiB, 3 passes, 1 lane, a random 16-byte salt kept with the wrapping). Its id is
/// `passphrase:` and 16 hex digits of a hash of the stretched key, so it depends on the salt.
/// Wrappings it makes in one run share a salt, and so an id.
pub struct Passphrase {
    text: Zeroizing<String>,
    cost: (u32, u32, u32),
    /// Keys already stretched, with their parameters and ids.
    stretched: RefCell<Vec<(Argon2id, Key, String)>>,
    /// The parameters new wrappings use: those of the first wrapping it opened or made.
    bound: RefCell<Option<Argon2id>>,
}

impl Passphrase {
    pub fn new(text: impl Into<String>) -> Self {
        Self::with_cost(text, 65536, 3, 1)
    }

    /// A passphrase stretched at another cost (memory in KiB, passes, lanes), for tests.
    #[doc(hidden)]
    pub fn with_cost(text: impl Into<String>, m_kib: u32, t: u32, p: u32) -> Self {
        Self {
            text: Zeroizing::new(text.into()),
            cost: (m_kib, t, p),
            stretched: RefCell::default(),
            bound: RefCell::default(),
        }
    }

    /// The key-encryption key and id for `params`.
    fn stretch(&self, params: &Argon2id) -> Result<(Key, String), SealError> {
        if let Some((_, key, id)) = self.stretched.borrow().iter().find(|(p, ..)| p == params) {
            return Ok((key.clone(), id.clone()));
        }
        let (max_m, max_t, max_p) = MAX_COST;
        if params.m_kib > max_m || params.t > max_t || params.p > max_p {
            return Err(SealError::Invalid(format!(
                "the keyring asks for an Argon2id cost above {max_m} KiB, {max_t} passes and \
                 {max_p} lanes"
            )));
        }
        let invalid = |e: argon2::Error| SealError::Invalid(format!("Argon2id: {e}"));
        let cost = Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(invalid)?;
        let salt = unb64(&params.salt, "the passphrase's salt")?;
        let mut out = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, cost)
            .hash_password_into(self.text.as_bytes(), &salt, out.as_mut_slice())
            .map_err(invalid)?;
        let key = Key(out);
        let id =
            format!("passphrase:{}", fingerprint(b"gesta-state-passphrase-v1\0", key.0.as_slice()));
        self.stretched.borrow_mut().push((params.clone(), key.clone(), id.clone()));
        Ok((key, id))
    }

    fn wrap_now(&self, data_key: &Key, aad: &[u8]) -> Result<Wrapping, SealError> {
        if self.text.chars().count() < MIN_PASSPHRASE_CHARS {
            return Err(SealError::Refused(format!(
                "a passphrase needs at least {MIN_PASSPHRASE_CHARS} characters"
            )));
        }
        let params = match self.bound.borrow().clone() {
            Some(params) => params,
            None => {
                let (m_kib, t, p) = self.cost;
                Argon2id { salt: b64(&random::<16>()?), m_kib, t, p }
            }
        };
        let (key, id) = self.stretch(&params)?;
        let (nonce, ciphertext) = key.seal(data_key.bytes(), aad)?;
        self.bound.borrow_mut().get_or_insert_with(|| params.clone());
        Ok(Wrapping { argon2id: Some(params), ..Wrapping::new(id, nonce, ciphertext) })
    }

    fn unwrap_now(&self, wrapping: &Wrapping, aad: &[u8]) -> Result<Option<Key>, SealError> {
        let Some(params) = wrapping.argon2id.as_ref() else { return Ok(None) };
        let (key, id) = self.stretch(params)?;
        if id != wrapping.wrapper {
            return Ok(None);
        }
        let what = format!("the keyring's wrapping {id}");
        let bytes = Zeroizing::new(key.open(&wrapping.nonce, &wrapping.ciphertext, aad, &what)?);
        self.bound.borrow_mut().get_or_insert_with(|| params.clone());
        data_key(&bytes, &what).map(Some)
    }
}

impl KeyWrapper for Passphrase {
    fn describe(&self) -> String {
        "the passphrase".into()
    }

    fn wrap<'a>(
        &'a self,
        data_key: &'a Key,
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Wrapping, SealError>> {
        Box::pin(async move { self.wrap_now(data_key, &context.aad()) })
    }

    fn unwrap<'a>(
        &'a self,
        wrapping: &'a Wrapping,
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Option<Key>, SealError>> {
        Box::pin(async move { self.unwrap_now(wrapping, &context.aad()) })
    }
}

/// A stage's keyring, as stored. It holds no key in the clear.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Keyring {
    pub format: u32,
    /// The data key new rows are sealed with.
    pub active: String,
    /// The stage is being sealed (or rotated): plaintext rows are still accepted.
    pub sealing: bool,
    pub data_keys: Vec<WrappedKey>,
    /// Authenticates the fields above with the active data key.
    pub mac: String,
}

/// One data key, under each of its wrappers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKey {
    pub id: String,
    pub wrappings: Vec<Wrapping>,
}

impl Keyring {
    /// A keyring as a store keeps it.
    pub fn parse(stage: &StageAddress, stored: &[u8]) -> Result<Self, SealError> {
        serde_json::from_slice(stored)
            .map_err(|e| SealError::Invalid(format!("the keyring of {stage} is unreadable: {e}")))
    }

    /// The keyring as a store keeps it: readable JSON, holding no key in the clear.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SealError> {
        serde_json::to_vec_pretty(self).map_err(|e| SealError::Invalid(e.to_string()))
    }

    /// The ids of the wrappers of the active data key.
    pub fn wrapper_ids(&self) -> Vec<String> {
        let active = self.data_keys.iter().find(|k| k.id == self.active);
        active.map(|k| k.wrappings.iter().map(|w| w.wrapper.clone()).collect()).unwrap_or_default()
    }

    /// Whether a passphrase wraps the active data key.
    pub fn has_passphrase(&self) -> bool {
        self.wrapper_ids().iter().any(|id| id.starts_with("passphrase:"))
    }

    /// Whether nothing but key services wraps the active data key: the stage is lost with them.
    pub fn only_key_services(&self) -> bool {
        let active = self.data_keys.iter().find(|k| k.id == self.active);
        active.is_some_and(|k| k.wrappings.iter().all(|w| w.kms.is_some()))
    }

    fn mac_aad(&self, stage: &StageAddress) -> Result<Vec<u8>, SealError> {
        let fields = (self.format, &self.active, self.sealing, &self.data_keys);
        let fields = serde_json::to_vec(&fields).map_err(|e| SealError::Invalid(e.to_string()))?;
        let mut aad = format!("gesta-keyring-mac-v1\0{}\0{}\0", stage.stack_name(), stage.stage())
            .into_bytes();
        aad.extend(fields);
        Ok(aad)
    }
}

/// A keyring whose data keys are open: what seals and opens a stage's rows.
#[derive(Clone)]
pub struct OpenKeyring {
    stage: StageAddress,
    keyring: Keyring,
    keys: BTreeMap<String, Key>,
}

impl OpenKeyring {
    /// A new keyring for `stage`: a random data key wrapped by each of `wrappers`, marked as
    /// sealing until [`OpenKeyring::finish`].
    pub async fn create(
        stage: &StageAddress,
        wrappers: &[&dyn KeyWrapper],
    ) -> Result<Self, SealError> {
        stage.require_default().map_err(|e| SealError::Invalid(e.to_string()))?;
        if wrappers.is_empty() {
            return Err(SealError::NoKey("there is no key to seal the stage with".into()));
        }
        let (id, key) = ("d1".to_owned(), Key::generate()?);
        let wrappings = wrap_all(wrappers, &key, &Context { stage, data_key: &id }).await?;
        let keyring = Keyring {
            format: LOCAL_KEYRING_FORMAT,
            active: id.clone(),
            sealing: true,
            data_keys: vec![WrappedKey { id: id.clone(), wrappings }],
            mac: String::new(),
        };
        let mut open = Self { stage: stage.clone(), keyring, keys: BTreeMap::from([(id, key)]) };
        open.sign()?;
        Ok(open)
    }

    /// Open `keyring` with whichever of `wrappers` wraps its data keys, and check its marks. Each
    /// wrapper is tried in turn against every wrapping. One that is
    /// [`Unavailable`](SealError::Unavailable) is passed over: whichever opens the data key then
    /// checks every wrapping, through the keyring's `mac`.
    pub async fn open(
        stage: &StageAddress,
        keyring: Keyring,
        wrappers: &[&dyn KeyWrapper],
    ) -> Result<Self, SealError> {
        stage.require_default().map_err(|e| SealError::Invalid(e.to_string()))?;
        if keyring.format > KEYRING_FORMAT {
            return Err(SealError::Invalid(format!(
                "the keyring of {stage} is in format {}, but this version reads up to \
                 {KEYRING_FORMAT}",
                keyring.format
            )));
        }
        let holds = keyring.wrapper_ids().join(", ");
        if wrappers.is_empty() {
            return Err(SealError::NoKey(format!(
                "the state of {stage} is sealed, and no key was given: set {STATE_KEY} or \
                 {STATE_PASSPHRASE} (its keyring holds {holds})"
            )));
        }
        let mut keys = BTreeMap::new();
        for data_key in &keyring.data_keys {
            let context = Context { stage, data_key: &data_key.id };
            let (mut found, mut failures) = (None, Failures::default());
            'search: for wrapper in wrappers {
                for wrapping in &data_key.wrappings {
                    match wrapper.unwrap(wrapping, &context).await {
                        Ok(Some(key)) => {
                            found = Some(key);
                            break 'search;
                        }
                        Ok(None) => {}
                        Err(SealError::Unavailable(why)) => failures.push(why),
                        Err(SealError::Unauthentic(_)) => {
                            return Err(SealError::Unauthentic(format!(
                                "the keyring of {stage} (its wrapping {})",
                                wrapping.wrapper
                            )));
                        }
                        Err(e) => return Err(e),
                    }
                }
                failures.end(*wrapper);
            }
            let Some(key) = found else {
                if let Some(why) = failures.why() {
                    return Err(SealError::Unavailable(format!(
                        "no key opens the state of {stage} (its keyring holds {holds}): {why}"
                    )));
                }
                let tried: Vec<String> = wrappers.iter().map(|w| w.describe()).collect();
                return Err(SealError::NoKey(format!(
                    "{} does not open the keyring of {stage}, which holds {holds}",
                    tried.join(" or ")
                )));
            };
            keys.insert(data_key.id.clone(), key);
        }
        let open = Self { stage: stage.clone(), keyring, keys };
        open.verify()?;
        Ok(open)
    }

    pub fn keyring(&self) -> &Keyring {
        &self.keyring
    }

    /// What seals and opens rows now: with the active data key, opening rows under any data key
    /// the keyring holds, and plaintext rows while it is sealing.
    pub fn sealer(&self) -> Sealer {
        Sealer::new(&self.stage, self.keys.clone(), &self.keyring.active, self.keyring.sealing)
    }

    /// Whether sealing or a rotation is unfinished: rows may be plaintext, or under an old key.
    pub fn needs_finish(&self) -> bool {
        self.keyring.sealing || self.keyring.data_keys.len() > 1
    }

    /// Mark sealing done and drop every data key but the active one. Call it once every row has
    /// been re-sealed with the active key.
    pub fn finish(&mut self) -> Result<(), SealError> {
        let active = self.keyring.active.clone();
        self.keyring.sealing = false;
        self.keyring.data_keys.retain(|k| k.id == active);
        self.keys.retain(|id, _| *id == active);
        self.sign()
    }

    /// Wrap every data key under each of `wrappers` too. If any of them fails, nothing changes.
    pub async fn add(&mut self, wrappers: &[&dyn KeyWrapper]) -> Result<(), SealError> {
        self.rewrap(wrappers, true).await
    }

    /// Wrap every data key under `wrappers` only. If any of them fails, nothing changes.
    pub async fn replace(&mut self, wrappers: &[&dyn KeyWrapper]) -> Result<(), SealError> {
        if wrappers.is_empty() {
            return Err(SealError::Refused("there is no key to rewrap the data key with".into()));
        }
        self.rewrap(wrappers, false).await
    }

    async fn rewrap(&mut self, wrappers: &[&dyn KeyWrapper], keep: bool) -> Result<(), SealError> {
        let mut data_keys = Vec::with_capacity(self.keyring.data_keys.len());
        for old in &self.keyring.data_keys {
            let key = self.keys.get(&old.id).ok_or_else(|| missing(&old.id))?;
            let context = Context { stage: &self.stage, data_key: &old.id };
            let mut wrappings = if keep { old.wrappings.clone() } else { Vec::new() };
            for new in wrap_all(wrappers, key, &context).await? {
                wrappings.retain(|w| w.wrapper != new.wrapper);
                wrappings.push(new);
            }
            data_keys.push(WrappedKey { id: old.id.clone(), wrappings });
        }
        self.keyring.data_keys = data_keys;
        self.sign()
    }

    /// Drop the wrappings by wrapper `id`. Refused if it would leave a data key unwrapped.
    pub fn remove(&mut self, id: &str) -> Result<(), SealError> {
        let holds = |k: &WrappedKey| k.wrappings.iter().any(|w| w.wrapper == id);
        if !self.keyring.data_keys.iter().any(holds) {
            return Err(SealError::Refused(format!(
                "the keyring of {} holds no wrapping {id}; it holds {}",
                self.stage,
                self.keyring.wrapper_ids().join(", ")
            )));
        }
        if self.keyring.data_keys.iter().any(|k| k.wrappings.iter().all(|w| w.wrapper == id)) {
            return Err(SealError::Refused(format!(
                "{id} is the only key that opens the state of {}; add another first",
                self.stage
            )));
        }
        for data_key in &mut self.keyring.data_keys {
            data_key.wrappings.retain(|w| w.wrapper != id);
        }
        self.sign()
    }

    /// Start a rotation: a new data key, wrapped by the same wrappers as the active one, becomes
    /// active. Every one of the active key's wrappings must be opened by one of `wrappers`.
    /// Old rows still open until [`OpenKeyring::finish`].
    pub async fn rotate(&mut self, wrappers: &[&dyn KeyWrapper]) -> Result<(), SealError> {
        if self.needs_finish() {
            return Err(SealError::Refused(format!(
                "the keyring of {} has unfinished sealing or rotation; finish it first",
                self.stage
            )));
        }
        let active = self.keyring.active.clone();
        let context = Context { stage: &self.stage, data_key: &active };
        let current = self.keyring.data_keys.iter().find(|k| k.id == active);
        let current = current.ok_or_else(|| missing(&active))?;
        let mut covering: Vec<usize> = Vec::new();
        for wrapping in &current.wrappings {
            let (mut found, mut failures) = (None, Failures::default());
            for (i, wrapper) in wrappers.iter().enumerate() {
                match wrapper.unwrap(wrapping, &context).await {
                    Ok(Some(_)) => {
                        found = Some(i);
                        break;
                    }
                    Ok(None) => {}
                    Err(SealError::Unavailable(why)) => failures.push(why),
                    Err(e) => return Err(e),
                }
            }
            match found {
                Some(i) if !covering.contains(&i) => covering.push(i),
                Some(_) => {}
                None => {
                    let needs = format!(
                        "rotating the data key needs every key that wraps it, and nothing given \
                         opens {}",
                        wrapping.wrapper
                    );
                    return Err(match failures.why() {
                        Some(why) => SealError::Unavailable(format!("{needs}: {why}")),
                        None => SealError::Refused(needs),
                    });
                }
            }
        }
        let next = self.keyring.data_keys.iter().filter_map(|k| k.id.strip_prefix('d'));
        let next = next.filter_map(|n| n.parse::<u64>().ok()).max().unwrap_or(0) + 1;
        let (id, key) = (format!("d{next}"), Key::generate()?);
        let covering: Vec<&dyn KeyWrapper> =
            covering.iter().filter_map(|&i| wrappers.get(i).copied()).collect();
        let context = Context { stage: &self.stage, data_key: &id };
        let wrappings = wrap_all(&covering, &key, &context).await?;
        self.keyring.data_keys.push(WrappedKey { id: id.clone(), wrappings });
        self.keyring.active = id.clone();
        self.keys.insert(id, key);
        self.sign()
    }

    fn active_key(&self) -> Result<&Key, SealError> {
        self.keys.get(&self.keyring.active).ok_or_else(|| missing(&self.keyring.active))
    }

    /// Settle the format its wrappings need, and authenticate the fields.
    fn sign(&mut self) -> Result<(), SealError> {
        let mut wrappings = self.keyring.data_keys.iter().flat_map(|k| &k.wrappings);
        let services = wrappings.any(|w| w.kms.is_some());
        self.keyring.format = if services { KEYRING_FORMAT } else { LOCAL_KEYRING_FORMAT };
        let aad = self.keyring.mac_aad(&self.stage)?;
        let (nonce, tag) = self.active_key()?.seal(b"", &aad)?;
        self.keyring.mac = format!("{nonce}.{tag}");
        Ok(())
    }

    fn verify(&self) -> Result<(), SealError> {
        let what = format!("the keyring of {}", self.stage);
        let (nonce, tag) = self.keyring.mac.split_once('.').unwrap_or(("", ""));
        let aad = self.keyring.mac_aad(&self.stage)?;
        self.active_key()?.open(nonce, tag, &aad, &what).map(|_| ())
    }
}

/// `data_key` under each of `wrappers`, or the first failure.
async fn wrap_all(
    wrappers: &[&dyn KeyWrapper],
    data_key: &Key,
    context: &Context<'_>,
) -> Result<Vec<Wrapping>, SealError> {
    let mut wrappings = Vec::with_capacity(wrappers.len());
    for wrapper in wrappers {
        wrappings.push(wrapper.wrap(data_key, context).await?);
    }
    Ok(wrappings)
}

/// Why no wrapper opened a data key, when at least one could not do its part.
#[derive(Default)]
struct Failures {
    reasons: Vec<String>,
    /// Reasons the wrapper being tried has given.
    here: usize,
    unavailable: bool,
}

impl Failures {
    fn push(&mut self, why: String) {
        self.unavailable = true;
        self.here += 1;
        if !self.reasons.contains(&why) {
            self.reasons.push(why);
        }
    }

    /// `wrapper` has been tried against every wrapping.
    fn end(&mut self, wrapper: &dyn KeyWrapper) {
        if std::mem::take(&mut self.here) == 0 {
            self.reasons.push(format!("{} is not among them", wrapper.describe()));
        }
    }

    fn why(&self) -> Option<String> {
        self.unavailable.then(|| self.reasons.join("; "))
    }
}

/// What opening a stage did about sealing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sealing {
    /// The stage is plaintext: it has no keyring, and no key was given.
    Plain,
    /// The stage was sealed, and a key given opened it.
    Sealed,
    /// The stage was empty, or plaintext and sealing was asked for (or being sealed when a run
    /// stopped), a key was given, and opening sealed it.
    SealedNow,
}

/// Open `stage` under its lock, and check that every row opens.
///
/// With `wrappers` given, an empty stage with no keyring is sealed in one write. A stage with
/// plaintext rows is sealed only when `seal` asks for it, and refused otherwise: a sealed stage
/// whose keyring was removed and whose rows were replaced looks exactly like one never sealed,
/// so sealing whatever it holds would accept forged rows. Sealing writes the keyring marked
/// `sealing`, each row sealed, then the keyring unmarked. Any run finishes sealing or a
/// rotation that a crash interrupted.
pub(crate) async fn open_stage<S: StateStore>(
    store: &S,
    stage: &StageAddress,
    wrappers: &[&dyn KeyWrapper],
    seal: bool,
) -> Result<(Option<OpenKeyring>, Sealing), StoreError> {
    let stored = store.list(stage).await?;
    let (mut ring, sealing, fresh) = match store.keyring(stage).await? {
        None if wrappers.is_empty() => (None, Sealing::Plain, false),
        None if stored.is_empty() || seal => {
            (Some(OpenKeyring::create(stage, wrappers).await?), Sealing::SealedNow, true)
        }
        None => {
            // A sealed row reports its missing keyring before the stage is refused.
            let codec = Codec::new(stage, None);
            for (fqn, bytes) in &stored {
                codec.decode(fqn, bytes)?;
            }
            return Err(SealError::Refused(format!(
                "the state of {stage} is not sealed, but a key was given: seal its {} rows \
                 explicitly, with state seal. If it was sealed before, its keyring was removed \
                 and its rows cannot be trusted",
                stored.len()
            ))
            .into());
        }
        Some(bytes) => {
            let keyring = Keyring::parse(stage, &bytes)?;
            let sealing = if keyring.sealing { Sealing::SealedNow } else { Sealing::Sealed };
            (Some(OpenKeyring::open(stage, keyring, wrappers).await?), sealing, false)
        }
    };
    // Every row must open before anything is written.
    let codec = Codec::new(stage, ring.as_ref().map(OpenKeyring::sealer));
    let mut rows = Vec::with_capacity(stored.len());
    for (fqn, bytes) in &stored {
        rows.push((fqn, bytes, codec.decode(fqn, bytes)?));
    }
    let Some(ring_ref) = ring.as_mut() else { return Ok((None, sealing)) };
    if fresh {
        if rows.is_empty() {
            // Nothing to convert: the keyring is written finished, in one write.
            ring_ref.finish()?;
        }
        store.put_keyring(stage, &ring_ref.keyring().to_bytes()?).await?;
    }
    if ring_ref.needs_finish() {
        finish_stage(store, stage, ring_ref).await?;
    }
    Ok((ring, sealing))
}

/// Finish sealing or a rotation: seal each row that is plaintext or under an old data key with
/// the active one, then each such entry of the version log (in place, unlogged), then write the
/// keyring finished, which drops the old keys. Every step can be repeated, so a crash anywhere
/// converges on the next locked run.
pub(crate) async fn finish_stage<S: StateStore>(
    store: &S,
    stage: &StageAddress,
    ring: &mut OpenKeyring,
) -> Result<(), StoreError> {
    let sealer = ring.sealer();
    let codec = Codec::new(stage, Some(ring.sealer()));
    for (fqn, bytes) in store.list(stage).await? {
        if sealer.needs_reseal(&bytes) {
            let row = codec.decode(&fqn, &bytes)?;
            store.put(stage, &fqn, &codec.encode(&row)?).await?;
        }
    }
    if let Some(bytes) = store.outputs(stage).await?
        && sealer.needs_reseal(&bytes)
    {
        let opened = sealer.open(OUTPUTS_NAME, &bytes)?;
        store.put_outputs(stage, &sealer.seal(OUTPUTS_NAME, &opened)?).await?;
    }
    // The log holds every row as it was written: once the old key is dropped, it opens none.
    let mut before = None;
    while let Some(page) = store.history(stage, before, crate::history::PAGE).await? {
        for entry in &page.entries {
            if !matches!(entry.op, Op::Put | Op::Outputs) {
                continue;
            }
            let (Some(name), Some(bytes)) = (&entry.fqn, &entry.bytes) else { continue };
            if sealer.needs_reseal(bytes) {
                let opened = sealer.open(name, bytes)?;
                store.reseal_entry(stage, entry.seq, &sealer.seal(name, &opened)?).await?;
            }
        }
        match page.next {
            Some(next) => before = Some(next),
            None => break,
        }
    }
    ring.finish()?;
    store.put_keyring(stage, &ring.keyring().to_bytes()?).await
}

/// Read `stage`'s rows without its lock, writing nothing: rows of a stage being sealed or rotated
/// open as they are.
pub(crate) async fn read_stage<S: StateStore>(
    store: &S,
    stage: &StageAddress,
    wrappers: &[&dyn KeyWrapper],
) -> Result<Vec<ResourceState>, StoreError> {
    stage.require_default()?;
    let ring = match store.keyring(stage).await? {
        None => None,
        Some(bytes) => {
            Some(OpenKeyring::open(stage, Keyring::parse(stage, &bytes)?, wrappers).await?)
        }
    };
    let codec = Codec::new(stage, ring.as_ref().map(OpenKeyring::sealer));
    let stored = store.list(stage).await?;
    stored.iter().map(|(fqn, bytes)| codec.decode(fqn, bytes)).collect()
}

fn missing(data_key: &str) -> SealError {
    SealError::Invalid(format!("the keyring names data key {data_key}, but does not hold it"))
}

/// Seals rows with the active data key, and opens rows sealed with any data key it holds.
pub struct Sealer {
    stack: String,
    stage: String,
    keys: BTreeMap<String, Key>,
    active: String,
    accept_plaintext: bool,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    sealed: u32,
    dek: String,
    nonce: String,
    ciphertext: String,
}

impl Sealer {
    pub(crate) fn new(
        stage: &StageAddress,
        keys: BTreeMap<String, Key>,
        active: &str,
        accept_plaintext: bool,
    ) -> Self {
        Self {
            stack: stage.stack_name().to_owned(),
            stage: stage.stage().to_owned(),
            keys,
            active: active.to_owned(),
            accept_plaintext,
        }
    }

    fn aad(&self, fqn: &str) -> Vec<u8> {
        format!("gesta-state-v1\0{}\0{}\0{fqn}", self.stack, self.stage).into_bytes()
    }

    /// Row `fqn`'s JSON as a sealed envelope: `{"sealed":1,"dek","nonce","ciphertext"}`.
    pub fn seal(&self, fqn: &str, row: &[u8]) -> Result<Vec<u8>, SealError> {
        let key = self.keys.get(&self.active).ok_or_else(|| missing(&self.active))?;
        let (nonce, ciphertext) = key.seal(row, &self.aad(fqn))?;
        let envelope =
            Envelope { sealed: ENVELOPE_FORMAT, dek: self.active.clone(), nonce, ciphertext };
        serde_json::to_vec(&envelope).map_err(|e| SealError::Invalid(e.to_string()))
    }

    /// Whether a stored row must be sealed again to finish sealing or a rotation: it is
    /// plaintext, or sealed with a data key other than the active one.
    pub fn needs_reseal(&self, stored: &[u8]) -> bool {
        #[derive(Deserialize)]
        struct Probe {
            dek: Option<String>,
        }
        let dek = serde_json::from_slice::<Probe>(stored).ok().and_then(|p| p.dek);
        dek.is_none_or(|dek| dek != self.active)
    }

    /// Row `fqn`'s JSON from what is stored: a sealed envelope, or plaintext while sealing.
    pub fn open(&self, fqn: &str, stored: &[u8]) -> Result<Vec<u8>, SealError> {
        #[derive(Deserialize)]
        struct Probe {
            sealed: Option<u32>,
        }
        let what = format!("the row {fqn} of {}/{}", self.stack, self.stage);
        let probe: Probe = serde_json::from_slice(stored)
            .map_err(|_| SealError::Invalid(format!("{what} is not JSON")))?;
        match probe.sealed {
            None if self.accept_plaintext => Ok(stored.to_vec()),
            None => Err(SealError::Plaintext(what)),
            Some(ENVELOPE_FORMAT) => {
                let envelope: Envelope = serde_json::from_slice(stored)
                    .map_err(|_| SealError::Invalid(format!("{what} is not a sealed row")))?;
                let Some(key) = self.keys.get(&envelope.dek) else {
                    return Err(SealError::Unauthentic(format!(
                        "{what} (sealed with data key {}, which the keyring does not hold)",
                        envelope.dek
                    )));
                };
                key.open(&envelope.nonce, &envelope.ciphertext, &self.aad(fqn), &what)
            }
            Some(format) => Err(SealError::Invalid(format!(
                "{what} is sealed in format {format}, but this version reads up to \
                 {ENVELOPE_FORMAT}"
            ))),
        }
    }
}

impl fmt::Debug for Sealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sealer")
            .field("stage", &format_args!("{}/{}", self.stack, self.stage))
            .field("keys", &self.keys.keys().collect::<Vec<_>>())
            .field("active", &self.active)
            .field("accept_plaintext", &self.accept_plaintext)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use pollster::FutureExt as _;

    use super::*;

    fn stage(name: &str) -> StageAddress {
        StageAddress::in_default("app", name).unwrap()
    }

    /// A passphrase cheap enough to stretch in every test.
    fn passphrase(text: &str) -> Passphrase {
        Passphrase::with_cost(text, 256, 1, 1)
    }

    fn key() -> StateKey {
        StateKey::new(Key::generate().unwrap())
    }

    /// `text` with its first character changed.
    fn flip_first(text: &str) -> String {
        let flipped = if text.starts_with('A') { "B" } else { "A" };
        format!("{flipped}{}", &text[1..])
    }

    const ROW: &[u8] = br#"{"format":1,"fqn":"photos","resource_type":"Test.Bucket"}"#;

    #[test]
    fn keys_read_as_base64url_and_have_stable_ids() {
        let key = Key::generate().unwrap();
        let text = key.encode();
        assert_eq!(text.len(), 43, "{text}");
        assert!(text.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        let again = StateKey::new(Key::parse(&text).unwrap());
        assert_eq!(again.id(), StateKey::new(key).id());
        assert!(again.id().starts_with("key:") && again.id().len() == 4 + 16, "{}", again.id());
        assert_eq!(StateKey::new(Key::parse(&format!("{text}=")).unwrap()).id(), again.id());
        for bad in ["", "c2hvcnQ", "not base64 at all!", &format!("{text}AAAA")] {
            assert!(matches!(Key::parse(bad), Err(SealError::Invalid(_))), "{bad:?}");
        }
    }

    #[test]
    fn a_keyring_opens_with_any_of_its_wrappers() {
        let (key, pass) = (key(), passphrase("correct horse"));
        let made = OpenKeyring::create(&stage("dev"), &[&key, &pass]).block_on().unwrap();
        let sealed = made.sealer().seal("photos", ROW).unwrap();
        let ids = made.keyring().wrapper_ids();
        assert_eq!(ids.len(), 2, "{ids:?}");
        assert!(ids[0].starts_with("key:") && ids[1].starts_with("passphrase:"), "{ids:?}");

        for wrapper in [&key as &dyn KeyWrapper, &passphrase("correct horse")] {
            let open = OpenKeyring::open(&stage("dev"), made.keyring().clone(), &[wrapper])
                .block_on()
                .unwrap();
            assert_eq!(open.sealer().open("photos", &sealed).unwrap(), ROW);
        }
    }

    #[test]
    fn a_wrong_key_or_passphrase_opens_nothing() {
        let made = OpenKeyring::create(&stage("dev"), &[&key(), &passphrase("the right one")])
            .block_on()
            .unwrap();
        for wrong in [&key() as &dyn KeyWrapper, &passphrase("wrong")] {
            let error = OpenKeyring::open(&stage("dev"), made.keyring().clone(), &[wrong])
                .block_on()
                .err()
                .unwrap();
            assert!(matches!(error, SealError::NoKey(_)), "{error}");
            let text = error.to_string();
            for id in made.keyring().wrapper_ids() {
                assert!(text.contains(&id), "{text}");
            }
        }
    }

    #[test]
    fn a_keyring_moved_to_another_stage_fails_authentication() {
        let key = key();
        let made = OpenKeyring::create(&stage("dev"), &[&key]).block_on().unwrap();
        let error =
            OpenKeyring::open(&stage("prod"), made.keyring().clone(), &[&key]).block_on().err();
        assert!(matches!(error, Some(SealError::Unauthentic(_))), "{error:?}");
    }

    #[test]
    fn the_keyring_s_marks_and_wrappings_are_authenticated() {
        let key = key();
        let mut made = OpenKeyring::create(&stage("dev"), &[&key, &passphrase("a passphrase")])
            .block_on()
            .unwrap();
        made.finish().unwrap();
        let good = made.keyring().clone();
        assert!(!good.sealing);
        let changes: [&dyn Fn(&mut Keyring); 3] =
            [&|k| k.sealing = true, &|k| k.data_keys[0].wrappings.truncate(1), &|k| {
                k.mac = flip_first(&good.mac)
            }];
        for change in changes {
            let mut keyring = good.clone();
            change(&mut keyring);
            let error = OpenKeyring::open(&stage("dev"), keyring, &[&key]).block_on().err();
            assert!(matches!(error, Some(SealError::Unauthentic(_))), "{error:?}");
        }
        OpenKeyring::open(&stage("dev"), good, &[&key]).block_on().unwrap();
    }

    #[test]
    fn a_row_opens_only_under_its_own_fqn_and_stage_and_untouched() {
        let key = key();
        let made = OpenKeyring::create(&stage("dev"), &[&key]).block_on().unwrap();
        let sealer = made.sealer();
        let sealed = sealer.seal("photos", ROW).unwrap();
        let text = String::from_utf8(sealed.clone()).unwrap();
        assert!(text.starts_with(r#"{"sealed":1,"dek":"d1","nonce":""#), "{text}");
        assert!(!text.contains("photos") && !text.contains("Bucket"), "{text}");

        let moved = sealer.open("thumbs", &sealed);
        assert!(matches!(moved, Err(SealError::Unauthentic(_))), "{moved:?}");
        // The same data key under another stage's name.
        let elsewhere = Sealer::new(&stage("prod"), made.keys.clone(), "d1", false);
        let moved = elsewhere.open("photos", &sealed);
        assert!(matches!(moved, Err(SealError::Unauthentic(_))), "{moved:?}");
        let mut envelope: serde_json::Value = serde_json::from_slice(&sealed).unwrap();
        envelope["ciphertext"] = flip_first(envelope["ciphertext"].as_str().unwrap()).into();
        let tampered = sealer.open("photos", &serde_json::to_vec(&envelope).unwrap());
        assert!(matches!(tampered, Err(SealError::Unauthentic(_))), "{tampered:?}");
    }

    #[test]
    fn plaintext_rows_are_accepted_only_while_sealing() {
        let mut made = OpenKeyring::create(&stage("dev"), &[&key()]).block_on().unwrap();
        assert!(made.keyring().sealing && made.needs_finish());
        assert_eq!(made.sealer().open("photos", ROW).unwrap(), ROW);
        made.finish().unwrap();
        assert!(!made.needs_finish());
        let refused = made.sealer().open("photos", ROW);
        assert!(matches!(refused, Err(SealError::Plaintext(_))), "{refused:?}");
    }

    #[test]
    fn wrappings_are_added_removed_and_replaced() {
        let (old, new) = (key(), key());
        let mut ring = OpenKeyring::create(&stage("dev"), &[&old]).block_on().unwrap();
        ring.add(&[&new]).block_on().unwrap();
        OpenKeyring::open(&stage("dev"), ring.keyring().clone(), &[&new]).block_on().unwrap();
        ring.remove(old.id()).unwrap();
        assert!(
            OpenKeyring::open(&stage("dev"), ring.keyring().clone(), &[&old]).block_on().is_err()
        );
        let last = ring.remove(new.id());
        assert!(matches!(last, Err(SealError::Refused(_))), "{last:?}");
        assert!(matches!(ring.remove("key:0000000000000000"), Err(SealError::Refused(_))));

        let pass = passphrase("team passphrase");
        ring.replace(&[&pass]).block_on().unwrap();
        assert_eq!(ring.keyring().wrapper_ids().len(), 1);
        assert!(
            OpenKeyring::open(&stage("dev"), ring.keyring().clone(), &[&new]).block_on().is_err()
        );
        OpenKeyring::open(&stage("dev"), ring.keyring().clone(), &[&passphrase("team passphrase")])
            .block_on()
            .unwrap();
    }

    #[test]
    fn rotation_opens_old_rows_until_it_finishes() {
        let (key, pass) = (key(), passphrase("team passphrase"));
        let mut ring = OpenKeyring::create(&stage("dev"), &[&key, &pass]).block_on().unwrap();
        ring.finish().unwrap();
        let before = ring.sealer().seal("photos", ROW).unwrap();
        let ids = ring.keyring().wrapper_ids();

        // Every wrapping of the active key must be reproducible.
        let partial = ring.rotate(&[&key]).block_on();
        assert!(
            matches!(partial, Err(SealError::Refused(ref m)) if m.contains(&ids[1])),
            "{partial:?}"
        );

        ring.rotate(&[&key, &passphrase("team passphrase")]).block_on().unwrap();
        assert_eq!(ring.keyring().active, "d2");
        assert!(ring.needs_finish());
        assert_eq!(ring.sealer().open("photos", &before).unwrap(), ROW);
        let after = ring.sealer().seal("photos", ROW).unwrap();
        assert!(String::from_utf8(after.clone()).unwrap().contains(r#""dek":"d2""#));
        // The new key is wrapped like the old one, under the same ids.
        assert_eq!(ring.keyring().wrapper_ids(), ids);

        ring.finish().unwrap();
        assert_eq!(ring.keyring().data_keys.len(), 1);
        assert_eq!(ring.sealer().open("photos", &after).unwrap(), ROW);
        let gone = ring.sealer().open("photos", &before);
        assert!(matches!(gone, Err(SealError::Unauthentic(_))), "{gone:?}");
        OpenKeyring::open(&stage("dev"), ring.keyring().clone(), &[&passphrase("team passphrase")])
            .block_on()
            .unwrap();
    }

    #[test]
    fn a_new_passphrase_needs_eight_characters() {
        let short = OpenKeyring::create(&stage("dev"), &[&passphrase("seven c")]).block_on();
        assert!(matches!(short, Err(SealError::Refused(ref m)) if m.contains("8 characters")));
        let made =
            OpenKeyring::create(&stage("dev"), &[&passphrase("eight ch")]).block_on().unwrap();
        // Opening checks nothing but the passphrase itself.
        let wrong = OpenKeyring::open(&stage("dev"), made.keyring().clone(), &[&passphrase("x")])
            .block_on();
        assert!(matches!(wrong, Err(SealError::NoKey(_))));
    }

    #[test]
    fn a_passphrase_is_stretched_with_argon2id_at_its_default_cost() {
        let made = OpenKeyring::create(&stage("dev"), &[&Passphrase::new("long and secret")])
            .block_on()
            .unwrap();
        let wrapping = &made.keyring().data_keys[0].wrappings[0];
        let params = wrapping.argon2id.as_ref().unwrap();
        assert_eq!((params.m_kib, params.t, params.p), (65536, 3, 1));
        OpenKeyring::open(
            &stage("dev"),
            made.keyring().clone(),
            &[&Passphrase::new("long and secret")],
        )
        .block_on()
        .unwrap();
    }
}
