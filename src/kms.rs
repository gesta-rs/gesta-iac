//! Key services: a stage's data keys wrapped under a key that a service holds and never gives out.
//!
//! A service (AWS KMS, Google Cloud KMS, HashiCorp Vault) implements [`KeyService`]: encrypt and
//! decrypt a few bytes under one named key. [`Kms`] makes a [`KeyWrapper`] of it, and holds every
//! rule about which wrappings are trusted, so services cannot differ on them:
//!
//! - **It asks only the key its program names.** The key a wrapping records never chooses one:
//!   someone who can write the store could otherwise name a key of their own.
//! - **It binds the wrapping itself.** The service encrypts the data key together with a hash of
//!   the stack, the stage and the data key's id, which is checked after decrypting.
//! - **It unwraps what it wrapped**, before the keyring is written, so a key that may encrypt and
//!   not decrypt never becomes a stage's only one.
//! - **A service's refusal proves nothing.** It is [`SealError::Unavailable`], and another key may
//!   still open the stage. The keyring's `mac` then checks every wrapping.

use std::cell::RefCell;

use sha2::{Digest, Sha256};
/// Bytes wiped from memory when dropped: what a service decrypted.
pub use zeroize::Zeroizing;

use crate::seal::{
    Context, Key, KeyWrapper, KmsKey, SealError, Wrapping, b64, data_key, fingerprint, unb64,
};
use crate::secrets::{LocalBoxFuture, redact};

/// One key of a key service.
///
/// Implement it for a service gesta has no crate for. [`Http`](crate::http::Http) sends requests
/// with a timeout, retries and redacted errors.
///
/// ```ignore
/// Runner::new("bank", providers).key_wrappers(|_stage| vec![MyService::new("state").into()])
/// ```
pub trait KeyService {
    /// Names the service in wrapper ids: `aws-kms`, `gcp-kms`, `vault-transit`. Lowercase, and
    /// never changed once a stage is sealed with it.
    fn service(&self) -> &'static str;

    /// The key as the program names it, for errors: `AWS KMS key alias/gesta-state`.
    fn describe(&self) -> String;

    /// The key's full name, if the program names it in full and that name never changes. [`Kms`]
    /// then passes over other keys' wrappings without a request.
    fn key(&self) -> Option<String> {
        None
    }

    /// Read credentials and settings from the run's secret sources, before the first use. It does
    /// no other I/O and cannot fail: a service that lacks what it needs answers
    /// [`ServiceError::Unavailable`] when it is used.
    fn prepare(&mut self, secrets: &dyn Fn(&str) -> Option<String>) {
        let _ = secrets;
    }

    /// Encrypt `plaintext` (64 bytes) under the key. Pass `context` as authenticated data where
    /// the service takes it.
    fn encrypt<'a>(
        &'a self,
        plaintext: &'a [u8],
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Encrypted, ServiceError>>;

    /// Decrypt what [`encrypt`](Self::encrypt) made, or `Ok(None)` if the service says that
    /// another key made it.
    ///
    /// Ask only the key the program names. `encrypted.key` and `encrypted.version` come from the
    /// store, where someone may have changed them.
    fn decrypt<'a>(
        &'a self,
        encrypted: &'a Encrypted,
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Option<Zeroizing<Vec<u8>>>, ServiceError>>;
}

/// What a service made of a plaintext.
///
/// ```
/// use gesta_iac::kms::Encrypted;
///
/// let made = Encrypted::new("keys/state", b"sealed".as_slice()).version("7".to_owned());
/// assert_eq!((made.key.as_str(), made.version.as_deref()), ("keys/state", Some("7")));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Encrypted {
    /// The key's full name as the service reports it, without a version. Not secret.
    pub key: String,
    /// The version of the key that encrypted, where a person would want it.
    pub version: Option<String>,
    pub ciphertext: Vec<u8>,
}

impl Encrypted {
    /// A ciphertext and the full name of the key that made it, with no version.
    pub fn new(key: impl Into<String>, ciphertext: impl Into<Vec<u8>>) -> Self {
        Self { key: key.into(), version: None, ciphertext: ciphertext.into() }
    }

    /// Record the version of the key that encrypted, if the service told it.
    #[must_use]
    pub fn version(mut self, version: impl Into<Option<String>>) -> Self {
        self.version = version.into();
        self
    }
}

/// Why a service did not encrypt or decrypt. Messages never hold a credential or a plaintext.
///
/// A later version may add a reason, so a `match` outside this crate needs a `_` arm.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ServiceError {
    /// It could not be asked: no credentials, a refused one, no permission, a disabled key, an
    /// outage.
    #[error("{0}")]
    Unavailable(String),
    /// It refused the ciphertext, without saying whether another key made it or it was changed.
    #[error("{0}")]
    Refused(String),
}

/// A key service's key as a key-encryption key. Its id is the service's name and 16 hex digits of
/// a hash of the key's full name, so two names of one key (an alias, an ARN) give one id.
pub struct Kms<S> {
    service: S,
    /// Data keys already unwrapped in this run, by wrapping and context.
    opened: RefCell<Vec<Opened>>,
}

struct Opened {
    wrapping: Wrapping,
    aad: Vec<u8>,
    key: Key,
}

impl<S: KeyService> Kms<S> {
    pub fn new(service: S) -> Self {
        Self { service, opened: RefCell::default() }
    }

    fn id(&self, key: &str) -> String {
        let service = self.service.service();
        let id = fingerprint(b"gesta-state-kms-v1\0", format!("{service}\0{key}").as_bytes());
        format!("{service}:{id}")
    }

    fn unavailable(&self, why: impl std::fmt::Display) -> SealError {
        SealError::Unavailable(redact(&format!("{} {why}", self.service.describe())))
    }

    async fn wrap_checked(
        &self,
        data_key: &Key,
        context: &Context<'_>,
    ) -> Result<Wrapping, SealError> {
        let mut plaintext = Zeroizing::new(Vec::with_capacity(PLAINTEXT_LEN));
        plaintext.extend_from_slice(data_key.bytes());
        plaintext.extend_from_slice(&binding(context));
        let made = self.service.encrypt(&plaintext, context).await.map_err(|e| match e {
            ServiceError::Unavailable(why) => {
                self.unavailable(format_args!("could not be asked: {why}"))
            }
            ServiceError::Refused(why) => {
                self.unavailable(format_args!("refused to wrap the data key: {why}"))
            }
        })?;
        let wrapping = Wrapping {
            kms: Some(KmsKey::new(&made.key, made.version)),
            ..Wrapping::new(self.id(&made.key), "", b64(&made.ciphertext))
        };
        // Exactly what a later run will do with it, before anything depends on it.
        let failed = |why: String| {
            self.unavailable(format_args!(
                "wrapped the data key, but cannot unwrap it, so the keyring was not changed: {why}"
            ))
        };
        match self.unwrap_now(&wrapping, context).await {
            Ok(Some(again)) if again.bytes() == data_key.bytes() => Ok(wrapping),
            Ok(Some(_)) => Err(failed("it answered another plaintext".into())),
            Ok(None) => Err(failed("it answered for another key".into())),
            Err(e) => Err(failed(e.to_string())),
        }
    }

    async fn unwrap_now(
        &self,
        wrapping: &Wrapping,
        context: &Context<'_>,
    ) -> Result<Option<Key>, SealError> {
        let Some(kms) = &wrapping.kms else { return Ok(None) };
        let service = wrapping.wrapper.split_once(':').map(|(service, _)| service);
        if service != Some(self.service.service()) {
            return Ok(None);
        }
        if self.service.key().is_some_and(|key| key != kms.key) {
            return Ok(None);
        }
        let aad = context.aad();
        let known = |o: &&Opened| o.wrapping == *wrapping && o.aad == aad;
        if let Some(opened) = self.opened.borrow().iter().find(known) {
            return Ok(Some(opened.key.clone()));
        }
        let what = format!("the keyring's wrapping {}", wrapping.wrapper);
        let encrypted = Encrypted {
            key: kms.key.clone(),
            version: kms.version.clone(),
            ciphertext: unb64(&wrapping.ciphertext, &what)?,
        };
        let plaintext = match self.service.decrypt(&encrypted, context).await {
            Ok(Some(plaintext)) => plaintext,
            Ok(None) => return Ok(None),
            Err(ServiceError::Unavailable(why)) => {
                return Err(self.unavailable(format_args!("could not be asked: {why}")));
            }
            Err(ServiceError::Refused(why)) => {
                let id = &wrapping.wrapper;
                return Err(self.unavailable(format_args!("refused the wrapping {id}: {why}")));
            }
        };
        // The key that made this is ours, so anything else wrong with it is tampering.
        let unauthentic = || SealError::Unauthentic(what.clone());
        let (key, bound) = plaintext.split_at_checked(32).ok_or_else(unauthentic)?;
        if bound != binding(context) {
            return Err(unauthentic());
        }
        let key = data_key(key, &what)?;
        let wrapping = wrapping.clone();
        self.opened.borrow_mut().push(Opened { wrapping, aad, key: key.clone() });
        Ok(Some(key))
    }
}

/// The bytes a service encrypts: a data key and its [`binding`].
const PLAINTEXT_LEN: usize = 64;

/// What ties a wrapped data key to its stage and id, whatever the service authenticates.
fn binding(context: &Context<'_>) -> [u8; 32] {
    Sha256::new().chain_update(b"gesta-kms-v1\0").chain_update(context.aad()).finalize().into()
}

impl<S: KeyService> KeyWrapper for Kms<S> {
    fn describe(&self) -> String {
        self.service.describe()
    }

    fn prepare(&mut self, secrets: &dyn Fn(&str) -> Option<String>) {
        self.service.prepare(secrets);
    }

    fn wrap<'a>(
        &'a self,
        data_key: &'a Key,
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Wrapping, SealError>> {
        Box::pin(self.wrap_checked(data_key, context))
    }

    fn unwrap<'a>(
        &'a self,
        wrapping: &'a Wrapping,
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Option<Key>, SealError>> {
        Box::pin(self.unwrap_now(wrapping, context))
    }
}

impl<S: KeyService + 'static> From<S> for Box<dyn KeyWrapper> {
    fn from(service: S) -> Self {
        Box::new(Kms::new(service))
    }
}
