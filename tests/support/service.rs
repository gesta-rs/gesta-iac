//! A key service in memory: keys behind aliases, what it encrypted, and faults on any call.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;

use gesta_iac::kms::{Encrypted, KeyService, Kms, ServiceError, Zeroizing};
use gesta_iac::seal::Context;
use gesta_iac::secrets::LocalBoxFuture;

use super::When;

/// What one ciphertext holds.
struct Held {
    key: String,
    aad: Vec<u8>,
    plaintext: Vec<u8>,
}

/// The service. Its ciphertexts are names of what it holds, so a changed one holds nothing.
pub struct Service {
    /// Full key names by alias: `state` is `keys/state`.
    pub aliases: RefCell<BTreeMap<String, String>>,
    held: RefCell<BTreeMap<Vec<u8>, Held>>,
    /// Every call, in order: `encrypt state`.
    pub calls: RefCell<Vec<String>>,
    /// No call is answered while it is down.
    pub down: Cell<bool>,
    /// Fail the call with this many calls before it, before or after it takes effect.
    pub fail: Cell<Option<(usize, When)>>,
    pub may_decrypt: Cell<bool>,
    /// Whether it says that another key made a ciphertext (AWS), or only refuses it (Google).
    pub tells_keys_apart: Cell<bool>,
    /// Whether it authenticates the context: a service someone else writes may not.
    pub binds: Cell<bool>,
    /// Answer every decryption with this instead.
    pub answer: RefCell<Option<Vec<u8>>>,
}

impl Default for Service {
    fn default() -> Self {
        let aliases = ["state", "other"].map(|a| (a.to_owned(), format!("keys/{a}")));
        Self {
            aliases: RefCell::new(aliases.into()),
            held: RefCell::default(),
            calls: RefCell::default(),
            down: Cell::default(),
            fail: Cell::default(),
            may_decrypt: Cell::new(true),
            tells_keys_apart: Cell::new(true),
            binds: Cell::new(true),
            answer: RefCell::default(),
        }
    }
}

impl Service {
    /// The key a program names `alias`.
    pub fn key(self: &Rc<Self>, alias: &str) -> FakeKey {
        FakeKey { service: self.clone(), alias: alias.into(), named_in_full: false }
    }

    /// The same as a key-encryption key.
    pub fn kms(self: &Rc<Self>, alias: &str) -> Kms<FakeKey> {
        Kms::new(self.key(alias))
    }

    pub fn take_calls(&self) -> Vec<String> {
        std::mem::take(&mut self.calls.borrow_mut())
    }

    /// Hold `plaintext` under key `key`, as if someone with their own access had encrypted it.
    pub fn plant(&self, key: &str, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut held = self.held.borrow_mut();
        let name = format!("ciphertext {}", held.len()).into_bytes();
        let (key, aad, plaintext) = (key.to_owned(), aad.to_vec(), plaintext.to_vec());
        held.insert(name.clone(), Held { key, aad, plaintext });
        name
    }

    fn call<T>(
        &self,
        what: String,
        act: impl FnOnce() -> Result<T, ServiceError>,
    ) -> Result<T, ServiceError> {
        let n = self.calls.borrow().len();
        self.calls.borrow_mut().push(what);
        let lost = || Err(ServiceError::Unavailable("no answer".into()));
        if self.down.get() {
            return lost();
        }
        match self.fail.get().filter(|(at, _)| *at == n) {
            Some((_, When::Before)) => lost(),
            Some((_, When::After)) => {
                let _ = act();
                lost()
            }
            None => act(),
        }
    }

    fn full_name(&self, alias: &str) -> Result<String, ServiceError> {
        let missing = || ServiceError::Unavailable(format!("there is no key {alias}"));
        self.aliases.borrow().get(alias).cloned().ok_or_else(missing)
    }
}

/// One key of a [`Service`], as a program names it.
pub struct FakeKey {
    service: Rc<Service>,
    alias: String,
    /// The program's name is the key's full name, which never changes.
    pub named_in_full: bool,
}

impl KeyService for FakeKey {
    fn service(&self) -> &'static str {
        "fake-kms"
    }

    fn describe(&self) -> String {
        format!("fake key {}", self.alias)
    }

    fn key(&self) -> Option<String> {
        self.named_in_full.then(|| self.service.full_name(&self.alias).unwrap())
    }

    fn encrypt<'a>(
        &'a self,
        plaintext: &'a [u8],
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Encrypted, ServiceError>> {
        let service = &self.service;
        let encrypted = service.call(format!("encrypt {}", self.alias), || {
            let key = service.full_name(&self.alias)?;
            let ciphertext = service.plant(&key, &context.aad(), plaintext);
            Ok(Encrypted::new(key, ciphertext).version("7".to_owned()))
        });
        Box::pin(std::future::ready(encrypted))
    }

    fn decrypt<'a>(
        &'a self,
        encrypted: &'a Encrypted,
        context: &'a Context<'a>,
    ) -> LocalBoxFuture<'a, Result<Option<Zeroizing<Vec<u8>>>, ServiceError>> {
        let service = &self.service;
        let decrypted = service.call(format!("decrypt {}", self.alias), || {
            let key = service.full_name(&self.alias)?;
            if !service.may_decrypt.get() {
                return Err(ServiceError::Unavailable("not allowed to decrypt".into()));
            }
            if let Some(answer) = &*service.answer.borrow() {
                return Ok(Some(Zeroizing::new(answer.clone())));
            }
            let refused = || Err(ServiceError::Refused("the ciphertext is not valid".into()));
            let held = service.held.borrow();
            let Some(held) = held.get(&encrypted.ciphertext) else { return refused() };
            if held.key != key {
                return if service.tells_keys_apart.get() { Ok(None) } else { refused() };
            }
            if service.binds.get() && held.aad != context.aad() {
                return refused();
            }
            Ok(Some(Zeroizing::new(held.plaintext.clone())))
        });
        Box::pin(std::future::ready(decrypted))
    }
}
