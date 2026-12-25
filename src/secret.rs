//! Secret values in props: state and plans hold a name and a hash, never the value.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{LazyLock, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Values of the secrets declared in this process, by hash. Props cross the engine as JSON, so a
/// provider gets a [`Secret`] back without its value; it finds the value here.
static VALUES: LazyLock<Mutex<BTreeMap<String, Known>>> = LazyLock::new(Mutex::default);

struct Known {
    value: String,
    /// Whether [`redact`] hides it: not for a [`setting`](crate::secrets::setting).
    hidden: bool,
}

/// A secret in a resource's props, such as an API key a Worker is given.
///
/// It serializes as its name and a SHA-256 hash of its value, so state files and plans never
/// contain the value, and a changed value still shows up as a change to deploy. A provider gets
/// the value with [`Secret::reveal`], which works in the process that declared the secret.
///
/// The hash is unsalted, so someone holding the state could test guesses against it: use
/// high-entropy values (generated keys, not passwords), and keep state files private (the local
/// store writes them `0600`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Secret {
    name: String,
    sha256: String,
}

/// A secret could not be declared or revealed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    #[error("the environment variable {0} is not set (it holds a secret)")]
    NotSet(String),
    #[error(
        "the value of secret {0} is not known to this process: declare it in the same run that \
         applies it"
    )]
    Unknown(String),
    #[error("no secret source holds {key} ({})", tried_list(tried))]
    NotFound { key: String, tried: Vec<String> },
    /// A source failed: `origin` is its [`describe`](crate::secrets::SecretSource::describe).
    /// The message never holds a secret's value.
    #[error("{origin}: {message}")]
    Failed { origin: String, message: String },
}

fn tried_list(sources: &[String]) -> String {
    if sources.is_empty() {
        "there are no sources".to_owned()
    } else {
        format!("tried: {}", sources.join(", "))
    }
}

fn digest(value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"gesta-secret-v1\0");
    hasher.update(value.as_bytes());
    hasher.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The key of a secret output's JSON, `{"$gesta:secret": {"name", "sha256"}}`
/// ([`Stack::output_secret`](crate::Stack::output_secret)): the secret, without its value.
pub const SECRET_KEY: &str = "$gesta:secret";

/// The secret an output holds, if it is a secret output.
pub(crate) fn secret_in(output: &serde_json::Value) -> Option<Secret> {
    let map = output.as_object().filter(|map| map.len() == 1)?;
    serde_json::from_value(map.get(SECRET_KEY)?.clone()).ok()
}

/// Note `value` as secret, so [`redact`] hides it. Returns its digest.
pub(crate) fn remember(value: &str) -> String {
    let sha256 = digest(value);
    let known = Known { value: value.to_owned(), hidden: true };
    VALUES.lock().unwrap_or_else(PoisonError::into_inner).insert(sha256.clone(), known);
    sha256
}

/// Let [`redact`] show `value`, until it is [remembered](remember) again.
pub(crate) fn show(value: &str) {
    let mut values = VALUES.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(known) = values.get_mut(&digest(value)) {
        known.hidden = false;
    }
}

/// `text` with every secret value this process has seen replaced by `[redacted]`, longest first
/// (so a value containing another is hidden whole).
pub fn redact(text: &str) -> String {
    let mut values: Vec<String> = VALUES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .values()
        .filter(|known| known.hidden && !known.value.is_empty())
        .map(|known| known.value.clone())
        .collect();
    values.sort_by_key(|v| std::cmp::Reverse(v.len()));
    values.iter().fold(text.to_owned(), |text, value| text.replace(value.as_str(), "[redacted]"))
}

impl Secret {
    /// A secret called `name` (shown in plans and errors) with `value`.
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        let sha256 = remember(&value.into());
        Self { name: name.into(), sha256 }
    }

    /// The secret held by environment variable `var`, named after it.
    pub fn env(var: &str) -> Result<Self, SecretError> {
        match std::env::var(var) {
            Ok(value) if !value.is_empty() => Ok(Self::new(var, value)),
            _ => Err(SecretError::NotSet(var.to_owned())),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The value's domain-separated sha256, as state and plans hold it: equal for equal values.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The value, for a provider to send where it belongs. Never log it.
    pub fn reveal(&self) -> Result<String, SecretError> {
        VALUES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&self.sha256)
            .map(|known| known.value.clone())
            .ok_or_else(|| SecretError::Unknown(self.name.clone()))
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({:?})", self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_is_shown_until_it_is_a_secret_too() {
        let read = |key: &str| {
            remember("a-region-of-its-own");
            (key == "REGION").then(|| "a-region-of-its-own".to_owned())
        };
        assert_eq!(redact("in a-region-of-its-own"), "in a-region-of-its-own");
        read("REGION");
        assert_eq!(redact("in a-region-of-its-own"), "in [redacted]");
        let region = crate::secrets::setting(&read, "REGION");
        assert_eq!(region.as_deref(), Some("a-region-of-its-own"));
        assert_eq!(redact("in a-region-of-its-own"), "in a-region-of-its-own");
        // Declared as a secret, it is hidden again, and it can always be revealed.
        let secret = Secret::new("REGION", "a-region-of-its-own");
        assert_eq!(redact("in a-region-of-its-own"), "in [redacted]");
        crate::secrets::setting(&read, "REGION");
        assert_eq!(secret.reveal().unwrap(), "a-region-of-its-own");
    }

    #[test]
    fn secrets_serialize_without_their_value_and_reveal_it_in_process() {
        let secret = Secret::new("API_KEY", "hunter2-but-long-and-random");
        let json = serde_json::to_string(&secret).unwrap();
        assert!(!json.contains("hunter2"), "{json}");
        assert!(json.contains("API_KEY"), "{json}");
        assert_eq!(format!("{secret:?}"), "Secret(\"API_KEY\")");

        // A copy that went through JSON (as props do) still reveals the value.
        let back: Secret = serde_json::from_str(&json).unwrap();
        assert_eq!(back.reveal().unwrap(), "hunter2-but-long-and-random");

        // A changed value is a different secret; an unknown one cannot be revealed.
        assert_ne!(Secret::new("API_KEY", "other"), secret);
        let stranger: Secret =
            serde_json::from_value(serde_json::json!({ "name": "X", "sha256": "00" })).unwrap();
        assert_eq!(stranger.reveal(), Err(SecretError::Unknown("X".into())));
        assert_eq!(
            Secret::env("GESTA_TEST_SURELY_UNSET"),
            Err(SecretError::NotSet("GESTA_TEST_SURELY_UNSET".into()))
        );
    }
}
