//! Names: stack/stage ids, resource ids, instance ids and the physical names derived from them.

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

/// Longest stack name, stage name or id segment.
pub const MAX_NAME_LEN: usize = 64;

/// A name is invalid; the message says why.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid {what} {name:?}: {why}")]
pub struct InvalidName {
    pub what: &'static str,
    pub name: String,
    pub why: &'static str,
}

fn check_segment(what: &'static str, name: &str, segment: &str) -> Result<(), InvalidName> {
    let invalid = |why| InvalidName { what, name: name.to_owned(), why };
    if segment.is_empty() {
        return Err(invalid("must not be empty"));
    }
    if segment.len() > MAX_NAME_LEN {
        return Err(invalid("is longer than 64 characters"));
    }
    if !segment.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(invalid("may only contain ASCII letters, digits, '-' and '_'"));
    }
    Ok(())
}

/// Checks a resource id: segments of ASCII letters, digits, `-` and `_`, joined by `/` for
/// namespaces (`api/worker`).
pub(crate) fn check_id(id: &str) -> Result<(), InvalidName> {
    if id.is_empty() {
        return Err(InvalidName {
            what: "resource id",
            name: id.to_owned(),
            why: "must not be empty",
        });
    }
    id.split('/').try_for_each(|segment| check_segment("resource id", id, segment))
}

/// One deployment of a stack: the stack's name and a stage such as `dev`, `prod` or a user name.
/// Each stage has its own state and its own resources.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StageId {
    stack: String,
    stage: String,
}

impl StageId {
    pub fn new(stack: impl Into<String>, stage: impl Into<String>) -> Result<Self, InvalidName> {
        let (stack, stage) = (stack.into(), stage.into());
        check_segment("stack name", &stack, &stack)?;
        check_segment("stage name", &stage, &stage)?;
        Ok(Self { stack, stage })
    }

    pub fn stack(&self) -> &str {
        &self.stack
    }

    pub fn stage(&self) -> &str {
        &self.stage
    }
}

impl fmt::Display for StageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.stack, self.stage)
    }
}

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// The base32 digit for the low five bits of `value`.
fn digit(value: u32) -> char {
    BASE32.get((value & 31) as usize).map_or('a', |&b| char::from(b))
}

fn base32(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 8 / 5 + 1);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(digit(buffer >> bits));
        }
    }
    if bits > 0 {
        out.push(digit(buffer << (5 - bits)));
    }
    out
}

/// A fresh instance id: 16 lowercase base32 characters (80 bits), unique per call.
pub(crate) fn new_instance_id(fqn: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos =
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or_default();
    let mut hash = Sha256::new();
    hash.update(nanos.to_le_bytes());
    hash.update(std::process::id().to_le_bytes());
    hash.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    hash.update(fqn.as_bytes());
    let mut id = base32(&hash.finalize());
    id.truncate(16);
    id
}

/// `{stack}-{stage}-{fqn}-{suffix}`: lowercase ASCII letters, digits and single `-`, at most
/// `max_len` characters. The suffix (up to 8 characters of the instance id) keeps two copies of a
/// resource distinct during a replace; the readable prefix is shortened first when space is short.
/// Lowercase ASCII letters and digits, every other run of characters one `-`, none at either end.
pub(crate) fn clean(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        let c = if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' };
        if !(c == '-' && (out.is_empty() || out.ends_with('-'))) {
            out.push(c);
        }
    }
    out.trim_end_matches('-').to_owned()
}

pub(crate) fn physical_name(
    stack: &str,
    stage: &str,
    fqn: &str,
    instance_id: &str,
    max_len: usize,
) -> String {
    let suffix: String = clean(instance_id).chars().take(8).collect();
    let mut prefix = clean(&format!("{stack}-{stage}-{fqn}"));
    let room = max_len.saturating_sub(suffix.len() + 1);
    if room == 0 {
        return suffix.chars().take(max_len).collect();
    }
    prefix.truncate(room);
    let prefix = prefix.trim_end_matches('-');
    if prefix.is_empty() { suffix } else { format!("{prefix}-{suffix}") }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_and_stage_names_are_checked() {
        assert!(check_id("db").is_ok());
        assert!(check_id("api/worker_1").is_ok());
        for bad in ["", "a//b", "/a", "a/", "a b", "a.b", "é"] {
            assert!(check_id(bad).is_err(), "{bad:?}");
        }
        assert!(StageId::new("bank", "dev").is_ok());
        assert!(StageId::new("bank", "").is_err());
        assert!(StageId::new("ba/nk", "dev").is_err());
        assert!(StageId::new("bank", "x".repeat(65)).is_err());
    }

    #[test]
    fn instance_ids_are_unique_base32() {
        let (a, b) = (new_instance_id("db"), new_instance_id("db"));
        assert_ne!(a, b);
        assert_eq!(a.len(), 16);
        assert!(a.bytes().all(|c| BASE32.contains(&c)));
        assert_eq!(base32(b"foobar"), "mzxw6ytboi");
    }

    #[test]
    fn physical_names_are_clean_bounded_and_keep_the_suffix() {
        assert_eq!(
            physical_name("Bank", "dev", "api/Worker_1", "abcdefghijkl", 63),
            "bank-dev-api-worker-1-abcdefgh"
        );
        let long = physical_name("bank", "dev", &"x".repeat(100), "abcdefghijkl", 20);
        assert_eq!(long, "bank-dev-xx-abcdefgh");
        assert_eq!(long.len(), 20);
        assert_eq!(physical_name("bank", "dev", "db", "abcdefghijkl", 8), "abcdefgh");
        assert_eq!(physical_name("bank", "dev", "db", "abcdefghijkl", 10), "b-abcdefgh");
        assert_eq!(physical_name("bank", "dev", "db", "abcdefghijkl", 9), "abcdefgh");
    }
}
