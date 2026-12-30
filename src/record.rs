//! Format 3 private records. [`Record::decode`] reads plaintext stages only. For sealed
//! stages use [`RecordKey::open`] with the trusted destination and journal index. Neither
//! the transport nor the store determines which key or destination to trust.

mod cbor;
mod crypto;
mod payload;
pub mod transport;

pub use crypto::{JournalIndex, RecordKey, Slot};
pub use payload::preflight_count;
use std::collections::BTreeMap;
use zeroize::Zeroize;

#[cfg(test)]
mod tests;

/// Maximum bytes on disk, including the prefix and any encryption overhead.
pub const MAX_FRAME: usize = 4 * 1024 * 1024;
/// Largest counter represented exactly by the state protocol.
pub const MAX_COUNTER: u64 = (1 << 53) - 1;

/// Stable refusal code. Never contains record data or parser diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct Error(&'static str);

pub type Result<T, E = Error> = std::result::Result<T, E>;
pub type Map = BTreeMap<String, Value>;

/// Native values of the deterministic CBOR subset. Bytes are not text or JSON objects.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Value {
    Null,
    Bool(bool),
    Uint(u64),
    Text(String),
    Bytes(Vec<u8>),
    Array(Vec<Value>),
    Map(Map),
}

macro_rules! accessor {
    ($method:ident, $variant:ident, $ty:ty) => {
        pub fn $method(&self) -> Result<&$ty> {
            match self {
                Self::$variant(value) => Ok(value),
                _ => Err(Error("invalid_type")),
            }
        }
    };
}

impl Value {
    accessor!(text, Text, str);
    accessor!(bytes, Bytes, [u8]);
    accessor!(array, Array, [Value]);
    accessor!(map, Map, Map);

    pub fn uint(&self) -> Result<u64> {
        match self {
            Self::Uint(value) if *value <= MAX_COUNTER => Ok(*value),
            _ => Err(Error("invalid_counter")),
        }
    }
}

fn field<'a>(map: &'a Map, key: &str) -> Result<&'a Value> {
    map.get(key).ok_or(Error("missing_field"))
}

fn fields(map: &Map, expected: &[&str]) -> Result<()> {
    if map.keys().any(|key| !expected.contains(&key.as_str())) {
        return Err(Error("unknown_field"));
    }
    if map.len() != expected.len() {
        return Err(Error("missing_field"));
    }
    Ok(())
}

/// Check structural limits without interpreting a record kind or negotiating features.
pub fn validate_structure(frame: &[u8]) -> Result<()> {
    let map = cbor::decode(frame)?;
    if map.contains_key("sealed") {
        crypto::envelope(&map)?;
    }
    Ok(())
}

fn operation_kind(kind: &str) -> Result<bool> {
    match kind {
        "resource" | "journal" => Ok(false),
        "approved_intent" | "evidence" => Ok(true),
        _ => Err(Error("unsupported_kind")),
    }
}

fn features(required: &[Value], operation: bool) -> Result<()> {
    if required.len() > 16 {
        return Err(Error("feature_limit"));
    }
    let mut last = None;
    for feature in required {
        let name = feature.text()?;
        if !(1..=64).contains(&name.len()) {
            return Err(Error("name_limit"));
        }
        if last == Some(name) {
            return Err(Error("duplicate_feature"));
        }
        if last.is_some_and(|prior| prior > name) {
            return Err(Error("feature_order"));
        }
        last = Some(name);
    }
    if required.first().and_then(|v| v.text().ok()) != Some("core.3")
        || required.len() != 1 + usize::from(operation)
        || (operation && last != Some("operation.1"))
    {
        return Err(Error("unsupported_feature"));
    }
    Ok(())
}

fn extensions(map: &Map) -> Result<()> {
    if map.len() > 16 {
        return Err(Error("extension_limit"));
    }
    for (name, value) in map {
        if !(1..=64).contains(&name.len()) {
            return Err(Error("name_limit"));
        }
        value.bytes()?;
    }
    Ok(())
}

/// Validated private record. No `Debug` or JSON serialization: the payload can contain secrets.
pub struct Record {
    inner: Map,
    sealed: bool,
}

impl Record {
    /// Construct an inner record. A sealed record can only be written with [`RecordKey::seal`].
    pub fn new(kind: &str, payload: Map, optional: Map, sealed: bool) -> Result<Self> {
        let mut required = vec![Value::Text("core.3".into())];
        if operation_kind(kind)? {
            required.push(Value::Text("operation.1".into()));
        }
        Self::validate(
            Map::from([
                ("format".into(), Value::Uint(3)),
                ("kind".into(), Value::Text(kind.into())),
                ("required".into(), Value::Array(required)),
                ("extensions".into(), Value::Map(optional)),
                ("payload".into(), Value::Map(payload)),
            ]),
            sealed,
        )
    }

    fn validate(inner: Map, sealed: bool) -> Result<Self> {
        if inner.contains_key("sealed") {
            return Err(Error(if inner.contains_key("format") {
                "mixed_envelope"
            } else {
                "sealing_format"
            }));
        }
        if !inner.contains_key("format") {
            return Err(Error("discriminator"));
        }
        fields(&inner, &["format", "kind", "required", "extensions", "payload"])?;
        if field(&inner, "format")? != &Value::Uint(3) {
            return Err(Error("format"));
        }
        let kind = field(&inner, "kind")?.text()?;
        let operation = operation_kind(kind)?;
        features(field(&inner, "required")?.array()?, operation)?;
        if operation && !sealed {
            return Err(Error("sealing_required"));
        }
        extensions(field(&inner, "extensions")?.map()?)?;
        payload::validate(kind, field(&inner, "payload")?.map()?, sealed)?;
        Ok(Self { inner, sealed })
    }

    /// Decode a stored plaintext record. This does not authenticate a journal slot.
    pub fn decode(frame: &[u8]) -> Result<Self> {
        Self::validate(cbor::decode(frame)?, false)
    }

    /// Encode for plaintext storage. Never downgrade a record opened in a sealed stage.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.sealed {
            return Err(Error("sealing_required"));
        }
        cbor::encode(&self.inner)
    }

    /// Inspect the validated private fields in the engine, never in diagnostics or public metadata.
    pub fn payload(&self) -> Result<&Map> {
        field(&self.inner, "payload")?.map()
    }

    pub(crate) fn with_payload(&self, payload: Map) -> Result<Self> {
        let optional = field(&self.inner, "extensions")?.map()?.clone();
        Self::new(field(&self.inner, "kind")?.text()?, payload, optional, self.sealed)
    }

    /// Replace the payload only if every existing extension survives byte for byte.
    pub fn rewrite(&mut self, payload: Map, optional: Map) -> Result<()> {
        let old = field(&self.inner, "extensions")?.map()?;
        if old.iter().any(|(key, value)| optional.get(key) != Some(value)) {
            return Err(Error("lossy_rewrite"));
        }
        extensions(&optional)?;
        payload::validate(field(&self.inner, "kind")?.text()?, &payload, self.sealed)?;
        self.wipe_secret();
        self.inner.insert("payload".into(), Value::Map(payload));
        self.inner.insert("extensions".into(), Value::Map(optional));
        Ok(())
    }

    fn wipe_secret(&mut self) {
        if let Some(Value::Map(payload)) = self.inner.get_mut("payload")
            && let Some(Value::Bytes(value)) = payload.get_mut("value")
        {
            value.zeroize();
        }
    }
}

impl Drop for Record {
    fn drop(&mut self) {
        self.wipe_secret();
    }
}
