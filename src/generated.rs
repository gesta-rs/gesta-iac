//! Secrets gesta generates and keeps in sealed state.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::resource::{Cx, Diff, Observed, Owner, Prior, Provider, ProviderError, Resource};
use crate::secret::{Secret, remember};
use crate::state::ResourceState;

/// The fewest random bytes a generated secret may have.
pub const MIN_GENERATED_BYTES: usize = 16;
/// The most random bytes a generated secret may have.
pub const MAX_GENERATED_BYTES: usize = 1024;

/// What `state show` prints in place of a generated secret's value.
const SHOWN: &str = "(secret)";

/// A random secret, made once and kept in the stage's sealed state: declare one with
/// [`Stack::generated_secret`](crate::Stack::generated_secret).
///
/// Its value is `bytes` random bytes in base64url, without padding. The same props on a later run
/// give the same value; a new size or a bumped [`rotation`](GeneratedSecret::rotation) replaces
/// it with a new one, and the resources using it are updated.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedSecret {
    bytes: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    rotation: u32,
    #[serde(default)]
    value: String,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

impl GeneratedSecret {
    /// A secret of `n` random bytes.
    pub fn bytes(n: usize) -> Self {
        Self { bytes: n, rotation: 0, value: String::new() }
    }

    /// Bump `n` to replace the secret with a new value.
    pub fn rotation(mut self, n: u32) -> Self {
        self.rotation = n;
        self
    }
}

impl GeneratedSecret {
    pub(crate) fn size(&self) -> usize {
        self.bytes
    }

    /// Whether `other` asks for the same secret: same size, same rotation.
    pub(crate) fn same_kind(&self, other: &Self) -> bool {
        self.bytes == other.bytes && self.rotation == other.rotation
    }

    pub(crate) fn value(&self) -> &str {
        &self.value
    }

    pub(crate) fn with_value(mut self, value: String) -> Self {
        self.value = value;
        self
    }
}

/// `bytes` random bytes in base64url.
pub(crate) fn generate(bytes: usize) -> Result<String, String> {
    let mut random = vec![0u8; bytes];
    getrandom::fill(&mut random).map_err(|e| format!("cannot make random bytes: {e}"))?;
    Ok(URL_SAFE_NO_PAD.encode(random))
}

impl Default for GeneratedSecret {
    fn default() -> Self {
        Self::bytes(32)
    }
}

impl fmt::Debug for GeneratedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedSecret")
            .field("bytes", &self.bytes)
            .field("rotation", &self.rotation)
            .finish_non_exhaustive()
    }
}

/// What a generated secret reports: the [`Secret`] it holds, without its value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedSecretAttrs {
    pub secret: Secret,
}

impl Resource for GeneratedSecret {
    const TYPE: &'static str = "Gesta.GeneratedSecret";
    type Attrs = GeneratedSecretAttrs;
}

/// The engine's own provider for [`GeneratedSecret`]: it calls no cloud. The value is in the props,
/// so the row written ahead of the (empty) provider call keeps it, and resources using the secret
/// are applied after it (see [`Stack::generated_secret`](crate::Stack::generated_secret)).
pub(crate) struct Generator;

impl Provider<GeneratedSecret> for Generator {
    const STABLE_ATTRS: &'static [&'static str] = &[];

    fn diff(
        &self,
        news: &GeneratedSecret,
        olds: &GeneratedSecret,
        _attrs: Option<&GeneratedSecretAttrs>,
    ) -> Diff {
        if !news.same_kind(olds) {
            Diff::Replace { delete_first: false }
        } else if news.value != olds.value {
            Diff::Update
        } else {
            Diff::Noop
        }
    }

    /// A generated secret lives only in state: what state holds is what there is.
    async fn read(
        &self,
        _cx: &Cx,
        _props: &GeneratedSecret,
        attrs: Option<&GeneratedSecretAttrs>,
    ) -> Result<Observed<GeneratedSecretAttrs>, ProviderError> {
        Ok(match attrs {
            Some(attrs) => Observed::Found { attrs: attrs.clone(), owner: Owner::Ours },
            None => Observed::Gone,
        })
    }

    async fn reconcile(
        &self,
        cx: &Cx,
        news: &GeneratedSecret,
        _prior: Option<Prior<'_, GeneratedSecret>>,
    ) -> Result<GeneratedSecretAttrs, ProviderError> {
        if news.value.is_empty() {
            return Err(ProviderError::new("the secret has no value"));
        }
        Ok(GeneratedSecretAttrs { secret: Secret::new(cx.fqn(), news.value.clone()) })
    }

    async fn delete(
        &self,
        _cx: &Cx,
        _props: &GeneratedSecret,
        _attrs: Option<&GeneratedSecretAttrs>,
    ) -> Result<(), ProviderError> {
        Ok(())
    }
}

/// The values a generated secret's row holds: its current copy's, the one before an update, and
/// its old copies'.
fn values_in(row: &mut ResourceState) -> impl Iterator<Item = &mut Json> {
    let props = std::iter::once(&mut row.props)
        .chain(row.prior.as_mut().map(|prior| &mut prior.props))
        .chain(row.old.iter_mut().map(|old| &mut old.props));
    props.filter_map(|props| props.get_mut("value"))
}

/// Note the values of every generated secret in `rows` as secret, so they can be revealed and
/// are redacted.
pub(crate) fn remember_values(rows: &[ResourceState]) {
    for row in rows.iter().filter(|r| r.resource_type == GeneratedSecret::TYPE) {
        let mut row = row.clone();
        for value in values_in(&mut row) {
            if let Some(value) = value.as_str().filter(|v| !v.is_empty()) {
                remember(value);
            }
        }
    }
}

/// `row` with any generated secret's value replaced, for showing. Structural, so it hides values
/// this process has never seen.
pub(crate) fn redact_row(row: &mut ResourceState) {
    if row.resource_type == GeneratedSecret::TYPE {
        values_in(row).for_each(|value| *value = Json::String(SHOWN.to_owned()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{Generation, Removal, STATE_FORMAT, Status};
    use serde_json::json;

    #[test]
    fn a_shown_row_never_holds_a_generated_value() {
        // Values this process has never seen, so text redaction cannot be what hides them.
        let props = |value: &str| json!({ "bytes": 32, "value": value });
        let mut row = ResourceState {
            format: STATE_FORMAT,
            fqn: "key".into(),
            resource_type: GeneratedSecret::TYPE.into(),
            instance_id: "i1".into(),
            status: Status::Replaced,
            props: props("never-seen-current-value"),
            attrs: Some(json!({ "secret": { "name": "key", "sha256": "00" } })),
            upstream: Vec::new(),
            prior: Some(crate::state::Applied {
                props: props("never-seen-prior-value"),
                attrs: json!({}),
            }),
            old: vec![Generation {
                instance_id: "i0".into(),
                props: props("never-seen-old-value"),
                attrs: None,
                upstream: Vec::new(),
                retained: false,
            }],
            delete_first: false,
            removal: Removal::Destroy,
        };
        redact_row(&mut row);
        let text = serde_json::to_string(&row).unwrap();
        assert!(!text.contains("never-seen"), "{text}");
        assert_eq!(row.props, json!({ "bytes": 32, "value": "(secret)" }));

        // Other rows are shown as they are.
        let mut other = row.clone();
        other.resource_type = "Fake.Bucket".into();
        other.props = props("not a secret");
        let before = other.clone();
        redact_row(&mut other);
        assert_eq!(other, before);
    }
}
