//! Inputs: prop values that are either known now or read from another resource's attributes.

use std::fmt;

use serde::de::Error as _;
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value as Json};

/// The key of the one-entry JSON object a [`Reference`] becomes inside serialized props.
///
/// The engine works on props as JSON: walking it for these objects yields a resource's upstream
/// dependencies, and replacing them with the referenced values resolves the props for a provider.
pub const REF_KEY: &str = "$gesta:ref";

/// A pointer to a value in another resource's attributes: `fqn` names the resource, `path` walks
/// its attributes (object keys, or array indices as decimal strings). An `fqn` of the form
/// `@stack/stage` reads outputs in the caller's project. `@project/stack/stage`
/// selects a project explicitly ([`StackRef`](crate::StackRef)).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Reference {
    /// Canonical local target. External outputs have no declaration in this program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<std::sync::Arc<crate::identity::ResourcePath>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) evaluation: Option<std::num::NonZeroU64>,
    pub fqn: String,
    pub path: Vec<String>,
    /// For a reference into another stage's outputs: the output is read as a
    /// [`Secret`](crate::Secret).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub secret: bool,
    /// The attribute as state held it before the run ([`Handle::recorded`](crate::Handle::recorded)):
    /// no dependency edge, and `null` when the resource or attribute is not recorded.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub recorded: bool,
}

impl fmt::Display for Reference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.fqn)?;
        for segment in &self.path {
            write!(f, ".{segment}")?;
        }
        Ok(())
    }
}

/// A prop value: known now ([`Input::Value`]), or another resource's output ([`Input::Ref`]),
/// made with [`Handle::output`](crate::Handle::output) and resolved by the engine before the
/// provider sees the props.
///
/// Providers only ever receive resolved props, so [`Input::get`] succeeds there; it returns an
/// error rather than panicking if a provider is somehow handed a reference.
#[derive(Clone, Debug, PartialEq)]
pub enum Input<T> {
    Value(T),
    Ref(Reference),
}

/// A provider was handed a reference the engine had not resolved.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
#[error("unresolved reference to {0}")]
pub struct Unresolved(pub Reference);

impl<T> Input<T> {
    /// The value, or [`Unresolved`] if this is still a reference.
    pub fn get(&self) -> Result<&T, Unresolved> {
        match self {
            Self::Value(value) => Ok(value),
            Self::Ref(reference) => Err(Unresolved(reference.clone())),
        }
    }

    /// The reference, if this is one.
    pub fn reference(&self) -> Option<&Reference> {
        match self {
            Self::Value(_) => None,
            Self::Ref(reference) => Some(reference),
        }
    }
}

impl<T> From<T> for Input<T> {
    fn from(value: T) -> Self {
        Self::Value(value)
    }
}

impl From<&str> for Input<String> {
    fn from(value: &str) -> Self {
        Self::Value(value.to_owned())
    }
}

impl<T: Serialize> Serialize for Input<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Value(value) => value.serialize(serializer),
            Self::Ref(reference) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry(REF_KEY, reference)?;
                map.end()
            }
        }
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Input<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let json = Json::deserialize(deserializer)?;
        match reference_in(&json) {
            Some(reference) => Ok(Self::Ref(reference)),
            None => T::deserialize(json).map(Self::Value).map_err(D::Error::custom),
        }
    }
}

/// The reference `json` encodes, if it is a reference object.
pub(crate) fn reference_in(json: &Json) -> Option<Reference> {
    let map = json.as_object()?;
    if map.len() != 1 {
        return None;
    }
    serde_json::from_value(map.get(REF_KEY)?.clone()).ok()
}

/// Every reference in `json`, in document order (duplicates included).
pub(crate) fn references(json: &Json) -> Vec<Reference> {
    fn walk(json: &Json, out: &mut Vec<Reference>) {
        if let Some(reference) = reference_in(json) {
            out.push(reference);
            return;
        }
        match json {
            Json::Array(items) => items.iter().for_each(|item| walk(item, out)),
            Json::Object(map) => map.values().for_each(|value| walk(value, out)),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(json, &mut out);
    out
}

/// `json` with every reference replaced by `lookup(reference)`; the first reference `lookup`
/// cannot resolve is returned as the error.
pub(crate) fn resolve(
    json: &Json,
    lookup: &dyn Fn(&Reference) -> Option<Json>,
) -> Result<Json, Reference> {
    if let Some(reference) = reference_in(json) {
        return lookup(&reference).ok_or(reference);
    }
    Ok(match json {
        Json::Array(items) => {
            Json::Array(items.iter().map(|item| resolve(item, lookup)).collect::<Result<_, _>>()?)
        }
        Json::Object(map) => Json::Object(
            map.iter()
                .map(|(key, value)| Ok((key.clone(), resolve(value, lookup)?)))
                .collect::<Result<Map<_, _>, _>>()?,
        ),
        other => other.clone(),
    })
}

/// `json` with the references `lookup` can resolve replaced and the rest left in place, plus the
/// references left (in document order, without duplicates). Props resolved this way still decode
/// into their resource type: unknown values arrive as [`Input::Ref`].
pub(crate) fn resolve_known(
    json: &Json,
    lookup: &dyn Fn(&Reference) -> Option<Json>,
) -> (Json, Vec<Reference>) {
    fn walk(
        json: &Json,
        lookup: &dyn Fn(&Reference) -> Option<Json>,
        unknown: &mut Vec<Reference>,
    ) -> Json {
        if let Some(reference) = reference_in(json) {
            return lookup(&reference).unwrap_or_else(|| {
                if !unknown.contains(&reference) {
                    unknown.push(reference);
                }
                json.clone()
            });
        }
        match json {
            Json::Array(items) => {
                Json::Array(items.iter().map(|i| walk(i, lookup, unknown)).collect())
            }
            Json::Object(map) => Json::Object(
                map.iter().map(|(k, v)| (k.clone(), walk(v, lookup, unknown))).collect(),
            ),
            other => other.clone(),
        }
    }
    let mut unknown = Vec::new();
    let resolved = walk(json, lookup, &mut unknown);
    (resolved, unknown)
}

/// The value at `path` inside `attrs`.
pub(crate) fn pick<'a>(attrs: &'a Json, path: &[String]) -> Option<&'a Json> {
    path.iter().try_fold(attrs, |at, segment| match at {
        Json::Object(map) => map.get(segment),
        Json::Array(items) => items.get(segment.parse::<usize>().ok()?),
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn reference(fqn: &str, path: &[&str]) -> Reference {
        Reference {
            target: None,
            evaluation: None,
            fqn: fqn.into(),
            path: path.iter().map(|s| (*s).to_owned()).collect(),
            secret: false,
            recorded: false,
        }
    }

    #[test]
    fn inputs_round_trip_through_json() {
        let value: Input<String> = "x".into();
        let by_ref: Input<String> = Input::Ref(reference("db", &["id"]));
        assert_eq!(serde_json::to_value(&value).unwrap(), json!("x"));
        let encoded = serde_json::to_value(&by_ref).unwrap();
        assert_eq!(encoded, json!({ REF_KEY: { "fqn": "db", "path": ["id"] } }));
        assert_eq!(serde_json::from_value::<Input<String>>(encoded).unwrap(), by_ref);
        assert_eq!(serde_json::from_value::<Input<String>>(json!("x")).unwrap(), value);
        assert_eq!(value.get(), Ok(&"x".to_owned()));
        assert_eq!(by_ref.get(), Err(Unresolved(reference("db", &["id"]))));
    }

    #[test]
    fn references_are_found_and_resolved_anywhere_in_props() {
        let props = json!({
            "a": { REF_KEY: { "fqn": "db", "path": ["id"] } },
            "list": [1, { REF_KEY: { "fqn": "q", "path": ["names", "0"] } }],
            "plain": { "fqn": "not a ref" },
        });
        assert_eq!(
            references(&props),
            vec![reference("db", &["id"]), reference("q", &["names", "0"])]
        );
        let attrs = |fqn: &str| match fqn {
            "db" => Some(json!({ "id": "d-1" })),
            "q" => Some(json!({ "names": ["first", "second"] })),
            _ => None,
        };
        let lookup = |r: &Reference| attrs(&r.fqn).and_then(|a| pick(&a, &r.path).cloned());
        assert_eq!(
            resolve(&props, &lookup).unwrap(),
            json!({ "a": "d-1", "list": [1, "first"], "plain": { "fqn": "not a ref" } })
        );
        let missing = json!({ REF_KEY: { "fqn": "db", "path": ["nope"] } });
        assert_eq!(resolve(&missing, &lookup), Err(reference("db", &["nope"])));

        // Partial resolution keeps what it cannot resolve, once per reference.
        let only_db = |r: &Reference| (r.fqn == "db").then(|| json!("d-1"));
        let twice = json!([props.clone(), { REF_KEY: { "fqn": "q", "path": ["names", "0"] } }]);
        let (partial, unknown) = resolve_known(&twice, &only_db);
        assert_eq!(unknown, vec![reference("q", &["names", "0"])]);
        assert_eq!(partial[0]["a"], json!("d-1"));
        assert_eq!(
            partial[0]["list"][1],
            json!({ REF_KEY: { "fqn": "q", "path": ["names", "0"] } })
        );
    }
}
