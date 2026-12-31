use super::{Error, InventoryBuilder, index::ordered_pages};
use crate::{record::transport, registry::verification::Role};
use serde::Serialize;
use serde_json::Value;
use std::{collections::BTreeMap, str::FromStr};

pub(crate) fn digest(bytes: &[u8]) -> String {
    super::index::finish(sha2::Sha256::default(), bytes)
}

/// A leaf is serialized once. Candidate proofs borrow shared paths rather than
/// copying the entire tree into each resource's preparation request.
pub(crate) struct Index<K> {
    pub root: String,
    bytes: Vec<String>,
    leaves: BTreeMap<K, usize>,
    parents: Vec<Option<usize>>,
}
impl<K: Ord + Copy + FromStr + Serialize> Index<K> {
    pub fn build<V: Serialize>(
        rows: impl IntoIterator<Item = (K, V)>,
        inventory: Option<(&mut InventoryBuilder, Role)>,
    ) -> Result<Self, Error> {
        let mut pages = BTreeMap::new();
        let root = ordered_pages(rows, Some(&mut pages))?.ok_or(Error::MissingObject)?;
        if let Some((builder, role)) = inventory {
            builder.index(
                role,
                None,
                Some(&root),
                pages.iter().map(|(id, bytes)| (id.as_str(), bytes.as_bytes())),
            )?;
        }
        let offsets: BTreeMap<_, _> =
            pages.keys().enumerate().map(|(i, id)| (id.as_str(), i)).collect();
        let mut leaves = BTreeMap::new();
        let mut parents = vec![None; pages.len()];
        for (pos, bytes) in pages.values().enumerate() {
            let page = transport::parse(bytes.as_bytes())?;
            if let Some(rows) = page.get("entries").and_then(Value::as_array) {
                for row in rows {
                    let key = row
                        .get("key")
                        .and_then(Value::as_str)
                        .and_then(|key| key.parse().ok())
                        .ok_or(Error::InvalidIndex)?;
                    if leaves.insert(key, pos).is_some() {
                        return Err(Error::InvalidIndex);
                    }
                }
            } else {
                for child in
                    page.get("children").and_then(Value::as_array).ok_or(Error::InvalidIndex)?
                {
                    let at = child
                        .get("page")
                        .and_then(Value::as_str)
                        .and_then(|id| offsets.get(id))
                        .ok_or(Error::MissingObject)?;
                    let parent = parents.get_mut(*at).ok_or(Error::InvalidIndex)?;
                    if *at == pos || parent.replace(pos).is_some() {
                        return Err(Error::InvalidIndex);
                    }
                }
            }
        }
        Ok(Self { root, bytes: pages.into_values().collect(), leaves, parents })
    }
    pub(crate) fn pages(&self) -> impl Iterator<Item = &[u8]> {
        self.bytes.iter().map(String::as_bytes)
    }
    pub fn path<'a>(&'a self, key: K, out: &mut Vec<&'a [u8]>) -> Result<(), Error> {
        let mut cursor = self.leaves.get(&key).copied().ok_or(Error::MissingObject)?;
        loop {
            out.push(self.bytes.get(cursor).ok_or(Error::MissingObject)?.as_bytes());
            let Some(next) = *self.parents.get(cursor).ok_or(Error::MissingObject)? else {
                return Ok(());
            };
            cursor = next;
        }
    }
}
