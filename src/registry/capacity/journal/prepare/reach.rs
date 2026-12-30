use super::{Denied, ObservedCandidate, Prepared, Value, digest, transport, version};
use crate::identity::ResourceId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reach {
    pub pages: Vec<String>,
    pub versions: Vec<String>,
}

// An unchanged subtree need not be uploaded again. An opaque predecessor child
// can only be reused at the same key range and in the same typed index.
#[derive(Default)]
struct Tree {
    pages: BTreeSet<String>,
    opaque: BTreeSet<(String, Option<ResourceId>, Option<ResourceId>)>,
    rows: BTreeMap<ResourceId, Value>,
}
fn key(row: &Value, name: &str) -> Result<ResourceId, Denied> {
    row.get(name).and_then(Value::as_str).and_then(|v| v.parse().ok()).ok_or(Denied::InvalidIndex)
}
impl Tree {
    fn load(p: &Prepared, root: &Value) -> Result<Self, Denied> {
        let mut tree = Self::default();
        if !root.is_null() {
            tree.walk(p, root.as_str().ok_or(Denied::InvalidIndex)?, None, None, 1)?;
        }
        Ok(tree)
    }
    fn walk(
        &mut self,
        p: &Prepared,
        id: &str,
        min: Option<ResourceId>,
        end: Option<ResourceId>,
        depth: u8,
    ) -> Result<(), Denied> {
        if depth > 16 {
            return Err(Denied::TooLarge);
        }
        if !transport::valid_hash(id) || !self.pages.insert(id.to_owned()) {
            return Err(Denied::InvalidIndex);
        }
        let Some(pin) = p.pins.get(id) else {
            self.opaque.insert((id.to_owned(), min, end));
            return Ok(());
        };
        let bytes = transport::decode(pin)?;
        if bytes.len() > 65536 {
            return Err(Denied::TooLarge);
        }
        let page = transport::parse(&bytes)?;
        let (list, k) = match page.get("kind").and_then(Value::as_str) {
            Some("branch") => ("children", "first"),
            Some("leaf") => ("entries", "key"),
            _ => return Err(Denied::InvalidIndex),
        };
        let rows = page.get(list).and_then(Value::as_array).ok_or(Denied::InvalidIndex)?;
        if page.as_object().is_none_or(|o| o.len() != 2) || rows.is_empty() || rows.len() > 256 {
            return Err(Denied::InvalidIndex);
        }
        let mut upper = end;
        for row in rows.iter().rev() {
            let lower = key(row, k)?;
            if row.as_object().is_none_or(|o| o.len() != 2) || upper.is_some_and(|u| lower >= u) {
                return Err(Denied::InvalidIndex);
            }
            if k == "first" {
                self.walk(p, digest(row, "page")?, Some(lower), upper, depth + 1)?;
            } else if self
                .rows
                .insert(lower, row.get("value").ok_or(Denied::InvalidIndex)?.clone())
                .is_some()
            {
                return Err(Denied::InvalidIndex);
            }
            upper = Some(lower);
        }
        if min.is_some() && upper != min {
            return Err(Denied::InvalidIndex);
        }
        Ok(())
    }
}

fn roots<'a>(head: &'a Value, name: &str) -> Result<&'a Value, Denied> {
    head.get("roots").and_then(|r| r.get(name)).ok_or(Denied::InvalidIndex)
}

pub(super) fn collect(
    base: &Value,
    p: &Prepared,
    candidates: &[ObservedCandidate<'_>],
) -> Result<Reach, Denied> {
    let mut pages = BTreeSet::new();
    let mut versions = BTreeSet::new();
    for name in ["resources", "ownership", "availability", "delta_root"] {
        let (prior, root) = if name == "delta_root" {
            (&Value::Null, p.manifest.get(name).ok_or(Denied::InvalidIndex)?)
        } else {
            (roots(base, name)?, roots(&p.head, name)?)
        };
        if root == prior {
            continue;
        }
        let old = Tree::load(p, prior)?;
        let new = Tree::load(p, root)?;
        if new.opaque != old.opaque {
            return Err(Denied::MissingObject);
        }
        pages.extend(new.pages.difference(&old.pages).cloned());
        if name == "delta_root" {
            continue;
        } // The stage already reconstructed the exact delta digest.
        let mut expected = old.rows;
        for c in candidates {
            let id = c.after.resource();
            let value = match name {
                "resources" => {
                    let frame = c.proof.resource;
                    let hash = version(frame);
                    if expected.get(&id).and_then(|v| v.get("version")).and_then(Value::as_str)
                        != Some(&hash)
                    {
                        versions.insert(hash.clone());
                    }
                    serde_json::json!({"length":frame.len(),"version":hash})
                }
                "ownership" => Value::from(c.after.generation()),
                _ => {
                    expected.remove(&id);
                    continue;
                }
            };
            expected.insert(id, value);
        }
        if expected != new.rows {
            return Err(Denied::InventoryMismatch);
        }
    }
    Ok(Reach { pages: pages.into_iter().collect(), versions: versions.into_iter().collect() })
}
