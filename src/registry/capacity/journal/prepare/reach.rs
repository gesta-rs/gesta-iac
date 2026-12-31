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
struct Tree<K> {
    pages: BTreeSet<String>,
    opaque: BTreeSet<(String, Option<K>, Option<K>)>,
    rows: BTreeMap<K, Value>,
}
fn key<K: std::str::FromStr>(row: &Value, name: &str) -> Result<K, Denied> {
    row.get(name).and_then(Value::as_str).and_then(|v| v.parse().ok()).ok_or(Denied::InvalidIndex)
}
impl<K: Copy + Ord + std::str::FromStr> Tree<K> {
    fn load(p: &Prepared, root: &Value) -> Result<Self, Denied> {
        let mut tree =
            Self { pages: BTreeSet::new(), opaque: BTreeSet::new(), rows: BTreeMap::new() };
        if !root.is_null() {
            tree.walk(p, root.as_str().ok_or(Denied::InvalidIndex)?, None, None, 1)?;
        }
        Ok(tree)
    }
    fn walk(
        &mut self,
        p: &Prepared,
        id: &str,
        min: Option<K>,
        end: Option<K>,
        depth: u8,
    ) -> Result<(), Denied> {
        if depth > 16 {
            return Err(Denied::TooLarge);
        }
        if !transport::valid_hash(id) || !self.pages.insert(id.to_owned()) {
            return Err(Denied::InvalidIndex);
        }
        if !p.pins.contains_key(id) {
            self.opaque.insert((id.to_owned(), min, end));
            return Ok(());
        }
        let bytes = p.pins.read(id)?;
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
        let old = Tree::<ResourceId>::load(p, prior)?;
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

fn subtract<K: Copy + Ord + std::str::FromStr>(
    base: &Value,
    p: &Prepared,
    name: &str,
    ids: impl Iterator<Item = K>,
    pages: &mut BTreeSet<String>,
) -> Result<(), Denied> {
    let mut old = Tree::<K>::load(p, roots(base, name)?)?;
    let new = Tree::<K>::load(p, roots(&p.head, name)?)?;
    if old.opaque != new.opaque {
        return Err(Denied::MissingObject);
    }
    for id in ids {
        if old.rows.remove(&id).is_none() && name != "availability" {
            return Err(Denied::MissingObject);
        }
    }
    if old.rows != new.rows {
        return Err(Denied::InventoryMismatch);
    }
    pages.extend(new.pages.difference(&old.pages).cloned());
    Ok(())
}

pub(super) fn cleanup(
    base: &Value,
    p: &Prepared,
    ids: impl Iterator<Item = crate::identity::EvidenceId>,
) -> Result<(), Denied> {
    if roots(base, "ownership")? != roots(&p.head, "ownership")?
        || roots(base, "availability")? != roots(&p.head, "availability")?
    {
        return Err(Denied::InventoryMismatch);
    }
    // Evidence paths are checkpoint proofs, not resource inventory uploads.
    subtract(base, p, "evidence", ids, &mut BTreeSet::new())
}

pub(super) fn deleted(
    base: &Value,
    p: &Prepared,
    owners: &[crate::ownership::Owner],
) -> Result<Reach, Denied> {
    let mut pages = BTreeSet::new();
    for name in ["resources", "ownership", "availability"] {
        subtract(base, p, name, owners.iter().map(|o| o.resource()), &mut pages)?;
    }
    subtract(
        base,
        p,
        "evidence",
        owners.iter().flat_map(|o| o.instances().iter().map(|c| c.evidence)),
        &mut pages,
    )?;
    let delta =
        Tree::<ResourceId>::load(p, p.manifest.get("delta_root").ok_or(Denied::InvalidIndex)?)?;
    if !delta.opaque.is_empty() {
        return Err(Denied::MissingObject);
    }
    pages.extend(delta.pages);
    Ok(Reach { pages: pages.into_iter().collect(), versions: Vec::new() })
}
