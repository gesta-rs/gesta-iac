use super::{Denied, ObservedCandidate, Prepared, Value, digest, transport, version};
use crate::{
    identity::{EvidenceId, ResourceId},
    ownership::Owner,
};
#[cfg(test)]
mod tests;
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

type Partial<'a> = (&'a BTreeSet<ResourceId>, &'a [(ResourceId, Value)]);

pub(super) fn collect(
    base: &Value,
    p: &Prepared,
    candidates: &[ObservedCandidate<'_>],
    deleted: &[Owner],
    policies: &super::Policies,
    partial: Option<Partial<'_>>,
) -> Result<Reach, Denied> {
    evidence(base, p, candidates, deleted)?;
    let mut pages = BTreeSet::new();
    let mut versions = BTreeSet::new();
    for name in ["resources", "ownership", "availability", "delta_root"] {
        // A complete plan clears the whole unavailable set. Maintenance preserves
        // the prior root. Neither introduces pages or needs the prior paths.
        if name == "availability" && partial.is_none() {
            continue;
        }
        let (prior, root) = if name == "delta_root" {
            (&Value::Null, p.manifest.get(name).ok_or(Denied::InvalidIndex)?)
        } else {
            (roots(base, name)?, roots(&p.head, name)?)
        };
        if root == prior && !(partial.is_some() && name == "availability") {
            if (!deleted.is_empty() && matches!(name, "resources" | "ownership"))
                || (name == "resources" && !policies.is_empty())
            {
                return Err(Denied::InventoryMismatch);
            }
            continue;
        }
        let old = Tree::<ResourceId>::load(p, prior)?;
        let new = Tree::load(p, root)?;
        if new.opaque != old.opaque {
            return Err(Denied::MissingObject);
        }
        pages.extend(new.pages.difference(&old.pages).cloned());
        if name == "delta_root" {
            // The same changes can span several independently acknowledged leaves.
            if let Some((_, delta)) = partial
                && !new.rows.iter().eq(delta.iter().map(|(id, row)| (id, row)))
            {
                return Err(Denied::InventoryMismatch);
            }
            continue;
        }
        let mut expected = old.rows;
        if let Some((dirty, _)) = partial
            && name == "availability"
        {
            expected.extend(dirty.iter().map(|&id| (id, Value::Bool(true))));
            if expected != new.rows {
                return Err(Denied::InventoryMismatch);
            }
            continue;
        }
        for owner in deleted {
            if expected.remove(&owner.resource()).is_none() && name != "availability" {
                return Err(Denied::MissingObject);
            }
        }
        if name == "resources" {
            for (&id, (_, frame)) in policies {
                let slot = expected.get_mut(&id).ok_or(Denied::MissingObject)?;
                let hash = version(frame);
                if slot.get("version").and_then(Value::as_str) == Some(hash.as_str()) {
                    return Err(Denied::InventoryMismatch);
                }
                *slot = serde_json::json!({"length":frame.len(),"version":hash});
                versions.insert(hash);
            }
        }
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

// Checkpoint evidence includes copies that this operation retired. Only
// surviving copies reach the head. Neither tree belongs in the resource inventory.
fn evidence(
    base: &Value,
    p: &Prepared,
    candidates: &[ObservedCandidate<'_>],
    deleted: &[Owner],
) -> Result<(), Denied> {
    let mut prior = Tree::<EvidenceId>::load(p, roots(base, "evidence")?)?;
    let checkpoint = Tree::load(p, p.checkpoint.get("evidence_root").ok_or(Denied::InvalidIndex)?)?;
    if prior.opaque != checkpoint.opaque {
        return Err(Denied::MissingObject);
    }
    let mut active = BTreeSet::new();
    for candidate in candidates {
        for (copy, proof) in candidate.after.instances().iter().zip(candidate.proof.observations) {
            if !active.insert(copy.evidence) {
                return Err(Denied::EvidenceMismatch);
            }
            let reference = serde_json::json!({"length":proof.evidence.len(),"version":version(proof.evidence)});
            if let Some(previous) = prior.rows.get(&copy.evidence) {
                if previous != &reference
                    || !candidate.before.is_some_and(|owner| owner.instances().contains(copy))
                {
                    return Err(Denied::EvidenceMismatch);
                }
            } else {
                prior.rows.insert(copy.evidence, reference);
            }
        }
    }
    if prior.rows != checkpoint.rows {
        return Err(Denied::EvidenceMismatch);
    }
    for (owner, survivor) in deleted
        .iter()
        .map(|o| (o, None))
        .chain(candidates.iter().filter_map(|c| c.before.map(|o| (o, Some(c.after)))))
    {
        for copy in owner.instances() {
            if survivor.is_some_and(|o| o.instances().contains(copy)) {
                continue;
            }
            if active.contains(&copy.evidence) {
                return Err(Denied::EvidenceMismatch);
            }
            if prior.rows.remove(&copy.evidence).is_none() {
                return Err(Denied::MissingObject);
            }
        }
    }
    let head = Tree::load(p, roots(&p.head, "evidence")?)?;
    if prior.opaque != head.opaque {
        return Err(Denied::MissingObject);
    }
    if prior.rows != head.rows {
        return Err(Denied::InventoryMismatch);
    }
    Ok(())
}
