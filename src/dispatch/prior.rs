mod checkpoint;
mod resources;
use super::{Error, field};
use crate::{
    capacity::Base,
    identity::{EvidenceId, ResourceId},
    record::{MAX_FRAME, Map, Record, RecordKey, Slot, preflight_count, transport},
};
pub use checkpoint::{CheckpointProof, CopyObservation};
pub use resources::ResourceIndexPlan;
pub(crate) use resources::{availability_index, evidence_index, ownership_index};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::str::FromStr;

const MAX_DEPTH: usize = 16;
const MAX_PAGE: usize = 65_536;

/// Sealed inputs for a bound dispatch, read from the pending operation and its
/// published predecessor. Supply the pages to [`PriorProof`] and authenticate
/// the intent with the frozen plan before using it. This is not a dispatch permit.
pub struct RecoveredExisting {
    pub intent: Vec<u8>,
    pub head: Vec<u8>,
    pub pages: Vec<Vec<u8>>,
    pub resource: Vec<u8>,
    pub evidence: Vec<u8>,
    pub evidence_id: EvidenceId,
}

/// Canonical predecessor head, the three index paths in any order, and the sealed
/// frames they identify. The trusted head digest comes from the stage, not this proof.
pub struct PriorProof<'a> {
    pub head: &'a [u8],
    pub pages: &'a [&'a [u8]],
    pub resource: &'a [u8],
    pub evidence: &'a [u8],
    pub evidence_id: EvidenceId,
}

impl PriorProof<'_> {
    pub(crate) fn verify(
        &self,
        key: &RecordKey<'_>,
        base: &Base,
        approved: &Map,
    ) -> Result<(u64, Record), Error> {
        if self.head.len() > 4096
            || self.pages.len() > 3 * MAX_DEPTH
            || self.resource.len() > MAX_FRAME
            || self.evidence.len() > MAX_FRAME
        {
            return Err(Error::TooLarge);
        }
        if !transport::matches_digest(&base.head, &Sha256::digest(self.head)) {
            return Err(Error::InvalidIndex);
        }
        let head = transport::parse(self.head)?;
        let [stage, revision, deployment, epoch, roots] =
            fields(&head, ["stage", "revision", "deployment", "ownership_epoch", "roots"])?;
        if stage.as_str() != Some(field(approved, "stage")?.text()?) {
            return Err(Error::WrongStage);
        }
        if transport::counter(epoch)? != base.ownership_epoch {
            return Err(Error::StaleOwner);
        }
        let revision = transport::counter(revision)?;
        transport::counter(deployment)?;
        let [resources, evidence, ownership, availability] =
            fields(roots, ["resources", "evidence", "ownership", "availability"])?;
        if !availability.is_null() {
            digest(availability)?;
        }
        let resource: ResourceId =
            field(approved, "resource")?.text()?.parse().map_err(|_| Error::IntentMismatch)?;
        let generation = field(approved, "owner_generation")?.uint()?;
        let pages = index_pages(self.pages)?;
        prove(&pages, resources, resource, Expected::Frame(self.resource), None, None, 1)?;
        prove(&pages, ownership, resource, Expected::Owner(generation), None, None, 1)?;
        prove(&pages, evidence, self.evidence_id, Expected::Frame(self.evidence), None, None, 1)?;

        let record = key.open(self.resource, &Slot::new("resource", resource, None)?)?;
        let payload = record.payload()?;
        let prior = field(approved, "prior")?;
        let action = field(approved, "action")?.text()?;
        let matches_copy = match action {
            "update" => field(payload, "current")? == prior,
            "retain" => {
                if field(approved, "recorded_basis")?.text()? != base.head {
                    return Err(Error::IntentMismatch);
                }
                if field(field(payload, "policy")?.map()?, "protect")?
                    != &crate::record::Value::Bool(false)
                {
                    return Err(Error::Preflight);
                }
                field(payload, "current")? == prior
                    || field(payload, "old")?.array()?.contains(prior)
            }
            "delete"
            | "cleanup"
            | "replace_create_first"
            | "replace_delete_first"
            | "create_replacement" => {
                if field(approved, "recorded_basis")?.text()? != base.head {
                    return Err(Error::IntentMismatch);
                }
                for policy in [
                    field(payload, "policy")?,
                    field(prior.map()?, "safeguard")?,
                    field(approved, "policy")?,
                ] {
                    let policy = policy.map()?;
                    if field(policy, "protect")? != &crate::record::Value::Bool(false)
                        || (action != "replace_create_first"
                            && field(policy, "removal")?.text()? != "destroy")
                    {
                        return Err(Error::Preflight);
                    }
                }
                let old = field(payload, "old")?.array()?;
                if action == "delete" {
                    old.is_empty() && field(payload, "current")? == prior
                } else if action == "cleanup" {
                    old.contains(prior)
                } else {
                    if action == "replace_create_first" {
                        preflight_count("old_copies", old.len() + 1)?;
                    }
                    let proposed = field(field(approved, "proposal")?.map()?, "instance")?;
                    for copy in old {
                        if field(copy.map()?, "instance")? == proposed {
                            return Err(Error::ProposalChanged);
                        }
                    }
                    field(payload, "current")? == prior
                }
            }
            _ => return Err(Error::PlanCeiling),
        };
        if !matches_copy || field(payload, "type")? != field(approved, "type")? {
            return Err(Error::IntentMismatch);
        }

        let observation = key.open(self.evidence, &Slot::new("evidence", resource, None)?)?;
        let observed = observation.payload()?;
        for name in ["stage", "resource", "type", "scope", "owner_generation"] {
            if field(observed, name)? != field(approved, name)? {
                return Err(Error::EvidenceMismatch);
            }
        }
        if field(observed, "evidence")?.text()?.parse() != Ok(self.evidence_id)
            || field(observed, "instance")? != field(approved, "prior_instance")?
            || field(observed, "lookup")? != field(prior.map()?, "lookup")?
        {
            return Err(Error::EvidenceMismatch);
        }
        // After deleted_prior the preflight describes the absent successor, not this copy.
        if action != "create_replacement" {
            let preflight = field(approved, "preflight")?.map()?;
            if field(observed, "physical_id")? != field(preflight, "physical_id")?
                || field(observed, "owner")? != field(preflight, "ownership")?
            {
                return Err(Error::EvidenceMismatch);
            }
        }
        Ok((revision, record))
    }
}

/// Compare opened intents before reserving a replacement. The decoder checks each
/// action's target, ceiling, order, destructive details and preflight independently.
pub(crate) fn replacement_pair(first: &Map, next: Option<&Map>) -> Result<(), Error> {
    let next = match (field(first, "action")?.text()?, next) {
        ("replace_create_first", None) => return Ok(()),
        ("replace_delete_first", Some(next))
            if field(next, "action")?.text()? == "create_replacement" =>
        {
            next
        }
        _ => return Err(Error::ReplacementOrder),
    };
    if field(next, "dependencies")?.array()? != std::slice::from_ref(field(first, "dispatch")?) {
        return Err(Error::Blocked);
    }
    for (name, value) in first {
        match name.as_str() {
            "dispatch" | "action" | "maximum" | "instance" | "destroys" | "preflight"
            | "dependencies" => continue,
            _ if field(next, name)? != value => return Err(Error::IntentMismatch),
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn fields<'a, const N: usize>(
    value: &'a Value,
    names: [&str; N],
) -> Result<[&'a Value; N], Error> {
    let object = value.as_object().filter(|m| m.len() == N).ok_or(Error::InvalidIndex)?;
    let mut result = [value; N];
    for (slot, name) in result.iter_mut().zip(names) {
        *slot = object.get(name).ok_or(Error::InvalidIndex)?;
    }
    Ok(result)
}

pub(crate) fn digest(value: &Value) -> Result<&str, Error> {
    value.as_str().filter(|s| transport::valid_hash(s)).ok_or(Error::InvalidIndex)
}

type Page<'a> = ([u8; 32], &'a [u8]);
fn index_pages<'a>(input: &[&'a [u8]]) -> Result<Vec<Page<'a>>, Error> {
    input
        .iter()
        .map(|&bytes| {
            if bytes.len() > MAX_PAGE {
                return Err(Error::TooLarge);
            }
            Ok((Sha256::digest(bytes).into(), bytes))
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Expected<'a> {
    Selected(&'a dyn Fn(&Value) -> Result<(), Error>),
    Frame(&'a [u8]),
    Owner(u64),
}

impl Expected<'_> {
    fn check(self, value: &Value, selected: bool) -> Result<(), Error> {
        match self {
            Self::Selected(check) => {
                if selected {
                    check(value)?;
                }
            }
            Self::Owner(expected) => {
                let generation = transport::counter(value)?;
                if generation == 0 || (selected && generation != expected) {
                    return Err(Error::StaleOwner);
                }
            }
            Self::Frame(bytes) => {
                let [length, version] = fields(value, ["length", "version"])?;
                let length = transport::counter(length)?;
                let version = digest(version)?;
                if !(1..=MAX_FRAME as u64).contains(&length)
                    || (selected
                        && (length != bytes.len() as u64
                            || !transport::matches_digest(version, &Sha256::digest(bytes))))
                {
                    return Err(Error::InvalidIndex);
                }
            }
        }
        Ok(())
    }
}

// A separator commits to the child's actual minimum. Carry the next separator down
// as an exclusive bound, including when the chosen child is last on its page.
fn prove<K: Copy + Ord + FromStr>(
    pages: &[([u8; 32], &[u8])],
    root: &Value,
    target: K,
    expected: Expected<'_>,
    first: Option<K>,
    end: Option<K>,
    depth: usize,
) -> Result<(), Error> {
    walk(
        &mut |hash| {
            let (_, bytes) = pages
                .iter()
                .find(|(id, _)| transport::matches_digest(hash, id))
                .ok_or(Error::MissingObject)?;
            Ok(transport::parse(bytes)?)
        },
        root,
        target,
        &mut |value, selected| expected.check(value, selected),
        first,
        end,
        depth,
    )
}

pub(crate) fn read_path<K: Copy + Ord + FromStr>(
    root: &Value,
    target: K,
    mut read: impl FnMut(&str) -> Result<Vec<u8>, Error>,
    mut pages: Option<&mut Vec<Vec<u8>>>,
) -> Result<Value, Error> {
    let mut selected = None;
    walk(
        &mut |hash| {
            let bytes = read(hash)?;
            let page = checked_page(hash, &bytes)?;
            if let Some(pages) = &mut pages {
                pages.push(bytes);
            }
            Ok(page)
        },
        root,
        target,
        &mut |value, matched| {
            if matched {
                selected = Some(value.clone());
            }
            Ok(())
        },
        None,
        None,
        1,
    )?;
    selected.ok_or(Error::MissingObject)
}

pub(crate) fn proof_path<'a, K: Copy + Ord + FromStr>(
    root: &Value,
    key: K,
    pages: &'a std::collections::BTreeMap<String, Vec<u8>>,
    out: &mut Vec<&'a [u8]>,
) -> Result<(), Error> {
    walk(
        &mut |id| {
            let bytes = pages.get(id).ok_or(Error::MissingObject)?;
            out.push(bytes);
            checked_page(id, bytes)
        },
        root,
        key,
        &mut |_, _| Ok(()),
        None,
        None,
        1,
    )
}

fn walk<K: Copy + Ord + FromStr>(
    read: &mut impl FnMut(&str) -> Result<Value, Error>,
    root: &Value,
    target: K,
    check: &mut impl FnMut(&Value, bool) -> Result<(), Error>,
    first: Option<K>,
    end: Option<K>,
    depth: usize,
) -> Result<(), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::TooLarge);
    }
    let page = read(digest(root)?)?;
    let mut selected = None;
    rows(&page, first, end, |branch, key, value, upper| {
        if !branch {
            check(value, key == target)?;
        }
        if key <= target && upper.is_none_or(|bound| target < bound) {
            selected = Some((branch, key, value, upper));
        }
        Ok(())
    })?;
    let (branch, key, value, upper) = selected.ok_or(Error::MissingObject)?;
    if branch {
        walk(read, value, target, check, Some(key), upper, depth + 1)
    } else if key == target {
        Ok(())
    } else {
        Err(Error::MissingObject)
    }
}

fn checked_page(hash: &str, bytes: &[u8]) -> Result<Value, Error> {
    if bytes.len() > MAX_PAGE {
        return Err(Error::TooLarge);
    }
    if !transport::matches_digest(hash, &Sha256::digest(bytes)) {
        return Err(Error::InvalidIndex);
    }
    Ok(transport::parse(bytes)?)
}

pub(crate) fn rows<'a, K: Copy + Ord + FromStr>(
    page: &'a Value,
    first: Option<K>,
    end: Option<K>,
    mut visit: impl FnMut(bool, K, &'a Value, Option<K>) -> Result<(), Error>,
) -> Result<(), Error> {
    let (list, names, branch) = match page.get("kind").and_then(Value::as_str) {
        Some("branch") => ("children", ["first", "page"], true),
        Some("leaf") => ("entries", ["key", "value"], false),
        _ => return Err(Error::InvalidIndex),
    };
    let [_, rows] = fields(page, ["kind", list])?;
    let rows = rows.as_array().ok_or(Error::InvalidIndex)?;
    if rows.len() > 256 {
        return Err(Error::TooLarge);
    }
    let mut previous = None;
    for row in rows {
        let [key, value] = fields(row, names)?;
        let key: K = key.as_str().and_then(|s| s.parse().ok()).ok_or(Error::InvalidIndex)?;
        if end.is_some_and(|bound| key >= bound) {
            return Err(Error::InvalidIndex);
        }
        if branch {
            digest(value)?;
        }
        if let Some((last, entry)) = previous {
            if last >= key {
                return Err(Error::InvalidIndex);
            }
            visit(branch, last, entry, Some(key))?;
        } else if first.is_some_and(|min| min != key) {
            return Err(Error::InvalidIndex);
        }
        previous = Some((key, value));
    }
    let (key, value) = previous.ok_or(Error::InvalidIndex)?;
    visit(branch, key, value, end)
}

// Follow just the paths for this page of sorted resource ids. The availability
// tree can also contain producers with no resource frame, even between two hits.
pub(crate) fn visit_unavailable<T>(
    root: &Value,
    entries: &[(ResourceId, T)],
    mut read: impl FnMut(&str) -> Result<Vec<u8>, Error>,
    mut emit: impl FnMut(ResourceId),
) -> Result<(), Error> {
    fn visit<T>(
        root: &Value,
        entries: &[(ResourceId, T)],
        first: Option<ResourceId>,
        end: Option<ResourceId>,
        depth: usize,
        read: &mut impl FnMut(&str) -> Result<Vec<u8>, Error>,
        emit: &mut impl FnMut(ResourceId),
    ) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        let hash = digest(root)?;
        let page = checked_page(hash, &read(hash)?)?;
        let mut remaining = entries;
        rows(&page, first, end, |branch, key, value, upper| {
            if !branch && value.as_bool() != Some(true) {
                return Err(Error::InvalidIndex);
            }
            while let Some(((id, _), tail)) = remaining.split_first() {
                if *id >= key {
                    break;
                }
                remaining = tail;
            }
            let Some((id, _)) = remaining.first() else { return Ok(()) };
            if branch && upper.is_none_or(|bound| *id < bound) {
                let n = upper.map_or(remaining.len(), |bound| {
                    remaining.partition_point(|(id, _)| *id < bound)
                });
                let (child, tail) = remaining.split_at(n);
                visit(value, child, Some(key), upper, depth + 1, read, emit)?;
                remaining = tail;
            } else if !branch && key == *id {
                emit(key);
            }
            Ok(())
        })
    }
    if root.is_null() || entries.is_empty() {
        return Ok(());
    }
    visit(root, entries, None, None, 1, &mut read, &mut emit)
}

// A cursor can land at the end of a leaf. Allow a second descent to its
// successor even when the caller requests only one entry.
pub(crate) fn visit_range(
    root: &Value,
    after: Option<ResourceId>,
    mut read: impl FnMut(&str) -> Result<Vec<u8>, Error>,
    mut emit: impl FnMut(ResourceId, &Value, bool) -> Result<bool, Error>,
) -> Result<bool, Error> {
    if root.is_null() {
        return Ok(false);
    }
    let mut scan =
        Scan { after, read: &mut read, emit: &mut emit, remaining: MAX_DEPTH + 256, more: false };
    scan.visit(root, None, None, 1)?;
    Ok(scan.more)
}

struct Scan<'a, R, F> {
    after: Option<ResourceId>,
    read: &'a mut R,
    emit: &'a mut F,
    remaining: usize,
    more: bool,
}
impl<R, F> Scan<'_, R, F>
where
    R: FnMut(&str) -> Result<Vec<u8>, Error>,
    F: FnMut(ResourceId, &Value, bool) -> Result<bool, Error>,
{
    fn visit(
        &mut self,
        root: &Value,
        first: Option<ResourceId>,
        end: Option<ResourceId>,
        depth: usize,
    ) -> Result<(), Error> {
        if depth > MAX_DEPTH {
            return Err(Error::TooLarge);
        }
        if self.remaining == 0 {
            self.more = true;
            return Ok(());
        }
        self.remaining -= 1;
        let hash = digest(root)?;
        let page = checked_page(hash, &(self.read)(hash)?)?;
        rows(&page, first, end, |branch, key, value, upper| {
            if self.more
                || upper.is_some_and(|bound| self.after.is_some_and(|after| bound <= after))
            {
                return Ok(());
            }
            if branch {
                self.visit(value, Some(key), upper, depth + 1)?;
            } else if self.after.is_none_or(|after| key > after) {
                self.more = !(self.emit)(key, value, upper.is_some())?;
            }
            Ok(())
        })
    }
}
