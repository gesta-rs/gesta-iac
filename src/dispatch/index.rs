use super::Error;
use crate::{
    identity::{DispatchId, InstanceId, OperationId, ResourceId, StageId},
    record::{
        MAX_COUNTER, MAX_FRAME,
        transport::{canonical, valid_hash},
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fmt::Write};

/// Public slot metadata. The previous version is a CAS argument, never part of this value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalEntry {
    pub stage: StageId,
    pub operation: OperationId,
    pub resource: ResourceId,
    pub dispatch: DispatchId,
    pub predecessor: u64,
    pub outcome: String,
    pub length: u64,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resolution {
    pub action: String,
    pub instance: InstanceId,
    pub intent: String,
    pub mode: String,
}

/// Progress of the unused replacement reservation, independent of provider outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseState {
    Pending,
    RegistryReleased,
    Confirmed,
}

/// The originating resolution root stays fixed even when later calls change the index.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstanceRelease {
    pub operation: OperationId,
    pub resource: ResourceId,
    pub dispatch: DispatchId,
    pub intent: String,
    pub resolution_root: String,
    pub instance: InstanceId,
    pub state: ReleaseState,
}

/// A blocked resource never started. Unknown and failed calls name their journal dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationReason {
    Unknown,
    Failed,
    Blocked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Obligation {
    pub dispatch: Option<DispatchId>,
    pub reason: ObligationReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObligationEntry {
    pub key: ResourceId,
    pub value: Obligation,
}

/// Complete ordered proposal, not a patch. Both expected roots compare even when null.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObligationUpdate {
    pub operation: OperationId,
    pub phase: String,
    pub expected_journal: Option<String>,
    pub expected_root: Option<String>,
    pub entries: Vec<ObligationEntry>,
}

/// Each resource points to its own ordered dispatch index. A dispatch belongs to one resource.
pub fn journal_root<'a>(
    rows: impl IntoIterator<Item = &'a JournalEntry>,
) -> Result<Option<String>, Error> {
    let mut rows: Vec<_> = rows.into_iter().collect();
    let Some(&first) = rows.first() else { return Ok(None) };
    let mut dispatches = BTreeSet::new();
    for row in &rows {
        if (row.stage, row.operation, row.predecessor)
            != (first.stage, first.operation, first.predecessor)
            || !dispatches.insert(row.dispatch)
            || row.predecessor > MAX_COUNTER
            || !(1..=MAX_FRAME as u64).contains(&row.length)
            || !valid_hash(&row.version)
            || !matches!(
                row.outcome.as_str(),
                "pending" | "unknown" | "observed" | "deleted" | "deleted_prior" | "failed"
            )
        {
            return Err(Error::InvalidIndex);
        }
    }
    rows.sort_unstable_by_key(|row| (row.resource, row.dispatch));
    let mut resources = Vec::new();
    for group in rows.chunk_by(|a, b| a.resource == b.resource) {
        let resource = group.first().ok_or(Error::InvalidIndex)?.resource;
        let root = ordered_root(group.iter().map(|row| (row.dispatch, *row)))?;
        resources.push((resource, root.ok_or(Error::InvalidIndex)?));
    }
    ordered_root(resources)
}

pub fn dirty_root(members: impl IntoIterator<Item = ResourceId>) -> Result<Option<String>, Error> {
    let mut members: Vec<_> = members.into_iter().collect();
    members.sort_unstable();
    ordered_root(members.into_iter().map(|id| (id, true)))
}

pub fn resolution_root<'a>(
    entries: impl IntoIterator<Item = (DispatchId, &'a Resolution)>,
) -> Result<Option<String>, Error> {
    let mut entries: Vec<_> = entries.into_iter().collect();
    for (_, entry) in &entries {
        if !valid_hash(&entry.intent)
            || !matches!(
                entry.mode.as_str(),
                "approved" | "reduced" | "satisfied" | "refused" | "blocked"
            )
            || !matches!(
                entry.action.as_str(),
                "create"
                    | "update"
                    | "delete"
                    | "cleanup"
                    | "replace_create_first"
                    | "replace_delete_first"
                    | "create_replacement"
                    | "retain"
                    | "noop"
            )
        {
            return Err(Error::InvalidIndex);
        }
    }
    entries.sort_unstable_by_key(|&(id, _)| id);
    ordered_root(entries)
}

pub(crate) fn ordered_root<K: Copy + Ord + Serialize, V: Serialize>(
    entries: impl IntoIterator<Item = (K, V)>,
) -> Result<Option<String>, Error> {
    ordered_pages(entries, None)
}

pub(crate) fn ordered_pages<K: Copy + Ord + Serialize, V: Serialize>(
    entries: impl IntoIterator<Item = (K, V)>,
    mut output: Option<&mut std::collections::BTreeMap<String, String>>,
) -> Result<Option<String>, Error> {
    let mut level = pages(
        entries,
        br#"{"entries":["#,
        br#"],"kind":"leaf"}"#,
        |key, value| json!({"key": key, "value": value}),
        &mut output,
    )?;
    while level.len() > 1 {
        level = pages(
            level,
            br#"{"children":["#,
            br#"],"kind":"branch"}"#,
            |first, page| json!({"first": first, "page": page}),
            &mut output,
        )?;
    }
    Ok(level.pop().map(|(_, digest)| digest))
}

// Stream canonical array members into the digest. Include both delimiters and each comma
// in the byte budget, without serializing the growing page again after every insertion.
fn pages<K: Copy + Ord, V>(
    entries: impl IntoIterator<Item = (K, V)>,
    prefix: &[u8],
    suffix: &[u8],
    encode: impl Fn(K, V) -> Value,
    output: &mut Option<&mut std::collections::BTreeMap<String, String>>,
) -> Result<Vec<(K, String)>, Error> {
    const MAX_BYTES: usize = 65_536;
    const MAX_ENTRIES: usize = 256;
    let overhead = prefix.len() + suffix.len();
    let mut pages = Vec::new();
    let mut first = None;
    let mut previous = None;
    let mut count = 0;
    let mut size = overhead;
    let mut buffer = output.as_ref().map(|_| prefix.to_vec());
    let mut hash = Sha256::new_with_prefix(prefix);
    let mut emit = |hash: Sha256, buffer: Option<Vec<u8>>| -> Result<String, Error> {
        let digest = finish(hash, suffix);
        if let (Some(pages), Some(mut bytes)) = (output.as_deref_mut(), buffer) {
            if pages.len() >= 4096 {
                return Err(Error::TooLarge);
            }
            bytes.extend_from_slice(suffix);
            pages
                .insert(digest.clone(), String::from_utf8(bytes).map_err(|_| Error::InvalidIndex)?);
        }
        Ok(digest)
    };
    for (key, value) in entries {
        if previous.is_some_and(|prev| prev >= key) {
            return Err(Error::InvalidIndex);
        }
        previous = Some(key);
        let bytes = canonical(&encode(key, value))?;
        if overhead + bytes.len() > MAX_BYTES {
            return Err(Error::TooLarge);
        }
        if let Some(min) = first
            && (count == MAX_ENTRIES || size + 1 + bytes.len() > MAX_BYTES)
        {
            let completed = buffer.as_mut().map(|b| std::mem::replace(b, prefix.to_vec()));
            pages.push((min, emit(hash, completed)?));
            count = 0;
            size = overhead;
            hash = Sha256::new_with_prefix(prefix);
        }
        if count == 0 {
            first = Some(key);
        } else {
            hash.update(b",");
            if let Some(b) = &mut buffer {
                b.push(b',');
            }
            size += 1;
        }
        hash.update(&bytes);
        if let Some(b) = &mut buffer {
            b.extend_from_slice(&bytes);
        }
        size += bytes.len();
        count += 1;
    }
    if let Some(min) = first {
        pages.push((min, emit(hash, buffer)?));
    }
    Ok(pages)
}

pub(super) fn finish(mut hash: Sha256, suffix: &[u8]) -> String {
    hash.update(suffix);
    let mut digest = String::with_capacity(64);
    for byte in hash.finalize() {
        let _ = write!(digest, "{byte:02x}");
    }
    digest
}
