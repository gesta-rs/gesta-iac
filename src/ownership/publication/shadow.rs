use super::{canonical, matches_digest, valid_hash};
use crate::{
    identity::{DispatchId, EvidenceId, InstanceId},
    ownership::{CleanupPolicy, RemovalPolicy},
};
use crate::{
    identity::{OperationId, ResourceId, StageId},
    ownership::{Error, Owner},
    record::transport,
    registry::Grant,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub type OwnerChanges = BTreeMap<ResourceId, Option<Owner>>;

/// Public cursor only. A message never supplies its own completion or visibility flag.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Progress {
    pub operation: OperationId,
    pub manifest: String,
    pub root: String,
    pub next_batch: u64,
    pub offset: usize,
    pub leaf_index: u64,
    pub complete: bool,
    pub visible: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Child {
    first: ResourceId,
    page: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Branch {
    kind: String,
    children: Vec<Child>,
}
#[derive(Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Page {
    hash: String,
    min: Option<ResourceId>,
    end: Option<ResourceId>,
    depth: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    key: ResourceId,
    value: Change,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Change {
    #[serde(deserialize_with = "Option::deserialize")]
    pub(crate) before: Option<Owner>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub(crate) after: Option<Owner>,
    #[serde(deserialize_with = "Option::deserialize")]
    disposition: Option<CopyDisposition>,
}

/// Removal evidence is retained separately from the new set of active copies.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(tag = "action", rename_all = "lowercase", deny_unknown_fields)]
pub enum CopyDisposition {
    Deleted {
        dispatch: DispatchId,
        instance: InstanceId,
    },
    Retained {
        stage: StageId,
        resource: ResourceId,
        operation: OperationId,
        instance: InstanceId,
        evidence: EvidenceId,
        safeguard: CleanupPolicy,
    },
}

impl CopyDisposition {
    pub(crate) fn retained(
        before: &Owner,
        operation: OperationId,
        copy: &crate::ownership::CopyEvidence,
    ) -> Self {
        Self::Retained {
            stage: before.stage(),
            resource: before.resource(),
            operation,
            instance: copy.id,
            evidence: copy.evidence,
            safeguard: CleanupPolicy { protect: false, removal: RemovalPolicy::Retain },
        }
    }
}

impl Change {
    pub(crate) fn check(
        &self,
        stage: StageId,
        operation: OperationId,
        key: ResourceId,
        existing: Option<&Owner>,
    ) -> Result<(), Error> {
        if self.before.as_ref() != existing {
            return Err(Error::StaleOwner);
        }
        if self.before.is_none() && self.after.is_none() {
            return Err(Error::InvalidOwner);
        }
        for owner in self.before.iter().chain(&self.after) {
            if owner.stage() != stage || owner.resource() != key {
                return Err(Error::InvalidOwner);
            }
        }
        if let Some(after) = &self.after
            && (after.operation() != operation
                || after.generation() != self.before.as_ref().map_or(1, Owner::generation)
                || self
                    .before
                    .as_ref()
                    .is_some_and(|old| old.kind() != after.kind() || old.token() != after.token()))
        {
            return Err(Error::InvalidOwner);
        }
        self.check_disposition(operation)
    }

    fn check_disposition(&self, operation: OperationId) -> Result<(), Error> {
        let Some(action) = &self.disposition else { return Ok(()) };
        let old = self.before.as_ref().ok_or(Error::InvalidOwner)?;
        let id = match action {
            CopyDisposition::Deleted { instance, .. } => instance,
            CopyDisposition::Retained {
                stage,
                resource,
                operation: op,
                instance,
                evidence,
                safeguard,
            } => {
                if *stage != old.stage()
                    || *resource != old.resource()
                    || *op != operation
                    || safeguard.protect
                    || safeguard.removal != RemovalPolicy::Retain
                    || !old.instances().iter().any(|c| c.id == *instance && c.evidence == *evidence)
                {
                    return Err(Error::InvalidOwner);
                }
                instance
            }
        };
        if !old.instances().iter().any(|c| c.id == *id)
            || self.after.as_ref().is_some_and(|a| a.instances().iter().any(|c| c.id == *id))
        {
            return Err(Error::WrongInstance);
        }
        Ok(())
    }
}

/// Already admitted delta pages only. Verify the transferred bytes independently of
/// the stage's object dictionary. Keep the remaining suffix private to this transaction.
#[derive(Debug, PartialEq)]
pub struct Shadow {
    stage: StageId,
    cursor: Progress,
    frontier: Vec<Page>,
    pages: usize,
    cached: Vec<Value>,
    last: Option<[u8; 32]>,
    pub(super) changes: OwnerChanges,
    pub(super) dispositions: BTreeMap<ResourceId, CopyDisposition>,
}

// Only the local transaction codec can deserialize a shadow. Participant
// messages must go through the checked branch and batch transitions.
#[derive(Serialize, Deserialize)]
#[serde(remote = "Shadow", deny_unknown_fields)]
pub(super) struct StoredShadow {
    stage: StageId,
    cursor: Progress,
    frontier: Vec<Page>,
    pages: usize,
    cached: Vec<Value>,
    last: Option<[u8; 32]>,
    changes: OwnerChanges,
    dispositions: BTreeMap<ResourceId, CopyDisposition>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    operation: OperationId,
    manifest: String,
    index: u64,
    leaf: String,
    offset: usize,
    limit: usize,
    entries: Vec<Value>,
    #[serde(deserialize_with = "Option::deserialize")]
    suffix: Option<Vec<Value>>,
}

impl Shadow {
    /// Create only from the commitment in the decided manifest. No stage data is visible.
    pub fn new(
        stage: StageId,
        operation: OperationId,
        manifest: String,
        root: String,
    ) -> Result<Self, Error> {
        if !valid_hash(&manifest) || !valid_hash(&root) {
            return Err(Error::DecisionMismatch);
        }
        let page = Page { hash: root.clone(), min: None, end: None, depth: 1 };
        let cursor = Progress {
            operation,
            manifest,
            root,
            next_batch: 0,
            offset: 0,
            leaf_index: 0,
            complete: false,
            visible: false,
        };
        Ok(Self {
            stage,
            cursor,
            frontier: vec![page],
            pages: 1,
            cached: Vec::new(),
            last: None,
            changes: BTreeMap::new(),
            dispositions: BTreeMap::new(),
        })
    }
    pub fn progress(&self) -> &Progress {
        &self.cursor
    }

    /// Next authenticated branch or leaf, including a partially consumed leaf.
    pub(super) fn next_page(&self) -> Option<&str> {
        self.frontier.last().map(|page| page.hash.as_str())
    }

    /// Longest prefix that fits the v9 count and canonical array byte limits.
    pub(crate) fn batch_len(remaining: &[Value], limit: usize) -> Result<usize, Error> {
        let mut size = 2;
        let mut allowed = 0;
        for entry in remaining.iter().take(limit.min(64)) {
            size += canonical(entry)?.len() + usize::from(allowed > 0);
            if size > 32768 {
                break;
            }
            allowed += 1;
        }
        if allowed == 0 {
            return Err(Error::TooLarge);
        }
        Ok(allowed)
    }

    pub(super) fn valid(&self, d: &super::Decision, root: &str) -> bool {
        let p = &self.cursor;
        self.stage == d.stage
            && p.operation == d.operation
            && p.manifest == d.manifest
            && p.root == root
            && !p.visible
            && p.complete == self.frontier.is_empty()
            && (p.next_batch == 0) == self.last.is_none()
            && p.leaf_index <= p.next_batch
            && p.next_batch <= self.changes.len() as u64
            && (1..=4096).contains(&self.pages)
            && p.leaf_index + self.frontier.len() as u64 <= self.pages as u64
            && self
                .frontier
                .iter()
                .all(|page| valid_hash(&page.hash) && (1..=16).contains(&page.depth))
            && if p.offset == 0 {
                self.cached.is_empty()
            } else {
                !p.complete && self.cached.len() <= 256 && p.offset < self.cached.len()
            }
    }

    /// Replace exactly the next branch with its children in ascending traversal order.
    pub fn expand(&mut self, page: Value) -> Result<(), Error> {
        let top = self.frontier.last().ok_or(Error::WrongPage)?;
        let bytes = canonical(&page)?;
        if bytes.len() > 65536 {
            return Err(Error::TooLarge);
        }
        if self.cursor.offset != 0 || !matches_digest(&top.hash, &Sha256::digest(&bytes)) {
            return Err(Error::WrongPage);
        }
        let branch: Branch = serde_json::from_value(page).map_err(|_| Error::WrongPage)?;
        let children = branch.children;
        if branch.kind != "branch"
            || children.is_empty()
            || children.len() > 256
            || top.depth >= 16
            || self.pages + children.len() > 4096
        {
            return Err(Error::WrongPage);
        }
        let mut end = top.end;
        for child in children.iter().rev() {
            if !valid_hash(&child.page) || end.is_some_and(|bound| child.first >= bound) {
                return Err(Error::WrongPage);
            }
            end = Some(child.first);
        }
        if top.min.is_some() && top.min != end {
            return Err(Error::WrongPage);
        }
        let mut end = top.end;
        let depth = top.depth + 1;
        self.frontier.pop();
        self.pages += children.len();
        for child in children.into_iter().rev() {
            self.frontier.push(Page { hash: child.page, min: Some(child.first), end, depth });
            end = Some(child.first);
        }
        Ok(())
    }

    /// Accept a canonical authenticated stage message. `existing` reads the pinned registry
    /// predecessor, not the shadow or a claim supplied in the incoming batch.
    pub fn apply<'a>(
        &mut self,
        bytes: &[u8],
        active: &Grant,
        now_ms: u64,
        existing: impl Fn(ResourceId) -> Option<&'a Owner>,
    ) -> Result<&Progress, Error> {
        if bytes.len() > 69632 {
            return Err(Error::TooLarge);
        }
        let mut value = transport::parse(bytes).map_err(|_| Error::BatchConflict)?;
        let assertion =
            value.as_object_mut().and_then(|m| m.remove("grant")).ok_or(Error::BatchConflict)?;
        let grant: Grant = serde_json::from_value(assertion).map_err(|_| Error::BatchConflict)?;
        active.check(&grant, now_ms)?;
        // The approved slice survives a renewal or takeover; its temporary grant does not.
        let fingerprint: [u8; 32] = Sha256::digest(canonical(&value)?).into();
        let batch: Batch = serde_json::from_value(value).map_err(|_| Error::BatchConflict)?;
        if active.stage != self.stage {
            return Err(Error::WrongStage);
        }
        let p = &self.cursor;
        if batch.operation != p.operation || active.operation.is_some_and(|id| id != p.operation) {
            return Err(Error::SupersededOperation);
        }
        if batch.manifest != p.manifest {
            return Err(Error::DecisionMismatch);
        }
        if batch.index.checked_add(1) == Some(p.next_batch) {
            return if self.last == Some(fingerprint) {
                Ok(&self.cursor)
            } else {
                Err(Error::BatchConflict)
            };
        }
        if batch.index != p.next_batch || batch.offset != p.offset {
            return Err(Error::StaleBatch);
        }
        let page = self.frontier.last().ok_or(Error::WrongLeaf)?;
        if batch.leaf != page.hash {
            return Err(Error::WrongLeaf);
        }
        let count = batch.entries.len();
        if count == 0 || batch.limit == 0 || count > batch.limit.min(64) {
            return Err(Error::BatchConflict);
        }
        let mut entries = batch.entries;
        let full = if p.offset == 0 {
            entries.extend(batch.suffix.ok_or(Error::BatchConflict)?);
            if entries.len() > 256 {
                return Err(Error::TooLarge);
            }
            // The only leaf fields in canonical key order are entries and kind.
            let array = Value::Array(entries);
            let encoded = canonical(&array)?;
            let Value::Array(values) = array else { return Err(Error::WrongLeaf) };
            entries = values;
            let mut hash = Sha256::new();
            hash.update(b"{\"entries\":");
            hash.update(&encoded);
            hash.update(b",\"kind\":\"leaf\"}");
            if encoded.len() + br#"{"entries":,"kind":"leaf"}"#.len() > 65536 {
                return Err(Error::TooLarge);
            }
            if !matches_digest(&page.hash, &hash.finalize()) {
                return Err(Error::BatchConflict);
            }
            let mut prior = None;
            for entry in &entries {
                let key = entry
                    .get("key")
                    .and_then(Value::as_str)
                    .and_then(|s| s.parse::<ResourceId>().ok())
                    .ok_or(Error::WrongLeaf)?;
                if prior.is_none() && page.min.is_some_and(|min| min != key)
                    || prior.is_some_and(|id| id >= key)
                    || page.end.is_some_and(|end| end <= key)
                {
                    return Err(Error::WrongLeaf);
                }
                prior = Some(key);
            }
            entries.as_slice()
        } else {
            if batch.suffix.is_some()
                || self.cached.get(p.offset..p.offset + count) != Some(entries.as_slice())
            {
                return Err(Error::BatchConflict);
            }
            self.cached.as_slice()
        };
        let remaining = full.get(p.offset..).ok_or(Error::StaleBatch)?;
        if Self::batch_len(remaining, batch.limit)? != count {
            return Err(Error::BatchConflict);
        }
        // Validate the entire slice before advancing any durable state.
        let mut changes = Vec::with_capacity(count);
        for item in remaining.iter().take(count) {
            let entry = Entry::deserialize(item).map_err(|_| Error::InvalidOwner)?;
            let change = entry.value;
            change.check(self.stage, p.operation, entry.key, existing(entry.key))?;
            changes.push((entry.key, change.after, change.disposition));
        }
        let exhausted = count == remaining.len();
        for (id, owner, disposition) in changes {
            self.changes.insert(id, owner);
            if let Some(action) = disposition {
                self.dispositions.insert(id, action);
            }
        }
        self.last = Some(fingerprint);
        self.cursor.next_batch += 1;
        if exhausted {
            self.cached = Vec::new();
            self.frontier.pop();
            self.cursor.leaf_index += 1;
            self.cursor.offset = 0;
            self.cursor.complete = self.frontier.is_empty();
        } else {
            if self.cursor.offset == 0 {
                self.cached = entries;
            }
            self.cursor.offset += count;
        }
        Ok(&self.cursor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize, Deserialize)]
    struct Stored(#[serde(with = "StoredShadow")] Shadow);

    #[test]
    fn reopen_mid_leaf_preserves_replay_and_the_untransmitted_suffix() {
        let cases: BTreeMap<_, _> =
            include_str!("../../../tests/fixtures/m32-1/v9/participants.jsonl")
                .lines()
                .filter(|s| s.contains("wide-batch-"))
                .map(|s| {
                    let row: Value = serde_json::from_str(s).unwrap();
                    (row["case"].as_str().unwrap().to_owned(), row)
                })
                .collect();
        for suffix in ["", "-bytes"] {
            let first = &cases[&format!("wide-batch-0{suffix}")];
            let second = &cases[&format!("wide-batch-1{suffix}")];
            let grant: Grant =
                serde_json::from_value(first["input"]["before"]["active"].clone()).unwrap();
            let message = &first["input"]["message"];
            let mut stored = Stored(
                Shadow::new(
                    grant.stage,
                    serde_json::from_value(message["operation"].clone()).unwrap(),
                    message["manifest"].as_str().unwrap().into(),
                    message["leaf"].as_str().unwrap().into(),
                )
                .unwrap(),
            );
            let bytes = canonical(message).unwrap();
            stored.0.apply(&bytes, &grant, 2000, |_| None).unwrap();
            let mut restored: Stored =
                serde_json::from_slice(&serde_json::to_vec(&stored).unwrap()).unwrap();
            for row in [first, second] {
                let bytes = canonical(&row["input"]["message"]).unwrap();
                let cursor = restored.0.apply(&bytes, &grant, 2000, |_| None).unwrap();
                assert_eq!(serde_json::to_value(cursor).unwrap(), row["expect"]["ok"]);
            }
            assert_eq!(restored.0.changes.len(), if suffix.is_empty() { 65 } else { 40 });
        }
    }
}
