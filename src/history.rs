//! A stage's version log, read back: the stage rebuilt at a seq, and a restore planned from it.

use std::collections::BTreeMap;
use std::fmt;

use crate::StageAddress;
use crate::state::{Entry, OUTPUTS_NAME, Op, ResourceState, Status};

/// Log entries asked for per request when reading the whole log.
pub(crate) const PAGE: usize = 256;

/// A row's status and instance id, as a restore shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowAt {
    pub status: Status,
    pub instance_id: String,
}

impl RowAt {
    pub(crate) fn of(row: &ResourceState) -> Self {
        Self { status: row.status, instance_id: row.instance_id.clone() }
    }
}

/// One row a restore changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub fqn: String,
    /// The row now; `None` if the stage has none.
    pub now: Option<RowAt>,
    /// The row the restore writes back; `None` removes it.
    pub then: Option<RowAt>,
}

/// What a restore does to the stage's outputs record: when each was written (milliseconds since
/// the Unix epoch), `None` where there is no record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputsChange {
    pub now: Option<u64>,
    pub then: Option<u64>,
}

/// A restore planned by [`Session::plan_restore`](crate::Session::plan_restore) and carried out
/// by [`Session::restore`](crate::Session::restore).
#[derive(Clone)]
pub struct Restore {
    pub(crate) stage: StageAddress,
    /// The seq the stage is restored to.
    pub seq: u64,
    /// The newest seq before the restore: restoring to it undoes the restore.
    pub undo: u64,
    /// What changes, by fqn. Empty when the stage's rows are already as they were at `seq`.
    pub changes: Vec<Change>,
    /// What changes about the outputs record, if anything.
    pub outputs: Option<OutputsChange>,
    /// What to write, by fqn (the outputs record as `.outputs`): the bytes the log holds, or
    /// `None` to remove it.
    pub(crate) writes: Vec<(String, Option<Vec<u8>>)>,
    /// The rows and the stored outputs record when the restore was planned; a restore of a stage
    /// that changed since is refused.
    pub(crate) seen: (Vec<ResourceState>, Option<Vec<u8>>),
}

impl Restore {
    /// Whether the restore changes nothing.
    pub fn is_empty(&self) -> bool {
        self.writes.is_empty()
    }
}

impl fmt::Debug for Restore {
    // The writes may be plaintext rows.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Restore")
            .field("stage", &self.stage)
            .field("seq", &self.seq)
            .field("undo", &self.undo)
            .field("changes", &self.changes)
            .field("outputs", &self.outputs)
            .finish_non_exhaustive()
    }
}

/// The stage's rows at `seq`, as stored, and its outputs record under [`OUTPUTS_NAME`]: each
/// name's latest write or delete at or before it, and nothing where that is a delete.
pub(crate) fn rebuild(entries: &[Entry], seq: u64) -> BTreeMap<String, Vec<u8>> {
    let mut latest: BTreeMap<&str, &Entry> = BTreeMap::new();
    let writes = [Op::Put, Op::Delete, Op::Outputs, Op::DeleteOutputs];
    let rows = entries.iter().filter(|e| e.seq <= seq && writes.contains(&e.op));
    for entry in rows {
        let Some(fqn) = entry.fqn.as_deref() else { continue };
        if latest.get(fqn).is_none_or(|e| e.seq < entry.seq) {
            latest.insert(fqn, entry);
        }
    }
    latest
        .into_iter()
        .filter_map(|(fqn, e)| {
            let kept = matches!(e.op, Op::Put | Op::Outputs);
            Some((fqn.to_owned(), e.bytes.clone().filter(|_| kept)?))
        })
        .collect()
}

/// Whether `name` is the outputs record's, not a row's.
pub(crate) fn is_outputs(name: &str) -> bool {
    name == OUTPUTS_NAME
}
