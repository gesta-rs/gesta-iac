//! `state migrate`: move a stage to another store, byte for byte.
//!
//! The order makes every crash converge when the migrate runs again, and keeps the state whole
//! in one store or the other throughout:
//!
//! 1. Lock the stage in both stores. The target must not hold the stage, unless an earlier
//!    migrate from this source was copying into it.
//! 2. Mark the target "moved to SOURCE", so nothing runs against a half-made copy.
//! 3. Mark the source "moved to TARGET", so nothing changes the state while it is copied.
//! 4. Copy the keyring, the rows and the outputs record, and remove what the target holds
//!    that the source does not.
//! 5. Log a `migrated` entry in the target: its history starts there.
//! 6. Check that the target holds exactly the source's bytes, then clear the target's marker.
//! 7. Delete the source's rows and outputs record. Its marker stays, so runs against it are
//!    refused and told where the stage went. Its keyring stays too: it holds only wrapped keys.
//!
//! Sealed bytes open in any store: their AAD names the stack, stage and fqn, not the store. So
//! a migrate needs no key.

use std::collections::BTreeMap;

use crate::StageAddress;
use crate::engine::Error;
use crate::state::{StateStore, StoreError};

/// What a migrate moved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Migrated {
    /// Rows copied; 0 when an earlier migrate had copied everything and this one only finished.
    pub rows: usize,
    pub keyring: bool,
    pub outputs: bool,
}

/// Move `stage` from `source`, named `from`, to `target`, named `to`. The names are what a run
/// sets `GESTA_STATE` to (`local`, `scheme:NAME`), and what the markers say.
pub async fn migrate<A: StateStore, B: StateStore>(
    source: &A,
    from: &str,
    target: &B,
    to: &str,
    stage: &StageAddress,
) -> Result<Migrated, Error> {
    stage.require_default()?;
    let holder = format!("state migrate (process {})", std::process::id());
    let source_lock = source.lock(stage, &holder).await?.for_address(stage)?;
    let target_lock = target.lock(stage, &holder).await?.for_address(stage)?;
    let moved = migrate_locked(source, from, target, to, stage).await?;
    target_lock.close().await?;
    source_lock.close().await?;
    Ok(moved)
}

async fn migrate_locked<A: StateStore, B: StateStore>(
    source: &A,
    from: &str,
    target: &B,
    to: &str,
    stage: &StageAddress,
) -> Result<Migrated, Error> {
    let refuse = |message: String| Err(Error::Migrate(message));
    let source_moved = source.moved(stage).await?;
    let target_moved = target.moved(stage).await?;
    match (&source_moved, &target_moved) {
        // An earlier migrate copied everything and cleared the target's marker: only the
        // source's leftovers remain to delete.
        (Some(went), None) if went == to => {
            clear_source(source, stage).await?;
            return Ok(Migrated { rows: 0, keyring: false, outputs: false });
        }
        (Some(went), _) if went != to => {
            return Err(StoreError::Moved { stage: stage.to_string(), to: went.clone() }.into());
        }
        // The target is marked as moved to this source: an earlier migrate was copying into
        // it, or the stage once moved from there to here and is going back.
        (_, Some(back)) if back == from => {}
        (_, Some(went)) => {
            return refuse(format!(
                "{stage} in {to} is marked as moved to {went}; migrate it from there"
            ));
        }
        (_, None) => {
            if !holds_nothing(target, stage).await? {
                return refuse(format!(
                    "{stage} already holds state in {to}; migrate moves a stage only into a \
                     store where it holds none"
                ));
            }
        }
    }
    let (keyring, rows, outputs) =
        (source.keyring(stage).await?, source.list(stage).await?, source.outputs(stage).await?);
    if source_moved.is_none() && keyring.is_none() && rows.is_empty() && outputs.is_none() {
        return refuse(format!("{stage} holds no state in {from}; nothing to migrate"));
    }

    target.set_moved(stage, Some(from)).await?;
    if source_moved.is_none() {
        source.set_moved(stage, Some(to)).await?;
    }
    copy(target, stage, keyring.as_deref(), &rows, outputs.as_deref()).await?;
    target.migrated(stage, from).await?;
    let copied =
        (target.keyring(stage).await?, target.list(stage).await?, target.outputs(stage).await?);
    if copied != (keyring.clone(), rows.clone(), outputs.clone()) {
        return refuse(format!(
            "the copy of {stage} in {to} differs from {from}'s; nothing was deleted from {from}: \
             run the migrate again"
        ));
    }
    target.set_moved(stage, None).await?;
    clear_source(source, stage).await?;
    Ok(Migrated { rows: rows.len(), keyring: keyring.is_some(), outputs: outputs.is_some() })
}

async fn holds_nothing<S: StateStore>(store: &S, stage: &StageAddress) -> Result<bool, StoreError> {
    Ok(store.list(stage).await?.is_empty()
        && store.keyring(stage).await?.is_none()
        && store.outputs(stage).await?.is_none())
}

/// Make the target hold exactly these, writing only what differs.
async fn copy<S: StateStore>(
    target: &S,
    stage: &StageAddress,
    keyring: Option<&[u8]>,
    rows: &BTreeMap<String, Vec<u8>>,
    outputs: Option<&[u8]>,
) -> Result<(), StoreError> {
    if let Some(keyring) = keyring
        && target.keyring(stage).await?.as_deref() != Some(keyring)
    {
        target.put_keyring(stage, keyring).await?;
    }
    let held = target.list(stage).await?;
    for (fqn, bytes) in rows {
        if held.get(fqn) != Some(bytes) {
            target.put(stage, fqn, bytes).await?;
        }
    }
    for fqn in held.keys().filter(|fqn| !rows.contains_key(*fqn)) {
        target.delete(stage, fqn).await?;
    }
    match outputs {
        Some(record) if target.outputs(stage).await?.as_deref() != Some(record) => {
            target.put_outputs(stage, record).await?;
        }
        None if target.outputs(stage).await?.is_some() => target.delete_outputs(stage).await?,
        _ => {}
    }
    Ok(())
}

async fn clear_source<S: StateStore>(source: &S, stage: &StageAddress) -> Result<(), StoreError> {
    for fqn in source.list(stage).await?.keys() {
        source.delete(stage, fqn).await?;
    }
    if source.outputs(stage).await?.is_some() {
        source.delete_outputs(stage).await?;
    }
    Ok(())
}
