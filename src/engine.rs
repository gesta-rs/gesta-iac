//! The engine and its sessions: one locked stage at a time.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

use futures_util::StreamExt;
use futures_util::stream;
use serde_json::Value as Json;

use crate::apply::{Report, apply};
use crate::drift::{self, Drift};
use crate::history::{Change, OutputsChange, PAGE, Restore, RowAt, is_outputs, rebuild};
use crate::input::{pick, resolve};
use crate::names::new_instance_id;
use crate::nuke::{self, Nuke, NukeOptions, NukeReport};
use crate::outputs::{self, Externals, Record};
use crate::plan::{Observations, Plan, Probe, plan, settle_probes};
use crate::resource::{Adopt, Cx, Observed, Providers};
use crate::seal::{
    KeyWrapper, Keyring, OpenKeyring, SealError, Sealing, finish_stage, open_stage, read_stage,
};
use crate::stack::Stack;
use crate::state::{
    Codec, Entry, History, Lock, OUTPUTS_NAME, Op, Removal, ResourceState, StateStore, StoreError,
};
use crate::{StageAddress, StageBinding};

/// Concurrent provider calls by default.
pub const DEFAULT_CONCURRENCY: usize = 8;

/// Why a plan or apply could not run (as opposed to a step failing, which is in the [`Report`]).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the stack is invalid:\n  - {}", .0.join("\n  - "))]
    Invalid(Vec<String>),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Secret(#[from] crate::secret::SecretError),
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error("this plan is for {plan}, but the session is for {session}")]
    WrongStage { plan: String, session: String },
    #[error("the state changed since this plan was made; plan again")]
    StalePlan,
    /// `state restore` cannot rebuild the stage at the seq asked for.
    #[error("{0}")]
    Restore(String),
    /// `state migrate` refused, before it changed anything.
    #[error("{0}")]
    Migrate(String),
    /// `--state` or `GESTA_STATE` names no store this program can open.
    #[error("{0}")]
    Choice(String),
}

/// Plans and applies stacks against a [`StateStore`] with a set of [`Providers`].
pub struct Engine<S> {
    store: S,
    providers: Providers,
    concurrency: usize,
    new_id: Box<dyn Fn(&str) -> String>,
    keys: Vec<Box<dyn KeyWrapper>>,
}

impl<S: StateStore> Engine<S> {
    pub fn new(store: S, providers: Providers) -> Self {
        Self {
            store,
            providers,
            concurrency: DEFAULT_CONCURRENCY,
            new_id: Box::new(new_instance_id),
            keys: Vec::new(),
        }
    }

    /// Open stages with `key` too. A plaintext stage opened with a key is sealed, under every
    /// key the engine has; a sealed stage opens with any key its keyring holds. See
    /// [`crate::seal`].
    pub fn with_state_key(mut self, key: impl KeyWrapper + 'static) -> Self {
        self.keys.push(Box::new(key));
        self
    }

    fn wrappers<'k>(&'k self, keys: &[&'k dyn KeyWrapper]) -> Vec<&'k dyn KeyWrapper> {
        self.keys.iter().map(|k| &**k as &dyn KeyWrapper).chain(keys.iter().copied()).collect()
    }

    /// At most `n` provider calls at once (at least 1).
    pub fn with_concurrency(mut self, n: usize) -> Self {
        self.concurrency = n.max(1);
        self
    }

    /// Replace instance id generation (given the resource's fqn), e.g. with a counter in tests.
    /// Ids must be unique and stable once written: they name cloud resources.
    pub fn with_instance_ids(mut self, new_id: impl Fn(&str) -> String + 'static) -> Self {
        self.new_id = Box::new(new_id);
        self
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// Lock `stage` for this session. Fails with [`StoreError::Locked`] while another session
    /// (here or in another process) holds it. With the engine's keys, an empty stage is sealed,
    /// a plaintext stage with rows is refused (see [`Engine::seal`]), and a sealing or rotation
    /// a crash interrupted is finished. Every row must open, or nothing is written and the error
    /// names the row.
    pub async fn open(&self, stage: &StageAddress) -> Result<Session<'_, S>, StoreError> {
        self.open_with(stage, &[]).await
    }

    /// [`Engine::open`] with `keys` as well as the engine's own.
    pub async fn open_with(
        &self,
        stage: &StageAddress,
        keys: &[&dyn KeyWrapper],
    ) -> Result<Session<'_, S>, StoreError> {
        self.lock_and_open(stage, keys, false).await
    }

    async fn lock_and_open(
        &self,
        stage: &StageAddress,
        keys: &[&dyn KeyWrapper],
        seal: bool,
    ) -> Result<Session<'_, S>, StoreError> {
        stage.require_default()?;
        let since =
            SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
        let holder = format!("process {} (since unix time {since})", std::process::id());
        let lock = self.store.lock(stage, &holder).await?.for_address(stage)?;
        if let Some(to) = self.store.moved(stage).await? {
            return Err(StoreError::Moved { stage: stage.to_string(), to });
        }
        let (keyring, sealing) = open_stage(&self.store, stage, &self.wrappers(keys), seal).await?;
        let codec = Codec::new(stage, keyring.as_ref().map(OpenKeyring::sealer));
        Ok(Session { engine: self, stage: stage.clone(), codec, keyring, sealing, lock })
    }

    /// [`Engine::open`], sealing the stage first if it holds plaintext rows. `open` seals only
    /// an empty stage, and refuses a plaintext one with rows when it has keys: that is also what a
    /// sealed stage looks like after someone removed its keyring and replaced its rows.
    pub async fn seal(&self, stage: &StageAddress) -> Result<Session<'_, S>, StoreError> {
        self.seal_with(stage, &[]).await
    }

    /// [`Engine::seal`] with `keys` as well as the engine's own.
    pub async fn seal_with(
        &self,
        stage: &StageAddress,
        keys: &[&dyn KeyWrapper],
    ) -> Result<Session<'_, S>, StoreError> {
        self.lock_and_open(stage, keys, true).await
    }

    /// The stage's rows, sorted by fqn, opened with the engine's keys, without taking the lock or
    /// writing anything.
    pub async fn read(&self, stage: &StageAddress) -> Result<Vec<ResourceState>, StoreError> {
        self.read_with(stage, &[]).await
    }

    /// [`Engine::read`] with `keys` as well as the engine's own.
    pub async fn read_with(
        &self,
        stage: &StageAddress,
        keys: &[&dyn KeyWrapper],
    ) -> Result<Vec<ResourceState>, StoreError> {
        read_stage(&self.store, stage, &self.wrappers(keys)).await
    }

    /// Read every settled row's resource from the cloud and compare it with what state recorded,
    /// without running a program, taking the lock, or changing anything. `keys` open a sealed
    /// stage, as for [`Session::plan_with`].
    pub async fn drift(
        &self,
        stage: &StageAddress,
        keys: &[&dyn KeyWrapper],
    ) -> Result<Drift, Error> {
        let rows = read_stage(&self.store, stage, &self.wrappers(keys)).await?;
        Ok(drift::drift(&self.providers, stage, rows, self.concurrency).await)
    }
}

/// How [`Session::plan_with_options`] plans.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlanOptions {
    /// Read each declared resource with a settled row before diffing (`--refresh`). A resource
    /// gone from the cloud is created again under its instance id, and one whose attributes
    /// drifted is updated. The plan still writes nothing.
    pub refresh: bool,
    /// Take over a resource found under a declared resource's name that is not this stage's
    /// (`--adopt`), instead of refusing to plan.
    pub adopt: bool,
}

/// What [`Session::forget`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forgot {
    /// The row is gone; its resources are still in the cloud.
    Forgotten,
    /// The stage has no row with that id.
    Missing,
    /// The row is protected: nothing changed.
    Protected,
}

/// A locked stage: plan, apply and inspect it. Dropping the session releases the lock.
pub struct Session<'e, S> {
    engine: &'e Engine<S>,
    stage: StageAddress,
    codec: Codec,
    keyring: Option<OpenKeyring>,
    sealing: Sealing,
    lock: Lock<'e>,
}

impl<S> std::fmt::Debug for Session<'_, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("stage", &self.stage).finish_non_exhaustive()
    }
}

impl<S: StateStore> Session<'_, S> {
    pub fn address(&self) -> &StageAddress {
        &self.stage
    }

    /// The registration confirmed by the store when acquiring the lock. Legacy locks
    /// have no registry identity. A binding alone never grants permission to write.
    pub fn binding(&self) -> Option<&StageBinding> {
        self.lock.binding()
    }

    /// An empty stack for this session's stage, for the program to fill in. It knows whether the
    /// stage is sealed, and the values of the generated secrets in its state
    /// ([`Stack::generated_secret`]).
    pub async fn stack(&self) -> Stack {
        match self.rows().await {
            Ok(rows) => Stack::from_state(self.stage.clone(), self.keyring.is_some(), &rows),
            Err(e) => {
                let mut stack = Stack::new(self.stage.clone());
                stack.error(format!("cannot read the state of {}: {e}", self.stage));
                stack
            }
        }
    }

    /// Release the stage's lock (a remote store's lease) and report whether that worked.
    /// Dropping a session releases it too, without a report.
    pub async fn close(self) -> Result<(), StoreError> {
        self.lock.close().await
    }

    /// What opening the stage did about sealing.
    pub fn sealing(&self) -> Sealing {
        self.sealing
    }

    /// The stage's keyring, if its state is sealed.
    pub fn keyring(&self) -> Option<&Keyring> {
        self.keyring.as_ref().map(OpenKeyring::keyring)
    }

    fn open_keyring(&self) -> Result<OpenKeyring, Error> {
        let not_sealed = || {
            SealError::Refused(format!("the state of {} is not sealed; seal it first", self.stage))
        };
        Ok(self.keyring.clone().ok_or_else(not_sealed)?)
    }

    /// Write `ring` as the stage's keyring, and seal and open with it from now on.
    async fn keep(&mut self, ring: OpenKeyring) -> Result<(), Error> {
        self.engine.store.put_keyring(&self.stage, &ring.keyring().to_bytes()?).await?;
        self.codec = Codec::new(&self.stage, Some(ring.sealer()));
        self.keyring = Some(ring);
        Ok(())
    }

    /// Wrap the data key under `keys` too (`state rekey --add`). One keyring write.
    pub async fn add_keys(&mut self, keys: &[&dyn KeyWrapper]) -> Result<(), Error> {
        let mut ring = self.open_keyring()?;
        ring.add(keys).await?;
        self.keep(ring).await
    }

    /// Wrap the data key under `keys` only, so no other key opens the stage (`state rekey`).
    /// One keyring write.
    pub async fn rekey(&mut self, keys: &[&dyn KeyWrapper]) -> Result<(), Error> {
        let mut ring = self.open_keyring()?;
        ring.replace(keys).await?;
        self.keep(ring).await
    }

    /// Drop the key with wrapper id `id` (`state rekey --remove`); refused for the last one.
    /// One keyring write.
    pub async fn remove_key(&mut self, id: &str) -> Result<(), Error> {
        let mut ring = self.open_keyring()?;
        ring.remove(id)?;
        self.keep(ring).await
    }

    /// Seal every row under a new data key and drop the old one (`state rekey
    /// --rotate-data-key`). The new key is wrapped by the same keys as the old, so the engine's
    /// keys and `keys` must open every one of the old key's wrappings. Writes the keyring with
    /// both keys, each row, then the keyring without the old key; until the last write both
    /// keys open rows, and a crash converges on the next locked run.
    pub async fn rotate_data_key(&mut self, keys: &[&dyn KeyWrapper]) -> Result<(), Error> {
        let mut ring = self.open_keyring()?;
        ring.rotate(&self.engine.wrappers(keys)).await?;
        self.engine.store.put_keyring(&self.stage, &ring.keyring().to_bytes()?).await?;
        finish_stage(&self.engine.store, &self.stage, &mut ring).await?;
        self.codec = Codec::new(&self.stage, Some(ring.sealer()));
        self.keyring = Some(ring);
        Ok(())
    }

    /// Up to `limit` entries of the stage's version log before seq `before` (or the newest),
    /// newest first; `None` for a store that keeps no log.
    pub async fn history(
        &self,
        before: Option<u64>,
        limit: usize,
    ) -> Result<Option<History>, Error> {
        Ok(self.engine.store.history(&self.stage, before, limit).await?)
    }

    /// A logged row write, opened with the stage's keys; `None` for any other entry, or one
    /// that does not open.
    pub fn open_entry(&self, entry: &Entry) -> Option<ResourceState> {
        if entry.op != Op::Put {
            return None;
        }
        self.codec.decode(entry.fqn.as_deref()?, entry.bytes.as_deref()?).ok()
    }

    /// Plan putting the stage's rows back as they were at log entry `seq`: each row's latest
    /// write at or before it, opened with the stage's keys. Refused for a seq the log cannot
    /// rebuild: after its newest entry, or before the oldest it keeps whole. Never restores
    /// the keyring.
    pub async fn plan_restore(&self, seq: u64) -> Result<Restore, Error> {
        let store = &self.engine.store;
        let (mut entries, mut before, mut restorable_from) = (Vec::new(), None, None);
        loop {
            let no_log = || StoreError::NoHistory { stage: self.stage.to_string() };
            let page = store.history(&self.stage, before, PAGE).await?.ok_or_else(no_log)?;
            if before.is_none() {
                restorable_from = page.restorable_from;
            }
            entries.extend(page.entries);
            match page.next {
                Some(next) => before = Some(next),
                None => break,
            }
        }
        let latest = entries.first().map_or(0, |e| e.seq);
        let stage = &self.stage;
        if seq > latest {
            return Err(Error::Restore(format!("the log of {stage} ends at seq {latest}")));
        }
        match restorable_from {
            Some(from) if seq >= from => {}
            Some(from) => {
                return Err(Error::Restore(format!(
                    "the log of {stage} rebuilds it from seq {from} on; seq {seq} is older than \
                     its window"
                )));
            }
            None => {
                return Err(Error::Restore(format!(
                    "the log of {stage} keeps no entry inside its window; nothing can be restored"
                )));
            }
        }
        let mut then = rebuild(&entries, seq);
        let now = store.list(stage).await?;
        let (mut changes, mut writes) = (Vec::new(), Vec::new());
        // The outputs record: compared opened, since re-sealing changes its bytes.
        let then_outputs = then.remove(OUTPUTS_NAME);
        let now_outputs = store.outputs(stage).await?;
        let open =
            |bytes: Option<&Vec<u8>>| bytes.map(|b| Record::decode(&self.codec, b)).transpose();
        let (now_record, then_record) = (open(now_outputs.as_ref())?, open(then_outputs.as_ref())?);
        let outputs = (now_record != then_record).then(|| {
            writes.push((OUTPUTS_NAME.to_owned(), then_outputs.clone()));
            OutputsChange {
                now: now_record.map(|r| r.deployed_at),
                then: then_record.map(|r| r.deployed_at),
            }
        });
        let fqns: BTreeSet<&String> = then.keys().chain(now.keys()).collect();
        for fqn in fqns {
            let open =
                |bytes: Option<&Vec<u8>>| bytes.map(|b| self.codec.decode(fqn, b)).transpose();
            let (now_row, then_row) = (open(now.get(fqn))?, open(then.get(fqn))?);
            if now_row == then_row {
                continue;
            }
            changes.push(Change {
                fqn: fqn.clone(),
                now: now_row.as_ref().map(RowAt::of),
                then: then_row.as_ref().map(RowAt::of),
            });
            writes.push((fqn.clone(), then.get(fqn).cloned()));
        }
        let seen = (self.rows().await?, now_outputs);
        Ok(Restore { stage: stage.clone(), seq, undo: latest, changes, outputs, writes, seen })
    }

    /// Carry out `restore` through the normal write path, so the log records it and restoring
    /// to [`Restore::undo`] undoes it. Refused if the stage's rows changed since it was planned.
    pub async fn restore(&self, restore: &Restore) -> Result<(), Error> {
        self.check_stage(&restore.stage)?;
        let store = &self.engine.store;
        if (self.rows().await?, store.outputs(&self.stage).await?) != restore.seen {
            return Err(Error::StalePlan);
        }
        for (fqn, bytes) in &restore.writes {
            match (is_outputs(fqn), bytes) {
                (false, Some(bytes)) => store.put(&self.stage, fqn, bytes).await?,
                (false, None) => store.delete(&self.stage, fqn).await?,
                (true, Some(bytes)) => store.put_outputs(&self.stage, bytes).await?,
                (true, None) => store.delete_outputs(&self.stage).await?,
            }
        }
        Ok(())
    }

    /// The current state rows, sorted by fqn.
    pub async fn rows(&self) -> Result<Vec<ResourceState>, Error> {
        let stored = self.engine.store.list(&self.stage).await?;
        let rows = stored.iter().map(|(fqn, bytes)| self.codec.decode(fqn, bytes));
        Ok(rows.collect::<Result<_, _>>()?)
    }

    fn check_stage(&self, stage: &StageAddress) -> Result<(), Error> {
        if stage != &self.stage {
            return Err(Error::WrongStage {
                plan: stage.to_string(),
                session: self.stage.to_string(),
            });
        }
        Ok(())
    }

    /// Plan bringing the stage to `stack`. Every problem with the stack is reported at once.
    /// Other stages' outputs ([`Stack::reference`]) are read now, opened with the engine's keys.
    pub async fn plan(&self, stack: &Stack) -> Result<Plan, Error> {
        self.plan_with(stack, &[]).await
    }

    /// [`Session::plan`], opening other stages' outputs with `keys` as well as the engine's own
    /// (the keys this session was opened with, say).
    pub async fn plan_with(&self, stack: &Stack, keys: &[&dyn KeyWrapper]) -> Result<Plan, Error> {
        self.plan_with_options(stack, keys, PlanOptions::default()).await
    }

    /// [`plan_with`](Self::plan_with), reading the cloud as `options` say.
    pub async fn plan_with_options(
        &self,
        stack: &Stack,
        keys: &[&dyn KeyWrapper],
        options: PlanOptions,
    ) -> Result<Plan, Error> {
        self.check_stage(stack.stage())?;
        stack.check_legacy_layout().map_err(|e| Error::Invalid(vec![e]))?;
        let json = stack.resources().iter().map(|d| &d.props).chain(stack.outputs().values());
        let wrappers = self.engine.wrappers(keys);
        let (externals, mut read_errors) =
            outputs::read(&self.engine.store, self.stage.project(), json, &wrappers).await;
        let rows = self.rows().await?;
        let observations = self.observe(stack, &rows, options, &mut read_errors).await;
        let (providers, new_id) = (&self.engine.providers, &*self.engine.new_id);
        let mut plan = match plan(
            providers,
            &self.stage,
            Some(stack),
            rows,
            externals,
            observations,
            new_id,
        ) {
            Ok(plan) => plan,
            Err(mut errors) => {
                errors.extend(read_errors);
                return Err(Error::Invalid(errors));
            }
        };
        let found = self.probe(std::mem::take(&mut plan.probes)).await;
        if let Err(errors) = settle_probes(providers, &mut plan, found, options.adopt) {
            read_errors.extend(errors);
        }
        if read_errors.is_empty() { Ok(plan) } else { Err(Error::Invalid(read_errors)) }
    }

    /// Look under each probe's name, `concurrency` at a time.
    async fn probe(&self, probes: Vec<Probe>) -> Vec<(Probe, Result<Observed<Json>, String>)> {
        let providers = &self.engine.providers;
        stream::iter(probes)
            .map(|probe| async move {
                let Some(provider) = providers.get(&probe.resource_type) else {
                    let e = format!("no provider is registered for {}", probe.resource_type);
                    return (probe, Err(e));
                };
                let cx = Cx {
                    stack: self.stage.stack_name().to_owned(),
                    stage: self.stage.stage().to_owned(),
                    fqn: probe.fqn.clone(),
                    instance_id: probe.instance_id.clone(),
                    fresh: probe.fresh,
                    adopt: Adopt::No,
                };
                let seen = provider.read(&cx, &probe.props, None).await;
                (probe, seen)
            })
            .buffered(self.engine.concurrency.max(1))
            .collect()
            .await
    }

    /// Plan deleting everything in the stage's state, using only the state and the providers.
    pub async fn plan_destroy(&self) -> Result<Plan, Error> {
        let rows = self.rows().await?;
        let (externals, observations) = (Externals::default(), Observations::default());
        let (providers, new_id) = (&self.engine.providers, &*self.engine.new_id);
        plan(providers, &self.stage, None, rows, externals, observations, new_id)
            .map_err(Error::Invalid)
    }

    /// What `options` ask to read from the cloud before planning `stack`. A read that fails is
    /// a plan error: a plan cannot stand on what it could not see.
    async fn observe(
        &self,
        stack: &Stack,
        rows: &[ResourceState],
        options: PlanOptions,
        errors: &mut Vec<String>,
    ) -> Observations {
        let mut observations = Observations { adopt: options.adopt, ..Default::default() };
        if options.refresh {
            let declared: BTreeSet<&str> =
                stack.resources().iter().map(|d| d.fqn.as_str()).collect();
            let settled: Vec<&ResourceState> = rows
                .iter()
                .filter(|r| declared.contains(r.fqn.as_str()) && drift::settled(r))
                .collect();
            observations.refreshed = Some(settled.len());
            let providers = &self.engine.providers;
            let read: Vec<_> = stream::iter(settled)
                .map(|row| async move {
                    // A type with no provider is a plan error of its own.
                    let provider = providers.get(&row.resource_type)?;
                    let cx = drift::read_cx(&self.stage, row);
                    let seen = provider.read(&cx, &row.props, row.attrs.as_ref()).await;
                    Some((row.fqn.clone(), seen))
                })
                .buffered(self.engine.concurrency.max(1))
                .collect()
                .await;
            for (fqn, result) in read.into_iter().flatten() {
                match result {
                    Ok(seen) => {
                        observations.rows.insert(fqn, seen);
                    }
                    Err(e) => errors.push(format!("cannot read {fqn:?}: {e}")),
                }
            }
        }
        observations
    }

    /// Carry out `plan`. Step failures are in the [`Report`]; an `Err` means the run could not
    /// start, or a store write failed and the run stopped where it was (as a crash would).
    ///
    /// A deploy whose every step succeeded writes the stage's outputs record, which other
    /// stages' references read, when its outputs differ from the stored one. A destroy deletes
    /// the record before its first step.
    pub async fn apply(&self, plan: &Plan) -> Result<Report, Error> {
        self.check_stage(plan.stage())?;
        if self.rows().await? != plan.rows {
            return Err(Error::StalePlan);
        }
        let engine = self.engine;
        if plan.destroy && engine.store.outputs(&self.stage).await?.is_some() {
            engine.store.delete_outputs(&self.stage).await?;
        }
        let store = (&engine.store, &self.codec);
        let report =
            apply(store, &engine.providers, &*engine.new_id, engine.concurrency, plan).await?;
        if !plan.destroy && report.succeeded() {
            self.keep_outputs(&report.outputs).await?;
        }
        Ok(report)
    }

    /// Write the outputs record for `outputs`, unless the stored one holds the same.
    async fn keep_outputs(&self, outputs: &BTreeMap<String, Json>) -> Result<(), Error> {
        let store = &self.engine.store;
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or_default();
        let record = Record::new(outputs, self.keyring.is_some(), now_ms);
        // A record that does not open is replaced.
        let stored = store.outputs(&self.stage).await?;
        let stored = stored.and_then(|bytes| Record::decode(&self.codec, &bytes).ok());
        if stored.is_some_and(|stored| stored.outputs == record.outputs) {
            return Ok(());
        }
        store.put_outputs(&self.stage, &record.encode(&self.codec)?).await?;
        Ok(())
    }

    /// Lift a resource's protection in state ([`Stack::protect`]), so a plan may delete or
    /// replace it. A deploy whose program still protects it protects it again. Returns whether it
    /// was protected.
    pub async fn unprotect(&self, fqn: &str) -> Result<bool, Error> {
        let Some(mut row) =
            self.rows().await?.into_iter().find(|r| r.fqn == fqn && r.removal == Removal::Protect)
        else {
            return Ok(false);
        };
        row.removal = Removal::Destroy;
        self.engine.store.put(&self.stage, &row.fqn, &self.codec.encode(&row)?).await?;
        Ok(true)
    }

    /// Forget a resource: remove its row, its old copies' records included, and call no
    /// provider. Its resources stay in the cloud, out of gesta's reach. A protected row is
    /// refused. A store that keeps a version log records the delete.
    pub async fn forget(&self, fqn: &str) -> Result<Forgot, Error> {
        let Some(row) = self.rows().await?.into_iter().find(|r| r.fqn == fqn) else {
            return Ok(Forgot::Missing);
        };
        if row.removal == Removal::Protect {
            return Ok(Forgot::Protected);
        }
        self.engine.store.delete(&self.stage, fqn).await?;
        Ok(Forgot::Forgotten)
    }

    /// Find every resource this stage made, without the program and without changing anything:
    /// each provider's [`list`](crate::Provider::list), plus a read of every copy the stage's
    /// state holds. Protected and retained ones are kept, as is what a type's provider never
    /// lets nuke delete. A failed list or read is reported, with every other, as
    /// [`Error::Invalid`].
    pub async fn plan_nuke(&self, options: NukeOptions) -> Result<Nuke, Error> {
        let rows = self.rows().await?;
        let concurrency = self.engine.concurrency;
        nuke::plan(&self.engine.providers, &self.stage, rows, options, concurrency)
            .await
            .map_err(Error::Invalid)
    }

    /// Delete what `nuke` found, in its order, each through its provider's idempotent `delete`.
    /// The outputs record goes first, so references never read a stage being nuked; then each
    /// row whose resources are all gone. A failed delete keeps its row and is reported; a rerun
    /// converges.
    pub async fn nuke(&self, nuke: &Nuke) -> Result<NukeReport, Error> {
        self.check_stage(&nuke.stage)?;
        if self.rows().await? != nuke.rows {
            return Err(Error::StalePlan);
        }
        nuke.preflight(&self.engine.providers, true).map_err(Error::Invalid)?;
        let store = &self.engine.store;
        let mut report = NukeReport::default();
        if nuke.deletes() > 0 && store.outputs(&self.stage).await?.is_some() {
            store.delete_outputs(&self.stage).await?;
        }
        let deleted = nuke::delete(&self.engine.providers, nuke, &mut report).await;
        for (fqn, waits) in &nuke.removable {
            if waits.iter().all(|i| deleted.contains(i)) {
                store.delete(&self.stage, fqn).await?;
                report.removed.push(fqn.clone());
            }
        }
        Ok(report)
    }

    /// The stack's outputs as of the current state. An output that cannot be resolved is left
    /// out, as is one that reads another stage's output the engine's keys cannot open.
    pub async fn outputs(&self, stack: &Stack) -> Result<BTreeMap<String, Json>, Error> {
        self.outputs_with(stack, &[]).await
    }

    /// [`Session::outputs`], opening other stages' outputs with `keys` too.
    pub async fn outputs_with(
        &self,
        stack: &Stack,
        keys: &[&dyn KeyWrapper],
    ) -> Result<BTreeMap<String, Json>, Error> {
        self.check_stage(stack.stage())?;
        let rows: BTreeMap<String, ResourceState> =
            self.rows().await?.into_iter().map(|r| (r.fqn.clone(), r)).collect();
        let wrappers = self.engine.wrappers(keys);
        let (externals, _) = outputs::read(
            &self.engine.store,
            self.stage.project(),
            stack.outputs().values(),
            &wrappers,
        )
        .await;
        let lookup = |r: &crate::Reference| match externals.get(r) {
            Some(value) => Some(value),
            None => pick(rows.get(&r.fqn)?.attrs.as_ref()?, &r.path).cloned(),
        };
        Ok(stack
            .outputs()
            .iter()
            .filter_map(|(name, value)| Some((name.clone(), resolve(value, &lookup).ok()?)))
            .collect())
    }
}
