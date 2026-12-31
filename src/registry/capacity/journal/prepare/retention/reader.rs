use super::*;
use crate::{
    capacity::Base,
    record::MAX_FRAME,
    registry::{Grant, Mode, ResourceCursor, ResourcePage, capacity::Ledger},
};
use std::ops::Bound::{Excluded, Unbounded};
#[cfg(test)]
mod tests;

fn resource_page(
    root: &Value,
    pin: PinId,
    after: Option<ResourceId>,
    limit: usize,
    read: impl Fn(&str) -> Result<Vec<u8>, Denied>,
) -> Result<ResourcePage, Denied> {
    let mut entries = Vec::new();
    let mut remaining = MAX_FRAME;
    let more = dispatch::visit_range(root, after, &read, |key, entry, has_next| {
        let size = counter(entry, "length")?;
        if !(1..=MAX_FRAME as u64).contains(&size) {
            return Err(Denied::InvalidIndex);
        }
        if size > remaining as u64 {
            return Ok(false);
        }
        let frame = super::super::recovery::frame(entry, &read)?;
        remaining -= frame.len();
        entries.push((key, frame));
        Ok(!has_next || (entries.len() < limit && remaining > 0))
    })?;
    let next = if more {
        let &(after, _) = entries.last().ok_or(Denied::InvalidIndex)?;
        Some(ResourceCursor { pin, after })
    } else {
        None
    };
    Ok(ResourcePage { entries, next, unavailable: Default::default() })
}

fn binding_matches(s: &State, binding: &StageBinding) -> Result<(), Error> {
    if s.resolve(binding.store(), binding.address())?.as_ref() != Some(binding) {
        return Err(Error::StaleBinding);
    }
    Ok(())
}

impl Ledger {
    fn pin(&mut self, stage: StageId, base: &Base, now: u64) -> Result<ReadPin, Error> {
        if let std::collections::btree_map::Entry::Vacant(slot) = self.published.entry(stage) {
            let initial = Published::initial(stage)?;
            if initial.base.head == base.head {
                slot.insert(initial);
            }
        }
        let p = self.published.get_mut(&stage);
        let journal = self.operations.get_mut(&stage).map(|w| &mut w.journal);
        let pending = journal.as_ref().and_then(|j| j.prepared.as_ref());
        let retained = p.as_ref().map(|p| &p.retention);
        let completed = p.as_ref().and_then(|p| {
            if p.base.head == base.head {
                Some(&p.head)
            } else {
                p.retention.historical.get(&base.head)
            }
        });
        let head = match completed {
            Some(head) => head,
            None => {
                &pending
                    .filter(|v| {
                        v.manifest.get("candidate_head").and_then(Value::as_str) == Some(&base.head)
                    })
                    .ok_or(Error::Incomplete)?
                    .head
            }
        };
        let id = PinId::candidate().map_err(|_| Error::Io)?;
        let pin = ReadPin {
            id,
            stage,
            head: base.head.clone(),
            revision: counter(head, "revision")?,
            expires_ms: now
                .checked_add(60_000)
                .filter(|v| *v <= MAX_COUNTER)
                .ok_or(Error::CounterExhausted)?,
            gate_sequence: base.gate_sequence,
            ownership_epoch: base.ownership_epoch,
            availability: head
                .get("roots")
                .and_then(|r| r.get("availability"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            dirty: base.dirty.clone(),
        };
        let mut count = 0;
        for pins in [retained.map(|r| &r.pins), pending.map(|p| &p.readers)].into_iter().flatten() {
            if pins.contains_key(&id) {
                return Err(Error::IdCollision);
            }
            count += pins.values().filter(|p| p.expires_ms > now).count();
        }
        if count >= 64 {
            return Err(Refusal::Capacity.into());
        }
        let is_pending = completed.is_none();
        let dirty = if let Some(root) = &base.dirty.root {
            let j = journal
                .as_ref()
                .filter(|j| !is_pending && j.dirty.as_ref() == Some(&base.dirty))
                .ok_or(Error::Incomplete)?;
            Some((root, &j.members))
        } else {
            None
        };
        if let Some(p) = p {
            let r = &mut p.retention;
            r.prune(now);
            if let Some((root, members)) = dirty
                && !r.dirty.contains_key(root)
            {
                r.dirty.insert(root.clone(), members.clone());
            }
            if !is_pending {
                r.pins.insert(id, pin.clone());
            }
        }
        if let Some(candidate) = journal.and_then(|j| j.prepared.as_mut()) {
            candidate.readers.retain(|_, p| p.expires_ms > now);
            if is_pending {
                candidate.readers.insert(id, pin.clone());
            }
        }
        Ok(pin)
    }
}

struct Snapshot<'a> {
    head: &'a Value,
    published: Option<&'a Published>,
    pending: Option<&'a Prepared>,
}
impl<'a> Snapshot<'a> {
    fn open(
        s: &'a State,
        binding: &StageBinding,
        pin: &ReadPin,
        clock: impl FnOnce() -> u64,
    ) -> Result<Self, Error> {
        binding_matches(s, binding)?;
        if binding.stage() != pin.stage || clock() >= pin.expires_ms {
            return Err(Error::Restart);
        }
        let book = s.ledger.as_ref().ok_or(Error::Restart)?;
        let published = book.published.get(&pin.stage);
        if let Some(p) = published
            && p.retention.pins.get(&pin.id) == Some(pin)
        {
            let head = if pin.head == p.base.head {
                &p.head
            } else {
                p.retention.historical.get(&pin.head).ok_or(Error::Recovery)?
            };
            return Ok(Self { head, published, pending: None });
        }
        let candidate = book
            .operations
            .get(&pin.stage)
            .and_then(|w| w.journal.prepared.as_ref())
            .filter(|p| p.readers.get(&pin.id) == Some(pin))
            .ok_or(Error::Restart)?;
        Ok(Self { head: &candidate.head, published, pending: Some(candidate) })
    }
    fn dirty(
        &self,
        pin: &ReadPin,
    ) -> Result<Option<&std::collections::BTreeSet<ResourceId>>, Error> {
        pin.dirty
            .root
            .as_ref()
            .map(|root| {
                self.published.and_then(|p| p.retention.dirty.get(root)).ok_or(Error::Recovery)
            })
            .transpose()
    }
    fn resources(&self) -> Result<&Value, Error> {
        self.head.get("roots").and_then(|v| v.get("resources")).ok_or(Error::Recovery)
    }
    fn object(&self, id: &str) -> Result<Vec<u8>, Denied> {
        if let Some(p) = self.pending
            && p.pins.contains_key(id)
        {
            return p.pins.read(id);
        }
        self.published.ok_or(Denied::MissingObject)?.object(id)
    }
}

impl Registry {
    /// Pin the visible head and dirty set for 60 seconds. The sample must still
    /// match under the stage lock. Readers survive final release of the operation.
    pub fn pin_resources(
        &self,
        binding: &StageBinding,
        expected: &Base,
        clock: impl FnOnce() -> u64,
    ) -> Result<ReadPin, Error> {
        self.update(false, |s| {
            if Self::sample(s, binding)? != *expected {
                return Err(Error::Restart);
            }
            let pin = s.ledger.as_mut().ok_or(Error::Incomplete)?.pin(
                binding.stage(),
                expected,
                clock(),
            )?;
            s.writer_changed = true;
            Ok(pin)
        })
    }

    /// Extend the history deadline for the completed, clean stage base. Only an
    /// active writer can retain it. A delayed retry cannot shorten the deadline.
    pub fn retain_history(
        &self,
        g: &Grant,
        base: &Base,
        until_ms: u64,
        clock: impl FnOnce() -> u64,
    ) -> Result<(), Error> {
        self.update(false, |s| {
            let now = clock();
            s.check_writer(g, now)?;
            if g.mode != Mode::Active {
                return Err(Error::RecoveryOnly);
            }
            if until_ms <= now || until_ms > MAX_COUNTER {
                return Err(Error::InvalidLimit);
            }
            let p = s
                .ledger
                .as_mut()
                .and_then(|b| b.published.get_mut(&g.stage))
                .ok_or(Error::Incomplete)?;
            if &p.base != base || base.dirty.root.is_some() {
                return Err(Error::Restart);
            }
            let held =
                p.retention.retained.entry(base.head.clone()).or_insert_with(|| (base.clone(), 0));
            if held.1 < until_ms {
                held.1 = until_ms;
                s.writer_changed = true;
            }
            Ok(())
        })
    }

    /// Pin a retained deployment by its head digest. History expiry prevents new
    /// readers but never shortens an existing read pin.
    pub fn pin_history(
        &self,
        binding: &StageBinding,
        head: &str,
        clock: impl FnOnce() -> u64,
    ) -> Result<ReadPin, Error> {
        self.update(false, |s| {
            binding_matches(s, binding)?;
            let now = clock();
            let book = s.ledger.as_mut().ok_or(Error::Restart)?;
            let base = book
                .published
                .get(&binding.stage())
                .and_then(|p| p.retention.retained.get(head))
                .filter(|(_, until)| *until > now)
                .ok_or(Error::Restart)?
                .0
                .clone();
            let pin = book.pin(binding.stage(), &base, now)?;
            s.writer_changed = true;
            Ok(pin)
        })
    }

    /// Plan resource index changes against this exact snapshot. Changes must be
    /// strictly ordered by id. This does not reserve or publish any state.
    pub fn plan_resources<'a>(
        &self,
        binding: &StageBinding,
        pin: &ReadPin,
        changes: &[(ResourceId, Option<&'a [u8]>)],
        clock: impl FnOnce() -> u64,
    ) -> Result<dispatch::ResourceIndexPlan<'a>, Error> {
        self.read(|s| {
            let snapshot = Snapshot::open(s, binding, pin, clock)?;
            let root = match snapshot.resources()? {
                Value::Null => None,
                Value::String(id) => Some(id.as_str()),
                _ => return Err(Error::Recovery),
            };
            Ok(dispatch::ResourceIndexPlan::build(root, changes, |id| snapshot.object(id))?)
        })
    }

    /// Return a sealed resource only through its pinned index path. Never fall
    /// forward to a newer head, even if the same resource still exists there.
    pub fn pinned_resource(
        &self,
        binding: &StageBinding,
        pin: &ReadPin,
        id: ResourceId,
        clock: impl FnOnce() -> u64,
    ) -> Result<Vec<u8>, Error> {
        self.read(|s| {
            let snapshot = Snapshot::open(s, binding, pin, clock)?;
            let root = snapshot.resources()?;
            let read = |key: &str| snapshot.object(key);
            let entry = dispatch::read_path(root, id, read, None)?;
            Ok(super::super::recovery::frame(&entry, read)?)
        })
    }

    /// Seek past the last returned resource on this pin. Each reply contains at
    /// most `limit` records (1–256) and 4 MiB of sealed frames. Follow `next`
    /// even after a short page. An expired or mismatched pin returns `Restart`.
    /// `unavailable` combines the published and in-flight marks at pin time.
    /// It does not reflect later writes or authorize a new plan.
    pub fn pinned_resources(
        &self,
        binding: &StageBinding,
        pin: &ReadPin,
        cursor: Option<ResourceCursor>,
        limit: usize,
        clock: impl FnOnce() -> u64,
    ) -> Result<ResourcePage, Error> {
        if !(1..=256).contains(&limit) {
            return Err(Error::InvalidLimit);
        }
        if cursor.is_some_and(|c| c.pin != pin.id) {
            return Err(Error::Restart);
        }
        self.read(|s| {
            let snapshot = Snapshot::open(s, binding, pin, clock)?;
            let mut page = resource_page(
                snapshot.resources()?,
                pin.id,
                cursor.map(|c| c.after),
                limit,
                |id| snapshot.object(id),
            )?;
            if let Some(dirty) = snapshot.dirty(pin)? {
                page.unavailable
                    .extend(page.entries.iter().map(|(id, _)| *id).filter(|id| dirty.contains(id)));
            }
            if pin.availability.is_some() && page.unavailable.len() != page.entries.len() {
                let root = snapshot
                    .head
                    .get("roots")
                    .and_then(|r| r.get("availability"))
                    .ok_or(Error::Recovery)?;
                dispatch::visit_unavailable(
                    root,
                    &page.entries,
                    |id| snapshot.object(id),
                    |id| {
                        page.unavailable.insert(id);
                    },
                )?;
            }
            Ok(page)
        })
    }

    /// List at most 256 in-flight producers in resource-id order. Resume strictly
    /// after the last id. This set is independent of the head's availability index.
    pub fn pinned_dirty(
        &self,
        binding: &StageBinding,
        pin: &ReadPin,
        after: Option<ResourceId>,
        limit: usize,
        clock: impl FnOnce() -> u64,
    ) -> Result<Vec<ResourceId>, Error> {
        if !(1..=256).contains(&limit) {
            return Err(Error::InvalidLimit);
        }
        self.read(|s| {
            let snapshot = Snapshot::open(s, binding, pin, clock)?;
            let Some(members) = snapshot.dirty(pin)? else { return Ok(Vec::new()) };
            Ok(members
                .range((after.map_or(Unbounded, Excluded), Unbounded))
                .take(limit)
                .copied()
                .collect())
        })
    }

    /// Release a read early. An expired or already released pin holds nothing.
    pub fn unpin_resources(
        &self,
        binding: &StageBinding,
        id: PinId,
        clock: impl FnOnce() -> u64,
    ) -> Result<(), Error> {
        self.update(false, |s| {
            binding_matches(s, binding)?;
            let book = s.ledger.as_mut().ok_or(Error::Incomplete)?;
            let now = clock();
            if let Some(p) = book.published.get_mut(&binding.stage())
                && p.retention.pins.remove(&id).is_some()
            {
                p.retention.prune(now);
                s.writer_changed = true;
            } else if let Some(p) =
                book.operations.get_mut(&binding.stage()).and_then(|w| w.journal.prepared.as_mut())
            {
                s.writer_changed = p.readers.remove(&id).is_some();
            }
            Ok(())
        })
    }
}
