use super::*;
use crate::capacity::Base;

impl Registry {
    /// Pin a completed head for 60 seconds. Compare the complete sample under the
    /// stage lock. A newer visible head still awaiting release returns `Incomplete`.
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
            let p = published(s, binding)?;
            if p.base.head != expected.head {
                return Err(Error::Incomplete);
            }
            let now = clock();
            let expires_ms = now
                .checked_add(60_000)
                .filter(|v| *v <= MAX_COUNTER)
                .ok_or(Error::CounterExhausted)?;
            let id = PinId::candidate().map_err(|_| Error::Io)?;
            let pin = ReadPin {
                id,
                stage: binding.stage(),
                head: p.base.head.clone(),
                revision: counter(&p.head, "revision")?,
                expires_ms,
                gate_sequence: expected.gate_sequence,
                ownership_epoch: expected.ownership_epoch,
                availability: p
                    .head
                    .get("roots")
                    .and_then(|r| r.get("availability"))
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                dirty: expected.dirty.clone(),
            };
            let r = &mut p.retention;
            if r.pins.contains_key(&id) {
                return Err(Error::IdCollision);
            }
            r.prune(now);
            if r.pins.len() >= 64 {
                return Err(Refusal::Capacity.into());
            }
            r.pins.insert(id, pin.clone());
            s.writer_changed = true;
            Ok(pin)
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
            if s.resolve(binding.store(), binding.address())?.as_ref() != Some(binding) {
                return Err(Error::StaleBinding);
            }
            let p = s
                .ledger
                .as_ref()
                .and_then(|b| b.published.get(&binding.stage()))
                .ok_or(Error::Restart)?;
            if p.retention.pins.get(&pin.id) != Some(pin) || clock() >= pin.expires_ms {
                return Err(Error::Restart);
            }
            let head = if pin.head == p.base.head {
                &p.head
            } else {
                p.retention.historical.get(&pin.head).ok_or(Error::Recovery)?
            };
            let root = head.get("roots").and_then(|v| v.get("resources")).ok_or(Error::Recovery)?;
            let entry = dispatch::read_path(root, id, |key| p.object(key), None)?;
            Ok(p.frame(&entry)?)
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
            let r = &mut published(s, binding)?.retention;
            let n = r.pins.len();
            r.pins.remove(&id);
            r.prune(clock());
            s.writer_changed = r.pins.len() != n;
            Ok(())
        })
    }
}
