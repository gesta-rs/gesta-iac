use super::{Denied, JournalReader, VerifiedJournal, transport};
use crate::identity::DispatchId;
use std::collections::BTreeMap;

pub(super) struct Graph<'a> {
    pub(super) reader: &'a JournalReader<'a>,
    verified: BTreeMap<DispatchId, VerifiedJournal<'a>>,
}

impl<'a> Graph<'a> {
    // Satisfied and blocked dispatches have no slot. They count towards plan
    // coverage. Only confirmed no-call resolutions can satisfy another edge.
    pub(super) fn open(
        reader: &'a JournalReader<'a>,
        journal: &'a super::super::Journal,
        remaining: &mut u64,
    ) -> Result<Self, Denied> {
        let mut pending = BTreeMap::new();
        for (&id, slot) in &journal.slots {
            *remaining = remaining
                .checked_sub((slot.intent.len() + slot.frame.len()) as u64)
                .ok_or(Denied::Capacity)?;
            if slot.entry.dispatch != id {
                return Err(Denied::JournalIdentity);
            }
            journal.check_slot(reader.plan, slot)?;
            // A failed reduced update has resolution mode "refused".
            let records = reader.authenticate(
                &slot.entry,
                &transport::decode(&slot.intent)?,
                &transport::decode(&slot.frame)?,
                journal.reductions.contains_key(&id),
            )?;
            pending.insert(id, (&slot.entry, records, None));
        }

        let mut verified = BTreeMap::new();
        let mut stack = Vec::new();
        while let Some((&start, _)) = pending.first_key_value() {
            stack.push(start);
            while let Some(&id) = stack.last() {
                let (_, records, cursor) = pending.get_mut(&id).ok_or(Denied::InvalidIndex)?;
                let next = cursor.get_or_insert(0usize);
                if let Some(value) = records.dependencies()?.get(*next) {
                    *next += 1;
                    let dep = value.text()?.parse().map_err(|_| Denied::InvalidIndex)?;
                    match pending.get(&dep) {
                        Some((_, _, None)) => stack.push(dep),
                        // A pending cursor marks an ancestor on this path.
                        Some((_, _, Some(_))) => return Err(Denied::InvalidIndex),
                        // verify_dependencies rejects missing or unsuccessful slots.
                        None => {}
                    }
                    continue;
                }
                stack.pop();
                let (entry, records, _) = pending.remove(&id).ok_or(Denied::InvalidIndex)?;
                let node = reader.verify_dependencies(
                    entry,
                    records,
                    |id| journal.no_call(id),
                    |dep| verified.get(&dep),
                )?;
                verified.insert(id, node);
            }
        }
        Ok(Self { reader, verified })
    }

    pub(super) fn get(&self, id: DispatchId) -> Result<&VerifiedJournal<'a>, Denied> {
        self.verified.get(&id).ok_or(Denied::Blocked)
    }
}
