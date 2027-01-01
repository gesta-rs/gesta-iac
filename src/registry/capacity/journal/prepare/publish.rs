use super::{
    Action, Denied, Error, Grant, Prepared, Refusal, Registry, Value, Work, counter, digest, json,
    transport,
};
use crate::{
    dispatch::VerifyInventory,
    identity::OperationId,
    ownership::{Progress, Publication, Shadow},
};

enum Start {
    Finished(Value),
    Prepared { cursor: Value, ownership: bool },
}

enum Transfer {
    Branch(Vec<u8>),
    Batch(Vec<u8>),
}

fn batch(g: &Grant, p: &Progress, leaf: &str, mut entries: Vec<Value>) -> Result<Vec<u8>, Error> {
    const LIMIT: usize = 64;
    let remaining = entries.get(p.offset..).ok_or(Error::StaleBatch)?;
    let count = Shadow::batch_len(remaining, LIMIT).map_err(|_| Denied::TooLarge)?;
    let suffix = if p.offset == 0 {
        Value::Array(entries.split_off(count))
    } else {
        entries.truncate(p.offset + count);
        entries.drain(..p.offset);
        Value::Null
    };
    let mut message = json!({
        "grant": g, "operation": p.operation, "manifest": p.manifest, "index": p.next_batch,
        "leaf": leaf, "offset": p.offset, "limit": LIMIT,
    });
    let fields = message.as_object_mut().ok_or(Error::Recovery)?;
    fields.insert("entries".into(), Value::Array(entries));
    fields.insert("suffix".into(), suffix);
    transport::canonical(&message).map_err(|_| Denied::TooLarge.into())
}

fn transfer(g: &Grant, prepared: &Prepared, active: &Publication) -> Result<Transfer, Error> {
    // Expanding a branch does not advance the batch index. Only the durable
    // frontier identifies the next object after a lost expansion reply.
    let id = active.next_page().ok_or(Error::WrongPage)?;
    let bytes = prepared.pins.checked(id)?;
    let mut page = transport::parse(&bytes).map_err(Denied::from)?;
    match page.get("kind").and_then(Value::as_str) {
        Some("branch") => Ok(Transfer::Branch(bytes)),
        Some("leaf") => {
            let Some(Value::Array(entries)) = page.get_mut("entries").map(Value::take) else {
                return Err(Error::WrongLeaf);
            };
            Ok(Transfer::Batch(batch(g, active.progress(), id, entries)?))
        }
        _ => Err(Error::WrongPage),
    }
}

impl Registry {
    fn read_prepared<T>(
        &self,
        g: &Grant,
        operation: OperationId,
        clock: impl FnOnce() -> u64,
        read: impl FnOnce(&Work, &Prepared, Option<&Publication>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.read(|s| {
            s.check_writer(g, clock())?;
            g.authorize(Action::Observe, operation, None, None)?;
            let book = s.ledger.as_ref().ok_or(Refusal::BoundsPending)?;
            let (w, prepared) = book.publication(g, operation)?;
            read(w, prepared, book.publications.get(&g.stage).map(|a| &a.0))
        })
    }

    /// Verify and publish the locally prepared candidate under the current writer.
    /// After a lost reply or takeover, resume from the stored inventory and shadow
    /// cursors. Return the terminal receipt without releasing capacity.
    pub fn publish_prepared(
        &self,
        g: &Grant,
        operation: OperationId,
        clock: impl Fn() -> u64,
    ) -> Result<Value, Error> {
        let start = self.read_prepared(g, operation, &clock, |w, p, active| {
            if let Some(swap) = &p.swap {
                return Ok(Start::Finished(swap.receipt.clone()));
            }
            if let Some(receipt) = active.and_then(Publication::terminal) {
                return Ok(Start::Finished(receipt));
            }
            Ok(Start::Prepared {
                cursor: p.progress(w)?,
                ownership: p.manifest.get("delta_root") != Some(&Value::Null),
            })
        })?;
        let (mut cursor, ownership) = match start {
            Start::Finished(receipt) => return Ok(receipt),
            Start::Prepared { cursor, ownership } => (cursor, ownership),
        };
        let mut request = VerifyInventory {
            operation,
            manifest: digest(&cursor, "manifest")?.to_owned(),
            expected_version: 0,
            limit: 4,
        };
        while cursor.get("phase").and_then(Value::as_str) != Some("verified") {
            request.expected_version = counter(&cursor, "version")?;
            cursor = self.verify_inventory(g, &request, &clock)?;
        }
        let manifest = request.manifest.as_str();
        if !ownership {
            return self.swap_stage(g, operation, manifest, clock);
        }

        // Exact decision and installation replays recover the original closed
        // sequence and cursor, even when the shadow has already flipped.
        let decision = self.decide_publication(g, operation, manifest, &clock)?;
        let sequence = counter(&decision, "gate_sequence")?;
        self.install_publication(g, operation, manifest, &clock)?;
        let mut progress = self.begin_ownership(g, operation, manifest, &clock)?;
        while !progress.complete {
            let next = self.read_prepared(g, operation, &clock, |_, p, active| {
                transfer(g, p, active.ok_or(Error::Recovery)?)
            })?;
            match next {
                Transfer::Branch(bytes) => {
                    self.expand_owners(g, operation, manifest, &bytes, &clock)?;
                }
                Transfer::Batch(bytes) => {
                    progress = self.stage_owners(g, operation, manifest, &bytes, &clock)?;
                }
            }
        }
        let flip = self.publish_owners(g, operation, manifest, progress.next_batch, &clock)?;
        let stage = self.publish_stage(g, operation, manifest, &flip, sequence, &clock)?;
        let gate = self.open_gate(g, operation, manifest, &stage, &clock)?;
        self.finish_publication(g, operation, manifest, &gate, clock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sender_matches_v9_count_and_byte_splits_after_reopening() {
        let cases: std::collections::BTreeMap<_, _> =
            include_str!("../../../../../tests/fixtures/m32-1/v9/participants.jsonl")
                .lines()
                .filter(|line| line.contains("wide-batch-"))
                .map(|line| {
                    let row: Value = serde_json::from_str(line).unwrap();
                    (row["case"].as_str().unwrap().to_owned(), row)
                })
                .collect();
        for suffix in ["", "-bytes"] {
            let first = &cases[&format!("wide-batch-0{suffix}")];
            let second = &cases[&format!("wide-batch-1{suffix}")];
            let message = &first["input"]["message"];
            let leaf = message["leaf"].as_str().unwrap();
            let grant: Grant = serde_json::from_value(message["grant"].clone()).unwrap();
            let shadow = Shadow::new(
                grant.stage,
                serde_json::from_value(message["operation"].clone()).unwrap(),
                message["manifest"].as_str().unwrap().into(),
                leaf.into(),
            )
            .unwrap();
            let resumed: Progress = serde_json::from_value(first["expect"]["ok"].clone()).unwrap();
            for (cursor, row) in [(shadow.progress(), first), (&resumed, second)] {
                let entries = message["entries"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .chain(message["suffix"].as_array().unwrap())
                    .cloned()
                    .collect();
                let expected = &row["input"]["message"];
                let current: Grant = serde_json::from_value(expected["grant"].clone()).unwrap();
                assert_eq!(
                    batch(&current, cursor, leaf, entries).unwrap(),
                    transport::canonical(expected).unwrap()
                );
            }
        }
    }
}
