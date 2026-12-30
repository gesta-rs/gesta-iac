use super::Error;
use crate::{
    identity::CapacityId,
    record::{MAX_COUNTER, transport},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IndexBounds {
    pub cache: u64,
    pub shadow: u64,
    pub frontier: u64,
    pub receipts: u64,
    pub overhead: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bounds {
    pub engine_bytes: u64,
    pub emergency_bytes: u64,
    pub provider_outcomes: u64,
    pub recovery_locators: u64,
    pub index: IndexBounds,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reservation {
    pub id: CapacityId,
    pub emergency_bytes: u64,
    pub stage_bytes: u64,
    pub index_bytes: u64,
}

fn sum(components: [u64; 5]) -> Result<u64, Error> {
    components.into_iter().try_fold(0u64, |total, bytes| {
        if bytes > MAX_COUNTER {
            return Err(Error::InvalidCounter);
        }
        total.checked_add(bytes).filter(|&n| n <= MAX_COUNTER).ok_or(Error::Overflow)
    })
}

impl Bounds {
    /// The stage supplies its own overhead. The opening slot stays charged separately.
    pub fn quote(self, id: CapacityId, stage_overhead: u64) -> Result<Reservation, Error> {
        let stage_bytes = sum([
            self.engine_bytes,
            self.emergency_bytes,
            self.provider_outcomes,
            self.recovery_locators,
            stage_overhead,
        ])?;
        Ok(Reservation {
            id,
            emergency_bytes: self.emergency_bytes,
            stage_bytes,
            index_bytes: self.index.total()?,
        })
    }
}

impl IndexBounds {
    pub fn total(self) -> Result<u64, Error> {
        sum([self.cache, self.shadow, self.frontier, self.receipts, self.overhead])
    }

    /// Spare space in one component cannot pay for another.
    pub fn covers(self, required: Self) -> Result<(), Error> {
        if self.cache < required.cache
            || self.shadow < required.shadow
            || self.frontier < required.frontier
            || self.receipts < required.receipts
            || self.overhead < required.overhead
        {
            return Err(Error::Underquoted);
        }
        Ok(())
    }
}

/// Check a quote against one materialized delta leaf, not a preflight estimate.
/// The cache stores the full page and the shadow stores only the entries array.
pub fn quote_index(leaf: &Value, index: IndexBounds, available: u64) -> Result<u64, Error> {
    if available > MAX_COUNTER {
        return Err(Error::InvalidCounter);
    }
    let total = index.total()?;
    let page = leaf.as_object().ok_or(Error::InvalidQuote)?;
    if page.len() != 2 || page.get("kind").and_then(Value::as_str) != Some("leaf") {
        return Err(Error::InvalidQuote);
    }
    let entries = page.get("entries").ok_or(Error::InvalidQuote)?;
    if entries.as_array().ok_or(Error::InvalidQuote)?.len() > 256 {
        return Err(Error::TooLarge);
    }
    let shadow = transport::canonical(entries).map_err(|_| Error::InvalidQuote)?.len();
    let cache = shadow + br#"{"entries":,"kind":"leaf"}"#.len();
    if cache > 65_536 {
        return Err(Error::TooLarge);
    }
    index.covers(IndexBounds { cache: cache as u64, shadow: shadow as u64, ..index })?;
    if total > available {
        return Err(Error::Capacity);
    }
    Ok(total)
}
