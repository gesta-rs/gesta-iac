use super::{DispatchId, Error, FrozenPlan, Map, Record, RecordKey, Slot, StageBinding, field};
use crate::{
    capacity::Reservation,
    record::{JournalIndex, Value},
};

impl FrozenPlan {
    /// Seal the first journal version for an approved provider call. Supply the pinned
    /// revision and reservation. Reuse these bytes on retry, since sealing uses a fresh nonce.
    /// The stage still checks dependencies and dirty coverage before admitting the write.
    pub fn pending(
        &self,
        binding: &StageBinding,
        key: &RecordKey<'_>,
        dispatch: DispatchId,
        intent: &[u8],
        predecessor: u64,
        reservation: Reservation,
    ) -> Result<Vec<u8>, Error> {
        let approval = self.open_intent(binding, key, dispatch, intent)?;
        let approved = approval.payload()?;
        let step = self.dispatch(dispatch).ok_or(Error::MissingObject)?;
        // A delete-first creation keeps the prior as history, not as a cleanup debt.
        let (target, owes_prior) = match step.action() {
            "delete" | "cleanup" | "replace_delete_first" => ("prior", true),
            "replace_create_first" => ("proposal", true),
            "create" | "update" | "create_replacement" => ("proposal", false),
            _ => return Err(Error::InvalidTransition),
        };
        let bounds = field(approved, "provider_bounds")?.map()?;
        let locator_limit = field(bounds, "locator_bytes")?.uint()?;
        let lookup = field(field(approved, target)?.map()?, "lookup")?.bytes()?;
        if locator_limit == 0 || lookup.len() as u64 > locator_limit {
            return Err(Error::Capacity);
        }
        let cleanup =
            if owes_prior { vec![field(approved, "prior_instance")?.clone()] } else { Vec::new() };
        let capacity = Map::from([
            ("id".into(), Value::Text(reservation.id.to_string())),
            ("stage_bytes".into(), Value::Uint(reservation.stage_bytes)),
            ("index_bytes".into(), Value::Uint(reservation.index_bytes)),
            ("emergency_bytes".into(), Value::Uint(reservation.emergency_bytes)),
        ]);
        let mut payload = Map::from([
            ("predecessor".into(), Value::Uint(predecessor)),
            ("proposed".into(), field(approved, "proposal")?.clone()),
            ("outcome".into(), Value::Text("pending".into())),
            ("observed".into(), Value::Null),
            ("cleanup".into(), Value::Array(cleanup)),
            ("capacity".into(), Value::Map(capacity)),
        ]);
        for name in ["stage", "operation", "resource", "dispatch", "type", "action", "prior"] {
            payload.insert(name.into(), field(approved, name)?.clone());
        }
        let journal = Record::new("journal", payload, Map::new(), true)?;
        let index =
            JournalIndex::new(self.stage(), self.operation(), step.resource, dispatch, predecessor);
        let frame = key.seal(&journal, &Slot::new("journal", step.resource, Some(&index))?)?;
        if frame.len() as u64 > field(bounds, "outcome_bytes")?.uint()? {
            return Err(Error::Capacity);
        }
        Ok(frame)
    }
}
