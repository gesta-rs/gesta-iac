use super::{Error, Grant, Mode, Registry};
use crate::{
    identity::{OperationId, StageId},
    reservation::{DeclarationIndex, Error as ReservationError, Row, Status},
};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

/// Local stage partition. Only its operation id crosses the admission boundary.
pub(super) struct Pending {
    stage: StageId,
    operation: OperationId,
    declarations: DeclarationIndex,
}

impl Pending {
    pub(super) fn rows(&self) -> impl Iterator<Item = &Row> {
        self.declarations.rows().filter(|row| row.status() == Status::Reserved)
    }
    pub(super) fn contains(&self, row: &Row) -> bool {
        self.declarations.lookup(row.key()) == Some(row)
    }
    pub(super) fn by_resource(&self, id: crate::identity::ResourceId) -> Option<&Row> {
        self.declarations.by_resource(id).filter(|row| row.status() == Status::Reserved)
    }
    pub(super) fn stage(&self) -> StageId {
        self.stage
    }
    pub(super) fn operation(&self) -> OperationId {
        self.operation
    }
}

impl Serialize for Pending {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.declarations.rows())
    }
}

impl<'de> Deserialize<'de> for Pending {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let rows = Vec::<Row>::deserialize(d)?;
        let first = rows
            .iter()
            .find(|r| r.status() == Status::Reserved)
            .ok_or_else(|| D::Error::custom(Error::Recovery))?;
        let stage = first.stage();
        let operation = first.operation();
        if rows.iter().any(|r| r.status() == Status::Reserved && r.operation() != operation) {
            return Err(D::Error::custom(Error::Recovery));
        }
        let declarations = DeclarationIndex::restore(stage, rows, []).map_err(D::Error::custom)?;
        Ok(Self { stage, operation, declarations })
    }
}

impl Registry {
    /// Commit a provisional declaration in the stage before requesting ownership. Returns
    /// false on exact replay. A recovery writer may replay, never extend, the pending set.
    /// This does not publish a key, claim its resource id or authorize provider dispatch.
    pub fn reserve_declaration(
        &self,
        grant: &Grant,
        row: Row,
        clock: impl FnOnce() -> u64,
    ) -> Result<bool, Error> {
        self.update(false, |s| {
            s.check_writer(grant, clock())?;
            if row.stage() != grant.stage {
                return Err(Error::WrongStage);
            }
            if row.status() != Status::Reserved {
                return Err(Error::ReservationMismatch);
            }
            let stage = grant.stage;
            let operation = row.operation();
            if let Some(book) = &s.ledger {
                book.require_admission(stage, operation)?;
                if book.prepared(stage)
                    || book.bound_existing(row.resource())
                    || book.published_owner(row.resource()).is_some()
                    || book.retired_resource(row.resource())
                {
                    return Err(Error::Reserved);
                }
            }
            if let Some(pending) = s.pending.get_mut(&stage) {
                if operation != pending.operation {
                    return Err(Error::WrongOperation);
                }
                if grant.mode == Mode::RecoveryOnly {
                    return if pending.declarations.lookup(row.key()) == Some(&row) {
                        Ok(false)
                    } else {
                        Err(Error::RecoveryOnly)
                    };
                }
                let inserted = pending.declarations.reserve(row).map_err(map_reservation)?;
                s.writer_changed = inserted;
                return Ok(inserted);
            }
            if grant.mode != Mode::Active {
                return Err(Error::RecoveryOnly);
            }
            let published =
                s.ledger.iter().flat_map(|book| book.published_declarations(stage)).cloned();
            let mut declarations =
                DeclarationIndex::restore(stage, published, []).map_err(map_reservation)?;
            declarations.reserve(row).map_err(map_reservation)?;
            s.pending.insert(stage, Pending { stage, operation, declarations });
            s.writer_changed = true;
            Ok(true)
        })
    }
}

fn map_reservation(e: ReservationError) -> Error {
    match e {
        ReservationError::KeyReserved => Error::KeyReserved,
        ReservationError::Parent => Error::InvalidParent,
        ReservationError::Collision => Error::IdCollision,
        ReservationError::Mismatch => Error::ReservationMismatch,
        _ => Error::Recovery,
    }
}
