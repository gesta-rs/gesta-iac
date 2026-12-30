use super::{Error, Map, Record, Result, Value, cbor, field, fields, operation_kind};
use crate::identity::{DispatchId, OperationId, ResourceId, StackId, StageId};
use crate::seal::Key;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

/// Identity from the pinned journal index. The record cannot supply its own expected identity.
#[derive(serde::Deserialize)]
#[non_exhaustive]
pub struct JournalIndex {
    pub stage: StageId,
    pub operation: OperationId,
    pub resource: ResourceId,
    pub dispatch: DispatchId,
    pub predecessor: u64,
    pub outcome: Option<String>,
}

impl JournalIndex {
    pub fn new(
        stage: StageId,
        operation: OperationId,
        resource: ResourceId,
        dispatch: DispatchId,
        predecessor: u64,
    ) -> Self {
        Self { stage, operation, resource, dispatch, predecessor, outcome: None }
    }

    /// Check all five identity fields, then the published outcome when available.
    pub fn check(&self, record: &Record) -> Result<()> {
        let p = record.payload()?;
        if field(&record.inner, "kind")?.text()? != "journal"
            || field(p, "stage")?.text()?.parse() != Ok(self.stage)
            || field(p, "operation")?.text()?.parse() != Ok(self.operation)
            || field(p, "resource")?.text()?.parse() != Ok(self.resource)
            || field(p, "dispatch")?.text()?.parse() != Ok(self.dispatch)
            || field(p, "predecessor")?.uint()? != self.predecessor
        {
            return Err(Error("journal_identity"));
        }
        if let Some(outcome) = &self.outcome
            && field(p, "outcome")?.text()? != outcome
        {
            return Err(Error("journal_outcome"));
        }
        Ok(())
    }
}

/// The destination selected by the engine, independent of the bytes being opened.
pub struct Slot<'a> {
    kind: &'a str,
    resource: ResourceId,
    index: Option<&'a JournalIndex>,
}

impl<'a> Slot<'a> {
    /// A journal slot must supply its trusted index before a record can be returned.
    pub fn new(
        kind: &'a str,
        resource: ResourceId,
        index: Option<&'a JournalIndex>,
    ) -> Result<Self> {
        operation_kind(kind)?;
        Ok(Self { kind, resource, index })
    }

    fn check(&self, record: &Record, stage: StageId) -> Result<()> {
        let p = record.payload()?;
        let id = if self.kind == "resource" { "id" } else { "resource" };
        if field(&record.inner, "kind")?.text()? != self.kind
            || field(p, id)?.text()?.parse() != Ok(self.resource)
            || (self.kind != "resource" && field(p, "stage")?.text()?.parse() != Ok(stage))
        {
            return Err(Error("unauthentic"));
        }
        match (self.kind, self.index) {
            ("journal", Some(index)) => index.check(record),
            ("journal", None) | (_, Some(_)) => Err(Error("journal_identity")),
            _ => Ok(()),
        }
    }
}

pub(super) struct Envelope<'a> {
    dek: &'a str,
    nonce: [u8; 24],
    ciphertext: &'a [u8],
}

fn check_dek(dek: &str) -> Result<()> {
    if (1..=64).contains(&dek.len()) { Ok(()) } else { Err(Error("dek")) }
}

pub(super) fn envelope(map: &Map) -> Result<Envelope<'_>> {
    match (map.contains_key("format"), map.contains_key("sealed")) {
        (true, true) => return Err(Error("mixed_envelope")),
        (true, false) => return Err(Error("sealing_required")),
        (false, false) => return Err(Error("discriminator")),
        (false, true) => {}
    }
    fields(map, &["sealed", "dek", "nonce", "ciphertext"])?;
    if field(map, "sealed")? != &Value::Uint(2) {
        return Err(Error("sealing_format"));
    }
    let dek = field(map, "dek")?.text()?;
    check_dek(dek)?;
    let nonce = field(map, "nonce")?.bytes()?.try_into().map_err(|_| Error("nonce_length"))?;
    let ciphertext = field(map, "ciphertext")?.bytes()?;
    if ciphertext.len() < 16 {
        return Err(Error("ciphertext_length"));
    }
    Ok(Envelope { dek, nonce, ciphertext })
}

/// A trusted stage key binding. The store locator and display names are not associated data.
pub struct RecordKey<'a> {
    stack: StackId,
    stage: StageId,
    dek: &'a str,
    key: &'a Key,
}

impl<'a> RecordKey<'a> {
    pub fn new(stack: StackId, stage: StageId, dek: &'a str, key: &'a Key) -> Result<Self> {
        check_dek(dek)?;
        Ok(Self { stack, stage, dek, key })
    }

    pub(crate) fn bound_to(&self, stack: StackId, stage: StageId) -> bool {
        self.stack == stack && self.stage == stage
    }

    /// Canonical associated data for key wrapping, distinct from record encryption.
    pub fn wrapping_context(stack: StackId, stage: StageId, dek: &str) -> Result<Vec<u8>> {
        check_dek(dek)?;
        serde_json::to_vec(&("gesta-keyring", 2, stack, stage, dek)).map_err(|_| Error("encoding"))
    }

    fn aad(&self, slot: &Slot<'_>) -> Result<Vec<u8>> {
        serde_json::to_vec(&(
            "gesta-state",
            2,
            self.stack,
            self.stage,
            slot.kind,
            slot.resource,
            self.dek,
        ))
        .map_err(|_| Error("encoding"))
    }

    fn cipher(&self) -> Result<XChaCha20Poly1305> {
        XChaCha20Poly1305::new_from_slice(self.key.bytes()).map_err(|_| Error("dek"))
    }

    /// Authenticate before parsing the inner frame. Never fall back to plaintext.
    pub fn open(&self, frame: &[u8], slot: &Slot<'_>) -> Result<Record> {
        let outer = cbor::decode(frame)?;
        let sealed = envelope(&outer)?;
        if sealed.dek != self.dek {
            return Err(Error("unauthentic"));
        }
        let payload = Payload { msg: sealed.ciphertext, aad: &self.aad(slot)? };
        let plaintext = Zeroizing::new(
            self.cipher()?
                .decrypt(&XNonce::from(sealed.nonce), payload)
                .map_err(|_| Error("unauthentic"))?,
        );
        let record = Record::validate(cbor::decode(&plaintext)?, true)?;
        slot.check(&record, self.stage)?;
        Ok(record)
    }

    /// Seal the complete inner frame under a fresh nonce. The final framed size is checked again.
    pub fn seal(&self, record: &Record, slot: &Slot<'_>) -> Result<Vec<u8>> {
        slot.check(record, self.stage)?;
        let plaintext = Zeroizing::new(cbor::encode(&record.inner)?);
        let mut nonce = [0; 24];
        getrandom::fill(&mut nonce).map_err(|_| Error("random"))?;
        let payload = Payload { msg: &plaintext, aad: &self.aad(slot)? };
        let ciphertext =
            self.cipher()?.encrypt(&XNonce::from(nonce), payload).map_err(|_| Error("sealing"))?;
        cbor::encode(&Map::from([
            ("sealed".into(), Value::Uint(2)),
            ("dek".into(), Value::Text(self.dek.into())),
            ("nonce".into(), Value::Bytes(nonce.to_vec())),
            ("ciphertext".into(), Value::Bytes(ciphertext)),
        ]))
    }
}
