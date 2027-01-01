//! Deterministic CBOR subset used by private GST3 records.

use super::{Error, MAX_COUNTER, MAX_FRAME, Map, Result, Value};

const MAGIC: &[u8; 4] = b"GST3";
const PREFIX: usize = 8;

// Only envelope fields have tighter bounds. A nested key with the same
// spelling must not change the limits for an unrelated payload value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    Root,
    Required,
    Extensions,
    Name,
    Dek,
    Nonce,
    Ciphertext,
    Other,
}

impl Slot {
    fn field(self, key: &str) -> Self {
        match (self, key) {
            (Self::Root, "required") => Self::Required,
            (Self::Root, "extensions") => Self::Extensions,
            (Self::Root, "dek") => Self::Dek,
            (Self::Root, "nonce") => Self::Nonce,
            (Self::Root, "ciphertext") => Self::Ciphertext,
            _ => Self::Other,
        }
    }

    fn key(self) -> Self {
        if self == Self::Extensions { Self::Name } else { Self::Other }
    }

    fn item(self) -> Self {
        if self == Self::Required { Self::Name } else { Self::Other }
    }

    // Depth counts enclosing containers, not scalar leaves.
    fn check(self, major: u8, arg: u64, depth: usize) -> Result<()> {
        match self {
            Self::Root | Self::Extensions if major != 5 => return Err(Error("invalid_type")),
            Self::Required if major != 4 => return Err(Error("invalid_type")),
            Self::Dek if major != 3 || !(1..=64).contains(&arg) => return Err(Error("dek")),
            Self::Nonce if major != 2 || arg != 24 => return Err(Error("nonce_length")),
            Self::Ciphertext if major != 2 || arg < 16 => return Err(Error("ciphertext_length")),
            Self::Name if major != 3 => return Err(Error("invalid_type")),
            Self::Name if !(1..=64).contains(&arg) => return Err(Error("name_limit")),
            Self::Extensions if arg > 16 => return Err(Error("extension_limit")),
            Self::Required if arg > 16 => return Err(Error("feature_limit")),
            _ => {}
        }
        match major {
            0 if arg > MAX_COUNTER => Err(Error("invalid_counter")),
            4 | 5 if depth >= 16 => Err(Error("depth")),
            4 if arg > 256 => Err(Error("array_limit")),
            5 if arg > 64 => Err(Error("map_limit")),
            _ => Ok(()),
        }
    }
}

// For shortest-form text keys, encoded length increases strictly with
// UTF-8 length, and equal lengths have identical headers.
fn key_order(key: &str) -> (usize, &str) {
    (key.len(), key)
}

fn additional(arg: u64) -> u8 {
    match arg {
        0..=23 => arg as u8,
        24..=0xff => 24,
        0x100..=0xffff => 25,
        0x1_0000..=0xffff_ffff => 26,
        _ => 27,
    }
}

pub(super) fn decode(frame: &[u8]) -> Result<Map> {
    if frame.len() > MAX_FRAME {
        return Err(Error("length"));
    }
    let (magic, rest) = frame.split_first_chunk::<4>().ok_or(Error("length"))?;
    if magic != MAGIC {
        return Err(Error("format"));
    }
    let (size, body) = rest.split_first_chunk::<4>().ok_or(Error("length"))?;
    if u32::from_be_bytes(*size) as usize != body.len() {
        return Err(Error("length"));
    }
    let mut reader = Reader(body);
    let Value::Map(map) = reader.value(Slot::Root, 0)? else {
        return Err(Error("invalid_type"));
    };
    if !reader.0.is_empty() {
        return Err(Error("trailing_input"));
    }
    Ok(map)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (bytes, rest) = self.0.split_first_chunk().ok_or(Error("declared_length"))?;
        self.0 = rest;
        Ok(*bytes)
    }

    fn head(&mut self) -> Result<(u8, u64)> {
        let [first] = self.take()?;
        let major = first >> 5;
        let info = first & 31;
        let arg = match info {
            0..=23 => u64::from(info),
            24 => u64::from(u8::from_be_bytes(self.take()?)),
            25 => u64::from(u16::from_be_bytes(self.take()?)),
            26 => u64::from(u32::from_be_bytes(self.take()?)),
            27 => u64::from_be_bytes(self.take()?),
            _ => return Err(Error("noncanonical")),
        };
        if additional(arg) != info {
            return Err(Error("noncanonical"));
        }
        // Each map entry needs at least two bytes. Compare before narrowing
        // or multiplying even if the declaration uses all 64 bits.
        let remaining = self.0.len() as u64;
        match major {
            2..=4 if arg > remaining => Err(Error("declared_length")),
            5 if arg > remaining / 2 => Err(Error("declared_length")),
            _ => Ok((major, arg)),
        }
    }

    fn bytes(&mut self, len: u64) -> Result<&'a [u8]> {
        let (bytes, rest) =
            self.0.split_at_checked(len as usize).ok_or(Error("declared_length"))?;
        self.0 = rest;
        Ok(bytes)
    }

    fn text(&mut self, len: u64) -> Result<&'a str> {
        std::str::from_utf8(self.bytes(len)?).map_err(|_| Error("invalid_utf8"))
    }

    fn value(&mut self, slot: Slot, depth: usize) -> Result<Value> {
        let (major, arg) = self.head()?;
        slot.check(major, arg, depth)?;
        match major {
            0 => Ok(Value::Uint(arg)),
            2 => Ok(Value::Bytes(self.bytes(arg)?.to_vec())),
            3 => Ok(Value::Text(self.text(arg)?.to_owned())),
            4 => {
                let mut items = Vec::with_capacity(arg as usize);
                for _ in 0..arg {
                    items.push(self.value(slot.item(), depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let mut map = Map::new();
                let mut previous = None;
                for _ in 0..arg {
                    let (kind, len) = self.head()?;
                    if kind != 3 {
                        return Err(Error("invalid_type"));
                    }
                    slot.key().check(kind, len, depth + 1)?;
                    let key = self.text(len)?;
                    let order = key_order(key);
                    if previous.is_some_and(|last| last >= order) {
                        return Err(if map.contains_key(key) {
                            Error("duplicate_key")
                        } else {
                            Error("noncanonical")
                        });
                    }
                    previous = Some(order);
                    let value = self.value(slot.field(key), depth + 1)?;
                    map.insert(key.to_owned(), value);
                }
                Ok(Value::Map(map))
            }
            7 if arg == 20 || arg == 21 => Ok(Value::Bool(arg == 21)),
            7 if arg == 22 => Ok(Value::Null),
            _ => Err(Error("noncanonical")),
        }
    }
}

pub(super) fn encode(map: &Map) -> Result<Vec<u8>> {
    let mut writer = Writer(Vec::with_capacity(PREFIX));
    writer.append(MAGIC)?;
    writer.append(&[0; 4])?;
    writer.map(map, Slot::Root, 0)?;
    let size = (writer.0.len() - PREFIX) as u32;
    writer.0.get_mut(4..PREFIX).ok_or(Error("length"))?.copy_from_slice(&size.to_be_bytes());
    Ok(writer.0)
}

struct Writer(Vec<u8>);

impl Writer {
    fn append(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_FRAME - self.0.len() {
            return Err(Error("length"));
        }
        if self.0.capacity() > MAX_FRAME / 2 && bytes.len() > self.0.capacity() - self.0.len() {
            self.0.reserve_exact(MAX_FRAME - self.0.len());
        }
        self.0.extend_from_slice(bytes);
        Ok(())
    }

    fn head(&mut self, major: u8, arg: u64, slot: Slot, depth: usize) -> Result<()> {
        slot.check(major, arg, depth)?;
        let info = additional(arg);
        self.append(&[major << 5 | info])?;
        match info {
            24 => self.append(&[arg as u8]),
            25 => self.append(&(arg as u16).to_be_bytes()),
            26 => self.append(&(arg as u32).to_be_bytes()),
            27 => self.append(&arg.to_be_bytes()),
            _ => Ok(()),
        }
    }

    fn text(&mut self, text: &str, slot: Slot, depth: usize) -> Result<()> {
        self.head(3, text.len() as u64, slot, depth)?;
        self.append(text.as_bytes())
    }

    fn map(&mut self, map: &Map, slot: Slot, depth: usize) -> Result<()> {
        self.head(5, map.len() as u64, slot, depth)?;
        let mut entries: Vec<_> = map.iter().collect();
        entries.sort_unstable_by_key(|&(key, _)| key_order(key));
        for (key, value) in entries {
            self.text(key, slot.key(), depth + 1)?;
            self.value(value, slot.field(key), depth + 1)?;
        }
        Ok(())
    }

    fn value(&mut self, value: &Value, slot: Slot, depth: usize) -> Result<()> {
        match value {
            Value::Null => self.head(7, 22, slot, depth),
            Value::Bool(b) => self.head(7, 20 + u64::from(*b), slot, depth),
            Value::Uint(n) => self.head(0, *n, slot, depth),
            Value::Bytes(bytes) => {
                self.head(2, bytes.len() as u64, slot, depth)?;
                self.append(bytes)
            }
            Value::Text(text) => self.text(text, slot, depth),
            Value::Array(items) => {
                self.head(4, items.len() as u64, slot, depth)?;
                for item in items {
                    self.value(item, slot.item(), depth + 1)?;
                }
                Ok(())
            }
            Value::Map(map) => self.map(map, slot, depth),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
        bytes.extend_from_slice(body);
        bytes
    }

    #[test]
    fn malformed_items() {
        for body in [
            &b"\xa1\x61x\x20"[..],                            // negative
            b"\xa1\x61x\xc0\x00",                             // tag
            b"\xa1\x61x\xf9\x3c\x00",                         // float
            b"\xa1\x61x\xf7",                                 // undefined
            b"\xa1\x61x\x78\x01a",                            // long string header
            b"\xa1\x61x\x1b\x00\x20\x00\x00\x00\x00\x00\x00", // unsafe integer
            b"\xa1\x61\xff\xf6",                              // invalid UTF-8
            b"\xa1\x00\x00",                                  // non-text key
            b"\xa2\x62aa\x00\x61z\x00",                       // lexical but not length-first
            b"\xa0\xf6",                                      // trailing item inside frame
            b"\x80",                                          // non-map root
        ] {
            assert!(decode(&frame(body)).is_err());
        }
    }

    #[test]
    fn impossible_counts_precede_field_limits() {
        for body in [
            &b"\xa1\x68required\x91"[..],
            b"\xa1\x6aextensions\xb1",
            b"\xa1\x63dek\x78\x41",
            b"\xbb\xff\xff\xff\xff\xff\xff\xff\xff",
        ] {
            assert!(matches!(decode(&frame(body)), Err(Error("declared_length"))));
        }
    }

    #[test]
    fn frame_limit_includes_prefix() -> Result<()> {
        // One-entry map, one-byte key, five-byte byte-string header.
        let mut map = Map::from([("x".into(), Value::Bytes(vec![0; MAX_FRAME - PREFIX - 8]))]);
        let mut encoded = encode(&map)?;
        assert_eq!(encoded.len(), MAX_FRAME);
        assert!(decode(&encoded)? == map);
        // Increase both declared lengths so the only violation is frame size.
        encoded.push(0);
        encoded[4..PREFIX].copy_from_slice(&((MAX_FRAME + 1 - PREFIX) as u32).to_be_bytes());
        encoded[12..16].copy_from_slice(&((MAX_FRAME + 1 - 16) as u32).to_be_bytes());
        assert!(matches!(decode(&encoded), Err(Error("length"))));
        map.insert("y".into(), Value::Null);
        assert!(matches!(encode(&map), Err(Error("length"))));
        Ok(())
    }
}
