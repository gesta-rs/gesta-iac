//! Canonical JSON and unpadded base64url at the record transport boundary.

use std::io::{self, Write};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value, map::Entry};

use super::{Error, MAX_COUNTER, MAX_FRAME, Result};

const MAX_TRANSPORT: usize = (MAX_FRAME * 8).div_ceil(6);
// The JSON transport has its own recursion guard, independent of the CBOR schema.
const MAX_DEPTH: usize = 128;

pub(crate) fn valid_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}

pub(crate) fn matches_digest(expected: &str, actual: &[u8]) -> bool {
    actual.len() == 32
        && valid_hash(expected)
        && expected.as_bytes().chunks_exact(2).zip(actual).all(|(pair, byte)| {
            let [high, low] = pair else { return false };
            let digit = |b: u8| if b.is_ascii_digit() { b - b'0' } else { b - b'a' + 10 };
            digit(*high) * 16 + digit(*low) == *byte
        })
}

/// Decode a single frame's text representation, checking its size before allocation.
pub fn decode(text: &str) -> Result<Vec<u8>> {
    if text.len() > MAX_TRANSPORT {
        return Err(Error("length"));
    }
    // NO_PAD rejects padding and nonzero unused bits, so each result has one spelling.
    URL_SAFE_NO_PAD.decode(text).map_err(|_| Error("encoding"))
}

/// Encode bytes without counting the base64 expansion against the frame limit.
pub fn encode(bytes: &[u8]) -> Result<String> {
    if bytes.len() > MAX_FRAME {
        return Err(Error("length"));
    }
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Limit an already public message to 512 UTF-8 bytes. This does not redact secrets.
pub fn diagnostic(message: &str) -> &str {
    message.split_at(message.floor_char_boundary(512)).0
}

/// Read an unsigned JSON integer in the interoperable counter range.
pub fn counter(value: &Value) -> Result<u64> {
    value.as_u64().filter(|&n| n <= MAX_COUNTER).ok_or(Error("invalid_counter"))
}

/// Parse one canonical JSON value, without a file's terminating LF.
pub fn parse(bytes: &[u8]) -> Result<Value> {
    if bytes.len() > MAX_TRANSPORT {
        return Err(Error("length"));
    }
    if bytes.starts_with(b"\xef\xbb\xbf") {
        return Err(Error("bom"));
    }
    let mut input = Input(std::str::from_utf8(bytes).map_err(|_| Error("invalid_utf8"))?);
    let value = input.value(0)?;
    input.whitespace();
    if !input.0.is_empty() {
        return Err(Error("trailing_input"));
    }
    // Compare the encoding as it is written instead of buffering another document.
    let mut check = Output::Compare(bytes);
    check.value(&value, 0)?;
    if !matches!(check, Output::Compare([])) {
        return Err(Error("noncanonical"));
    }
    Ok(value)
}

// Retain number lexemes and check keys before insertion. Deserializing straight into
// Value would conflate -0 with a float and silently replace duplicate members.
struct Input<'a>(&'a str);

impl Input<'_> {
    fn whitespace(&mut self) {
        self.0 = self.0.trim_start_matches([' ', '\t', '\r', '\n']);
    }

    fn take(&mut self, token: &str) -> bool {
        if let Some(rest) = self.0.strip_prefix(token) {
            self.0 = rest;
            return true;
        }
        false
    }

    fn string(&mut self) -> Result<String> {
        if !self.0.starts_with('"') {
            return Err(Error("invalid_json"));
        }
        // Let serde_json handle escapes and require a valid pair for each surrogate.
        let mut stream = serde_json::Deserializer::from_str(self.0).into_iter::<String>();
        let text = stream.next().and_then(|s| s.ok()).ok_or(Error("invalid_unicode"))?;
        self.0 = self.0.split_at(stream.byte_offset()).1;
        Ok(text)
    }

    fn number(&mut self) -> Result<Value> {
        let end = self.0.find(|c: char| !matches!(c, '0'..='9' | '+' | '-' | '.' | 'e' | 'E'));
        let (token, rest) = self.0.split_at(end.unwrap_or(self.0.len()));
        self.0 = rest;
        if token == "-0" {
            return Err(Error("noncanonical"));
        }
        let n = token.parse::<u64>().map_err(|_| Error("invalid_number"))?;
        if n > MAX_COUNTER {
            return Err(Error("invalid_number"));
        }
        Ok(Value::from(n))
    }

    fn value(&mut self, depth: usize) -> Result<Value> {
        self.whitespace();
        match self.0.as_bytes().first().copied() {
            Some(b'"') => self.string().map(Value::String),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b'[' | b'{') if depth == MAX_DEPTH => Err(Error("depth")),
            _ if self.take("null") => Ok(Value::Null),
            _ if self.take("true") => Ok(Value::Bool(true)),
            _ if self.take("false") => Ok(Value::Bool(false)),
            _ if self.take("[") => {
                let mut array = Vec::new();
                self.whitespace();
                if !self.take("]") {
                    loop {
                        array.push(self.value(depth + 1)?);
                        self.whitespace();
                        if self.take("]") {
                            break;
                        }
                        if !self.take(",") {
                            return Err(Error("invalid_json"));
                        }
                    }
                }
                Ok(Value::Array(array))
            }
            _ if self.take("{") => {
                let mut object = Map::new();
                self.whitespace();
                if !self.take("}") {
                    loop {
                        self.whitespace();
                        let Entry::Vacant(entry) = object.entry(self.string()?) else {
                            return Err(Error("duplicate_key"));
                        };
                        self.whitespace();
                        if !self.take(":") {
                            return Err(Error("invalid_json"));
                        }
                        entry.insert(self.value(depth + 1)?);
                        self.whitespace();
                        if self.take("}") {
                            break;
                        }
                        if !self.take(",") {
                            return Err(Error("invalid_json"));
                        }
                    }
                }
                Ok(Value::Object(object))
            }
            _ => Err(Error("invalid_json")),
        }
    }
}

/// Encode one compact, key-sorted JSON value without a trailing LF.
pub fn canonical(value: &Value) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    Output::Build(&mut bytes).value(value, 0)?;
    Ok(bytes)
}

enum Output<'a> {
    Build(&'a mut Vec<u8>),
    Compare(&'a [u8]),
}

impl Write for Output<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match self {
            Self::Build(out) => {
                if bytes.len() > MAX_TRANSPORT - out.len() {
                    return Err(io::ErrorKind::FileTooLarge.into());
                }
                out.extend_from_slice(bytes);
            }
            Self::Compare(rest) => {
                *rest = rest.strip_prefix(bytes).ok_or(io::ErrorKind::InvalidData)?;
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Output<'_> {
    fn mismatch(&self) -> Error {
        match self {
            Self::Build(_) => Error("length"),
            Self::Compare(_) => Error("noncanonical"),
        }
    }

    fn token(&mut self, bytes: &[u8]) -> Result<()> {
        self.write_all(bytes).map_err(|_| self.mismatch())
    }

    fn value(&mut self, value: &Value, depth: usize) -> Result<()> {
        match value {
            Value::Array(_) | Value::Object(_) if depth == MAX_DEPTH => Err(Error("depth")),
            Value::Array(array) => {
                self.token(b"[")?;
                for (i, item) in array.iter().enumerate() {
                    if i != 0 {
                        self.token(b",")?;
                    }
                    self.value(item, depth + 1)?;
                }
                self.token(b"]")
            }
            Value::Object(object) => {
                self.token(b"{")?;
                // Feature unification can enable serde_json's insertion-ordered maps.
                if object.keys().is_sorted() {
                    self.members(object, depth)?;
                } else {
                    let mut entries: Vec<_> = object.iter().collect();
                    entries.sort_unstable_by_key(|&(key, _)| key);
                    self.members(entries, depth)?;
                }
                self.token(b"}")
            }
            Value::Number(_) if counter(value).is_err() => Err(Error("invalid_number")),
            _ => serde_json::to_writer(&mut *self, value).map_err(|_| self.mismatch()),
        }
    }

    fn members<'a>(
        &mut self,
        entries: impl IntoIterator<Item = (&'a String, &'a Value)>,
        depth: usize,
    ) -> Result<()> {
        for (i, (key, item)) in entries.into_iter().enumerate() {
            if i != 0 {
                self.token(b",")?;
            }
            serde_json::to_writer(&mut *self, key).map_err(|_| self.mismatch())?;
            self.token(b":")?;
            self.value(item, depth + 1)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn frame_limit_counts_decoded_bytes() {
        let mut frame = vec![0xff; MAX_FRAME];
        let mut text = encode(&frame).unwrap();
        assert_eq!(text.len(), MAX_TRANSPORT);
        assert_eq!(decode(&text).unwrap(), frame);
        frame.push(0);
        assert!(matches!(encode(&frame), Err(Error("length"))));
        text.push('A');
        assert!(matches!(decode(&text), Err(Error("length"))));
    }

    #[test]
    fn json_limit_includes_quotes_and_escapes() {
        let text = format!("\"{}\"", "a".repeat(MAX_TRANSPORT - 2));
        let Value::String(mut value) = parse(text.as_bytes()).unwrap() else { panic!() };
        value.pop();
        value.push('\n');
        assert!(matches!(canonical(&Value::String(value)), Err(Error("length"))));
        assert!(matches!(parse(&vec![b' '; MAX_TRANSPORT + 1]), Err(Error("length"))));
    }

    #[test]
    fn nested_keys_compare_decoded_scalars() {
        let duplicate = br#"[{"x":null,"\u0078":false}]"#;
        assert!(matches!(parse(duplicate), Err(Error("duplicate_key"))));
        assert!(matches!(parse(br#"{"\udc00":0}"#), Err(Error("invalid_unicode"))));
        assert!(matches!(parse(br#""\ud83d\ude00""#), Err(Error("noncanonical"))));
        let value = json!({"é": ["\u{b}\n\t", true], "a": null});
        let bytes = canonical(&value).unwrap();
        assert_eq!(bytes, r#"{"a":null,"é":["\u000b\n\t",true]}"#.as_bytes());
        assert_eq!(parse(&bytes).unwrap(), value);
    }

    #[test]
    fn numbers_never_round_or_wrap() {
        for input in ["-1", "-0.0", "1e-999", "9007199254740992", "18446744073709551616"] {
            assert!(matches!(parse(input.as_bytes()), Err(Error("invalid_number"))));
        }
        assert!(matches!(canonical(&json!([MAX_COUNTER + 1])), Err(Error("invalid_number"))));
        assert!(matches!(counter(&json!(1.0)), Err(Error("invalid_counter"))));
    }

    #[test]
    fn nesting_is_bounded_in_both_directions() {
        let input = format!("{}0{}", "[".repeat(MAX_DEPTH + 1), "]".repeat(MAX_DEPTH + 1));
        assert!(matches!(parse(input.as_bytes()), Err(Error("depth"))));
        let nested = (0..=MAX_DEPTH).fold(Value::Null, |v, _| Value::Array(vec![v]));
        assert!(matches!(canonical(&nested), Err(Error("depth"))));
    }

    #[test]
    fn diagnostic_stops_before_a_split_scalar() {
        let prefix = "a".repeat(511);
        assert_eq!(diagnostic(&format!("{prefix}é")), prefix);
    }
}
