//! Deterministic bounded byte cursor for decoding arbitrary fuzz bytes into
//! size-capped protocol inputs without unbounded allocations or recursion.

use serde_json::{Map, Number, Value};

use crate::{MAX_COLLECTION_ELEMENTS, MAX_INPUT_BYTES, MAX_NESTING_DEPTH};

/// Cursor over an untrusted byte slice clamped to [`MAX_INPUT_BYTES`].
///
/// Once the input is exhausted, reads yield deterministic defaults (`0`,
/// `false`, empty slices/strings) so partial inputs never fail to drive the
/// downstream target cleanly.
#[derive(Clone, Debug)]
pub struct BoundedCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> BoundedCursor<'a> {
    /// Wrap `raw` clamped to [`MAX_INPUT_BYTES`].
    #[must_use]
    pub fn new(raw: &'a [u8]) -> Self {
        let len = raw.len().min(MAX_INPUT_BYTES);
        Self {
            bytes: &raw[..len],
            offset: 0,
        }
    }

    /// Remaining unread bytes in the bounded slice.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    /// Borrow all remaining unread bytes without advancing.
    #[must_use]
    pub fn rest(&self) -> &'a [u8] {
        &self.bytes[self.offset..]
    }

    /// Consume one byte, returning `0` when exhausted.
    pub fn take_u8(&mut self) -> u8 {
        if let Some(&byte) = self.bytes.get(self.offset) {
            self.offset += 1;
            byte
        } else {
            0
        }
    }

    /// Consume a boolean encoded in one byte's LSB.
    pub fn take_bool(&mut self) -> bool {
        (self.take_u8() & 1) == 1
    }

    /// Consume two little-endian bytes into a `u16`.
    pub fn take_u16(&mut self) -> u16 {
        let lo = u16::from(self.take_u8());
        let hi = u16::from(self.take_u8());
        lo | (hi << 8)
    }

    /// Consume eight little-endian bytes into a `u64`.
    pub fn take_u64(&mut self) -> u64 {
        let mut buf = [0_u8; 8];
        for slot in &mut buf {
            *slot = self.take_u8();
        }
        u64::from_le_bytes(buf)
    }

    /// Consume a length within `0..=max` (capped to [`MAX_INPUT_BYTES`]).
    pub fn take_len(&mut self, max: usize) -> usize {
        let ceiling = max.min(MAX_INPUT_BYTES);
        if ceiling == 0 || self.remaining() == 0 {
            return 0;
        }
        let raw = if ceiling <= usize::from(u8::MAX) {
            usize::from(self.take_u8())
        } else {
            usize::from(self.take_u16())
        };
        let available = self.remaining();
        (raw % (ceiling + 1)).min(available)
    }

    /// Consume a collection element count within `0..=max.min(MAX_COLLECTION_ELEMENTS)`.
    pub fn take_collection_len(&mut self, max: usize) -> usize {
        let ceiling = max.min(MAX_COLLECTION_ELEMENTS);
        if ceiling == 0 || self.remaining() == 0 {
            return 0;
        }
        usize::from(self.take_u8()) % (ceiling + 1)
    }

    /// Consume up to `max_bytes` bytes (clamped to [`MAX_INPUT_BYTES`]).
    pub fn take_bytes(&mut self, max_bytes: usize) -> Vec<u8> {
        let len = self.take_len(max_bytes);
        let end = self.offset + len;
        let out = self.bytes[self.offset..end].to_vec();
        self.offset = end;
        out
    }

    /// Consume `len` exact bytes (padding with zeros if exhausted).
    pub fn take_exact<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0_u8; N];
        for slot in &mut out {
            *slot = self.take_u8();
        }
        out
    }

    /// Consume up to `max_bytes` UTF-8-normalized characters as a `String`.
    pub fn take_string(&mut self, max_bytes: usize) -> String {
        let raw = self.take_bytes(max_bytes);
        String::from_utf8_lossy(&raw).into_owned()
    }

    /// Consume `byte_len` bytes and encode them as lowercase hex, or derive a
    /// non-hex fuzzed string when fuzzing malformed hex handling.
    pub fn take_maybe_hex(&mut self, byte_len: usize) -> String {
        if self.take_u8().is_multiple_of(4) {
            self.take_string(byte_len.saturating_mul(2).max(8))
        } else {
            let bytes = self.take_bytes(byte_len);
            if bytes.len() == byte_len {
                hex::encode(bytes)
            } else {
                let mut padded = vec![0x11_u8; byte_len];
                let copy = bytes.len().min(byte_len);
                padded[..copy].copy_from_slice(&bytes[..copy]);
                hex::encode(padded)
            }
        }
    }

    /// Build a bounded `serde_json::Value` honoring [`MAX_NESTING_DEPTH`] and
    /// [`MAX_COLLECTION_ELEMENTS`].
    pub fn take_json_value(&mut self, depth: usize) -> Value {
        if depth >= MAX_NESTING_DEPTH || self.remaining() == 0 {
            return self.take_scalar_json_value();
        }
        match self.take_u8() % 6 {
            0..=3 => self.take_scalar_json_value(),
            4 => {
                let count = self.take_collection_len(8);
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    if self.remaining() == 0 {
                        break;
                    }
                    items.push(self.take_json_value(depth + 1));
                }
                Value::Array(items)
            }
            _ => {
                let count = self.take_collection_len(8);
                let mut map = Map::new();
                for _ in 0..count {
                    if self.remaining() == 0 {
                        break;
                    }
                    let key = self.take_string(32);
                    let val = self.take_json_value(depth + 1);
                    map.insert(key, val);
                }
                Value::Object(map)
            }
        }
    }

    fn take_scalar_json_value(&mut self) -> Value {
        match self.take_u8() % 5 {
            0 => Value::Null,
            1 => Value::Bool(self.take_bool()),
            2 => Value::Number(Number::from(i64::from(self.take_u16()))),
            3 => Value::Number(Number::from(self.take_u64())),
            _ => Value::String(self.take_string(96)),
        }
    }
}
