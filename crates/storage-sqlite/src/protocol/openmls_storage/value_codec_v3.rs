//! Compact self-describing binary serde codec with per-value byte-blob
//! deduplication (`VALUE_ENCODING_V3_PREFIX = [0x00, 0x03]`).
//!
//! Eliminates both sources of `openmls_values` storage bloat on post-quantum
//! groups (`marmot-protocol/mdk#4414`, Track A):
//! 1. `Vec<u8>` / `[u8; N]` / `SensitiveBytes` sequences are detected in a
//!    single pass during serialization and stored as raw length-prefixed bytes
//!    rather than integer arrays (eliminating the ~1.49x MessagePack `uint`
//!    array inflation on `Tree`, `MessageSecrets`, and `EpochKeyPairs`).
//! 2. Byte slices of at least [`MIN_INTERN_LEN`] bytes are deduplicated into a
//!    per-value blob table referenced by compact LEB128 indices (collapsing
//!    the 5x repeated 50-member `ML-KEM-768` + `ML-DSA-44` public keys across
//!    `MessageSecrets::past_epoch_trees` into 1 copy).
//!
//! Wire layout (after the two-byte [`VALUE_ENCODING_V3_PREFIX`]):
//! ```text
//! varint(blob_count)
//! repeat blob_count:
//!     varint(blob_len)
//!     raw_bytes[blob_len]
//! <root tagged value>
//! ```
//!
//! Pure Rust, zero C dependencies, deterministic output, zero-copy blob-table
//! decoding, and full [`SensitiveBytes`] zeroization for secret labels.

use super::SqliteOpenMlsStorageError;
use crate::base::codec::SensitiveBytes;
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, EnumAccess, MapAccess, SeqAccess, VariantAccess,
    Visitor,
};
use serde::ser::{
    self, Serialize, SerializeMap, SerializeSeq, SerializeStruct, SerializeStructVariant,
    SerializeTuple, SerializeTupleStruct, SerializeTupleVariant, Serializer,
};
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;
use std::io::Write as _;

/// Leading bytes of a v3 compact binary + blob-deduplicated `openmls_values`
/// entry. Rows written before this encoding are either v2 MessagePack
/// (`[0x00, 0x02]`) or legacy `serde_json` (which never starts with NUL).
pub(super) const VALUE_ENCODING_V3_PREFIX: [u8; 2] = [0x00, 0x03];

/// Minimum byte-slice length eligible for blob-table interning.
///
/// 32 bytes covers classical Ed25519/X25519 keys, 32/64-byte credentials, and
/// all post-quantum ML-KEM-768 (1,216 B) and ML-DSA-44 (1,312 B) keys while
/// keeping tiny slices inline.
const MIN_INTERN_LEN: usize = 32;

/// Maximum nesting depth permitted during encode and decode.
const MAX_DEPTH: usize = 128;

/// Maximum number of distinct interned blobs allowed in one value.
const MAX_BLOB_COUNT: usize = 1_048_576;

/// Upper bound on untrusted collection preallocation hints during decode.
const MAX_PREALLOC: usize = 4_096;

/// Cumulative byte budget across dereferenced blob-table entries in a single
/// decode call, guarding against crafted reference-amplification blobs.
const MAX_MATERIALIZED_BLOB_BYTES: usize = 64 * 1024 * 1024;

// Value tags. 0x00..=0x7F encode small unsigned integers 0..=127 inline.
const MAX_FIXUINT: u8 = 0x7F;
const TAG_UNIT: u8 = 0x80;
const TAG_FALSE: u8 = 0x81;
const TAG_TRUE: u8 = 0x82;
const TAG_UINT: u8 = 0x83;
const TAG_NEG_INT: u8 = 0x84;
const TAG_U128: u8 = 0x85;
const TAG_I128: u8 = 0x86;
const TAG_F32: u8 = 0x87;
const TAG_F64: u8 = 0x88;
const TAG_CHAR: u8 = 0x89;
const TAG_STR: u8 = 0x8A;
const TAG_NONE: u8 = 0x8B;
const TAG_SOME: u8 = 0x8C;
const TAG_BYTES: u8 = 0x8D;
const TAG_BYTES_REF: u8 = 0x8E;
const TAG_BYTE_SEQ: u8 = 0x8F;
const TAG_BYTE_SEQ_REF: u8 = 0x90;
const TAG_SEQ: u8 = 0x91;
const TAG_MAP: u8 = 0x92;
const TAG_ENUM_UNIT: u8 = 0x93;
const TAG_ENUM_NEWTYPE: u8 = 0x94;
const TAG_ENUM_TUPLE: u8 = 0x95;
const TAG_ENUM_STRUCT: u8 = 0x96;

#[derive(Debug)]
struct CodecError(String);

impl CodecError {
    fn msg(text: impl Into<String>) -> Self {
        Self(text.into())
    }
}

impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CodecError {}

impl ser::Error for CodecError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

impl de::Error for CodecError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

fn map_encode_error(error: CodecError) -> SqliteOpenMlsStorageError {
    SqliteOpenMlsStorageError::Encode(rmp_serde::encode::Error::Syntax(error.0))
}

fn map_decode_error(error: CodecError) -> SqliteOpenMlsStorageError {
    SqliteOpenMlsStorageError::Decode(rmp_serde::decode::Error::Syntax(error.0))
}

enum ByteBuf {
    Public(Vec<u8>),
    Secret(SensitiveBytes),
}

impl ByteBuf {
    fn new(secret: bool) -> Self {
        if secret {
            Self::Secret(SensitiveBytes::with_capacity(0))
        } else {
            Self::Public(Vec::new())
        }
    }

    fn with_capacity(capacity: usize, secret: bool) -> Self {
        if secret {
            Self::Secret(SensitiveBytes::with_capacity(capacity))
        } else {
            Self::Public(Vec::with_capacity(capacity))
        }
    }

    fn is_secret(&self) -> bool {
        matches!(self, Self::Secret(_))
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Public(buf) => buf.as_slice(),
            Self::Secret(buf) => buf.as_slice(),
        }
    }

    fn len(&self) -> usize {
        self.as_slice().len()
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn init_capacity_if_empty(&mut self, capacity: usize) {
        if self.is_empty() && capacity > 0 {
            *self = Self::with_capacity(capacity, self.is_secret());
        }
    }

    fn push(&mut self, byte: u8) -> Result<(), CodecError> {
        self.extend_from_slice(&[byte])
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) -> Result<(), CodecError> {
        match self {
            Self::Public(buf) => {
                buf.extend_from_slice(bytes);
                Ok(())
            }
            Self::Secret(buf) => buf
                .write_all(bytes)
                .map_err(|err| CodecError::msg(err.to_string())),
        }
    }

    fn push_varint(&mut self, value: u64) -> Result<(), CodecError> {
        let mut encoded = [0u8; 10];
        let len = encode_varint(value, &mut encoded);
        self.extend_from_slice(&encoded[..len])
    }
}

fn encode_varint(mut value: u64, out: &mut [u8; 10]) -> usize {
    let mut i = 0;
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            out[i] = byte;
            return i + 1;
        }
        out[i] = byte | 0x80;
        i += 1;
    }
}

fn varint_len(mut value: u64) -> usize {
    let mut len = 1;
    while value >= 0x80 {
        value >>= 7;
        len += 1;
    }
    len
}

enum BlobBucket {
    One(u32),
    Many(Vec<u32>),
}

struct BlobTable {
    data: ByteBuf,
    spans: Vec<(usize, usize)>,
    index: HashMap<u64, BlobBucket>,
    encoded_len: usize,
    materialized_blob_bytes: usize,
    hasher: RandomState,
}

impl BlobTable {
    fn new(secret: bool) -> Self {
        Self {
            data: ByteBuf::new(secret),
            spans: Vec::new(),
            index: HashMap::new(),
            encoded_len: 0,
            materialized_blob_bytes: 0,
            hasher: RandomState::new(),
        }
    }

    /// Intern `slice` if referencing it stays within the decoder's
    /// [`MAX_MATERIALIZED_BLOB_BYTES`] budget; returns `Ok(None)` when the
    /// budget would be exceeded so the caller emits `slice` inline instead of
    /// writing a row the decoder would reject.
    fn try_intern(&mut self, slice: &[u8]) -> Result<Option<u32>, CodecError> {
        let Some(next_materialized) = self.materialized_blob_bytes.checked_add(slice.len()) else {
            return Ok(None);
        };
        if next_materialized > MAX_MATERIALIZED_BLOB_BYTES {
            return Ok(None);
        }

        let hash = self.hasher.hash_one(slice);
        if let Some(bucket) = self.index.get(&hash) {
            let data = self.data.as_slice();
            match bucket {
                BlobBucket::One(id) => {
                    let (start, end) = self.spans[*id as usize];
                    if &data[start..end] == slice {
                        self.materialized_blob_bytes = next_materialized;
                        return Ok(Some(*id));
                    }
                }
                BlobBucket::Many(ids) => {
                    for &id in ids {
                        let (start, end) = self.spans[id as usize];
                        if &data[start..end] == slice {
                            self.materialized_blob_bytes = next_materialized;
                            return Ok(Some(id));
                        }
                    }
                }
            }
        }

        if self.spans.len() >= MAX_BLOB_COUNT {
            return Ok(None);
        }
        let id = u32::try_from(self.spans.len())
            .map_err(|_| CodecError::msg("v3 blob index overflow"))?;
        let start = self.data.len();
        self.data.extend_from_slice(slice)?;
        let end = self.data.len();
        self.spans.push((start, end));
        let entry_len = varint_len(slice.len() as u64)
            .checked_add(slice.len())
            .ok_or_else(|| CodecError::msg("v3 blob table length overflow"))?;
        self.encoded_len = self
            .encoded_len
            .checked_add(entry_len)
            .ok_or_else(|| CodecError::msg("v3 blob table length overflow"))?;
        self.materialized_blob_bytes = next_materialized;

        match self.index.get_mut(&hash) {
            Some(BlobBucket::One(existing)) => {
                let first = *existing;
                *self
                    .index
                    .get_mut(&hash)
                    .expect("bucket exists after get_mut") = BlobBucket::Many(vec![first, id]);
            }
            Some(BlobBucket::Many(ids)) => ids.push(id),
            None => {
                self.index.insert(hash, BlobBucket::One(id));
            }
        }
        Ok(Some(id))
    }

    fn total_len(&self, body_len: usize) -> Result<usize, CodecError> {
        VALUE_ENCODING_V3_PREFIX
            .len()
            .checked_add(varint_len(self.spans.len() as u64))
            .and_then(|n| n.checked_add(self.encoded_len))
            .and_then(|n| n.checked_add(body_len))
            .ok_or_else(|| CodecError::msg("v3 encoded value length overflow"))
    }
}

pub(super) fn encode_public<T: Serialize + ?Sized>(
    value: &T,
) -> Result<Vec<u8>, SqliteOpenMlsStorageError> {
    let (blobs, body) = encode_parts(value, false).map_err(map_encode_error)?;
    let total = blobs.total_len(body.len()).map_err(map_encode_error)?;
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&VALUE_ENCODING_V3_PREFIX);
    let mut varint = [0u8; 10];
    let count_len = encode_varint(blobs.spans.len() as u64, &mut varint);
    out.extend_from_slice(&varint[..count_len]);
    let data = blobs.data.as_slice();
    for &(start, end) in &blobs.spans {
        let slice = &data[start..end];
        let len_bytes = encode_varint(slice.len() as u64, &mut varint);
        out.extend_from_slice(&varint[..len_bytes]);
        out.extend_from_slice(slice);
    }
    out.extend_from_slice(body.as_slice());
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

pub(super) fn encode_secret<T: Serialize + ?Sized>(
    value: &T,
) -> Result<SensitiveBytes, SqliteOpenMlsStorageError> {
    let (blobs, body) = encode_parts(value, true).map_err(map_encode_error)?;
    let total = blobs.total_len(body.len()).map_err(map_encode_error)?;
    let mut out = SensitiveBytes::with_capacity(total);
    let mut write_exact = |slice: &[u8]| {
        out.extend_exact(slice)
            .map_err(|err| map_encode_error(CodecError::msg(err.to_string())))
    };
    write_exact(&VALUE_ENCODING_V3_PREFIX)?;
    let mut varint = [0u8; 10];
    let count_len = encode_varint(blobs.spans.len() as u64, &mut varint);
    write_exact(&varint[..count_len])?;
    let data = blobs.data.as_slice();
    for &(start, end) in &blobs.spans {
        let slice = &data[start..end];
        let len_bytes = encode_varint(slice.len() as u64, &mut varint);
        write_exact(&varint[..len_bytes])?;
        write_exact(slice)?;
    }
    write_exact(body.as_slice())?;
    debug_assert_eq!(out.len(), total);
    Ok(out)
}

fn encode_parts<T: Serialize + ?Sized>(
    value: &T,
    secret: bool,
) -> Result<(BlobTable, ByteBuf), CodecError> {
    let mut body = ByteBuf::with_capacity(256, secret);
    let mut blobs = BlobTable::new(secret);
    value.serialize(V3Serializer {
        body: &mut body,
        blobs: &mut blobs,
        depth: 0,
    })?;
    Ok((blobs, body))
}

struct V3Serializer<'a> {
    body: &'a mut ByteBuf,
    blobs: &'a mut BlobTable,
    depth: usize,
}

impl<'a> V3Serializer<'a> {
    fn next_depth(&self) -> Result<usize, CodecError> {
        let next = self.depth + 1;
        if next > MAX_DEPTH {
            return Err(CodecError::msg("v3 encode depth limit exceeded"));
        }
        Ok(next)
    }

    fn write_u64_value(&mut self, value: u64) -> Result<(), CodecError> {
        if value <= u64::from(MAX_FIXUINT) {
            self.body.push(value as u8)
        } else {
            self.body.push(TAG_UINT)?;
            self.body.push_varint(value)
        }
    }

    fn write_i64_value(&mut self, value: i64) -> Result<(), CodecError> {
        if value >= 0 {
            self.write_u64_value(value as u64)
        } else {
            // Map -1 => 0, -2 => 1, ..., i64::MIN => i64::MAX without overflow.
            let magnitude_minus_one = (-(i128::from(value)) - 1) as u64;
            self.body.push(TAG_NEG_INT)?;
            self.body.push_varint(magnitude_minus_one)
        }
    }

    fn write_str_raw(&mut self, s: &str) -> Result<(), CodecError> {
        self.body.push_varint(s.len() as u64)?;
        self.body.extend_from_slice(s.as_bytes())
    }

    fn write_byte_slice(
        &mut self,
        bytes: &[u8],
        inline_tag: u8,
        ref_tag: u8,
    ) -> Result<(), CodecError> {
        if bytes.len() >= MIN_INTERN_LEN
            && let Some(id) = self.blobs.try_intern(bytes)?
        {
            self.body.push(ref_tag)?;
            self.body.push_varint(u64::from(id))
        } else {
            self.body.push(inline_tag)?;
            self.body.push_varint(bytes.len() as u64)?;
            self.body.extend_from_slice(bytes)
        }
    }
}

impl<'a> Serializer for V3Serializer<'a> {
    type Ok = ();
    type Error = CodecError;

    type SerializeSeq = SeqSerializer<'a>;
    type SerializeTuple = SeqSerializer<'a>;
    type SerializeTupleStruct = FixedCompoundSerializer<'a>;
    type SerializeTupleVariant = FixedCompoundSerializer<'a>;
    type SerializeMap = MapSerializer<'a>;
    type SerializeStruct = FixedCompoundSerializer<'a>;
    type SerializeStructVariant = FixedCompoundSerializer<'a>;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_bool(self, v: bool) -> Result<(), CodecError> {
        self.body.push(if v { TAG_TRUE } else { TAG_FALSE })
    }

    fn serialize_i8(mut self, v: i8) -> Result<(), CodecError> {
        self.write_i64_value(i64::from(v))
    }

    fn serialize_i16(mut self, v: i16) -> Result<(), CodecError> {
        self.write_i64_value(i64::from(v))
    }

    fn serialize_i32(mut self, v: i32) -> Result<(), CodecError> {
        self.write_i64_value(i64::from(v))
    }

    fn serialize_i64(mut self, v: i64) -> Result<(), CodecError> {
        self.write_i64_value(v)
    }

    fn serialize_i128(self, v: i128) -> Result<(), CodecError> {
        self.body.push(TAG_I128)?;
        self.body.extend_from_slice(&v.to_be_bytes())
    }

    fn serialize_u8(mut self, v: u8) -> Result<(), CodecError> {
        self.write_u64_value(u64::from(v))
    }

    fn serialize_u16(mut self, v: u16) -> Result<(), CodecError> {
        self.write_u64_value(u64::from(v))
    }

    fn serialize_u32(mut self, v: u32) -> Result<(), CodecError> {
        self.write_u64_value(u64::from(v))
    }

    fn serialize_u64(mut self, v: u64) -> Result<(), CodecError> {
        self.write_u64_value(v)
    }

    fn serialize_u128(self, v: u128) -> Result<(), CodecError> {
        self.body.push(TAG_U128)?;
        self.body.extend_from_slice(&v.to_be_bytes())
    }

    fn serialize_f32(self, v: f32) -> Result<(), CodecError> {
        self.body.push(TAG_F32)?;
        self.body.extend_from_slice(&v.to_bits().to_be_bytes())
    }

    fn serialize_f64(self, v: f64) -> Result<(), CodecError> {
        self.body.push(TAG_F64)?;
        self.body.extend_from_slice(&v.to_bits().to_be_bytes())
    }

    fn serialize_char(self, v: char) -> Result<(), CodecError> {
        self.body.push(TAG_CHAR)?;
        self.body.push_varint(u64::from(v as u32))
    }

    fn serialize_str(mut self, v: &str) -> Result<(), CodecError> {
        self.body.push(TAG_STR)?;
        self.write_str_raw(v)
    }

    fn serialize_bytes(mut self, v: &[u8]) -> Result<(), CodecError> {
        self.write_byte_slice(v, TAG_BYTES, TAG_BYTES_REF)
    }

    fn serialize_none(self) -> Result<(), CodecError> {
        self.body.push(TAG_NONE)
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), CodecError> {
        let depth = self.next_depth()?;
        self.body.push(TAG_SOME)?;
        value.serialize(V3Serializer {
            body: self.body,
            blobs: self.blobs,
            depth,
        })
    }

    fn serialize_unit(self) -> Result<(), CodecError> {
        self.body.push(TAG_UNIT)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<(), CodecError> {
        self.body.push(TAG_UNIT)
    }

    fn serialize_unit_variant(
        mut self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<(), CodecError> {
        self.body.push(TAG_ENUM_UNIT)?;
        self.write_str_raw(variant)
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), CodecError> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        mut self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), CodecError> {
        let depth = self.next_depth()?;
        self.body.push(TAG_ENUM_NEWTYPE)?;
        self.write_str_raw(variant)?;
        value.serialize(V3Serializer {
            body: self.body,
            blobs: self.blobs,
            depth,
        })
    }

    fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, CodecError> {
        let depth = self.next_depth()?;
        let secret = self.body.is_secret();
        Ok(SeqSerializer {
            body: self.body,
            blobs: self.blobs,
            depth,
            state: SeqState::MaybeBytes {
                expected_len: len,
                bytes: ByteBuf::new(secret),
            },
        })
    }

    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, CodecError> {
        self.serialize_seq(Some(len))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleStruct, CodecError> {
        let depth = self.next_depth()?;
        self.body.push(TAG_SEQ)?;
        self.body.push_varint(len as u64)?;
        Ok(FixedCompoundSerializer {
            body: self.body,
            blobs: self.blobs,
            depth,
            expected_len: len,
            written: 0,
        })
    }

    fn serialize_tuple_variant(
        mut self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeTupleVariant, CodecError> {
        let depth = self.next_depth()?;
        self.body.push(TAG_ENUM_TUPLE)?;
        self.write_str_raw(variant)?;
        self.body.push_varint(len as u64)?;
        Ok(FixedCompoundSerializer {
            body: self.body,
            blobs: self.blobs,
            depth,
            expected_len: len,
            written: 0,
        })
    }

    fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, CodecError> {
        let depth = self.next_depth()?;
        let state = match len {
            Some(expected_len) => {
                self.body.push(TAG_MAP)?;
                self.body.push_varint(expected_len as u64)?;
                MapState::Streaming {
                    expected_len,
                    written_keys: 0,
                    written_values: 0,
                }
            }
            None => MapState::Buffered {
                body: ByteBuf::new(self.body.is_secret()),
                written_keys: 0,
                written_values: 0,
            },
        };
        Ok(MapSerializer {
            body: self.body,
            blobs: self.blobs,
            depth,
            state,
        })
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStruct, CodecError> {
        let depth = self.next_depth()?;
        self.body.push(TAG_SEQ)?;
        self.body.push_varint(len as u64)?;
        Ok(FixedCompoundSerializer {
            body: self.body,
            blobs: self.blobs,
            depth,
            expected_len: len,
            written: 0,
        })
    }

    fn serialize_struct_variant(
        mut self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
        len: usize,
    ) -> Result<Self::SerializeStructVariant, CodecError> {
        let depth = self.next_depth()?;
        self.body.push(TAG_ENUM_STRUCT)?;
        self.write_str_raw(variant)?;
        self.body.push_varint(len as u64)?;
        Ok(FixedCompoundSerializer {
            body: self.body,
            blobs: self.blobs,
            depth,
            expected_len: len,
            written: 0,
        })
    }
}

enum SeqState {
    MaybeBytes {
        expected_len: Option<usize>,
        bytes: ByteBuf,
    },
    Streaming {
        expected_len: usize,
        written: usize,
    },
    Buffered {
        body: ByteBuf,
        written: usize,
    },
}

struct SeqSerializer<'a> {
    body: &'a mut ByteBuf,
    blobs: &'a mut BlobTable,
    depth: usize,
    state: SeqState,
}

impl<'a> SeqSerializer<'a> {
    fn write_buffered_u8s(dst: &mut ByteBuf, bytes: &[u8]) -> Result<(), CodecError> {
        for &b in bytes {
            if b <= MAX_FIXUINT {
                dst.push(b)?;
            } else {
                dst.push(TAG_UINT)?;
                dst.push_varint(u64::from(b))?;
            }
        }
        Ok(())
    }

    fn push_byte(&mut self, v: u8) -> Result<(), CodecError> {
        match &mut self.state {
            SeqState::MaybeBytes {
                expected_len,
                bytes,
            } => {
                if let Some(expected) = *expected_len {
                    if bytes.len() >= expected {
                        return Err(CodecError::msg(
                            "sequence emitted more elements than declared",
                        ));
                    }
                    if bytes.is_empty() {
                        bytes.init_capacity_if_empty(expected.min(MAX_PREALLOC));
                    }
                }
                bytes.push(v)
            }
            SeqState::Streaming {
                expected_len,
                written,
            } => {
                if *written >= *expected_len {
                    return Err(CodecError::msg(
                        "sequence emitted more elements than declared",
                    ));
                }
                *written += 1;
                V3Serializer {
                    body: self.body,
                    blobs: self.blobs,
                    depth: self.depth,
                }
                .serialize_u8(v)
            }
            SeqState::Buffered { body, written } => {
                *written += 1;
                V3Serializer {
                    body,
                    blobs: self.blobs,
                    depth: self.depth,
                }
                .serialize_u8(v)
            }
        }
    }

    fn general_element_serializer(&mut self) -> Result<V3Serializer<'_>, CodecError> {
        if matches!(self.state, SeqState::MaybeBytes { .. }) {
            let secret = self.body.is_secret();
            let prev = std::mem::replace(
                &mut self.state,
                SeqState::Streaming {
                    expected_len: 0,
                    written: 0,
                },
            );
            let SeqState::MaybeBytes {
                expected_len,
                bytes,
            } = prev
            else {
                unreachable!("matched MaybeBytes above");
            };
            let flushed = bytes.len();
            match expected_len {
                Some(expected) => {
                    self.body.push(TAG_SEQ)?;
                    self.body.push_varint(expected as u64)?;
                    Self::write_buffered_u8s(self.body, bytes.as_slice())?;
                    self.state = SeqState::Streaming {
                        expected_len: expected,
                        written: flushed,
                    };
                }
                None => {
                    let mut sub_body = ByteBuf::new(secret);
                    Self::write_buffered_u8s(&mut sub_body, bytes.as_slice())?;
                    self.state = SeqState::Buffered {
                        body: sub_body,
                        written: flushed,
                    };
                }
            }
        }

        let target_body = match &mut self.state {
            SeqState::MaybeBytes { .. } => unreachable!("transitioned out of MaybeBytes"),
            SeqState::Streaming {
                expected_len,
                written,
            } => {
                if *written >= *expected_len {
                    return Err(CodecError::msg(
                        "sequence emitted more elements than declared",
                    ));
                }
                *written += 1;
                &mut *self.body
            }
            SeqState::Buffered { body, written } => {
                *written += 1;
                body
            }
        };

        Ok(V3Serializer {
            body: target_body,
            blobs: self.blobs,
            depth: self.depth,
        })
    }

    fn finish(self) -> Result<(), CodecError> {
        match self.state {
            SeqState::MaybeBytes {
                expected_len,
                bytes,
            } => {
                if let Some(expected) = expected_len
                    && bytes.len() != expected
                {
                    return Err(CodecError::msg(
                        "sequence element count differed from declared length",
                    ));
                }
                if bytes.is_empty() {
                    self.body.push(TAG_SEQ)?;
                    self.body.push(0)
                } else {
                    V3Serializer {
                        body: self.body,
                        blobs: self.blobs,
                        depth: self.depth,
                    }
                    .write_byte_slice(
                        bytes.as_slice(),
                        TAG_BYTE_SEQ,
                        TAG_BYTE_SEQ_REF,
                    )
                }
            }
            SeqState::Streaming {
                expected_len,
                written,
            } => {
                if written != expected_len {
                    return Err(CodecError::msg(
                        "sequence element count differed from declared length",
                    ));
                }
                Ok(())
            }
            SeqState::Buffered { body, written } => {
                self.body.push(TAG_SEQ)?;
                self.body.push_varint(written as u64)?;
                self.body.extend_from_slice(body.as_slice())
            }
        }
    }
}

/// Element serializer for `SeqSerializer`: captures `u8` elements directly into
/// the byte buffer while in `MaybeBytes`, and transitions once into general
/// sequence encoding on the first non-`u8` element without re-serializing it.
struct SeqElementSerializer<'elem, 'ser> {
    seq: &'elem mut SeqSerializer<'ser>,
}

macro_rules! forward_seq_element {
    ($(fn $name:ident(self $(, $arg:ident : $ty:ty)*) -> Result<$ret:ty, CodecError>;)+) => {
        $(
            fn $name(self $(, $arg: $ty)*) -> Result<$ret, CodecError> {
                self.seq.general_element_serializer()?.$name($($arg),*)
            }
        )+
    };
}

impl<'elem, 'ser> Serializer for SeqElementSerializer<'elem, 'ser> {
    type Ok = ();
    type Error = CodecError;

    type SerializeSeq = SeqSerializer<'elem>;
    type SerializeTuple = SeqSerializer<'elem>;
    type SerializeTupleStruct = FixedCompoundSerializer<'elem>;
    type SerializeTupleVariant = FixedCompoundSerializer<'elem>;
    type SerializeMap = MapSerializer<'elem>;
    type SerializeStruct = FixedCompoundSerializer<'elem>;
    type SerializeStructVariant = FixedCompoundSerializer<'elem>;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn serialize_u8(self, v: u8) -> Result<(), CodecError> {
        self.seq.push_byte(v)
    }

    forward_seq_element! {
        fn serialize_bool(self, v: bool) -> Result<(), CodecError>;
        fn serialize_i8(self, v: i8) -> Result<(), CodecError>;
        fn serialize_i16(self, v: i16) -> Result<(), CodecError>;
        fn serialize_i32(self, v: i32) -> Result<(), CodecError>;
        fn serialize_i64(self, v: i64) -> Result<(), CodecError>;
        fn serialize_i128(self, v: i128) -> Result<(), CodecError>;
        fn serialize_u16(self, v: u16) -> Result<(), CodecError>;
        fn serialize_u32(self, v: u32) -> Result<(), CodecError>;
        fn serialize_u64(self, v: u64) -> Result<(), CodecError>;
        fn serialize_u128(self, v: u128) -> Result<(), CodecError>;
        fn serialize_f32(self, v: f32) -> Result<(), CodecError>;
        fn serialize_f64(self, v: f64) -> Result<(), CodecError>;
        fn serialize_char(self, v: char) -> Result<(), CodecError>;
        fn serialize_str(self, v: &str) -> Result<(), CodecError>;
        fn serialize_bytes(self, v: &[u8]) -> Result<(), CodecError>;
        fn serialize_none(self) -> Result<(), CodecError>;
        fn serialize_unit(self) -> Result<(), CodecError>;
        fn serialize_unit_struct(self, name: &'static str) -> Result<(), CodecError>;
        fn serialize_unit_variant(self, name: &'static str, variant_index: u32, variant: &'static str) -> Result<(), CodecError>;
        fn serialize_seq(self, len: Option<usize>) -> Result<Self::SerializeSeq, CodecError>;
        fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, CodecError>;
        fn serialize_tuple_struct(self, name: &'static str, len: usize) -> Result<Self::SerializeTupleStruct, CodecError>;
        fn serialize_tuple_variant(self, name: &'static str, variant_index: u32, variant: &'static str, len: usize) -> Result<Self::SerializeTupleVariant, CodecError>;
        fn serialize_map(self, len: Option<usize>) -> Result<Self::SerializeMap, CodecError>;
        fn serialize_struct(self, name: &'static str, len: usize) -> Result<Self::SerializeStruct, CodecError>;
        fn serialize_struct_variant(self, name: &'static str, variant_index: u32, variant: &'static str, len: usize) -> Result<Self::SerializeStructVariant, CodecError>;
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), CodecError> {
        self.seq.general_element_serializer()?.serialize_some(value)
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        value: &T,
    ) -> Result<(), CodecError> {
        self.seq
            .general_element_serializer()?
            .serialize_newtype_struct(name, value)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        name: &'static str,
        variant_index: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), CodecError> {
        self.seq
            .general_element_serializer()?
            .serialize_newtype_variant(name, variant_index, variant, value)
    }
}

impl<'a> SerializeSeq for SeqSerializer<'a> {
    type Ok = ();
    type Error = CodecError;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), CodecError> {
        match &mut self.state {
            SeqState::MaybeBytes { .. } => value.serialize(SeqElementSerializer { seq: self }),
            SeqState::Streaming {
                expected_len,
                written,
            } => {
                if *written >= *expected_len {
                    return Err(CodecError::msg(
                        "sequence emitted more elements than declared",
                    ));
                }
                *written += 1;
                value.serialize(V3Serializer {
                    body: self.body,
                    blobs: self.blobs,
                    depth: self.depth,
                })
            }
            SeqState::Buffered { body, written } => {
                *written += 1;
                value.serialize(V3Serializer {
                    body,
                    blobs: self.blobs,
                    depth: self.depth,
                })
            }
        }
    }

    fn end(self) -> Result<(), CodecError> {
        self.finish()
    }
}

impl<'a> SerializeTuple for SeqSerializer<'a> {
    type Ok = ();
    type Error = CodecError;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), CodecError> {
        SerializeSeq::serialize_element(self, value)
    }

    fn end(self) -> Result<(), CodecError> {
        self.finish()
    }
}

struct FixedCompoundSerializer<'a> {
    body: &'a mut ByteBuf,
    blobs: &'a mut BlobTable,
    depth: usize,
    expected_len: usize,
    written: usize,
}

impl<'a> FixedCompoundSerializer<'a> {
    fn write_item<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), CodecError> {
        if self.written >= self.expected_len {
            return Err(CodecError::msg(
                "compound value emitted more fields than declared",
            ));
        }
        self.written += 1;
        value.serialize(V3Serializer {
            body: self.body,
            blobs: self.blobs,
            depth: self.depth,
        })
    }

    fn finish(self) -> Result<(), CodecError> {
        if self.written != self.expected_len {
            return Err(CodecError::msg(
                "compound value field count differed from declared length",
            ));
        }
        Ok(())
    }
}

impl<'a> SerializeTupleStruct for FixedCompoundSerializer<'a> {
    type Ok = ();
    type Error = CodecError;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), CodecError> {
        self.write_item(value)
    }

    fn end(self) -> Result<(), CodecError> {
        self.finish()
    }
}

impl<'a> SerializeTupleVariant for FixedCompoundSerializer<'a> {
    type Ok = ();
    type Error = CodecError;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), CodecError> {
        self.write_item(value)
    }

    fn end(self) -> Result<(), CodecError> {
        self.finish()
    }
}

impl<'a> SerializeStruct for FixedCompoundSerializer<'a> {
    type Ok = ();
    type Error = CodecError;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<(), CodecError> {
        self.write_item(value)
    }

    fn end(self) -> Result<(), CodecError> {
        self.finish()
    }
}

impl<'a> SerializeStructVariant for FixedCompoundSerializer<'a> {
    type Ok = ();
    type Error = CodecError;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        _key: &'static str,
        value: &T,
    ) -> Result<(), CodecError> {
        self.write_item(value)
    }

    fn end(self) -> Result<(), CodecError> {
        self.finish()
    }
}

enum MapState {
    Streaming {
        expected_len: usize,
        written_keys: usize,
        written_values: usize,
    },
    Buffered {
        body: ByteBuf,
        written_keys: usize,
        written_values: usize,
    },
}

struct MapSerializer<'a> {
    body: &'a mut ByteBuf,
    blobs: &'a mut BlobTable,
    depth: usize,
    state: MapState,
}

impl<'a> SerializeMap for MapSerializer<'a> {
    type Ok = ();
    type Error = CodecError;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), CodecError> {
        let target_body = match &mut self.state {
            MapState::Streaming {
                expected_len,
                written_keys,
                written_values,
            } => {
                if *written_keys != *written_values {
                    return Err(CodecError::msg("map serialized two keys without a value"));
                }
                if *written_keys >= *expected_len {
                    return Err(CodecError::msg("map emitted more entries than declared"));
                }
                *written_keys += 1;
                &mut *self.body
            }
            MapState::Buffered {
                body,
                written_keys,
                written_values,
            } => {
                if *written_keys != *written_values {
                    return Err(CodecError::msg("map serialized two keys without a value"));
                }
                *written_keys += 1;
                body
            }
        };
        key.serialize(V3Serializer {
            body: target_body,
            blobs: self.blobs,
            depth: self.depth,
        })
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), CodecError> {
        let target_body = match &mut self.state {
            MapState::Streaming {
                written_keys,
                written_values,
                ..
            } => {
                if *written_values + 1 != *written_keys {
                    return Err(CodecError::msg("map serialized a value without a key"));
                }
                *written_values += 1;
                &mut *self.body
            }
            MapState::Buffered {
                body,
                written_keys,
                written_values,
            } => {
                if *written_values + 1 != *written_keys {
                    return Err(CodecError::msg("map serialized a value without a key"));
                }
                *written_values += 1;
                body
            }
        };
        value.serialize(V3Serializer {
            body: target_body,
            blobs: self.blobs,
            depth: self.depth,
        })
    }

    fn end(self) -> Result<(), CodecError> {
        match self.state {
            MapState::Streaming {
                expected_len,
                written_keys,
                written_values,
            } => {
                if written_keys != written_values || written_keys != expected_len {
                    return Err(CodecError::msg(
                        "map entry count differed from declared length",
                    ));
                }
                Ok(())
            }
            MapState::Buffered {
                body,
                written_keys,
                written_values,
            } => {
                if written_keys != written_values {
                    return Err(CodecError::msg("map ended with an unpaired key"));
                }
                self.body.push(TAG_MAP)?;
                self.body.push_varint(written_keys as u64)?;
                self.body.extend_from_slice(body.as_slice())
            }
        }
    }
}

// ============================================================================
// Deserializer
// ============================================================================

pub(super) fn decode<T: DeserializeOwned>(body: &[u8]) -> Result<T, SqliteOpenMlsStorageError> {
    decode_inner(body).map_err(map_decode_error)
}

fn decode_inner<'de, T: serde::Deserialize<'de>>(body: &'de [u8]) -> Result<T, CodecError> {
    let mut input = body;
    let blob_count_u64 = read_varint(&mut input)?;
    let blob_count =
        usize::try_from(blob_count_u64).map_err(|_| CodecError::msg("v3 blob count overflow"))?;
    if blob_count > MAX_BLOB_COUNT || blob_count > input.len() {
        return Err(CodecError::msg("v3 blob count exceeds bounds"));
    }
    let mut blobs = Vec::with_capacity(blob_count.min(MAX_PREALLOC));
    for _ in 0..blob_count {
        let len = read_len(&mut input)?;
        let slice = read_bytes(&mut input, len)?;
        blobs.push(slice);
    }

    let mut de = V3Deserializer {
        input,
        blobs,
        depth: 0,
        materialized_blob_bytes: 0,
    };
    let value = T::deserialize(&mut de)?;
    if !de.input.is_empty() {
        return Err(CodecError::msg("trailing bytes after v3 value"));
    }
    Ok(value)
}

fn read_u8(input: &mut &[u8]) -> Result<u8, CodecError> {
    let (&first, rest) = input
        .split_first()
        .ok_or_else(|| CodecError::msg("unexpected end of v3 input"))?;
    *input = rest;
    Ok(first)
}

fn read_bytes<'de>(input: &mut &'de [u8], len: usize) -> Result<&'de [u8], CodecError> {
    let (head, tail) = input
        .split_at_checked(len)
        .ok_or_else(|| CodecError::msg("unexpected end of v3 input"))?;
    *input = tail;
    Ok(head)
}

fn read_exact_array<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], CodecError> {
    let (head, tail) = input
        .split_first_chunk::<N>()
        .ok_or_else(|| CodecError::msg("unexpected end of v3 input"))?;
    *input = tail;
    Ok(*head)
}

fn read_varint(input: &mut &[u8]) -> Result<u64, CodecError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        let byte = read_u8(input)?;
        if shift == 63 && byte > 1 {
            return Err(CodecError::msg("v3 varint overflow"));
        }
        if shift > 0 && byte == 0 {
            return Err(CodecError::msg("non-canonical v3 varint"));
        }
        result |= u64::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err(CodecError::msg("v3 varint too long"));
        }
    }
}

fn read_len(input: &mut &[u8]) -> Result<usize, CodecError> {
    let raw = read_varint(input)?;
    usize::try_from(raw).map_err(|_| CodecError::msg("v3 length exceeds platform usize"))
}

struct V3Deserializer<'de> {
    input: &'de [u8],
    blobs: Vec<&'de [u8]>,
    depth: usize,
    materialized_blob_bytes: usize,
}

impl<'de> V3Deserializer<'de> {
    fn read_tag(&mut self) -> Result<u8, CodecError> {
        read_u8(&mut self.input)
    }

    fn read_str_raw(&mut self) -> Result<&'de str, CodecError> {
        let len = read_len(&mut self.input)?;
        let bytes = read_bytes(&mut self.input, len)?;
        std::str::from_utf8(bytes).map_err(|_| CodecError::msg("invalid UTF-8 in v3 string"))
    }

    fn read_inline_bytes(&mut self) -> Result<&'de [u8], CodecError> {
        let len = read_len(&mut self.input)?;
        read_bytes(&mut self.input, len)
    }

    fn read_blob_ref(&mut self, charge_budget: bool) -> Result<&'de [u8], CodecError> {
        let idx = read_len(&mut self.input)?;
        let slice = *self
            .blobs
            .get(idx)
            .ok_or_else(|| CodecError::msg("v3 blob table index out of bounds"))?;
        if charge_budget {
            let next = self
                .materialized_blob_bytes
                .checked_add(slice.len())
                .ok_or_else(|| CodecError::msg("v3 materialized blob budget overflow"))?;
            if next > MAX_MATERIALIZED_BLOB_BYTES {
                return Err(CodecError::msg("v3 materialized blob budget exceeded"));
            }
            self.materialized_blob_bytes = next;
        }
        Ok(slice)
    }

    fn read_neg_i64(&mut self) -> Result<i64, CodecError> {
        let mag = read_varint(&mut self.input)?;
        if mag > i64::MAX as u64 {
            return Err(CodecError::msg("v3 negative integer out of i64 range"));
        }
        Ok(-1i64 - (mag as i64))
    }

    fn read_seq_len(&mut self) -> Result<usize, CodecError> {
        let len = read_len(&mut self.input)?;
        if len > self.input.len() {
            return Err(CodecError::msg(
                "v3 sequence length exceeds remaining input",
            ));
        }
        Ok(len)
    }

    fn read_map_len(&mut self) -> Result<usize, CodecError> {
        let len = read_len(&mut self.input)?;
        if len > self.input.len() / 2 {
            return Err(CodecError::msg("v3 map length exceeds remaining input"));
        }
        Ok(len)
    }

    fn with_depth<R>(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<R, CodecError>,
    ) -> Result<R, CodecError> {
        if self.depth >= MAX_DEPTH {
            return Err(CodecError::msg("v3 decode depth limit exceeded"));
        }
        self.depth += 1;
        let result = f(self);
        self.depth -= 1;
        result
    }

    fn visit_seq_exact<V: Visitor<'de>>(
        &mut self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        let mut remaining = len;
        let value = visitor.visit_seq(GeneralSeqAccess {
            de: self,
            remaining: &mut remaining,
        })?;
        if remaining != 0 {
            return Err(CodecError::msg("unconsumed elements in v3 sequence"));
        }
        Ok(value)
    }

    fn visit_map_exact<V: Visitor<'de>>(
        &mut self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        let mut remaining = len;
        let value = visitor.visit_map(GeneralMapAccess {
            de: self,
            remaining: &mut remaining,
        })?;
        if remaining != 0 {
            return Err(CodecError::msg("unconsumed entries in v3 map"));
        }
        Ok(value)
    }

    fn visit_bytes_seq_exact<V: Visitor<'de>>(
        bytes: &'de [u8],
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        let mut remaining = bytes;
        let value = visitor.visit_seq(BytesSeqAccess {
            bytes: &mut remaining,
        })?;
        if !remaining.is_empty() {
            return Err(CodecError::msg("unconsumed bytes in v3 byte sequence"));
        }
        Ok(value)
    }

    fn read_signed_i128(&mut self) -> Result<i128, CodecError> {
        let tag = self.read_tag()?;
        match tag {
            0..=MAX_FIXUINT => Ok(i128::from(tag)),
            TAG_UINT => Ok(i128::from(read_varint(&mut self.input)?)),
            TAG_NEG_INT => Ok(i128::from(self.read_neg_i64()?)),
            TAG_U128 => {
                let value = u128::from_be_bytes(read_exact_array(&mut self.input)?);
                i128::try_from(value).map_err(|_| CodecError::msg("v3 u128 exceeds i128 range"))
            }
            TAG_I128 => Ok(i128::from_be_bytes(read_exact_array(&mut self.input)?)),
            _ => Err(CodecError::msg(format!(
                "expected integer tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn read_unsigned_u128(&mut self) -> Result<u128, CodecError> {
        let tag = self.read_tag()?;
        match tag {
            0..=MAX_FIXUINT => Ok(u128::from(tag)),
            TAG_UINT => Ok(u128::from(read_varint(&mut self.input)?)),
            TAG_U128 => Ok(u128::from_be_bytes(read_exact_array(&mut self.input)?)),
            TAG_I128 => {
                let value = i128::from_be_bytes(read_exact_array(&mut self.input)?);
                u128::try_from(value)
                    .map_err(|_| CodecError::msg("v3 negative i128 cannot fit in unsigned int"))
            }
            _ => Err(CodecError::msg(format!(
                "expected unsigned integer tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn skip_value(&mut self) -> Result<(), CodecError> {
        let tag = self.read_tag()?;
        match tag {
            0..=MAX_FIXUINT | TAG_UNIT | TAG_FALSE | TAG_TRUE | TAG_NONE => Ok(()),
            TAG_UINT => {
                let _ = read_varint(&mut self.input)?;
                Ok(())
            }
            TAG_NEG_INT => {
                let _ = self.read_neg_i64()?;
                Ok(())
            }
            TAG_U128 | TAG_I128 => {
                let _ = read_exact_array::<16>(&mut self.input)?;
                Ok(())
            }
            TAG_F32 => {
                let _ = read_exact_array::<4>(&mut self.input)?;
                Ok(())
            }
            TAG_F64 => {
                let _ = read_exact_array::<8>(&mut self.input)?;
                Ok(())
            }
            TAG_CHAR => {
                let code = read_varint(&mut self.input)?;
                let code_u32 = u32::try_from(code)
                    .map_err(|_| CodecError::msg("v3 char code out of range"))?;
                char::from_u32(code_u32)
                    .ok_or_else(|| CodecError::msg("invalid Unicode scalar in v3 char"))?;
                Ok(())
            }
            TAG_STR | TAG_ENUM_UNIT => {
                let _ = self.read_str_raw()?;
                Ok(())
            }
            TAG_BYTES | TAG_BYTE_SEQ => {
                let _ = self.read_inline_bytes()?;
                Ok(())
            }
            TAG_BYTES_REF | TAG_BYTE_SEQ_REF => {
                let _ = self.read_blob_ref(false)?;
                Ok(())
            }
            TAG_SOME => self.with_depth(|de| de.skip_value()),
            TAG_SEQ => {
                let len = self.read_seq_len()?;
                self.with_depth(|de| {
                    for _ in 0..len {
                        de.skip_value()?;
                    }
                    Ok(())
                })
            }
            TAG_MAP => {
                let len = self.read_map_len()?;
                self.with_depth(|de| {
                    for _ in 0..len {
                        de.skip_value()?;
                        de.skip_value()?;
                    }
                    Ok(())
                })
            }
            TAG_ENUM_NEWTYPE => {
                let _ = self.read_str_raw()?;
                self.with_depth(|de| de.skip_value())
            }
            TAG_ENUM_TUPLE | TAG_ENUM_STRUCT => {
                let _ = self.read_str_raw()?;
                let len = self.read_seq_len()?;
                self.with_depth(|de| {
                    for _ in 0..len {
                        de.skip_value()?;
                    }
                    Ok(())
                })
            }
            _ => Err(CodecError::msg(format!("unknown v3 tag 0x{tag:02x}"))),
        }
    }
}

impl<'de> de::Deserializer<'de> for &mut V3Deserializer<'de> {
    type Error = CodecError;

    fn is_human_readable(&self) -> bool {
        false
    }

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        let tag = self.read_tag()?;
        match tag {
            0..=MAX_FIXUINT => visitor.visit_u64(u64::from(tag)),
            TAG_UNIT => visitor.visit_unit(),
            TAG_FALSE => visitor.visit_bool(false),
            TAG_TRUE => visitor.visit_bool(true),
            TAG_UINT => visitor.visit_u64(read_varint(&mut self.input)?),
            TAG_NEG_INT => visitor.visit_i64(self.read_neg_i64()?),
            TAG_U128 => visitor.visit_u128(u128::from_be_bytes(read_exact_array(&mut self.input)?)),
            TAG_I128 => visitor.visit_i128(i128::from_be_bytes(read_exact_array(&mut self.input)?)),
            TAG_F32 => visitor.visit_f32(f32::from_bits(u32::from_be_bytes(read_exact_array(
                &mut self.input,
            )?))),
            TAG_F64 => visitor.visit_f64(f64::from_bits(u64::from_be_bytes(read_exact_array(
                &mut self.input,
            )?))),
            TAG_CHAR => {
                let code = read_varint(&mut self.input)?;
                let code_u32 = u32::try_from(code)
                    .map_err(|_| CodecError::msg("v3 char code out of range"))?;
                let ch = char::from_u32(code_u32)
                    .ok_or_else(|| CodecError::msg("invalid Unicode scalar in v3 char"))?;
                visitor.visit_char(ch)
            }
            TAG_STR | TAG_ENUM_UNIT => visitor.visit_borrowed_str(self.read_str_raw()?),
            TAG_NONE => visitor.visit_none(),
            TAG_SOME => self.with_depth(|de| visitor.visit_some(de)),
            TAG_BYTES => visitor.visit_borrowed_bytes(self.read_inline_bytes()?),
            TAG_BYTES_REF => visitor.visit_borrowed_bytes(self.read_blob_ref(true)?),
            TAG_BYTE_SEQ => {
                V3Deserializer::visit_bytes_seq_exact(self.read_inline_bytes()?, visitor)
            }
            TAG_BYTE_SEQ_REF => {
                V3Deserializer::visit_bytes_seq_exact(self.read_blob_ref(true)?, visitor)
            }
            TAG_SEQ => {
                let remaining = self.read_seq_len()?;
                self.with_depth(|de| de.visit_seq_exact(remaining, visitor))
            }
            TAG_MAP => {
                let remaining = self.read_map_len()?;
                self.with_depth(|de| de.visit_map_exact(remaining, visitor))
            }
            TAG_ENUM_NEWTYPE => {
                let variant = self.read_str_raw()?;
                self.with_depth(|de| {
                    visitor.visit_map(SingleVariantMapAccess {
                        de,
                        variant: Some(variant),
                        payload: VariantPayload::Single,
                    })
                })
            }
            TAG_ENUM_TUPLE | TAG_ENUM_STRUCT => {
                let variant = self.read_str_raw()?;
                let len = self.read_seq_len()?;
                self.with_depth(|de| {
                    visitor.visit_map(SingleVariantMapAccess {
                        de,
                        variant: Some(variant),
                        payload: VariantPayload::Seq(len),
                    })
                })
            }
            _ => Err(CodecError::msg(format!("unknown v3 tag 0x{tag:02x}"))),
        }
    }

    fn deserialize_bool<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_FALSE => visitor.visit_bool(false),
            TAG_TRUE => visitor.visit_bool(true),
            tag => Err(CodecError::msg(format!(
                "expected bool tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        let value = i8::try_from(self.read_signed_i128()?)
            .map_err(|_| CodecError::msg("v3 integer out of i8 range"))?;
        visitor.visit_i8(value)
    }

    fn deserialize_i16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        let value = i16::try_from(self.read_signed_i128()?)
            .map_err(|_| CodecError::msg("v3 integer out of i16 range"))?;
        visitor.visit_i16(value)
    }

    fn deserialize_i32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        let value = i32::try_from(self.read_signed_i128()?)
            .map_err(|_| CodecError::msg("v3 integer out of i32 range"))?;
        visitor.visit_i32(value)
    }

    fn deserialize_i64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        let value = i64::try_from(self.read_signed_i128()?)
            .map_err(|_| CodecError::msg("v3 integer out of i64 range"))?;
        visitor.visit_i64(value)
    }

    fn deserialize_i128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        visitor.visit_i128(self.read_signed_i128()?)
    }

    fn deserialize_u8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        let value = u8::try_from(self.read_unsigned_u128()?)
            .map_err(|_| CodecError::msg("v3 integer out of u8 range"))?;
        visitor.visit_u8(value)
    }

    fn deserialize_u16<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        let value = u16::try_from(self.read_unsigned_u128()?)
            .map_err(|_| CodecError::msg("v3 integer out of u16 range"))?;
        visitor.visit_u16(value)
    }

    fn deserialize_u32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        let value = u32::try_from(self.read_unsigned_u128()?)
            .map_err(|_| CodecError::msg("v3 integer out of u32 range"))?;
        visitor.visit_u32(value)
    }

    fn deserialize_u64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        let value = u64::try_from(self.read_unsigned_u128()?)
            .map_err(|_| CodecError::msg("v3 integer out of u64 range"))?;
        visitor.visit_u64(value)
    }

    fn deserialize_u128<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        visitor.visit_u128(self.read_unsigned_u128()?)
    }

    fn deserialize_f32<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_F32 => visitor.visit_f32(f32::from_bits(u32::from_be_bytes(read_exact_array(
                &mut self.input,
            )?))),
            tag => Err(CodecError::msg(format!(
                "expected f32 tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_f64<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_F64 => visitor.visit_f64(f64::from_bits(u64::from_be_bytes(read_exact_array(
                &mut self.input,
            )?))),
            TAG_F32 => visitor.visit_f64(f64::from(f32::from_bits(u32::from_be_bytes(
                read_exact_array(&mut self.input)?,
            )))),
            tag => Err(CodecError::msg(format!(
                "expected f64 tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_char<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_CHAR => {
                let code = read_varint(&mut self.input)?;
                let code_u32 = u32::try_from(code)
                    .map_err(|_| CodecError::msg("v3 char code out of range"))?;
                let ch = char::from_u32(code_u32)
                    .ok_or_else(|| CodecError::msg("invalid Unicode scalar in v3 char"))?;
                visitor.visit_char(ch)
            }
            TAG_STR => {
                let s = self.read_str_raw()?;
                let mut chars = s.chars();
                match (chars.next(), chars.next()) {
                    (Some(ch), None) => visitor.visit_char(ch),
                    _ => Err(CodecError::msg("expected single-character string")),
                }
            }
            tag => Err(CodecError::msg(format!(
                "expected char tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_str<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_STR | TAG_ENUM_UNIT => visitor.visit_borrowed_str(self.read_str_raw()?),
            tag => Err(CodecError::msg(format!(
                "expected string tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_string<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_BYTES | TAG_BYTE_SEQ => visitor.visit_borrowed_bytes(self.read_inline_bytes()?),
            TAG_BYTES_REF | TAG_BYTE_SEQ_REF => {
                visitor.visit_borrowed_bytes(self.read_blob_ref(true)?)
            }
            TAG_SEQ => {
                let remaining = self.read_seq_len()?;
                self.with_depth(|de| de.visit_seq_exact(remaining, visitor))
            }
            tag => Err(CodecError::msg(format!(
                "expected bytes tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_byte_buf<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_NONE => visitor.visit_none(),
            TAG_SOME => self.with_depth(|de| visitor.visit_some(de)),
            tag => Err(CodecError::msg(format!(
                "expected option tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_unit<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_UNIT => visitor.visit_unit(),
            tag => Err(CodecError::msg(format!(
                "expected unit tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        self.deserialize_unit(visitor)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_BYTE_SEQ | TAG_BYTES => {
                V3Deserializer::visit_bytes_seq_exact(self.read_inline_bytes()?, visitor)
            }
            TAG_BYTE_SEQ_REF | TAG_BYTES_REF => {
                V3Deserializer::visit_bytes_seq_exact(self.read_blob_ref(true)?, visitor)
            }
            TAG_SEQ => {
                let remaining = self.read_seq_len()?;
                self.with_depth(|de| de.visit_seq_exact(remaining, visitor))
            }
            tag => Err(CodecError::msg(format!(
                "expected sequence tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_BYTE_SEQ | TAG_BYTES => {
                let bytes = self.read_inline_bytes()?;
                if bytes.len() != len {
                    return Err(CodecError::msg(
                        "v3 byte sequence length mismatch for tuple",
                    ));
                }
                V3Deserializer::visit_bytes_seq_exact(bytes, visitor)
            }
            TAG_BYTE_SEQ_REF | TAG_BYTES_REF => {
                let bytes = self.read_blob_ref(true)?;
                if bytes.len() != len {
                    return Err(CodecError::msg(
                        "v3 byte sequence length mismatch for tuple",
                    ));
                }
                V3Deserializer::visit_bytes_seq_exact(bytes, visitor)
            }
            TAG_SEQ => {
                let remaining = self.read_seq_len()?;
                if remaining != len {
                    return Err(CodecError::msg("v3 sequence length mismatch for tuple"));
                }
                self.with_depth(|de| de.visit_seq_exact(remaining, visitor))
            }
            tag => Err(CodecError::msg(format!(
                "expected tuple tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        self.deserialize_tuple(len, visitor)
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_MAP => {
                let remaining = self.read_map_len()?;
                self.with_depth(|de| de.visit_map_exact(remaining, visitor))
            }
            tag => Err(CodecError::msg(format!(
                "expected map tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_SEQ => {
                let remaining = self.read_seq_len()?;
                self.with_depth(|de| de.visit_seq_exact(remaining, visitor))
            }
            TAG_MAP => {
                let remaining = self.read_map_len()?;
                self.with_depth(|de| de.visit_map_exact(remaining, visitor))
            }
            tag => Err(CodecError::msg(format!(
                "expected struct tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        _variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        let tag = self.read_tag()?;
        match tag {
            TAG_ENUM_UNIT | TAG_STR => {
                let variant = self.read_str_raw()?;
                self.with_depth(|de| {
                    visitor.visit_enum(V3EnumAccess {
                        de,
                        variant,
                        kind: EnumKind::Unit,
                    })
                })
            }
            TAG_ENUM_NEWTYPE => {
                let variant = self.read_str_raw()?;
                self.with_depth(|de| {
                    visitor.visit_enum(V3EnumAccess {
                        de,
                        variant,
                        kind: EnumKind::Newtype,
                    })
                })
            }
            TAG_ENUM_TUPLE => {
                let variant = self.read_str_raw()?;
                let len = self.read_seq_len()?;
                self.with_depth(|de| {
                    visitor.visit_enum(V3EnumAccess {
                        de,
                        variant,
                        kind: EnumKind::Tuple(len),
                    })
                })
            }
            TAG_ENUM_STRUCT => {
                let variant = self.read_str_raw()?;
                let len = self.read_seq_len()?;
                self.with_depth(|de| {
                    visitor.visit_enum(V3EnumAccess {
                        de,
                        variant,
                        kind: EnumKind::Struct(len),
                    })
                })
            }
            TAG_MAP => {
                let len = self.read_map_len()?;
                if len != 1 {
                    return Err(CodecError::msg("expected single-entry map for enum"));
                }
                let variant = match self.read_tag()? {
                    TAG_STR => self.read_str_raw()?,
                    other => {
                        return Err(CodecError::msg(format!(
                            "expected enum variant name string, found 0x{other:02x}"
                        )));
                    }
                };
                self.with_depth(|de| {
                    visitor.visit_enum(V3EnumAccess {
                        de,
                        variant,
                        kind: EnumKind::MapValue,
                    })
                })
            }
            _ => Err(CodecError::msg(format!(
                "expected enum tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_identifier<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        match self.read_tag()? {
            TAG_STR => visitor.visit_borrowed_str(self.read_str_raw()?),
            tag @ 0..=MAX_FIXUINT => visitor.visit_u64(u64::from(tag)),
            TAG_UINT => visitor.visit_u64(read_varint(&mut self.input)?),
            tag => Err(CodecError::msg(format!(
                "expected identifier tag, found 0x{tag:02x}"
            ))),
        }
    }

    fn deserialize_ignored_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        self.skip_value()?;
        visitor.visit_unit()
    }
}

struct BytesSeqAccess<'a, 'de> {
    bytes: &'a mut &'de [u8],
}

impl<'de> SeqAccess<'de> for BytesSeqAccess<'_, 'de> {
    type Error = CodecError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, CodecError> {
        let Some((&first, rest)) = self.bytes.split_first() else {
            return Ok(None);
        };
        *self.bytes = rest;
        seed.deserialize(U8Deserializer(first)).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        // Already bounded by the input slice length (and materialized budget).
        Some(self.bytes.len())
    }
}

struct U8Deserializer(u8);

impl<'de> de::Deserializer<'de> for U8Deserializer {
    type Error = CodecError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        visitor.visit_u8(self.0)
    }

    fn deserialize_i8<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        let value =
            i8::try_from(self.0).map_err(|_| CodecError::msg("v3 byte value out of i8 range"))?;
        visitor.visit_i8(value)
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _name: &'static str,
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        visitor.visit_newtype_struct(self)
    }

    serde::forward_to_deserialize_any! {
        bool i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct seq tuple tuple_struct map
        struct enum identifier ignored_any
    }
}

struct GeneralSeqAccess<'a, 'de> {
    de: &'a mut V3Deserializer<'de>,
    remaining: &'a mut usize,
}

impl<'de> SeqAccess<'de> for GeneralSeqAccess<'_, 'de> {
    type Error = CodecError;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, CodecError> {
        if *self.remaining == 0 {
            return Ok(None);
        }
        *self.remaining -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }

    fn size_hint(&self) -> Option<usize> {
        Some((*self.remaining).min(MAX_PREALLOC))
    }
}

struct GeneralMapAccess<'a, 'de> {
    de: &'a mut V3Deserializer<'de>,
    remaining: &'a mut usize,
}

impl<'de> MapAccess<'de> for GeneralMapAccess<'_, 'de> {
    type Error = CodecError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, CodecError> {
        if *self.remaining == 0 {
            return Ok(None);
        }
        *self.remaining -= 1;
        seed.deserialize(&mut *self.de).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, CodecError> {
        seed.deserialize(&mut *self.de)
    }

    fn size_hint(&self) -> Option<usize> {
        Some((*self.remaining).min(MAX_PREALLOC))
    }
}

enum EnumKind {
    Unit,
    Newtype,
    Tuple(usize),
    Struct(usize),
    MapValue,
}

struct V3EnumAccess<'a, 'de> {
    de: &'a mut V3Deserializer<'de>,
    variant: &'de str,
    kind: EnumKind,
}

impl<'de, 'a> EnumAccess<'de> for V3EnumAccess<'a, 'de> {
    type Error = CodecError;
    type Variant = V3VariantAccess<'a, 'de>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Self::Variant), CodecError> {
        let value = seed.deserialize(VariantNameDeserializer(self.variant))?;
        Ok((
            value,
            V3VariantAccess {
                de: self.de,
                kind: self.kind,
            },
        ))
    }
}

struct V3VariantAccess<'a, 'de> {
    de: &'a mut V3Deserializer<'de>,
    kind: EnumKind,
}

impl<'de> VariantAccess<'de> for V3VariantAccess<'_, 'de> {
    type Error = CodecError;

    fn unit_variant(self) -> Result<(), CodecError> {
        match self.kind {
            EnumKind::Unit => Ok(()),
            _ => Err(CodecError::msg("expected unit enum variant")),
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(
        self,
        seed: T,
    ) -> Result<T::Value, CodecError> {
        match self.kind {
            EnumKind::Newtype | EnumKind::MapValue => seed.deserialize(self.de),
            _ => Err(CodecError::msg("expected newtype enum variant")),
        }
    }

    fn tuple_variant<V: Visitor<'de>>(
        self,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        match self.kind {
            EnumKind::Tuple(actual) => {
                if actual != len {
                    return Err(CodecError::msg("tuple variant length mismatch"));
                }
                self.de.visit_seq_exact(actual, visitor)
            }
            EnumKind::MapValue => de::Deserializer::deserialize_tuple(self.de, len, visitor),
            _ => Err(CodecError::msg("expected tuple enum variant")),
        }
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, CodecError> {
        match self.kind {
            EnumKind::Struct(actual) => self.de.visit_seq_exact(actual, visitor),
            EnumKind::MapValue => {
                de::Deserializer::deserialize_struct(self.de, "", fields, visitor)
            }
            _ => Err(CodecError::msg("expected struct enum variant")),
        }
    }
}

struct VariantNameDeserializer<'de>(&'de str);

impl<'de> de::Deserializer<'de> for VariantNameDeserializer<'de> {
    type Error = CodecError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        visitor.visit_borrowed_str(self.0)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

enum VariantPayload {
    Single,
    Seq(usize),
}

struct SingleVariantMapAccess<'a, 'de> {
    de: &'a mut V3Deserializer<'de>,
    variant: Option<&'de str>,
    payload: VariantPayload,
}

impl<'de> MapAccess<'de> for SingleVariantMapAccess<'_, 'de> {
    type Error = CodecError;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, CodecError> {
        let Some(variant) = self.variant.take() else {
            return Ok(None);
        };
        seed.deserialize(VariantNameDeserializer(variant)).map(Some)
    }

    fn next_value_seed<V: DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, CodecError> {
        match self.payload {
            VariantPayload::Single => seed.deserialize(&mut *self.de),
            VariantPayload::Seq(remaining) => seed.deserialize(SeqOnlyDeserializer {
                de: &mut *self.de,
                remaining,
            }),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(usize::from(self.variant.is_some()))
    }
}

struct SeqOnlyDeserializer<'a, 'de> {
    de: &'a mut V3Deserializer<'de>,
    remaining: usize,
}

impl<'de> de::Deserializer<'de> for SeqOnlyDeserializer<'_, 'de> {
    type Error = CodecError;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, CodecError> {
        self.de.visit_seq_exact(self.remaining, visitor)
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;

    fn roundtrip<T>(value: &T) -> (Vec<u8>, T)
    where
        T: Serialize + DeserializeOwned,
    {
        let encoded = encode_public(value).expect("v3 encode_public");
        assert!(encoded.starts_with(&VALUE_ENCODING_V3_PREFIX));
        let secret = encode_secret(value).expect("v3 encode_secret");
        assert_eq!(
            secret.as_slice(),
            encoded.as_slice(),
            "public and secret encoders must emit identical bytes"
        );
        assert_eq!(
            secret.len(),
            secret.capacity(),
            "secret output buffer must be exact-capacity without spare growth"
        );
        let decoded: T =
            decode(encoded.strip_prefix(&VALUE_ENCODING_V3_PREFIX).unwrap()).expect("v3 decode");
        (encoded, decoded)
    }

    #[test]
    fn roundtrips_full_serde_data_model_and_edge_cases() {
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct UnitStruct;

        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct Newtype(u64);

        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct TupleStruct(u8, String, Vec<u8>);

        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        enum AllVariants {
            Unit,
            Newtype(Vec<u8>),
            Tuple(u16, Vec<u8>),
            Struct { id: u32, payload: Vec<u8> },
        }

        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(untagged)]
        enum Untagged {
            Int(u64),
            BytesSeq(Vec<u8>),
            Tagged(AllVariants),
        }

        #[derive(Debug, PartialEq, Serialize, Deserialize)]
        struct KitchenSink {
            unit: (),
            unit_struct: UnitStruct,
            newtype: Newtype,
            tuple_struct: TupleStruct,
            b_false: bool,
            b_true: bool,
            i8_vals: [i8; 4],
            i16_vals: [i16; 3],
            i32_vals: [i32; 3],
            i64_vals: [i64; 5],
            i128_vals: [i128; 3],
            u8_vals: Vec<u8>,
            u16_vals: Vec<u16>,
            u32_vals: Vec<u32>,
            u64_vals: Vec<u64>,
            u128_vals: [u128; 3],
            f32_val: f32,
            f64_val: f64,
            chars: [char; 3],
            empty_str: String,
            utf8_str: String,
            empty_bytes: Vec<u8>,
            empty_u32_vec: Vec<u32>,
            fixed_bytes: [u8; 32],
            mixed_tuple: (u8, u16, String, u8),
            byte_pair: (u8, u8),
            opt_none: Option<u32>,
            opt_some: Option<u32>,
            nested_none: Option<Option<u8>>,
            nested_some_none: Option<Option<u8>>,
            nested_some_some: Option<Option<u8>>,
            opt_unit_none: Option<()>,
            opt_unit_some: Option<()>,
            map: BTreeMap<String, Vec<u8>>,
            variants: Vec<AllVariants>,
            untagged: Vec<Untagged>,
        }

        let repeated_key = vec![0xA5u8; 64];
        let mut map = BTreeMap::new();
        map.insert("a".to_owned(), repeated_key.clone());
        map.insert("b".to_owned(), vec![1, 2, 3]);

        let sink = KitchenSink {
            unit: (),
            unit_struct: UnitStruct,
            newtype: Newtype(u64::MAX),
            tuple_struct: TupleStruct(255, "tuple".to_owned(), repeated_key.clone()),
            b_false: false,
            b_true: true,
            i8_vals: [i8::MIN, -1, 0, i8::MAX],
            i16_vals: [i16::MIN, 0, i16::MAX],
            i32_vals: [i32::MIN, -128, i32::MAX],
            i64_vals: [i64::MIN, -1, 0, 127, i64::MAX],
            i128_vals: [i128::MIN, 0, i128::MAX],
            u8_vals: (0..=255).collect(),
            u16_vals: vec![0, 1, 127, 128, 255, 256, u16::MAX],
            u32_vals: vec![0, 127, 128, u32::MAX],
            u64_vals: vec![0, 127, 128, u64::MAX],
            u128_vals: [0, 128, u128::MAX],
            f32_val: -123.5,
            f64_val: std::f64::consts::PI,
            chars: ['a', '\u{03BB}', '\u{10FFFF}'],
            empty_str: String::new(),
            utf8_str: "marmot-pq-🦀".to_owned(),
            empty_bytes: Vec::new(),
            empty_u32_vec: Vec::new(),
            fixed_bytes: [0x5A; 32],
            mixed_tuple: (200, 300, "mix".to_owned(), 7),
            byte_pair: (0, 255),
            opt_none: None,
            opt_some: Some(42),
            nested_none: None,
            nested_some_none: Some(None),
            nested_some_some: Some(Some(9)),
            opt_unit_none: None,
            opt_unit_some: Some(()),
            map,
            variants: vec![
                AllVariants::Unit,
                AllVariants::Newtype(repeated_key.clone()),
                AllVariants::Tuple(1024, vec![0x11; 40]),
                AllVariants::Struct {
                    id: 7,
                    payload: repeated_key.clone(),
                },
            ],
            untagged: vec![
                Untagged::Int(99),
                Untagged::BytesSeq(vec![10, 20, 250]),
                Untagged::Tagged(AllVariants::Unit),
                Untagged::Tagged(AllVariants::Newtype(vec![1, 2, 3])),
            ],
        };

        let (encoded, decoded) = roundtrip(&sink);
        assert_eq!(decoded, sink);
        // Encoding is strictly deterministic across calls.
        assert_eq!(encode_public(&sink).unwrap(), encoded);
    }

    #[test]
    fn supports_serialize_bytes_unknown_length_collections_defaults_and_ignored_any() {
        // Unknown-length seq and map (serialize_seq(None) / serialize_map(None)).
        struct UnknownLen {
            bytes: Vec<u8>,
            mixed: Vec<u16>,
            pairs: Vec<(String, Vec<u8>)>,
        }
        impl Serialize for UnknownLen {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut root = serializer.serialize_struct("UnknownLen", 3)?;
                struct UnknownByteSeq<'a>(&'a [u8]);
                impl Serialize for UnknownByteSeq<'_> {
                    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                        let mut seq = serializer.serialize_seq(None)?;
                        for b in self.0 {
                            seq.serialize_element(b)?;
                        }
                        seq.end()
                    }
                }
                struct UnknownU16Seq<'a>(&'a [u16]);
                impl Serialize for UnknownU16Seq<'_> {
                    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                        let mut seq = serializer.serialize_seq(None)?;
                        for v in self.0 {
                            seq.serialize_element(v)?;
                        }
                        seq.end()
                    }
                }
                struct UnknownMap<'a>(&'a [(String, Vec<u8>)]);
                impl Serialize for UnknownMap<'_> {
                    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                        let mut map = serializer.serialize_map(None)?;
                        for (k, v) in self.0 {
                            map.serialize_entry(k, v)?;
                        }
                        map.end()
                    }
                }
                root.serialize_field("bytes", &UnknownByteSeq(&self.bytes))?;
                root.serialize_field("mixed", &UnknownU16Seq(&self.mixed))?;
                root.serialize_field("pairs", &UnknownMap(&self.pairs))?;
                root.end()
            }
        }
        #[derive(Debug, PartialEq, Eq, Deserialize)]
        struct UnknownLenOwned {
            bytes: Vec<u8>,
            mixed: Vec<u16>,
            pairs: BTreeMap<String, Vec<u8>>,
        }

        let input = UnknownLen {
            bytes: vec![0xCC; 48],
            mixed: vec![1, 300, 65535],
            pairs: vec![
                ("k1".to_owned(), vec![0xCC; 48]),
                ("k2".to_owned(), vec![1, 2]),
            ],
        };
        let encoded = encode_public(&input).unwrap();
        let body = encoded.strip_prefix(&VALUE_ENCODING_V3_PREFIX).unwrap();
        let decoded: UnknownLenOwned = decode(body).unwrap();
        assert_eq!(decoded.bytes, input.bytes);
        assert_eq!(decoded.mixed, input.mixed);
        assert_eq!(decoded.pairs["k1"], vec![0xCC; 48]);
        assert_eq!(decoded.pairs["k2"], vec![1, 2]);
        // IgnoredAny skips the entire value cleanly.
        let _: de::IgnoredAny = decode(body).unwrap();

        // Trailing #[serde(default)] field added to a struct after serialization.
        #[derive(Serialize)]
        struct OldStruct {
            a: u32,
        }
        #[derive(Debug, PartialEq, Eq, Deserialize)]
        struct NewStruct {
            a: u32,
            #[serde(default)]
            added: Option<u64>,
        }
        let old_bytes = encode_public(&OldStruct { a: 11 }).unwrap();
        let upgraded: NewStruct =
            decode(old_bytes.strip_prefix(&VALUE_ENCODING_V3_PREFIX).unwrap()).unwrap();
        assert_eq!(upgraded, NewStruct { a: 11, added: None });

        // Explicit serialize_bytes (as used by OpenMLS PprfNode and StoredWelcomeWrapKeyV1).
        struct ExplicitBytes(Vec<u8>);
        impl Serialize for ExplicitBytes {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_bytes(&self.0)
            }
        }
        struct ExplicitBytesVisitor;
        impl<'de> Visitor<'de> for ExplicitBytesVisitor {
            type Value = Vec<u8>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }
        }
        struct ExplicitBytesOut(Vec<u8>);
        impl<'de> serde::Deserialize<'de> for ExplicitBytesOut {
            fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                deserializer
                    .deserialize_any(ExplicitBytesVisitor)
                    .map(ExplicitBytesOut)
            }
        }
        for len in [0usize, 15, 64] {
            let raw: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
            let enc = encode_public(&ExplicitBytes(raw.clone())).unwrap();
            let out: ExplicitBytesOut =
                decode(enc.strip_prefix(&VALUE_ENCODING_V3_PREFIX).unwrap()).unwrap();
            assert_eq!(out.0, raw);
            // Also decodes when a caller asks for Vec<u8> (deserialize_seq).
            let as_seq: Vec<u8> =
                decode(enc.strip_prefix(&VALUE_ENCODING_V3_PREFIX).unwrap()).unwrap();
            assert_eq!(as_seq, raw);
        }
    }

    #[test]
    fn rejects_malformed_truncated_out_of_bounds_and_amplification_inputs() {
        let assert_decode_err = |body: &[u8], expected_substring: &str| {
            let err = decode::<de::IgnoredAny>(body)
                .err()
                .unwrap_or_else(|| panic!("expected decode error for {body:02x?}"));
            assert!(
                matches!(err, SqliteOpenMlsStorageError::Decode(_)),
                "expected Decode variant, got {err:?}"
            );
            assert!(
                err.to_string().contains(expected_substring),
                "expected {expected_substring:?} in {err}"
            );
        };

        // Empty body.
        assert_decode_err(&[], "unexpected end of v3 input");
        // Unassigned tag.
        assert_decode_err(&[0x00, 0xFF], "unknown v3 tag");
        // Trailing byte after valid value (blob_count=0, fixuint 7, extra 0x01).
        assert_decode_err(&[0x00, 0x07, 0x01], "trailing bytes");
        // Non-canonical overlong varint for blob_count (0x80 0x00 encodes 0 overlong).
        assert_decode_err(&[0x80, 0x00, 0x07], "non-canonical v3 varint");
        // Overflowing 10-byte varint (10th byte = 0x02 > 1).
        assert_decode_err(
            &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
            "v3 varint overflow",
        );
        // Huge blob_count exceeding remaining input.
        assert_decode_err(&[0xFF, 0xFF, 0x03], "v3 blob count exceeds bounds");
        // Truncated blob entry in table.
        assert_decode_err(&[0x01, 0x10, 0xAA, 0xBB], "unexpected end of v3 input");
        // Out-of-bounds blob table index (0 blobs, ref index 0).
        assert_decode_err(&[0x00, TAG_BYTE_SEQ_REF, 0x00], "index out of bounds");
        // Invalid UTF-8 string.
        assert_decode_err(&[0x00, TAG_STR, 0x02, 0xFF, 0xFE], "invalid UTF-8");
        // Invalid Unicode scalar for char (UTF-16 surrogate 0xD800 = 55296).
        let mut bad_char = vec![0x00, TAG_CHAR];
        let mut v = [0u8; 10];
        let n = encode_varint(0xD800, &mut v);
        bad_char.extend_from_slice(&v[..n]);
        assert_decode_err(&bad_char, "invalid Unicode scalar");
        // Sequence claiming more items than remaining bytes.
        assert_decode_err(
            &[0x00, TAG_SEQ, 0x40, 0x01],
            "sequence length exceeds remaining input",
        );
        // Map claiming more pairs than remaining_bytes / 2.
        assert_decode_err(
            &[0x00, TAG_MAP, 0x02, 0x01, 0x02, 0x03],
            "map length exceeds remaining input",
        );

        // Tuple length mismatch: 33-byte byte_seq must NOT silently truncate to [u8; 32].
        let too_long = encode_public(&vec![0x11u8; 33]).unwrap();
        let err = decode::<[u8; 32]>(too_long.strip_prefix(&VALUE_ENCODING_V3_PREFIX).unwrap())
            .unwrap_err();
        assert!(
            err.to_string().contains("length mismatch for tuple"),
            "{err}"
        );

        // Depth limit exceeded on decode: 129 nested TAG_SOME tags followed by TAG_UNIT.
        let mut too_deep = vec![0x00];
        too_deep.extend(std::iter::repeat_n(TAG_SOME, MAX_DEPTH + 1));
        too_deep.push(TAG_UNIT);
        assert_decode_err(&too_deep, "depth limit exceeded");

        // Depth is decremented across siblings: 200 sequential Some(1) elements at depth 2 pass.
        let wide: Vec<Option<u8>> = vec![Some(1); MAX_DEPTH + 72];
        let (_, wide_out) = roundtrip(&wide);
        assert_eq!(wide_out, wide);

        // Reference-amplification bomb: one 64 KiB blob referenced 1,025 times (= 64 MiB + 64 KiB).
        let mut bomb = Vec::new();
        let mut tmp = [0u8; 10];
        // blob_count = 1
        bomb.push(0x01);
        // blob_0 len = 65536
        let n = encode_varint(65_536, &mut tmp);
        bomb.extend_from_slice(&tmp[..n]);
        bomb.extend(std::iter::repeat_n(0x42u8, 65_536));
        // TAG_SEQ with 1025 references to blob 0.
        bomb.push(TAG_SEQ);
        let n = encode_varint(1_025, &mut tmp);
        bomb.extend_from_slice(&tmp[..n]);
        for _ in 0..1_025 {
            bomb.push(TAG_BYTE_SEQ_REF);
            bomb.push(0x00);
        }
        let err = decode::<Vec<Vec<u8>>>(&bomb).unwrap_err();
        assert!(
            err.to_string()
                .contains("materialized blob budget exceeded"),
            "{err}"
        );
    }

    #[test]
    fn collapses_50_member_pq_message_secrets_and_tree_versus_v2() {
        // Mirrors OpenMLS's MessageSecretsStore (5 past epochs x 50 members
        // carrying ML-KEM-768+X25519 1,216 B + ML-DSA-44 1,312 B public keys +
        // 32 B credentials) and TreeSync (50 leaves + 49 parent nodes).
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct OwnedMemberLike {
            index: u32,
            credential_type: String,
            identity: Vec<u8>,
            encryption_key: Vec<u8>,
            signature_key: Vec<u8>,
        }
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct EpochTreeLike {
            epoch: u64,
            secrets: [Vec<u8>; 4],
            leaves: Vec<OwnedMemberLike>,
        }
        #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct MessageSecretsStoreLike {
            max_epochs: usize,
            past_epoch_trees: Vec<EpochTreeLike>,
            current_secrets: [Vec<u8>; 4],
        }

        let make_key = |member: usize, tag: u8, len: usize| -> Vec<u8> {
            (0..len)
                .map(|i| ((member * 31 + i * 17 + usize::from(tag) * 13) & 0xFF) as u8)
                .collect()
        };

        let base_members: Vec<OwnedMemberLike> = (0..50)
            .map(|m| OwnedMemberLike {
                index: m as u32,
                credential_type: "Basic".to_owned(),
                identity: make_key(m, 1, 32),
                encryption_key: make_key(m, 2, 1_216),
                signature_key: make_key(m, 3, 1_312),
            })
            .collect();

        // Simulate 5 past epochs where 1 committer rotates their HPKE key per epoch.
        let mut past_epoch_trees = Vec::with_capacity(5);
        for epoch in 0..5usize {
            let mut leaves = base_members.clone();
            leaves[epoch].encryption_key = make_key(epoch + 100, 2, 1_216);
            past_epoch_trees.push(EpochTreeLike {
                epoch: 11 + epoch as u64,
                secrets: [
                    make_key(epoch, 10, 48),
                    make_key(epoch, 11, 48),
                    make_key(epoch, 12, 48),
                    make_key(epoch, 13, 256),
                ],
                leaves,
            });
        }
        let msg_secrets = MessageSecretsStoreLike {
            max_epochs: 5,
            past_epoch_trees,
            current_secrets: [
                make_key(99, 10, 48),
                make_key(99, 11, 48),
                make_key(99, 12, 48),
                make_key(99, 13, 256),
            ],
        };

        let mut v2_msg_secrets = vec![0x00, 0x02];
        rmp_serde::encode::write(&mut v2_msg_secrets, &msg_secrets).unwrap();
        let (v3_msg_secrets, decoded_secrets) = roundtrip(&msg_secrets);
        assert_eq!(decoded_secrets, msg_secrets);
        // v2 is ~950 KB (uint arrays x 5 copies); v3 drops below 165 KB (>5.5x smaller).
        assert!(
            v2_msg_secrets.len() > 900_000,
            "unexpected v2 MessageSecrets size: {}",
            v2_msg_secrets.len()
        );
        assert!(
            v3_msg_secrets.len() < 165_000,
            "v3 MessageSecrets did not collapse duplicates: v2={} v3={}",
            v2_msg_secrets.len(),
            v3_msg_secrets.len()
        );

        // TreeSync-like: 50 leaves (HPKE 1,216 B + ML-DSA-44 pk 1,312 B + ML-DSA-44 sig 2,420 B)
        // + 49 parent nodes (HPKE 1,216 B + parent hash 48 B) + 99 node hashes (48 B).
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct LeafLike {
            encryption_key: Vec<u8>,
            signature_key: Vec<u8>,
            identity: Vec<u8>,
            signature: Vec<u8>,
        }
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct ParentLike {
            encryption_key: Vec<u8>,
            parent_hash: Vec<u8>,
        }
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        enum NodeLike {
            Leaf(LeafLike),
            Parent(ParentLike),
        }
        let mut tree = Vec::with_capacity(99);
        for m in 0..50 {
            tree.push(Some(NodeLike::Leaf(LeafLike {
                encryption_key: make_key(m, 20, 1_216),
                signature_key: make_key(m, 21, 1_312),
                identity: make_key(m, 22, 32),
                signature: make_key(m, 23, 2_420),
            })));
            if m < 49 {
                tree.push(Some(NodeLike::Parent(ParentLike {
                    encryption_key: make_key(m, 30, 1_216),
                    parent_hash: make_key(m, 31, 48),
                })));
            }
        }

        let mut v2_tree = vec![0x00, 0x02];
        rmp_serde::encode::write(&mut v2_tree, &tree).unwrap();
        let (v3_tree, decoded_tree) = roundtrip(&tree);
        assert_eq!(decoded_tree, tree);
        // Binary byte slices eliminate the ~1.49x MessagePack uint-array inflation.
        assert!(
            v2_tree.len() > 440_000,
            "unexpected v2 Tree size: {}",
            v2_tree.len()
        );
        assert!(
            v3_tree.len() * 100 < v2_tree.len() * 70,
            "v3 Tree should save >30% over v2: v2={} v3={}",
            v2_tree.len(),
            v3_tree.len()
        );
    }

    #[test]
    fn encoder_falls_back_inline_above_materialized_blob_budget_so_writes_always_decode() {
        // 1,024 x 64 KiB == exact 64 MiB decoder budget: all 1,024 entries use
        // blob refs so the encoded size stays ~68 KiB.
        let chunk = vec![0x42u8; 65_536];
        let at_limit = vec![chunk.clone(); 1_024];
        let encoded_at = encode_public(&at_limit).unwrap();
        assert!(
            encoded_at.len() < 75_000,
            "at-limit value should deduplicate all 1,024 occurrences: len={}",
            encoded_at.len()
        );
        let decoded_at: Vec<Vec<u8>> =
            decode(encoded_at.strip_prefix(&VALUE_ENCODING_V3_PREFIX).unwrap()).unwrap();
        assert_eq!(decoded_at.len(), 1_024);
        assert!(decoded_at.iter().all(|item| item == &chunk));

        // 1,025 x 64 KiB exceeds the 64 MiB ref budget by one chunk: the
        // encoder must emit the excess occurrence inline so the persisted row
        // still decodes cleanly instead of bricking reload.
        let over_limit = vec![chunk.clone(); 1_025];
        let encoded_over = encode_public(&over_limit).unwrap();
        assert!(
            encoded_over.len() >= encoded_at.len() + 65_536,
            "excess occurrence past budget must be emitted inline: at={} over={}",
            encoded_at.len(),
            encoded_over.len()
        );
        let decoded_over: Vec<Vec<u8>> = decode(
            encoded_over
                .strip_prefix(&VALUE_ENCODING_V3_PREFIX)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(decoded_over.len(), 1_025);
        assert!(decoded_over.iter().all(|item| item == &chunk));
    }

    #[test]
    fn rejects_unconsumed_elements_inside_nested_structs_immediately() {
        #[derive(Serialize)]
        struct InnerV2 {
            a: u32,
            extra: u32,
        }
        #[derive(Serialize)]
        struct OuterV2 {
            inner: InnerV2,
            tail: u32,
        }
        #[derive(Debug, Deserialize)]
        struct InnerV1 {
            _a: u32,
        }
        #[derive(Debug, Deserialize)]
        struct OuterV1 {
            _inner: InnerV1,
            _tail: u32,
        }

        let wire = encode_public(&OuterV2 {
            inner: InnerV2 { a: 1, extra: 2 },
            tail: 3,
        })
        .unwrap();
        let err = decode::<OuterV1>(wire.strip_prefix(&VALUE_ENCODING_V3_PREFIX).unwrap())
            .expect_err("extra field in nested struct must fail immediately");
        assert!(
            err.to_string()
                .contains("unconsumed elements in v3 sequence"),
            "{err}"
        );
    }

    #[test]
    fn golden_v3_bytes_pin_envelope_blob_table_and_all_compound_tags() {
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct Inner {
            flag: bool,
            inline: Vec<u8>,
        }
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        enum Variant {
            Unit,
            New(Vec<u8>),
            Tup(u8, u16),
            Rec { x: i8 },
        }
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct Golden {
            first_ref: Vec<u8>,
            second_ref: Vec<u8>,
            opt_none: Option<u8>,
            opt_some: Option<u8>,
            inner: Inner,
            variants: [Variant; 4],
        }

        let blob = vec![0xABu8; 32];
        let value = Golden {
            first_ref: blob.clone(),
            second_ref: blob.clone(),
            opt_none: None,
            opt_some: Some(7),
            inner: Inner {
                flag: true,
                inline: vec![0x01, 0xFE],
            },
            variants: [
                Variant::Unit,
                Variant::New(blob),
                Variant::Tup(9, 256),
                Variant::Rec { x: -1 },
            ],
        };

        let mut expected = Vec::new();
        // Envelope prefix [0x00, 0x03].
        expected.extend_from_slice(&[0x00, 0x03]);
        // Blob table: 1 blob of length 32 (0x20) containing 32 x 0xAB.
        expected.push(0x01);
        expected.push(0x20);
        expected.extend_from_slice(&[0xAB; 32]);
        // Root struct Golden: TAG_SEQ (0x91), 6 fields.
        expected.extend_from_slice(&[0x91, 0x06]);
        // first_ref, second_ref -> TAG_BYTE_SEQ_REF (0x90), index 0, twice.
        expected.extend_from_slice(&[0x90, 0x00, 0x90, 0x00]);
        // opt_none (0x8B), opt_some (0x8C) + fixuint(7).
        expected.extend_from_slice(&[0x8B, 0x8C, 0x07]);
        // inner -> TAG_SEQ (0x91), 2 fields: TAG_TRUE (0x82), TAG_BYTE_SEQ (0x8F), len 2, [0x01, 0xFE].
        expected.extend_from_slice(&[0x91, 0x02, 0x82, 0x8F, 0x02, 0x01, 0xFE]);
        // variants -> TAG_SEQ (0x91), 4 items:
        expected.extend_from_slice(&[0x91, 0x04]);
        //   Variant::Unit -> TAG_ENUM_UNIT (0x93), len 4, "Unit"
        expected.extend_from_slice(&[0x93, 0x04]);
        expected.extend_from_slice(b"Unit");
        //   Variant::New(blob) -> TAG_ENUM_NEWTYPE (0x94), len 3, "New", TAG_BYTE_SEQ_REF (0x90), 0
        expected.extend_from_slice(&[0x94, 0x03]);
        expected.extend_from_slice(b"New");
        expected.extend_from_slice(&[0x90, 0x00]);
        //   Variant::Tup(9, 256) -> TAG_ENUM_TUPLE (0x95), len 3, "Tup", 2 items, fixuint(9), TAG_UINT (0x83) + varint(256 = 0x80 0x02)
        expected.extend_from_slice(&[0x95, 0x03]);
        expected.extend_from_slice(b"Tup");
        expected.extend_from_slice(&[0x02, 0x09, 0x83, 0x80, 0x02]);
        //   Variant::Rec { x: -1 } -> TAG_ENUM_STRUCT (0x96), len 3, "Rec", 1 field, TAG_NEG_INT (0x84) + varint(0)
        expected.extend_from_slice(&[0x96, 0x03]);
        expected.extend_from_slice(b"Rec");
        expected.extend_from_slice(&[0x01, 0x84, 0x00]);

        let encoded = encode_public(&value).unwrap();
        assert_eq!(encoded, expected, "v3 golden wire bytes drifted");
        let decoded: Golden =
            decode(expected.strip_prefix(&VALUE_ENCODING_V3_PREFIX).unwrap()).unwrap();
        assert_eq!(decoded, value);
    }
}
