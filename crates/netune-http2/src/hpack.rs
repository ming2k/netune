//! HPACK header compression and decompression (RFC 7541).

use crate::error::H2Error;
use crate::huffman;
use bytes::Bytes;

/// RFC 7541 Static Table (Index 1..=61).
pub const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// Encode an HPACK integer with a 1..=8 bit prefix (RFC 7541 Section 5.1).
pub fn encode_integer(mut value: usize, prefix_bits: u8, prefix_mask: u8, dst: &mut Vec<u8>) {
    let max_prefix = (1 << prefix_bits) - 1;
    if value < max_prefix {
        dst.push(prefix_mask | (value as u8));
    } else {
        dst.push(prefix_mask | (max_prefix as u8));
        value -= max_prefix;
        while value >= 128 {
            dst.push((value % 128 + 128) as u8);
            value /= 128;
        }
        dst.push(value as u8);
    }
}

/// Decode an HPACK integer with a 1..=8 bit prefix.
pub fn decode_integer(prefix_bits: u8, src: &mut &[u8]) -> Result<usize, H2Error> {
    if src.is_empty() {
        return Err(H2Error::Hpack("unexpected end of integer bytes".into()));
    }
    let max_prefix = (1usize << prefix_bits) - 1;
    let first = src[0] as usize & max_prefix;
    *src = &src[1..];
    if first < max_prefix {
        return Ok(first);
    }

    let mut value = first;
    let mut m = 0;
    while !src.is_empty() {
        let b = src[0] as usize;
        *src = &src[1..];
        value += (b & 0x7F) << m;
        m += 7;
        if b & 0x80 == 0 {
            return Ok(value);
        }
        if m > 28 {
            return Err(H2Error::Hpack("integer overflow".into()));
        }
    }
    Err(H2Error::Hpack("truncated integer".into()))
}

/// Encode a string literal (with optional Huffman compression).
pub fn encode_string(s: &str, huffman: bool, dst: &mut Vec<u8>) {
    encode_string_bytes(s.as_bytes(), huffman, dst);
}

/// Encode an arbitrary byte-string literal (with optional Huffman compression).
pub fn encode_string_bytes(raw: &[u8], huffman: bool, dst: &mut Vec<u8>) {
    if huffman {
        let mut encoded = Vec::new();
        huffman::encode(raw, &mut encoded);
        // Huffman is only a win when it is actually shorter. An already-random token (a
        // nonce, a base64 signature) would otherwise grow the block.
        if encoded.len() < raw.len() {
            encode_integer(encoded.len(), 7, 0x80, dst);
            dst.extend_from_slice(&encoded);
            return;
        }
    }
    encode_integer(raw.len(), 7, 0x00, dst);
    dst.extend_from_slice(raw);
}

/// Decode a raw HPACK string literal (preserving RFC 9110 `obs-text` bytes `0x80..=0xFF`).
pub fn decode_bytes(src: &mut &[u8]) -> Result<Vec<u8>, H2Error> {
    if src.is_empty() {
        return Err(H2Error::Hpack("unexpected end of string bytes".into()));
    }
    let is_huffman = (src[0] & 0x80) != 0;
    let len = decode_integer(7, src)?;
    if src.len() < len {
        return Err(H2Error::Hpack("truncated string literal".into()));
    }
    let raw = &src[..len];
    *src = &src[len..];

    if is_huffman {
        huffman::decode(raw).map_err(H2Error::Hpack)
    } else {
        Ok(raw.to_vec())
    }
}

/// Decode a string literal.
///
/// Valid UTF-8 is returned directly; non-UTF-8 RFC 9110 `obs-text` octets
/// (`0x80..=0xFF`) are mapped byte-for-byte via ISO-8859-1 so valid HTTP/2
/// header values never abort the connection with a spurious `COMPRESSION_ERROR`.
pub fn decode_string(src: &mut &[u8]) -> Result<String, H2Error> {
    let bytes = decode_bytes(src)?;
    Ok(bytes_to_header_string(bytes))
}

fn bytes_to_header_string(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(s) => s,
        Err(err) => err.into_bytes().into_iter().map(char::from).collect(),
    }
}

/// The dynamic table (RFC 7541 §2.3.2).
///
/// Entries are stored as raw octet strings (`Bytes`), newest-first, so index 62 is the most
/// recent insertion and RFC 7541 §4.1 size accounting (`name.len() + value.len() + 32`) stays
/// byte-exact even when values carry RFC 9110 `obs-text` (`0x80..=0xFF`).
#[derive(Debug)]
pub struct DynamicTable {
    entries: std::collections::VecDeque<(Bytes, Bytes)>,
    /// Current size in the RFC's accounting: `sum(name.len() + value.len() + 32)`.
    size: usize,
    /// Current active maximum size (may be reduced and raised back up to `advertised_max_size`).
    max_size: usize,
    /// The advertised protocol ceiling (`SETTINGS_HEADER_TABLE_SIZE`).
    advertised_max_size: usize,
}

/// The entry-overhead constant (RFC 7541 §4.1).
const ENTRY_OVERHEAD: usize = 32;

/// The dynamic table's initial maximum (RFC 7541 §4.2).
pub const DEFAULT_TABLE_SIZE: usize = 4096;

impl Default for DynamicTable {
    fn default() -> Self {
        Self::new(DEFAULT_TABLE_SIZE)
    }
}

impl DynamicTable {
    /// Construct an empty dynamic table bounded by `max_size` octets.
    #[must_use]
    pub fn new(max_size: usize) -> Self {
        Self {
            entries: std::collections::VecDeque::new(),
            size: 0,
            max_size,
            advertised_max_size: max_size,
        }
    }

    /// Number of entries currently stored in the table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the dynamic table contains zero entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Current byte size of the table (RFC 7541 §4.1 accounting).
    #[must_use]
    pub const fn size(&self) -> usize {
        self.size
    }

    /// Current active maximum byte capacity of the table.
    #[must_use]
    pub const fn max_size(&self) -> usize {
        self.max_size
    }

    /// Advertised protocol ceiling (`SETTINGS_HEADER_TABLE_SIZE`) for this table.
    #[must_use]
    pub const fn advertised_max_size(&self) -> usize {
        self.advertised_max_size
    }

    /// Inserts `(name, value)` as the newest entry, evicting oldest-first (§4.4).
    ///
    /// An entry larger than the table clears it and is not stored, which is what the RFC
    /// requires rather than an error.
    pub fn insert(&mut self, name: impl Into<Bytes>, value: impl Into<Bytes>) {
        let name = name.into();
        let value = value.into();
        let cost = name.len() + value.len() + ENTRY_OVERHEAD;
        if cost > self.max_size {
            self.entries.clear();
            self.size = 0;
            return;
        }
        while self.size + cost > self.max_size {
            match self.entries.pop_back() {
                Some((old_name, old_value)) => {
                    self.size -= old_name.len() + old_value.len() + ENTRY_OVERHEAD;
                }
                None => break,
            }
        }
        self.size += cost;
        self.entries.push_front((name, value));
    }

    /// Resizes the table and its advertised ceiling, evicting as needed (§4.3).
    ///
    /// This is the encoder's path: the peer's `SETTINGS_HEADER_TABLE_SIZE` is a permission to use a
    /// table that large, so "growing past the current size" is precisely what it asks for.
    pub fn resize(&mut self, max_size: usize) {
        self.advertised_max_size = max_size;
        self.max_size = max_size;
        self.evict_to_max();
    }

    /// Resizes the table from a *decoded* size update, evicting as needed (§4.2, §4.3).
    ///
    /// Per RFC 7541 §4.2, an encoder may shrink its dynamic table (e.g. to `0` to flush
    /// entries) and subsequently grow it back up to `advertised_max_size` within the same
    /// or a later header block, but may never exceed `advertised_max_size`.
    ///
    /// # Errors
    ///
    /// Returns an error when `max_size` exceeds what this end advertised.
    pub fn set_max_size(&mut self, max_size: usize) -> Result<(), H2Error> {
        if max_size > self.advertised_max_size {
            return Err(H2Error::Hpack(format!(
                "dynamic table size update to {max_size} exceeds the advertised {}",
                self.advertised_max_size
            )));
        }
        self.max_size = max_size;
        self.evict_to_max();
        Ok(())
    }

    fn evict_to_max(&mut self) {
        while self.size > self.max_size {
            match self.entries.pop_back() {
                Some((name, value)) => {
                    self.size -= name.len() + value.len() + ENTRY_OVERHEAD;
                }
                None => break,
            }
        }
    }

    /// The entry at a dynamic index (1-based, newest first).
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&(Bytes, Bytes)> {
        index
            .checked_sub(1)
            .and_then(|offset| self.entries.get(offset))
    }

    fn find(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        self.entries
            .iter()
            .position(|(n, v)| n.as_ref() == name && v.as_ref() == value)
            .map(|offset| offset + 1)
    }

    fn find_name(&self, name: &[u8]) -> Option<usize> {
        self.entries
            .iter()
            .position(|(n, _)| n.as_ref() == name)
            .map(|offset| offset + 1)
    }
}

/// Whether a header carries credentials or session tokens that must never be
/// indexed into the HPACK dynamic table (RFC 7541 §7.1.3).
fn is_sensitive_header(name: &[u8]) -> bool {
    name.eq_ignore_ascii_case(b"authorization")
        || name.eq_ignore_ascii_case(b"proxy-authorization")
        || name.eq_ignore_ascii_case(b"cookie")
        || name.eq_ignore_ascii_case(b"set-cookie")
}

/// An HPACK header compressor over a dynamic table.
#[derive(Debug)]
pub struct HpackEncoder {
    /// Whether literal header strings are Huffman-encoded (`true` by default).
    pub use_huffman: bool,
    table: DynamicTable,
}

impl Default for HpackEncoder {
    fn default() -> Self {
        Self::new()
    }
}

impl HpackEncoder {
    /// Construct an encoder with default table size and Huffman coding enabled.
    #[must_use]
    pub fn new() -> Self {
        Self {
            use_huffman: true,
            table: DynamicTable::default(),
        }
    }

    /// Encode headers in the exact order given.
    ///
    /// Order is preserved because a fingerprint declares it; reordering would defeat the
    /// point of impersonation even though the wire permits any order. Sensitive credential
    /// headers (`authorization`, `proxy-authorization`, `cookie`, `set-cookie`) are encoded
    /// with the RFC 7541 §6.2.3 never-indexed representation (`0x10`) and never inserted into
    /// the dynamic table.
    pub fn encode<'a, I>(&mut self, headers: I) -> Bytes
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        self.encode_bytes(
            headers
                .into_iter()
                .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
        )
    }

    /// Encode raw `(name, value)` byte slices in the exact order given.
    pub fn encode_bytes<'a, I>(&mut self, headers: I) -> Bytes
    where
        I: IntoIterator<Item = (&'a [u8], &'a [u8])>,
    {
        let mut out = Vec::new();
        for (name, value) in headers {
            if is_sensitive_header(name) {
                let name_index = static_name_match(name).or_else(|| {
                    self.table
                        .find_name(name)
                        .map(|offset| STATIC_TABLE.len() + offset)
                });
                // Literal Header Field Never Indexed (`0001`, RFC 7541 §6.2.3 / §7.1.3).
                match name_index {
                    Some(index) => encode_integer(index, 4, 0x10, &mut out),
                    None => {
                        out.push(0x10);
                        encode_string_bytes(name, self.use_huffman, &mut out);
                    }
                }
                encode_string_bytes(value, self.use_huffman, &mut out);
                continue;
            }
            if let Some(index) = static_full_match(name, value) {
                encode_integer(index, 7, 0x80, &mut out);
                continue;
            }
            if let Some(offset) = self.table.find(name, value) {
                encode_integer(STATIC_TABLE.len() + offset, 7, 0x80, &mut out);
                continue;
            }
            let name_index = static_name_match(name).or_else(|| {
                self.table
                    .find_name(name)
                    .map(|offset| STATIC_TABLE.len() + offset)
            });

            // Literal with incremental indexing (`01`): the value is worth remembering,
            // which is the normal case for a repeated header like `:authority`.
            match name_index {
                Some(index) => encode_integer(index, 6, 0x40, &mut out),
                None => {
                    out.push(0x40);
                    encode_string_bytes(name, self.use_huffman, &mut out);
                }
            }
            encode_string_bytes(value, self.use_huffman, &mut out);
            self.table
                .insert(Bytes::copy_from_slice(name), Bytes::copy_from_slice(value));
        }
        Bytes::from(out)
    }

    /// The encoder's dynamic table, for tests and diagnostics.
    #[must_use]
    pub const fn table(&self) -> &DynamicTable {
        &self.table
    }

    /// Resize the encoder's dynamic table without emitting wire bytes yet.
    ///
    /// Used by the connection layer when coalescing multiple peer
    /// `SETTINGS_HEADER_TABLE_SIZE` updates into at most two RFC 7541 §4.2
    /// updates before the next header block.
    pub fn resize(&mut self, max_size: usize) {
        self.table.resize(max_size);
    }

    /// Resizes the encoder's table, emitting the §4.2 size update that must precede the next block.
    ///
    /// The peer's `SETTINGS_HEADER_TABLE_SIZE` is the authority here: growing the encoder's table to
    /// it is exactly what the peer asked for, so this is infallible.
    pub fn set_max_size(&mut self, max_size: usize, out: &mut Vec<u8>) {
        self.table.resize(max_size);
        encode_integer(max_size, 5, 0x20, out);
    }
}

fn static_full_match(name: &[u8], value: &[u8]) -> Option<usize> {
    STATIC_TABLE
        .iter()
        .position(|(n, v)| n.as_bytes().eq_ignore_ascii_case(name) && v.as_bytes() == value)
        .map(|index| index + 1)
}

fn static_name_match(name: &[u8]) -> Option<usize> {
    STATIC_TABLE
        .iter()
        .position(|(n, _)| n.as_bytes().eq_ignore_ascii_case(name))
        .map(|index| index + 1)
}

/// An HPACK header decompressor over a dynamic table.
#[derive(Debug)]
pub struct HpackDecoder {
    table: DynamicTable,
    /// Size updates seen in the current block; RFC 7541 §4.2 allows at most two.
    size_updates: u8,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl HpackDecoder {
    /// Construct a decoder with the RFC 7541 default 4,096-byte dynamic table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            table: DynamicTable::default(),
            size_updates: 0,
        }
    }

    /// A decoder whose table is capped at `max_size`.
    #[must_use]
    pub fn with_max_table_size(max_size: usize) -> Self {
        Self {
            table: DynamicTable::new(max_size),
            size_updates: 0,
        }
    }

    /// Decode one header block.
    ///
    /// # Errors
    ///
    /// Returns an error for an index beyond both tables, a malformed literal, a size update
    /// exceeding the advertised cap, or a size update after the first field.
    pub fn decode(&mut self, payload: &[u8]) -> Result<Vec<(String, String)>, H2Error> {
        self.decode_with_limit(payload, usize::MAX)
    }

    /// Decode one header block and refuse a decoded list larger than `max_size`.
    ///
    /// `max_size` is the receiver's advertised `SETTINGS_MAX_HEADER_LIST_SIZE`, counted
    /// with the RFC 7541 §4.1 accounting (`name + value + 32` per field). The raw block is
    /// already bounded by the caller; this bound catches a block that is small on the wire
    /// but expands through the Huffman decoder or the dynamic table.
    ///
    /// # Errors
    ///
    /// As [`Self::decode`], plus a header list whose accounted size exceeds `max_size`.
    pub fn decode_with_limit(
        &mut self,
        payload: &[u8],
        max_size: usize,
    ) -> Result<Vec<(String, String)>, H2Error> {
        let raw = self.decode_bytes_with_limit(payload, max_size)?;
        Ok(raw
            .into_iter()
            .map(|(name, value)| {
                (
                    bytes_to_header_string(name.to_vec()),
                    bytes_to_header_string(value.to_vec()),
                )
            })
            .collect())
    }

    /// Decode one header block into raw `(name, value)` byte slices, refusing a decoded
    /// list larger than `max_size`.
    ///
    /// Preserves RFC 9110 `obs-text` (`0x80..=0xFF`) without re-encoding.
    ///
    /// # Errors
    ///
    /// As [`Self::decode_with_limit`].
    pub fn decode_bytes_with_limit(
        &mut self,
        mut payload: &[u8],
        max_size: usize,
    ) -> Result<Vec<(Bytes, Bytes)>, H2Error> {
        let mut headers = Vec::new();
        let mut saw_field = false;
        let mut list_size = 0usize;
        self.size_updates = 0;

        while !payload.is_empty() {
            let first = payload[0];
            let (name, value) = if first & 0x80 != 0 {
                // Indexed Header Field.
                let index = decode_integer(7, &mut payload)?;
                self.lookup(index)?
            } else if first & 0x40 != 0 {
                // Literal with incremental indexing: the entry enters the dynamic table.
                let index = decode_integer(6, &mut payload)?;
                let name = self.resolve_name(index, &mut payload)?;
                let value = Bytes::from(decode_bytes(&mut payload)?);
                self.table.insert(name.clone(), value.clone());
                (name, value)
            } else if first & 0x20 != 0 {
                // Dynamic Table Size Update.
                if saw_field {
                    return Err(H2Error::Hpack(
                        "dynamic table size update after a header field".into(),
                    ));
                }
                if self.size_updates >= 2 {
                    return Err(H2Error::Hpack(
                        "more than two size updates in one block".into(),
                    ));
                }
                self.size_updates += 1;
                let max_size = decode_integer(5, &mut payload)?;
                self.table.set_max_size(max_size)?;
                continue;
            } else {
                // Literal without indexing (`0000`) or never indexed (`0001`): neither
                // changes the table.
                let index = decode_integer(4, &mut payload)?;
                let name = self.resolve_name(index, &mut payload)?;
                let value = Bytes::from(decode_bytes(&mut payload)?);
                (name, value)
            };
            saw_field = true;
            list_size = list_size
                .saturating_add(name.len())
                .saturating_add(value.len())
                .saturating_add(32);
            if list_size > max_size {
                return Err(H2Error::Hpack(format!(
                    "decoded header list exceeds the {max_size} byte limit"
                )));
            }
            headers.push((name, value));
        }
        Ok(headers)
    }

    /// Resolve a literal's name from an index (static, dynamic, or inline).
    fn resolve_name(&self, index: usize, payload: &mut &[u8]) -> Result<Bytes, H2Error> {
        if index == 0 {
            return decode_bytes(payload).map(Bytes::from);
        }
        self.lookup(index).map(|(name, _)| name)
    }

    fn lookup(&self, index: usize) -> Result<(Bytes, Bytes), H2Error> {
        if index == 0 {
            return Err(H2Error::Hpack("index 0 is not a valid header index".into()));
        }
        if index <= STATIC_TABLE.len() {
            let (name, value) = STATIC_TABLE[index - 1];
            return Ok((
                Bytes::from_static(name.as_bytes()),
                Bytes::from_static(value.as_bytes()),
            ));
        }
        let dynamic_index = index - STATIC_TABLE.len();
        self.table.get(dynamic_index).cloned().ok_or_else(|| {
            H2Error::Hpack(format!(
                "index {index} is beyond both tables (static {}, dynamic {})",
                STATIC_TABLE.len(),
                self.table.len()
            ))
        })
    }

    /// The decoder's dynamic table, for tests and diagnostics.
    #[must_use]
    pub const fn table(&self) -> &DynamicTable {
        &self.table
    }
}

#[cfg(test)]
mod tests;
