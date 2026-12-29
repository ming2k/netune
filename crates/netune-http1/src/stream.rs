//! The framing core: one body state machine, two message roles.
//!
//! HTTP/1.1's body framing is direction-agnostic. `Content-Length`, chunked
//! transfer coding, the trailer drain, the bounded line reader and the
//! `Transfer-Encoding`/`Content-Length` conflict rule are the same bytes
//! whether you are reading a response or a request. Only two things differ
//! between the roles:
//!
//! 1. the **start line** (status line vs request line), and
//! 2. the **decision** about which framing applies, because a request has no
//!    close-delimited framing and may not be answered by `204`.
//!
//! This module owns (1) as nothing at all and (2) as a parameter, so the chunked
//! decoder exists exactly once. That is `[INV-SERVER-04]`: the request-smuggling
//! surface is a single implementation, so a fix cannot land in one role and stay
//! armed in the other.

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::error::HttpError;
use crate::head::BodyKind;

/// Hard bounds on what a peer may make us allocate or scan.
///
/// One `Limits` type serves both roles. A server and a client disagree about the
/// *values* they should use, never about which quantities must be bounded — an
/// unbounded head is a memory exhaustion vector in either direction.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Maximum bytes of start line plus headers.
    pub max_head_bytes: usize,
    /// Maximum number of header fields.
    pub max_headers: usize,
    /// Maximum size of a single chunk.
    pub max_chunk_bytes: u64,
    /// Maximum body bytes any single message may deliver, counted across every call to
    /// [`crate::Http1Reader::read_body_chunk`] and
    /// [`crate::Http1ServerReader::read_body_chunk`].
    ///
    /// Counted cumulatively rather than per chunk, and enforced on the streaming path as
    /// well as the buffered one: a caller that never accumulates the body must not be able
    /// to read past the bound either, and a declared `Content-Length` beyond it is refused
    /// before the first body byte is read.
    pub max_body_bytes: u64,
    /// Whether a line terminator must be CRLF.
    ///
    /// `true` for the server role: a bare LF is a request-smuggling primitive, because a
    /// second hop that only recognises CRLF reads the difference as part of the next
    /// header. `false` for the client role, where tolerating a sloppy origin costs the
    /// client nothing and refusing it would fail a request the origin did answer.
    pub require_crlf: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_head_bytes: 64 * 1024,
            max_headers: 128,
            max_chunk_bytes: 16 * 1024 * 1024,
            max_body_bytes: 256 * 1024 * 1024,
            require_crlf: false,
        }
    }
}

impl Limits {
    /// The values a public-facing server should start from.
    ///
    /// Tighter than [`Limits::default`] on every axis, because the default was
    /// chosen for a client that talks to a small set of known origins, while a
    /// listener is addressed by anyone who can reach the port. A request head
    /// larger than 16 KiB is already unusual; a 16 MiB single chunk is not a
    /// legitimate upload, it is a way to make one allocation enormous.
    pub const fn for_ingress() -> Self {
        Self {
            max_head_bytes: 16 * 1024,
            max_headers: 64,
            max_chunk_bytes: 1024 * 1024,
            max_body_bytes: 64 * 1024 * 1024,
            require_crlf: true,
        }
    }

    /// Set the maximum bytes of start line plus headers.
    #[must_use]
    pub const fn with_max_head_bytes(mut self, max_head_bytes: usize) -> Self {
        self.max_head_bytes = max_head_bytes;
        self
    }

    /// Set the maximum number of header fields.
    #[must_use]
    pub const fn with_max_headers(mut self, max_headers: usize) -> Self {
        self.max_headers = max_headers;
        self
    }

    /// Set the maximum size of a single chunk.
    #[must_use]
    pub const fn with_max_chunk_bytes(mut self, max_chunk_bytes: u64) -> Self {
        self.max_chunk_bytes = max_chunk_bytes;
        self
    }

    /// Set the maximum cumulative body bytes per message.
    #[must_use]
    pub const fn with_max_body_bytes(mut self, max_body_bytes: u64) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Require strict CRLF line terminators (`true` for servers).
    #[must_use]
    pub const fn with_require_crlf(mut self, require_crlf: bool) -> Self {
        self.require_crlf = require_crlf;
        self
    }
}

/// Where a message's body currently stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyState {
    /// The head has not been read yet.
    Head,
    Empty,
    Length {
        remaining: u64,
    },
    Chunked {
        remaining: u64,
        need_crlf: bool,
    },
    /// Chunked terminator (`0\r\n`) has been consumed; draining trailer lines.
    Trailers,
    UntilClose,
    Done,
}

impl BodyState {
    pub(crate) fn from_kind(kind: BodyKind) -> Self {
        match kind {
            BodyKind::Empty => Self::Empty,
            BodyKind::Length(len) => Self::Length { remaining: len },
            BodyKind::Chunked => Self::Chunked {
                remaining: 0,
                need_crlf: false,
            },
            BodyKind::UntilClose => Self::UntilClose,
            BodyKind::StreamEnd => unreachable!("HTTP/1 parser cannot emit stream framing"),
        }
    }
}

/// The buffered-reader plumbing both roles share: a receive buffer, a bounded
/// line reader, and the body state machine.
///
/// Holding the transport by value is deliberate — a codec owns no socket, but it
/// does own the *buffer* in front of one, and handing back the leftovers on
/// [`Stream::into_inner`] is what makes a pooled or pipelined connection safe.
#[derive(Debug)]
pub(crate) struct Stream<R> {
    pub(crate) io: R,
    pub(crate) buf: BytesMut,
    pub(crate) limits: Limits,
    pub(crate) body: BodyState,
    /// Body bytes handed to the caller since the current message's body began.
    ///
    /// Counted here, not in the caller, because the limit has to hold for a *streaming*
    /// reader too: a handler that calls `next_chunk` in a loop never builds one large
    /// buffer, so a limit enforced only in `read_body_to_end` would be no limit at all.
    body_read: u64,
    pub(crate) trailers: Option<http::HeaderMap>,
    /// Partial trailer fields preserved across cancellation while in [`BodyState::Trailers`].
    trailer_fields: http::HeaderMap,
    trailer_bytes: usize,
    trailer_count: usize,
}

impl<R: AsyncRead + Unpin> Stream<R> {
    pub(crate) fn new(io: R, limits: Limits, buffered: &[u8]) -> Self {
        let mut buf = BytesMut::with_capacity(8 * 1024 + buffered.len());
        buf.extend_from_slice(buffered);
        Self {
            io,
            buf,
            limits,
            body: BodyState::Head,
            body_read: 0,
            trailers: None,
            trailer_fields: http::HeaderMap::new(),
            trailer_bytes: 0,
            trailer_count: 0,
        }
    }

    /// Recover the transport and any bytes already buffered beyond the body.
    pub(crate) fn split(self) -> (R, BytesMut) {
        (self.io, self.buf)
    }

    /// Borrow the transport, for a role that must write on the same connection it
    /// read from.
    ///
    /// A server answers on the socket its request arrived on, so the response writer
    /// needs the transport while the reader still owns the receive buffer. Borrowing
    /// rather than unwrapping keeps the buffer intact: the leftover bytes after this
    /// request belong to the next one.
    pub(crate) fn transport_mut(&mut self) -> &mut R {
        &mut self.io
    }

    /// Read one CRLF-terminated line, without the terminator.
    ///
    /// `max` bounds how many bytes may accumulate before a terminator arrives, so
    /// a peer that never sends `\n` cannot grow the buffer without limit. This is
    /// the slow-loris defence at the codec level: a header line that does not
    /// terminate is a [`HttpError::LimitExceeded`], not an unbounded wait.
    pub(crate) async fn read_line(&mut self, max: usize) -> Result<Bytes, HttpError> {
        let strict = self.limits.require_crlf;
        loop {
            let scan_len = self.buf.len().min(max);
            if let Some(position) = self.buf[..scan_len].iter().position(|&byte| byte == b'\n') {
                let mut line = self.buf.split_to(position + 1);
                line.truncate(position);
                let terminated = line.last() == Some(&b'\r');
                if terminated {
                    line.truncate(position - 1);
                } else if strict {
                    // A bare LF is where a request-smuggling desync begins: one hop
                    // terminates the line, the next reads the difference as payload. The
                    // server role refuses it; the client role tolerates it because a
                    // sloppy origin is the client's problem, not a security boundary.
                    return Err(HttpError::Protocol("a line was terminated by a bare LF"));
                }
                if line.contains(&b'\r') {
                    return Err(HttpError::Protocol("bare CR in line"));
                }
                return Ok(line.freeze());
            }
            if self.buf.len() >= max {
                return Err(HttpError::LimitExceeded("max_head_bytes"));
            }
            if self.fill().await? == 0 {
                return Err(HttpError::Incomplete("connection closed inside head"));
            }
        }
    }

    /// Read exactly `n` bytes.
    async fn read_exact(&mut self, n: usize) -> Result<Bytes, HttpError> {
        while self.buf.len() < n {
            if self.fill().await? == 0 {
                return Err(HttpError::Incomplete("body truncated"));
            }
        }
        Ok(self.buf.split_to(n).freeze())
    }

    /// Pull more bytes from the transport. Returns 0 at end of stream.
    pub(crate) async fn fill(&mut self) -> Result<usize, HttpError> {
        Ok(self.io.read_buf(&mut self.buf).await?)
    }

    /// Read the header block that follows a start line of `head_bytes` bytes.
    ///
    /// Shared by both roles because the *grammar* is shared: case-insensitive
    /// names, duplicate fields preserved, obsolete line folding rejected (RFC
    /// 9112 §5.2 — accepting it is a smuggling vector), and the same byte and
    /// count budgets as the start line.
    pub(crate) async fn read_header_block(
        &mut self,
        head_bytes: usize,
    ) -> Result<http::HeaderMap, HttpError> {
        let mut headers = http::HeaderMap::new();
        let mut count = 0usize;
        let mut head_bytes = head_bytes;
        loop {
            let line = self
                .read_line(self.limits.max_head_bytes.saturating_sub(head_bytes))
                .await?;
            head_bytes = head_bytes.saturating_add(line.len() + 2);
            if head_bytes > self.limits.max_head_bytes {
                return Err(HttpError::LimitExceeded("max_head_bytes"));
            }
            if line.is_empty() {
                return Ok(headers);
            }
            count += 1;
            if count > self.limits.max_headers {
                return Err(HttpError::LimitExceeded("max_headers"));
            }
            let (name, value) = parse_header_line(&line)?;
            headers.append(name, value);
        }
    }

    /// Install a framing decision taken by a role.
    pub(crate) fn set_body(&mut self, kind: BodyKind) {
        self.body = BodyState::from_kind(kind);
        self.body_read = 0;
        self.trailers = None;
        self.trailer_fields.clear();
        self.trailer_bytes = 0;
        self.trailer_count = 0;
    }

    /// Refuse a framing that could not possibly be within `max_body_bytes`.
    ///
    /// A declared `Content-Length` larger than the bound is refused *before* the first
    /// body byte is read, so a peer cannot make the server allocate or read toward a size
    /// the operator never granted. A chunked body has no declared total, so it is bounded
    /// cumulatively in [`Self::read_body_chunk`] instead.
    pub(crate) fn check_declared_length(&self, kind: BodyKind) -> Result<(), HttpError> {
        if let BodyKind::Length(len) = kind
            && len > self.limits.max_body_bytes
        {
            return Err(HttpError::LimitExceeded("max_body_bytes"));
        }
        Ok(())
    }

    /// Credit one chunk of body against the cumulative bound.
    fn account_body(&mut self, bytes: usize) -> Result<(), HttpError> {
        self.body_read = self.body_read.saturating_add(bytes as u64);
        if self.body_read > self.limits.max_body_bytes {
            return Err(HttpError::LimitExceeded("max_body_bytes"));
        }
        Ok(())
    }

    /// Read the next body bytes, or `None` at the end of the body.
    ///
    /// The returned slice may be smaller than the remaining body; call again.
    pub(crate) async fn read_body_chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
        loop {
            match self.body {
                BodyState::Head => return Err(HttpError::Protocol("head not read")),
                BodyState::Empty | BodyState::Done => return Ok(None),
                BodyState::Length { remaining } => {
                    if remaining == 0 {
                        self.body = BodyState::Done;
                        return Ok(None);
                    }
                    if self.buf.is_empty() {
                        if self.fill().await? == 0 {
                            return Err(HttpError::Incomplete("body truncated"));
                        }
                        continue;
                    }
                    let take = self
                        .buf
                        .len()
                        .min(usize::try_from(remaining).unwrap_or(usize::MAX));
                    self.account_body(take)?;
                    let chunk = self.buf.split_to(take).freeze();
                    self.body = BodyState::Length {
                        remaining: remaining - take as u64,
                    };
                    return Ok(Some(chunk));
                }
                BodyState::Chunked {
                    remaining,
                    need_crlf,
                } => {
                    if need_crlf {
                        let crlf = self.read_exact(2).await?;
                        if &crlf[..] != b"\r\n" {
                            return Err(HttpError::Protocol("chunk data not CRLF-terminated"));
                        }
                        self.body = BodyState::Chunked {
                            remaining,
                            need_crlf: false,
                        };
                        continue;
                    }
                    if remaining == 0 {
                        let size = self.read_chunk_size().await?;
                        if size == 0 {
                            self.body = BodyState::Trailers;
                            continue;
                        }
                        if size > self.limits.max_chunk_bytes {
                            return Err(HttpError::LimitExceeded("max_chunk_bytes"));
                        }
                        self.body = BodyState::Chunked {
                            remaining: size,
                            need_crlf: false,
                        };
                        continue;
                    }
                    if self.buf.is_empty() {
                        if self.fill().await? == 0 {
                            return Err(HttpError::Incomplete("chunk truncated"));
                        }
                        continue;
                    }
                    let take = self
                        .buf
                        .len()
                        .min(usize::try_from(remaining).unwrap_or(usize::MAX));
                    self.account_body(take)?;
                    let chunk = self.buf.split_to(take).freeze();
                    let remaining = remaining - take as u64;
                    self.body = BodyState::Chunked {
                        remaining,
                        need_crlf: remaining == 0,
                    };
                    return Ok(Some(chunk));
                }
                BodyState::Trailers => {
                    self.read_trailers().await?;
                    self.body = BodyState::Done;
                    return Ok(None);
                }
                BodyState::UntilClose => {
                    if !self.buf.is_empty() {
                        let take = self.buf.len();
                        self.account_body(take)?;
                        let chunk = self.buf.split().freeze();
                        return Ok(Some(chunk));
                    }
                    if self.fill().await? == 0 {
                        self.body = BodyState::Done;
                        return Ok(None);
                    }
                }
            }
        }
    }

    /// Drain the body into one buffer.
    ///
    /// The bound is applied by [`Self::read_body_chunk`], per chunk, so this cannot
    /// accumulate past [`Limits::max_body_bytes`] — and neither can a caller that streams.
    pub(crate) async fn read_body_to_end(&mut self) -> Result<Bytes, HttpError> {
        let mut out = BytesMut::new();
        while let Some(chunk) = self.read_body_chunk().await? {
            out.extend_from_slice(&chunk);
        }
        Ok(out.freeze())
    }

    async fn read_chunk_size(&mut self) -> Result<u64, HttpError> {
        // A chunk-size line is tiny; bound it independently of the head budget.
        let line = self.read_line(8 * 1024).await?;
        parse_chunk_size_line(&line)
    }

    async fn read_trailers(&mut self) -> Result<(), HttpError> {
        loop {
            let line = self
                .read_line(
                    self.limits
                        .max_head_bytes
                        .saturating_sub(self.trailer_bytes),
                )
                .await?;
            self.trailer_bytes = self.trailer_bytes.saturating_add(line.len() + 2);
            if self.trailer_bytes > self.limits.max_head_bytes {
                return Err(HttpError::LimitExceeded("max_head_bytes"));
            }
            if line.is_empty() {
                let fields = std::mem::take(&mut self.trailer_fields);
                self.trailer_bytes = 0;
                self.trailer_count = 0;
                self.trailers = (!fields.is_empty()).then_some(fields);
                return Ok(());
            }
            self.trailer_count += 1;
            if self.trailer_count > self.limits.max_headers {
                return Err(HttpError::LimitExceeded("max_headers"));
            }
            let (name, value) = parse_header_line(&line)?;
            if name == http::header::CONTENT_LENGTH
                || name == http::header::TRANSFER_ENCODING
                || name == http::header::HOST
                || name == http::header::TE
                || name == http::header::TRAILER
            {
                return Err(HttpError::Protocol("framing or routing field in trailers"));
            }
            self.trailer_fields.append(name, value);
        }
    }
}

fn parse_header_line(
    line: &[u8],
) -> Result<(http::header::HeaderName, http::header::HeaderValue), HttpError> {
    if matches!(line.first(), Some(b' ') | Some(b'\t')) {
        return Err(HttpError::Protocol("obsolete header line folding"));
    }
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or(HttpError::Protocol("header line has no colon"))?;
    let (name, rest) = line.split_at(colon);
    let value = &rest[1..];
    let name = http::header::HeaderName::from_bytes(name)
        .map_err(|_| HttpError::Protocol("invalid header name"))?;
    let value = http::header::HeaderValue::from_bytes(trim_ows(value))
        .map_err(|_| HttpError::Protocol("invalid header value"))?;
    Ok((name, value))
}

/// Parse an RFC 9112 §7.1 chunk-size line (without its trailing CRLF).
///
/// Enforces `chunk-size = 1*HEXDIG` with optional RFC 9112 §7.1.1 BWS only
/// immediately preceding `;` (never before the first hex digit, never `+`,
/// never trailing whitespace without `;`), and rejects control bytes (outside
/// HTAB) in any chunk extension.
fn parse_chunk_size_line(line: &[u8]) -> Result<u64, HttpError> {
    let digits = match line.iter().position(|&b| b == b';') {
        Some(semicolon) => {
            let ext = &line[semicolon + 1..];
            // Reject NUL, CR, LF, all other C0 control bytes outside HTAB, and DEL.
            if ext.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F) {
                return Err(HttpError::Protocol("invalid chunk extension"));
            }
            // RFC 9112 §7.1.1 permits BWS (SP / HTAB) before `;` only.
            trim_trailing_ows(&line[..semicolon])
        }
        None => line,
    };
    if digits.is_empty() || digits.len() > 16 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(HttpError::Protocol("invalid chunk size"));
    }
    let text =
        std::str::from_utf8(digits).map_err(|_| HttpError::Protocol("chunk size is not ASCII"))?;
    u64::from_str_radix(text, 16).map_err(|_| HttpError::Protocol("invalid chunk size"))
}

/// Trim trailing optional whitespace (SP / HTAB) only.
fn trim_trailing_ows(mut value: &[u8]) -> &[u8] {
    while matches!(value.last(), Some(b' ') | Some(b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}

/// Trim optional whitespace (SP / HTAB) from both ends, as RFC 9112 requires for
/// header values.
pub(crate) fn trim_ows(mut value: &[u8]) -> &[u8] {
    while matches!(value.first(), Some(b' ') | Some(b'\t')) {
        value = &value[1..];
    }
    while matches!(value.last(), Some(b' ') | Some(b'\t')) {
        value = &value[..value.len() - 1];
    }
    value
}

fn trim_ows_str(value: &str) -> &str {
    value.trim_matches([' ', '\t'])
}

/// RFC 9110 §5.6.2 `tchar` predicate for HTTP tokens and field names.
pub(crate) const fn is_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Parsed `Transfer-Encoding` field classification (RFC 9112 §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TransferEncoding {
    /// No `Transfer-Encoding` header field was present.
    None,
    /// Sole transfer coding is `chunked`.
    Chunked,
    /// Multiple transfer codings ending in a single `chunked` (e.g. `gzip, chunked`).
    OtherThenChunked,
    /// One or more transfer codings present, and `chunked` is not the final coding
    /// (e.g. `gzip` or `chunked, gzip`).
    NotChunkedFinal,
}

/// Strict incremental parser for `Transfer-Encoding` header values (RFC 9112 §6.1).
///
/// Rejects non-ASCII/`obs-text`, control characters, empty elements, non-token
/// coding names, parameters on `chunked`, and duplicate `chunked` codings.
#[derive(Debug, Default)]
pub(crate) struct TransferEncodingParser {
    present: bool,
    total_codings: usize,
    chunked_count: usize,
    has_other: bool,
    last_is_chunked: bool,
}

impl TransferEncodingParser {
    pub(crate) fn feed(&mut self, value: &[u8]) -> Result<(), HttpError> {
        self.present = true;
        if !value
            .iter()
            .all(|&b| (0x20..=0x7E).contains(&b) || b == b'\t')
        {
            return Err(HttpError::Protocol("invalid transfer-encoding"));
        }
        let text = std::str::from_utf8(value)
            .map_err(|_| HttpError::Protocol("invalid transfer-encoding"))?;
        for part in text.split(',') {
            let coding = trim_ows_str(part);
            if coding.is_empty() {
                return Err(HttpError::Protocol("invalid transfer-encoding"));
            }
            let (name, params) = match coding.split_once(';') {
                Some((name, params)) => (trim_ows_str(name), Some(params)),
                None => (coding, None),
            };
            if name.is_empty() || !name.bytes().all(is_tchar) {
                return Err(HttpError::Protocol("invalid transfer-encoding"));
            }
            self.total_codings += 1;
            if name.eq_ignore_ascii_case("chunked") {
                if params.is_some() {
                    return Err(HttpError::Protocol("invalid chunked transfer-encoding"));
                }
                self.chunked_count += 1;
                if self.chunked_count > 1 {
                    return Err(HttpError::Protocol("duplicate chunked transfer-encoding"));
                }
                self.last_is_chunked = true;
            } else {
                self.has_other = true;
                self.last_is_chunked = false;
            }
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<TransferEncoding, HttpError> {
        if !self.present {
            return Ok(TransferEncoding::None);
        }
        if self.total_codings == 0 {
            return Err(HttpError::Protocol("empty transfer-encoding"));
        }
        match (self.last_is_chunked, self.has_other) {
            (true, false) => Ok(TransferEncoding::Chunked),
            (true, true) => Ok(TransferEncoding::OtherThenChunked),
            (false, _) => Ok(TransferEncoding::NotChunkedFinal),
        }
    }
}

/// The framing headers, decomposed once for both roles.
///
/// Returns `(transfer_encoding, length)`. The *policy* — what to do with a message that
/// declares both, or with a body-less status — belongs to the role, because a
/// request and a response disagree about all of it. The parsing does not.
pub(crate) fn framing_headers(
    headers: &http::HeaderMap,
) -> Result<(TransferEncoding, Option<u64>), HttpError> {
    let mut te = TransferEncodingParser::default();
    for value in headers.get_all(http::header::TRANSFER_ENCODING) {
        te.feed(value.as_bytes())?;
    }
    Ok((te.finish()?, declared_length(headers)?))
}

/// Parse one `Content-Length` header value (which may be comma-separated) and
/// merge it into `declared`, rejecting non-digit syntax, overflow, or conflicts.
pub(crate) fn parse_content_length_value(
    value: &[u8],
    declared: &mut Option<u64>,
) -> Result<(), HttpError> {
    for part in value.split(|&byte| byte == b',') {
        let digits = trim_ows(part);
        if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
            return Err(HttpError::Protocol("invalid content-length"));
        }
        let length = digits
            .iter()
            .try_fold(0u64, |n, digit| {
                n.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
            })
            .ok_or(HttpError::Protocol("content-length overflow"))?;
        if declared
            .replace(length)
            .is_some_and(|previous| previous != length)
        {
            return Err(HttpError::Protocol("conflicting content-length headers"));
        }
    }
    Ok(())
}

/// Repeated and comma-combined values must all name the same decimal length.
pub(crate) fn declared_length(headers: &http::HeaderMap) -> Result<Option<u64>, HttpError> {
    let mut declared = None;
    for value in headers.get_all(http::header::CONTENT_LENGTH) {
        parse_content_length_value(value.as_bytes(), &mut declared)?;
    }
    Ok(declared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingress_limits_are_tighter_than_client_defaults() {
        let ingress = Limits::for_ingress();
        let default = Limits::default();
        assert!(ingress.max_head_bytes < default.max_head_bytes);
        assert!(ingress.max_headers < default.max_headers);
        assert!(ingress.max_chunk_bytes < default.max_chunk_bytes);
        assert!(ingress.max_body_bytes < default.max_body_bytes);
    }

    #[test]
    fn trim_ows_removes_only_optional_whitespace() {
        assert_eq!(trim_ows(b"  value \t"), b"value");
        assert_eq!(trim_ows(b"\t\tx"), b"x");
        assert_eq!(trim_ows(b""), b"");
        assert_eq!(trim_ows(b"a b"), b"a b");
    }

    #[test]
    fn framing_headers_reports_chunked_and_lengths() {
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::header::TRANSFER_ENCODING,
            http::HeaderValue::from_static("gzip, chunked"),
        );
        headers.append(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("5"),
        );
        let (te, length) = framing_headers(&headers).expect("valid length");
        assert_eq!(
            te,
            TransferEncoding::OtherThenChunked,
            "the chunked coding is final among several"
        );
        assert_eq!(length, Some(5));
    }

    #[test]
    fn framing_headers_refuses_conflicting_lengths() {
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("5"),
        );
        headers.append(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("6"),
        );
        assert!(framing_headers(&headers).is_err());
    }

    #[test]
    fn every_content_length_member_is_checked() {
        let mut headers = http::HeaderMap::new();
        for value in ["", "+1", "2,", "2, bogus", "18446744073709551616"] {
            headers.insert(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_static(value),
            );
            assert!(declared_length(&headers).is_err(), "{value:?}");
        }
        headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static("05, 5"),
        );
        assert_eq!(declared_length(&headers).expect("equal lengths"), Some(5));
    }

    #[test]
    fn chunk_size_grammar_rejects_plus_whitespace_and_ctl_extensions() {
        assert_eq!(parse_chunk_size_line(b"5").expect("valid"), 5);
        assert_eq!(parse_chunk_size_line(b"1a;ext=1").expect("valid ext"), 0x1a);
        // RFC 9112 §7.1.1 allows BWS before `;` only.
        assert_eq!(
            parse_chunk_size_line(b"a \t;ext=1\t2").expect("bws before semicolon"),
            0xa
        );
        for bad in [
            &b""[..],
            b"+5",
            b"-1",
            b" 5",
            b"\t5",
            b"5 ",
            b"5\t",
            b" 5;ext=1",
            b"1234567890abcdef0",
            b"5;ext=\x00",
            b"5;ext=\x01",
            b"5;ext=\x7f",
            b"5;ext=\r",
            b"5;ext=\n",
        ] {
            let err = parse_chunk_size_line(bad).expect_err("must reject");
            assert_eq!(err.class(), "protocol", "case {bad:?}");
        }
    }

    #[tokio::test]
    async fn read_line_enforces_max_even_on_single_fill() {
        let data = b"HTTP/1.1 200 OK this line is longer than max\r\n";
        let mut stream = Stream::new(&data[..], Limits::default(), &[]);
        let err = stream.read_line(16).await.expect_err("must enforce max");
        assert_eq!(err.class(), "limit");
    }

    #[tokio::test]
    async fn read_line_rejects_bare_cr() {
        for raw in [
            &b"HTTP/1.1 200 O\rK\r\n"[..],
            b"HTTP/1.1 200 OK\r\r\n",
            b"X-Test: a\rb\n",
        ] {
            let mut stream = Stream::new(raw, Limits::default(), &[]);
            let err = stream.read_line(1024).await.expect_err("bare CR must fail");
            assert_eq!(err.class(), "protocol", "case {raw:?}");
        }
    }

    #[tokio::test]
    async fn chunk_crlf_premature_eof_is_incomplete() {
        let data = b"3\r\nabc\r";
        let mut stream = Stream::new(&data[..], Limits::default(), &[]);
        stream.set_body(BodyKind::Chunked);
        let first = stream
            .read_body_chunk()
            .await
            .expect("chunk data")
            .expect("bytes");
        assert_eq!(&first[..], b"abc");
        let err = stream
            .read_body_chunk()
            .await
            .expect_err("premature EOF on chunk CRLF");
        assert_eq!(err.class(), "incomplete");
        assert!(err.is_retryable());
    }

    #[tokio::test]
    async fn chunked_trailer_reading_is_cancel_safe() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        /// Yields scripted chunks with a `Poll::Pending` gap between each piece.
        struct GatedReader {
            chunks: std::collections::VecDeque<&'static [u8]>,
            pending_next: bool,
        }

        impl AsyncRead for GatedReader {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                if self.pending_next {
                    self.pending_next = false;
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                if let Some(chunk) = self.chunks.pop_front() {
                    buf.put_slice(chunk);
                    self.pending_next = true;
                }
                Poll::Ready(Ok(()))
            }
        }

        let reader = GatedReader {
            chunks: std::collections::VecDeque::from([
                &b"5\r\nhello\r\n0\r\n"[..],
                &b"X-First: one\r\n"[..],
                &b"X-Second: two\r\n\r\n"[..],
            ]),
            pending_next: false,
        };
        let mut stream = Stream::new(reader, Limits::default(), &[]);
        stream.set_body(BodyKind::Chunked);

        let chunk = stream
            .read_body_chunk()
            .await
            .expect("chunk")
            .expect("payload");
        assert_eq!(&chunk[..], b"hello");

        // Poll once: consumes `0\r\n`, transitions to `BodyState::Trailers`,
        // hits `Poll::Pending` waiting for the first trailer line, then we DROP
        // the future to simulate `tokio::select!` cancellation.
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        {
            let mut fut = Box::pin(stream.read_body_chunk());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        }
        assert_eq!(stream.body, BodyState::Trailers);

        // Poll again: reads `X-First: one\r\n`, then hits `Poll::Pending`
        // before `X-Second: two\r\n\r\n`, and we cancel a SECOND time!
        {
            let mut fut = Box::pin(stream.read_body_chunk());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        }
        assert_eq!(stream.body, BodyState::Trailers);

        // Resuming must finish cleanly without parsing trailers as chunk sizes
        // and must preserve BOTH trailer headers.
        assert_eq!(stream.read_body_chunk().await.expect("end of body"), None);
        assert_eq!(stream.body, BodyState::Done);
        let trailers = stream.trailers.take().expect("trailers preserved");
        assert_eq!(trailers.get("x-first").unwrap(), "one");
        assert_eq!(trailers.get("x-second").unwrap(), "two");
    }
}
