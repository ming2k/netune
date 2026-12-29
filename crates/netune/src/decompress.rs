//! `Content-Encoding` decoding, streaming and bounded.
//!
//! A response body is decoded as it arrives, never buffered whole: the same code
//! path serves a 200-byte JSON reply and a minutes-long SSE stream. Decoders are
//! push-based, so `BodyStream` stays a chunk iterator and no synchronous
//! `Read`/`Write` bridge is needed.
//!
//! An encoding this client cannot decode is a **typed error**, never silently
//! compressed bytes handed to a caller that expects text.

use brotli::{BrotliDecompressStream, BrotliResult, BrotliState, HeapAlloc, HuffmanCode};

use crate::error::NetError;

/// Working buffer for one decode step. Large enough that a normal chunk is
/// produced in one pass, small enough that a hostile ratio cannot balloon it.
const SCRATCH: usize = 64 * 1024;

/// Decodes a body according to its `Content-Encoding`.
pub struct Decoder(DecoderInner);

enum DecoderInner {
    Identity,
    Gzip(Box<Gzip>),
    Brotli(Box<Brotli>),
}

impl std::fmt::Debug for Decoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The decoder state is opaque; the variant is what a trace or an error
        // message needs.
        f.write_str(match &self.0 {
            DecoderInner::Identity => "Decoder(Identity)",
            DecoderInner::Gzip(_) => "Decoder(Gzip)",
            DecoderInner::Brotli(_) => "Decoder(Brotli)",
        })
    }
}

impl Decoder {
    /// Construct an uncompressed pass-through decoder (`identity`).
    pub const fn identity() -> Self {
        Self(DecoderInner::Identity)
    }

    /// Whether this decoder passes bytes through without decompression.
    pub const fn is_identity(&self) -> bool {
        matches!(self.0, DecoderInner::Identity)
    }

    /// Build the decoder for an encoding header value (case-insensitive per RFC 9110 §8.4).
    pub fn from_encoding(encoding: Option<&str>) -> Result<Self, NetError> {
        let Some(value) = encoding.map(str::trim).filter(|value| !value.is_empty()) else {
            return Ok(Self::identity());
        };
        if value.eq_ignore_ascii_case("identity") {
            Ok(Self::identity())
        } else if value.eq_ignore_ascii_case("gzip") || value.eq_ignore_ascii_case("x-gzip") {
            Ok(Self(DecoderInner::Gzip(Box::new(Gzip::new()))))
        } else if value.eq_ignore_ascii_case("br") {
            Ok(Self(DecoderInner::Brotli(Box::new(Brotli::new()))))
        } else {
            Err(NetError::UnsupportedEncoding(value.to_ascii_lowercase()))
        }
    }

    /// Feed raw body bytes, appending at most `limit` decoded bytes to `out`.
    ///
    /// `limit` is the remaining decoded-body budget, not the size of `out`.
    /// The decoder checks it before every append, so a single compressed
    /// chunk cannot expand past the caller's bound.
    pub fn push(&mut self, input: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<(), NetError> {
        match &mut self.0 {
            DecoderInner::Identity => {
                if input.len() > limit {
                    return Err(limit_exceeded());
                }
                out.extend_from_slice(input);
            }
            DecoderInner::Gzip(decoder) => decoder.push(input, out, limit)?,
            DecoderInner::Brotli(decoder) => decoder.push(input, out, limit)?,
        }
        Ok(())
    }

    /// Finish the stream. A truncated stream is an error, not a short body.
    pub fn finish(&mut self, out: &mut Vec<u8>, limit: usize) -> Result<(), NetError> {
        match &mut self.0 {
            DecoderInner::Identity => Ok(()),
            DecoderInner::Gzip(decoder) => decoder.finish(out, limit),
            DecoderInner::Brotli(decoder) => decoder.finish(out, limit),
        }
    }
}

fn limit_exceeded() -> NetError {
    NetError::Decode("decoded body exceeded the configured limit".into())
}

/// Streaming gzip (RFC 1952) decoder supporting concatenated multi-member streams.
#[derive(Debug)]
struct Gzip {
    inner: flate2::Decompress,
    scratch: Vec<u8>,
    member_ended: bool,
    saw_input: bool,
}

impl Gzip {
    fn new() -> Self {
        // Window bits 15 + gzip header wrapper.
        Self {
            inner: flate2::Decompress::new_gzip(15),
            scratch: vec![0; SCRATCH],
            member_ended: false,
            saw_input: false,
        }
    }

    fn push(
        &mut self,
        mut input: &[u8],
        out: &mut Vec<u8>,
        mut limit: usize,
    ) -> Result<(), NetError> {
        while !input.is_empty() {
            if self.member_ended {
                // RFC 1952 §2.2: a gzip stream may consist of multiple
                // concatenated members; reset the decompressor for the next one.
                self.inner.reset(false);
                self.inner = flate2::Decompress::new_gzip(15);
                self.member_ended = false;
            }
            self.saw_input = true;
            let before_in = self.inner.total_in();
            let before_out = self.inner.total_out();
            let status = self
                .inner
                .decompress(input, &mut self.scratch, flate2::FlushDecompress::None)
                .map_err(|error| NetError::Decode(format!("gzip: {error}")))?;
            let consumed = (self.inner.total_in() - before_in) as usize;
            let produced = (self.inner.total_out() - before_out) as usize;
            if produced > limit {
                return Err(limit_exceeded());
            }
            out.extend_from_slice(&self.scratch[..produced]);
            limit -= produced;
            input = &input[consumed..];
            if status == flate2::Status::StreamEnd {
                self.member_ended = true;
                continue;
            }
            if consumed == 0 && produced == 0 {
                // No forward progress: the input needs more bytes than we have.
                break;
            }
        }
        Ok(())
    }

    fn finish(&mut self, out: &mut Vec<u8>, mut limit: usize) -> Result<(), NetError> {
        if self.member_ended {
            return Ok(());
        }
        if !self.saw_input {
            return Err(NetError::Decode("gzip: empty stream".into()));
        }
        loop {
            let before_in = self.inner.total_in();
            let before_out = self.inner.total_out();
            let status = self
                .inner
                .decompress(&[], &mut self.scratch, flate2::FlushDecompress::Finish)
                .map_err(|error| NetError::Decode(format!("gzip: {error}")))?;
            let consumed = (self.inner.total_in() - before_in) as usize;
            let produced = (self.inner.total_out() - before_out) as usize;
            if produced > limit {
                return Err(limit_exceeded());
            }
            out.extend_from_slice(&self.scratch[..produced]);
            limit -= produced;
            if status == flate2::Status::StreamEnd {
                self.member_ended = true;
                return Ok(());
            }
            if consumed == 0 && produced == 0 {
                return Err(NetError::Decode("gzip: stream ended mid-member".into()));
            }
        }
    }
}

/// Streaming brotli decoder.
struct Brotli {
    state: BrotliState<HeapAlloc<u8>, HeapAlloc<u32>, HeapAlloc<HuffmanCode>>,
    scratch: Vec<u8>,
    finished: bool,
}

impl Brotli {
    fn new() -> Self {
        Self {
            state: BrotliState::new(
                HeapAlloc::<u8>::default(),
                HeapAlloc::<u32>::default(),
                HeapAlloc::<HuffmanCode>::default(),
            ),
            scratch: vec![0; SCRATCH],
            finished: false,
        }
    }

    fn push(&mut self, input: &[u8], out: &mut Vec<u8>, mut limit: usize) -> Result<(), NetError> {
        let mut consumed = 0usize;
        loop {
            let mut available_in = input.len() - consumed;
            let mut input_offset = 0usize;
            let mut available_out = self.scratch.len();
            let mut output_offset = 0usize;
            let mut total_out = 0usize;
            let result = BrotliDecompressStream(
                &mut available_in,
                &mut input_offset,
                &input[consumed..],
                &mut available_out,
                &mut output_offset,
                &mut self.scratch,
                &mut total_out,
                &mut self.state,
            );
            if output_offset > limit {
                return Err(limit_exceeded());
            }
            out.extend_from_slice(&self.scratch[..output_offset]);
            limit -= output_offset;
            consumed += input_offset;
            match result {
                BrotliResult::NeedsMoreOutput if output_offset > 0 => continue,
                BrotliResult::NeedsMoreOutput => break,
                BrotliResult::NeedsMoreInput => break,
                BrotliResult::ResultSuccess => {
                    self.finished = true;
                    break;
                }
                BrotliResult::ResultFailure => {
                    return Err(NetError::Decode("brotli: corrupt stream".into()));
                }
            }
        }
        Ok(())
    }

    fn finish(&mut self, out: &mut Vec<u8>, limit: usize) -> Result<(), NetError> {
        if self.finished {
            return Ok(());
        }
        self.push(&[], out, limit)?;
        if self.finished {
            Ok(())
        } else {
            Err(NetError::Decode("brotli: stream ended mid-frame".into()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).expect("compress");
        encoder.finish().expect("finish")
    }

    fn brotli(data: &[u8]) -> Vec<u8> {
        let mut writer = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
        writer.write_all(data).expect("compress");
        writer.flush().expect("flush");
        writer.into_inner()
    }

    fn decode(encoding: Option<&str>, input: &[u8], chunk: usize) -> Vec<u8> {
        let mut decoder = Decoder::from_encoding(encoding).expect("decoder");
        let mut out = Vec::new();
        for part in input.chunks(chunk) {
            decoder.push(part, &mut out, usize::MAX).expect("push");
        }
        decoder.finish(&mut out, usize::MAX).expect("finish");
        out
    }

    #[test]
    fn identity_passes_bytes_through() {
        let data = b"hello world";
        assert_eq!(decode(None, data, 3), data);
        assert_eq!(decode(Some("identity"), data, 3), data);
        assert_eq!(decode(Some(""), data, 3), data);
    }

    #[test]
    fn gzip_round_trips_at_any_chunk_boundary() {
        let data = "data: the quick brown fox\n".repeat(500).into_bytes();
        let compressed = gzip(&data);
        for chunk in [1, 7, 64, 4096, compressed.len()] {
            assert_eq!(
                decode(Some("gzip"), &compressed, chunk),
                data,
                "chunk {chunk}"
            );
        }
    }

    #[test]
    fn brotli_round_trips_at_any_chunk_boundary() {
        let data = "data: the quick brown fox\n".repeat(500).into_bytes();
        let compressed = brotli(&data);
        for chunk in [1, 7, 64, 4096, compressed.len()] {
            assert_eq!(
                decode(Some("br"), &compressed, chunk),
                data,
                "chunk {chunk}"
            );
        }
    }

    #[test]
    fn a_truncated_stream_is_an_error_not_a_short_body() {
        let data = "some content".repeat(100).into_bytes();
        for (encoding, mut compressed) in [(Some("gzip"), gzip(&data)), (Some("br"), brotli(&data))]
        {
            compressed.truncate(compressed.len() / 2);
            let mut decoder = Decoder::from_encoding(encoding).expect("decoder");
            let mut out = Vec::new();
            let pushed = decoder.push(&compressed, &mut out, usize::MAX);
            let finished = pushed.and_then(|()| decoder.finish(&mut out, usize::MAX));
            assert!(finished.is_err(), "{encoding:?} must not report success");
        }
    }

    #[test]
    fn a_compressed_chunk_cannot_expand_past_the_budget() {
        let data = vec![b'q'; 1_000_000];
        for (encoding, compressed) in [(Some("gzip"), gzip(&data)), (Some("br"), brotli(&data))] {
            let mut decoder = Decoder::from_encoding(encoding).expect("decoder");
            let mut out = Vec::new();
            let error = decoder
                .push(&compressed, &mut out, 1024)
                .expect_err("the decoded budget must reject the expansion");
            assert_eq!(error.class(), "decode");
            assert!(
                out.len() <= 1024,
                "the decoder appended past the budget before failing"
            );
        }
    }

    #[test]
    fn an_unknown_encoding_is_refused_rather_than_passed_through() {
        let error = Decoder::from_encoding(Some("zstd")).expect_err("unsupported");
        assert_eq!(error.class(), "encoding");
        assert!(!error.is_retryable());
    }

    #[test]
    fn encoding_names_are_matched_case_insensitively_and_multi_member_gzip_decodes() {
        let mut combined = gzip(b"first member ");
        combined.extend_from_slice(&gzip(b"second member"));
        for chunk in [1, 5, 19, combined.len()] {
            assert_eq!(
                decode(Some("GZIP"), &combined, chunk),
                b"first member second member",
                "chunk {chunk}"
            );
        }
        assert_eq!(decode(Some("Br"), &brotli(b"hello"), 2), b"hello");
        assert_eq!(decode(Some("IDENTITY"), b"plain", 2), b"plain");
    }
}
