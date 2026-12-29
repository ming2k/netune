// SPDX-License-Identifier: MIT

//! QUIC frame codec (RFC 9000 Section 19, RFC 9221 for DATAGRAM).

use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::error::WireError;
use super::varint;

/// Default ceiling for a frame payload we are willing to retain.
pub const MAX_FRAME_PAYLOAD: usize = 1 << 20;

/// ACK ECN counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EcnCounts {
    /// Count of packets received with the ECT(0) codepoint.
    pub ect0: u64,
    /// Count of packets received with the ECT(1) codepoint.
    pub ect1: u64,
    /// Count of packets received with the ECN-CE codepoint.
    pub ce: u64,
}

/// One gap/range pair in an ACK frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckRange {
    /// Number of unacknowledged packets preceding this range, minus one.
    pub gap: u64,
    /// Number of contiguous acknowledged packets in this range, minus one.
    pub range: u64,
}

/// ACK frame payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckFrame {
    /// Largest packet number being acknowledged.
    pub largest_acknowledged: u64,
    /// Delay between receipt of `largest_acknowledged` and sending the ACK, encoded per `ack_delay_exponent`.
    pub ack_delay: u64,
    /// Number of contiguous packets below `largest_acknowledged` being acknowledged, minus one.
    pub first_ack_range: u64,
    /// Additional gap/range pairs for lower acknowledged packet numbers.
    pub ranges: Vec<AckRange>,
    /// Optional ECN counts when the frame type is `0x03`.
    pub ecn: Option<EcnCounts>,
}

/// A QUIC frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// `PADDING` frame (`0x00`), coalescing consecutive zero bytes.
    Padding {
        /// Number of contiguous padding bytes.
        len: usize,
    },
    /// `PING` frame (`0x01`).
    Ping,
    /// `ACK` frame (`0x02` or `0x03`).
    Ack(AckFrame),
    /// `RESET_STREAM` frame (`0x04`).
    ResetStream {
        /// ID of the stream being abruptly terminated.
        stream_id: u64,
        /// Application protocol error code indicating why the stream is closed.
        error_code: u64,
        /// Final byte offset sent on the stream.
        final_size: u64,
    },
    /// `RESET_STREAM_AT` frame (`0x24`) for reliable partial stream reset.
    ResetStreamAt {
        /// ID of the stream being reset.
        stream_id: u64,
        /// Application protocol error code.
        error_code: u64,
        /// Final byte offset sent on the stream.
        final_size: u64,
        /// Byte offset up to which data must still be delivered reliably.
        reliable_size: u64,
    },
    /// `STOP_SENDING` frame (`0x05`).
    StopSending {
        /// ID of the stream to stop transmitting.
        stream_id: u64,
        /// Application protocol error code explaining why the stream is no longer needed.
        error_code: u64,
    },
    /// `CRYPTO` frame (`0x06`) carrying TLS handshake data.
    Crypto {
        /// Byte offset in the cryptographic handshake stream.
        offset: u64,
        /// Handshake payload bytes.
        data: Bytes,
    },
    /// `NEW_TOKEN` frame (`0x07`) carrying an address-validation token.
    NewToken {
        /// Opaque token bytes issued by the server.
        token: Bytes,
    },
    /// `STREAM` frame (`0x08..=0x0f`).
    Stream {
        /// ID of the stream carrying this data.
        stream_id: u64,
        /// Byte offset of `data` within the stream.
        offset: u64,
        /// Whether this frame marks the end of the stream.
        fin: bool,
        /// Stream payload bytes.
        data: Bytes,
    },
    /// `MAX_DATA` frame (`0x10`) advertising the connection-level data limit.
    MaxData(u64),
    /// `MAX_STREAM_DATA` frame (`0x11`) advertising a stream-level data limit.
    MaxStreamData {
        /// Target stream ID.
        stream_id: u64,
        /// Maximum cumulative byte offset permitted on the stream.
        maximum: u64,
    },
    /// `MAX_STREAMS` frame (`0x12` for bidirectional, `0x13` for unidirectional).
    MaxStreams {
        /// `true` for bidirectional streams, `false` for unidirectional streams.
        bidi: bool,
        /// Maximum cumulative number of streams of this directionality allowed.
        maximum: u64,
    },
    /// `DATA_BLOCKED` frame (`0x14`) indicating connection-level flow control blocking at this limit.
    DataBlocked(u64),
    /// `STREAM_DATA_BLOCKED` frame (`0x15`).
    StreamDataBlocked {
        /// Blocked stream ID.
        stream_id: u64,
        /// Stream data limit at which transmission is blocked.
        maximum: u64,
    },
    /// `STREAMS_BLOCKED` frame (`0x16` for bidirectional, `0x17` for unidirectional).
    StreamsBlocked {
        /// `true` for bidirectional streams, `false` for unidirectional streams.
        bidi: bool,
        /// Stream count limit at which opening new streams is blocked.
        maximum: u64,
    },
    /// `NEW_CONNECTION_ID` frame (`0x18`).
    NewConnectionId {
        /// Sequence number assigned to this connection ID.
        sequence: u64,
        /// Connection IDs with sequence numbers below this value must be retired.
        retire_prior_to: u64,
        /// Issued connection ID bytes (1..=20 bytes).
        connection_id: Vec<u8>,
        /// 16-byte stateless reset token associated with this connection ID.
        reset_token: [u8; 16],
    },
    /// `RETIRE_CONNECTION_ID` frame (`0x19`) retiring the connection ID with this sequence number.
    RetireConnectionId(u64),
    /// `PATH_CHALLENGE` frame (`0x1a`) carrying an 8-byte challenge payload.
    PathChallenge([u8; 8]),
    /// `PATH_RESPONSE` frame (`0x1b`) echoing the 8-byte challenge payload.
    PathResponse([u8; 8]),
    /// Transport-layer `CONNECTION_CLOSE` frame (`0x1c`).
    ConnectionCloseTransport {
        /// QUIC transport error code.
        error_code: u64,
        /// Frame type that triggered the error, or `0` if unknown/unspecified.
        frame_type: u64,
        /// UTF-8 diagnostic reason phrase.
        reason: Bytes,
    },
    /// Application-layer `CONNECTION_CLOSE` frame (`0x1d`).
    ConnectionCloseApplication {
        /// Application protocol error code.
        error_code: u64,
        /// UTF-8 diagnostic reason phrase.
        reason: Bytes,
    },
    /// `HANDSHAKE_DONE` frame (`0x1e`).
    HandshakeDone,
    /// RFC 9221 `DATAGRAM` frame (`0x30` or `0x31`).
    Datagram {
        /// Unreliable datagram payload bytes.
        data: Bytes,
    },
}

impl Frame {
    /// The number of bytes this frame encodes to, without allocating.
    pub(crate) fn encoded_len(&self) -> Result<usize, WireError> {
        fn vi(v: u64) -> Result<usize, WireError> {
            if v > varint::MAX {
                return Err(WireError::IntegerOverflow);
            }
            Ok(varint::encoded_len(v))
        }
        fn bytes_len(data: &[u8]) -> Result<usize, WireError> {
            if data.len() > MAX_FRAME_PAYLOAD {
                return Err(WireError::FieldTooLarge("frame data", MAX_FRAME_PAYLOAD));
            }
            Ok(vi(data.len() as u64)? + data.len())
        }
        match self {
            Self::Padding { len } => {
                if *len == 0 {
                    return Err(WireError::InvalidFrame(
                        "PADDING must contain at least one byte".to_string(),
                    ));
                }
                Ok(*len)
            }
            Self::Ping | Self::HandshakeDone => Ok(1),
            Self::Ack(ack) => {
                if ack.first_ack_range > ack.largest_acknowledged {
                    return Err(WireError::InvalidFrame(
                        "ACK first range exceeds largest acknowledged".to_string(),
                    ));
                }
                let mut total = 1
                    + vi(ack.largest_acknowledged)?
                    + vi(ack.ack_delay)?
                    + vi(ack.ranges.len() as u64)?
                    + vi(ack.first_ack_range)?;
                for range in &ack.ranges {
                    total += vi(range.gap)? + vi(range.range)?;
                }
                if let Some(ecn) = ack.ecn {
                    total += vi(ecn.ect0)? + vi(ecn.ect1)? + vi(ecn.ce)?;
                }
                Ok(total)
            }
            Self::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => Ok(1 + vi(*stream_id)? + vi(*error_code)? + vi(*final_size)?),
            Self::ResetStreamAt {
                stream_id,
                error_code,
                final_size,
                reliable_size,
            } => {
                Ok(1 + vi(*stream_id)? + vi(*error_code)? + vi(*final_size)? + vi(*reliable_size)?)
            }
            Self::StopSending {
                stream_id,
                error_code,
            } => Ok(1 + vi(*stream_id)? + vi(*error_code)?),
            Self::Crypto { offset, data } => Ok(1 + vi(*offset)? + bytes_len(data)?),
            Self::NewToken { token } => {
                if token.is_empty() {
                    return Err(WireError::InvalidFrame(
                        "NEW_TOKEN token must not be empty".to_string(),
                    ));
                }
                Ok(1 + bytes_len(token)?)
            }
            Self::Stream {
                stream_id,
                offset,
                data,
                ..
            } => {
                let offset_len = if *offset != 0 { vi(*offset)? } else { 0 };
                Ok(1 + vi(*stream_id)? + offset_len + bytes_len(data)?)
            }
            Self::MaxData(v) | Self::DataBlocked(v) | Self::RetireConnectionId(v) => {
                Ok(1 + vi(*v)?)
            }
            Self::MaxStreamData { stream_id, maximum }
            | Self::StreamDataBlocked { stream_id, maximum } => {
                Ok(1 + vi(*stream_id)? + vi(*maximum)?)
            }
            Self::MaxStreams { maximum, .. } | Self::StreamsBlocked { maximum, .. } => {
                if *maximum > (1 << 60) {
                    return Err(WireError::InvalidFrame(
                        "stream limit exceeds 2^60".to_string(),
                    ));
                }
                Ok(1 + vi(*maximum)?)
            }
            Self::NewConnectionId {
                sequence,
                retire_prior_to,
                connection_id,
                ..
            } => {
                if !(1..=20).contains(&connection_id.len()) {
                    return Err(WireError::InvalidFrame(
                        "connection ID length must be 1..=20".to_string(),
                    ));
                }
                if retire_prior_to > sequence {
                    return Err(WireError::InvalidFrame(
                        "retire_prior_to exceeds sequence".to_string(),
                    ));
                }
                Ok(1 + vi(*sequence)? + vi(*retire_prior_to)? + 1 + connection_id.len() + 16)
            }
            Self::PathChallenge(_) | Self::PathResponse(_) => Ok(1 + 8),
            Self::ConnectionCloseTransport {
                error_code,
                frame_type,
                reason,
            } => Ok(1 + vi(*error_code)? + vi(*frame_type)? + bytes_len(reason)?),
            Self::ConnectionCloseApplication { error_code, reason } => {
                Ok(1 + vi(*error_code)? + bytes_len(reason)?)
            }
            Self::Datagram { data } => Ok(1 + bytes_len(data)?),
        }
    }

    /// Decode one frame from `buf`. STREAM and DATAGRAM frames without a length
    /// consume the rest of the packet.
    pub fn decode(buf: &mut &[u8]) -> Result<Self, WireError> {
        let ty = varint::decode(buf)?;
        match ty {
            0x00 => {
                let mut len = 1usize;
                while buf.first() == Some(&0) {
                    buf.advance(1);
                    len += 1;
                }
                Ok(Self::Padding { len })
            }
            0x01 => Ok(Self::Ping),
            0x02 | 0x03 => decode_ack(buf, ty == 0x03),
            0x04 => Ok(Self::ResetStream {
                stream_id: varint::decode(buf)?,
                error_code: varint::decode(buf)?,
                final_size: varint::decode(buf)?,
            }),
            0x24 => Ok(Self::ResetStreamAt {
                stream_id: varint::decode(buf)?,
                error_code: varint::decode(buf)?,
                final_size: varint::decode(buf)?,
                reliable_size: varint::decode(buf)?,
            }),
            0x05 => Ok(Self::StopSending {
                stream_id: varint::decode(buf)?,
                error_code: varint::decode(buf)?,
            }),
            0x06 => {
                let offset = varint::decode(buf)?;
                let data = read_bytes(buf, "CRYPTO data")?;
                Ok(Self::Crypto { offset, data })
            }
            0x07 => {
                let token = read_bytes(buf, "NEW_TOKEN token")?;
                if token.is_empty() {
                    return Err(WireError::InvalidFrame(
                        "NEW_TOKEN token must not be empty".to_string(),
                    ));
                }
                Ok(Self::NewToken { token })
            }
            0x08..=0x0f => {
                let stream_id = varint::decode(buf)?;
                let offset = if ty & 0x04 != 0 {
                    varint::decode(buf)?
                } else {
                    0
                };
                let data = if ty & 0x02 != 0 {
                    read_bytes(buf, "STREAM data")?
                } else {
                    take_rest(buf)
                };
                Ok(Self::Stream {
                    stream_id,
                    offset,
                    fin: ty & 0x01 != 0,
                    data,
                })
            }
            0x10 => Ok(Self::MaxData(varint::decode(buf)?)),
            0x11 => Ok(Self::MaxStreamData {
                stream_id: varint::decode(buf)?,
                maximum: varint::decode(buf)?,
            }),
            0x12 | 0x13 => {
                let maximum = varint::decode(buf)?;
                if maximum > (1 << 60) {
                    return Err(WireError::InvalidFrame(
                        "MAX_STREAMS exceeds 2^60".to_string(),
                    ));
                }
                Ok(Self::MaxStreams {
                    bidi: ty == 0x12,
                    maximum,
                })
            }
            0x14 => Ok(Self::DataBlocked(varint::decode(buf)?)),
            0x15 => Ok(Self::StreamDataBlocked {
                stream_id: varint::decode(buf)?,
                maximum: varint::decode(buf)?,
            }),
            0x16 | 0x17 => {
                let maximum = varint::decode(buf)?;
                if maximum > (1 << 60) {
                    return Err(WireError::InvalidFrame(
                        "STREAMS_BLOCKED exceeds 2^60".to_string(),
                    ));
                }
                Ok(Self::StreamsBlocked {
                    bidi: ty == 0x16,
                    maximum,
                })
            }
            0x18 => {
                let sequence = varint::decode(buf)?;
                let retire_prior_to = varint::decode(buf)?;
                if retire_prior_to > sequence {
                    return Err(WireError::InvalidFrame(
                        "NEW_CONNECTION_ID retire_prior_to exceeds sequence".to_string(),
                    ));
                }
                // RFC 9000 §19.15: Length is a single unsigned byte, not a varint.
                let cid_len = usize::from(buf.try_get_u8().map_err(|_| WireError::UnexpectedEnd)?);
                if !(1..=20).contains(&cid_len) {
                    return Err(WireError::InvalidFrame(
                        "NEW_CONNECTION_ID length must be 1..=20".to_string(),
                    ));
                }
                let connection_id = read_exact(buf, cid_len, "connection ID")?.to_vec();
                let mut reset_token = [0u8; 16];
                reset_token.copy_from_slice(read_exact(buf, 16, "reset token")?);
                Ok(Self::NewConnectionId {
                    sequence,
                    retire_prior_to,
                    connection_id,
                    reset_token,
                })
            }
            0x19 => Ok(Self::RetireConnectionId(varint::decode(buf)?)),
            0x1a => Ok(Self::PathChallenge(read_array(buf)?)),
            0x1b => Ok(Self::PathResponse(read_array(buf)?)),
            0x1c => {
                let error_code = varint::decode(buf)?;
                let frame_type = varint::decode(buf)?;
                let reason = read_reason(buf)?;
                Ok(Self::ConnectionCloseTransport {
                    error_code,
                    frame_type,
                    reason,
                })
            }
            0x1d => {
                let error_code = varint::decode(buf)?;
                let reason = read_reason(buf)?;
                Ok(Self::ConnectionCloseApplication { error_code, reason })
            }
            0x1e => Ok(Self::HandshakeDone),
            0x30 | 0x31 => {
                let data = if ty == 0x31 {
                    read_bytes(buf, "DATAGRAM data")?
                } else {
                    take_rest(buf)
                };
                Ok(Self::Datagram { data })
            }
            _ => Err(WireError::UnknownFrame(ty)),
        }
    }

    /// Append the frame to `out`.
    pub fn encode(&self, out: &mut BytesMut) -> Result<(), WireError> {
        match self {
            Self::Padding { len } => {
                if *len == 0 {
                    return Err(WireError::InvalidFrame(
                        "PADDING must contain at least one byte".to_string(),
                    ));
                }
                out.resize(out.len() + len, 0);
            }
            Self::Ping => varint::encode(out, 0x01)?,
            Self::Ack(ack) => encode_ack(out, ack)?,
            Self::ResetStream {
                stream_id,
                error_code,
                final_size,
            } => {
                varint::encode(out, 0x04)?;
                varint::encode(out, *stream_id)?;
                varint::encode(out, *error_code)?;
                varint::encode(out, *final_size)?;
            }
            Self::ResetStreamAt {
                stream_id,
                error_code,
                final_size,
                reliable_size,
            } => {
                varint::encode(out, 0x24)?;
                varint::encode(out, *stream_id)?;
                varint::encode(out, *error_code)?;
                varint::encode(out, *final_size)?;
                varint::encode(out, *reliable_size)?;
            }
            Self::StopSending {
                stream_id,
                error_code,
            } => {
                varint::encode(out, 0x05)?;
                varint::encode(out, *stream_id)?;
                varint::encode(out, *error_code)?;
            }
            Self::Crypto { offset, data } => {
                varint::encode(out, 0x06)?;
                varint::encode(out, *offset)?;
                encode_bytes(out, data)?;
            }
            Self::NewToken { token } => {
                if token.is_empty() {
                    return Err(WireError::InvalidFrame(
                        "NEW_TOKEN token must not be empty".to_string(),
                    ));
                }
                varint::encode(out, 0x07)?;
                encode_bytes(out, token)?;
            }
            Self::Stream {
                stream_id,
                offset,
                fin,
                data,
            } => {
                let mut ty = 0x08 | 0x02;
                if *offset != 0 {
                    ty |= 0x04;
                }
                if *fin {
                    ty |= 0x01;
                }
                varint::encode(out, ty)?;
                varint::encode(out, *stream_id)?;
                if *offset != 0 {
                    varint::encode(out, *offset)?;
                }
                encode_bytes(out, data)?;
            }
            Self::MaxData(maximum) => {
                varint::encode(out, 0x10)?;
                varint::encode(out, *maximum)?;
            }
            Self::MaxStreamData { stream_id, maximum } => {
                varint::encode(out, 0x11)?;
                varint::encode(out, *stream_id)?;
                varint::encode(out, *maximum)?;
            }
            Self::MaxStreams { bidi, maximum } => {
                if *maximum > (1 << 60) {
                    return Err(WireError::InvalidFrame(
                        "MAX_STREAMS exceeds 2^60".to_string(),
                    ));
                }
                varint::encode(out, if *bidi { 0x12 } else { 0x13 })?;
                varint::encode(out, *maximum)?;
            }
            Self::DataBlocked(maximum) => {
                varint::encode(out, 0x14)?;
                varint::encode(out, *maximum)?;
            }
            Self::StreamDataBlocked { stream_id, maximum } => {
                varint::encode(out, 0x15)?;
                varint::encode(out, *stream_id)?;
                varint::encode(out, *maximum)?;
            }
            Self::StreamsBlocked { bidi, maximum } => {
                if *maximum > (1 << 60) {
                    return Err(WireError::InvalidFrame(
                        "STREAMS_BLOCKED exceeds 2^60".to_string(),
                    ));
                }
                varint::encode(out, if *bidi { 0x16 } else { 0x17 })?;
                varint::encode(out, *maximum)?;
            }
            Self::NewConnectionId {
                sequence,
                retire_prior_to,
                connection_id,
                reset_token,
            } => {
                if !(1..=20).contains(&connection_id.len()) {
                    return Err(WireError::InvalidFrame(
                        "connection ID length must be 1..=20".to_string(),
                    ));
                }
                if retire_prior_to > sequence {
                    return Err(WireError::InvalidFrame(
                        "retire_prior_to exceeds sequence".to_string(),
                    ));
                }
                varint::encode(out, 0x18)?;
                varint::encode(out, *sequence)?;
                varint::encode(out, *retire_prior_to)?;
                out.put_u8(connection_id.len() as u8);
                out.put_slice(connection_id);
                out.put_slice(reset_token);
            }
            Self::RetireConnectionId(sequence) => {
                varint::encode(out, 0x19)?;
                varint::encode(out, *sequence)?;
            }
            Self::PathChallenge(data) => {
                varint::encode(out, 0x1a)?;
                out.put_slice(data);
            }
            Self::PathResponse(data) => {
                varint::encode(out, 0x1b)?;
                out.put_slice(data);
            }
            Self::ConnectionCloseTransport {
                error_code,
                frame_type,
                reason,
            } => {
                varint::encode(out, 0x1c)?;
                varint::encode(out, *error_code)?;
                varint::encode(out, *frame_type)?;
                encode_bytes(out, reason)?;
            }
            Self::ConnectionCloseApplication { error_code, reason } => {
                varint::encode(out, 0x1d)?;
                varint::encode(out, *error_code)?;
                encode_bytes(out, reason)?;
            }
            Self::HandshakeDone => varint::encode(out, 0x1e)?,
            Self::Datagram { data } => {
                varint::encode(out, 0x31)?;
                encode_bytes(out, data)?;
            }
        }
        Ok(())
    }
}

fn decode_ack(buf: &mut &[u8], ecn: bool) -> Result<Frame, WireError> {
    let largest_acknowledged = varint::decode(buf)?;
    let ack_delay = varint::decode(buf)?;
    let range_count =
        usize::try_from(varint::decode(buf)?).map_err(|_| WireError::IntegerOverflow)?;
    let first_ack_range = varint::decode(buf)?;
    if first_ack_range > largest_acknowledged {
        return Err(WireError::InvalidFrame(
            "ACK first range exceeds largest acknowledged".to_string(),
        ));
    }
    let mut smallest = largest_acknowledged - first_ack_range;
    let mut ranges = Vec::with_capacity(range_count.min(1024));
    for _ in 0..range_count {
        let gap = varint::decode(buf)?;
        let range = varint::decode(buf)?;
        let gap_step = gap.checked_add(2).ok_or_else(|| {
            WireError::InvalidFrame("ACK range gap overflows packet number".to_string())
        })?;
        let next_largest = smallest.checked_sub(gap_step).ok_or_else(|| {
            WireError::InvalidFrame("ACK range underflows packet number 0".to_string())
        })?;
        smallest = next_largest.checked_sub(range).ok_or_else(|| {
            WireError::InvalidFrame("ACK range width underflows packet number 0".to_string())
        })?;
        ranges.push(AckRange { gap, range });
    }
    let ecn = if ecn {
        Some(EcnCounts {
            ect0: varint::decode(buf)?,
            ect1: varint::decode(buf)?,
            ce: varint::decode(buf)?,
        })
    } else {
        None
    };
    Ok(Frame::Ack(AckFrame {
        largest_acknowledged,
        ack_delay,
        first_ack_range,
        ranges,
        ecn,
    }))
}

fn encode_ack(out: &mut BytesMut, ack: &AckFrame) -> Result<(), WireError> {
    if ack.first_ack_range > ack.largest_acknowledged {
        return Err(WireError::InvalidFrame(
            "ACK first range exceeds largest acknowledged".to_string(),
        ));
    }
    varint::encode(out, if ack.ecn.is_some() { 0x03 } else { 0x02 })?;
    varint::encode(out, ack.largest_acknowledged)?;
    varint::encode(out, ack.ack_delay)?;
    varint::encode(out, ack.ranges.len() as u64)?;
    varint::encode(out, ack.first_ack_range)?;
    for range in &ack.ranges {
        varint::encode(out, range.gap)?;
        varint::encode(out, range.range)?;
    }
    if let Some(ecn) = ack.ecn {
        varint::encode(out, ecn.ect0)?;
        varint::encode(out, ecn.ect1)?;
        varint::encode(out, ecn.ce)?;
    }
    Ok(())
}

fn read_bytes(buf: &mut &[u8], field: &'static str) -> Result<Bytes, WireError> {
    let len = usize::try_from(varint::decode(buf)?).map_err(|_| WireError::IntegerOverflow)?;
    if len > MAX_FRAME_PAYLOAD {
        return Err(WireError::FieldTooLarge(field, MAX_FRAME_PAYLOAD));
    }
    let bytes = read_exact(buf, len, field)?;
    Ok(Bytes::copy_from_slice(bytes))
}

fn read_reason(buf: &mut &[u8]) -> Result<Bytes, WireError> {
    read_bytes(buf, "CONNECTION_CLOSE reason")
}

fn read_exact<'a>(
    buf: &mut &'a [u8],
    len: usize,
    field: &'static str,
) -> Result<&'a [u8], WireError> {
    if buf.len() < len {
        return Err(WireError::UnexpectedEnd);
    }
    if len > MAX_FRAME_PAYLOAD {
        return Err(WireError::FieldTooLarge(field, MAX_FRAME_PAYLOAD));
    }
    let (head, tail) = buf.split_at(len);
    *buf = tail;
    Ok(head)
}

fn read_array<const N: usize>(buf: &mut &[u8]) -> Result<[u8; N], WireError> {
    let mut array = [0u8; N];
    array.copy_from_slice(read_exact(buf, N, "fixed field")?);
    Ok(array)
}

fn take_rest(buf: &mut &[u8]) -> Bytes {
    let data = Bytes::copy_from_slice(buf);
    *buf = &[];
    data
}

fn encode_bytes(out: &mut BytesMut, data: &[u8]) -> Result<(), WireError> {
    if data.len() > MAX_FRAME_PAYLOAD {
        return Err(WireError::FieldTooLarge("frame data", MAX_FRAME_PAYLOAD));
    }
    varint::encode(out, data.len() as u64)?;
    out.put_slice(data);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(frame: Frame) {
        let mut wire = BytesMut::new();
        frame.encode(&mut wire).expect("encode");
        let mut read: &[u8] = &wire;
        assert_eq!(Frame::decode(&mut read).expect("decode"), frame);
        assert!(read.is_empty());
    }

    #[test]
    fn control_frames_round_trip() {
        for frame in [
            Frame::Ping,
            Frame::ResetStream {
                stream_id: 4,
                error_code: 0x10,
                final_size: 1024,
            },
            Frame::ResetStreamAt {
                stream_id: 6,
                error_code: 0x12,
                final_size: 2048,
                reliable_size: 1024,
            },
            Frame::StopSending {
                stream_id: 8,
                error_code: 0x11,
            },
            Frame::MaxData(1 << 20),
            Frame::MaxStreamData {
                stream_id: 12,
                maximum: 1 << 19,
            },
            Frame::MaxStreams {
                bidi: true,
                maximum: 100,
            },
            Frame::MaxStreams {
                bidi: false,
                maximum: 50,
            },
            Frame::DataBlocked(4096),
            Frame::StreamDataBlocked {
                stream_id: 4,
                maximum: 2048,
            },
            Frame::StreamsBlocked {
                bidi: true,
                maximum: 10,
            },
            Frame::RetireConnectionId(3),
            Frame::PathChallenge([1, 2, 3, 4, 5, 6, 7, 8]),
            Frame::PathResponse([8, 7, 6, 5, 4, 3, 2, 1]),
            Frame::HandshakeDone,
        ] {
            round_trip(frame);
        }
    }

    #[test]
    fn data_frames_round_trip() {
        for frame in [
            Frame::Crypto {
                offset: 0,
                data: Bytes::from_static(b"client hello"),
            },
            Frame::NewToken {
                token: Bytes::from_static(b"token"),
            },
            Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: Bytes::from_static(b"hello"),
            },
            Frame::Stream {
                stream_id: 4,
                offset: 100,
                fin: true,
                data: Bytes::from_static(b"world"),
            },
            Frame::Datagram {
                data: Bytes::from_static(b"dgram"),
            },
        ] {
            round_trip(frame);
        }
    }

    #[test]
    fn ack_ranges_and_ecn_round_trip() {
        round_trip(Frame::Ack(AckFrame {
            largest_acknowledged: 100,
            ack_delay: 25,
            first_ack_range: 5,
            ranges: vec![AckRange { gap: 2, range: 3 }, AckRange { gap: 0, range: 1 }],
            ecn: Some(EcnCounts {
                ect0: 10,
                ect1: 20,
                ce: 1,
            }),
        }));
    }

    #[test]
    fn connection_id_and_close_round_trip() {
        round_trip(Frame::NewConnectionId {
            sequence: 7,
            retire_prior_to: 2,
            connection_id: vec![1, 2, 3, 4],
            reset_token: [9; 16],
        });
        round_trip(Frame::ConnectionCloseTransport {
            error_code: 0x0a,
            frame_type: 0x06,
            reason: Bytes::from_static(b"bad frame"),
        });
        round_trip(Frame::ConnectionCloseApplication {
            error_code: 0x100,
            reason: Bytes::from_static(b"done"),
        });
    }

    #[test]
    fn padding_runs_and_unlengthed_streams_are_decoded() {
        let mut padding: &[u8] = &[0, 0, 0, 1];
        assert_eq!(
            Frame::decode(&mut padding).expect("padding"),
            Frame::Padding { len: 3 }
        );
        assert_eq!(Frame::decode(&mut padding).expect("ping"), Frame::Ping);

        // STREAM without LEN (0x08) takes the rest of the packet.
        let mut stream: &[u8] = &[0x08, 0x00, b'h', b'i'];
        assert_eq!(
            Frame::decode(&mut stream).expect("stream"),
            Frame::Stream {
                stream_id: 0,
                offset: 0,
                fin: false,
                data: Bytes::from_static(b"hi"),
            }
        );
    }

    #[test]
    fn malformed_frames_are_rejected() {
        let mut empty: &[u8] = &[];
        assert!(matches!(
            Frame::decode(&mut empty),
            Err(WireError::UnexpectedEnd)
        ));
        let mut unknown: &[u8] = &[0x3f];
        assert!(matches!(
            Frame::decode(&mut unknown),
            Err(WireError::UnknownFrame(0x3f))
        ));
        let mut bad_cid: &[u8] = &[0x18, 0x01, 0x00, 0x00];
        assert!(matches!(
            Frame::decode(&mut bad_cid),
            Err(WireError::InvalidFrame(_))
        ));
    }
}
