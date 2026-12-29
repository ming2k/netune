// SPDX-License-Identifier: MIT

//! HTTP/3 frame framing and asynchronous readers (RFC 9114 Section 7.2).

use bytes::{BufMut, Bytes, BytesMut};

use super::code::frame_type;
use super::settings::{Settings, SettingsError};
use super::varint;

/// Async byte source used by the frame reader.
#[allow(async_fn_in_trait)]
pub trait FrameRead {
    /// Read up to `buf.len()` bytes, returning `Ok(None)` on clean EOF.
    async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, FrameError>;
}

impl<T: FrameRead + Unpin + ?Sized> FrameRead for &mut T {
    async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, FrameError> {
        (**self).read(buf).await
    }
}

/// Async byte sink used by the frame writer.
#[allow(async_fn_in_trait)]
pub trait FrameWrite {
    /// Write all bytes in `buf` to the underlying stream.
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), FrameError>;
}

/// A frame read from a request, response, or control stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A DATA frame header. The caller reads exactly `len` payload bytes.
    Data(u64),
    /// A `HEADERS` frame carrying an encoded QPACK field section.
    Headers(Bytes),
    /// A `SETTINGS` frame carrying decoded connection settings.
    Settings(Settings),
    /// A `GOAWAY` frame carrying the stream or push identifier.
    GoAway(u64),
    /// A `CANCEL_PUSH` frame carrying the cancelled push identifier.
    CancelPush(u64),
    /// A `MAX_PUSH_ID` frame carrying the maximum allowed push identifier.
    MaxPushId(u64),
    /// An unknown extension frame, already skipped.
    Unknown {
        /// Wire frame type identifier.
        ty: u64,
        /// Payload length in bytes that was skipped.
        len: u64,
    },
}

/// A malformed frame or a transport read failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// The stream ended in the middle of a frame header or payload.
    #[error("unexpected end of HTTP/3 frame")]
    UnexpectedEnd,
    /// A frame type, length, or single-varint payload was not a valid QUIC varint.
    #[error("invalid QUIC varint in HTTP/3 frame")]
    VarInt,
    /// A known frame's payload length exceeded the configured limit.
    #[error("HTTP/3 frame payload {len} exceeds limit {limit}")]
    TooLarge {
        /// Declared payload length in bytes.
        len: u64,
        /// Configured maximum payload length in bytes.
        limit: usize,
    },
    /// Decoding a `SETTINGS` frame payload failed.
    #[error("invalid SETTINGS frame: {0}")]
    Settings(#[from] SettingsError),
    /// An HTTP/2-reserved frame type was received on HTTP/3 (RFC 9114 §7.2.8).
    #[error("HTTP/2-reserved frame type 0x{0:x} is forbidden in HTTP/3")]
    ReservedFrame(u64),
    /// The underlying stream read or write failed.
    #[error("HTTP/3 stream read failed: {0}")]
    Io(String),
}

impl Frame {
    /// Return the wire frame type identifier for this frame.
    pub fn frame_type(&self) -> u64 {
        match self {
            Self::Data(_) => frame_type::DATA,
            Self::Headers(_) => frame_type::HEADERS,
            Self::Settings(_) => frame_type::SETTINGS,
            Self::GoAway(_) => frame_type::GOAWAY,
            Self::CancelPush(_) => frame_type::CANCEL_PUSH,
            Self::MaxPushId(_) => frame_type::MAX_PUSH_ID,
            Self::Unknown { ty, .. } => *ty,
        }
    }
}

/// Read one frame. `Ok(None)` means the stream ended cleanly at a frame
/// boundary. A DATA frame is returned as a length; its payload remains unread.
pub async fn read_frame<R: FrameRead + Unpin>(
    reader: &mut R,
    max_payload: usize,
) -> Result<Option<Frame>, FrameError> {
    let Some(ty) = read_varint(reader).await? else {
        return Ok(None);
    };
    let len = read_varint(reader)
        .await?
        .ok_or(FrameError::UnexpectedEnd)?;

    if ty == frame_type::DATA {
        return Ok(Some(Frame::Data(len)));
    }
    // RFC 9114 §7.2.8: HTTP/2 frame types 0x02, 0x06, 0x08, 0x09 are reserved
    // and MUST be treated as H3_FRAME_UNEXPECTED.
    if matches!(ty, 0x02 | 0x06 | 0x08 | 0x09) {
        return Err(FrameError::ReservedFrame(ty));
    }

    let known_payload = matches!(
        ty,
        frame_type::HEADERS
            | frame_type::SETTINGS
            | frame_type::GOAWAY
            | frame_type::CANCEL_PUSH
            | frame_type::MAX_PUSH_ID
    );
    if known_payload && len > max_payload as u64 {
        return Err(FrameError::TooLarge {
            len,
            limit: max_payload,
        });
    }
    if !known_payload {
        // Unknown and push frames do not need a payload. Skipping in chunks
        // avoids allocating up to the frame length for data we will discard.
        skip_exact(reader, len).await?;
        return Ok(Some(Frame::Unknown { ty, len }));
    }

    let payload = read_exact(reader, len as usize).await?;
    let frame = match ty {
        frame_type::HEADERS => Frame::Headers(payload),
        frame_type::SETTINGS => Frame::Settings(Settings::decode(&payload)?),
        frame_type::GOAWAY => Frame::GoAway(parse_single_varint(&payload)?),
        frame_type::CANCEL_PUSH => Frame::CancelPush(parse_single_varint(&payload)?),
        frame_type::MAX_PUSH_ID => Frame::MaxPushId(parse_single_varint(&payload)?),
        _ => Frame::Unknown { ty, len },
    };
    Ok(Some(frame))
}

fn parse_single_varint(payload: &[u8]) -> Result<u64, FrameError> {
    let mut cursor = payload;
    let value = varint::decode(&mut cursor).map_err(|_| FrameError::VarInt)?;
    if !cursor.is_empty() {
        return Err(FrameError::VarInt);
    }
    Ok(value)
}

pub(crate) async fn read_varint_raw<R: FrameRead + Unpin>(
    reader: &mut R,
) -> Result<Option<(u64, Bytes)>, FrameError> {
    let mut first = [0u8; 1];
    let Some(read) = reader.read(&mut first).await? else {
        return Ok(None);
    };
    if read == 0 {
        return Ok(None);
    }
    let length = 1usize << (first[0] >> 6);
    let mut bytes = BytesMut::with_capacity(length);
    bytes.put_u8(first[0]);
    let rest = read_exact(reader, length - 1).await?;
    bytes.extend_from_slice(&rest);
    let mut cursor: &[u8] = &bytes;
    let value = varint::decode(&mut cursor).map_err(|_| FrameError::VarInt)?;
    if !cursor.is_empty() {
        return Err(FrameError::VarInt);
    }
    Ok(Some((value, bytes.freeze())))
}

pub(crate) async fn read_varint<R: FrameRead + Unpin>(
    reader: &mut R,
) -> Result<Option<u64>, FrameError> {
    let mut first = [0u8; 1];
    let read = reader.read(&mut first).await?;
    let Some(read) = read else {
        return Ok(None);
    };
    if read == 0 {
        return Ok(None);
    }
    let length = 1usize << (first[0] >> 6);
    let mut value = u64::from(first[0] & 0x3f);
    let rest = read_exact(reader, length - 1).await?;
    for byte in rest {
        value = (value << 8) | u64::from(byte);
    }
    Ok(Some(value))
}

async fn read_exact<R: FrameRead + Unpin>(reader: &mut R, len: usize) -> Result<Bytes, FrameError> {
    if len == 0 {
        return Ok(Bytes::new());
    }
    // Cap initial reservation to avoid OOM amplification on an unauthenticated
    // multi-megabyte declared length before the peer sends payload bytes.
    let mut payload = BytesMut::with_capacity(len.min(64 * 1024));
    let mut scratch = [0u8; 8192];
    while payload.len() < len {
        let want = (len - payload.len()).min(scratch.len());
        let read = reader
            .read(&mut scratch[..want])
            .await?
            .ok_or(FrameError::UnexpectedEnd)?;
        if read == 0 {
            return Err(FrameError::UnexpectedEnd);
        }
        payload.extend_from_slice(&scratch[..read]);
    }
    Ok(payload.freeze())
}

async fn skip_exact<R: FrameRead + Unpin>(reader: &mut R, mut len: u64) -> Result<(), FrameError> {
    let mut buffer = [0u8; 8192];
    while len > 0 {
        let take = usize::try_from(len.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let read = reader
            .read(&mut buffer[..take])
            .await?
            .ok_or(FrameError::UnexpectedEnd)?;
        if read == 0 {
            return Err(FrameError::UnexpectedEnd);
        }
        len -= read as u64;
    }
    Ok(())
}

/// Write a HEADERS frame and its QPACK block.
pub async fn write_headers<W: FrameWrite + Unpin>(
    writer: &mut W,
    block: &[u8],
) -> Result<(), FrameError> {
    write_header(writer, frame_type::HEADERS, block.len() as u64).await?;
    writer.write_all(block).await
}

/// Write a DATA frame header; the caller follows with exactly `len` bytes.
pub async fn write_data_header<W: FrameWrite + Unpin>(
    writer: &mut W,
    len: u64,
) -> Result<(), FrameError> {
    write_header(writer, frame_type::DATA, len).await
}

/// Write a complete SETTINGS frame.
pub async fn write_settings<W: FrameWrite + Unpin>(
    writer: &mut W,
    settings: &Settings,
) -> Result<(), FrameError> {
    let mut frame = BytesMut::new();
    settings
        .try_encode(&mut frame)
        .map_err(|_| FrameError::VarInt)?;
    writer.write_all(&frame).await
}

/// Write a GOAWAY frame.
pub async fn write_goaway<W: FrameWrite + Unpin>(
    writer: &mut W,
    stream_id: u64,
) -> Result<(), FrameError> {
    let mut payload = BytesMut::new();
    varint::encode(&mut payload, stream_id).map_err(|_| FrameError::VarInt)?;
    write_header(writer, frame_type::GOAWAY, payload.len() as u64).await?;
    writer.write_all(&payload).await
}

async fn write_header<W: FrameWrite + Unpin>(
    writer: &mut W,
    ty: u64,
    len: u64,
) -> Result<(), FrameError> {
    let mut header = BytesMut::new();
    varint::encode(&mut header, ty).map_err(|_| FrameError::VarInt)?;
    varint::encode(&mut header, len).map_err(|_| FrameError::VarInt)?;
    writer.write_all(&header).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    impl FrameRead for tokio::io::DuplexStream {
        async fn read(&mut self, buf: &mut [u8]) -> Result<Option<usize>, FrameError> {
            let read = AsyncReadExt::read(self, buf)
                .await
                .map_err(|error| FrameError::Io(error.to_string()))?;
            Ok((read > 0).then_some(read))
        }
    }

    impl FrameWrite for tokio::io::DuplexStream {
        async fn write_all(&mut self, buf: &[u8]) -> Result<(), FrameError> {
            AsyncWriteExt::write_all(self, buf)
                .await
                .map_err(|error| FrameError::Io(error.to_string()))
        }
    }

    #[tokio::test]
    async fn frames_round_trip_over_an_async_stream() {
        let (mut client, mut server) = duplex(1024);
        let task = tokio::spawn(async move {
            write_settings(&mut client, &Settings::default())
                .await
                .expect("settings");
            write_headers(&mut client, b"block").await.expect("headers");
            write_goaway(&mut client, 12).await.expect("goaway");
            write_data_header(&mut client, 3).await.expect("data");
            AsyncWriteExt::write_all(&mut client, b"abc")
                .await
                .expect("data payload");
        });

        assert!(matches!(
            read_frame(&mut server, 1024)
                .await
                .expect("settings")
                .expect("frame"),
            Frame::Settings(_)
        ));
        assert_eq!(
            read_frame(&mut server, 1024)
                .await
                .expect("headers")
                .expect("frame"),
            Frame::Headers(Bytes::from_static(b"block"))
        );
        assert_eq!(
            read_frame(&mut server, 1024)
                .await
                .expect("goaway")
                .expect("frame"),
            Frame::GoAway(12)
        );
        assert_eq!(
            read_frame(&mut server, 1024)
                .await
                .expect("data")
                .expect("frame"),
            Frame::Data(3)
        );
        let mut payload = [0u8; 3];
        server.read_exact(&mut payload).await.expect("payload");
        assert_eq!(&payload, b"abc");
        assert_eq!(read_frame(&mut server, 1024).await.expect("eof"), None);
        task.await.expect("writer");
    }

    #[tokio::test]
    async fn oversized_frames_are_rejected() {
        let (mut client, mut server) = duplex(1024);
        tokio::spawn(async move {
            let mut bytes = BytesMut::new();
            varint::encode(&mut bytes, frame_type::HEADERS).expect("type");
            varint::encode(&mut bytes, 2048).expect("len");
            let _ = AsyncWriteExt::write_all(&mut client, &bytes).await;
        });
        assert!(matches!(
            read_frame(&mut server, 1024).await,
            Err(FrameError::TooLarge { .. })
        ));
    }
}
