// SPDX-License-Identifier: MIT

//! One HTTP/3 request or response stream.

use std::sync::Arc;

use bytes::{Buf, Bytes, BytesMut};
use http::HeaderMap;
use netune_quic::{RecvStream, SendStream};

use crate::error::H3Error;
use crate::proto::code::{error_code, frame_type};
use crate::proto::frame::{self, Frame};
use crate::proto::headers::{decode_request, decode_response, decode_trailers};
use crate::qpack::{DecoderInstruction, HeaderField};

use super::shared::Shared;

/// The bidirectional stream state machine shared by the client and server
/// adapters.
pub(crate) struct H3Stream {
    shared: Arc<Shared>,
    id: u64,
    send: SendStream,
    recv: RecvStream,
    datagrams: tokio::sync::mpsc::UnboundedReceiver<Bytes>,
    prefix: Bytes,
    capsule_buffer: BytesMut,
    data_remaining: u64,
    trailers: Option<HeaderMap>,
    head_sent: bool,
    trailers_sent: bool,
    writer_done: bool,
    reader_done: bool,
    /// Whether this view registered the datagram channel and must unregister
    /// it on drop. A response view borrows the stream's recv half but must not
    /// tear down the sender's datagram registration.
    owns_datagrams: bool,
    /// Whether this view owns the send/recv half and may reset/stop it on drop.
    /// A split request transfers read ownership to the response view.
    owns_send: bool,
    owns_recv: bool,
}

impl std::fmt::Debug for H3Stream {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("H3Stream")
            .field("id", &self.id)
            .field("writer_done", &self.writer_done)
            .field("reader_done", &self.reader_done)
            .finish_non_exhaustive()
    }
}

impl H3Stream {
    pub fn new(shared: Arc<Shared>, id: u64, send: SendStream, recv: RecvStream) -> Self {
        Self::new_with_prefix(shared, id, send, recv, Bytes::new())
    }

    pub fn new_with_prefix(
        shared: Arc<Shared>,
        id: u64,
        send: SendStream,
        recv: RecvStream,
        prefix: Bytes,
    ) -> Self {
        let datagrams = shared.register_datagrams(id);
        Self {
            shared,
            id,
            send,
            recv,
            datagrams,
            prefix,
            capsule_buffer: BytesMut::new(),
            data_remaining: 0,
            trailers: None,
            head_sent: false,
            trailers_sent: false,
            writer_done: false,
            reader_done: false,
            owns_datagrams: true,
            owns_send: true,
            owns_recv: true,
        }
    }

    /// Transfer read-side ownership to a response view. The request sender
    /// must not stop the receive half when it is dropped.
    pub(crate) fn release_read_ownership(&mut self) {
        self.owns_recv = false;
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    /// A receive-only view of this stream, sharing the QUIC send/recv halves
    /// but starting with fresh HTTP/3 reader state.
    ///
    /// The request sender keeps the original view; this one exists so a
    /// client can await the response head while the upload is still running.
    /// It deliberately does not own the datagram registration.
    pub(crate) fn response_view(&self) -> Self {
        let (_tx, rx) = tokio::sync::mpsc::unbounded_channel();
        Self {
            shared: Arc::clone(&self.shared),
            id: self.id,
            send: self.send.clone(),
            recv: self.recv.clone(),
            datagrams: rx,
            prefix: self.prefix.clone(),
            capsule_buffer: BytesMut::new(),
            data_remaining: 0,
            trailers: None,
            head_sent: false,
            trailers_sent: false,
            writer_done: false,
            reader_done: false,
            owns_datagrams: false,
            owns_send: false,
            owns_recv: true,
        }
    }

    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    pub async fn send_head(&mut self, fields: &[HeaderField]) -> Result<(), H3Error> {
        if self.head_sent || self.trailers_sent || self.writer_done {
            return Err(H3Error::H3(
                "a second request/response head was attempted".to_string(),
            ));
        }
        let block = self.shared.encode_headers(self.id, fields)?;
        frame::write_headers(&mut self.send, &block).await?;
        self.head_sent = true;
        Ok(())
    }

    pub async fn send_data(&mut self, bytes: &[u8]) -> Result<(), H3Error> {
        if !self.head_sent || self.trailers_sent || self.writer_done {
            return Err(H3Error::H3(
                "DATA sent before a head or after trailers".to_string(),
            ));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        frame::write_data_header(&mut self.send, bytes.len() as u64).await?;
        self.send
            .write_all(bytes)
            .await
            .map_err(|error| H3Error::H3(format!("request body write failed: {error}")))?;
        Ok(())
    }

    pub async fn send_trailers(&mut self, fields: &[HeaderField]) -> Result<(), H3Error> {
        if !self.head_sent || self.trailers_sent || self.writer_done {
            return Err(H3Error::H3(
                "trailers sent before a head or after the stream finished".to_string(),
            ));
        }
        let block = self.shared.encode_headers(self.id, fields)?;
        frame::write_headers(&mut self.send, &block).await?;
        self.trailers_sent = true;
        self.finish_send().await
    }

    pub async fn finish_send(&mut self) -> Result<(), H3Error> {
        if self.writer_done {
            return Ok(());
        }
        if !self.head_sent {
            return Err(H3Error::H3(
                "stream finished before a request/response head".to_string(),
            ));
        }
        self.send
            .finish()
            .await
            .map_err(|error| H3Error::H3(format!("finish request stream: {error}")))?;
        self.writer_done = true;
        Ok(())
    }

    /// Send one HTTP/3 datagram associated with this request stream.
    pub async fn send_datagram(&mut self, data: &[u8]) -> Result<(), H3Error> {
        if !self.shared.datagrams_enabled() {
            self.shared.wait_settings().await;
            if !self.shared.datagrams_enabled() {
                return Err(H3Error::H3(
                    "HTTP/3 datagrams were not negotiated".to_string(),
                ));
            }
        }
        let mut payload = bytes::BytesMut::new();
        crate::proto::varint::encode(&mut payload, self.id / 4)
            .map_err(|error| H3Error::H3(format!("datagram quarter stream id: {error}")))?;
        payload.extend_from_slice(data);
        self.shared
            .connection
            .send_datagram(payload.freeze())
            .await
            .map_err(|error| H3Error::H3(format!("HTTP/3 datagram send failed: {error}")))
    }

    /// Receive one already-queued HTTP/3 datagram.
    pub fn recv_datagram(&mut self) -> Option<Bytes> {
        self.datagrams.try_recv().ok()
    }

    /// Wait for the next HTTP/3 datagram associated with this request stream.
    pub async fn next_datagram(&mut self) -> Option<Bytes> {
        self.datagrams.recv().await
    }

    /// Send one RFC 9297 capsule in this stream's message body.
    pub async fn send_capsule(&mut self, capsule: &crate::Capsule) -> Result<(), H3Error> {
        let mut bytes = BytesMut::new();
        capsule.encode(&mut bytes, crate::MAX_CAPSULE_VALUE)?;
        self.send_data(&bytes).await
    }

    /// Read the next RFC 9297 capsule from this stream's message body.
    pub async fn next_capsule(&mut self) -> Result<Option<crate::Capsule>, H3Error> {
        loop {
            match crate::Capsule::decode(&self.capsule_buffer, crate::MAX_CAPSULE_VALUE) {
                Ok(Some((capsule, consumed))) => {
                    self.capsule_buffer.advance(consumed);
                    return Ok(Some(capsule));
                }
                Ok(None) => {}
                Err(error) => return Err(H3Error::Capsule(error)),
            }
            match self.next_chunk(64 * 1024).await? {
                Some(data) => self.capsule_buffer.extend_from_slice(&data),
                None if self.capsule_buffer.is_empty() => return Ok(None),
                None => {
                    return Err(H3Error::Capsule(
                        crate::proto::capsule::CapsuleError::Truncated,
                    ));
                }
            }
        }
    }

    pub async fn read_request_head(&mut self) -> Result<http::Request<()>, H3Error> {
        let fields = self.read_head_fields().await?;
        decode_request(&fields).map_err(H3Error::Header)
    }

    pub async fn read_response_head(&mut self) -> Result<http::Response<()>, H3Error> {
        let fields = self.read_head_fields().await?;
        decode_response(&fields).map_err(H3Error::Header)
    }

    async fn read_head_fields(&mut self) -> Result<Vec<HeaderField>, H3Error> {
        loop {
            let max_header_block = self.shared.max_header_block();
            let frame = match frame::read_frame(&mut *self, max_header_block).await {
                Ok(frame) => frame,
                Err(error) => {
                    if let Some(goaway_id) = self.shared.goaway()
                        && self.id >= goaway_id
                    {
                        return Err(H3Error::GoAway { id: goaway_id });
                    }
                    return Err(self.frame_error(error));
                }
            };
            match frame {
                Some(Frame::Headers(block)) => {
                    return self.shared.decode_headers(self.id, &block).await;
                }
                Some(Frame::Data(_)) => {
                    return Err(self.connection_error(
                        error_code::H3_FRAME_UNEXPECTED,
                        "DATA frame before the response/request head",
                    ));
                }
                Some(Frame::Settings(_))
                | Some(Frame::GoAway(_))
                | Some(Frame::CancelPush(_))
                | Some(Frame::MaxPushId(_)) => {
                    return Err(self.connection_error(
                        error_code::H3_FRAME_UNEXPECTED,
                        "control frame on a request stream",
                    ));
                }
                Some(Frame::Unknown { ty, .. }) => {
                    if ty == frame_type::PUSH_PROMISE || ty == frame_type::DUPLICATE_PUSH {
                        return Err(self.connection_error(
                            error_code::H3_ID_ERROR,
                            "push frame received without push support",
                        ));
                    }
                }
                None => {
                    if let Some(goaway_id) = self.shared.goaway()
                        && self.id >= goaway_id
                    {
                        return Err(H3Error::GoAway { id: goaway_id });
                    }
                    return Err(H3Error::H3(
                        "stream ended before a field section".to_string(),
                    ));
                }
            }
        }
    }

    /// Read the next body chunk, or `None` at the end of the body. Trailers are
    /// decoded and stored before `None` is returned.
    pub async fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Bytes>, H3Error> {
        if self.reader_done {
            return Ok(None);
        }
        if self.data_remaining > 0 {
            return self.read_data_chunk(max_bytes).await;
        }

        loop {
            let max_header_block = self.shared.max_header_block();
            let frame = frame::read_frame(&mut *self, max_header_block)
                .await
                .map_err(|error| self.frame_error(error))?;
            match frame {
                Some(Frame::Data(_) | Frame::Headers(_)) if self.trailers.is_some() => {
                    return Err(self.connection_error(
                        error_code::H3_FRAME_UNEXPECTED,
                        "message frame after trailers",
                    ));
                }
                Some(Frame::Data(len)) => {
                    if len == 0 {
                        continue;
                    }
                    self.data_remaining = len;
                    return self.read_data_chunk(max_bytes).await;
                }
                Some(Frame::Headers(block)) => {
                    let fields = self.shared.decode_headers(self.id, &block).await?;
                    self.trailers = Some(decode_trailers(&fields)?);
                    // Only FIN ends the message. A second field section or
                    // further DATA must still be checked.
                }
                Some(Frame::Settings(_))
                | Some(Frame::GoAway(_))
                | Some(Frame::CancelPush(_))
                | Some(Frame::MaxPushId(_)) => {
                    return Err(self.connection_error(
                        error_code::H3_FRAME_UNEXPECTED,
                        "control frame on a request stream",
                    ));
                }
                Some(Frame::Unknown { ty, .. }) => {
                    if ty == frame_type::PUSH_PROMISE || ty == frame_type::DUPLICATE_PUSH {
                        return Err(self.connection_error(
                            error_code::H3_ID_ERROR,
                            "push frame received without push support",
                        ));
                    }
                }
                None => {
                    self.reader_done = true;
                    return Ok(None);
                }
            }
        }
    }

    async fn read_data_chunk(&mut self, max_bytes: usize) -> Result<Option<Bytes>, H3Error> {
        let remaining = usize::try_from(self.data_remaining).unwrap_or(usize::MAX);
        let length = remaining.min(max_bytes.max(1));
        match self.recv.read(length).await {
            Ok(Some(data)) => {
                if data.is_empty() {
                    return Err(self.connection_error(
                        error_code::H3_FRAME_ERROR,
                        "stream ended in the middle of a DATA frame",
                    ));
                }
                self.data_remaining -= data.len() as u64;
                Ok(Some(data))
            }
            Ok(None) => Err(self.connection_error(
                error_code::H3_FRAME_ERROR,
                "stream ended in the middle of a DATA frame",
            )),
            Err(error) => Err(H3Error::H3(format!("response body read failed: {error}"))),
        }
    }

    /// Take decoded trailing fields once the body ends.
    pub fn take_trailers(&mut self) -> Option<http::HeaderMap> {
        if self.reader_done {
            self.trailers.take()
        } else {
            None
        }
    }

    /// Read to the end of the body and return any trailers.
    pub async fn read_trailers(&mut self) -> Result<Option<HeaderMap>, H3Error> {
        while !self.reader_done {
            let _ = self.next_chunk(64 * 1024).await?;
        }
        Ok(self.trailers.clone())
    }

    pub(crate) fn reject(&mut self) {
        self.reset_with(error_code::H3_REQUEST_REJECTED);
    }

    pub(crate) fn reset_with(&mut self, code: u64) {
        self.send.reset(code);
        self.writer_done = true;
        if !self.reader_done {
            self.recv.stop(code);
            self.reader_done = true;
            self.queue_cancellation();
        }
    }

    /// Stop reading the request body while keeping the response direction
    /// usable.
    pub fn cancel_body(&mut self) {
        if !self.reader_done {
            self.recv.stop(error_code::H3_REQUEST_CANCELLED);
            self.reader_done = true;
            self.queue_cancellation();
        }
    }

    fn connection_error(&self, code: u64, message: impl Into<String>) -> H3Error {
        let message = message.into();
        self.shared.set_error(code, message.clone());
        H3Error::Connection { code, message }
    }

    fn frame_error(&self, error: frame::FrameError) -> H3Error {
        if matches!(error, frame::FrameError::Io(_)) {
            return H3Error::Frame(error);
        }
        let code = match error {
            frame::FrameError::Settings(_) => error_code::H3_SETTINGS_ERROR,
            frame::FrameError::ReservedFrame(_) => error_code::H3_FRAME_UNEXPECTED,
            _ => error_code::H3_FRAME_ERROR,
        };
        self.connection_error(code, format!("request/response stream: {error}"))
    }

    fn queue_cancellation(&self) {
        let mut instruction = bytes::BytesMut::new();
        DecoderInstruction::StreamCancellation(self.id).encode(&mut instruction);
        // The shared state owns the queue; cancellation is best-effort because
        // the stream may already be gone.
        self.shared.queue_cancellation(instruction.freeze());
    }
}

impl Drop for H3Stream {
    fn drop(&mut self) {
        if self.owns_datagrams {
            self.shared.unregister_datagrams(self.id);
        }
        if self.owns_send && !self.writer_done {
            self.send.reset(error_code::H3_REQUEST_CANCELLED);
        }
        if self.owns_recv && !self.reader_done {
            self.recv.stop(error_code::H3_REQUEST_CANCELLED);
            self.queue_cancellation();
        }
    }
}

impl crate::proto::frame::FrameRead for H3Stream {
    async fn read(
        &mut self,
        buf: &mut [u8],
    ) -> Result<Option<usize>, crate::proto::frame::FrameError> {
        if !self.prefix.is_empty() {
            let len = self.prefix.len().min(buf.len());
            buf[..len].copy_from_slice(&self.prefix[..len]);
            self.prefix = self.prefix.slice(len..);
            return Ok(Some(len));
        }
        match netune_quic::RecvStream::read(&mut self.recv, buf.len()).await {
            Ok(Some(data)) => {
                let len = data.len().min(buf.len());
                buf[..len].copy_from_slice(&data[..len]);
                Ok(Some(len))
            }
            Ok(None) => Ok(None),
            Err(error) => Err(crate::proto::frame::FrameError::Io(error.to_string())),
        }
    }
}

impl crate::proto::frame::FrameWrite for netune_quic::SendStream {
    async fn write_all(&mut self, buf: &[u8]) -> Result<(), crate::proto::frame::FrameError> {
        netune_quic::SendStream::write_all(self, buf)
            .await
            .map_err(|error| crate::proto::frame::FrameError::Io(error.to_string()))
    }
}

impl crate::proto::frame::FrameRead for netune_quic::RecvStream {
    async fn read(
        &mut self,
        buf: &mut [u8],
    ) -> Result<Option<usize>, crate::proto::frame::FrameError> {
        match netune_quic::RecvStream::read(self, buf.len()).await {
            Ok(Some(data)) => {
                let len = data.len().min(buf.len());
                buf[..len].copy_from_slice(&data[..len]);
                Ok(Some(len))
            }
            Ok(None) => Ok(None),
            Err(error) => Err(crate::proto::frame::FrameError::Io(error.to_string())),
        }
    }
}
