//! The async driver around the sans-IO handshake machine: the seam the
//! orchestrator drives.
//!
//! [`OwnedTlsConnector`] brackets the handshake over a caller-provided
//! stream — the engine writes what [`ClientHandshake::take_output`]
//! produced and feeds what arrives back — and hands back an
//! [`OwnedTlsStream`]: an `AsyncRead`/`AsyncWrite` whose record protection
//! is the engine's (`[INV-TLS-08]`). No socket is opened here; confinement
//! stays with the caller.
//!
//! Post-handshake message handling is deliberate and narrow: a
//! NewSessionTicket is parsed and cached when a session store is wired, a
//! TLS 1.3 KeyUpdate rotates application traffic keys per RFC 8446 §4.6.3,
//! and a peer close_notify reads as end-of-stream. Everything else is an
//! error.

use thiserror::Error;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::handshake::{
    ClientHandshake, Established, HandshakeError, HandshakeProgress, KEY_UPDATE, MAX_FLIGHT_BYTES,
    NEW_SESSION_TICKET, Protectors, ServerCertVerifier, suite_params,
};
use crate::hello::ClientHello;
use crate::key_exchange::ClientKeyShare;
use crate::key_schedule::{Hash, Secret};
use crate::record::{
    CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_HANDSHAKE, MAX_CIPHERTEXT_LEN,
    MAX_CIPHERTEXT_LEN_TLS12, MAX_PLAINTEXT_LEN, RECORD_HEADER_LEN, RecordProtector13,
    RecordUnprotector13,
};
use crate::session::{ResumptionTicket, SessionCache, SessionKey, parse_new_session_ticket};
use crate::zeroize::ZeroizingVec;

/// Maximum consecutive `KeyUpdate` messages permitted without intervening
/// application data, bounding CPU amplification from a peer.
const MAX_CONSECUTIVE_KEY_UPDATES: u32 = 8;
/// Maximum total `KeyUpdate` messages permitted over a single connection.
const MAX_TOTAL_KEY_UPDATES: u32 = 64;
/// Maximum unsent bytes allowed in `write_buf` when queuing a `KeyUpdate(0)`
/// response so a peer that stops reading cannot OOM `write_buf`.
const MAX_CONTROL_WRITE_BUF: usize = 64 * 1024;
/// Maximum consecutive empty `application_data`, `NewSessionTicket`,
/// `KeyUpdate`, or `user_canceled` records permitted without delivering
/// non-empty application data (prevents `poll_read` spin DoS).
const MAX_CONSECUTIVE_EMPTY_RECORDS: u32 = 32;

/// Why the owned engine could not deliver a TLS connection.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OwnedTlsError {
    /// The handshake refused.
    #[error(transparent)]
    Handshake(#[from] HandshakeError),
    /// The transport failed under the driver or the stream.
    #[error("transport failure: {reason}")]
    Transport {
        /// The underlying transport error.
        reason: String,
    },
    /// The connection ended mid-handshake.
    #[error("the peer closed the connection mid-handshake")]
    PeerClosed,
    /// A post-handshake message the engine does not carry.
    #[error("post-handshake message type {got:#04x} is not supported by the engine")]
    UnsupportedPostHandshake {
        /// The offending handshake type.
        got: u8,
    },
    /// An alert arrived from the peer.
    #[error("the peer sent an alert: level {level}, description {description:#04x}")]
    Alert {
        /// The alert level byte.
        level: u8,
        /// The alert description byte.
        description: u8,
    },
}

/// The handshake inputs for one owned connection: the hello (profile-shaped)
/// and the key shares it advertises.
#[derive(Debug)]
pub struct OwnedConnectParams {
    /// The ClientHello: built by the caller from the profile.
    pub hello: ClientHello,
    /// The key shares for the hello's `key_share` entries, in offer order.
    pub shares: Vec<ClientKeyShare>,
}

/// Drives the owned handshake over a transport and hands back the stream.
#[derive(Debug, Default)]
pub struct OwnedTlsConnector;

impl OwnedTlsConnector {
    /// Run the handshake on `socket` and return the protected stream.
    ///
    /// # Errors
    /// [`OwnedTlsError::Handshake`] for any refusal the machine reaches,
    /// [`OwnedTlsError::Transport`] for transport failures, and
    /// [`OwnedTlsError::PeerClosed`] when the connection dies mid-handshake.
    pub async fn connect<S>(
        &self,
        socket: S,
        params: OwnedConnectParams,
        verifier: impl ServerCertVerifier,
    ) -> Result<OwnedTlsStream<S>, OwnedTlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.connect_with_session(socket, params, verifier, None, None)
            .await
    }

    /// Drive a handshake with optional TLS 1.3 PSK resumption and ticket
    /// caching ([ADR-0048](../../adr/0048-declarative-clienthello-blueprints.md)).
    ///
    /// # Errors
    /// Same as [`OwnedTlsConnector::connect`].
    pub async fn connect_with_session<S>(
        &self,
        socket: S,
        params: OwnedConnectParams,
        verifier: impl ServerCertVerifier,
        offered_psk: Option<Vec<u8>>,
        session_store: Option<(SessionCache, SessionKey)>,
    ) -> Result<OwnedTlsStream<S>, OwnedTlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.connect_for_server(socket, params, verifier, None, offered_psk, session_store)
            .await
    }

    /// Drive a handshake with an explicit verified server name (for literal IPv4
    /// or IPv6 targets where SNI is omitted per RFC 6066 §3) and optional TLS 1.3
    /// PSK resumption ([ADR-0048](../../adr/0048-declarative-clienthello-blueprints.md)).
    ///
    /// # Errors
    /// Same as [`OwnedTlsConnector::connect`].
    pub async fn connect_for_server<S>(
        &self,
        mut socket: S,
        params: OwnedConnectParams,
        verifier: impl ServerCertVerifier,
        verified_server_name: Option<&str>,
        offered_psk: Option<Vec<u8>>,
        session_store: Option<(SessionCache, SessionKey)>,
    ) -> Result<OwnedTlsStream<S>, OwnedTlsError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut machine =
            ClientHandshake::start_with_psk(params.hello, params.shares, verifier, offered_psk)
                .map_err(OwnedTlsError::from)?;
        if let Some(name) = verified_server_name {
            machine = machine.with_verified_server_name(name);
        }
        let output = machine.take_output();
        if !output.is_empty() {
            socket
                .write_all(&output)
                .await
                .map_err(|error| OwnedTlsError::Transport {
                    reason: error.to_string(),
                })?;
            socket
                .flush()
                .await
                .map_err(|error| OwnedTlsError::Transport {
                    reason: error.to_string(),
                })?;
        }
        let mut buffer = ZeroizingVec::new(vec![0u8; 16_384]);
        let established = loop {
            let read =
                socket
                    .read(&mut buffer)
                    .await
                    .map_err(|error| OwnedTlsError::Transport {
                        reason: error.to_string(),
                    })?;
            if read == 0 {
                return Err(OwnedTlsError::PeerClosed);
            }
            match machine
                .progress(&buffer[..read])
                .map_err(OwnedTlsError::from)?
            {
                HandshakeProgress::Blocked => {}
                HandshakeProgress::Established(established) => break *established,
            }
            let pending = machine.take_output();
            if !pending.is_empty() {
                socket
                    .write_all(&pending)
                    .await
                    .map_err(|error| OwnedTlsError::Transport {
                        reason: error.to_string(),
                    })?;
                socket
                    .flush()
                    .await
                    .map_err(|error| OwnedTlsError::Transport {
                        reason: error.to_string(),
                    })?;
            }
        };
        // A TLS 1.2 client's flight (CKE, change_cipher_spec, Finished) is
        // pending when establishment is detected inside the last progress
        // call; a TLS 1.3 client has nothing left to send.
        let tail = machine.take_output();
        if !tail.is_empty() {
            socket
                .write_all(&tail)
                .await
                .map_err(|error| OwnedTlsError::Transport {
                    reason: error.to_string(),
                })?;
            socket
                .flush()
                .await
                .map_err(|error| OwnedTlsError::Transport {
                    reason: error.to_string(),
                })?;
        }
        // Preserve any post-handshake bytes (e.g., NewSessionTicket or early
        // server application data) that arrived in the same TCP read as the
        // final handshake record.
        let preroll = machine.take_buffered_input();
        Ok(OwnedTlsStream::new_with_preroll(
            socket,
            established,
            session_store,
            preroll,
        ))
    }
}

struct ResumptionContext {
    resumption_master: Secret,
    hash: Hash,
    cipher_suite: u16,
    cache: SessionCache,
    cache_key: SessionKey,
}

/// Which version's record protection an established connection carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectorsKind {
    /// TLS 1.3 (RFC 8446).
    Tls13,
    /// TLS 1.2 (RFC 5246).
    Tls12,
}

/// The established connection: an `AsyncRead`/`AsyncWrite` whose bytes are
/// record-protected by the engine.
pub struct OwnedTlsStream<S> {
    socket: S,
    protectors: Protectors,
    alpn: Option<Vec<u8>>,
    resumed: bool,
    /// Wire bytes coalesced after the final handshake record in the connector's
    /// read buffer.
    preroll: Vec<u8>,
    /// Offset into `preroll` already consumed by the record reader.
    preroll_offset: usize,
    /// Decrypted application bytes waiting to be read.
    plaintext: Vec<u8>,
    /// Bytes consumed from `plaintext` by the reader.
    consumed: usize,
    /// Set when the peer sent close_notify; the reader reports EOF after
    /// draining.
    peer_closed: bool,
    /// The partial record-header read across polls.
    header_scratch: [u8; RECORD_HEADER_LEN],
    /// The record payload being read across polls.
    payload_scratch: Vec<u8>,
    /// Reassembly buffer for post-handshake handshake messages spanning
    /// multiple TLS records.
    post_handshake_buf: Vec<u8>,
    /// Where the read state machine stands.
    state: ReadState,
    /// Optional TLS 1.3 session resumption context for caching incoming
    /// `NewSessionTicket` messages.
    resumption: Option<ResumptionContext>,
    /// TLS 1.3 client application traffic secret for `KeyUpdate` (RFC 8446 §4.6.3).
    client_ap_secret: Option<Secret>,
    /// TLS 1.3 server application traffic secret for `KeyUpdate` (RFC 8446 §4.6.3).
    server_ap_secret: Option<Secret>,
    /// Negotiated TLS 1.3 cipher suite for `KeyUpdate`.
    cipher_suite: Option<u16>,
    /// Maximum plaintext bytes per outgoing record (RFC 8446 §5.1 / RFC 8449).
    max_write_plaintext: usize,
    /// Encrypted record bytes queued for the underlying socket across partial
    /// writes or `Poll::Pending`.
    write_buf: Vec<u8>,
    /// Offset into `write_buf` already accepted by `socket`.
    write_offset: usize,
    /// Plaintext byte count sealed into `write_buf` for an in-flight
    /// `AsyncWrite::poll_write` call waiting for the underlying socket to
    /// finish flushing `write_buf`.
    pending_plaintext_len: usize,
    /// Set once a `close_notify` alert has been sealed into the write path.
    close_notify_sent: bool,
    /// Consecutive `KeyUpdate` requests received without intervening app data.
    consecutive_key_updates: u32,
    /// Total `KeyUpdate` requests received over this connection.
    total_key_updates: u32,
    /// Consecutive non-data records (empty app data, tickets, `user_canceled`).
    consecutive_empty_records: u32,
}

impl<S> Drop for OwnedTlsStream<S> {
    fn drop(&mut self) {
        crate::zeroize::wipe(&mut self.plaintext);
        crate::zeroize::wipe(&mut self.post_handshake_buf);
    }
}

impl<S> OwnedTlsStream<S> {
    /// Wrap the established connection.
    #[cfg(test)]
    fn new(
        socket: S,
        established: Established,
        session_store: Option<(SessionCache, SessionKey)>,
    ) -> Self {
        Self::new_with_preroll(socket, established, session_store, Vec::new())
    }

    /// Wrap the established connection along with any coalesced post-handshake
    /// wire bytes read during the final handshake flight.
    fn new_with_preroll(
        socket: S,
        established: Established,
        session_store: Option<(SessionCache, SessionKey)>,
        preroll: Vec<u8>,
    ) -> Self {
        let resumption = session_store.and_then(|(cache, cache_key)| {
            let resumption_master = established.resumption_master?;
            let cipher_suite = established.cipher_suite?;
            Some(ResumptionContext {
                resumption_master,
                hash: established.hash,
                cipher_suite,
                cache,
                cache_key,
            })
        });
        Self {
            socket,
            protectors: established.protectors,
            alpn: established.alpn,
            resumed: established.resumed,
            preroll,
            preroll_offset: 0,
            plaintext: Vec::new(),
            consumed: 0,
            peer_closed: false,
            header_scratch: [0u8; RECORD_HEADER_LEN],
            payload_scratch: Vec::new(),
            post_handshake_buf: Vec::new(),
            state: ReadState::default(),
            resumption,
            client_ap_secret: established.client_ap_secret,
            server_ap_secret: established.server_ap_secret,
            cipher_suite: established.cipher_suite,
            max_write_plaintext: established.max_write_plaintext.clamp(1, MAX_PLAINTEXT_LEN),
            write_buf: Vec::new(),
            write_offset: 0,
            pending_plaintext_len: 0,
            close_notify_sent: false,
            consecutive_key_updates: 0,
            total_key_updates: 0,
            consecutive_empty_records: 0,
        }
    }

    /// The ALPN protocol the server selected, if any.
    #[must_use]
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }

    /// Whether the TLS handshake resumed an existing session via PSK.
    #[must_use]
    pub const fn resumed(&self) -> bool {
        self.resumed
    }

    /// The transport beneath the record layer.
    ///
    /// This exists so an orchestrator can reach the transport's non-byte
    /// controls, such as an observation tap on the socket. Reading or writing
    /// through it would desynchronise the record layer.
    pub fn transport_mut(&mut self) -> &mut S {
        &mut self.socket
    }

    /// Which version's protectors the connection carries.
    #[must_use]
    pub const fn protectors_kind(&self) -> ProtectorsKind {
        match self.protectors {
            Protectors::Tls13 { .. } => ProtectorsKind::Tls13,
            Protectors::Tls12 { .. } => ProtectorsKind::Tls12,
        }
    }

    /// Drain any buffered ciphertext from `write_buf` to the underlying socket.
    fn poll_flush_write_buf(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.write_offset < self.write_buf.len() {
            let remaining = &self.write_buf[self.write_offset..];
            match std::pin::Pin::new(&mut self.socket).poll_write(cx, remaining) {
                std::task::Poll::Ready(Ok(0)) => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "underlying transport wrote zero bytes",
                    )));
                }
                std::task::Poll::Ready(Ok(n)) => {
                    self.write_offset += n;
                }
                std::task::Poll::Ready(Err(error)) => {
                    return std::task::Poll::Ready(Err(error));
                }
                std::task::Poll::Pending => {
                    return std::task::Poll::Pending;
                }
            }
        }
        self.write_buf.clear();
        self.write_offset = 0;
        std::task::Poll::Ready(Ok(()))
    }

    /// Seal a warning-level `close_notify` alert record and advance `write_seq`.
    fn seal_close_notify(&mut self) -> Result<Vec<u8>, OwnedTlsError> {
        let alert = [1u8, 0]; // warning-level close_notify
        let next_seq;
        let record = match &self.protectors {
            Protectors::Tls13 {
                write, write_seq, ..
            } => {
                next_seq = write_seq
                    .checked_add(1)
                    .ok_or_else(|| OwnedTlsError::Transport {
                        reason: "TLS 1.3 write sequence number exhausted".into(),
                    })?;
                write
                    .seal(*write_seq, CONTENT_ALERT, &alert)
                    .map_err(record_error)?
            }
            Protectors::Tls12 {
                write, write_seq, ..
            } => {
                next_seq = write_seq
                    .checked_add(1)
                    .ok_or_else(|| OwnedTlsError::Transport {
                        reason: "TLS 1.2 write sequence number exhausted".into(),
                    })?;
                write
                    .seal(*write_seq, CONTENT_ALERT, &alert)
                    .map_err(record_error)?
            }
        };
        match &mut self.protectors {
            Protectors::Tls13 { write_seq, .. } | Protectors::Tls12 { write_seq, .. } => {
                *write_seq = next_seq;
            }
        }
        self.close_notify_sent = true;
        Ok(record)
    }

    /// Send a close_notify and shut the transport down.
    ///
    /// # Errors
    /// A record-protection or transport write failure.
    pub async fn close(&mut self) -> Result<(), OwnedTlsError>
    where
        S: AsyncWrite + Unpin,
    {
        std::future::poll_fn(|cx| self.poll_flush_write_buf(cx))
            .await
            .map_err(|error| OwnedTlsError::Transport {
                reason: error.to_string(),
            })?;
        self.pending_plaintext_len = 0;
        if !self.close_notify_sent {
            let record = self.seal_close_notify()?;
            self.socket
                .write_all(&record)
                .await
                .map_err(|error| OwnedTlsError::Transport {
                    reason: error.to_string(),
                })?;
        }
        self.socket
            .flush()
            .await
            .map_err(|error| OwnedTlsError::Transport {
                reason: error.to_string(),
            })?;
        Ok(())
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for OwnedTlsStream<S> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        let this = self.get_mut();
        if this.close_notify_sent {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "cannot write application data after close_notify was sent",
            )));
        }
        // Drain any partially-written encrypted record from a prior poll before
        // sealing new plaintext. If an application-data record was sealed on a
        // previous poll that returned Pending, complete that poll_write once the
        // underlying socket finishes accepting the record.
        match this.poll_flush_write_buf(cx) {
            std::task::Poll::Ready(Ok(())) => {
                if this.pending_plaintext_len > 0 {
                    let committed = std::mem::replace(&mut this.pending_plaintext_len, 0);
                    if buf.len() < committed {
                        return std::task::Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!(
                                "retried write buffer ({} bytes) is smaller than previously committed plaintext ({committed} bytes)",
                                buf.len()
                            ),
                        )));
                    }
                    return std::task::Poll::Ready(Ok(committed));
                }
            }
            std::task::Poll::Ready(Err(error)) => {
                this.pending_plaintext_len = 0;
                return std::task::Poll::Ready(Err(error));
            }
            std::task::Poll::Pending => return std::task::Poll::Pending,
        }
        if buf.is_empty() {
            return std::task::Poll::Ready(Ok(0));
        }

        // Fragment at the negotiated record size limit (at most 2^14 bytes per
        // RFC 8446 §5.1 / RFC 5246 §6.2.1 / RFC 8449) so callers can pass
        // arbitrarily large buffers.
        let chunk = &buf[..buf.len().min(this.max_write_plaintext)];
        let next_seq;
        let record = match &this.protectors {
            Protectors::Tls13 {
                write, write_seq, ..
            } => {
                next_seq = write_seq.checked_add(1).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "TLS 1.3 write sequence number exhausted",
                    )
                })?;
                write
                    .seal(*write_seq, CONTENT_APPLICATION_DATA, chunk)
                    .map_err(|error| {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
                    })?
            }
            Protectors::Tls12 {
                write, write_seq, ..
            } => {
                next_seq = write_seq.checked_add(1).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "TLS 1.2 write sequence number exhausted",
                    )
                })?;
                write
                    .seal(*write_seq, CONTENT_APPLICATION_DATA, chunk)
                    .map_err(|error| {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
                    })?
            }
        };
        match &mut this.protectors {
            Protectors::Tls13 { write_seq, .. } | Protectors::Tls12 { write_seq, .. } => {
                *write_seq = next_seq;
            }
        }
        this.write_buf.extend_from_slice(&record);
        this.pending_plaintext_len = chunk.len();

        // Flush the sealed record to the underlying socket. Only return Ready
        // once the entire TLS record is written so callers that do not issue an
        // explicit `flush()` after `write_all()` never leave a partial TLS
        // record stranded in `write_buf`.
        match this.poll_flush_write_buf(cx) {
            std::task::Poll::Ready(Ok(())) => {
                let committed = std::mem::replace(&mut this.pending_plaintext_len, 0);
                std::task::Poll::Ready(Ok(committed))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(Err(error)) => {
                this.pending_plaintext_len = 0;
                std::task::Poll::Ready(Err(error))
            }
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();
        match this.poll_flush_write_buf(cx) {
            std::task::Poll::Ready(Ok(())) => {
                this.pending_plaintext_len = 0;
                std::pin::Pin::new(&mut this.socket).poll_flush(cx)
            }
            std::task::Poll::Ready(Err(error)) => {
                this.pending_plaintext_len = 0;
                std::task::Poll::Ready(Err(error))
            }
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let this = self.get_mut();
        match this.poll_flush_write_buf(cx) {
            std::task::Poll::Ready(Ok(())) => {
                this.pending_plaintext_len = 0;
            }
            std::task::Poll::Ready(Err(error)) => {
                this.pending_plaintext_len = 0;
                return std::task::Poll::Ready(Err(error));
            }
            std::task::Poll::Pending => return std::task::Poll::Pending,
        }
        if !this.close_notify_sent {
            let record = match this.seal_close_notify() {
                Ok(record) => record,
                Err(error) => {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        error.to_string(),
                    )));
                }
            };
            this.write_buf.extend_from_slice(&record);
            match this.poll_flush_write_buf(cx) {
                std::task::Poll::Ready(Ok(())) => {}
                std::task::Poll::Ready(Err(error)) => return std::task::Poll::Ready(Err(error)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
        std::pin::Pin::new(&mut this.socket).poll_shutdown(cx)
    }
}

/// The read state: filling the 5-byte record header, then the payload.
#[derive(Debug)]
enum ReadState {
    NeedHeader {
        filled: usize,
    },
    NeedPayload {
        header: [u8; RECORD_HEADER_LEN],
        filled: usize,
    },
}

impl Default for ReadState {
    fn default() -> Self {
        Self::NeedHeader { filled: 0 }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for OwnedTlsStream<S> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if out.remaining() == 0 {
            return std::task::Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        if this.consumed < this.plaintext.len() {
            let remaining_plaintext = &this.plaintext[this.consumed..];
            let take = remaining_plaintext.len().min(out.remaining());
            out.put_slice(&remaining_plaintext[..take]);
            this.consumed += take;
            if this.consumed == this.plaintext.len() {
                crate::zeroize::wipe(&mut this.plaintext);
                this.plaintext.clear();
                this.consumed = 0;
            }
            return std::task::Poll::Ready(Ok(()));
        }
        if this.peer_closed {
            return std::task::Poll::Ready(Ok(()));
        }

        // One record per poll: read the header, then the payload, then open.
        loop {
            if this.pending_plaintext_len == 0
                && !this.write_buf.is_empty()
                && let std::task::Poll::Ready(Err(error)) = this.poll_flush_write_buf(cx)
            {
                return std::task::Poll::Ready(Err(error));
            }
            match this.state {
                ReadState::NeedHeader { filled } => {
                    let mut buf = ReadBuf::new(&mut this.header_scratch[filled..]);
                    match poll_read_wire(
                        &mut this.socket,
                        &mut this.preroll,
                        &mut this.preroll_offset,
                        cx,
                        &mut buf,
                    ) {
                        std::task::Poll::Ready(Ok(())) => {
                            let filled_now = buf.filled().len();
                            if filled_now == 0 {
                                if filled == 0 && this.post_handshake_buf.is_empty() {
                                    this.peer_closed = true;
                                    return std::task::Poll::Ready(Ok(()));
                                }
                                return std::task::Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "peer closed connection mid-record",
                                )));
                            }
                            let filled = filled + filled_now;
                            if filled < RECORD_HEADER_LEN {
                                this.state = ReadState::NeedHeader { filled };
                                continue;
                            }
                            let complete = this.header_scratch;
                            let payload_len =
                                u16::from_be_bytes([complete[3], complete[4]]) as usize;
                            let max_record_len = match &this.protectors {
                                Protectors::Tls12 { read, .. } if read.is_cbc() => {
                                    MAX_CIPHERTEXT_LEN_TLS12
                                }
                                _ => MAX_CIPHERTEXT_LEN,
                            };
                            if payload_len > max_record_len {
                                return std::task::Poll::Ready(Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "record exceeds the limit",
                                )));
                            }
                            this.state = ReadState::NeedPayload {
                                header: complete,
                                filled: 0,
                            };
                            this.payload_scratch.clear();
                            this.payload_scratch.resize(payload_len, 0);
                        }
                        std::task::Poll::Ready(Err(error)) => {
                            return std::task::Poll::Ready(Err(error));
                        }
                        std::task::Poll::Pending => {
                            this.state = ReadState::NeedHeader { filled };
                            return std::task::Poll::Pending;
                        }
                    }
                }
                ReadState::NeedPayload { header, filled } => {
                    let payload_len = this.payload_scratch.len();
                    if filled < payload_len {
                        let mut buf = ReadBuf::new(&mut this.payload_scratch[filled..]);
                        match poll_read_wire(
                            &mut this.socket,
                            &mut this.preroll,
                            &mut this.preroll_offset,
                            cx,
                            &mut buf,
                        ) {
                            std::task::Poll::Ready(Ok(())) => {
                                let filled_now = buf.filled().len();
                                if filled_now == 0 {
                                    return std::task::Poll::Ready(Err(std::io::Error::new(
                                        std::io::ErrorKind::UnexpectedEof,
                                        "peer closed connection mid-record payload",
                                    )));
                                }
                                let filled = filled + filled_now;
                                if filled < payload_len {
                                    this.state = ReadState::NeedPayload { header, filled };
                                    continue;
                                }
                            }
                            std::task::Poll::Ready(Err(error)) => {
                                return std::task::Poll::Ready(Err(error));
                            }
                            std::task::Poll::Pending => {
                                this.state = ReadState::NeedPayload { header, filled };
                                return std::task::Poll::Pending;
                            }
                        }
                    }
                    let mut record = Vec::with_capacity(RECORD_HEADER_LEN + payload_len);
                    record.extend_from_slice(&header);
                    record.extend_from_slice(&this.payload_scratch);
                    this.state = ReadState::NeedHeader { filled: 0 };
                    let (content_type, mut plaintext) = this
                        .open_post_handshake(record.as_slice())
                        .map_err(|error| {
                            std::io::Error::new(std::io::ErrorKind::InvalidData, error.to_string())
                        })?;
                    match content_type {
                        CONTENT_APPLICATION_DATA => {
                            if plaintext.is_empty() {
                                this.consecutive_empty_records =
                                    this.consecutive_empty_records.saturating_add(1);
                                if this.consecutive_empty_records > MAX_CONSECUTIVE_EMPTY_RECORDS {
                                    return std::task::Poll::Ready(Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        "peer sent too many consecutive empty or non-data records",
                                    )));
                                }
                                continue;
                            }
                            this.consecutive_empty_records = 0;
                            this.consecutive_key_updates = 0;
                            let take = plaintext.len().min(out.remaining());
                            out.put_slice(&plaintext[..take]);
                            if take < plaintext.len() {
                                this.plaintext = plaintext;
                                this.consumed = take;
                            } else {
                                crate::zeroize::wipe(&mut plaintext);
                            }
                            return std::task::Poll::Ready(Ok(()));
                        }
                        CONTENT_ALERT => {
                            match plaintext.as_slice() {
                                // close_notify (warning or fatal level)
                                [1 | 2, 0] => {
                                    this.peer_closed = true;
                                    return std::task::Poll::Ready(Ok(()));
                                }
                                // RFC 8446 §6.1: user_canceled warning alert is
                                // commonly sent right before close_notify; ignore it
                                // up to the empty-record spin bound.
                                [1, 90] => {
                                    this.consecutive_empty_records =
                                        this.consecutive_empty_records.saturating_add(1);
                                    if this.consecutive_empty_records
                                        > MAX_CONSECUTIVE_EMPTY_RECORDS
                                    {
                                        return std::task::Poll::Ready(Err(std::io::Error::new(
                                            std::io::ErrorKind::InvalidData,
                                            "peer sent too many consecutive user_canceled alerts",
                                        )));
                                    }
                                    continue;
                                }
                                [level, description] => {
                                    return std::task::Poll::Ready(Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        OwnedTlsError::Alert {
                                            level: *level,
                                            description: *description,
                                        }
                                        .to_string(),
                                    )));
                                }
                                _ => {
                                    return std::task::Poll::Ready(Err(std::io::Error::new(
                                        std::io::ErrorKind::InvalidData,
                                        "malformed alert record",
                                    )));
                                }
                            }
                        }
                        other => {
                            return std::task::Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("unexpected post-handshake content type {other:#04x}"),
                            )));
                        }
                    }
                }
            }
        }
    }
}

impl<S> OwnedTlsStream<S> {
    /// Open one post-establishment record and classify its inner content.
    fn open_post_handshake(&mut self, record: &[u8]) -> Result<(u8, Vec<u8>), OwnedTlsError> {
        let advanced;
        let (inner, payload) = match &self.protectors {
            Protectors::Tls13 { read, read_seq, .. } => {
                let next_seq = read_seq
                    .checked_add(1)
                    .ok_or_else(|| OwnedTlsError::Transport {
                        reason: "TLS 1.3 read sequence number exhausted".into(),
                    })?;
                let (inner, payload) = read.open(*read_seq, record).map_err(record_error)?;
                advanced = next_seq;
                (inner, payload)
            }
            Protectors::Tls12 { read, read_seq, .. } => {
                let next_seq = read_seq
                    .checked_add(1)
                    .ok_or_else(|| OwnedTlsError::Transport {
                        reason: "TLS 1.2 read sequence number exhausted".into(),
                    })?;
                let (inner, payload) = read.open(*read_seq, record).map_err(record_error)?;
                advanced = next_seq;
                (inner, payload)
            }
        };
        match &mut self.protectors {
            Protectors::Tls13 { read_seq, .. } | Protectors::Tls12 { read_seq, .. } => {
                *read_seq = advanced;
            }
        }
        // RFC 8446 §5.1: handshake messages MUST NOT be interleaved with other
        // record types.
        if inner != CONTENT_HANDSHAKE && !self.post_handshake_buf.is_empty() {
            return Err(OwnedTlsError::Handshake(
                HandshakeError::ProtocolViolation {
                    reason: "post-handshake message was interrupted by another record type".into(),
                },
            ));
        }
        if inner == CONTENT_HANDSHAKE {
            if matches!(self.protectors, Protectors::Tls12 { .. }) {
                return Err(OwnedTlsError::Handshake(HandshakeError::ProtocolViolation {
                    reason: "post-handshake handshake messages (renegotiation) are not permitted in TLS 1.2".into(),
                }));
            }
            if payload.is_empty() {
                return Err(OwnedTlsError::Handshake(
                    HandshakeError::ProtocolViolation {
                        reason: "zero-length post-handshake handshake fragment (RFC 8446 §5.1)"
                            .into(),
                    },
                ));
            }
            self.post_handshake_buf.extend_from_slice(&payload);
            if self.post_handshake_buf.len() > MAX_FLIGHT_BYTES {
                return Err(OwnedTlsError::Handshake(
                    HandshakeError::FlightBufferExceeded {
                        len: self.post_handshake_buf.len(),
                        max: MAX_FLIGHT_BYTES,
                    },
                ));
            }
            let mut msgs_in_record = 0u32;
            while let Some((kind, message)) = take_post_handshake_vec(&mut self.post_handshake_buf)
            {
                msgs_in_record = msgs_in_record.saturating_add(1);
                if self
                    .consecutive_empty_records
                    .saturating_add(msgs_in_record)
                    > MAX_CONSECUTIVE_EMPTY_RECORDS
                {
                    return Err(OwnedTlsError::Handshake(
                        HandshakeError::ProtocolViolation {
                            reason: "peer sent too many consecutive post-handshake messages".into(),
                        },
                    ));
                }
                match kind {
                    NEW_SESSION_TICKET => {
                        let parsed = parse_new_session_ticket(&message).ok_or_else(|| {
                            OwnedTlsError::Handshake(HandshakeError::ProtocolViolation {
                                reason:
                                    "malformed TLS 1.3 NewSessionTicket message (RFC 8446 §4.6.1)"
                                        .into(),
                            })
                        })?;
                        if let Some(ctx) = &self.resumption {
                            let psk = ctx
                                .resumption_master
                                .hkdf_expand_label(
                                    "resumption",
                                    &parsed.nonce,
                                    ctx.hash.output_len(),
                                )
                                .map_err(HandshakeError::from)?;
                            ctx.cache.insert(
                                ctx.cache_key.clone(),
                                ResumptionTicket {
                                    ticket: parsed.ticket,
                                    psk,
                                    hash: ctx.hash,
                                    cipher_suite: ctx.cipher_suite,
                                    ticket_age_add: parsed.age_add,
                                    lifetime_secs: parsed.lifetime_secs,
                                    received_at: std::time::Instant::now(),
                                },
                            );
                        }
                    }
                    KEY_UPDATE => {
                        if !self.post_handshake_buf.is_empty() {
                            return Err(OwnedTlsError::Handshake(
                                HandshakeError::ProtocolViolation {
                                    reason: "KeyUpdate was followed by trailing bytes in the same record before key rotation (RFC 8446 §5.1)".into(),
                                },
                            ));
                        }
                        self.handle_key_update(&message)?;
                    }
                    other => {
                        return Err(OwnedTlsError::UnsupportedPostHandshake { got: other });
                    }
                }
            }
            // Account for additional messages packed into one record; the caller
            // increments `consecutive_empty_records` once for this record.
            if msgs_in_record > 1 {
                self.consecutive_empty_records = self
                    .consecutive_empty_records
                    .saturating_add(msgs_in_record - 1);
            }
            return Ok((CONTENT_APPLICATION_DATA, Vec::new()));
        }
        Ok((inner, payload))
    }

    /// Process a TLS 1.3 `KeyUpdate` message (RFC 8446 §4.6.3).
    fn handle_key_update(&mut self, message: &[u8]) -> Result<(), OwnedTlsError> {
        let &[request_update] = message else {
            return Err(OwnedTlsError::Handshake(
                HandshakeError::ProtocolViolation {
                    reason: "KeyUpdate payload must be exactly 1 byte".into(),
                },
            ));
        };
        if request_update != 0 && request_update != 1 {
            return Err(OwnedTlsError::Handshake(
                HandshakeError::ProtocolViolation {
                    reason: format!("invalid KeyUpdate request_update value {request_update}"),
                },
            ));
        }
        self.consecutive_key_updates = self.consecutive_key_updates.saturating_add(1);
        self.total_key_updates = self.total_key_updates.saturating_add(1);
        if self.consecutive_key_updates > MAX_CONSECUTIVE_KEY_UPDATES
            || self.total_key_updates > MAX_TOTAL_KEY_UPDATES
        {
            return Err(OwnedTlsError::Handshake(
                HandshakeError::ProtocolViolation {
                    reason: "peer exceeded TLS 1.3 KeyUpdate rate limit".into(),
                },
            ));
        }
        let suite = self.cipher_suite.ok_or_else(|| {
            OwnedTlsError::Handshake(HandshakeError::ProtocolViolation {
                reason: "KeyUpdate received without a TLS 1.3 cipher suite".into(),
            })
        })?;
        let (algorithm, _, key_len) = suite_params(suite).ok_or_else(|| {
            OwnedTlsError::Handshake(HandshakeError::NegotiationFailed {
                reason: format!("unsupported TLS 1.3 cipher suite {suite:#06x} in KeyUpdate"),
            })
        })?;
        let server_ap = self.server_ap_secret.as_ref().ok_or_else(|| {
            OwnedTlsError::Handshake(HandshakeError::ProtocolViolation {
                reason: "KeyUpdate received without server application traffic secret".into(),
            })
        })?;
        let next_server_ap = server_ap
            .next_traffic_secret()
            .map_err(HandshakeError::from)?;
        let read_keys = next_server_ap
            .traffic_keys(key_len)
            .map_err(HandshakeError::from)?;
        let new_read = RecordUnprotector13::new(algorithm, &read_keys.key, read_keys.iv)
            .map_err(record_error)?;
        self.server_ap_secret = Some(next_server_ap);
        match &mut self.protectors {
            Protectors::Tls13 { read, read_seq, .. } => {
                *read = new_read;
                *read_seq = 0;
            }
            Protectors::Tls12 { .. } => {
                return Err(OwnedTlsError::Handshake(
                    HandshakeError::ProtocolViolation {
                        reason: "KeyUpdate is not valid in TLS 1.2".into(),
                    },
                ));
            }
        }

        if request_update == 1 {
            let client_ap = self.client_ap_secret.as_ref().ok_or_else(|| {
                OwnedTlsError::Handshake(HandshakeError::ProtocolViolation {
                    reason: "KeyUpdate response requires client application traffic secret".into(),
                })
            })?;
            let response_msg = [KEY_UPDATE, 0x00, 0x00, 0x01, 0x00];
            let record = match &self.protectors {
                Protectors::Tls13 {
                    write, write_seq, ..
                } => write
                    .seal(*write_seq, CONTENT_HANDSHAKE, &response_msg)
                    .map_err(record_error)?,
                Protectors::Tls12 { .. } => unreachable!(),
            };
            let unsent = self.write_buf.len().saturating_sub(self.write_offset);
            if unsent.saturating_add(record.len()) > MAX_CONTROL_WRITE_BUF {
                return Err(OwnedTlsError::Handshake(
                    HandshakeError::ProtocolViolation {
                        reason: "write buffer limit exceeded while queuing KeyUpdate response"
                            .into(),
                    },
                ));
            }
            self.write_buf.extend_from_slice(&record);

            let next_client_ap = client_ap
                .next_traffic_secret()
                .map_err(HandshakeError::from)?;
            let write_keys = next_client_ap
                .traffic_keys(key_len)
                .map_err(HandshakeError::from)?;
            let new_write = RecordProtector13::new(algorithm, &write_keys.key, write_keys.iv)
                .map_err(record_error)?;
            self.client_ap_secret = Some(next_client_ap);
            if let Protectors::Tls13 {
                write, write_seq, ..
            } = &mut self.protectors
            {
                *write = new_write;
                *write_seq = 0;
            }
        }
        Ok(())
    }
}

/// Read wire bytes from `preroll` first, then from `socket`.
fn poll_read_wire<S: AsyncRead + Unpin>(
    socket: &mut S,
    preroll: &mut Vec<u8>,
    preroll_offset: &mut usize,
    cx: &mut std::task::Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> std::task::Poll<std::io::Result<()>> {
    if *preroll_offset < preroll.len() {
        let available = &preroll[*preroll_offset..];
        let take = available.len().min(buf.remaining());
        buf.put_slice(&available[..take]);
        *preroll_offset += take;
        if *preroll_offset == preroll.len() {
            *preroll = Vec::new();
            *preroll_offset = 0;
        }
        return std::task::Poll::Ready(Ok(()));
    }
    std::pin::Pin::new(socket).poll_read(cx, buf)
}

/// A record-layer failure outside the handshake: a connection killer with
/// no recovery.
fn record_error(error: crate::record::RecordError) -> OwnedTlsError {
    OwnedTlsError::Transport {
        reason: error.to_string(),
    }
}

fn take_post_handshake_vec(buffer: &mut Vec<u8>) -> Option<(u8, Vec<u8>)> {
    if buffer.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([0, buffer[1], buffer[2], buffer[3]]) as usize;
    if buffer.len() < 4 + len {
        return None;
    }
    let kind = buffer[0];
    let message: Vec<u8> = buffer.drain(..4 + len).collect();
    Some((kind, message[4..].to_vec()))
}

#[cfg(test)]
mod tests;
