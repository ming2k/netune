// SPDX-License-Identifier: MIT

//! Sans-IO owned QUIC connection core.
//!
//! This is the production core behind the async endpoint. It owns the QUIC
//! packet spaces, TLS handshake wiring, stream state and flow-control windows.
//! It never opens a socket; `endpoint` feeds it datagrams and sends the bytes
//! it emits.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use rustls::pki_types::ServerName;
use rustls::quic::{DirectionalKeys, KeyChange, Keys, PacketKey, Secrets};
use rustls::{ClientConfig, Side};

use crate::congestion::{Congestion, CongestionControllerFactory};
use crate::crypto::{
    TlsSession, decode_retry, initial_keys_for_version, long_header_info, protect_long,
    protect_short, unprotect_long, unprotect_short_with,
};
use crate::error::QuicError;
use crate::profile::CongestionAlgorithm;
use crate::session::SessionCache;
use crate::wire::frame::{AckFrame, AckRange, Frame};
use crate::wire::packet::{LongPacket, LongType, ShortPacket, VersionNegotiation};
use crate::wire::transport_parameters::TransportParameters;

/// The three QUIC packet-number spaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Level {
    Initial = 0,
    Handshake = 1,
    OneRtt = 2,
}

const LEVELS: [Level; 3] = [Level::Initial, Level::Handshake, Level::OneRtt];
const MAX_STREAM_BUFFER: usize = 16 * 1024 * 1024;
/// Bound on out-of-order STREAM chunks per stream to prevent tiny-chunk OOM DoS.
const MAX_STREAM_OOO_CHUNKS: usize = 2048;
/// Maximum number of packets emitted per `poll_transmit` call per level.
const MAX_PACKETS_PER_TRANSMIT: usize = 16;
/// RFC 9002 §6.1.1 packet reordering threshold.
const PACKET_LOSS_THRESHOLD: u64 = 3;
/// Bound on out-of-order CRYPTO data retained for one packet space.
///
/// CRYPTO frames are not flow-controlled, so a peer that sends ever-higher
/// offsets with a gap at `crypto_read` would otherwise grow reassembly memory
/// without limit (RFC 9000 §7.5 allows discarding or refusing such a stream).
const MAX_CRYPTO_BUFFER: usize = 256 * 1024;
/// Bound on the number of out-of-order CRYPTO chunks per space, so many tiny
/// frames cannot exhaust memory through bookkeeping alone.
const MAX_CRYPTO_CHUNKS: usize = 64;
/// How many recent received packet numbers are retained for ACK generation.
///
/// Without a bound this set grows by one entry per datagram for the lifetime
/// of a connection. Older numbers are already acknowledged; dropping them only
/// widens the range a peer may retransmit.
const MAX_RECEIVED_PACKETS: usize = 4096;
/// How many disjoint ranges one ACK frame may carry.
const MAX_ACK_RANGES: usize = 32;
const MAX_DATAGRAM: usize = 1200;
/// Header and AEAD-tag reserve for one datagram. A sender that ignores this
/// budget fragments at the IP layer or gets `EMSGSIZE` from the UDP stack.
const PACKET_OVERHEAD: usize = 64;
/// Datagram size validated by DPLPMTUD before any larger packet is sent.
const MIN_VALIDATED_MTU: usize = MAX_DATAGRAM;
const MAX_PROBE_MTU: usize = 1500;
const PROBE_STEP: usize = 100;
const PROBE_INTERVAL: Duration = Duration::from_secs(1);
const MAX_STREAM_FRAME: usize = 1000;

fn frame_len(frame: &Frame) -> Result<usize, QuicError> {
    frame
        .encoded_len()
        .map_err(|error| QuicError::Protocol(error.to_string()))
}

/// Result of a stream read.
pub(crate) enum ReadResult {
    Data(Bytes),
    Fin,
    Reset(u64),
    Pending,
}

struct Space {
    keys: Option<Keys>,
    next_pn: u64,
    received: BTreeSet<u64>,
    evicted_up_to: Option<u64>,
    ack_pending: bool,
    crypto_send: Vec<u8>,
    crypto_sent: usize,
    crypto_recv: BTreeMap<u64, Bytes>,
    crypto_read: u64,
}

impl Space {
    fn new(keys: Option<Keys>) -> Self {
        Self {
            keys,
            next_pn: 0,
            received: BTreeSet::new(),
            evicted_up_to: None,
            ack_pending: false,
            crypto_send: Vec::new(),
            crypto_sent: 0,
            crypto_recv: BTreeMap::new(),
            crypto_read: 0,
        }
    }
}

struct SendState {
    /// Absolute stream offset of `data[0]`.
    base: u64,
    data: VecDeque<u8>,
    sent: u64,
    fin: bool,
    fin_sent: bool,
    reset: Option<u64>,
    reset_at: Option<u64>,
    reset_frame_sent: bool,
    max_data: u64,
}

impl SendState {
    fn total_len(&self) -> u64 {
        self.base.saturating_add(self.data.len() as u64)
    }
}

struct RecvState {
    chunks: BTreeMap<u64, Bytes>,
    read: u64,
    highest: u64,
    fin: Option<u64>,
    max_data: u64,
    window: u64,
    consumed: u64,
    stopped: bool,
    reset: Option<u64>,
    reliable_size: Option<u64>,
    counted_closed: bool,
}

struct Stream {
    send: Option<SendState>,
    recv: Option<RecvState>,
}

struct OneRttKeys {
    secrets: Secrets,
    key_phase: bool,
    next_local: Option<Box<dyn PacketKey>>,
    next_remote: Option<Box<dyn PacketKey>>,
    previous_remote: Option<Box<dyn PacketKey>>,
}

struct SentPacket {
    level: Level,
    packet_number: u64,
    time: Instant,
    size: u64,
    frames: Vec<Frame>,
    probe: bool,
}

/// Client-side knobs that are not part of the QUIC wire parameters.
pub(crate) struct ClientOptions {
    pub version: u32,
    pub supported_versions: Vec<u32>,
    pub congestion: CongestionAlgorithm,
    pub congestion_factory: Option<std::sync::Arc<dyn CongestionControllerFactory>>,
    pub early_data: bool,
    pub keep_alive: Option<Duration>,
    pub session_cache: Option<std::sync::Arc<SessionCache>>,
    pub session_key: String,
}

/// Server-side knobs that are not part of the QUIC wire parameters.
pub(crate) struct ServerCoreOptions {
    pub version: u32,
    pub congestion: CongestionAlgorithm,
    pub congestion_factory: Option<std::sync::Arc<dyn CongestionControllerFactory>>,
    pub keep_alive: Option<Duration>,
    /// `true` when the client's source address was already validated (e.g. via Retry).
    pub address_validated: bool,
}

/// The owned QUIC connection state.
pub(crate) struct Core {
    side: Side,
    tls: TlsSession,
    spaces: [Space; 3],
    original_dcid: Vec<u8>,
    local_cid: Vec<u8>,
    peer_cid: Vec<u8>,
    local_tp: TransportParameters,
    peer_tp: Option<TransportParameters>,
    peer_params_applied: bool,
    streams: HashMap<u64, Stream>,
    closed_streams: HashSet<u64>,
    accept_bi: VecDeque<u64>,
    accept_uni: VecDeque<u64>,
    next_bidi: u64,
    next_uni: u64,
    opened_bidi: u64,
    opened_uni: u64,
    peer_max_bidi: u64,
    peer_max_uni: u64,
    local_max_streams_bidi: u64,
    local_max_streams_uni: u64,
    peer_closed_bidi: u64,
    peer_closed_uni: u64,
    send_max_data: u64,
    send_data: u64,
    recv_data: u64,
    local_max_data: u64,
    recv_consumed: u64,
    send_level: Level,
    read_level: Level,
    established: bool,
    handshake_done: bool,
    outgoing: Vec<Vec<u8>>,
    control_frames: Vec<Frame>,
    closed: Option<(u64, String)>,
    last_activity: Instant,
    last_keep_alive: Instant,
    ack_eliciting_since_receive: bool,
    sent: Vec<SentPacket>,
    retransmit: [Vec<Frame>; 3],
    srtt: Option<Duration>,
    min_rtt: Option<Duration>,
    rttvar: Duration,
    pto: Duration,
    peer_max_datagram: Option<u64>,
    send_datagrams: VecDeque<Bytes>,
    recv_datagrams: VecDeque<Bytes>,
    congestion: Congestion,
    bytes_in_flight: u64,
    peer_reset_token: Option<[u8; 16]>,
    one_rtt: Option<OneRttKeys>,
    one_rtt_packets: u64,
    client_config: Option<std::sync::Arc<ClientConfig>>,
    server_name: Option<ServerName<'static>>,
    client_tp: TransportParameters,
    initial_token: Vec<u8>,
    initial_odcid: Vec<u8>,
    retried: bool,
    retry_source_cid: Option<Vec<u8>>,
    version: u32,
    supported_versions: Vec<u32>,
    migration_disabled: bool,
    path_challenge: Option<[u8; 8]>,
    path_validated: bool,
    address_validated: bool,
    bytes_received: u64,
    bytes_sent: u64,
    early_data_enabled: bool,
    early_keys: Option<DirectionalKeys>,
    early_frames: Vec<Frame>,
    early_data_accepted: bool,
    early_data_available: bool,
    keep_alive: Option<Duration>,
    validated_mtu: usize,
    probe_ceiling: usize,
    probe_target: Option<usize>,
    probe_packet: Option<u64>,
    probe_pending: bool,
    probe_next_at: Instant,
    session_cache: Option<std::sync::Arc<SessionCache>>,
    session_key: String,
}

impl Core {
    fn is_server(&self) -> bool {
        self.side == Side::Server
    }

    /// Create a client core. The first ClientHello is queued by `poll_transmit`.
    pub(crate) fn client(
        client_config: std::sync::Arc<ClientConfig>,
        server_name: ServerName<'static>,
        original_dcid: Vec<u8>,
        local_cid: Vec<u8>,
        local_tp: TransportParameters,
        options: ClientOptions,
    ) -> Result<Self, QuicError> {
        if options.keep_alive == Some(Duration::ZERO) {
            return Err(QuicError::Config(
                "keep_alive must be greater than zero".to_string(),
            ));
        }
        let initial = initial_keys_for_version(&original_dcid, Side::Client, options.version)?;
        let local_max_data = local_tp.initial_max_data.unwrap_or(0);
        let local_max_streams_bidi = local_tp.initial_max_streams_bidi.unwrap_or(0);
        let local_max_streams_uni = local_tp.initial_max_streams_uni.unwrap_or(0);
        let client_tp = local_tp.clone();
        let migration_disabled = local_tp.disable_active_migration;
        let initial_odcid = original_dcid.clone();
        let encoded_tp = local_tp
            .encode()
            .map_err(|error| QuicError::Protocol(error.to_string()))?
            .to_vec();
        let tls = TlsSession::client_with_version(
            client_config.clone(),
            server_name.clone(),
            encoded_tp,
            options.version,
        )?;
        let early_keys = if options.early_data {
            tls.zero_rtt_keys()
        } else {
            None
        };
        let cached = options
            .session_cache
            .as_ref()
            .and_then(|cache| cache.get(&options.session_key));
        let early_data_available = early_keys.is_some() && cached.is_some();
        let mut core = Self {
            side: Side::Client,
            tls,
            spaces: [
                Space::new(Some(initial)),
                Space::new(None),
                Space::new(None),
            ],
            original_dcid,
            local_cid,
            peer_cid: Vec::new(),
            local_tp,
            peer_tp: None,
            peer_params_applied: false,
            streams: HashMap::new(),
            closed_streams: HashSet::new(),
            accept_bi: VecDeque::new(),
            accept_uni: VecDeque::new(),
            next_bidi: 0,
            next_uni: 2,
            opened_bidi: 0,
            opened_uni: 0,
            peer_max_bidi: 0,
            peer_max_uni: 0,
            local_max_streams_bidi,
            local_max_streams_uni,
            peer_closed_bidi: 0,
            peer_closed_uni: 0,
            send_max_data: 0,
            send_data: 0,
            recv_data: 0,
            local_max_data,
            recv_consumed: 0,
            send_level: Level::Initial,
            read_level: Level::Initial,
            established: false,
            handshake_done: false,
            outgoing: Vec::new(),
            control_frames: Vec::new(),
            closed: None,
            last_activity: Instant::now(),
            last_keep_alive: Instant::now(),
            ack_eliciting_since_receive: false,
            sent: Vec::new(),
            retransmit: [Vec::new(), Vec::new(), Vec::new()],
            srtt: None,
            min_rtt: None,
            rttvar: Duration::ZERO,
            pto: Duration::from_secs(1),
            peer_max_datagram: None,
            send_datagrams: VecDeque::new(),
            recv_datagrams: VecDeque::new(),
            congestion: Congestion::new_with_factory(
                options.congestion,
                options.congestion_factory.as_ref(),
                Instant::now(),
            ),
            bytes_in_flight: 0,
            peer_reset_token: None,
            one_rtt: None,
            one_rtt_packets: 0,
            client_config: Some(client_config),
            server_name: Some(server_name),
            client_tp,
            initial_token: Vec::new(),
            initial_odcid,
            retried: false,
            retry_source_cid: None,
            version: options.version,
            supported_versions: options.supported_versions,
            migration_disabled,
            path_challenge: None,
            path_validated: false,
            address_validated: true,
            bytes_received: 0,
            bytes_sent: 0,
            early_data_enabled: options.early_data,
            early_keys,
            early_frames: Vec::new(),
            early_data_accepted: false,
            early_data_available,
            keep_alive: options.keep_alive,
            validated_mtu: MIN_VALIDATED_MTU,
            probe_ceiling: MIN_VALIDATED_MTU,
            probe_target: None,
            probe_packet: None,
            probe_pending: false,
            probe_next_at: Instant::now() + PROBE_INTERVAL,
            session_cache: options.session_cache,
            session_key: options.session_key,
        };
        if let Some(parameters) = cached {
            core.apply_peer_parameters(parameters);
        }
        core.drain_tls()?;
        Ok(core)
    }

    /// Create a server core for an accepted Initial packet.
    pub(crate) fn server(
        tls: TlsSession,
        original_dcid: Vec<u8>,
        local_cid: Vec<u8>,
        peer_cid: Vec<u8>,
        local_tp: TransportParameters,
        options: ServerCoreOptions,
    ) -> Result<Self, QuicError> {
        let initial = initial_keys_for_version(&original_dcid, Side::Server, options.version)?;
        let local_max_data = local_tp.initial_max_data.unwrap_or(0);
        let local_max_streams_bidi = local_tp.initial_max_streams_bidi.unwrap_or(0);
        let local_max_streams_uni = local_tp.initial_max_streams_uni.unwrap_or(0);
        let initial_odcid = original_dcid.clone();
        let migration_disabled = local_tp.disable_active_migration;
        Ok(Self {
            side: Side::Server,
            tls,
            spaces: [
                Space::new(Some(initial)),
                Space::new(None),
                Space::new(None),
            ],
            original_dcid,
            local_cid,
            peer_cid,
            local_tp,
            peer_tp: None,
            peer_params_applied: false,
            streams: HashMap::new(),
            closed_streams: HashSet::new(),
            accept_bi: VecDeque::new(),
            accept_uni: VecDeque::new(),
            next_bidi: 1,
            next_uni: 3,
            opened_bidi: 0,
            opened_uni: 0,
            peer_max_bidi: 0,
            peer_max_uni: 0,
            local_max_streams_bidi,
            local_max_streams_uni,
            peer_closed_bidi: 0,
            peer_closed_uni: 0,
            send_max_data: 0,
            send_data: 0,
            recv_data: 0,
            local_max_data,
            recv_consumed: 0,
            send_level: Level::Initial,
            read_level: Level::Initial,
            established: false,
            handshake_done: false,
            outgoing: Vec::new(),
            control_frames: Vec::new(),
            closed: None,
            last_activity: Instant::now(),
            last_keep_alive: Instant::now(),
            ack_eliciting_since_receive: false,
            sent: Vec::new(),
            retransmit: [Vec::new(), Vec::new(), Vec::new()],
            srtt: None,
            min_rtt: None,
            rttvar: Duration::ZERO,
            pto: Duration::from_secs(1),
            peer_max_datagram: None,
            send_datagrams: VecDeque::new(),
            recv_datagrams: VecDeque::new(),
            congestion: Congestion::new_with_factory(
                options.congestion,
                options.congestion_factory.as_ref(),
                Instant::now(),
            ),
            bytes_in_flight: 0,
            peer_reset_token: None,
            one_rtt: None,
            one_rtt_packets: 0,
            client_config: None,
            server_name: None,
            client_tp: TransportParameters::default(),
            initial_token: Vec::new(),
            initial_odcid,
            retried: false,
            retry_source_cid: None,
            version: options.version,
            supported_versions: vec![options.version],
            migration_disabled,
            path_challenge: None,
            path_validated: false,
            address_validated: options.address_validated,
            bytes_received: 0,
            bytes_sent: 0,
            early_data_enabled: false,
            early_keys: None,
            early_frames: Vec::new(),
            early_data_accepted: false,
            early_data_available: false,
            keep_alive: options.keep_alive,
            validated_mtu: MIN_VALIDATED_MTU,
            probe_ceiling: MIN_VALIDATED_MTU,
            probe_target: None,
            probe_packet: None,
            probe_pending: false,
            probe_next_at: Instant::now() + PROBE_INTERVAL,
            session_cache: None,
            session_key: String::new(),
        })
    }

    pub(crate) fn is_established(&self) -> bool {
        self.established
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.is_some()
    }

    pub(crate) fn take_outgoing(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outgoing)
    }

    pub(crate) fn close(&mut self, code: u64, reason: &str) {
        if self.closed.is_some() {
            return;
        }
        // A CONNECTION_CLOSE frame must fit one packet. Keep a UTF-8 boundary
        // so a caller-supplied reason cannot make the close frame unsendable.
        let mut end = reason.len().min(512);
        while end > 0 && !reason.is_char_boundary(end) {
            end -= 1;
        }
        self.closed = Some((code, reason[..end].to_string()));
        self.control_frames.push(Frame::ConnectionCloseApplication {
            error_code: code,
            reason: Bytes::copy_from_slice(&reason.as_bytes()[..end]),
        });
    }

    pub(crate) fn migration_disabled(&self) -> bool {
        self.migration_disabled
    }

    #[cfg(test)]
    pub(crate) fn begin_path_validation(&mut self, challenge: [u8; 8]) {
        self.path_challenge = Some(challenge);
        self.path_validated = false;
        self.control_frames.push(Frame::PathChallenge(challenge));
    }

    /// Build a standalone 1-RTT packet carrying only `PATH_CHALLENGE` (padded
    /// to 1200 bytes per RFC 9000 §8.2.1) for probing an unvalidated candidate
    /// peer address without redirecting application traffic to it.
    pub(crate) fn build_path_challenge_packet(
        &mut self,
        challenge: [u8; 8],
    ) -> Result<Option<Vec<u8>>, QuicError> {
        self.path_challenge = Some(challenge);
        self.path_validated = false;
        if self.spaces[Level::OneRtt as usize].keys.is_none() {
            return Ok(None);
        }
        let packet_number = self.spaces[Level::OneRtt as usize].next_pn;
        let frames = vec![Frame::PathChallenge(challenge)];
        let mut payload = BytesMut::new();
        for frame in &frames {
            frame
                .encode(&mut payload)
                .map_err(|error| QuicError::Protocol(error.to_string()))?;
        }
        let mut protected = self.protect(Level::OneRtt, packet_number, payload.freeze())?;
        if protected.len() < MAX_DATAGRAM {
            let padding = MAX_DATAGRAM - protected.len();
            let mut padded_frames = frames.clone();
            padded_frames.push(Frame::Padding { len: padding });
            let mut padded_payload = BytesMut::new();
            for frame in &padded_frames {
                frame
                    .encode(&mut padded_payload)
                    .map_err(|error| QuicError::Protocol(error.to_string()))?;
            }
            protected = self.protect(Level::OneRtt, packet_number, padded_payload.freeze())?;
        }
        self.spaces[Level::OneRtt as usize].next_pn += 1;
        Ok(Some(protected.to_vec()))
    }

    pub(crate) fn path_validated(&self) -> bool {
        self.path_validated
    }

    pub(crate) fn early_data_available(&self) -> bool {
        self.early_data_available && self.early_keys.is_some() && !self.established
    }

    pub(crate) fn early_data_accepted(&self) -> bool {
        self.early_data_accepted
    }

    pub(crate) fn max_datagram_size(&self) -> Option<usize> {
        self.peer_max_datagram.map(|frame_max| {
            // `max_datagram_frame_size` bounds the whole DATAGRAM frame, so the
            // application payload must leave room for the frame type and the
            // length varint. Solve p + 1 + varint_len(p) <= frame_max.
            let frame_max = usize::try_from(frame_max)
                .unwrap_or(usize::MAX)
                .min(self.validated_mtu.saturating_sub(PACKET_OVERHEAD));
            let mut payload = frame_max.saturating_sub(2);
            for _ in 0..3 {
                let overhead = 1 + crate::wire::varint::encoded_len(payload as u64);
                let next = frame_max.saturating_sub(overhead);
                if next >= payload {
                    break;
                }
                payload = next;
            }
            payload
        })
    }

    pub(crate) fn send_datagram(&mut self, data: Bytes) -> Result<(), QuicError> {
        let Some(maximum) = self.max_datagram_size() else {
            return Err(QuicError::DatagramsNotSupported);
        };
        if data.len() > maximum {
            return Err(QuicError::DatagramTooLarge {
                max: maximum,
                size: data.len(),
            });
        }
        self.send_datagrams.push_back(data);
        Ok(())
    }

    pub(crate) fn recv_datagram(&mut self) -> Option<Bytes> {
        self.recv_datagrams.pop_front()
    }

    /// The negotiated idle timeout, lifted to at least three times the current
    /// PTO (RFC 9000 Section 10.1). `None` means neither endpoint advertised one.
    fn effective_idle_timeout(&self) -> Option<Duration> {
        let local = self.local_tp.max_idle_timeout.filter(|value| *value > 0);
        let peer = self
            .peer_tp
            .as_ref()
            .and_then(|parameters| parameters.max_idle_timeout)
            .filter(|value| *value > 0);
        let advertised = match (local, peer) {
            (Some(local), Some(peer)) => Some(local.min(peer)),
            (Some(value), None) | (None, Some(value)) => Some(value),
            (None, None) => None,
        }?;
        Some(Duration::from_millis(advertised).max(self.pto.saturating_mul(3)))
    }

    pub(crate) fn handle_timeout(&mut self) -> Result<(), QuicError> {
        let now = Instant::now();
        if let Some(idle) = self.effective_idle_timeout()
            && now.saturating_duration_since(self.last_activity) >= idle
        {
            // RFC 9000 Section 10.1: silently discard the connection state; an
            // idle close does not send CONNECTION_CLOSE, and nothing queued
            // before the timeout may leak out afterwards.
            self.closed = Some((0, "idle timeout".to_string()));
            self.control_frames.clear();
            self.send_datagrams.clear();
            self.retransmit = [Vec::new(), Vec::new(), Vec::new()];
            return Ok(());
        }
        if self.established
            && self.probe_packet.is_none()
            && !self.probe_pending
            && now >= self.probe_next_at
            && self.validated_mtu < self.probe_ceiling
        {
            let target = (self.validated_mtu + PROBE_STEP).min(self.probe_ceiling);
            if target > self.validated_mtu {
                self.probe_target = Some(target);
                self.probe_pending = true;
            }
            self.probe_next_at = now + PROBE_INTERVAL;
        }
        if let Some(interval) = self.keep_alive
            && self.established
            && self.spaces[Level::OneRtt as usize].keys.is_some()
        {
            // A keep-alive must fire before the negotiated idle timer, or the
            // connection would be torn down by the timeout it exists to avoid.
            let interval = self
                .effective_idle_timeout()
                .map_or(interval, |idle| interval.min(idle / 2));
            if now.saturating_duration_since(self.last_keep_alive) >= interval {
                // A PING keeps the NAT mapping and the peer's idle timer alive. It
                // is a retransmittable control frame, so it takes the normal send
                // path; `last_keep_alive` is separate from the idle timer so a
                // busy sender does not queue one PING per timer tick.
                self.last_keep_alive = now;
                self.retransmit[Level::OneRtt as usize].push(Frame::Ping);
            }
        }
        let Some(earliest) = self.sent.iter().map(|packet| packet.time).min() else {
            return Ok(());
        };
        if now.saturating_duration_since(earliest) < self.pto {
            return Ok(());
        }
        self.congestion.on_pto(now);
        if let Some(probe) = self.probe_packet
            && self.sent.iter().any(|packet| {
                packet.level == Level::OneRtt
                    && packet.packet_number == probe
                    && now.saturating_duration_since(packet.time) >= self.pto
            })
        {
            self.probe_packet = None;
            let failed = self.probe_target.unwrap_or(self.validated_mtu);
            self.probe_ceiling = failed.saturating_sub(1).max(self.validated_mtu);
            self.probe_target = None;
            self.probe_next_at = now + PROBE_INTERVAL;
        }
        // Only retire packets whose PTO window has elapsed; preserve fresher
        // in-flight packets and never retransmit unreliable DATAGRAM frames.
        let pto = self.pto;
        let mut expired = Vec::new();
        let mut retained = Vec::with_capacity(self.sent.len());
        for packet in std::mem::take(&mut self.sent) {
            if now.saturating_duration_since(packet.time) >= pto {
                expired.push(packet);
            } else {
                retained.push(packet);
            }
        }
        self.sent = retained;
        for packet in expired {
            self.bytes_in_flight = self.bytes_in_flight.saturating_sub(packet.size);
            for frame in packet.frames {
                if matches!(
                    frame,
                    Frame::Ack(_) | Frame::Padding { .. } | Frame::Datagram { .. }
                ) {
                    continue;
                }
                self.retransmit[packet.level as usize].push(frame);
            }
        }
        self.pto = self.pto.saturating_mul(2).min(Duration::from_secs(60));
        Ok(())
    }

    pub(crate) fn rtt(&self) -> Option<Duration> {
        self.srtt
    }

    pub(crate) fn peer_certificates(
        &self,
    ) -> Option<Vec<rustls::pki_types::CertificateDer<'static>>> {
        self.tls.peer_certificates()
    }

    fn handle_version_negotiation(&mut self, bytes: &[u8]) -> Result<(), QuicError> {
        let mut cursor = bytes;
        let negotiation = VersionNegotiation::decode(&mut cursor)
            .map_err(|error| QuicError::Protocol(error.to_string()))?;
        if !cursor.is_empty() {
            return Err(QuicError::Protocol(
                "trailing bytes after Version Negotiation".to_string(),
            ));
        }
        if negotiation.destination_connection_id != self.local_cid {
            return Err(QuicError::Protocol(
                "Version Negotiation destination CID mismatch".to_string(),
            ));
        }
        if negotiation.versions.contains(&self.version) {
            return Ok(());
        }
        let Some(version) = self
            .supported_versions
            .iter()
            .copied()
            .find(|version| *version != self.version && negotiation.versions.contains(version))
        else {
            return Err(QuicError::Protocol(
                "no mutually supported QUIC version".to_string(),
            ));
        };
        self.reset_for_version(version)
    }

    fn reset_handshake_state(
        &mut self,
        version: u32,
        dcid_for_keys: &[u8],
    ) -> Result<(), QuicError> {
        let config = self
            .client_config
            .clone()
            .ok_or_else(|| QuicError::Protocol("missing client TLS config".to_string()))?;
        let server_name = self
            .server_name
            .clone()
            .ok_or_else(|| QuicError::Protocol("missing server name".to_string()))?;
        let encoded_tp = self
            .client_tp
            .encode()
            .map_err(|error| QuicError::Protocol(error.to_string()))?
            .to_vec();
        self.version = version;
        self.tls = TlsSession::client_with_version(config, server_name, encoded_tp, version)?;
        self.early_keys = if self.early_data_enabled {
            self.tls.zero_rtt_keys()
        } else {
            None
        };
        self.early_data_available = self.early_keys.is_some() && self.peer_tp.is_some();
        self.early_frames.clear();
        self.peer_params_applied = false;
        self.send_data = 0;
        for stream in self.streams.values_mut() {
            if let Some(send) = stream.send.as_mut() {
                send.sent = send.base;
                send.fin_sent = false;
            }
        }
        self.spaces = [
            Space::new(Some(initial_keys_for_version(
                dcid_for_keys,
                Side::Client,
                version,
            )?)),
            Space::new(None),
            Space::new(None),
        ];
        self.sent.clear();
        self.retransmit = [Vec::new(), Vec::new(), Vec::new()];
        self.one_rtt = None;
        self.one_rtt_packets = 0;
        self.send_level = Level::Initial;
        self.read_level = Level::Initial;
        self.established = false;
        self.handshake_done = false;
        self.peer_cid.clear();
        self.srtt = None;
        self.min_rtt = None;
        self.rttvar = Duration::ZERO;
        self.pto = Duration::from_secs(1);
        self.bytes_in_flight = 0;
        self.drain_tls()?;
        Ok(())
    }

    fn reset_for_version(&mut self, version: u32) -> Result<(), QuicError> {
        let dcid = self.original_dcid.clone();
        self.reset_handshake_state(version, &dcid)
    }

    fn handle_retry(&mut self, bytes: &[u8]) -> Result<(), QuicError> {
        if self.is_server() || self.retried {
            return Err(QuicError::Protocol("unexpected Retry packet".to_string()));
        }
        let packet = decode_retry(bytes, &self.initial_odcid)
            .map_err(|error| QuicError::Protocol(error.to_string()))?;
        if packet.version != self.version {
            return Err(QuicError::Protocol("Retry version mismatch".to_string()));
        }
        if packet.destination_connection_id != self.local_cid {
            return Err(QuicError::Protocol(
                "Retry destination CID does not match the local CID".to_string(),
            ));
        }
        let retry_source = packet.source_connection_id.clone();
        if retry_source.is_empty() {
            return Err(QuicError::Protocol("Retry source CID is empty".to_string()));
        }
        self.original_dcid = retry_source.clone();
        self.initial_token = packet.token;
        self.retried = true;
        self.retry_source_cid = Some(retry_source.clone());
        let version = self.version;
        self.reset_handshake_state(version, &retry_source)
    }

    fn commit_key_update(&mut self, phase: bool) -> Result<(), QuicError> {
        self.ensure_next_one_rtt();
        let Some(mut state) = self.one_rtt.take() else {
            return Err(QuicError::Protocol("missing 1-RTT key state".to_string()));
        };
        let keys = self.spaces[Level::OneRtt as usize]
            .keys
            .as_mut()
            .ok_or_else(|| QuicError::Protocol("missing 1-RTT keys".to_string()))?;
        let next_local = state.next_local.take().ok_or_else(|| {
            QuicError::Protocol("next local packet key is unavailable".to_string())
        })?;
        let next_remote = state.next_remote.take().ok_or_else(|| {
            QuicError::Protocol("next remote packet key is unavailable".to_string())
        })?;
        let previous = std::mem::replace(&mut keys.remote.packet, next_remote);
        keys.local.packet = next_local;
        state.previous_remote = Some(previous);
        state.key_phase = phase;
        self.one_rtt = Some(state);
        Ok(())
    }

    pub(crate) fn initiate_key_update(&mut self) -> Result<(), QuicError> {
        self.ensure_next_one_rtt();
        let Some(mut state) = self.one_rtt.take() else {
            return Err(QuicError::Protocol(
                "1-RTT keys are not available".to_string(),
            ));
        };
        let keys = self.spaces[Level::OneRtt as usize]
            .keys
            .as_mut()
            .ok_or_else(|| QuicError::Protocol("missing 1-RTT keys".to_string()))?;
        let next_local = state.next_local.take().ok_or_else(|| {
            QuicError::Protocol("next local packet key is unavailable".to_string())
        })?;
        let next_remote = state.next_remote.take().ok_or_else(|| {
            QuicError::Protocol("next remote packet key is unavailable".to_string())
        })?;
        let previous = std::mem::replace(&mut keys.remote.packet, next_remote);
        keys.local.packet = next_local;
        state.previous_remote = Some(previous);
        state.key_phase = !state.key_phase;
        self.one_rtt = Some(state);
        Ok(())
    }

    fn ensure_next_one_rtt(&mut self) {
        if let Some(state) = &mut self.one_rtt
            && state.next_local.is_none()
        {
            let next = state.secrets.next_packet_keys();
            state.next_local = Some(next.local);
            state.next_remote = Some(next.remote);
        }
    }

    fn handle_ack(&mut self, level: Level, ack: AckFrame) {
        let now = Instant::now();
        if let Some(packet) = self.sent.iter().find(|packet| {
            packet.level == level && packet.packet_number == ack.largest_acknowledged
        }) {
            let latest_rtt = now.saturating_duration_since(packet.time);
            self.min_rtt = Some(
                self.min_rtt
                    .map_or(latest_rtt, |min_rtt| min_rtt.min(latest_rtt)),
            );
            let min_rtt = self.min_rtt.unwrap_or(latest_rtt);
            // RFC 9002 §5.3: adjust RTT sample by peer's ack_delay (capped by
            // peer max_ack_delay once handshake is established).
            let exponent = self
                .peer_tp
                .as_ref()
                .map_or(3, TransportParameters::ack_delay_exponent_or_default)
                .min(20);
            let max_ack_delay_ms = self
                .peer_tp
                .as_ref()
                .map_or(25, TransportParameters::max_ack_delay_or_default);
            let raw_delay_us = ack.ack_delay.saturating_mul(1u64 << exponent);
            let mut ack_delay = Duration::from_micros(raw_delay_us);
            if self.established {
                ack_delay = ack_delay.min(Duration::from_millis(max_ack_delay_ms));
            }
            let adjusted_rtt = if latest_rtt >= min_rtt.saturating_add(ack_delay) {
                latest_rtt.saturating_sub(ack_delay)
            } else {
                latest_rtt
            };
            match self.srtt {
                None => {
                    self.srtt = Some(adjusted_rtt);
                    self.rttvar = adjusted_rtt / 2;
                }
                Some(srtt) => {
                    let difference = srtt.abs_diff(adjusted_rtt);
                    self.rttvar = (self.rttvar * 3 + difference) / 4;
                    self.srtt = Some((srtt * 7 + adjusted_rtt) / 8);
                }
            }
            self.pto = self
                .srtt
                .unwrap_or(Duration::from_secs(1))
                .saturating_add(4 * self.rttvar)
                .max(Duration::from_millis(1));
        }
        let mut acked_bytes = 0u64;
        let mut lost = Vec::new();
        let mut probe_acked = None;
        let mut probe_lost = false;
        let loss_delay = self
            .srtt
            .unwrap_or(Duration::from_millis(100))
            .saturating_mul(9)
            / 8;
        self.sent.retain(|packet| {
            if packet.level != level {
                return true;
            }
            if ack_covers(&ack, packet.packet_number) {
                acked_bytes = acked_bytes.saturating_add(packet.size);
                if packet.probe {
                    probe_acked = Some(packet.size as usize);
                }
                return false;
            }
            let packet_threshold_lost = packet.packet_number.saturating_add(PACKET_LOSS_THRESHOLD)
                <= ack.largest_acknowledged;
            let time_threshold_lost = packet.packet_number < ack.largest_acknowledged
                && now.saturating_duration_since(packet.time) > loss_delay;
            if packet_threshold_lost || time_threshold_lost {
                if packet.probe {
                    probe_lost = true;
                }
                lost.push((packet.size, packet.frames.clone()));
                return false;
            }
            true
        });
        self.bytes_in_flight = self.bytes_in_flight.saturating_sub(acked_bytes);
        if let Some(size) = probe_acked {
            self.validated_mtu = self.validated_mtu.max(size);
            self.probe_packet = None;
            self.probe_target = None;
            self.probe_next_at = now + PROBE_INTERVAL;
        } else if probe_lost {
            self.probe_packet = None;
            let failed = self.probe_target.unwrap_or(self.validated_mtu);
            self.probe_ceiling = failed.saturating_sub(1).max(self.validated_mtu);
            self.probe_target = None;
            self.probe_next_at = now + PROBE_INTERVAL;
        }
        if !lost.is_empty() {
            let lost_bytes = lost.iter().map(|(size, _)| *size).sum();
            self.congestion.on_loss(now, lost_bytes);
            for (size, frames) in lost {
                self.bytes_in_flight = self.bytes_in_flight.saturating_sub(size);
                for frame in frames {
                    // RFC 9221: DATAGRAM frames are unreliable and never retransmitted.
                    if !matches!(
                        frame,
                        Frame::Ack(_) | Frame::Padding { .. } | Frame::Datagram { .. }
                    ) {
                        self.retransmit[level as usize].push(frame);
                    }
                }
            }
        } else if acked_bytes > 0 {
            self.congestion.on_ack(acked_bytes, now, self.srtt);
        }
    }

    /// Process an incoming UDP datagram.
    ///
    /// Returns `Ok(true)` if at least one packet in the datagram was
    /// successfully authenticated and processed, `Ok(false)` if all packets
    /// were undecryptable/duplicate and silently discarded (RFC 9000 §5.2.2),
    /// or `Err` on a fatal protocol error or peer reset/close.
    pub(crate) fn receive(&mut self, datagram: &[u8]) -> Result<bool, QuicError> {
        if self.closed.is_some() {
            return Err(QuicError::Closed("connection is closed".to_string()));
        }
        if self.is_server() {
            self.bytes_received = self.bytes_received.saturating_add(datagram.len() as u64);
        }
        let mut cursor = datagram;
        let mut authenticated = false;
        while !cursor.is_empty() {
            let first = cursor[0];
            if first & 0x80 == 0 {
                let dcid_len = self.local_cid.len();
                let largest = self.largest(Level::OneRtt);
                let mut decrypted = None;
                let mut used_next = false;
                if let Some(keys) = self.spaces[Level::OneRtt as usize].keys.as_ref() {
                    let header = keys.remote.header.as_ref();
                    if let Some(value) = try_short(
                        cursor,
                        dcid_len,
                        largest,
                        header,
                        keys.remote.packet.as_ref(),
                    ) {
                        decrypted = Some(value);
                    }
                    if decrypted.is_none()
                        && let Some(state) = &self.one_rtt
                        && let Some(previous) = &state.previous_remote
                        && let Some(value) =
                            try_short(cursor, dcid_len, largest, header, previous.as_ref())
                    {
                        decrypted = Some(value);
                    }
                }
                if decrypted.is_none() && self.spaces[Level::OneRtt as usize].keys.is_some() {
                    self.ensure_next_one_rtt();
                    if let Some(keys) = self.spaces[Level::OneRtt as usize].keys.as_ref()
                        && let Some(state) = &self.one_rtt
                        && let Some(next) = &state.next_remote
                        && let Some(value) = try_short(
                            cursor,
                            dcid_len,
                            largest,
                            keys.remote.header.as_ref(),
                            next.as_ref(),
                        )
                    {
                        decrypted = Some(value);
                        used_next = true;
                    }
                }
                let Some((pn, _pn_len, phase, payload)) = decrypted else {
                    if cursor.len() >= 16
                        && self.peer_reset_token
                            == Some(cursor[cursor.len() - 16..].try_into().unwrap_or([0; 16]))
                    {
                        self.closed = Some((0, "stateless reset".to_string()));
                        return Err(QuicError::Closed("stateless reset".to_string()));
                    }
                    // RFC 9000 §5.2.2 / §12.2: silently discard packets that fail
                    // decryption so off-path spoofed UDP packets cannot kill the connection.
                    cursor = &[];
                    continue;
                };
                if self.is_duplicate(Level::OneRtt, pn) {
                    cursor = &[];
                    continue;
                }
                if used_next {
                    self.commit_key_update(phase)?;
                }
                let ack_eliciting = self.process_frames(Level::OneRtt, &payload)?;
                self.record(Level::OneRtt, pn, ack_eliciting);
                authenticated = true;
                cursor = &[];
            } else {
                if cursor.len() >= 5 {
                    let version = u32::from_be_bytes([cursor[1], cursor[2], cursor[3], cursor[4]]);
                    if version == 0 {
                        if !self.is_server() {
                            self.handle_version_negotiation(cursor)?;
                            authenticated = true;
                        }
                        cursor = &[];
                        continue;
                    }
                }
                let ty = LongType::from_bits_for(
                    u32::from_be_bytes([
                        cursor.get(1).copied().unwrap_or(0),
                        cursor.get(2).copied().unwrap_or(0),
                        cursor.get(3).copied().unwrap_or(0),
                        cursor.get(4).copied().unwrap_or(0),
                    ]),
                    first,
                );
                if ty == LongType::Retry {
                    if !self.is_server() {
                        self.handle_retry(cursor)?;
                        authenticated = true;
                    }
                    cursor = &[];
                    continue;
                }
                if ty == LongType::ZeroRtt {
                    if !self.is_server() {
                        cursor = &[];
                        continue;
                    }
                    let Ok((_, packet_end)) = long_header_info(cursor) else {
                        cursor = &[];
                        continue;
                    };
                    let Some(keys) = &self.early_keys else {
                        cursor = &cursor[packet_end..];
                        continue;
                    };
                    let mut packet = cursor[..packet_end].to_vec();
                    let Ok((pn, _pn_len, payload)) =
                        unprotect_long(&mut packet, self.largest(Level::OneRtt), keys)
                    else {
                        cursor = &cursor[packet_end..];
                        continue;
                    };
                    if !self.is_duplicate(Level::OneRtt, pn) {
                        self.process_early_frames(&payload)?;
                        self.record(Level::OneRtt, pn, true);
                        authenticated = true;
                    }
                    cursor = &cursor[packet_end..];
                    continue;
                }
                let Ok((_, packet_end)) = long_header_info(cursor) else {
                    cursor = &[];
                    continue;
                };
                let mut packet = cursor[..packet_end].to_vec();
                let level = match ty {
                    LongType::Initial => Level::Initial,
                    LongType::Handshake => Level::Handshake,
                    _ => {
                        cursor = &cursor[packet_end..];
                        continue;
                    }
                };
                let Some(keys) = self.spaces[level as usize].keys.as_ref() else {
                    cursor = &cursor[packet_end..];
                    continue;
                };
                let Ok((pn, _pn_len, payload)) =
                    unprotect_long(&mut packet, self.largest(level), &keys.remote)
                else {
                    // RFC 9000 §12.2: silently discard undecryptable long packets.
                    cursor = &cursor[packet_end..];
                    continue;
                };
                if self.is_duplicate(level, pn) {
                    cursor = &cursor[packet_end..];
                    continue;
                }
                if level == Level::Handshake && self.is_server() {
                    // RFC 9000 §8.1: a successfully decrypted Handshake packet
                    // from the client validates its address.
                    self.address_validated = true;
                }
                if level == Level::Initial && self.peer_cid.is_empty() {
                    self.peer_cid = parse_scid(cursor, packet_end).unwrap_or_default();
                }
                let ack_eliciting = self.process_frames(level, &payload)?;
                self.record(level, pn, ack_eliciting);
                authenticated = true;
                cursor = &cursor[packet_end..];
            }
        }
        if authenticated {
            // RFC 9000 Section 10.1: the idle timer restarts only after a packet
            // from the peer has been received and processed successfully.
            self.last_activity = Instant::now();
            self.last_keep_alive = self.last_activity;
            self.ack_eliciting_since_receive = false;
            self.update_established()?;
        }
        Ok(authenticated)
    }

    fn amplification_allows(&self, len: usize) -> bool {
        if !self.is_server() || self.address_validated {
            return true;
        }
        self.bytes_sent.saturating_add(len as u64) <= self.bytes_received.saturating_mul(3)
    }

    /// Build and queue outgoing datagrams if there is anything to send.
    pub(crate) fn poll_transmit(&mut self) -> Result<(), QuicError> {
        if self.closed.is_some() && self.control_frames.is_empty() {
            return Ok(());
        }
        // If closed before 1-RTT keys exist, emit CONNECTION_CLOSE in the
        // highest available handshake/initial level (converted to Transport
        // close per RFC 9000 §12.4 Table 3).
        if self.closed.is_some()
            && self.spaces[Level::OneRtt as usize].keys.is_none()
            && !self.control_frames.is_empty()
        {
            let target_level = if self.spaces[Level::Handshake as usize].keys.is_some() {
                Level::Handshake
            } else {
                Level::Initial
            };
            let close_frames: Vec<Frame> = std::mem::take(&mut self.control_frames)
                .into_iter()
                .filter_map(|frame| match frame {
                    Frame::ConnectionCloseTransport { .. } => Some(frame),
                    Frame::ConnectionCloseApplication { error_code, reason } => {
                        Some(Frame::ConnectionCloseTransport {
                            error_code,
                            frame_type: 0,
                            reason,
                        })
                    }
                    _ => None,
                })
                .collect();
            if !close_frames.is_empty() && self.spaces[target_level as usize].keys.is_some() {
                let pad_to =
                    (!self.is_server() && target_level == Level::Initial).then_some(MAX_DATAGRAM);
                let _ = self.queue_packet(target_level, close_frames, pad_to, false)?;
            }
            return Ok(());
        }

        for level in LEVELS {
            if self.spaces[level as usize].keys.is_none() {
                continue;
            }
            if level == Level::OneRtt && self.probe_pending {
                let target = self.probe_target.unwrap_or(self.validated_mtu);
                let mut frames = Vec::new();
                if self.spaces[level as usize].ack_pending {
                    frames.push(self.ack_frame(level));
                    self.spaces[level as usize].ack_pending = false;
                }
                frames.push(Frame::Ping);
                let packet_number = self.spaces[level as usize].next_pn;
                if self.queue_packet(level, frames, Some(target), true)? {
                    self.probe_packet = Some(packet_number);
                    self.probe_pending = false;
                }
                continue;
            }
            for _ in 0..MAX_PACKETS_PER_TRANSMIT {
                let mut frames = Vec::new();
                let mut budget = self.packet_budget(level);
                if self.spaces[level as usize].ack_pending {
                    let ack = self.ack_frame(level);
                    let len = frame_len(&ack)?;
                    if len <= budget {
                        budget -= len;
                        frames.push(ack);
                        self.spaces[level as usize].ack_pending = false;
                    }
                }
                let crypto_pending = self.spaces[level as usize].crypto_sent
                    < self.spaces[level as usize].crypto_send.len();
                if crypto_pending {
                    let space = &mut self.spaces[level as usize];
                    let start = space.crypto_sent;
                    let end = (start + 1000).min(space.crypto_send.len());
                    let data = Bytes::copy_from_slice(&space.crypto_send[start..end]);
                    let frame = Frame::Crypto {
                        offset: start as u64,
                        data,
                    };
                    let len = frame_len(&frame)?;
                    if len <= budget {
                        budget -= len;
                        space.crypto_sent = end;
                        frames.push(frame);
                    }
                }
                Self::take_fitting(
                    &mut self.retransmit[level as usize],
                    &mut frames,
                    &mut budget,
                )?;
                if level == Level::OneRtt {
                    // Control frames (MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS,
                    // PATH_RESPONSE, CONNECTION_CLOSE) bypass cwnd starvation.
                    Self::take_fitting(&mut self.control_frames, &mut frames, &mut budget)?;
                    let available = self
                        .congestion
                        .window()
                        .saturating_sub(self.bytes_in_flight);
                    let mut data_budget = usize::try_from(available)
                        .unwrap_or(usize::MAX)
                        .min(self.validated_mtu)
                        .saturating_sub(PACKET_OVERHEAD)
                        .min(budget);
                    if data_budget > 0 {
                        self.append_stream_frames(&mut frames, &mut data_budget)?;
                        if let Some(data) = self.send_datagrams.front() {
                            let frame = Frame::Datagram { data: data.clone() };
                            let len = frame_len(&frame)?;
                            if len <= data_budget {
                                self.send_datagrams.pop_front();
                                frames.push(frame);
                            }
                        }
                    }
                }
                if frames.is_empty() {
                    break;
                }
                // RFC 9000 §14.1: only client Initial packets must be padded to 1200 bytes.
                let pad_to = (!self.is_server() && level == Level::Initial).then_some(MAX_DATAGRAM);
                if !self.queue_packet(level, frames, pad_to, false)? {
                    break;
                }
            }
        }
        if self.early_data_available && self.early_keys.is_some() && !self.established {
            for _ in 0..MAX_PACKETS_PER_TRANSMIT {
                let available = self
                    .congestion
                    .window()
                    .saturating_sub(self.bytes_in_flight);
                let mut budget = usize::try_from(available)
                    .unwrap_or(usize::MAX)
                    .min(MAX_DATAGRAM)
                    .saturating_sub(PACKET_OVERHEAD);
                let mut frames = Vec::new();
                self.append_stream_frames(&mut frames, &mut budget)?;
                if let Some(data) = self.send_datagrams.front() {
                    let frame = Frame::Datagram { data: data.clone() };
                    let len = frame_len(&frame)?;
                    if len <= budget {
                        self.send_datagrams.pop_front();
                        frames.push(frame);
                    }
                }
                if frames.is_empty() {
                    break;
                }
                self.queue_zero_rtt(frames)?;
            }
        }
        Ok(())
    }

    pub(crate) fn open_bi(&mut self) -> Result<u64, QuicError> {
        if self.opened_bidi >= self.peer_max_bidi {
            return Err(QuicError::Stream(
                "peer bidirectional stream limit".to_string(),
            ));
        }
        let id = self.next_bidi;
        self.next_bidi += 4;
        self.opened_bidi += 1;
        let send_window = self.peer_stream_window(true, true);
        let recv_window = self.local_stream_window(true, true);
        self.streams.insert(
            id,
            Stream {
                send: Some(SendState {
                    base: 0,
                    data: VecDeque::new(),
                    sent: 0,
                    fin: false,
                    fin_sent: false,
                    reset: None,
                    reset_at: None,
                    reset_frame_sent: false,
                    max_data: send_window,
                }),
                recv: Some(RecvState {
                    chunks: BTreeMap::new(),
                    read: 0,
                    highest: 0,
                    fin: None,
                    max_data: recv_window,
                    window: recv_window,
                    consumed: 0,
                    stopped: false,
                    reset: None,
                    reliable_size: None,
                    counted_closed: false,
                }),
            },
        );
        Ok(id)
    }

    pub(crate) fn open_uni(&mut self) -> Result<u64, QuicError> {
        if self.opened_uni >= self.peer_max_uni {
            return Err(QuicError::Stream(
                "peer unidirectional stream limit".to_string(),
            ));
        }
        let id = self.next_uni;
        self.next_uni += 4;
        self.opened_uni += 1;
        let window = self.peer_stream_window(false, true);
        self.streams.insert(
            id,
            Stream {
                send: Some(SendState {
                    base: 0,
                    data: VecDeque::new(),
                    sent: 0,
                    fin: false,
                    fin_sent: false,
                    reset: None,
                    reset_at: None,
                    reset_frame_sent: false,
                    max_data: window,
                }),
                recv: None,
            },
        );
        Ok(id)
    }

    pub(crate) fn write(&mut self, id: u64, data: &[u8]) -> Result<(), QuicError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| QuicError::Stream("unknown stream".to_string()))?;
        let send = stream
            .send
            .as_mut()
            .ok_or_else(|| QuicError::Stream("stream is receive-only".to_string()))?;
        if send.fin || send.reset.is_some() {
            return Err(QuicError::Stream(
                "cannot write to a finished or reset stream".to_string(),
            ));
        }
        if send.data.len().saturating_add(data.len()) > MAX_STREAM_BUFFER {
            return Err(QuicError::Stream("stream send buffer exceeded".to_string()));
        }
        send.data.extend(data);
        Ok(())
    }

    pub(crate) fn finish(&mut self, id: u64) -> Result<(), QuicError> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| QuicError::Stream("unknown stream".to_string()))?;
        let send = stream
            .send
            .as_mut()
            .ok_or_else(|| QuicError::Stream("stream is receive-only".to_string()))?;
        send.fin = true;
        Ok(())
    }

    fn note_peer_stream_closed(&mut self, id: u64) {
        if self.is_local_stream(id) {
            return;
        }
        let bidi = id & 0x2 == 0;
        if bidi {
            self.peer_closed_bidi = self.peer_closed_bidi.saturating_add(1);
            let initial = self.local_tp.initial_max_streams_bidi.unwrap_or(0);
            if initial > 0
                && self.peer_closed_bidi.saturating_add(initial / 2) >= self.local_max_streams_bidi
            {
                let next = self.peer_closed_bidi.saturating_add(initial).min(1 << 60);
                if next > self.local_max_streams_bidi {
                    self.local_max_streams_bidi = next;
                    self.control_frames.push(Frame::MaxStreams {
                        bidi: true,
                        maximum: next,
                    });
                }
            }
        } else {
            self.peer_closed_uni = self.peer_closed_uni.saturating_add(1);
            let initial = self.local_tp.initial_max_streams_uni.unwrap_or(0);
            if initial > 0
                && self.peer_closed_uni.saturating_add(initial / 2) >= self.local_max_streams_uni
            {
                let next = self.peer_closed_uni.saturating_add(initial).min(1 << 60);
                if next > self.local_max_streams_uni {
                    self.local_max_streams_uni = next;
                    self.control_frames.push(Frame::MaxStreams {
                        bidi: false,
                        maximum: next,
                    });
                }
            }
        }
    }

    fn maybe_evict_stream(&mut self, id: u64) {
        let done = self.streams.get(&id).is_some_and(|stream| {
            let send_done = stream
                .send
                .as_ref()
                .is_none_or(|send| send.fin_sent || send.reset_frame_sent);
            let recv_done = stream.recv.as_ref().is_none_or(|recv| recv.counted_closed);
            send_done && recv_done
        });
        if done {
            self.streams.remove(&id);
            if self.closed_streams.len() < 16_384 {
                self.closed_streams.insert(id);
            }
        }
    }

    pub(crate) fn read(&mut self, id: u64, max: usize) -> Result<ReadResult, QuicError> {
        if self.closed_streams.contains(&id) {
            return Ok(ReadResult::Fin);
        }
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| QuicError::Stream("unknown stream".to_string()))?;
        let recv = stream
            .recv
            .as_mut()
            .ok_or_else(|| QuicError::Stream("stream is send-only".to_string()))?;
        let limit = recv.reliable_size.unwrap_or(u64::MAX);
        let mut data = BytesMut::new();
        while data.len() < max && recv.read < limit {
            let Some(chunk) = recv.chunks.remove(&recv.read) else {
                break;
            };
            let take = (max - data.len())
                .min((limit - recv.read) as usize)
                .min(chunk.len());
            data.extend_from_slice(&chunk[..take]);
            recv.read += take as u64;
            if take < chunk.len() {
                recv.chunks.insert(recv.read, chunk.slice(take..));
                break;
            }
        }
        if !data.is_empty() {
            recv.consumed += data.len() as u64;
            self.recv_consumed = self.recv_consumed.saturating_add(data.len() as u64);
            if recv.consumed.saturating_add(recv.window / 2) > recv.max_data {
                recv.max_data = recv.consumed.saturating_add(recv.window);
                self.control_frames.push(Frame::MaxStreamData {
                    stream_id: id,
                    maximum: recv.max_data,
                });
            }
            let initial = self.local_tp.initial_max_data.unwrap_or(0);
            if self.recv_consumed.saturating_add(initial / 2) > self.local_max_data {
                self.local_max_data = self.recv_consumed.saturating_add(initial);
                self.control_frames
                    .push(Frame::MaxData(self.local_max_data));
            }
            return Ok(ReadResult::Data(data.freeze()));
        }
        if let Some(code) = recv.reset
            && recv
                .reliable_size
                .is_none_or(|reliable| recv.read >= reliable)
        {
            let first_close = !recv.counted_closed;
            recv.counted_closed = true;
            if first_close {
                self.note_peer_stream_closed(id);
            }
            self.maybe_evict_stream(id);
            return Ok(ReadResult::Reset(code));
        }
        if recv.fin == Some(recv.read) {
            let first_close = !recv.counted_closed;
            recv.counted_closed = true;
            if first_close {
                self.note_peer_stream_closed(id);
            }
            self.maybe_evict_stream(id);
            return Ok(ReadResult::Fin);
        }
        Ok(ReadResult::Pending)
    }

    pub(crate) fn stop_sending(&mut self, id: u64, code: u64) {
        self.control_frames.push(Frame::StopSending {
            stream_id: id,
            error_code: code,
        });
        if let Some(stream) = self.streams.get_mut(&id)
            && let Some(recv) = stream.recv.as_mut()
        {
            recv.stopped = true;
        }
    }

    pub(crate) fn reset(&mut self, id: u64, code: u64) {
        // RFC 9000 §19.4: final_size is the highest byte offset already sent on
        // the stream (never unsent buffered bytes, which could exceed peer flow control).
        let final_size = self
            .streams
            .get(&id)
            .and_then(|stream| stream.send.as_ref())
            .map(|send| send.sent)
            .unwrap_or(0);
        self.control_frames.push(Frame::ResetStream {
            stream_id: id,
            error_code: code,
            final_size,
        });
        if let Some(stream) = self.streams.get_mut(&id)
            && let Some(send) = stream.send.as_mut()
        {
            send.reset = Some(code);
            send.reset_at = None;
            send.reset_frame_sent = true;
            send.data.clear();
        }
        self.maybe_evict_stream(id);
    }

    pub(crate) fn reset_at(
        &mut self,
        id: u64,
        code: u64,
        reliable_size: u64,
    ) -> Result<(), QuicError> {
        if !self.peer_reset_stream_at() {
            return Err(QuicError::Protocol(
                "peer did not negotiate RESET_STREAM_AT".to_string(),
            ));
        }
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or_else(|| QuicError::Stream("unknown stream".to_string()))?;
        let send = stream
            .send
            .as_mut()
            .ok_or_else(|| QuicError::Stream("stream is receive-only".to_string()))?;
        if reliable_size > send.total_len() {
            return Err(QuicError::Stream(
                "reliable reset exceeds buffered stream data".to_string(),
            ));
        }
        send.reset = Some(code);
        send.reset_at = Some(reliable_size);
        send.reset_frame_sent = false;
        Ok(())
    }

    pub(crate) fn accept_bi(&mut self) -> Option<u64> {
        self.accept_bi.pop_front()
    }

    pub(crate) fn accept_uni(&mut self) -> Option<u64> {
        self.accept_uni.pop_front()
    }

    fn apply_peer_parameters(&mut self, parameters: TransportParameters) {
        self.peer_max_bidi = self
            .peer_max_bidi
            .max(parameters.initial_max_streams_bidi.unwrap_or(0));
        self.peer_max_uni = self
            .peer_max_uni
            .max(parameters.initial_max_streams_uni.unwrap_or(0));
        self.send_max_data = self
            .send_max_data
            .max(parameters.initial_max_data.unwrap_or(0));
        self.peer_max_datagram = parameters.max_datagram_frame_size;
        self.peer_reset_token = parameters.stateless_reset_token;
        self.peer_tp = Some(parameters);
        let local = self
            .local_tp
            .max_udp_payload_size
            .unwrap_or(MAX_PROBE_MTU as u64);
        let peer = self
            .peer_tp
            .as_ref()
            .and_then(|parameters| parameters.max_udp_payload_size)
            .unwrap_or(u64::MAX);
        let ceiling = local.min(peer).min(MAX_PROBE_MTU as u64);
        self.probe_ceiling = usize::try_from(ceiling)
            .unwrap_or(MAX_PROBE_MTU)
            .max(MIN_VALIDATED_MTU);
        self.probe_next_at = Instant::now() + PROBE_INTERVAL;
    }

    pub(crate) fn path_mtu(&self) -> usize {
        self.validated_mtu
    }

    pub(crate) fn peer_reset_stream_at(&self) -> bool {
        self.peer_tp
            .as_ref()
            .is_some_and(|parameters| parameters.reset_stream_at)
    }

    fn packet_budget(&self, level: Level) -> usize {
        let mtu = match level {
            Level::Initial | Level::Handshake => MAX_DATAGRAM,
            Level::OneRtt => self.validated_mtu,
        };
        mtu.saturating_sub(PACKET_OVERHEAD)
    }

    fn drain_tls(&mut self) -> Result<(), QuicError> {
        loop {
            let level = self.send_level;
            let mut data = Vec::new();
            let change = self.tls.write_handshake(&mut data);
            if !data.is_empty() {
                self.spaces[level as usize]
                    .crypto_send
                    .extend_from_slice(&data);
            }
            let advanced = !data.is_empty();
            if let Some(change) = change {
                match change {
                    KeyChange::Handshake { keys } => {
                        self.spaces[Level::Handshake as usize].keys = Some(keys);
                        self.send_level = Level::Handshake;
                        self.read_level = Level::Handshake;
                    }
                    KeyChange::OneRtt { keys, next } => {
                        self.spaces[Level::OneRtt as usize].keys = Some(keys);
                        self.one_rtt = Some(OneRttKeys {
                            secrets: next,
                            key_phase: false,
                            next_local: None,
                            next_remote: None,
                            previous_remote: None,
                        });
                        self.send_level = Level::OneRtt;
                        self.read_level = Level::OneRtt;
                    }
                }
                continue;
            }
            if !advanced {
                break;
            }
        }
        if !self.peer_params_applied
            && let Some(peer) = self.tls.peer_transport_parameters()
        {
            let parameters = TransportParameters::decode(&peer)
                .map_err(|error| QuicError::Protocol(error.to_string()))?;
            if self.is_server() && self.early_keys.is_none() {
                self.early_keys = self.tls.zero_rtt_keys();
            }
            self.apply_peer_parameters(parameters.clone());
            self.peer_params_applied = true;
            if !self.tls.is_handshaking()
                && let Some(cache) = &self.session_cache
            {
                cache.insert(&self.session_key, parameters);
            }
        } else if !self.tls.is_handshaking()
            && let Some(cache) = &self.session_cache
            && let Some(parameters) = &self.peer_tp
        {
            cache.insert(&self.session_key, parameters.clone());
        }
        Ok(())
    }

    fn process_early_frames(&mut self, payload: &[u8]) -> Result<(), QuicError> {
        let mut cursor = payload;
        while !cursor.is_empty() {
            let frame = Frame::decode(&mut cursor)
                .map_err(|error| QuicError::Protocol(error.to_string()))?;
            match frame {
                Frame::Stream {
                    stream_id,
                    offset,
                    fin,
                    data,
                } => self.handle_stream(stream_id, offset, fin, &data)?,
                Frame::Datagram { data } => {
                    if self.recv_datagrams.len() < 64 {
                        self.recv_datagrams.push_back(data);
                    }
                }
                Frame::Ping | Frame::Padding { .. } => {}
                Frame::MaxData(maximum) => self.send_max_data = self.send_max_data.max(maximum),
                Frame::MaxStreamData { stream_id, maximum } => {
                    if let Some(send) = self
                        .streams
                        .get_mut(&stream_id)
                        .and_then(|stream| stream.send.as_mut())
                    {
                        send.max_data = send.max_data.max(maximum);
                    }
                }
                Frame::MaxStreams { bidi, maximum } => {
                    if bidi {
                        self.peer_max_bidi = self.peer_max_bidi.max(maximum);
                    } else {
                        self.peer_max_uni = self.peer_max_uni.max(maximum);
                    }
                }
                Frame::DataBlocked(_)
                | Frame::StreamDataBlocked { .. }
                | Frame::StreamsBlocked { .. } => {}
                _ => {
                    return Err(QuicError::Protocol(
                        "frame is not allowed in a 0-RTT packet".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn process_frames(&mut self, level: Level, payload: &[u8]) -> Result<bool, QuicError> {
        let mut cursor = payload;
        let mut ack_eliciting = false;
        while !cursor.is_empty() {
            let frame = Frame::decode(&mut cursor)
                .map_err(|error| QuicError::Protocol(error.to_string()))?;
            // RFC 9000 §12.4 Table 3: Initial and Handshake packets may carry
            // only PADDING, PING, ACK, CRYPTO, and transport CONNECTION_CLOSE.
            if matches!(level, Level::Initial | Level::Handshake)
                && !matches!(
                    frame,
                    Frame::Padding { .. }
                        | Frame::Ping
                        | Frame::Ack(_)
                        | Frame::Crypto { .. }
                        | Frame::ConnectionCloseTransport { .. }
                )
            {
                return Err(QuicError::Protocol(format!(
                    "frame is not permitted at {level:?} encryption level"
                )));
            }
            ack_eliciting |= !matches!(frame, Frame::Ack(_) | Frame::Padding { .. });
            match frame {
                Frame::Crypto { offset, data } => {
                    self.insert_crypto(level, offset, &data)?;
                }
                Frame::ConnectionCloseTransport { reason, .. }
                | Frame::ConnectionCloseApplication { reason, .. } => {
                    self.closed = Some((
                        0,
                        format!("peer closed: {}", String::from_utf8_lossy(&reason)),
                    ));
                }
                Frame::HandshakeDone => self.handshake_done = true,
                Frame::Stream {
                    stream_id,
                    offset,
                    fin,
                    data,
                } => self.handle_stream(stream_id, offset, fin, &data)?,
                Frame::MaxData(maximum) => self.send_max_data = self.send_max_data.max(maximum),
                Frame::MaxStreamData { stream_id, maximum } => {
                    if let Some(send) = self
                        .streams
                        .get_mut(&stream_id)
                        .and_then(|stream| stream.send.as_mut())
                    {
                        send.max_data = send.max_data.max(maximum);
                    }
                }
                Frame::MaxStreams { bidi, maximum } => {
                    if bidi {
                        self.peer_max_bidi = self.peer_max_bidi.max(maximum);
                    } else {
                        self.peer_max_uni = self.peer_max_uni.max(maximum);
                    }
                }
                Frame::StopSending {
                    stream_id,
                    error_code,
                } => {
                    self.reset(stream_id, error_code);
                }
                Frame::ResetStream {
                    stream_id,
                    error_code,
                    final_size,
                } => {
                    self.ensure_peer_stream(stream_id)?;
                    if let Some(stream) = self.streams.get_mut(&stream_id)
                        && let Some(recv) = stream.recv.as_mut()
                    {
                        if final_size < recv.read {
                            return Err(QuicError::Protocol(
                                "RESET_STREAM final size is below bytes already read".to_string(),
                            ));
                        }
                        recv.fin = Some(final_size);
                        recv.consumed = final_size;
                        recv.reset = Some(error_code);
                        recv.reliable_size = None;
                        recv.chunks.clear();
                    }
                }
                Frame::ResetStreamAt {
                    stream_id,
                    error_code,
                    final_size,
                    reliable_size,
                } => {
                    if reliable_size > final_size {
                        return Err(QuicError::Protocol(
                            "RESET_STREAM_AT reliable size exceeds final size".to_string(),
                        ));
                    }
                    self.ensure_peer_stream(stream_id)?;
                    if let Some(stream) = self.streams.get_mut(&stream_id)
                        && let Some(recv) = stream.recv.as_mut()
                    {
                        if final_size < recv.read {
                            return Err(QuicError::Protocol(
                                "RESET_STREAM_AT final size is below bytes already read"
                                    .to_string(),
                            ));
                        }
                        recv.fin = Some(final_size);
                        recv.consumed = final_size;
                        recv.reset = Some(error_code);
                        recv.reliable_size = Some(reliable_size);
                        recv.chunks.retain(|offset, _| *offset < reliable_size);
                        if let Some((&offset, len)) = recv
                            .chunks
                            .iter()
                            .find(|(offset, chunk)| {
                                **offset < reliable_size
                                    && **offset + chunk.len() as u64 > reliable_size
                            })
                            .map(|(offset, chunk)| (offset, chunk.len()))
                        {
                            let keep = (reliable_size - offset) as usize;
                            let _ = len;
                            if let Some(chunk) = recv.chunks.get_mut(&offset) {
                                *chunk = chunk.slice(..keep);
                            }
                        }
                    }
                }
                Frame::Ack(ack) => self.handle_ack(level, ack),
                Frame::Padding { .. }
                | Frame::Ping
                | Frame::DataBlocked(_)
                | Frame::StreamDataBlocked { .. }
                | Frame::StreamsBlocked { .. }
                | Frame::NewConnectionId { .. }
                | Frame::RetireConnectionId(_)
                | Frame::NewToken { .. } => {}
                Frame::PathChallenge(data) => {
                    self.control_frames.push(Frame::PathResponse(data));
                }
                Frame::PathResponse(data) => {
                    if self.path_challenge == Some(data) {
                        self.path_challenge = None;
                        self.path_validated = true;
                    }
                }
                Frame::Datagram { data } => {
                    if self.recv_datagrams.len() < 64 {
                        self.recv_datagrams.push_back(data);
                    }
                }
            }
        }
        self.feed_tls()?;
        Ok(ack_eliciting)
    }

    fn ensure_peer_stream(&mut self, id: u64) -> Result<(), QuicError> {
        if self.streams.contains_key(&id) || self.closed_streams.contains(&id) {
            return Ok(());
        }
        if self.is_local_stream(id) {
            return Err(QuicError::Protocol(
                "peer referenced a local-only stream".to_string(),
            ));
        }
        let bidi = id & 0x2 == 0;
        let limit = if bidi {
            self.local_max_streams_bidi
        } else {
            self.local_max_streams_uni
        };
        // RFC 9000 §2.1: stream index is `id / 4` and must be below the
        // advertised MAX_STREAMS limit (prevents skipping past stream quotas).
        let stream_index = id / 4;
        if stream_index >= limit {
            return Err(QuicError::Protocol(
                "peer exceeded the stream limit".to_string(),
            ));
        }
        let recv_window = self.local_stream_window(bidi, false);
        let stream = Stream {
            send: if bidi {
                Some(SendState {
                    base: 0,
                    data: VecDeque::new(),
                    sent: 0,
                    fin: false,
                    fin_sent: false,
                    reset: None,
                    reset_at: None,
                    reset_frame_sent: false,
                    max_data: self.peer_stream_window(true, false),
                })
            } else {
                None
            },
            recv: Some(RecvState {
                chunks: BTreeMap::new(),
                read: 0,
                highest: 0,
                fin: None,
                max_data: recv_window,
                window: recv_window,
                consumed: 0,
                stopped: false,
                reset: None,
                reliable_size: None,
                counted_closed: false,
            }),
        };
        self.streams.insert(id, stream);
        if bidi {
            self.accept_bi.push_back(id);
        } else {
            self.accept_uni.push_back(id);
        }
        Ok(())
    }

    fn handle_stream(
        &mut self,
        id: u64,
        offset: u64,
        fin: bool,
        data: &[u8],
    ) -> Result<(), QuicError> {
        self.ensure_peer_stream(id)?;
        if self.closed_streams.contains(&id) {
            return Ok(());
        }
        let Some(stream) = self.streams.get_mut(&id) else {
            return Err(QuicError::Protocol("stream disappeared".to_string()));
        };
        let recv = stream
            .recv
            .as_mut()
            .ok_or_else(|| QuicError::Protocol("STREAM on a send-only stream".to_string()))?;
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| QuicError::Protocol("STREAM offset overflow".to_string()))?;
        if end > recv.max_data {
            return Err(QuicError::Protocol(
                "STREAM exceeds the receive window".to_string(),
            ));
        }
        if recv.fin.is_some_and(|known_fin| end > known_fin) {
            return Err(QuicError::Protocol(
                "STREAM exceeds its final size".to_string(),
            ));
        }
        if fin {
            if let Some(known_fin) = recv.fin
                && known_fin != end
            {
                return Err(QuicError::Protocol(
                    "STREAM changed its final size".to_string(),
                ));
            }
            if end < recv.highest {
                return Err(QuicError::Protocol(
                    "STREAM final size is below already received offset".to_string(),
                ));
            }
        }
        // RFC 9000 §4.1: connection-level flow control counts the sum of the
        // highest offset received on each stream, never duplicate retransmits.
        let newly_received = end.saturating_sub(recv.highest);
        if newly_received > 0 {
            let next_recv_data = self.recv_data.checked_add(newly_received).ok_or_else(|| {
                QuicError::Protocol("connection receive data overflow".to_string())
            })?;
            if next_recv_data > self.local_max_data {
                return Err(QuicError::Protocol(
                    "connection receive window exceeded".to_string(),
                ));
            }
            self.recv_data = next_recv_data;
            recv.highest = end;
        }
        if !data.is_empty() {
            let inserted = insert_reassembly_chunk(
                &mut recv.chunks,
                recv.read,
                offset,
                data,
                MAX_STREAM_OOO_CHUNKS,
            )?;
            if !inserted {
                return Err(QuicError::Protocol(
                    "STREAM out-of-order chunk limit exceeded".to_string(),
                ));
            }
        }
        if fin {
            recv.fin = Some(end);
        }
        Ok(())
    }

    fn insert_crypto(&mut self, level: Level, offset: u64, data: &[u8]) -> Result<(), QuicError> {
        if data.is_empty() {
            return Ok(());
        }
        let space = &mut self.spaces[level as usize];
        let inserted = insert_reassembly_chunk(
            &mut space.crypto_recv,
            space.crypto_read,
            offset,
            data,
            MAX_CRYPTO_CHUNKS,
        )?;
        let buffered: usize = space.crypto_recv.values().map(Bytes::len).sum();
        if !inserted || buffered > MAX_CRYPTO_BUFFER || space.crypto_recv.len() > MAX_CRYPTO_CHUNKS
        {
            return Err(QuicError::Protocol(format!(
                "CRYPTO reassembly exceeded its bound ({buffered} bytes in {} chunks)",
                space.crypto_recv.len()
            )));
        }
        Ok(())
    }

    fn feed_tls(&mut self) -> Result<(), QuicError> {
        loop {
            let mut fed = false;
            for level in LEVELS {
                if level as usize > self.read_level as usize {
                    continue;
                }
                loop {
                    let data = {
                        let space = &mut self.spaces[level as usize];
                        match space.crypto_recv.remove(&space.crypto_read) {
                            Some(data) => data,
                            None => break,
                        }
                    };
                    self.tls.read_handshake(&data)?;
                    self.spaces[level as usize].crypto_read += data.len() as u64;
                    self.drain_tls()?;
                    fed = true;
                }
            }
            if !fed {
                break;
            }
        }
        Ok(())
    }

    fn validate_retry_parameters(&mut self) -> Result<(), QuicError> {
        if !self.retried {
            return Ok(());
        }
        let peer = self
            .tls
            .peer_transport_parameters()
            .ok_or_else(|| QuicError::Protocol("missing peer transport parameters".to_string()))?;
        let parameters = TransportParameters::decode(&peer)
            .map_err(|error| QuicError::Protocol(error.to_string()))?;
        if parameters.retry_source_connection_id.as_deref() != self.retry_source_cid.as_deref() {
            return Err(QuicError::Protocol(
                "Retry source CID transport parameter is invalid".to_string(),
            ));
        }
        if parameters.original_destination_connection_id.as_deref()
            != Some(self.initial_odcid.as_slice())
        {
            return Err(QuicError::Protocol(
                "original destination CID transport parameter is invalid".to_string(),
            ));
        }
        Ok(())
    }

    fn update_established(&mut self) -> Result<(), QuicError> {
        if !self.established
            && self.spaces[Level::OneRtt as usize].keys.is_some()
            && !self.tls.is_handshaking()
        {
            if !self.is_server() {
                self.validate_retry_parameters()?;
            }
            self.established = true;
            self.address_validated = true;
            self.early_data_accepted = self.tls.is_early_data_accepted();
            if !self.is_server() && !self.early_data_accepted && !self.early_frames.is_empty() {
                // RFC 9221: never replay unreliable DATAGRAM frames on 0-RTT rejection.
                let replay: Vec<Frame> = std::mem::take(&mut self.early_frames)
                    .into_iter()
                    .filter(|frame| !matches!(frame, Frame::Datagram { .. }))
                    .collect();
                self.retransmit[Level::OneRtt as usize].extend(replay);
            } else {
                self.early_frames.clear();
            }
            self.early_keys = None;
            if self.is_server() && !self.handshake_done {
                self.control_frames.push(Frame::HandshakeDone);
                self.handshake_done = true;
            }
        }
        Ok(())
    }

    fn queue_zero_rtt(&mut self, frames: Vec<Frame>) -> Result<(), QuicError> {
        let keys = self
            .early_keys
            .as_ref()
            .ok_or_else(|| QuicError::Protocol("missing 0-RTT keys".to_string()))?;
        let packet_number = self.spaces[Level::OneRtt as usize].next_pn;
        let mut payload = BytesMut::new();
        for frame in &frames {
            frame
                .encode(&mut payload)
                .map_err(|error| QuicError::Protocol(error.to_string()))?;
        }
        let packet = LongPacket {
            ty: LongType::ZeroRtt,
            version: self.version,
            destination_connection_id: self.original_dcid.clone(),
            source_connection_id: self.local_cid.clone(),
            token: Vec::new(),
            packet_number,
            packet_number_len: 4,
            payload: payload.freeze(),
        };
        let protected = protect_long(&packet, keys)?;
        if protected.len() > MAX_DATAGRAM {
            return Err(QuicError::Protocol(format!(
                "0-RTT packet of {} bytes exceeds the {} byte datagram limit",
                protected.len(),
                MAX_DATAGRAM
            )));
        }
        self.spaces[Level::OneRtt as usize].next_pn += 1;
        self.early_frames.extend(frames);
        self.outgoing.push(protected.to_vec());
        Ok(())
    }

    fn queue_packet(
        &mut self,
        level: Level,
        frames: Vec<Frame>,
        pad_to: Option<usize>,
        probe: bool,
    ) -> Result<bool, QuicError> {
        let packet_number = self.spaces[level as usize].next_pn;
        let mut frames = frames;
        let mut payload = BytesMut::new();
        for frame in &frames {
            frame
                .encode(&mut payload)
                .map_err(|error| QuicError::Protocol(error.to_string()))?;
        }

        let limit = pad_to.unwrap_or(match level {
            Level::OneRtt => self.validated_mtu,
            Level::Initial | Level::Handshake => MAX_DATAGRAM,
        });
        let mut protected = self.protect(level, packet_number, payload.freeze())?;
        if protected.len() > limit {
            return Err(QuicError::Protocol(format!(
                "packet of {} bytes exceeds the {limit} byte datagram limit",
                protected.len()
            )));
        }
        if let Some(target) = pad_to
            && protected.len() < target
        {
            // PADDING changes the long-header length field, which is itself a
            // varint: adding one byte of padding can grow the header by one
            // byte. Iterate to land exactly on the target.
            let mut padding = target - protected.len();
            for _ in 0..8 {
                if padding == 0 {
                    break;
                }
                frames.push(Frame::Padding { len: padding });
                let mut payload = BytesMut::new();
                for frame in &frames {
                    frame
                        .encode(&mut payload)
                        .map_err(|error| QuicError::Protocol(error.to_string()))?;
                }
                frames.pop();
                protected = self.protect(level, packet_number, payload.freeze())?;
                match protected.len().cmp(&target) {
                    std::cmp::Ordering::Equal => break,
                    std::cmp::Ordering::Less => {
                        padding += target - protected.len();
                    }
                    std::cmp::Ordering::Greater => {
                        let excess = protected.len() - target;
                        padding = padding.saturating_sub(excess);
                    }
                }
            }
            if protected.len() != target {
                return Err(QuicError::Protocol(format!(
                    "padded datagram is {} bytes, expected {target}",
                    protected.len()
                )));
            }
        }
        if protected.len() > limit {
            return Err(QuicError::Protocol(format!(
                "packet of {} bytes exceeds the {limit} byte datagram limit",
                protected.len()
            )));
        }
        // RFC 9000 §8.1: enforce 3x anti-amplification budget on unvalidated
        // server peers; defer sending and re-queue frames until more bytes arrive.
        if !self.amplification_allows(protected.len()) {
            for frame in frames {
                match frame {
                    Frame::Ack(_) => self.spaces[level as usize].ack_pending = true,
                    Frame::Padding { .. } => {}
                    Frame::Crypto { offset, data } => {
                        let end = offset as usize + data.len();
                        let space = &mut self.spaces[level as usize];
                        if space.crypto_sent == end {
                            space.crypto_sent = offset as usize;
                        } else {
                            self.retransmit[level as usize].push(Frame::Crypto { offset, data });
                        }
                    }
                    other => self.retransmit[level as usize].push(other),
                }
            }
            return Ok(false);
        }

        self.spaces[level as usize].next_pn += 1;
        if self.is_server() {
            self.bytes_sent = self.bytes_sent.saturating_add(protected.len() as u64);
        }
        if level == Level::OneRtt {
            self.one_rtt_packets = self.one_rtt_packets.saturating_add(1);
            if self.one_rtt_packets >= 1_000_000 {
                self.one_rtt_packets = 0;
                let _ = self.initiate_key_update();
            }
        }
        let ack_eliciting = frames.iter().any(|frame| {
            !matches!(
                frame,
                Frame::Ack(_)
                    | Frame::Padding { .. }
                    | Frame::ConnectionCloseApplication { .. }
                    | Frame::ConnectionCloseTransport { .. }
            )
        });
        if ack_eliciting {
            // RFC 9000 Section 10.1: sending an ack-eliciting packet restarts
            // the idle timer only when none has been sent since the last
            // successfully processed packet from the peer.
            if !self.ack_eliciting_since_receive {
                self.last_activity = Instant::now();
                self.ack_eliciting_since_receive = true;
            }
            self.bytes_in_flight = self.bytes_in_flight.saturating_add(protected.len() as u64);
            self.sent.push(SentPacket {
                level,
                packet_number,
                time: Instant::now(),
                size: protected.len() as u64,
                frames,
                probe,
            });
        }
        self.outgoing.push(protected.to_vec());
        Ok(true)
    }

    fn protect(
        &self,
        level: Level,
        packet_number: u64,
        payload: Bytes,
    ) -> Result<Bytes, QuicError> {
        let keys = self.spaces[level as usize]
            .keys
            .as_ref()
            .ok_or_else(|| QuicError::Protocol("missing send keys".to_string()))?;
        match level {
            Level::Initial | Level::Handshake => {
                let ty = if level == Level::Initial {
                    LongType::Initial
                } else {
                    LongType::Handshake
                };
                let dcid = if self.is_server() {
                    // The server always addresses the client by the source CID
                    // from its Initial packet, including a legitimate
                    // zero-length CID.
                    self.peer_cid.clone()
                } else if level == Level::Initial || self.peer_cid.is_empty() {
                    self.original_dcid.clone()
                } else {
                    self.peer_cid.clone()
                };
                let packet = LongPacket {
                    ty,
                    version: self.version,
                    destination_connection_id: dcid,
                    source_connection_id: self.local_cid.clone(),
                    token: if level == Level::Initial {
                        self.initial_token.clone()
                    } else {
                        Vec::new()
                    },
                    packet_number,
                    packet_number_len: 4,
                    payload,
                };
                Ok(protect_long(&packet, &keys.local)?)
            }
            Level::OneRtt => {
                let packet = ShortPacket {
                    spin: false,
                    key_phase: self.one_rtt.as_ref().is_some_and(|state| state.key_phase),
                    destination_connection_id: self.peer_cid.clone(),
                    packet_number,
                    packet_number_len: 4,
                    payload,
                };
                Ok(protect_short(&packet, &keys.local)?)
            }
        }
    }

    fn append_stream_frames(
        &mut self,
        frames: &mut Vec<Frame>,
        budget: &mut usize,
    ) -> Result<(), QuicError> {
        let send_max_data = self.send_max_data;
        let can_drain_sent = self.established || !self.early_data_available;
        let mut ids: Vec<u64> = self.streams.keys().copied().collect();
        ids.sort_unstable();
        let mut completed = Vec::new();
        for id in ids {
            let mut data_frame = None;
            let mut reset_frame = None;
            if let Some(stream) = self.streams.get_mut(&id)
                && let Some(send) = stream.send.as_mut()
            {
                if send.reset.is_some() && send.reset_at.is_none() {
                    continue;
                }
                let total = send.total_len();
                let available = total.saturating_sub(send.sent);
                let reliable = send.reset_at.unwrap_or(u64::MAX);
                if available > 0 && send.sent < reliable {
                    let window = send
                        .max_data
                        .saturating_sub(send.sent)
                        .min(send_max_data.saturating_sub(self.send_data))
                        .min(MAX_STREAM_FRAME as u64)
                        .min(available)
                        .min(reliable.saturating_sub(send.sent));
                    if window > 0 {
                        let start_idx = (send.sent - send.base) as usize;
                        let end_idx = start_idx + window as usize;
                        let mut chunk = Vec::with_capacity(window as usize);
                        let (front, back) = send.data.as_slices();
                        if end_idx <= front.len() {
                            chunk.extend_from_slice(&front[start_idx..end_idx]);
                        } else if start_idx >= front.len() {
                            chunk.extend_from_slice(
                                &back[start_idx - front.len()..end_idx - front.len()],
                            );
                        } else {
                            chunk.extend_from_slice(&front[start_idx..]);
                            chunk.extend_from_slice(&back[..end_idx - front.len()]);
                        }
                        let offset = send.sent;
                        let fin = send.fin && (offset + window) == total && send.reset_at.is_none();
                        let candidate = Frame::Stream {
                            stream_id: id,
                            offset,
                            fin,
                            data: Bytes::from(chunk),
                        };
                        let len = frame_len(&candidate)?;
                        if len > *budget {
                            break;
                        }
                        *budget -= len;
                        send.fin_sent |= fin;
                        send.sent += window;
                        self.send_data += window;
                        if can_drain_sent {
                            let drain = (send.sent - send.base) as usize;
                            send.data.drain(..drain);
                            send.base = send.sent;
                        }
                        data_frame = Some(candidate);
                    }
                } else if send.fin && !send.fin_sent && send.reset.is_none() {
                    let candidate = Frame::Stream {
                        stream_id: id,
                        offset: send.sent,
                        fin: true,
                        data: Bytes::new(),
                    };
                    let len = frame_len(&candidate)?;
                    if len > *budget {
                        break;
                    }
                    *budget -= len;
                    send.fin_sent = true;
                    data_frame = Some(candidate);
                }
                if let Some(reliable) = send.reset_at
                    && send.sent >= reliable
                    && !send.reset_frame_sent
                {
                    let candidate = Frame::ResetStreamAt {
                        stream_id: id,
                        error_code: send.reset.unwrap_or(0),
                        final_size: send.sent.max(reliable),
                        reliable_size: reliable,
                    };
                    let len = frame_len(&candidate)?;
                    if len > *budget {
                        break;
                    }
                    *budget -= len;
                    send.reset_frame_sent = true;
                    send.data.clear();
                    reset_frame = Some(candidate);
                }
                if send.fin_sent || send.reset_frame_sent {
                    completed.push(id);
                }
            }
            if let Some(frame) = data_frame {
                frames.push(frame);
            }
            if let Some(frame) = reset_frame {
                frames.push(frame);
            }
        }
        for id in completed {
            self.maybe_evict_stream(id);
        }
        Ok(())
    }

    fn take_fitting(
        queue: &mut Vec<Frame>,
        frames: &mut Vec<Frame>,
        budget: &mut usize,
    ) -> Result<(), QuicError> {
        let mut count = 0;
        for frame in queue.iter() {
            let len = frame_len(frame)?;
            if len > *budget {
                break;
            }
            *budget -= len;
            frames.push(frame.clone());
            count += 1;
        }
        queue.drain(..count);
        Ok(())
    }

    fn ack_frame(&self, level: Level) -> Frame {
        let space = &self.spaces[level as usize];
        let Some(&largest) = space.received.last() else {
            return Frame::Ack(AckFrame {
                largest_acknowledged: 0,
                ack_delay: 0,
                first_ack_range: 0,
                ranges: Vec::new(),
                ecn: None,
            });
        };

        // Build contiguous descending runs, newest first, bounded by the number
        // of ranges one frame may carry. Run i is `(low, high)`.
        let mut runs: Vec<(u64, u64)> = Vec::new();
        for packet in space.received.iter().rev().copied() {
            match runs.last_mut() {
                Some((low, _)) if *low == packet.saturating_add(1) => *low = packet,
                _ => {
                    if runs.len() == MAX_ACK_RANGES {
                        break;
                    }
                    runs.push((packet, packet));
                }
            }
        }

        let (first_low, first_high) = runs[0];
        let mut ranges = Vec::with_capacity(runs.len().saturating_sub(1));
        for pair in runs.windows(2) {
            let (previous_low, _) = pair[0];
            let (low, high) = pair[1];
            ranges.push(AckRange {
                gap: previous_low.saturating_sub(high).saturating_sub(2),
                range: high - low,
            });
        }
        Frame::Ack(AckFrame {
            largest_acknowledged: largest,
            ack_delay: 0,
            first_ack_range: first_high - first_low,
            ranges,
            ecn: None,
        })
    }

    fn is_duplicate(&self, level: Level, pn: u64) -> bool {
        let space = &self.spaces[level as usize];
        space.received.contains(&pn) || space.evicted_up_to.is_some_and(|floor| pn <= floor)
    }

    fn record(&mut self, level: Level, pn: u64, ack_eliciting: bool) {
        let space = &mut self.spaces[level as usize];
        space.received.insert(pn);
        while space.received.len() > MAX_RECEIVED_PACKETS {
            if let Some(evicted) = space.received.pop_first() {
                space.evicted_up_to = Some(
                    space
                        .evicted_up_to
                        .map_or(evicted, |prev| prev.max(evicted)),
                );
            }
        }
        if ack_eliciting {
            space.ack_pending = true;
        }
    }

    fn largest(&self, level: Level) -> u64 {
        *self.spaces[level as usize].received.last().unwrap_or(&0)
    }

    fn is_local_stream(&self, id: u64) -> bool {
        let initiator = id & 0x1;
        match self.side {
            Side::Client => initiator == 0,
            Side::Server => initiator == 1,
        }
    }

    /// RFC 9000 §18.2: peer's initial stream send window for a stream we write to.
    /// Locally-initiated bidi streams use peer's `bidi_remote`; peer-initiated
    /// bidi streams use peer's `bidi_local`; missing parameter defaults to `0`.
    fn peer_stream_window(&self, bidi: bool, is_local: bool) -> u64 {
        let Some(parameters) = &self.peer_tp else {
            return 0;
        };
        if !bidi {
            parameters.initial_max_stream_data_uni.unwrap_or(0)
        } else if is_local {
            parameters.initial_max_stream_data_bidi_remote.unwrap_or(0)
        } else {
            parameters.initial_max_stream_data_bidi_local.unwrap_or(0)
        }
    }

    /// RFC 9000 §18.2: our local initial stream receive window.
    fn local_stream_window(&self, bidi: bool, is_local: bool) -> u64 {
        if !bidi {
            self.local_tp.initial_max_stream_data_uni.unwrap_or(0)
        } else if is_local {
            self.local_tp
                .initial_max_stream_data_bidi_local
                .unwrap_or(0)
        } else {
            self.local_tp
                .initial_max_stream_data_bidi_remote
                .unwrap_or(0)
        }
    }
}

/// Insert `(offset, data)` into a strictly non-overlapping `BTreeMap<u64, Bytes>`
/// reassembly map, discarding bytes below `read_cursor` and merging/splitting
/// overlaps so `read()` never stalls and shorter retransmits never overwrite
/// longer chunks. Returns `Ok(false)` when `max_chunks` would be exceeded.
fn insert_reassembly_chunk(
    chunks: &mut BTreeMap<u64, Bytes>,
    read_cursor: u64,
    offset: u64,
    data: &[u8],
    max_chunks: usize,
) -> Result<bool, QuicError> {
    let end = offset
        .checked_add(data.len() as u64)
        .ok_or_else(|| QuicError::Protocol("reassembly offset overflow".to_string()))?;
    if end <= read_cursor || data.is_empty() {
        return Ok(true);
    }
    let mut cur_start = offset.max(read_cursor);
    let mut cur_slice = &data[(cur_start - offset) as usize..];

    // Collect existing ranges that overlap `[cur_start, end)`.
    let mut existing: Vec<(u64, u64)> = Vec::new();
    if let Some((&prev_start, prev_bytes)) = chunks.range(..=cur_start).next_back() {
        let prev_end = prev_start.saturating_add(prev_bytes.len() as u64);
        if prev_end > cur_start {
            existing.push((prev_start, prev_end));
        }
    }
    for (&next_start, next_bytes) in chunks.range((cur_start + 1)..end) {
        let next_end = next_start.saturating_add(next_bytes.len() as u64);
        existing.push((next_start, next_end));
    }

    // Insert only the uncovered gaps `[cur_start, end) \ existing`.
    for (ex_start, ex_end) in existing {
        if cur_start >= end {
            break;
        }
        if ex_start > cur_start {
            let gap_len = (ex_start - cur_start) as usize;
            if chunks.len() >= max_chunks {
                return Ok(false);
            }
            chunks.insert(cur_start, Bytes::copy_from_slice(&cur_slice[..gap_len]));
        }
        if ex_end > cur_start {
            let advance = (ex_end.min(end) - cur_start) as usize;
            cur_start = ex_end.min(end);
            cur_slice = &cur_slice[advance..];
        }
    }
    if cur_start < end && !cur_slice.is_empty() {
        if chunks.len() >= max_chunks {
            return Ok(false);
        }
        chunks.insert(cur_start, Bytes::copy_from_slice(cur_slice));
    }
    Ok(true)
}

fn try_short(
    packet: &[u8],
    dcid_len: usize,
    largest: u64,
    header: &dyn rustls::quic::HeaderProtectionKey,
    key: &dyn PacketKey,
) -> Option<(u64, u8, bool, Bytes)> {
    let mut packet = packet.to_vec();
    unprotect_short_with(&mut packet, dcid_len, largest, header, key).ok()
}

/// Whether an ACK frame covers `packet`, without expanding its ranges.
///
/// A peer controls `largest_acknowledged`, `first_ack_range` and every range
/// width. Expanding those into a set would let one ACK frame request billions
/// of iterations; this walk is bounded by the frame's range count.
fn ack_covers(ack: &AckFrame, packet: u64) -> bool {
    if packet > ack.largest_acknowledged {
        return false;
    }
    let mut lowest = ack.largest_acknowledged.saturating_sub(ack.first_ack_range);
    if packet >= lowest && packet <= ack.largest_acknowledged {
        return true;
    }
    for range in &ack.ranges {
        let Some(next_largest) = lowest.checked_sub(range.gap.saturating_add(2)) else {
            return false;
        };
        let next_lowest = next_largest.saturating_sub(range.range);
        if packet >= next_lowest && packet <= next_largest {
            return true;
        }
        if packet > next_largest {
            // Ranges only descend, so the packet is in the gap above this one.
            return false;
        }
        lowest = next_lowest;
    }
    false
}

fn parse_scid(datagram: &[u8], packet_end: usize) -> Option<Vec<u8>> {
    let mut cursor = &datagram[..packet_end];
    if cursor.len() < 6 {
        return None;
    }
    cursor = &cursor[5..];
    let dcid_len = cursor[0] as usize;
    if cursor.len() < 1 + dcid_len + 1 {
        return None;
    }
    cursor = &cursor[1 + dcid_len..];
    let scid_len = cursor[0] as usize;
    if cursor.len() < 1 + scid_len {
        return None;
    }
    Some(cursor[1..1 + scid_len].to_vec())
}

/// The amount of time until the next recovery timer is due.
pub(crate) const TIMER_INTERVAL: Duration = Duration::from_millis(100);

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct AcceptAny;

    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
    }

    fn core() -> Core {
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .dangerous()
            .with_custom_certificate_verifier(std::sync::Arc::new(AcceptAny))
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        Core::client(
            std::sync::Arc::new(tls),
            ServerName::try_from("localhost").expect("name"),
            vec![1; 8],
            vec![2; 8],
            TransportParameters::default(),
            ClientOptions {
                version: crate::wire::packet::VERSION_1,
                supported_versions: vec![crate::wire::packet::VERSION_1],
                congestion: CongestionAlgorithm::NewReno,
                congestion_factory: None,
                early_data: false,
                keep_alive: None,
                session_cache: None,
                session_key: "localhost".to_string(),
            },
        )
        .expect("core")
    }

    fn frame_bytes(frame: Frame) -> Bytes {
        let mut bytes = BytesMut::new();
        frame.encode(&mut bytes).expect("encode");
        bytes.freeze()
    }

    #[test]
    fn ack_ranges_describe_exactly_the_received_packets() {
        let mut core = core();
        for pn in [0, 1, 3, 4, 7] {
            core.record(Level::OneRtt, pn, true);
        }
        let Frame::Ack(ack) = core.ack_frame(Level::OneRtt) else {
            panic!("ack_frame must produce an ACK");
        };
        assert_eq!(ack.largest_acknowledged, 7);
        assert_eq!(ack.first_ack_range, 0);
        assert_eq!(
            ack.ranges,
            vec![AckRange { gap: 1, range: 1 }, AckRange { gap: 0, range: 1 },]
        );
        for (packet, expected) in [
            (0, true),
            (1, true),
            (2, false),
            (3, true),
            (4, true),
            (5, false),
            (6, false),
            (7, true),
            (8, false),
        ] {
            assert_eq!(
                ack_covers(&ack, packet),
                expected,
                "packet {packet} coverage"
            );
        }
    }

    #[test]
    fn a_malicious_ack_range_is_walked_without_expansion() {
        let ack = AckFrame {
            largest_acknowledged: u64::MAX,
            ack_delay: 0,
            first_ack_range: u64::MAX,
            ranges: vec![AckRange {
                gap: u64::MAX,
                range: u64::MAX,
            }],
            ecn: None,
        };
        // The frame claims every packet number. The point is that this returns
        // promptly instead of expanding the range into a set.
        assert!(ack_covers(&ack, 0));
        assert!(ack_covers(&ack, u64::MAX));
    }

    #[test]
    fn received_packet_numbers_are_bounded() {
        let mut core = core();
        for pn in 0..(MAX_RECEIVED_PACKETS as u64 + 10) {
            core.record(Level::OneRtt, pn, true);
        }
        assert_eq!(
            core.spaces[Level::OneRtt as usize].received.len(),
            MAX_RECEIVED_PACKETS
        );
        assert_eq!(core.largest(Level::OneRtt), MAX_RECEIVED_PACKETS as u64 + 9);
    }

    #[test]
    fn out_of_order_crypto_is_bounded() {
        let mut chunks = core();
        // Leave a gap at offset zero so nothing is fed to TLS and every chunk
        // stays in the reassembly map.
        for chunk in 0..=MAX_CRYPTO_CHUNKS {
            let offset = 1 + (chunk * 8) as u64;
            let result = chunks.insert_crypto(Level::Initial, offset, &[0; 8]);
            if chunk == MAX_CRYPTO_CHUNKS {
                assert!(
                    matches!(result, Err(QuicError::Protocol(_))),
                    "the chunk bound must refuse the next distinct offset"
                );
            } else {
                result.expect("within the chunk bound");
            }
        }

        let mut bytes = core();
        let chunk = vec![0u8; MAX_CRYPTO_BUFFER / 2 + 1];
        bytes
            .insert_crypto(Level::Initial, 1, &chunk)
            .expect("first chunk is within the byte bound");
        assert!(matches!(
            bytes.insert_crypto(Level::Initial, 1 + chunk.len() as u64, &chunk),
            Err(QuicError::Protocol(_))
        ));
    }

    #[test]
    fn reset_at_before_stream_data_opens_the_stream_and_keeps_the_prefix() {
        let mut core = core();
        core.local_tp.initial_max_streams_bidi = Some(10);
        core.local_max_streams_bidi = 10;
        core.local_tp.initial_max_stream_data_bidi_remote = Some(1024);
        core.local_tp.initial_max_data = Some(1024);
        core.local_max_data = 1024;
        core.process_frames(
            Level::OneRtt,
            &frame_bytes(Frame::ResetStreamAt {
                stream_id: 1,
                error_code: 9,
                final_size: 8,
                reliable_size: 4,
            }),
        )
        .expect("reset frame opens the stream");
        core.process_frames(
            Level::OneRtt,
            &frame_bytes(Frame::Stream {
                stream_id: 1,
                offset: 0,
                fin: false,
                data: Bytes::from_static(b"0123"),
            }),
        )
        .expect("stream data after reset");
        match core.read(1, 16).expect("read prefix") {
            ReadResult::Data(data) => assert_eq!(data.as_ref(), b"0123"),
            _ => panic!("expected the reliable prefix"),
        }
        assert!(matches!(
            core.read(1, 16).expect("read reset"),
            ReadResult::Reset(9)
        ));
    }

    #[test]
    fn datagram_payload_accounts_for_the_frame_overhead() {
        let mut core = core();
        core.peer_max_datagram = Some(64);
        assert_eq!(core.max_datagram_size(), Some(62));
        core.send_datagram(Bytes::from(vec![0; 62]))
            .expect("payload fits");
        assert!(matches!(
            core.send_datagram(Bytes::from(vec![0; 63])),
            Err(QuicError::DatagramTooLarge { .. })
        ));
    }

    #[test]
    fn a_close_reason_cannot_make_the_close_frame_unsendable() {
        let mut core = core();
        core.close(1, &"x".repeat(4096));
        let frame = core
            .control_frames
            .iter()
            .find(|frame| matches!(frame, Frame::ConnectionCloseApplication { .. }))
            .expect("close frame");
        assert!(frame_len(frame).expect("frame length") <= MAX_DATAGRAM - PACKET_OVERHEAD);
    }

    #[test]
    fn idle_timeout_closes_the_connection_silently() {
        let mut core = core();
        core.local_tp.max_idle_timeout = Some(100);
        core.peer_tp = Some(TransportParameters {
            max_idle_timeout: Some(100),
            ..TransportParameters::default()
        });
        core.pto = Duration::from_millis(10);
        core.last_activity = Instant::now() - Duration::from_millis(200);
        core.handle_timeout().expect("timeout");
        assert!(core.is_closed());
        assert!(core.control_frames.is_empty(), "idle close is silent");
    }

    #[test]
    fn keep_alive_queues_a_ping_before_the_idle_timeout() {
        let mut core = core();
        core.spaces[Level::OneRtt as usize].keys = Some(
            initial_keys_for_version(&[0; 8], Side::Client, crate::wire::packet::VERSION_1)
                .expect("keys"),
        );
        core.established = true;
        core.keep_alive = Some(Duration::from_millis(50));
        core.pto = Duration::from_millis(10);
        core.last_keep_alive = Instant::now() - Duration::from_millis(100);
        core.handle_timeout().expect("timeout");
        assert_eq!(
            core.retransmit[Level::OneRtt as usize]
                .iter()
                .filter(|frame| matches!(frame, Frame::Ping))
                .count(),
            1
        );
        core.handle_timeout().expect("second timeout");
        assert_eq!(
            core.retransmit[Level::OneRtt as usize]
                .iter()
                .filter(|frame| matches!(frame, Frame::Ping))
                .count(),
            1,
            "a keep-alive timer must not queue one PING per tick"
        );
    }

    #[test]
    fn keep_alive_does_not_fire_before_its_interval() {
        let mut core = core();
        core.spaces[Level::OneRtt as usize].keys = Some(
            initial_keys_for_version(&[0; 8], Side::Client, crate::wire::packet::VERSION_1)
                .expect("keys"),
        );
        core.established = true;
        core.keep_alive = Some(Duration::from_secs(10));
        core.last_keep_alive = Instant::now();
        core.handle_timeout().expect("timeout");
        assert!(
            !core.retransmit[Level::OneRtt as usize]
                .iter()
                .any(|frame| matches!(frame, Frame::Ping))
        );
    }

    #[test]
    fn path_challenge_validation_tracks_response() {
        let mut core = core();
        core.begin_path_validation([7; 8]);
        assert!(core.control_frames.iter().any(|frame| {
            matches!(frame, Frame::PathChallenge(challenge) if *challenge == [7; 8])
        }));
        core.process_frames(Level::OneRtt, &frame_bytes(Frame::PathResponse([7; 8])))
            .expect("path response");
        assert!(core.path_validated());
    }

    #[test]
    fn path_challenge_is_answered() {
        let mut core = core();
        core.process_frames(Level::OneRtt, &frame_bytes(Frame::PathChallenge([9; 8])))
            .expect("path challenge");
        assert!(core.control_frames.iter().any(|frame| {
            matches!(frame, Frame::PathResponse(challenge) if *challenge == [9; 8])
        }));
    }

    #[test]
    fn initial_level_rejects_stream_and_handshake_done_frames() {
        let mut core = core();
        let stream_frame = frame_bytes(Frame::Stream {
            stream_id: 1,
            offset: 0,
            fin: false,
            data: Bytes::from_static(b"bad"),
        });
        assert!(matches!(
            core.process_frames(Level::Initial, &stream_frame),
            Err(QuicError::Protocol(_))
        ));
        assert!(matches!(
            core.process_frames(Level::Handshake, &frame_bytes(Frame::HandshakeDone)),
            Err(QuicError::Protocol(_))
        ));
    }

    #[test]
    fn undecryptable_short_packet_is_silently_discarded() {
        let mut core = core();
        core.spaces[Level::OneRtt as usize].keys = Some(
            initial_keys_for_version(&[0; 8], Side::Client, crate::wire::packet::VERSION_1)
                .expect("keys"),
        );
        // Garbage short-header datagram must NOT tear down the connection.
        let spoofed = vec![0x40; 48];
        let authenticated = core.receive(&spoofed).expect("spoofed packet ignored");
        assert!(!authenticated);
        assert!(!core.is_closed());
    }

    #[test]
    fn overlapping_and_duplicate_stream_chunks_reassemble_cleanly() {
        let mut core = core();
        core.local_tp.initial_max_streams_bidi = Some(10);
        core.local_max_streams_bidi = 10;
        core.local_tp.initial_max_stream_data_bidi_remote = Some(1024);
        core.local_tp.initial_max_data = Some(16);
        core.local_max_data = 16;

        // Out-of-order chunk at offset 4..10, then overlapping 0..7, then shorter duplicate at 0..2.
        core.handle_stream(1, 4, false, b"efghij").expect("chunk 1");
        core.handle_stream(1, 0, false, b"abcdefg")
            .expect("chunk 2");
        core.handle_stream(1, 0, false, b"ab").expect("dup chunk");
        // Connection flow control counted only 10 unique bytes (not 6 + 7 + 2 = 15).
        assert_eq!(core.recv_data, 10);

        match core.read(1, 32).expect("read") {
            ReadResult::Data(bytes) => assert_eq!(bytes.as_ref(), b"abcdefghij"),
            _ => panic!("expected full reassembled payload"),
        }
    }

    #[test]
    fn duplicate_packet_number_is_detected_even_after_eviction() {
        let mut core = core();
        for pn in 0..(MAX_RECEIVED_PACKETS as u64 + 5) {
            assert!(!core.is_duplicate(Level::OneRtt, pn));
            core.record(Level::OneRtt, pn, false);
            assert!(core.is_duplicate(Level::OneRtt, pn));
        }
        assert!(core.is_duplicate(Level::OneRtt, 0));
    }

    #[test]
    fn post_handshake_peer_params_do_not_clobber_max_data() {
        let mut core = core();
        core.apply_peer_parameters(TransportParameters {
            initial_max_data: Some(1000),
            initial_max_streams_bidi: Some(4),
            ..TransportParameters::default()
        });
        core.send_max_data = 50_000;
        core.peer_max_bidi = 100;
        // Applying lower initial values must not regress live flow-control limits.
        core.apply_peer_parameters(TransportParameters {
            initial_max_data: Some(1000),
            initial_max_streams_bidi: Some(4),
            ..TransportParameters::default()
        });
        assert_eq!(core.send_max_data, 50_000);
        assert_eq!(core.peer_max_bidi, 100);
    }
}
