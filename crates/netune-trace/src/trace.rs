//! The trace envelope: identity, endpoint, connection provenance, fidelity.
//!
//! The envelope answers the questions a bare event log cannot: *which* attempt
//! is this, *was the connection reused*, and *how fine is the tap that produced
//! it*. The last one is a contract, not a note: a consumer must never present an
//! L0 trace as if it had syscall-level detail.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::diagnostic::DiagnosticTable;
use crate::log::EventLog;

/// Direction of travel a trace describes.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Direction {
    /// Outbound client connection/attempt.
    Egress,
    /// Inbound server connection/exchange.
    Ingress,
}

/// Whether a trace identity is propagated on the wire.
///
/// Adding a header changes HTTP/1 header order and the HTTP/2 header set, which
/// are fingerprint-relevant. Propagation is therefore a named policy, never a
/// silent default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TracePropagation {
    /// No header is added or read.
    #[default]
    Off,
    /// Carry the trace id in this header. The name must be a valid HTTP field
    /// name; the orchestrator validates it at bind/config time.
    Header(&'static str),
}

impl TracePropagation {
    /// Return the wire header name if trace propagation is enabled.
    pub const fn header(self) -> Option<&'static str> {
        match self {
            Self::Off => None,
            Self::Header(name) => Some(name),
        }
    }
}

/// Correlation id carried on the request, so the client trace and the gateway
/// trace can be joined.
///
/// Stored as text because it is a UUIDv7 rendered as a string, and because a
/// `u128` does not survive JSON in a JavaScript consumer. It is a correlation
/// id, not a secret.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TraceId(String);

impl TraceId {
    /// Wrap an existing correlation identifier string.
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    /// Generate an RFC 9562 UUIDv7 correlation id.
    ///
    /// The value combines wall-clock milliseconds, process-local entropy and a
    /// monotonic counter so generated IDs sort chronologically by creation
    /// timestamp. It is unique enough to join records; it is not a
    /// cryptographic token and must never be used as one.
    pub fn generate() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        static SEED: AtomicU64 = AtomicU64::new(0);

        let seed = match SEED.load(Ordering::Relaxed) {
            0 => {
                let now = now_unix_ns();
                let pid = u64::from(std::process::id());
                let stack = &SEED as *const _ as u64;
                let candidate = now ^ pid.rotate_left(32) ^ stack;
                SEED.compare_exchange(0, candidate, Ordering::Relaxed, Ordering::Relaxed)
                    .unwrap_or(candidate)
            }
            seed => seed,
        };
        let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
        let ms = now_unix_ns() / 1_000_000;
        let rand_a_bits = splitmix64(seed ^ ms ^ counter);
        let rand_b_bits = splitmix64(rand_a_bits ^ counter.wrapping_mul(0x9e37_79b9_7f4a_7c15));

        Self::from_uuidv7_parts(ms, rand_a_bits, rand_b_bits)
    }

    /// Format an RFC 9562 UUIDv7 from a 48-bit Unix millisecond timestamp and
    /// entropy words (`rand_a` from the high 12 bits of `rand_a_bits`, `rand_b`
    /// from the low 62 bits of `rand_b_bits`).
    fn from_uuidv7_parts(ms: u64, rand_a_bits: u64, rand_b_bits: u64) -> Self {
        let time_hi_32 = ((ms >> 16) & 0xffff_ffff) as u32;
        let time_mid_16 = (ms & 0xffff) as u16;
        let ver_rand_a = 0x7000 | ((rand_a_bits >> 52) & 0x0fff) as u16;
        let var_rand_b_hi = 0x8000 | ((rand_b_bits >> 48) & 0x3fff) as u16;
        let rand_b_lo = rand_b_bits & 0xffff_ffff_ffff;
        Self(format!(
            "{time_hi_32:08x}-{time_mid_16:04x}-{ver_rand_a:04x}-{var_rand_b_hi:04x}-{rand_b_lo:012x}"
        ))
    }

    /// Borrow the correlation identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn splitmix64(mut value: u64) -> u64 {
    value = value.wrapping_add(0x9e37_79b9_7f4a_7c15);
    value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Identity and provenance that travels with every trace.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TraceMeta {
    /// The one correlation id for this attempt or connection.
    pub id: TraceId,
    /// Which direction of travel this record describes.
    pub direction: Direction,
    /// Wall-clock start, for joining logs; never used to derive a timing.
    pub started_unix_ns: u64,
    /// The build that produced the record.
    pub build_version: String,
    /// The operating-system process that produced the record.
    pub process_id: u32,
}

impl TraceMeta {
    /// Construct metadata with explicit `id` and `direction`.
    pub fn new(id: TraceId, direction: Direction) -> Self {
        Self {
            id,
            direction,
            started_unix_ns: now_unix_ns(),
            build_version: env!("CARGO_PKG_VERSION").to_owned(),
            process_id: std::process::id(),
        }
    }

    /// Generate metadata for a new outbound egress attempt.
    pub fn egress() -> Self {
        Self::new(TraceId::generate(), Direction::Egress)
    }

    /// Generate metadata for a new inbound ingress connection.
    pub fn ingress() -> Self {
        Self::new(TraceId::generate(), Direction::Ingress)
    }
}

impl std::fmt::Display for TraceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Provenance of the connection the attempt used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ConnectionInfo {
    /// Taken from the pool: no DNS, TCP or TLS phase occurred.
    pub reused: bool,
    /// Ephemeral local port, when the tap can see it. Distinguishes concurrent
    /// connections to the same authority.
    pub local_port: Option<u16>,
    /// Age of the reused connection at dispatch, when known.
    pub age_ns: Option<u64>,
}

impl ConnectionInfo {
    /// Set whether this connection was reused from the pool.
    #[must_use]
    pub const fn with_reused(mut self, reused: bool) -> Self {
        self.reused = reused;
        self
    }

    /// Set the ephemeral local port recorded for the connection.
    #[must_use]
    pub const fn with_local_port(mut self, local_port: Option<u16>) -> Self {
        self.local_port = local_port;
        self
    }

    /// Set the reused connection age at dispatch in nanoseconds.
    #[must_use]
    pub const fn with_age_ns(mut self, age_ns: Option<u64>) -> Self {
        self.age_ns = age_ns;
        self
    }
}

/// Which tap levels produced this trace.
///
/// A consumer's first duty is to check this before trusting a scope: an L0
/// trace has no `TCP_INFO`, no per-read timeline and no segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Fidelity {
    /// Protocol-level events only.
    pub protocol: bool,
    /// Syscall-boundary read/write timeline.
    pub syscall: bool,
    /// Kernel receive timestamps (`SO_TIMESTAMPING`).
    pub kernel_ts: bool,
    /// Per-segment capture (L2 probe).
    pub segments: bool,
}

impl Fidelity {
    /// Nothing was recorded. This is the truthful envelope for `NoTap`.
    pub const fn none() -> Self {
        Self {
            protocol: false,
            syscall: false,
            kernel_ts: false,
            segments: false,
        }
    }

    /// Protocol events only: the floor every platform supports.
    pub const fn l0() -> Self {
        Self {
            protocol: true,
            syscall: false,
            kernel_ts: false,
            segments: false,
        }
    }

    /// Protocol events plus the syscall tap and `TCP_INFO`.
    pub const fn l1() -> Self {
        Self {
            protocol: true,
            syscall: true,
            kernel_ts: false,
            segments: false,
        }
    }

    /// Full fidelity: syscall tap, kernel timestamps and segment capture.
    pub const fn l2() -> Self {
        Self {
            protocol: true,
            syscall: true,
            kernel_ts: true,
            segments: true,
        }
    }

    /// True when the trace can answer questions that need per-read detail.
    pub const fn has_byte_timeline(self) -> bool {
        self.syscall || self.kernel_ts || self.segments
    }
}

/// A named wire-shaping policy applied to a connection's early flight.
///
/// This is intentionally a value, not a boolean on a target: it can be compared,
/// hashed into a pool key and recorded in a trace envelope. The `SniSplit`
/// preset matches the long-standing `SegmentingIo::for_sni` shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum EvasionPolicy {
    /// No wire shaping.
    #[default]
    None,
    /// Split the first `segment_limit` bytes into `chunk_size` writes, with an
    /// optional gap in microseconds between chunks.
    SniSplit {
        /// Maximum bytes written per TCP segment before `segment_limit`.
        chunk_size: u16,
        /// Byte offset at which segmentation stops and full writes resume.
        segment_limit: u16,
        /// Delay between segmented chunks in microseconds.
        gap_us: u32,
    },
}

impl EvasionPolicy {
    /// The preset used for SNI micro-segmentation: 24-byte chunks, first 512
    /// bytes, 2 ms between chunks.
    pub const fn sni_split() -> Self {
        Self::SniSplit {
            chunk_size: 24,
            segment_limit: 512,
            gap_us: 2_000,
        }
    }

    /// Whether no evasion policy is active.
    pub const fn is_none(self) -> bool {
        matches!(self, Self::None)
    }
}

/// Everything fixed at connection establishment that can change what the peer
/// sees or which socket may serve a request.
///
/// Request-only wire details (HTTP/1 header order and casing, HTTP/2
/// pseudo-header order) are deliberately not here: they are applied per
/// request and do not make two sockets interchangeable.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ConnectionIdentity {
    /// Selected TLS fingerprint profile name, if any.
    pub tls_profile: Option<String>,
    /// The TLS engine that handshakes this connection: `None` is the default
    /// rustls path; a name selects a registered engine (the owned
    /// `netune-tls` engine). Engine choice is connection identity
    /// (`[INV-TLS-09]`).
    pub tls_engine: Option<String>,
    /// Verified TLS server name (SNI / certificate subject).
    pub tls_server_name: Option<String>,
    /// Wire-shaping evasion policy active on this connection.
    pub evasion: EvasionPolicy,
    /// Selected HTTP/2 connection profile name, if any.
    pub h2_profile: Option<String>,
    /// The resolved QUIC profile that supplies the H3 connection's transport
    /// identity.
    pub h3_profile: Option<String>,
    /// The HTTP/3 SETTINGS profile, when the connection was established with a
    /// named one. SETTINGS are connection-level: they shape the peer's view of
    /// the connection and cannot be changed per request.
    pub h3_settings_profile: Option<String>,
    /// Opaque socket-options fingerprint distinguishing custom `SocketConfig`s.
    pub socket_shape: Option<String>,
    /// The route a connection took (for example a proxy authority), when it is
    /// not a direct dial. Credentials are deliberately excluded.
    pub route: Option<String>,
}

impl ConnectionIdentity {
    /// Set the verified TLS server name.
    #[must_use]
    pub fn with_tls_server_name(mut self, name: impl Into<String>) -> Self {
        self.tls_server_name = Some(name.into());
        self
    }

    /// Set the HTTP/3 QUIC profile name.
    #[must_use]
    pub fn with_h3_profile(mut self, profile: impl Into<String>) -> Self {
        self.h3_profile = Some(profile.into());
        self
    }

    /// Set the HTTP/3 SETTINGS profile name.
    #[must_use]
    pub fn with_h3_settings_profile(mut self, profile: impl Into<String>) -> Self {
        self.h3_settings_profile = Some(profile.into());
        self
    }
}

/// Current schema of the trace envelope. Bumped when a consumer must change
/// how it interprets the envelope; event-kind discriminants remain stable.
pub const TRACE_SCHEMA_VERSION: u32 = 3;

/// One request attempt's complete recorded trace.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct RequestTrace {
    /// Identity, direction, start time and build provenance.
    pub meta: TraceMeta,
    /// `host:port` the attempt was addressed to, never a URL with credentials.
    ///
    /// This is the only "who was called" the trace carries. What the call
    /// *meant* to its consumer (a tenant, a job, a retry ordinal) is the
    /// consumer's to keep, keyed by [`TraceMeta::id`].
    pub authority: String,
    /// Provenance metadata of the connection that carried this attempt.
    pub connection: ConnectionInfo,
    /// The wire identity requested for the connection this attempt used.
    pub identity: ConnectionIdentity,
    /// Envelope schema version; see [`TRACE_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Fidelity level achieved by this trace.
    pub fidelity: Fidelity,
    /// Recorded event log.
    pub log: EventLog,
    /// Bounded failure narration for this attempt.
    pub diagnostics: DiagnosticTable,
}

impl RequestTrace {
    /// Construct a trace envelope with schema version [`TRACE_SCHEMA_VERSION`]
    /// and default connection metadata, identity, fidelity, and empty diagnostics.
    pub fn new(meta: TraceMeta, authority: impl Into<String>, log: EventLog) -> Self {
        Self {
            meta,
            authority: authority.into(),
            connection: ConnectionInfo::default(),
            identity: ConnectionIdentity::default(),
            schema_version: TRACE_SCHEMA_VERSION,
            fidelity: Fidelity::default(),
            log,
            diagnostics: DiagnosticTable::default(),
        }
    }

    /// Attach connection provenance metadata.
    #[must_use]
    pub const fn with_connection(mut self, connection: ConnectionInfo) -> Self {
        self.connection = connection;
        self
    }

    /// Attach the requested wire identity.
    #[must_use]
    pub fn with_identity(mut self, identity: ConnectionIdentity) -> Self {
        self.identity = identity;
        self
    }

    /// Set the trace fidelity level achieved.
    #[must_use]
    pub const fn with_fidelity(mut self, fidelity: Fidelity) -> Self {
        self.fidelity = fidelity;
        self
    }

    /// Attach a diagnostic table.
    #[must_use]
    pub fn with_diagnostics(mut self, diagnostics: DiagnosticTable) -> Self {
        self.diagnostics = diagnostics;
        self
    }

    /// The trace's correlation id.
    pub fn id(&self) -> &TraceId {
        &self.meta.id
    }

    /// Total events evicted by the ring. Non-zero means the trace is a window,
    /// not the whole story — a consumer must say so rather than assume it is
    /// complete.
    pub fn dropped_events(&self) -> u32 {
        self.log.dropped()
    }

    /// Total diagnostics evicted by the side table.
    pub fn dropped_diagnostics(&self) -> u32 {
        self.diagnostics.dropped()
    }

    /// The terminal diagnostic code, when one was recorded.
    pub fn diagnostic_code(&self) -> Option<crate::diagnostic::DiagnosticCode> {
        self.diagnostics.last_error().map(|record| record.code)
    }

    /// Diagnose this attempt from its recorded evidence.
    pub fn diagnose(&self) -> crate::diagnose::Diagnosis {
        crate::diagnose::diagnose(&self.meta, self.fidelity, &self.log, &self.diagnostics)
    }
}

/// A bounded snapshot of an attempt's evidence, suitable for attaching to an
/// error or writing into a review bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TraceSnapshot {
    /// Correlation identity and provenance metadata.
    pub meta: TraceMeta,
    /// Fidelity level achieved by the recorded events.
    pub fidelity: Fidelity,
    /// Recorded event log.
    pub log: EventLog,
    /// Bounded diagnostic side table.
    pub diagnostics: DiagnosticTable,
}

impl TraceSnapshot {
    /// Construct a snapshot from its parts.
    pub fn new(
        meta: TraceMeta,
        fidelity: Fidelity,
        log: EventLog,
        diagnostics: DiagnosticTable,
    ) -> Self {
        Self {
            meta,
            fidelity,
            log,
            diagnostics,
        }
    }

    /// Total events evicted from the ring buffer.
    pub fn dropped_events(&self) -> u32 {
        self.log.dropped()
    }

    /// Total diagnostics evicted from the side table.
    pub fn dropped_diagnostics(&self) -> u32 {
        self.diagnostics.dropped()
    }

    /// The terminal diagnostic code, when one was recorded.
    pub fn diagnostic_code(&self) -> Option<crate::diagnostic::DiagnosticCode> {
        self.diagnostics.last_error().map(|record| record.code)
    }

    /// Derive a structured [`Diagnosis`](crate::diagnose::Diagnosis) from this snapshot.
    pub fn diagnose(&self) -> crate::diagnose::Diagnosis {
        crate::diagnose::diagnose(&self.meta, self.fidelity, &self.log, &self.diagnostics)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fidelity_levels_are_ordered_and_explicit() {
        assert!(Fidelity::l0().protocol);
        assert!(!Fidelity::l0().has_byte_timeline());
        assert!(Fidelity::l1().has_byte_timeline());
        assert!(!Fidelity::l1().kernel_ts);
        assert!(Fidelity::l2().kernel_ts);
        assert!(Fidelity::l2().segments);
    }

    #[cfg(feature = "serde")]
    #[test]
    fn trace_id_renders_as_text() {
        let id = TraceId::new("01924f4e-0000-7000-8000-000000000000");
        assert_eq!(id.as_str(), "01924f4e-0000-7000-8000-000000000000");
        assert_eq!(id.to_string(), id.as_str());
        let json = serde_json::to_string(&id).expect("serialize");
        assert_eq!(json, "\"01924f4e-0000-7000-8000-000000000000\"");
    }

    #[test]
    fn generated_ids_are_uuidv7_shaped_and_unique() {
        let first = TraceId::generate();
        let second = TraceId::generate();
        assert_ne!(first, second);
        let text = first.as_str();
        assert_eq!(text.len(), 36);
        let parts: Vec<&str> = text.split('-').collect();
        assert_eq!(
            parts.iter().map(|part| part.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12]
        );
        assert_eq!(&parts[2][..1], "7", "version nibble");
        assert!(matches!(&parts[3][..1], "8" | "9" | "a" | "b"), "variant");
    }

    #[test]
    fn uuidv7_sorts_chronologically_across_u32_wrap_boundary() {
        // Across the 32-bit millisecond wrap (2^32 - 1 -> 2^32) and a modern epoch wrap.
        let before_u32_wrap = TraceId::from_uuidv7_parts(u64::from(u32::MAX), u64::MAX, u64::MAX);
        let after_u32_wrap = TraceId::from_uuidv7_parts(u64::from(u32::MAX) + 1, 0, 0);
        assert!(
            before_u32_wrap.as_str() < after_u32_wrap.as_str(),
            "later timestamp must sort after earlier across u32 wrap: {} vs {}",
            before_u32_wrap,
            after_u32_wrap
        );

        let before_epoch_wrap = TraceId::from_uuidv7_parts(0x018f_ffff_ffff, u64::MAX, u64::MAX);
        let after_epoch_wrap = TraceId::from_uuidv7_parts(0x0190_0000_0000, 0, 0);
        assert!(
            before_epoch_wrap.as_str() < after_epoch_wrap.as_str(),
            "{} vs {}",
            before_epoch_wrap,
            after_epoch_wrap
        );

        // RFC 9562 Appendix A.6 reference vector.
        let rfc_vector = TraceId::from_uuidv7_parts(
            0x017F_22E2_79B0,
            0x0CC3u64 << 52,
            (0x18C4u64 << 48) | 0xDC0C_0C07_398F,
        );
        assert_eq!(rfc_vector.as_str(), "017f22e2-79b0-7cc3-98c4-dc0c0c07398f");
    }
}
