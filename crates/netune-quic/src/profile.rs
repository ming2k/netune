// SPDX-License-Identifier: MIT

//! QUIC handshake and transport profile shaping (RFC 9000).
//!
//! Mirrors `TlsProfile` for QUIC: ensures the client's wire identity,
//! transport parameters, and initial flight behaviors are explicit data
//! rather than hard-coded library defaults.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use crate::error::QuicError;

/// Congestion-control algorithm carried by a QUIC profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CongestionAlgorithm {
    /// RFC 5681 / RFC 9002 NewReno congestion control.
    #[default]
    NewReno,
    /// RFC 9438 CUBIC congestion control.
    Cubic,
    /// BBRv1-style bandwidth and RTT congestion control.
    Bbr,
}

/// Transport parameters governing flow control, concurrency, and idle bounds (RFC 9000 §18.2).
#[derive(Debug, Clone)]
pub struct QuicTransportParameters {
    /// Maximum connection-level receive window (initial_max_data).
    pub initial_max_data: u64,
    /// Maximum stream-level receive window for locally-initiated bidirectional streams.
    pub initial_max_stream_data_bidi_local: u64,
    /// Maximum stream-level receive window for remotely-initiated bidirectional streams.
    pub initial_max_stream_data_bidi_remote: u64,
    /// Maximum stream-level receive window for unidirectional streams.
    pub initial_max_stream_data_uni: u64,
    /// Maximum concurrent bidirectional streams allowed to peer.
    pub initial_max_streams_bidi: u64,
    /// Maximum concurrent unidirectional streams allowed to peer.
    pub initial_max_streams_uni: u64,
    /// Maximum idle timeout before connection is dropped.
    pub max_idle_timeout: Option<Duration>,
    /// Maximum incoming UDP payload size advertised to peer.
    pub max_udp_payload_size: Option<u16>,
    /// Number of active connection IDs supported.
    pub active_connection_id_limit: u64,
    /// Whether RFC 9221 unreliable datagram support is enabled.
    pub enable_datagrams: bool,
    /// Whether reliable partial stream reset (`RESET_STREAM_AT`) is supported.
    pub reset_stream_at: bool,
}

impl Default for QuicTransportParameters {
    fn default() -> Self {
        Self {
            initial_max_data: 10_000_000,                   // 10 MB
            initial_max_stream_data_bidi_local: 5_000_000,  // 5 MB
            initial_max_stream_data_bidi_remote: 5_000_000, // 5 MB
            initial_max_stream_data_uni: 1_000_000,         // 1 MB
            initial_max_streams_bidi: 100,
            initial_max_streams_uni: 100,
            max_idle_timeout: Some(Duration::from_secs(30)),
            max_udp_payload_size: Some(1472),
            active_connection_id_limit: 4,
            enable_datagrams: true,
            reset_stream_at: true,
        }
    }
}

/// Named QUIC profiles. Built-ins and caller-supplied profiles share one
/// resolution path; an unknown name is a hard error, never a silent default.
#[derive(Debug, Clone)]
pub struct QuicProfileRegistry {
    profiles: HashMap<String, Arc<QuicProfile>>,
}

impl Default for QuicProfileRegistry {
    fn default() -> Self {
        let mut profiles = HashMap::new();
        for profile in [
            QuicProfile::default_profile(),
            QuicProfile::chrome_quic(),
            QuicProfile::cloud_optimized(),
        ] {
            profiles.insert(profile.name.to_string(), Arc::new(profile));
        }
        Self { profiles }
    }
}

impl QuicProfileRegistry {
    /// Insert or replace a named profile in this registry and return the updated registry.
    pub fn with_profile(mut self, profile: QuicProfile) -> Self {
        self.profiles
            .insert(profile.name.to_string(), Arc::new(profile));
        self
    }

    /// Resolve a profile by name, returning [`QuicError::Config`] if not registered.
    pub fn resolve(&self, name: &str) -> Result<&QuicProfile, QuicError> {
        self.lookup(name).map(Arc::as_ref)
    }

    /// Share the registered profile with a connection plan. Replacing a
    /// registration leaves previously resolved plans unchanged.
    pub fn resolve_shared(&self, name: &str) -> Result<Arc<QuicProfile>, QuicError> {
        self.lookup(name).map(Arc::clone)
    }

    fn lookup(&self, name: &str) -> Result<&Arc<QuicProfile>, QuicError> {
        self.profiles.get(name).ok_or_else(|| {
            QuicError::Config(format!(
                "unknown QUIC profile {name:?}; registered: {}",
                self.names().join(", ")
            ))
        })
    }

    /// Sorted list of all registered profile names.
    pub fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.profiles.keys().map(String::as_str).collect();
        names.sort_unstable();
        names
    }
}

/// Explicit wire identity and transport profile for QUIC.
#[derive(Debug, Clone)]
pub struct QuicProfile {
    /// Human-readable identifier for the profile.
    pub name: &'static str,
    /// Transport parameters applied to the QUIC state machine.
    pub transport_parameters: QuicTransportParameters,
    /// Congestion-control algorithm applied to recovery.
    pub congestion: CongestionAlgorithm,
    /// Whether a resumed session may use 0-RTT early data.
    pub enable_0rtt: bool,
    /// Whether to run DPLPMTUD probes on this connection.
    ///
    /// Disabling it advertises the 1200-byte QUIC minimum as this endpoint's
    /// `max_udp_payload_size`, so the validated path MTU stays at the floor and
    /// the peer is told not to send larger datagrams. Use this only when the
    /// consumer needs fixed-size packets (for example, a protocol whose wire
    /// profile depends on a 1200-byte datagram); RFC 8899 probing is the
    /// default because a fixed cap leaves throughput on larger paths.
    pub path_mtu_discovery: bool,
    /// Send a QUIC PING after this much receive inactivity.
    pub keep_alive: Option<Duration>,
    /// ALPN strings in wire preference order.
    pub alpn: Vec<Vec<u8>>,
}

impl Default for QuicProfile {
    fn default() -> Self {
        Self::default_profile()
    }
}

impl QuicProfile {
    /// Standard balanced QUIC profile.
    pub fn default_profile() -> Self {
        Self {
            name: "quic-default",
            transport_parameters: QuicTransportParameters::default(),
            congestion: CongestionAlgorithm::NewReno,
            enable_0rtt: false,
            path_mtu_discovery: true,
            keep_alive: None,
            alpn: vec![b"h3".to_vec()],
        }
    }

    /// Profile aligned with stable Google Chrome QUIC transport parameters.
    pub fn chrome_quic() -> Self {
        Self {
            name: "chrome-quic",
            transport_parameters: QuicTransportParameters {
                initial_max_data: 15_728_640,
                initial_max_stream_data_bidi_local: 6_291_456,
                initial_max_stream_data_bidi_remote: 6_291_456,
                initial_max_stream_data_uni: 6_291_456,
                initial_max_streams_bidi: 100,
                initial_max_streams_uni: 100,
                max_idle_timeout: Some(Duration::from_secs(30)),
                max_udp_payload_size: Some(1472),
                active_connection_id_limit: 4,
                enable_datagrams: true,
                reset_stream_at: true,
            },
            congestion: CongestionAlgorithm::Bbr,
            enable_0rtt: true,
            path_mtu_discovery: true,
            keep_alive: None,
            alpn: vec![b"h3".to_vec()],
        }
    }

    /// High-throughput profile with aggressive initial windows for tunneling.
    pub fn cloud_optimized() -> Self {
        Self {
            name: "cloud-optimized",
            transport_parameters: QuicTransportParameters {
                initial_max_data: 32_000_000,
                initial_max_stream_data_bidi_local: 16_000_000,
                initial_max_stream_data_bidi_remote: 16_000_000,
                initial_max_stream_data_uni: 8_000_000,
                initial_max_streams_bidi: 1024,
                initial_max_streams_uni: 1024,
                max_idle_timeout: Some(Duration::from_secs(60)),
                max_udp_payload_size: Some(1472),
                active_connection_id_limit: 8,
                enable_datagrams: true,
                reset_stream_at: true,
            },
            congestion: CongestionAlgorithm::Bbr,
            enable_0rtt: true,
            path_mtu_discovery: true,
            keep_alive: None,
            alpn: vec![b"h3".to_vec()],
        }
    }

    /// Resolves a named profile preset through the default registry.
    pub fn by_name(name: &str) -> Option<Self> {
        QuicProfileRegistry::default().resolve(name).ok().cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plans_share_a_profile_until_the_registration_changes() {
        let registry = QuicProfileRegistry::default();
        let first = registry.resolve_shared("chrome-quic").expect("built-in");
        let second = registry
            .resolve_shared("chrome-quic")
            .expect("same profile");
        assert!(Arc::ptr_eq(&first, &second));
        let mut updated = QuicProfile::chrome_quic();
        updated.keep_alive = Some(Duration::from_secs(7));
        let registry = registry.with_profile(updated);
        let replacement = registry.resolve("chrome-quic").expect("updated");
        assert_eq!(replacement.keep_alive, Some(Duration::from_secs(7)));
        assert_ne!(first.keep_alive, replacement.keep_alive);
    }

    #[test]
    fn named_profiles_resolve_through_one_registry() {
        let registry = QuicProfileRegistry::default();
        assert_eq!(
            registry.resolve("chrome-quic").expect("built-in").name,
            "chrome-quic"
        );
        assert_eq!(
            registry.resolve("quic-default").expect("built-in").name,
            "quic-default"
        );

        let custom = QuicProfile {
            name: "my-quic",
            ..QuicProfile::default_profile()
        };
        let registry = registry.with_profile(custom);
        assert_eq!(registry.resolve("my-quic").expect("custom").name, "my-quic");
    }

    #[test]
    fn an_unknown_quic_profile_is_a_loud_error() {
        let registry = QuicProfileRegistry::default();
        let error = registry.resolve("does-not-exist").expect_err("must fail");
        assert!(error.to_string().contains("unknown QUIC profile"));
    }
}
