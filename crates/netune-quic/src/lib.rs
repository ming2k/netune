// SPDX-License-Identifier: MIT

//! First-class QUIC transport (RFC 9000, RFC 9221) for netune.
//!
//! Provides identity-shaped QUIC endpoints (`QuicProfile`), pre-connect socket
//! configuration (`[INV-SOCKET-01]`, `[INV-EGRESS-01]`), owned handshake and
//! stream state (ADR-0028), and deterministic trace boundaries.
//!
//! Enforces `[INV-QUIC-01]`: all components compile strictly against `aws-lc-rs`.

#![deny(missing_docs)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod congestion;
pub mod connector;
pub(crate) mod core;
pub mod crypto;
pub mod datagram;
pub mod endpoint;
pub mod error;
pub mod profile;
pub mod session;
pub mod socket;
pub mod wire;

pub use congestion::{CongestionController, CongestionControllerFactory};
pub use connector::{QuicConnection, QuicConnector, QuicResolver, SystemQuicResolver};
pub use datagram::QuicDatagramSession;
pub use endpoint::{
    AcceptError, ClientConfig, Connection, Endpoint, RecvStream, SendStream, ServerConfig,
    ServerOptions,
};
pub use error::QuicError;
pub use netune_egress::EgressConfinement;
pub use profile::{CongestionAlgorithm, QuicProfile, QuicProfileRegistry, QuicTransportParameters};
pub use session::SessionCache;
pub use socket::{QuicSocketConfig, QuicUdpSocket, QuicUdpSocketFactory, TokioUdpSocketFactory};
