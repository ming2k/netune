# Migrating to 0.3.0

`0.3.0` is a pre-production convergence release across the entire workspace. It
removes legacy and redundant API surfaces, enforces stricter protocol and
security boundaries across HTTP/1.1, HTTP/2, HTTP/3, QUIC, WebSocket, and TLS,
and aligns crate boundaries before production deployment.

Every workspace crate is lockstep-versioned at `0.3.0`.

---

## Summary of breaking changes from `0.2.x`

### 1. `netune-trace`: removed dead ClientHello forge module & validated serde deserialization

- Removed `netune_trace::forge` (`ClientHelloForge`, `RawExtension`); byte-exact
  ClientHello serialization lives exclusively in `netune-tls`.
- Added `Alpn::H3` (code `3`) and `Alpn::from_name` / `Alpn::as_str` support
  for HTTP/3 negotiation traces.
- Added `TraceCollector::peek_snapshot` and `TraceCollector::finish`,
  `DiagnosticTable::map_records`, `TapLog::sink_dropped`, and
  `TraceSummary::sink_dropped`.
- `EventLog`, `DiagnosticTable`, and `TraceSnapshot` now validate invariants
  during `serde::Deserialize` (rejecting mismatched capacities, non-monotonic
  timestamps, or invalid head/len fields instead of accepting corrupted state).

### 2. `netune-quic` (Preview): flattened `owned` module & typed confinement error

- Flattened `netune_quic::owned::*` directly into the `netune_quic` crate root
  and dropped the `*Owned` suffix on configuration types:
  - `netune_quic::owned::Endpoint` → `netune_quic::Endpoint`
  - `netune_quic::owned::Connection` → `netune_quic::Connection`
  - `netune_quic::owned::ClientConfigOwned` → `netune_quic::ClientConfig`
  - `netune_quic::owned::ServerConfigOwned` → `netune_quic::ServerConfig`
  - `netune_quic::owned::ServerOptions` → `netune_quic::ServerOptions`
  - `netune_quic::owned::AcceptError` → `netune_quic::AcceptError`
  - `netune_quic::owned::SessionCache` → `netune_quic::SessionCache`
- Added typed `QuicError::Confinement(ConfinementRefused)` (`NET-E-EGRESS-SECURITY`,
  `RetryVerdict::Terminal`) instead of collapsing egress confinement refusals
  into `QuicError::Connect(String)`.
- Extracted `VarIntError` as a dedicated error type for QUIC variable-length
  integer encoding/decoding (reused by `netune-http3`).
- Dropping an `Endpoint` listener handle now preserves active accepted
  `Connection` instances until they close, and `SendStream::finish()` /
  `Connection::send_datagram()` flush queued packets to the UDP socket before
  returning.

### 3. `netune-http2`: unified `H2RequestHead` & removed `HuffmanCode`

- Unified the 9-argument `H2ClientSession::open_request` /
  `open_request_stamped` signatures into a single
  `H2ClientSession::open_request(stream, head: H2RequestHead<S>, body, streaming)`
  method. Construct `H2RequestHead::new(method, authority, scheme, path, profile)`
  and chain `.with_headers(...)` / `.with_transport_stamped(...)`.
- Removed the unused public `HuffmanCode` helper type; HPACK Huffman encoding
  and decoding remain internal to `HpackEncoder` / `HpackDecoder`.
- Enforced strict RFC 9113 §8.5 `CONNECT` pseudo-header rules on both client
  and server roles (plain `CONNECT` omits `:scheme` and `:path` and requires
  `:authority`).

### 4. `netune-ws`: fallible `FrameEncoder::encode` & narrowed internal helpers

- `FrameEncoder::encode` now returns `Result<(), WsError>` and validates frame
  invariants (control frame payload ≤ 125 bytes, non-fragmented control frames,
  and valid RSV bits) before writing bytes.
- Marked `WsError` with `#[non_exhaustive]` and removed the dead
  `WsError::InvalidUtf8` variant (UTF-8 validation failures remain typed via
  `MessageError`).
- Narrowed low-level internal helpers (`DataOpcode`, `sha1`, `generate_nonce`)
  out of the public API surface.

### 5. `netune`: cleaner pool, opaque decompression decoder, and strict ALPN/WS gates

- **Connection pool**: collapsed the single-variant `IdleConnection` enum into
  `pub struct IdleConnection` and unified `Pool::put` (removing `Pool::put_http1`
  and `take_matching`). Added `Pool::evict_http2` and `Pool::evict_http3`, and
  flipped `acquire_in_flight` to acquire per-authority permits before global
  permits to prevent global-permit starvation under single-host saturation.
- **Decompression decoder**: `Decoder` is now an opaque struct with
  `Decoder::identity()` and `Decoder::is_identity()`, supporting case-insensitive
  `Content-Encoding` matching and multi-member gzip streams. Responses to `HEAD`,
  `1xx`, `204`, and `304` skip automatic decompression, and `Content-Length` is
  stripped alongside `Content-Encoding` when a body is transparently decoded.
- **HTTP/2 ALPN fail-closed**: when a target explicitly sets
  `HttpProtocol::Http1` (`Http2Mode::Off`) and TLS ALPN still negotiates `h2`,
  `netune` now fails closed with `NetError::Protocol` instead of writing
  HTTP/1.1 bytes onto an HTTP/2 wire.
- **WebSocket feature gating & cleanup**:
  - Removed the `#[cfg(not(feature = "ws"))]` no-op `()` stub methods on
    `Client`; `Client::connect_ws*` methods exist only when the `ws` feature is
    enabled.
  - Removed `WsStream::outstanding_ping_matches()` (replaced by explicit
    `WsSession` ping/pong correlation).
  - Post-upgrade WebSocket I/O errors now surface as `NetError::Io` rather than
    `NetError::Connect`.
- **SOCKS5 UDP & client builders**:
  - Domain destinations on `Socks5DatagramConnector` now fail with a typed
    configuration `NetError::Connect` rather than misusing
    `NetError::UnsupportedEncoding`.
  - Added `ClientBuilder::accept_encoding_gzip(bool)` and
    `ClientBuilder::proxy_handshake_timeout(Duration)`.
- **Stale-replay cap**: pre-head stale-socket replays are now bounded to at most
  two retries per attempt with dead-session eviction, and `TimedOut` is no
  longer classified as a stale-socket signature.

### 6. `netune-server`: stricter TLS/Host/H2/H3 validation and panic containment

- Narrowed `netune_server::body::AsyncIo` to `pub(crate)`.
- `ServerConfig::validate` now rejects TLS ALPN lists that advertise a protocol
  not enabled in `ServerConfig::protocols`.
- Duplicate or malformed `Host` headers are now rejected consistently across
  both HTTP/1.0 and HTTP/1.1 requests.
- HTTP/2 and HTTP/3 responses preserve valid `content-length` headers (including
  `HEAD` representation metadata) instead of stripping them unconditionally.
- Handler panics during response streaming or future drop are contained across
  HTTP/1.1, HTTP/2, and HTTP/3 and recorded with `NET-E-SERVER-HANDLER-PANIC`.
- Added `ServerConfig::with_keep_alive`, `with_trace_capacity`, and
  `with_max_pending_h3_heads`.

### 7. `netune-diagnostics`: removed redundant `JsonLinesSink::with_policy`

- Removed the duplicate constructor `JsonLinesSink::with_policy`; configure
  redaction through `JsonLinesSink::new(writer).with_redaction(policy)`.
