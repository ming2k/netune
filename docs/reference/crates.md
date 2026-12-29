# Crates Reference

This document provides a factual overview of all crates comprising the `netune` workspace.

---

## Workspace Crates Overview

| Crate | Directory | Current Version | Primary Responsibility |
| :--- | :--- | :--- | :--- |
| `netune-trace` | `crates/netune-trace` | `0.3.0` | Zero-allocation trace ring buffer, pure timing derivations, JA3/JA4 TLS ClientHello parser |
| `netune-http1` | `crates/netune-http1` | `0.3.0` | HTTP/1.1 line protocol parser and serializer, differential-tested against `hyper` |
| `netune-http2` | `crates/netune-http2` | `0.3.0` | HTTP/2 wire protocol (RFC 9113) in both roles, HPACK header compression (RFC 7541), and Akamai fingerprint impersonation |
| `netune-ws` | `crates/netune-ws` | `0.3.0` | Pure RFC 6455 WebSocket codec: frame encoder/decoder, role-enforced masking, fragmented-message reassembly, SHA-1 handshake keys |
| `netune-io` | `crates/netune-io` | `0.3.0` | Byte-path transport adapters shared by both orchestrators: the `TimedIo` syscall tap and the `FaultIo` chaos twin. No socket, no policy |
| `netune-diagnostics` | `crates/netune-diagnostics` | `0.3.0` | Native diagnostic sinks and review bundles: stderr/JSONL output, redaction, manifest + trace + diagnosis artifacts. No socket, no orchestrator |
| `netune-egress` | `crates/netune-egress` | `0.3.0` | Pure egress-address policy: `is_public_ip` and `EgressConfinement`, the single source of truth every outbound transport (TCP, UDP, QUIC) confines with. No I/O, no socket |
| `netune-tls` | `crates/netune-tls` | `0.3.0` | Owned egress fingerprint TLS engine (ADR-0045): byte-exact ClientHello wire model and forge, TLS 1.2/1.3 handshake and record layer, async driver, `webpki` chain validation. Plain egress TLS uses rustls by default; this engine is opt-in by profile or `netune-tls` (ADR-0054). Primitives from `aws-lc`; rustls is a dev-only oracle inside the crate. No socket |
| `netune` | `crates/netune` | `0.3.0` | **Egress** orchestrator: DNS, TCP, TLS (rustls production default; owned fingerprint engine opt-in), **UDP datagrams**, pool, proxy (incl. SOCKS5 UDP associate), egress confinement, and client request orchestration |
| `netune-server` | `crates/netune-server` | `0.3.0` | **Ingress** orchestrator: TCP accept loop, admission control, slow-peer bounds, per-connection ingress tracing, graceful drain, HTTP/1.1 + HTTP/2 + optional HTTP/3 over one handler |
| `netune-quic` | `crates/netune-quic` | `0.3.0` | First-class QUIC transport (RFC 9000, RFC 9221) with `QuicProfile` handshake shaping, per-connection `QuicUdpSocketFactory`/`CongestionControllerFactory` consumer seams, keep-alive/idle policy and verified peer-certificate access, and unified `aws-lc-rs` crypto (`[INV-QUIC-01..04]`, `[INV-QUIC-18..22]`) |
| `netune-http3` | `crates/netune-http3` | `0.3.0` | Owned HTTP/3 client and server transport (RFC 9114), owned dynamic QPACK (RFC 9204), and typed SETTINGS profiles |
| `netune-webtransport` | `crates/netune-webtransport` | `0.3.0` | Owned WebTransport over HTTP/3 draft-17: sessions, bidi/uni streams, datagrams, control/flow capsules, reliable reset, GOAWAY teardown and Adversarial request admission (browser interop still outstanding) |
| `netune-probe` | `crates/netune-probe` | `0.3.0` | Pure L2 Ethernet/IPv4/TCP frame builder and opt-in wire injector |
| `test-support` | `crates/test-support` | `0.3.0` | Test-only shared fixtures: scripted I/O, loopback pairs, HTTP/1.1 wire constants, self-signed TLS identities and deterministic byte-stream fuzzing. Never published, never a production dependency |

---

## Crate Details

### `netune-trace`
- **Dependencies**: `serde`, `serde_json` (dev). No runtime networking or clock dependencies.
- **Key Types**:
  - `RequestTrace`: Envelope storing the authority, connection identity, fidelity, and event logs; consumer-domain meaning (tenant, job, retry ordinal) stays outside the trace, keyed by `TraceMeta::id`.
  - `EventLog`: Ring buffer supporting delta-encoded microsecond timestamps with loss tracking.
  - `TraceCollector`: the only public cold-path handle; control/protocol marks go here, never byte events.
  - `Tap` / `NoTap` / `Counters` / `Ring`: the typed byte-path observation strategy owned by `TimedIo`/`RingIo`; `TapLog` is the only artifact that can be merged into a collector ([ADR-0017](../adr/0017-tiered-observation-and-connection-identity.md), [ADR-0018](../adr/0018-one-trace-collector-per-attempt.md)).
  - `DerivedTimings`: Pure derived metrics (`dns_us`, `tcp_us`, `tls_us`, `ttfb_us`, `payload_span_us`, `e2e_us`).
  - `TraceSink`: optional per-event stream, for a consumer that needs more than the bounded ring window (a long-lived relay); the ring stays the record of truth for the attempt ([ADR-0010](../adr/0010-quic-ownership-and-trace-sink.md)).
  - `DiagnosticCode` / `DiagnosticTable` / `Diagnosis`: stable failure codes, bounded side-table detail, and the pure `diagnose()` review derivation ([ADR-0041](../adr/0041-diagnostic-spine-side-table.md)).
  - `TraceDiff` / `diff`: pure comparison of two snapshots for regression review; `netune-diagnose diff` is the offline command.
  - `ja4::ja4`: Computes JA4 TLS fingerprint from raw ClientHello bytes.

### `netune-http1`
- **Dependencies**: `bytes`, `http`, `tokio` (io-util). `hyper` is strictly a `dev-dependency`, used as a differential oracle **in both directions**.
- **Key Types**:
  - `RequestHead` / `ResponseHead`: the heads a role **builds** — method/target plus raw wire headers, and status plus a caller-chosen `ReasonPhrase` and declared body framing.
  - `IncomingRequest` / `IncomingResponse`: the heads a role **receives** — including the version the peer actually spoke and the request target preserved as raw bytes.
  - `Http1Reader`: response-direction reader (client role), including concurrent transport halves and interim-head handling. `Http1ServerReader`: request-direction reader (server role). Both sit on one private `Stream<R>`, so chunked decoding exists once ([INV-SERVER-04](../adr/0011-server-side-ingress-transport.md)).
  - `Limits`: `Content-Length`/chunked bounds with tighten-by-default `for_ingress()` values for a listener.
  - `write_request`: request serialization (client role). A request is always self-delimiting, and a target a server would reject is refused before a byte is written.
  - `ResponseWriter`: response serialization (server role) as a state machine — `start` takes the request *method* so it can lock out a body under `HEAD`/`1xx`/`204`/`304`/`CONNECT`-2xx, `write` refuses a body past the declared length, `finish` refuses a short one ([INV-SERVER-12](../adr/0013-response-writer-state-machine.md)).
  - `write_interim`: `1xx` heads (`100 Continue`, `103 Early Hints`) that precede a final response.
  - `TargetForm` / `classify_target` / `validate_host_field`: the RFC 9112 §3.2 target grammar and the `Host` grammar it is compared against ([INV-SERVER-14](../adr/0014-request-validation-before-dispatch.md)).

### `netune-io`
- **Dependencies**: `netune-trace`, `tokio` (io-util, rt, time). No socket, no policy, no clock of its own.
- **Key Types**:
  - `TimedIo`: `AsyncRead`/`AsyncWrite` wrapper owning a typed `Tap` (`NoTap`/`Counters`/`Ring`); the tap's artifact is merged into a `TraceCollector` on the cold path.
  - `FaultIo` / `FaultScript` / `Fault`: scripted delays, splits, truncations and resets, recorded nowhere by design.
- **Why a crate**: both orchestrators need the identical tap, and neither may depend on the other ([ADR-0011](../adr/0011-server-side-ingress-transport.md)). `netune` re-exports both, so its surface is unchanged.

### `netune-tls`
- **Dependencies**: `aws-lc-rs` / `aws-lc-sys` (all cryptographic primitives), `rustls-webpki` + `webpki-root-certs` (chain validation), `rustls-pki-types`, `flate2` + `brotli` (RFC 8879 certificate compression), `tokio` (the driver), `thiserror`. Zero workspace production dependencies; `rustls` is strictly a `dev-dependency` differential oracle. No socket, no DNS, no confinement ([INV-TLS-08](../adr/0045-owned-egress-tls-engine.md)).
- **Key Types** (Preview, ADR-0045):
  - `wire`: TLS record framing and handshake message headers, u24 lengths, the primitive value spaces (cipher suites, groups, signature algorithms) as raw wire numbers.
  - `hello`: the typed ClientHello model — extension order is first-class data — and byte-exact profiles; serialization is a pure function of profile plus seed (`[INV-TLS-07]`).
  - `key_schedule`: the RFC 8446 §7.1 schedule (`Secret::extract`/`derive_secret`/`traffic_keys`/`finished_key`, `transcript_hash`); every intermediate value is pinned against RFC 8448 §3 (`[INV-TLS-05]`).
  - `record`: record framing (`RecordHeader`, `unprotected_record`), TLS 1.3 AEAD protection (sequence-derived nonces, zero-padded inner plaintext; RFC 8448 §3 goldens) and TLS 1.2 record protection (AES-GCM salt+explicit-nonce, RFC 7905 ChaCha20 nonce, CBC+HMAC-SHA1 with derived per-record IVs through the `aws-lc-sys` EVP interface; openssl goldens).
  - `key_exchange`: all seven offered groups; hybrid combiners implement RFC 10024's layouts (X25519MLKEM768 is PQ-first, the SecP hybrids classical-first); ECDH and ML-KEM are `aws-lc` primitives.
  - `tls12`: the TLS 1.2 schedule — PRF (SHA-256/SHA-384 through the `aws-lc` facade, the MD5+SHA-1 dual PRF through `aws-lc-sys`), master secret, key block, Finished hashes — and the suite table covering exactly the ten TLS 1.2 suites the hello offers ([`INV-TLS-06`]).
  - `handshake`: the sans-IO TLS 1.3 and TLS 1.2 client state machines — HelloRetryRequest, certificate parsing with a mandatory `ServerCertVerifier` trust seam, signature verification over the transcript (CertificateVerify in 1.3, ServerKeyExchange in 1.2), Finished verification, app-data key handoff; the TLS 1.2 path demands the extended master secret and refuses a server that drops secure renegotiation. Differential-tested offline (RFC 8448 §3, openssl-derived CBC goldens) and live (`rustls` peers in both versions).
  - `cert`: minimal DER walking to the SubjectPublicKeyInfo; structure only, never trust.
- **Migration gates**: wire model + golden corpus (landed), record layer + crypto wiring (both halves landed), TLS 1.3 + TLS 1.2 handshakes (landed), engine seam in `netune` (landed: per-target profile/engine selection and the async driver), production default (landed: plain TLS uses rustls; owned engine is opt-in and remains Preview until the audit; [INV-TLS-04](../adr/0045-owned-egress-tls-engine.md), [INV-TLS-12](../adr/0054-audited-tls-default-and-owned-fingerprint-opt-in.md)).
- **Why a crate**: the egress TLS handshake is the last transport whose bytes netune could not shape; a rustls profile cannot reproduce another stack's hello (fixed extension order, extension set, CBC suites, hybrid groups). The same decision ADR-0027/ADR-0028 made for H3 and QUIC, one layer down.

### `netune-diagnostics`
- **Dependencies**: `netune-trace`, `serde`, `serde_json`. No socket, no policy, no orchestrator.
- **Key Types**:
  - `StderrSink` / `JsonLinesSink` / `FanoutSink`: native `TraceSink` implementations. They receive the `TraceMeta` envelope with every event; they are not a logging facade.
  - `RedactionPolicy`: production-safe by default (public fields and text only); `internal()` keeps internal context for local review. `Secret` fields and text are always removed.
  - `TraceBundle`: writes `manifest.json`, `trace.json`, `diagnosis.json`, `diagnosis.txt`, and optional notes into a review directory with restrictive Unix permissions.
  - `netune-diagnose`: offline `inspect <bundle>` and `diff <left> <right>` commands. It reads the bundle only and never opens a socket.
- **Why a crate**: `netune-trace` deliberately owns no presentation or file I/O. Both orchestrators need the same bundle format, and neither may depend on the other, so the presentation leaf sits directly above the trace model (ADR-0041, ADR-0042).

### `netune-egress`
- **Dependencies**: none. Pure `std::net::IpAddr` arithmetic; no I/O, no clock, no runtime.
- **Key Types**:
  - `is_public_ip`: true only for globally-routable addresses — rejects loopback, RFC 1918 private, link-local, cloud metadata (`169.254.169.254`), carrier-grade NAT (`100.64/10`), documentation/benchmark, reserved, and IPv4-mapped IPv6 forms.
  - `EgressConfinement`: `Unrestricted` (default) or `StrictPublic`, with `check(ip)` as the one call site every transport uses.
- **Why a crate**: `netune`'s TCP connector, `netune`'s datagram sessions, and `netune-quic`'s QUIC connector must refuse the same address classes. `netune-quic` may not depend on the egress orchestrator ([ARCH-003]/[ADR-0003](../adr/0003-workspace-decomposition-privilege-boundaries.md)), so the predicate lives here — one definition, no copies to drift ([INV-EGRESS-01](../adr/0002-egress-confinement-policy.md), [INV-QUIC-02](../adr/0016-quic-and-http3-transport.md)).

### `test-support`
- **Dependencies**: `tokio`, `rustls`, `rcgen` only. No workspace crate, no socket policy, no product API.
- **Key Types**:
  - `ScriptedIo`: `AsyncRead`/`AsyncWrite` in memory; `chunked` and `from_slices` make a decoder see exact byte boundaries and `written()` exposes what a writer emitted.
  - `net::loopback_pair` / `net::closed_address`: deterministic loopback fixtures.
  - `tls::identity` / `tls::verified_client_config` / `tls::dangerous_client_config`: a real self-signed certificate plus matching `rustls` configurations; `AcceptAnyCert` is the test-only verifier for QUIC/H3 suites.
  - HTTP/1.1 wire constants (`CONTENT_LENGTH_RESPONSE`, `CHUNKED_RESPONSE`, `UNTIL_CLOSE_RESPONSE`).
- **Why a crate**: the codecs, both orchestrators and the root external harness need the same fixtures, and duplicating them lets the copies drift. It is a `dev-dependency` only: `publish = false`, and `ARCH-001` rejects any `[dependencies]` entry that names it.

### `netune-http2`
- **Dependencies**: `bytes`, `http`, `tokio` (io-util, sync, time). No third-party HTTP/2 or HPACK implementation.
- **Key Types**:
  - `H2Connection` / `Role`: the direction-agnostic connection machine — frame reading bounded by the *local* advertised maximum, SETTINGS exchange and acknowledgement, PING echo, GOAWAY bookkeeping, HPACK table, `CONTINUATION` contiguity, and both flow-control windows. `Role` is a field, not a second module ([INV-SERVER-08](../adr/0012-http2-ingress.md)).
  - `client::H2ClientConnection` / `H2ClientSession`: the client role — preface, odd stream ids, fingerprinted SETTINGS and pseudo-header order, plus a background multiplexed connection driver answering idle `PING`/`SETTINGS`/`GOAWAY` and isolating stream cancellations (`RST_STREAM(CANCEL)`); connection and request halves remain separated ([ADR-0020](../adr/0020-split-multiplexed-profiles.md), [ADR-0053](../adr/0053-unified-multiplexed-protocols-and-pool-governance.md)).
  - `server::ServerSession` / `H2Handler` / `H2Request` / `SessionObserver`: the server role — stream table, `REFUSED_STREAM` shedding, credit replenished on handler consumption, one writer that polls bounded channels and handler tasks, and a lifetime admission quota in `ServerSessionConfig::max_requests` ([INV-SERVER-11](../adr/0012-http2-ingress.md)).
  - `H2ResponseBody::CheckedStream` requires an explicit `None` for success. Producer loss resets the stream. `StreamEvent::ResponseEnd { payload }` reports actual written bytes, saturating at `u32::MAX`.
  - `HpackEncoder` / `HpackDecoder`: RFC 7541 static and dynamic tables plus the 257-symbol Huffman coder.
  - `H2ConnectionProfile`: initial SETTINGS order/values, connection window, HPACK table size and priority-frame policy; this half keys the pool.
  - `H2RequestProfile`: pseudo-header order; applied per `HEADERS` block and not part of connection identity. `H2RequestRegistry` resolves custom request profiles independently.
  - `H2Fingerprint`: a preset pairing of the two halves; use `.connection` or `.request` when the lifetime matters.
- **Distribution**: consumed from this repository by git tag; the version is inherited from the workspace.

### `netune-ws`
- **Dependencies**: `bytes`, `base64`, `http`. No I/O runtime; purely synchronous wire math.
- **Key Types**:
  - `Frame` / `Opcode` / `CloseCode`: RFC 6455 §5.2 wire vocabulary.
  - `FrameDecoder` / `FrameEncoder`: Stateless codec pair; the decoder enforces role-correct masking ([ADR-0007](../adr/0007-owned-client-websocket-codec.md)).
  - `MessageAssembler`: Fragmented-message reassembly with interleaved control frames and bounded message size.
  - `compute_accept_key` / `verify_handshake`: Self-contained SHA-1 handshake digest (RFC 6455 §1.3).
- **Role Boundary**: The codec understands both endpoint roles for testability, but WebSocket server transport code exists nowhere in the workspace ([INV-WS-01]).

### `netune`
- **Key Types**:
  - `Client` / `RoundTrip` / `Wire` / `mock::Mock`: `Client` is protocol-neutral over `Arc<dyn RoundTrip>`, driving request planning, redirects, response decompression, exchange timeouts, and traces uniformly across `Wire` (HTTP/1.1, HTTP/2, HTTP/3) and `Mock` ([ADR-0050](../adr/0050-request-level-exchange-seam-and-mock-transport.md), [ADR-0053](../adr/0053-unified-multiplexed-protocols-and-pool-governance.md)). `ClientConfig::h2_handshake_timeout` bounds a newly dialed HTTP/2 preface + SETTINGS exchange (10 s by default); `request_timeout` (300 s), `response_head_timeout` (30 s) and `body_idle_timeout` (60 s) bound the whole attempt and its post-dispatch stalls by default (`[INV-TRANSPORT-08]`).
  - `Target` / `HttpProtocol` / `RequestBody`: `Target::with_protocol` selects `Auto`, `Http1`, `Http2`, or `Http3` explicitly; `RequestBody::Stream` (`RequestBodySource`) streams uploads incrementally across HTTP/1.1 (`netune_http1::RequestWriter`), HTTP/2, and HTTP/3 without buffering. HTTP/1.1 reads the response concurrently with the upload; an early response cancels the upload and the half-written connection is not pooled.
  - `Client::connect_ws` / `WsStream`: RFC 6455 client upgrade over the owned transport, with automatic pong and close-handshake completion ([ADR-0007](../adr/0007-owned-client-websocket-codec.md)); `WsHandshake::with_handshake_timeout` bounds the upgrade response (10 s by default).
  - `WsSession` / `WsSessionConfig`: Client-driven heartbeat liveness (ping interval + pong deadline) for long-lived WebSocket sessions; automatic reconnection is deliberately excluded as harness policy.
  - `Pool` / `PoolKey` / `PoolConfig`: Connection reuse and multiplexed H2/H3 session sharing keyed on `(authority, ConnectionIdentity)`, with per-key and global idle caps (`max_idle_per_authority`, `max_idle_total`), per-authority and global in-flight concurrency limits (`max_in_flight_per_authority`, `max_in_flight_total`), cold-dial singleflight coalescing, synchronous `Pool::reap()`, and a lazy weak-reference background reaper (`[INV-TRANSPORT-09..10]`).
  - `ConnectionPlan` / `PlannedTransport` / `ProfileId`: every TLS/H1/H2/QUIC/H3 name resolves through `Client::plan` before a socket is opened; unknown profiles fail loudly ([ADR-0019](../adr/0019-connection-plan-and-wire-profile-registry.md)).
  - `Wire::with_quic`: supplies a custom `netune_quic::QuicConnector` for `HttpProtocol::Http3` targets while inheriting `Connector` egress confinement.
  - `H1WireProfile` / `H1Registry`: declarative HTTP/1 header order and casing, applied per request (not part of the pool key).
  - `H2Registry`: built-in and caller-supplied HTTP/2 fingerprints, resolved independently of the TLS-name match.
  - `TlsProfile` & `TlsRouterConnector`: plain TLS targets use rustls with the platform verifier; a selected `TlsProfile` (or explicit `netune-tls` engine) uses the owned fingerprint engine. The handshake has a 10 s default bound (`with_handshake_timeout`), separate from the DNS/TCP connect timeout.
  - `ProxyConnector`: HTTP `CONNECT` and SOCKS5 tunnel exchange; `with_handshake_timeout` bounds the whole exchange (10 s by default). The proxy hop is plaintext, and `https://` proxy URLs are refused rather than downgraded.
  - Establishment bounds (`[INV-TRANSPORT-05]`): DNS/TCP, proxy tunnel, TLS, HTTP/2 preface + SETTINGS, WebSocket upgrade and SOCKS5 UDP associate each complete under a configurable bound; expiry is a retryable `connect` failure naming the phase ([ADR-0040](../adr/0040-egress-handshakes-share-a-bound.md)).
  - `FaultIo` & `FaultConnector`: In-process fault injection for raw streams and `Wire` connectors.
  - `DnsResolver` & `StaticResolver`: Asynchronous, mockable DNS resolution.
  - `SocketConfig`: L3/L4 transport tuning — TTL, buffer sizing, MSS, `SO_MARK`,
    `SO_BINDTODEVICE`, a bound source address, TCP keepalive, `IP_TOS`/`IPV6_TCLASS`,
    and `TCP_FASTOPEN_CONNECT`. Every pre-connect option forces the manual-socket path
    (`needs_manual_socket`), so none of them can be silently skipped
    ([ADR-0010](../adr/0010-quic-ownership-and-trace-sink.md), `INV-SOCKET-01`).
    Applies to both TCP and datagram sockets.
  - `SegmentingIo`: Early flight wire segmentation for SNI middlebox evasion.
  - `DatagramConnector` / `DatagramTransport`: Per-peer datagram sessions whose
    peer is fixed at open time, so egress confinement precedes the socket
    ([ADR-0008](../adr/0008-datagram-transport-and-socks5-udp-association.md)).
  - `UdpConnector`: The datagram twin of `TcpConnector` — same resolver,
    confinement and `SocketConfig`, with `SO_MARK` before `connect`.
  - `Socks5DatagramConnector`: SOCKS5 UDP associate; destinations are literal IP
    addresses, foreign-source datagrams are dropped, fragments are refused.
    `with_handshake_timeout` bounds the greeting + associate exchange (10 s by
    default).
  - **Not implemented, by decision**: REALITY client authentication. It needs a
    caller-chosen `legacy_session_id` and a CA-bypassing verifier, neither of
    which `rustls` 0.23 exposes; see
    [ADR-0009](../adr/0009-reality-client-authentication-not-a-netune-capability.md).

### `netune-server`
- **Dependencies** include `netune-http1`, `netune-trace`, `netune-io`, `bytes`, `http` and `tokio`. The default `http2` feature adds `netune-http2`. The `tls` feature adds `rustls` and `tokio-rustls`. Enabling `http3` also enables `tls` and adds `netune-http3` and `netune-quic`. The HTTP/3 guide uses `netune` as a dev-dependency only ([INV-SERVER-01](../adr/0011-server-side-ingress-transport.md)).
- **Key Types**:
  - `Server`: a bound listener. `Server::bind` validates configuration *before* taking a port; `serve` accepts until shutdown, then drains in-flight exchanges up to `drain_timeout`.
  - `IncomingRequest::declared_length()` checks every Content-Length value. `RequestBody` checks the total delivered bytes and uses a single deadline from request head completion.
  - `ServerConfig`: codec limits, `max_active_exchanges`, `max_buffered_body_bytes`, `max_pending_h3_heads`, `max_connections` (shedding, never an unbounded queue), `max_requests_per_connection` (keep-alive is not forever), separate `head_timeout`/`body_timeout`/`handler_timeout`/`write_timeout`, `require_host`, `expect_continue`, `protocols`, `http2` bounds, and an optional `trace_sink` ([ADR-0010](../adr/0010-quic-ownership-and-trace-sink.md)).
  - `Protocols`: which of HTTP/1.1 and HTTP/2 the TCP listener offers, and `Protocols::alpn()` — the list a TLS terminator in front should offer, in preference order.
  - `H3Server`: a separate QUIC listener behind the `http3` feature, with the same handler, admission, timeout, body-ceiling and drain configuration; it forces ALPN `h3`, records `ServedProtocol::Http3` at L0, continues after a failed peer handshake, publishes failures through `subscribe_handshake_errors()`, and accepts a custom `QuicUdpSocket` stack plus `ServerOptions` through `bind_with_socket` / `bind_with_socket_and_options` ([ADR-0025](../adr/0025-h3-ingress-peer-transport.md), [ADR-0034](../adr/0034-quic-consumer-seams.md), [ADR-0035](../adr/0035-quic-ingress-handshake-observability.md)).
  - `H2Ingress`: the HTTP/2 bounds that are also the SETTINGS the peer is told (`max_concurrent_streams`, `initial_window_size`, `connection_window_size`, `max_frame_size`, `header_table_size`, `max_header_list_size`).
  - `Handler` / `HandlerFuture` / `Response` / `ResponseBody` / `BodyStream`: the [shared application boundary](../adr/0058-ingress-dispatch.md) for all three HTTP versions. No routing, no extractors, no middleware.
  - `ExchangeRecord` / `ExchangeCounters` / `ExchangeOutcome` describe recent requests and lifetime transport outcomes on `IngressTrace`.
  - `TraceObserver` / `IngressTrace` / `ServedProtocol`: each finished connection's bounded trace, tagged with `TraceMeta`, `DiagnosticTable`, the protocol that served it and each event's stream identity. `SinkObserver` bridges to an existing `netune_trace::TraceSink`; `CollectingObserver` keeps everything.
  - `ListenerObserver` / `ListenerEvent` / `CollectingListenerObserver`: listener-scoped bind, accept-failure, shed, protocol-selection, drain-expiry and H3-handshake events, with a bounded collecting observer for tests.
  - `RequestBody`: a borrow of the connection's decoder, so a handler can read exactly its body and never the next request's bytes, with `read_to_end_within` for an application-level ceiling.
- **Not a framework**: it is a transport. Routing, deserialization and authorization belong above it.
- **Features**: `http2` (default), `tls` (off by default), and `http3` (off by default; implies `tls`).
  Each compiles out its codec entirely when off; asking for a protocol the build cannot serve fails at
  bind time, and HTTP/3 is a separate `H3Server` rather than a `Protocols` mode.
- **TLS**: `TlsTermination` (`single` / `per_name`) terminates TLS inside the connection pipeline,
  selects the configuration from the SNI name, lets ALPN decide the protocol, and records the handshake as
  `IngressTlsEnd` or a `DiagnosticRecord` with `NET-E-SERVER-TLS-HANDSHAKE` ([ADR-0015](../adr/0015-self-terminated-tls.md), [ADR-0041](../adr/0041-diagnostic-spine-side-table.md)).
- **Not implemented, by decision**: WebSocket upgrade serving is a separate, later decision ([ADR-0011](../adr/0011-server-side-ingress-transport.md)); client certificates and resumption tuning belong to the deployment's `rustls::ServerConfig`.

### `netune-quic`
- **Dependencies**: `aws-lc-rs`, `netune-egress`, `netune-trace`, `bytes`, `rustls`, `rustls-platform-verifier`, `socket2`, `thiserror`, `tokio`. Compiles strictly against `aws-lc-rs` (`[INV-QUIC-01]`). Dev-only oracles: `quinn`.
- **Owned QUIC engine (ADR-0028)**: `wire` owns the packet/frame/transport-parameter codec, `crypto` owns rustls packet protection and TLS key changes, and `core`, `endpoint`, `session`, and `congestion` own handshake, stream, ACK, flow-control, UDP routing and async handles directly at the crate root. `quinn` is dev-only.
- **Key Types**:
  - `QuicConnector`: Coordinates egress confinement (`with_confinement` / `strict_public`), manual socket pre-configuration, and QUIC client endpoint creation. Confinement is checked on the resolved address **before** the UDP socket is created ([INV-QUIC-02](../adr/0016-quic-and-http3-transport.md)).
  - `Endpoint::accept` / `AcceptError`: ingress accepts return either a connection, a non-fatal `Handshake(QuicError)` value, or `EndpointClosed`; a failed peer never looks like a connection or a shutdown ([ADR-0035](../adr/0035-quic-ingress-handshake-observability.md)).
  - `QuicConnection`: Established or handshaking QUIC session with bidirectional/unidirectional stream allocation, `connect_early`, `early_data_available`, `early_data_accepted`, `wait_established` (returns the handshake error instead of waiting forever), `peer_certificates`, and a `close` wrapper that records the close reason in the attempt trace.
  - `SessionCache`: authenticated peer transport parameters used for 0-RTT stream limits.
  - `QuicProfile` / `QuicTransportParameters`: Explicit declarative control over QUIC transport parameters, ALPN and congestion policy (NewReno/Cubic/BBR). Retry/address validation, keyed stateless reset, 1-RTT key update, QUIC v2 and Version Negotiation are owned (ADR-0029). Migration uses PATH_CHALLENGE/PATH_RESPONSE. Session resumption and 0-RTT use a transport-parameter cache, stateful single-use tickets, early-frame replay and early H3 requests (ADR-0031).
  - `QuicProfileRegistry` resolves built-in and caller-supplied profiles. `resolve_shared` gives connection plans an `Arc<QuicProfile>`. `QuicConnector::from_registry` fails loudly on unknown names ([ADR-0021](../adr/0021-named-quic-profiles.md)).
  - `QuicDatagramSession`: RFC 9221 unreliable datagram session with MTU bound checks (`[INV-QUIC-04]`).
  - `QuicSocketConfig`: L3/L4 socket options applied before the first packet ([INV-SOCKET-01]). A custom factory receives this snapshot and must apply it or reject it.
  - `Frame::ResetStreamAt` / `TransportParameters::reset_stream_at`: reliable
    partial stream reset, including the no-stream-yet receive path.
  - `QuicUdpSocket` / `QuicUdpSocketFactory` / `TokioUdpSocketFactory`: per-connection datagram stack. The factory is called after egress confinement and before the first Initial packet; `Endpoint::client_with_socket` / `server_with_socket` expose the same seam to callers that own endpoint construction ([ADR-0034](../adr/0034-quic-consumer-seams.md)).
  - `CongestionController` / `CongestionControllerFactory`: per-connection congestion policy. A custom controller reports a window; packet sizing, flow control and stream limits stay in the engine (`[INV-QUIC-20]`).
  - `QuicProfile.keep_alive` and the RFC 9000 idle timeout: a post-handshake PING keeps NAT bindings alive; the effective idle timeout is the minimum non-zero advertised value, floored at three PTOs, and an idle close is silent (`[INV-QUIC-21]`).
  - `ServerOptions` / `Endpoint::server_with_options`: server keep-alive and a per-connection congestion factory without putting policy callbacks into `QuicProfile`.
  - `Connection::path_mtu`: the DPLPMTUD-validated path MTU. It starts at 1200, grows only on an ACKed probe, and never exceeds the advertised local/peer ceiling ([ADR-0036](../adr/0036-dplpmtud-probe-state-machine.md), `[INV-QUIC-24]`). `QuicProfile.path_mtu_discovery = false` advertises the 1200-byte floor so a consumer that needs fixed-size datagrams keeps the validated value there.
  - `Connection::peer_certificates`: returns the rustls-verified chain for a consumer's pinning check; netune implements no pinning or CA bypass (`[INV-QUIC-22]`).

### `netune-http3`
- **Dependencies**: `netune-quic`, `netune-trace`, `bytes`, `http`, `thiserror`, `tokio`. Dev-only interop oracles: `h3`, `h3-quinn`, `quinn` (never linked into the shipping crate).
- **Owned H3 extensions (ADR-0030, ADR-0032)**: SETTINGS-gated RFC 9297 datagrams routed by Quarter Stream ID, RFC 9220 extended CONNECT through `ExtendedConnectProtocol`, and the RFC 9297 Capsule Protocol in HTTP message bodies.
- **Key Types**:
  - `H3Client` & `H3Session`: `H3Session` is the shareable, pooled multiplexed HTTP/3 session over a `QuicConnection`; `H3Client` wraps it for direct session use (`open_request` returns `H3RequestBody`; `send` composes it; `execute` buffers with a configured ceiling; [ADR-0024](../adr/0024-h3-streaming-request-bodies.md), [ADR-0053](../adr/0053-unified-multiplexed-protocols-and-pool-governance.md)).
  - `H3Client::connect` / `connect_with_config`: resolves a `QuicConnector` profile, retains the `QuicConnection` (and endpoint) for the H3 driver's lifetime, and exposes `quic_profile()` as the connection identity ([ADR-0022](../adr/0022-http3-connection-identity.md)).
  - `H3ClientConfig`: request/response-head/body-chunk deadlines and `max_body_bytes`.
  - `H3SettingsProfile` / `H3SettingsRegistry`: typed, validated SETTINGS (QPACK capacity/blocked streams, max field section, grease). `H3SettingsProfile::dynamic()` opts into dynamic QPACK; the default is stateless ([ADR-0027](../adr/0027-owned-h3-qpack.md)).
  - `H3ServerConnection` / `H3ServerRequest` / `H3ServerStream`: the server-side adapter over the owned H3 state machine, kept in this leaf so `netune-server` does not import a third-party H3 runtime.
  - `enable_stream_extension_with_validator`: generic H3 seam whose caller-supplied predicate rejects an invalid extension stream identifier with `H3_ID_ERROR` before delivery.
  - `H3TraceContext` / `H3ResponseStream::trace` / `H3Response.trace`: per-exchange `RequestTrace` with `Fidelity::l0()`, the resolved QUIC profile as `identity.h3_profile`, and the SETTINGS profile as `identity.h3_settings_profile`.
  - `H3RequestProfile` / `H3RequestRegistry`: named pseudo-header and regular-header order, applied by the owned QPACK encoder before field lines are emitted ([ADR-0027](../adr/0027-owned-h3-qpack.md)).
  - `H3RequestBody`: chunked upload, trailers, and transition to `H3ResponseStream`.
  - `Capsule` / `ExtendedConnectProtocol`: RFC 9297 type/length/value framing carried in HTTP message bodies, and the typed `:protocol` extension for RFC 9220 CONNECT.
  - Dynamic QPACK: request/response head and trailer blocks use the owned encoder/decoder, acknowledge decoded sections, and wait for missing insertions. The encoder references a dynamic entry only after acknowledgement; the decoder enforces the advertised capacity and blocked-stream budget.
  - Request/response lifecycle with deterministic timing derivation in `netune-trace` (`[INV-QUIC-03]`).

### `netune-webtransport`
- **Dependencies**: `netune-http3`, `netune-quic`, `bytes`, `http`, `thiserror`, `tokio` (sync). Dev-only tokio for tests. No third-party WebTransport runtime.
- **Draft pin**: `draft-ietf-webtrans-http3-17`; wire constants and API are draft-scoped, not RFC.
- **Key Types**:
  - `WebTransportClient` / `WebTransportServer`: H3-backed session acceptance.
  - `WebTransportSession`: session ID, bidi/uni stream open/accept, datagrams, WT control/close capsules, multi-session routing, WT stream/data flow-control enforcement, reliable partial reset and close/drain/peer-close teardown.
  - `WebTransportServer::shutdown`: sends an H3 GOAWAY; existing sessions may finish, while the peer refuses new WebTransport sessions.
  - `SessionId`: a validated client-initiated bidirectional stream ID.
  - `WebTransportSendStream::reset_reliable` / `WebTransportRecvStream`: reliable partial reset includes the WT stream header and delivers exactly the application prefix before surfacing the reset.
  - `WebTransportSettings`: draft-17 and draft-16 `SETTINGS_WT_ENABLED` codepoints, plus initial WT stream/data limits. The server ignores the client's enable setting (draft-17 Section 3.1).
  - `WebTransportVersion`: the negotiated draft (`Draft17` preferred, `Draft16` compatibility), exposed on `WebTransportClient`, `WebTransportServer` and `WebTransportSession`; invalid enable values fail closed.
  - `OriginPolicy` / `WebTransportOrigin`: same-origin default, `Any`, or normalized allowlist; `WebTransportServer::with_origin_policy` selects it. Invalid requests get 400, disallowed Origins 403.
  - `ControlCapsule`: `WT_CLOSE_SESSION`, `WT_DRAIN_SESSION`, `WT_MAX_STREAMS`, `WT_MAX_DATA`, `WT_STREAMS_BLOCKED`, `WT_DATA_BLOCKED`.
  - `Connection::peer_reset_stream_at`: whether the peer advertised the
    `reset_stream_at` transport parameter; WebTransport rejects a peer without
    it.
  - `error_code`: WebTransport application-error range mapping with reserved HTTP/3 codepoints skipped.
- **Adversarial controls**: request admission, Origin policy, client URI/status validation, invalid session-ID `H3_ID_ERROR`, and terminal close/drain/flow-control state are covered by `tests/e2e/webtransport_security.rs` (ADR-0039).
- **Architecture**: separate product leaf; H3/QUIC expose generic seams and never depend on this crate (ADR-0033). H3 exposes extra SETTINGS, peer SETTINGS, generic extension stream routing and an optional identifier validator; `0x54`/`0x41` are installed by this crate.
- **Interop**: `crates/netune-webtransport/tests/differential.rs` drives an independent raw-H3 wire peer in both directions ([ADR-0038](../adr/0038-webtransport-external-interoperability.md), [ADR-0049](../adr/0049-in-workspace-fuzzing-and-differential-webtransport-gate.md)). Browser interop is still blocked because Chrome 157/159 do not advertise `reset_stream_at` (Chrome 159 still advertises the draft-02 legacy setting).

### `netune-probe`
- **Privilege Separation**:
  - Default build: Pure frame parsing (`parse_ethernet_ipv4_tcp`) and construction (`build_ethernet_ipv4_tcp`).
  - `--features inject`: Compiles socket transmit path (`Capture::send_frame`), requiring Linux `CAP_NET_RAW`.
