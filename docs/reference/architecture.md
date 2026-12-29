# System Architecture Reference

This reference document defines system boundaries, layering models, and behavioral contracts across the `netune` network stack.

---

## Architectural Layering

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ High-Level Consumer Application / Agent Harness                         │
└──────────────────┬──────────────────────────────────┬───────────────────┘
                   │ Client::send / Target            │ Server::bind
                   ▼                                  ▼
┌───────────────────────────────────┐ ┌───────────────────────────────────┐
│ netune: Egress Orchestrator       │ │ netune-server: Ingress Orchestrator│
│  - Redirect & Credential Stripping│ │  - Accept Loop & Admission Control│
│  - Pool (authority, ConnIdentity) │ │  - Phase Timeouts & Ingress Traces│
│  - Keep-Alive Stale Replay Safety │ │  - Unified Handler (H1/H2/H3)     │
│  - WebSocket Client Upgrade       │ │  - ResponseWriter State Machine   │
│  - QUIC / H3 Client Facade        │ │  - Self-Terminated Ingress TLS    │
└─────────┬─────────┬───────────────┘ └───────┬───────────┬───────────────┘
          │         │                         │           │
          ▼         ▼                         ▼           ▼
┌───────────────────────┐ ┌───────────────────────┐ ┌─────────────────────┐
│ netune-io: Shared I/O │ │ netune-http1 / http2  │ │ netune-trace: Model │
│  - TimedIo Syscall Tap│ │  - Bidirectional Codec│ │  - Functional Timing│
│  - FaultIo Chaos Twin │ │  - Smuggling Limits   │ │  - Ring & Stream Log│
└───────────────────────┘ └───────────────────────┘ └─────────────────────┘
          │                         │                         │
          ▼                         ▼                         ▼
┌───────────────────────┐ ┌───────────────────────┐ ┌─────────────────────┐
│ netune-quic / http3   │ │ netune-ws / netune-tls│ │ netune-egress       │
│  - RFC 9000 / 9221    │ │  - RFC 6455 Masking   │ │  - is_public_ip     │
│  - RFC 9114 / 9204    │ │  - Owned ClientHello  │ │  - Confinement      │
│  - netune-webtransport│ │  - TLS 1.2/1.3 (opt)  │ │ netune-probe (L2)   │
└───────────────────────┘ └───────────────────────┘ └─────────────────────┘
```

`netune-diagnostics` is the optional presentation leaf above `netune-trace`: it owns native stderr/JSONL sinks, redaction, and review bundles, but no socket and no orchestrator. The trace model itself stays pure data and pure derivations.

---

## Architectural Decision Records Mapping

The architectural evolution is governed by the following decisions:

| ID | Title | Summary & Primary Invariant |
| :--- | :--- | :--- |
| [ADR-0001](../adr/0001-owned-transport-trace-model.md) | Owned Transport Substrate & Trace Model | Zero third-party HTTP runtime; timings are pure functions of event traces. |
| [ADR-0002](../adr/0002-egress-confinement-policy.md) | Egress Confinement Policy | `StrictPublic` rejects loopback, RFC 1918, link-local, and cloud metadata (`INV-EGRESS-01..03`). |
| [ADR-0003](../adr/0003-workspace-decomposition-privilege-boundaries.md) | Workspace Decomposition | Privilege boundary: socket transmission compiled only behind `--features inject` (`INV-HTTP2-01`, `INV-PROBE-01..02`). |
| [ADR-0004](../adr/0004-tls-fingerprint-profiles-pool-isolation.md) | TLS Fingerprint Profiles & Pool Isolation | Pure data `TlsProfile`, request-time routing, `authority#profile` pool slicing (`INV-TLS-01..03`). |
| [ADR-0005](../adr/0005-keepalive-socket-culling-absorption.md) | Keep-Alive Socket Culling Recovery | 20 s idle pool bound, pre-head replay-safe retry (`INV-TRANSPORT-01..04`). |
| [ADR-0006](../adr/0006-transport-customizability-wire-evasion.md) | Customizability & Wire Evasion | Pluggable `DnsResolver`, L3/L4 `SocketConfig`, `SegmentingIo`, raw headers (`INV-CUSTOM-01..03`). |
| [ADR-0007](../adr/0007-owned-client-websocket-codec.md) | Owned Client WebSocket Codec & Egress Stream | Pure RFC 6455 codec (`netune-ws`), role-enforced masking, no WS pooling (`INV-WS-01..08`). |
| [ADR-0008](../adr/0008-datagram-transport-and-socks5-udp-association.md) | Datagram Transport & SOCKS5 UDP Association | Confinement precedes datagram socket; connected per-peer sessions; source verification (`INV-UDP-01..05`). |
| [ADR-0009](../adr/0009-reality-client-authentication-not-a-netune-capability.md) | REALITY Client Authentication | Rejected: requires custom session IDs and CA verifier bypass incompatible with `rustls` 0.23 identity invariants. |
| [ADR-0010](../adr/0010-quic-ownership-and-trace-sink.md) | QUIC Ownership & Streaming Trace Sink | Trace model streaming `TraceSink` (`INV-TRACE-03`); pre-connect socket invariants (`INV-SOCKET-01`). |
| [ADR-0011](../adr/0011-server-side-ingress-transport.md) | Server-Side Ingress Transport | Ingress is a peer orchestrator (`netune-server`) over shared framing core; ingress timings are pure derivations (`INV-SERVER-01..07`). |
| [ADR-0012](../adr/0012-http2-ingress.md) | HTTP/2 Ingress | One `H2Connection` behind both roles; per-event stream identity in trace; one `Handler` serves both protocols (`INV-SERVER-08..11`, `17`). |
| [ADR-0013](../adr/0013-response-writer-state-machine.md) | Response State Machine | `ResponseWriter` refuses contradictions between declared framing and payload bytes; streaming body support (`INV-SERVER-12..13`). |
| [ADR-0014](../adr/0014-request-validation-before-dispatch.md) | Request Validation | Target and `Host` grammar, CRLF strictness, cumulative body limits enforced before dispatch (`INV-SERVER-14..16`). |
| [ADR-0015](../adr/0015-self-terminated-tls.md) | Self-Terminated TLS | Ingress TLS termination; SNI configuration routing; ALPN negotiation; trace recorded handshakes (`INV-SERVER-18..21`). |
| [ADR-0016](../adr/0016-quic-and-http3-transport.md) | QUIC & HTTP/3 Transport | First-class QUIC (`netune-quic`) and HTTP/3 (`netune-http3`) unified on `aws-lc-rs`; `QuicProfile` shaping (`INV-QUIC-01..04`); H3/QPACK ownership amended by ADR-0027. |
| [ADR-0017](../adr/0017-tiered-observation-and-connection-identity.md) | Tiered Observation & Identity | Typed tap cost and typed connection identity (`INV-TRACE-04..06`, `INV-CUSTOM-04..06`). |
| [ADR-0018](../adr/0018-one-trace-collector-per-attempt.md) | One Trace Collector per Attempt | `TraceCollector` public, `Recorder` internal, byte events only through `Tap` (`INV-TRACE-07..09`). |
| [ADR-0019](../adr/0019-connection-plan-and-wire-profile-registry.md) | Connection Plan & Wire Profiles | Resolve before connect; connection-fixed and request-only profile axes split (`INV-CUSTOM-08..11`). |
| [ADR-0020](../adr/0020-split-multiplexed-profiles.md) | Split Multiplexed Profiles | H2 connection and request halves have separate types and lifetimes (`INV-CUSTOM-12..13`). |
| [ADR-0021](../adr/0021-named-quic-profiles.md) | Named QUIC Profiles | QUIC profiles resolve through one registry, loudly (`INV-CUSTOM-14..15`). |
| [ADR-0022](../adr/0022-http3-connection-identity.md) | HTTP/3 Connection Identity | H3 identity is the resolved QUIC profile (`INV-CUSTOM-16..17`). |
| [ADR-0023](../adr/0023-h3-request-header-order.md) | H3 Request Header Order | Superseded by ADR-0027: owned encoder applies request order before QPACK (`INV-CUSTOM-18..19`; `INV-CUSTOM-20` retired). |
| [ADR-0024](../adr/0024-h3-streaming-request-bodies.md) | H3 Streaming Request Bodies | `open_request` is the primitive; buffered `send` composes it (`INV-H3-01..02`). |
| [ADR-0025](../adr/0025-h3-ingress-peer-transport.md) | H3 Ingress Peer Transport | Separate QUIC listener, non-zero exchange ids, shared handler and bounds (`INV-SERVER-22..24`). |
| [ADR-0026](../adr/0026-controlled-dynamic-qpack.md) | Controlled Dynamic QPACK | Superseded by ADR-0027: owned QPACK critical streams, ACKs and blocked streams; typed SETTINGS profiles (`INV-H3-03..05`). |
| [ADR-0027](../adr/0027-owned-h3-qpack.md) | Owned HTTP/3 and QPACK | `netune-http3` owns RFC 9114 and RFC 9204; no `h3`/`h3-quinn` production dependency or `vendor/` tree (`INV-H3-03..08`). |
| [ADR-0028](../adr/0028-owned-quic.md) | Owned QUIC Transport | `netune-quic` owns RFC 9000/9001/9002/9221; `quinn`/`quinn-proto` are dev-only oracles (`INV-QUIC-05..09`). |
| [ADR-0029](../adr/0029-quic-lifecycle-hardening.md) | QUIC Lifecycle Hardening | Retry, stateless reset, key update, loss detection, flow-control top-up, QUIC v2 and Version Negotiation are owned by `netune-quic`. |
| [ADR-0030](../adr/0030-h3-datagrams-and-extended-connect.md) | H3 Datagrams and Extended CONNECT | SETTINGS-gated RFC 9297 datagrams and RFC 9220 extended CONNECT are owned H3 surfaces (`INV-H3-09..11`). |
| [ADR-0031](../adr/0031-quic-0rtt-and-session-resumption.md) | QUIC 0-RTT and Resumption | Authenticated transport-parameter cache, stateful single-use tickets, and safe early-frame replay. |
| [ADR-0032](../adr/0032-h3-capsule-protocol.md) | Owned RFC 9297 Capsule Protocol | Capsules are framed inside HTTP/3 message bodies with bounded partial reads (`INV-H3-13..14`). |
| [ADR-0033](../adr/0033-webtransport-over-http3.md) | WebTransport over HTTP/3 | Separate draft-17 product crate; generic H3/QUIC seams only (`INV-WT-01..04`). |
| [ADR-0034](../adr/0034-quic-consumer-seams.md) | QUIC Consumer Seams | Per-connection socket and congestion factories, keep-alive/idle policy, verified peer certificates (`INV-QUIC-18..22`). |
| [ADR-0035](../adr/0035-quic-ingress-handshake-observability.md) | QUIC Ingress Handshake Observability | `AcceptError` separates shutdown from failed handshakes; H3 ingress continues and publishes errors (`INV-QUIC-23`, `INV-SERVER-25`). |
| [ADR-0036](../adr/0036-dplpmtud-probe-state-machine.md) | DPLPMTUD Probe State Machine | Validated path MTU grows only on an ACKed probe; probes carry no application frames (`INV-QUIC-24`). |
| [ADR-0037](../adr/0037-webtransport-draft17-completion-gate.md) | WebTransport Completion Gate | Explicit gates for reliable reset, teardown, flow control, browser interop and security (`INV-WT-05..06`). |
| [ADR-0038](../adr/0038-webtransport-external-interoperability.md) | WebTransport External Interop | Role-correct server CID, extended CONNECT framing, and dual draft-16/draft-17 SETTINGS (`INV-QUIC-25`, `INV-H3-15`, `INV-WT-07`). |
| [ADR-0039](../adr/0039-webtransport-request-admission.md) | WebTransport Request Admission | Origin policy, client URI/status checks, extension session-ID validation, terminal teardown (`INV-WT-08..10`). |
| [ADR-0040](../adr/0040-egress-handshakes-share-a-bound.md) | Shared Egress Handshake Bound | 10 s default bound across proxy, TLS, H2 preface, WS upgrade, and SOCKS5 UDP (`INV-TRANSPORT-05`). |
| [ADR-0041](../adr/0041-diagnostic-spine-side-table.md) | Diagnostic Spine | Failure narration is a bounded side table on the trace; stable codes; evidence survives `Observation::Off` (`INV-DIAG-01..02`, `INV-DIAG-05..06`). |
| [ADR-0042](../adr/0042-trace-identity-and-sink-context.md) | Trace Identity & Sink Context | Per-exchange correlation across directions, sink v2 carries the envelope; listener events share the control scope (`INV-DIAG-03..04`, `INV-DIAG-07`). |
| [ADR-0043](../adr/0043-consumer-seams-for-alpn-quic-authority-and-head-only-http.md) | Consumer Seams | Raw ALPN exposure, QUIC authority resolution with confinement, and head-only HTTP/1.1 serialization. |
| [ADR-0044](../adr/0044-test-architecture-nextest-and-tiered-entry-points.md) | Test Architecture & Nextest | Nextest owns execution, `test-support` is dev-only, and root harness exposes single integration/e2e entry points (`INV-TEST-01..04`). |
| [ADR-0045](../adr/0045-owned-egress-tls-engine.md) | Owned Egress TLS Engine | `netune-tls` owns byte-exact ClientHello and TLS 1.2/1.3 state machine over `aws-lc` (`INV-TLS-04..09`). |
| [ADR-0046](../adr/0046-h2-regular-header-order-policy.md) | H2 Regular-Header Order Policy | Per-request `RegularHeaderOrder` policy with seeded Go map rotation (`INV-CUSTOM-21..22`). |
| [ADR-0047](../adr/0047-antigravity-cli-dual-identity.md) | Antigravity CLI Dual Identity | Splits unary (`http/1.1`) and stream (`h2, http/1.1`) profiles (`INV-TLS-10`). |
| [ADR-0048](../adr/0048-declarative-clienthello-blueprints.md) | Declarative ClientHello Blueprints | Deterministic ClientHello materialization with GREASE, permutation, and certificate compression (`INV-TLS-11`). |
| [ADR-0049](../adr/0049-in-workspace-fuzzing-and-differential-webtransport-gate.md) | In-Workspace Fuzzing & WT Gate | Mandatory in-workspace `tests/fuzz.rs` targets and pure-Rust WT differential gate (`INV-TEST-05..06`, `ARCH-014`). |
| [ADR-0050](../adr/0050-request-level-exchange-seam-and-mock-transport.md) | Request-Level Exchange Seam | `Client` holds `Arc<dyn RoundTrip>`; `Wire` and `mock::Mock` share `Body`, decoding, redirects, and trace derivation (`INV-EXCHANGE-01..02`). |
| [ADR-0051](../adr/0051-attempt-evidence-is-neutral-socket-level-and-always-reachable.md) | Neutral, Socket-Level Trace Evidence | Consumer-neutral trace vocabulary; socket tap beneath TLS; `Body::trace()` preserved across every terminal state (`INV-TRACE-10..12`). |
| [ADR-0052](../adr/0052-replay-and-exchange-bounds.md) | Replay & Exchange Bounds | Stale-socket replay gated by `Request::is_replay_safe` and peer refusals; exchange timeouts return attempt evidence (`INV-TRANSPORT-06..08`). |
| [ADR-0053](../adr/0053-unified-multiplexed-protocols-and-pool-governance.md) | Unified Multiplexed Protocols & Pool | `HttpProtocol` unifies HTTP/1.1, HTTP/2 (`H2ClientSession`), and HTTP/3 (`H3Session`) behind `RoundTrip`; removes `H2Client`; adds pool governance and `netune-tls` fuzzing (`INV-EXCHANGE-03`, `INV-TRANSPORT-09..10`, `INV-TEST-06`). |
| [ADR-0054](../adr/0054-audited-tls-default-and-owned-fingerprint-opt-in.md) | Audited TLS Default & Owned Fingerprint Opt-In | Plain TLS targets use rustls + platform verifier; a profile or `netune-tls` selects the owned engine; no silent downgrade; engine choice remains pool identity (`INV-TLS-04`, `INV-TLS-12`). |
| [ADR-0055](../adr/0055-http1-full-duplex-and-split-transport.md) | HTTP/1.1 Full-Duplex & Split Transport | H1 response head/body are readable during upload; early responses cancel the upload; half-written connections are never pooled; interim 1xx heads are skipped (`INV-TRANSPORT-11..13`). |
| [ADR-0056](../adr/0056-transport-reachability-pool-flush-and-ws-session-liveness.md) | Reachability, Pool Flush & WS Liveness | Typed `NetError::is_unreachable()`, explicit `Pool::clear()`, `ws://`/`wss://`, and cancel-safe `WsSession` (`INV-TRANSPORT-14..15`, `INV-WS-09`). |
| [ADR-0057](../adr/0057-peer-stream-resets-and-connection-specific-fields.md) | Peer Stream Resets & Hop Headers | Typed `NetError::StreamReset` (caller-retryable, never replayed) and connection-specific header stripping on H2/H3 (`INV-TRANSPORT-16..17`). |
| [ADR-0058](../adr/0058-ingress-dispatch.md) | Shared Ingress Dispatch | One handler span, cumulative body accounting and an absolute request body deadline per exchange (`INV-SERVER-26..27`). |
| [ADR-0059](../adr/0059-ingress-exchange-lifecycle.md) | Ingress Exchange Lifetime | Listener limits, stable connection identity and per-request outcomes independent of trace retention (`INV-SERVER-28..29`). |

---

## System Invariants

### 1. Replay Safety (`[INV-TRANSPORT-01]`)
A pooled connection that drops before any byte of a response head is parsed is replaced with a fresh connection only when the request is replay-safe or the peer refused the stream (`INV-TRANSPORT-06`); a socket found dead at checkout is discarded before a request byte is written. If the connection fails after any response head byte has been parsed, it must not be re-attempted.

### 2. Documentation Firewall
Public documentation surfaces (`docs/{tutorials,how-to,reference,explanation}/`) must never author relative links into internal contributor files (`docs/dev/**`). Contributor-facing rules live under `docs/dev/standards/`, reached through `CONTRIBUTING.md`.

### 3. Structural Privilege Isolation (`[INV-PROBE-01]`)
Workspace default builds must never compile socket frame transmission paths. All packet generation routines are pure mathematical functions.

### 4. Directional Exclusivity (`[INV-SERVER-01]`)
Each orchestrator exposes one direction of travel: `netune` opens sockets outward and never listens, `netune-server` accepts inward and never dials. A codec may understand both wire roles — a one-directional codec cannot be differential-tested in the direction it lacks — but symmetry in a codec never becomes symmetry in a transport ([ADR-0007](../adr/0007-owned-client-websocket-codec.md), [ADR-0011](../adr/0011-server-side-ingress-transport.md), [ADR-0012](../adr/0012-http2-ingress.md)). A connection is one protocol, decided once from its first bytes or its ALPN result, and never upgraded in place.

### 5. Ingress Timings Are Pure Derivations (`[INV-SERVER-02]`)
Every ingress timing is a function of the recorded ingress trace, anchored on `IngressDispatch`. A server that reads a clock to report a duration has not measured the server ([ADR-0011](../adr/0011-server-side-ingress-transport.md)).
