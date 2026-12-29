# Invariant & Constraint Governance

This document codifies the definition, categorization, and lifecycle of invariants in `netune`. It exists to keep `INV-*` tags rare, load-bearing, and verifiable.

---

## 1. Core Principle: Mechanisms Over Exhortations

An invariant is a condition that must hold in every valid state of the system. A rule that is only asserted in prose is not an invariant — it is a comment.

> **If a rule has neither a compiler-level proof nor an automated test, it is not an invariant.**

---

## 2. Constraint Admissibility Matrix

| Category | Definition & scope | Identifier policy | Enforcement mechanism |
| :--- | :--- | :--- | :--- |
| **System invariant** | Non-negotiable structural red-line with cross-boundary blast radius: dependency firewalls, privilege boundaries, replay safety, protocol direction. | Ratified in an ADR as `[INV-FAMILY-NN]`. | 1. Crate/feature boundaries<br>2. Dedicated integration/E2E test (`tests/integration/`, `tests/e2e/`)<br>3. Type-level constraints |
| **Domain contract** | State-machine behaviour inside one crate: decoder phases, stream states, close handshakes. | No global `INV-` tag. Expressed as named types and `enum` variants. | Private fields, typestates, unit tests |
| **Design constant** | Sizes, timeouts, buffer limits, preset values, default heads. | No `INV-` tag. A named `const`. | The constant itself; a test where it is load-bearing |
| **Implementation note** | Localized edge-case guard or workaround. | No `INV-` tag. Ordinary code comment. | Direct regression test |

---

## 3. The 3-Condition Gate

A rule may be elevated to a system invariant only if **all three** hold:

1. **High blast radius** — a violation corrupts data, inverts an architectural boundary, leaks privilege, or makes retries unsafe.
2. **Durable** — it survives ordinary feature work; it is not a snapshot of current defaults.
3. **Mechanically enforced** — it names the test, feature gate, or type that fails when the rule is broken.

---

## 4. Current Invariant Families

| Family | Scope | Ratified in |
| :--- | :--- | :--- |
| `[INV-TRACE-01..02]` | Timings are pure derivations of recorded events; no synthetic measurement bias. | ADR-0001 |
| `[INV-TRACE-03]` | An event reaches a configured `TraceSink` before the operation that recorded it returns, and the ring buffer remains an independent bounded record of the attempt (a slow sink may drop; the ring may not lose its window silently). | ADR-0010 |
| `[INV-TRACE-04..06]` | Observation cost is type-level (`NoTap`/`Counters`/`Ring` owned by `TimedIo`); fidelity is produced by the tap, not asserted; a Cargo feature never changes a default observation or identity policy. | ADR-0017 |
| `[INV-TRACE-07..09]` | `TraceCollector` is the only public cold-path handle and `Tap` the only byte-event producer; H2/H3 are connection-level L0; no public `Recorder` and no public `read`/`wrote` on the collector. | ADR-0018 |
| `[INV-TRACE-10..12]` | A byte event is a socket event (the tap is owned by the socket wrapper beneath TLS and every other layer); every terminal body state leaves a trace and an open body has none; the trace crate names no consumer domain. | ADR-0051 |
| `[INV-EXCHANGE-01..03]` | `Client` names no protocol, socket or pool and runs unchanged over any `RoundTrip` (the wire or a mock); response decoding, limits and trace marks are written once in `Body`; `HttpProtocol::{Auto,Http1,Http2,Http3}` and `RequestBody::Stream` route uniformly behind `RoundTrip`. | ADR-0050, ADR-0053 |
| `[INV-DIAG-01..02]` | Every terminal failure carries a registered diagnostic with phase and retry verdict; a failed public attempt exposes its evidence even when observation is `Off`. | ADR-0041 |
| `[INV-DIAG-03..04]` | Propagation joins an egress attempt to its ingress exchange on a stable connection id; every sink event carries the envelope and preserves multiplexed stream identity. | ADR-0042 |
| `[INV-DIAG-05..06]` | Diagnostics are bounded, cold-path and redacted; every Sev 1/Sev 2 postmortem action item names a verifiable test, gate, or invariant before release. | ADR-0041 |
| `[INV-DIAG-07]` | Accept failure, admission shed, drain expiry, H3 handshake failure and sink lag are observable on the listener/control scope. | ADR-0042 |
| `[INV-CUSTOM-04..06]` | Connection identity is one typed, hashable value in the pool key and trace envelope; redirects preserve it; wire-shape decisions are named policies, never booleans on `Target`. | ADR-0017 |
| `[INV-CUSTOM-07]` | Every protocol client and connector uses the same `TraceCollector`; no protocol owns a parallel recorder abstraction. | ADR-0018 |
| `[INV-CUSTOM-08..11]` | Every profile resolves before connect; connection-fixed identity and request-only wire profiles are separate; built-in and custom profiles share one registry path; explicit raw HTTP/1 bytes win over a profile. | ADR-0019 |
| `[INV-CUSTOM-12..13]` | HTTP/2 connection and request halves have separate types; the pool key contains only the connection half, and a request profile can change without reopening the socket. | ADR-0020 |
| `[INV-CUSTOM-14..15]` | QUIC profiles resolve through one registry, unknown names fail loudly before endpoint creation, and the resolved profile name is available for identity/trace construction. | ADR-0021 |
| `[INV-CUSTOM-16..17]` | HTTP/3 connection identity is the resolved QUIC profile; H3 does not grow a second handshake registry, and no request-order profile is added until the encoder can enforce it. | ADR-0022 |
| `[INV-CUSTOM-18..19]` | H3 request-header order is enforced at the QPACK input boundary by the owned encoder; request order is request-scoped and never changes QUIC connection identity. `[INV-CUSTOM-20]` is retired with the fork it constrained. | ADR-0027 |
| `[INV-CUSTOM-21..22]` | HTTP/2 regular-header order is named policy on `H2RequestProfile`, and the `go-nethttp` profile randomizes it per request from a seed rather than presenting a fixed order. | ADR-0046 |
| `[INV-H3-01..08]` | H3 request streaming is the primitive; SETTINGS profiles are typed and enforceable; decoded dynamic header sections are acknowledged and blocked streams wait on insertions; header order is independent of QPACK table state; no third-party H3/QPACK runtime ships; critical-stream closure is connection-fatal; QPACK references are bounded. | ADR-0024, ADR-0027 |
| `[INV-H3-09..11]` | H3 datagrams require bilateral SETTINGS, route only by Quarter Stream ID and are bounded before registration; extended CONNECT is an opt-in typed `:protocol` extension. | ADR-0030 |
| `[INV-H3-12]` | Early H3 request frames are retained until the handshake decision and replayed in 1-RTT after rejection. | ADR-0031 |
| `[INV-H3-13..14]` | Capsule values are bounded, incomplete prefixes retained and truncation rejected; duplex CONNECT keeps the request body open after the response head. | ADR-0032 |
| `[INV-H3-15]` | Extended CONNECT is gated by the accepting server's own `SETTINGS_ENABLE_CONNECT_PROTOCOL`; the client's setting is not required. | ADR-0038 |
| `[INV-WT-01..04]` | WebTransport session IDs are client-initiated bidi stream IDs; the draft is isolated in `netune-webtransport`; CONNECT never uses 0-RTT; WT stream/data limits are cumulative and enforced. | ADR-0033 |
| `[INV-WT-05..06]` | Reliable reset delivers exactly its prefix and requires `reset_stream_at`; a closed session refuses new streams. | ADR-0037 |
| `[INV-WT-07]` | A draft-17 endpoint advertises both WebTransport SETTINGS codepoints and selects the peer's highest common draft; the server ignores the client's server-only enable setting. | ADR-0038 |
| `[INV-WT-08]` | WebTransport admission requires CONNECT, `https`, an authority, an absolute path and an Origin accepted by the configured policy; rejection creates no session. | ADR-0039 |
| `[INV-WT-09]` | Every WT extension-stream session ID is validated as a client bidi stream ID before routing; an invalid ID closes H3 with `H3_ID_ERROR`. | ADR-0039 |
| `[INV-WT-10]` | Close, drain and flow-control violations are terminal: no new streams, datagrams or control after close; drain refuses new local streams; regressed credit closes the session. | ADR-0039 |
| `[INV-SOCKET-01]` | A `SocketConfig` option is either applied or reported; no pre-connect option may be silently skipped by the fast path (`needs_manual_socket`). | ADR-0006, ADR-0010 |
| `[INV-TRANSPORT-00..04]` | Replay safety: a pooled socket that drops before any response-head byte is replaced, within the limits `[INV-TRANSPORT-06]` sets on which requests may be re-sent; after that point it is never retried. Idle bound, distinct `Incomplete`. | ADR-0001 (`00`), ADR-0005 (`01..04`), ADR-0052 |
| `[INV-TRANSPORT-05]` | Every egress connection-establishment phase after DNS/TCP (proxy tunnel, TLS, HTTP/2 preface/SETTINGS, WebSocket upgrade, SOCKS5 UDP associate) completes under a configurable bound; expiry is a retryable `connect` failure naming the phase, and a stalled connection is never pooled. | ADR-0040 |
| `[INV-TRANSPORT-06..08]` | A request that may have reached the origin is replayed only if it is replay-safe or the peer refused it; a socket closed while idle is discarded before use with nothing replayed; an exchange bound returns the attempt's evidence and is never a stale-socket signature. | ADR-0052 |
| `[INV-TRANSPORT-09..10]` | Multiplexed HTTP/2 (`H2ClientSession`) and HTTP/3 (`H3Session`) connections remain shared in `Pool` up to peer stream limits with cold-dial singleflight and isolated stream cancellation; `Pool` enforces global idle caps, per-authority and global in-flight concurrency bounds, and passive weak-reference reaping (`Pool::reap()`). | ADR-0053 |
| `[INV-TRANSPORT-11..13]` | HTTP/1.1 reads the response head and body concurrently with the request upload; an early response cancels the upload and a half-written connection is never pooled; interim `1xx` heads are skipped and bounded. | ADR-0055 |
| `[INV-TRANSPORT-14..15]` | DNS failures (excluding invalid authority) and OS routing unreachability report `NetError::is_unreachable() == true` while remaining retryable; `Pool::clear()` / `Client::clear_pool()` evicts all pooled entries without disturbing in-flight streams. | ADR-0056 |
| `[INV-TRANSPORT-16..17]` | A peer HTTP/2 stream reset is a typed `NetError::StreamReset`, caller-retryable (except `HTTP_1_1_REQUIRED`) and never replayed, and a `PROTOCOL_ERROR` reset drains its session; HTTP/2 and HTTP/3 requests never carry connection-specific fields. | ADR-0057 |
| `[INV-EGRESS-01..03]` | Confinement is checked before connect; private, loopback, link-local and metadata ranges are refused. | ADR-0002 |
| `[INV-TLS-01..03]` | TLS identity is explicit data (`TlsProfile`); presets keep a stable wire identity across dependency updates. | ADR-0004, ADR-0045 (the profile is wire data and the presets are owned-engine shapes) |
| `[INV-TLS-04..09]` | A plain egress TLS target uses the ratified rustls production path; the owned engine is selected only by an explicit profile or `netune-tls`; primitives come only from `aws-lc`; the owned offer equals its capability set; the hello is reproducible from profile plus seed; the engine owns no socket and records handshake facts; engine choice is connection identity. | ADR-0045, ADR-0054 |
| `[INV-TLS-10]` | A preset named for a specific product traffic path offers exactly that path's ALPN and pairs through the registry with the H2 identity of the same path. | ADR-0047 |
| `[INV-TLS-11]` | Declarative `ClientHelloBlueprint` materialization is deterministic from blueprint plus per-connection seeds (GREASE values, extension permutation, random, session id); fixed seeds yield byte-identical ClientHello bytes. | ADR-0048 |
| `[INV-TLS-12]` | A plain egress TLS target uses rustls with the platform verifier; the owned engine is reachable only by an explicit profile or `netune-tls`, and a profile is never silently downgraded. | ADR-0054 |
| `[INV-CUSTOM-01..03]` | Wire determinism: configured-or-documented socket/DNS/segmentation behaviour; no lowercasing of raw headers. | ADR-0006 |
| `[INV-WS-01..08]` | Client-role exclusivity of the WebSocket transport surface in `netune` (the workspace-wide prohibition on inbound code was retired by ADR-0011), masking direction, bounded reassembly, frame-level observability, no pooling, proven liveness, incremental UTF-8, differential parity. Directional exclusivity is now enforced per orchestrator by `[INV-SERVER-01]`. | ADR-0007, ADR-0011 |
| `[INV-WS-09]` | `WsSession` stamps non-empty monotonic ping probes, discharges `ping_in_flight` on matching pongs across unlimited cycles, and preserves frame alignment when `next()` is cancelled inside `tokio::select!` alongside interleaved `send()` calls. | ADR-0056 |
| `[INV-HTTP2-01]` | HTTP/2 framing and HPACK live in `netune-http2`, never behind a feature flag of `netune-http1`. | ADR-0003 |
| `[INV-PROBE-01..02]` | Zero transmission in default builds; transmission requires `CAP_NET_RAW`. | ADR-0003 |
| `[INV-UDP-01..05]` | Confinement precedes the datagram socket; a session is one peer; a relayed datagram must carry the session's source; fragments are refused; a session records `UdpOpen` and never a handshake. | ADR-0008 |
| `[INV-SERVER-01..07]` | Two orchestrators with no cross-dependency; ingress timings are pure derivations and a multi-request connection is refused rather than described by its first request; request bounds are installed before streaming dispatch; one framing implementation for both roles; concurrency is capped and shedding is explicit; shutdown drains. | ADR-0011 |
| `[INV-SERVER-08..11]` | HTTP/2 ingress: one connection machine for both ends; one protocol per connection, never upgraded in place; a multiplexed log is split by stream identity rather than by position; both receive windows are enforced and credited on handler consumption, not on frame arrival. | ADR-0012 |
| `[INV-SERVER-12..13]` | A response cannot contradict its head (body under `HEAD`/`1xx`/`204`/`304`/`CONNECT`-2xx, a body past its declared length, a `finish` short of it are all refused), and a streamed body is terminated exactly once by the writer. | ADR-0013 |
| `[INV-SERVER-14..16]` | A request is grammatical before it is routed (target form, `Host` grammar, CRLF strictness), a body bound is cumulative and a declared length is checked before the body, and every refusal is a status line rather than a reset socket. | ADR-0014 |
| `[INV-SERVER-17]` | A protocol a build cannot speak is refused, not absorbed: the default `Protocols` is what the feature set can serve, an explicit request for an absent protocol fails at bind time, and neither protocol is served by a listener that does not offer it. | ADR-0012 |
| `[INV-SERVER-18..21]` | TLS termination is inside the trace (handshake completion and failure are events); the configuration serves the SNI name the peer asked for, with a required fallback; the handshake is bounded by `head_timeout`; a TLS configuration whose ALPN list cannot serve what `protocols` claims is refused at bind time. | ADR-0015 |
| `[INV-SERVER-22..24]` | H3 ingress is a separate QUIC listener; its exchanges use non-zero trace ids; body, handler, write and drain bounds come from the same `ServerConfig`. | ADR-0025 |
| `[INV-SERVER-25]` | A failed peer handshake does not stop the H3 listener; it is published to current handshake-error observers. | ADR-0035 |
| `[INV-SERVER-26..27]` | Shared dispatch records one handler span per exchange and enforces a cumulative byte limit and an absolute body deadline. | ADR-0058 |
| `[INV-SERVER-28..29]` | Every admission has one terminal outcome. Collected payload remains charged until the last buffer owner releases it. | ADR-0059 |
| `[INV-QUIC-01..04]` | Crypto unification on `aws-lc-rs` (`ring` forbidden); pre-connect socket options and confinement precede QUIC initial packet; pure trace derivation; predictable datagram sizing failure. | ADR-0016 |
| `[INV-QUIC-05..09]` | QUIC is owned by `netune-quic`: no quinn production path, delegated rustls/aws-lc-rs crypto, validate-before-mutate, timestamp-driven bounded recovery, and flow control before buffering. | ADR-0028 |
| `[INV-QUIC-10..15]` | QUIC lifecycle hardening: Retry precedes server state, stateless reset tokens are keyed by CID, key update retains reordering keys, Version Negotiation never selects an unconfigured version, migration waits for path validation, and congestion policy is profile-selected. | ADR-0029 |
| `[INV-QUIC-16..17]` | 0-RTT requires an authenticated cached transport-parameter set; server early-data tickets use stateful single-use storage. | ADR-0031 |
| `[INV-QUIC-18..22]` | Consumer seams never widen the transport: confinement precedes a per-connection client socket factory (an ingress endpoint multiplexes many connections over its bound socket), a custom congestion controller is policy only, keep-alive is a post-handshake PING bounded by the idle timer, and peer certificates are exposed only after rustls verification. | ADR-0034 |
| `[INV-QUIC-23]` | A failed incoming handshake is reported exactly once as `AcceptError::Handshake`, never as a connection and never as endpoint shutdown. | ADR-0035 |
| `[INV-QUIC-24]` | A path MTU is raised only by an ACKed probe packet; probes never carry application frames, never exceed the local/peer ceiling, and a lost/black-holed probe leaves the validated MTU unchanged. | ADR-0036 |
| `[INV-QUIC-25]` | A server Initial uses the client's source connection ID as its destination CID, including a zero-length value, and chooses an independent non-zero local source CID. | ADR-0038 |
| `[INV-TEST-01..06]` | Nextest owns executable-test discovery and policy (doctests are the one `cargo test` gate); test infrastructure is dev-only; the root harness is test-only with exactly one integration and one e2e entry point; external tests compile one binary per tier; mandatory verification, differential and parser-fuzz suites live in the single Cargo workspace with no top-level `fuzz/`, `interop/` or `scripts/` trees; parser crates (including `netune-tls`) own dual-tier PR and soak fuzz targets, optionally supplemented by per-crate Nightly `crates/*/fuzz/` libFuzzer harnesses. | ADR-0044, ADR-0049, ADR-0053 |

The authoritative wording of each invariant lives in its ADR. This table is an index, not a second source of truth; if the two disagree, the ADR wins and this table is corrected.

---

## 5. Retirement Policy

1. **True invariants** retire in place through an ADR: set `status: superseded` and `superseded_by: ADR-NNNN`, and keep the original wording and failure mode for forensic use.
2. **Pseudo-invariants** (styling, layout, local state, convenience defaults) are not renamed or tombstoned. They are deleted from annotations and, where useful, replaced by a named constant or a test name that says what is actually guaranteed.
3. **Never renumber an invariant.** A retired family's numbers are not reused for a different rule; that would silently change what existing references mean.
