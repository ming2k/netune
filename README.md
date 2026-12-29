# netune

An owned, observable, and *intervention-capable* network stack in Rust.

netune owns every layer from DNS to the HTTP message — in both directions, HTTP/1.1,
HTTP/2 and HTTP/3, plus a draft-pinned WebTransport layer — with no third-party HTTP
implementation in the production dependency graph, and makes the transport itself an
object you can inspect, fingerprint, and change:

| Crate | What it is |
|---|---|
| [`netune-trace`] | The trace model and pure derivations. Every timing a surface shows is a pure function of a recorded trace. Also: TLS ClientHello parsing and JA3/JA4 fingerprints. |
| [`netune-http1`] | The HTTP/1.1 codec. Differential-tested against hyper (dev-dependency only) over recorded byte streams. |
| [`netune-http2`] | RFC 9113, both roles over one connection machine: frame codec, HPACK with a full dynamic table (RFC 7541), Huffman coding, per-stream and connection flow control, `PADDED`/`PRIORITY` stripping, `CONTINUATION` reassembly, `PUSH_PROMISE` refusal, a server session with `REFUSED_STREAM` shedding, and declarative Akamai fingerprint impersonation (ADR-0006, ADR-0012). |
| [`netune-ws`] | Pure RFC 6455 WebSocket codec: role-enforced masking, fragmented-message reassembly, SHA-1 handshake keys. No I/O runtime. |
| [`netune-quic`] | First-class QUIC (RFC 9000/9221) with named handshake profiles, pre-connect confinement, datagrams, streams and `aws-lc-rs` crypto. Consumer seams: per-connection socket and congestion factories, DPLPMTUD policy, keep-alive/idle policy and verified peer-certificate access (ADR-0034, ADR-0036). |
| [`netune-http3`] | HTTP/3 client and server adapter (RFC 9114): streaming uploads and trailers, typed SETTINGS, controlled dynamic QPACK (encoder/decoder/ACKs/blocked streams), and request-header order. |
| [`netune-io`] | The byte path both directions share: `TimedIo` records every syscall boundary, `FaultIo` injects chaos. No socket, no policy. |
| [`netune-diagnostics`] | Native diagnostic sinks and review bundles: stderr/JSONL output, redaction, manifest + trace + diagnosis artifacts. No socket, no orchestrator. |
| [`netune-egress`] | Pure egress-address policy: `is_public_ip` and `EgressConfinement`, the one predicate every outbound transport (TCP, UDP, QUIC) checks before opening a socket. No I/O. |
| [`netune-tls`] | Owned egress fingerprint TLS engine (ADR-0045, Preview): byte-exact ClientHello wire model and forge, TLS 1.2/1.3 handshake and record layer over `aws-lc`, opt-in via `TlsProfile` or `netune-tls` (ADR-0054). No socket. |
| [`netune`] | **Egress**: DNS, TCP, TLS (rustls by default; owned fingerprint engine opt-in), connection pool (`Pool`), TLS fingerprint presets and routing (`TlsProfile`, `Preset`), proxies (HTTP CONNECT & SOCKS5), egress confinement, redirects, decompression, client WebSocket upgrade (`connect_ws`), safe stale-socket recovery. |
| [`netune-server`] | **Ingress**: an observable listener serving **HTTP/1.1, HTTP/2 and optional HTTP/3** behind one handler — accept loop, admission control that sheds instead of queueing, separate phase bounds, streaming responses, request validation before dispatch, per-connection ingress traces, graceful drain. HTTP/3 is a peer QUIC listener, not a mode of the TCP server. A transport, not a framework. |
| [`netune-webtransport`] | Owned WebTransport over HTTP/3 draft-17: sessions, bidi/uni streams, datagrams, flow-control/close capsules, reliable `RESET_STREAM_AT` and multi-session routing. Browser interoperability and draft-version negotiation remain experimental (ADR-0033). |
| [`netune-probe`] | The L2 probe: `AF_PACKET` capture of one TCP flow, pure Ethernet/IPv4/TCP parse **and build** (forge), plus an opt-in `inject` feature for frame transmission. |

## Capability surface

**Observe** — typed observation with an explicit cost:

- **L0** byte/call counters by default (`Observation::Counters`); no clock, no allocation, no lock on the byte path. `Observation::Off` is the fully untraced mode.
- **L1** syscall-boundary event ring (`Observation::Traced`) + `TCP_INFO` sampling (RTT, retransmits, cwnd); the ring is opt-in and bounded.
- **L2** per-segment capture (Linux, `CAP_NET_RAW`, opt-in) — a **separate binary**,
  `netune-probe`. It captures one 4-tuple for a bounded window and prints one JSON object
  per segment; the daemon never links it. `TimeSource::PacketCapture` in `netune-trace` is
  reserved for a segment timestamp and is **not yet emitted**: nothing today feeds an L2
  arrival time into a `TraceCollector`. What exists is the capture and the timeline; joining the
  two is unstarted.

**Fingerprint** — inspect and configure TLS identity:

- Pure wire parser: `netune-trace::ja4` parses ClientHello bytes and computes the JA4 fingerprint, cross-tool anchored against FoxIO's published test vectors.
- Profile presets: named presets (`netune-default`, `antigravity-cli-unary`, `antigravity-cli-stream`, `go-standard`, `chrome-current`, `firefox-current`, `safari-current`) configure the owned engine's declarative ClientHello; a plain TLS target uses rustls by default (ADR-0054).
- Per-request selection: `Target::with_tls_profile` picks the identity at request time; unknown profile names fail loudly.
- Pool isolation: connection pool keys on the typed `(authority, ConnectionIdentity)` pair, preventing connection reuse across disparate TLS profiles or engines.

**Intervene & Mock** — change behaviour at two privilege levels or script requests in memory:

- **Request-level mocks, zero sockets** (`netune::mock::Mock`): run the real `Client` pipeline against matchers, one-shot/counting routes, chunked delays, mid-stream I/O faults, and optional fallback to `Wire` ([ADR-0050](docs/adr/0050-request-level-exchange-seam-and-mock-transport.md)).
- **In-process, zero privileges** (`netune::FaultIo`, `netune::FaultConnector`): script delays, split reads, truncations, and connection resets against any stream or connector to test retry policies and streaming pipelines hermetically.
- **On the wire, feature-gated** (`netune-probe` with `--features inject`): build arbitrary TCP frames (forged seq/ack, RSTs, window games) with pure, fully tested functions; transmit them only when the feature is compiled in *and* `CAP_NET_RAW` is held. The default build has no transmit path at all.

**Serve** — the other direction of travel (ADR-0011):

- `netune-server` owns the only listening socket in the workspace. `netune` never
  listens; `netune-server` never dials. Neither depends on the other, so a client-only
  build cannot accept a connection and an ingress build cannot leak an egress stack.
- Every ingress timing is a pure derivation of a recorded trace, exactly as on the
  egress side: `request_read_us` (accept → head), `queue_us` (head → handler),
  `handler_us`, `write_us` (handler → last byte). A slow client and a slow handler look
  different because they are measured differently.
- A request is bounded before it is served: head size, header count, body size, and the
  time allowed to produce each. A peer that will not finish its head never reaches
  application code.

**Resilience** — multiplexed pooling, safe replay, and bounded exchanges:

- **One client for HTTP/1.1, HTTP/2, and HTTP/3**: `Target::with_protocol` (`HttpProtocol::{Auto, Http1, Http2, Http3}`) routes through `Client` and `Pool`, with multiplexed `H2ClientSession` and `H3Session` sharing, cold-dial singleflight coalescing, isolated stream cancellation, and streaming request uploads (`RequestBody::Stream`).
- **Ingress limits** apply across protocols. Each listener defaults to 512 connections, 1,024 active exchanges and 256 MiB of collected request bodies. Each connection admits up to 1,000 requests. HTTP/3 allows 16 pending request heads per connection. See [server bounds](docs/how-to/serve-http.md#4-the-bounds-and-what-each-one-stops).
- **Governed pooling**: `PoolConfig` caps idle sockets per authority (`max_idle_per_authority`), across the entire pool (`max_idle_total`), and concurrent in-flight exchanges per authority and globally (`max_in_flight_per_authority`, `max_in_flight_total`), with a weak-referenced background reaper and synchronous `Pool::reap()`.
- **Bounded establishment & exchanges**: DNS/TCP, proxy tunnel, TLS, HTTP/2 preface + SETTINGS, WebSocket upgrade and SOCKS5 UDP associate have explicit establishment bounds; `request_timeout`, `response_head_timeout` and `body_idle_timeout` are finite by default and can be removed only explicitly (`INV-TRANSPORT-05`, `INV-TRANSPORT-08`).
- **Safe replay**: stale pooled sockets are probed before write and re-sent only when the peer refused processing (`RetryableProtocol`) or the request is replay-safe (`Request::is_replay_safe`, `INV-TRANSPORT-06`).

## The privilege boundary is structural

```text
                 default build      --features inject + CAP_NET_RAW
parse/build      ✅ present         ✅ present        (pure, tested)
transmit         ❌ not compiled    ✅ present        (socket)
```

Injection changes the network rather than measuring it; it is never a default
capability of anything long-running.

## Quick Start

### Use as a dependency

Pin both dependencies to the same release tag.

```toml
[dependencies]
netune = { git = "https://github.com/ming2k/netune", tag = "v0.3.0" }
netune-trace = { git = "https://github.com/ming2k/netune", tag = "v0.3.0" }
```

Pin a `tag` (or a `rev` for the strictest reproducibility) and upgrade
deliberately with `cargo update -p netune`.

### Build and Test

```bash
# Run unit, differential, integration and E2E tests across the workspace
cargo nextest run --workspace
```

### Basic Request & Trace Inspection

For production HTTPS with automatic HTTP/2 ALPN negotiation (powered by
`rustls` and platform certificate verification), start with `Client::builder()`:

```rust,no_run
use http::Method;
use netune::{Client, HttpProtocol, RequestHead, Target, TraceConfig};
use netune_trace::derive;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::builder().http2(true).build();
    let target = Target::tls("example.com:443", "example.com").with_protocol(HttpProtocol::Auto);
    let head = RequestHead::new(Method::GET, "/health");

    let mut response = client
        .request_traced(&target, head, None, TraceConfig::default())
        .await?;
    let body = response.body.read_to_end().await?;
    println!("status {}, {} bytes", response.head.status, body.len());

    // Timings are a pure function of the recorded events. A `Reading` carries
    // its own verdict, so a scope that was not measured yields `None` rather
    // than a fabricated zero.
    if let Some(trace) = response.body.trace() {
        let timings = derive(&trace);
        if let Some(ttfb) = timings.ttfb_us.value() {
            println!("ttfb {ttfb} us");
        }
    }
    Ok(())
}
```

`request_traced` begins the attempt's trace at "now" and records a dispatch
event at offset zero; `Response::body.trace()` returns the attempt's trace only
once the body is fully consumed, because a partial trace would report missing
stages as if they had not happened.

## Documentation Map

- **Tutorials**: [Getting Started](docs/tutorials/index.md)
- **How-To Guides**: [all guides](docs/how-to/index.md)
  - [Configure TLS Profiles and Fingerprints](docs/how-to/configure-tls-profiles.md)
  - [Simulate Network Chaos with FaultIo](docs/how-to/fault-injection.md)
  - [Configure Proxies](docs/how-to/configure-proxies.md)
  - [Establish a WebSocket Client Connection](docs/how-to/websocket-client.md)
  - [Operate netune in Production](docs/how-to/production-operations.md)
  - [Use HTTP/3](docs/how-to/use-http3.md)
- **Reference**:
  - [Crates Reference](docs/reference/crates.md)
  - [System Architecture](docs/reference/architecture.md)
  - [Stability and Production Boundaries](docs/reference/stability.md)
  - [Migrating to 0.3.0](docs/reference/migration-0.3.0.md)
  - [Migrating to 0.2.0](docs/reference/migration-0.2.0.md)
  - [Migrating to 0.1.0 (GA)](docs/reference/migration-0.1.0.md)
- **Security & Governance**: [Security Policy](.github/SECURITY.md) · [Project Governance](docs/governance.md)
- **Explanation**: [all articles](docs/explanation/index.md)
  - [Structural Privilege Boundaries](docs/explanation/privilege-boundaries.md)
- **Architecture Decisions**: [ADR Registry](docs/adr/index.md)
- **Documentation Portal**: [Documentation Index](docs/index.md)
- **Contributing**: [Contributor Guide](CONTRIBUTING.md) · [Engineering Standards](docs/dev/standards/README.md)

## Status

**`0.3.0` (Stable tier GA line)**. Every workspace crate is lockstep-versioned at `0.3.0`; HTTP/3, owned TLS (`netune-tls`), and `netune-probe` are Preview; WebTransport is Experimental (see [Stability and Production Boundaries](docs/reference/stability.md)).

MSRV: 1.95.0. Tier-1 OS: Linux. License: MIT.

[`netune-trace`]: crates/netune-trace
[`netune-http1`]: crates/netune-http1
[`netune-http2`]: crates/netune-http2
[`netune-ws`]: crates/netune-ws
[`netune-quic`]: crates/netune-quic
[`netune-http3`]: crates/netune-http3
[`netune-io`]: crates/netune-io
[`netune-diagnostics`]: crates/netune-diagnostics
[`netune-egress`]: crates/netune-egress
[`netune-tls`]: crates/netune-tls
[`netune-webtransport`]: crates/netune-webtransport
[`netune`]: crates/netune
[`netune-server`]: crates/netune-server
[`netune-probe`]: crates/netune-probe
