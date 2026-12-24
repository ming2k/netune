# Migrating from 0.1.4 to 0.2.0

Upgrade all workspace dependencies together. The Stable API changes affect
HTTP/2 session users and code that changes a collector's trace id.

## Join requests to connections

Remove calls to `TraceCollector::set_trace_id`. A connection keeps its own
`IngressTrace.meta.id` even when requests carry different upstream ids.
Configure `ServerConfig::with_trace_propagation` with
`TracePropagation::Header("x-trace-id")` and install a `TraceObserver`.
Read the peer's value from each `ExchangeRecord.trace_id`. Treat it as
untrusted input. The event-only `SinkObserver` forwards connection metadata.

Use `trace.totals` for lifetime counts and `trace.records` for recent
outcomes. A completed response includes HTTP error statuses. At close,
`admitted = completed + failed + cancelled`. Rejected requests never
acquired an exchange slot. The event log and terminal records can wrap
independently. See [ingress traces](../how-to/serve-http.md#6-what-the-trace-tells-you).

## Update HTTP/2 integrations

| Previous use | Required change |
| :--- | :--- |
| A `ServerSessionConfig` struct literal | Set `max_requests` or start with `ServerSessionConfig::for_ingress()` and call `with_max_requests`. The standalone codec defaults to `u32::MAX`. |
| A match on `StreamEvent::ResponseEnd` | Match `ResponseEnd { payload }` for the total payload written, or `ResponseEnd { .. }` to ignore it. |
| An exhaustive `StreamEvent` match | Handle `Refused` as a pre-dispatch rejection. |
| An exhaustive `H2ResponseBody` match | Handle `CheckedStream`. Its producer sends `Some(bytes)` for data and an explicit `None` for success. Closing without that marker resets the stream. |

`H2Body` and `H2Request` no longer implement `UnwindSafe` or `RefUnwindSafe`.
If your code requires these bounds, keep the live request and its stream
channels outside the panic boundary. Pass owned application data into the
operation that may panic.

## Update Preview HTTP/3 plans

`PlannedTransport::Http3.quic` now holds an `Arc<QuicProfile>`. Code building
a plan directly can call `QuicProfileRegistry::resolve_shared`. Plans sharing
the same registration reuse its ALPN and transport parameters. Replacing a
registration leaves existing plans unchanged. The borrowed views returned by
`ConnectionPlan::h3_plan()` and `QuicProfileRegistry::resolve` are unchanged.

## Review handler assumptions

- For ordinary HTTP/2 and HTTP/3 requests, route on the path and query.
  Read the authority from Host. `BodyKind::StreamEnd` indicates stream
  framing. Read trailers once with `RequestBody::take_trailers()` after EOF.
- Budget body reads from head completion. Processing time between reads
  counts. A failed read can override the response returned by the handler.
- The listener admits up to 1,024 simultaneous exchanges and charges collected
  payloads against a shared 256 MiB limit through the last clone. Use
  `with_exchange_limits` to tune both. The default 1,000-request quota now
  applies to every HTTP version. See [server bounds](../how-to/serve-http.md#4-the-bounds-and-what-each-one-stops).
