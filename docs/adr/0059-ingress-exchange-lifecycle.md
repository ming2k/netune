---
id: ADR-0059
title: "Connection Identity and Exchange Lifetime"
status: accepted
date: 2026-12-24
scope: [transport/ingress, trace/identity]
superseded_by: null
---

# 0059. Connection Identity and Exchange Lifetime

- Status: Accepted
- Date: 2026-12-24
- Deciders: netune maintainers
- Amends: [ADR-0042](0042-trace-identity-and-sink-context.md), [ADR-0058](0058-ingress-dispatch.md)

## Context and Problem Statement

A connection can carry unrelated callers. Replacing its id with a request
header overwrote earlier identities. Counting response events after the
connection closed lost completions when the ring wrapped. Connection limits
alone also allowed one multiplexed connection to start many handlers.

## Decision Drivers

Keep observability optional, retain accurate lifetime totals, and align
capacity release with the end of transport work. Preserve independent
progress for requests sharing a connection.

## Considered Options

1. Reconstruct requests from an arbitrarily large event ring.
2. Give every request an independent recorder and resource pool.
3. Let the connection track admission and terminal outcomes under listener limits.

## Decision Outcome

Choose option 3. Each listener owns independent semaphores for live exchanges
and collected payload. Admission is nonblocking. A slot follows the response
through its final write or stream termination. H1 rejects with 503 and closes,
H2 refuses the stream and H3 uses H3_REQUEST_REJECTED. The per-connection quota
counts admissions. Pending H3 head reads have a separate per-connection bound.

The listener owns connection admission, task failure reporting and a single
drain deadline for each shutdown. TCP releases its listening socket before
drain. QUIC keeps the endpoint alive until accepted streams finish or the
deadline expires. Ready task completions take priority over new accepts so
a busy listener can reclaim finished tasks continuously.
`drain_expires_once_and_releases_the_connection` checks forced shutdown with
a paused clock.

The connection owns a generated id, an active table and lifetime counters.
At admission it records an ordinal, wire stream when present, event key and
optional propagated id. At termination it removes the entry once. A single
owner publishes the report on drop, including forced shutdown. The event
ring and the recent completion queue each have their own retention up to
`trace_capacity`. Timings continue to come solely from recorded events.

### Invariants & Behavioral Boundaries

- `[INV-SERVER-28]` At report time admitted equals completed plus failed plus
  cancelled. Refusals consume no slot. Verified by
  `abort_releases_listener_capacity_and_publishes_once` and
  `a_tiny_ring_cannot_change_completed_exchange_counts`.
- `[INV-SERVER-29]` Collection reserves payload bytes before copying each chunk.
  The last shared buffer owner releases the reservation. Verified by
  `buffered_capacity_follows_the_last_bytes_clone`.

### Consequences

A complete HTTP error response counts as completed. A dropped response counts
as cancelled unless a transport failure was observed. Collection can return
503 after a partial read. Streaming, application copies, allocator overhead
and protocol receive windows require separate capacity planning. TCP and QUIC
listeners have separate budgets even when built from the same configuration.

## Rejected Alternatives & Negative Knowledge

### Replay from the ring

Any fixed size can evict an earlier completion. Unbounded retention makes
memory proportional to the duration of a busy connection.

### Independent request pools

A per-request pool fails to bound aggregate collection. Waiting for more
permits while holding a partial body can deadlock concurrent collectors.
A separate recorder also requires merging socket events shared by all streams.

## Links

- [HTTP/2 session ownership](0012-http2-ingress.md)
- [HTTP/3 admission](0025-h3-ingress-peer-transport.md)
