---
id: ADR-0058
title: "One Ingress Dispatch Boundary"
status: accepted
date: 2026-12-24
scope: [transport/ingress, trace/ingress]
superseded_by: null
---

# 0058. One Ingress Dispatch Boundary

- Status: Accepted
- Date: 2026-12-24
- Deciders: netune maintainers
- Amends: [ADR-0011](0011-server-side-ingress-transport.md), [ADR-0012](0012-http2-ingress.md), [ADR-0025](0025-h3-ingress-peer-transport.md)

## Context and Problem Statement

Three adapters called the same application interface with different guarantees.
H2 recorded handler entry on stream zero and completion twice. H1 and H3
renewed the upload clock on every read. H2 exposed the body channel directly.
The client already separates exchange policy from its wire adapters. Ingress
needs the same separation inside its own orchestrator.

## Decision Drivers

- Preserve streaming and backpressure.
- Attribute application work to the request that caused it.
- Keep connection reuse and flow control in the protocol implementation.

## Considered Options

1. Duplicate checks and events in each adapter.
2. Buffer each request before invoking application code.
3. Bind each validated request to one dispatch and one body budget.

## Decision Outcome

Choose option 3. Adapters validate protocol syntax and supply a decoded source
and exchange identity. Dispatch checks declared size, contains handler construction
and polling, bounds execution and records its outcome. Body events describe
application consumption. H2 session notifications remain available to codec
observers, but the ingress trace has one producer for each application event.

### Ownership of application policy

`Prepared::new` checks CONNECT, Host cardinality and syntax, declared length
and the upload ceiling. It captures the head, trace key and original deadline.
Only this value can invoke the handler through `run`, which consumes it.
H1 can therefore send 100 Continue between validation and dispatch.
The returned budget retains the original decoder state for optional discard.

`Response::for_wire` enforces HEAD and status rules after handler edits.
The multiplexed adapter owns path translation and removes fixed hop-by-hop
fields and fields nominated by every Connection header before H2 or H3
encoding. Each codec retains its own framing and flow control.

### Handler vocabulary

Keep the existing shared head types and re-exports. Moving them to another
crate would add a public dependency without changing the adapter boundary.
H2 and H3 expose path and query as origin form, preserve the authority in
Host and use `BodyKind::StreamEnd` for stream framing. An HTTP/1 writer refuses
that framing. Trailers are accessible separately after body EOF.

### Invariants & Behavioral Boundaries

- `[INV-SERVER-26]` One dispatch owns each handler span. The H2 loopback test
  checks both endpoints and body events on the same nonzero stream.
- `[INV-SERVER-27]` One cumulative byte limit and absolute read deadline
  govern the request body. The shared reader checks before delivery, latches
  failure and preserves the deadline through H1 discard. Unit tests use a
  controlled clock and fragmented input.

### Consequences

Slow application processing between reads counts toward the body deadline.
An application can reply without consuming the upload. Only H1 needs to
discard the remaining bytes before connection reuse. Streaming applications
can observe a valid prefix before a later read fails.

## Rejected Alternatives & Negative Knowledge

### Separate implementations

Local changes were small, but each new transport had to reproduce timing,
diagnostic and failure semantics. H2 lost its start event during trace splitting.

### Buffer before dispatch

Pre-reading allows complete validation but delays early responses and costs
up to the body limit per concurrent request. It also removes application
backpressure from the receive path.

## Links

- [Client exchange boundary](0050-request-level-exchange-seam-and-mock-transport.md)
- [Ingress framing limits](0014-request-validation-before-dispatch.md)
