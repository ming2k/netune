---
id: ADR-0057
title: "A Peer Stream Reset Is a Typed, Caller-Retryable Failure; Multiplexed Requests Carry No Connection-Specific Fields"
status: accepted
date: 2026-11-30
scope: [transport/replay, protocol/http2, protocol/http3, observability/diagnostics]
superseded_by: null
---

# 0057. A Peer Stream Reset Is a Typed, Caller-Retryable Failure; Multiplexed Requests Carry No Connection-Specific Fields

- Status: Accepted
- Date: 2026-11-30
- Deciders: Ming Li
- Amends: [ADR-0052](0052-replay-and-exchange-bounds.md),
  [ADR-0053](0053-unified-multiplexed-protocols-and-pool-governance.md)

---

## Context and Problem Statement

A consumer streaming from a Cloudflare-fronted API received
`RST_STREAM(PROTOCOL_ERROR)` before the response head on stream 31 of a
healthy pooled connection, and later on stream 401 of another. The requests
before them on the same connections were identical in shape and succeeded.

The HTTP/2 wire mapping turned every reset other than `REFUSED_STREAM` into
`NetError::Protocol`: terminal, and recorded as `NET-E-HTTP2-PROTOCOL` with a
terminal verdict. Three defects followed:

1. **Wrong verdict.** A reset judges one stream on a live connection. A fresh
   attempt carries a different stream and often a different connection, yet
   the caller was told retrying was pointless, so its retry budget never
   applied.
2. **Wrong code.** One code covered "netune detected a violation", "the peer
   detected one", and "the peer reset a stream". An operator could not tell
   whose fault a failure was. Every recorded HTTP/2 failure also carried a
   terminal verdict, including the replayable `GOAWAY` and `REFUSED_STREAM`
   ones, which contradicted the error the caller received.
3. **Unreadable message.** `reset with error code 1` named no RFC 9113 code.

The audit also found a latent wire defect. `request_parts`, which builds the
field section for both HTTP/2 and HTTP/3, forwarded connection-specific fields
(`connection`, `keep-alive`, `proxy-connection`, `transfer-encoding`,
`upgrade`, and `te` other than `trailers`). RFC 9113 §8.2.2 requires a peer to
treat such a request as malformed, which is the same `PROTOCOL_ERROR` reset.
The HTTP/3 encoder rejects them locally, so a consumer whose HTTP/1.1 identity
legitimately sends `Connection: keep-alive` fails outright the first time a
target negotiates h2 or h3.

## Decision Drivers

- A retry verdict states whether another attempt could succeed, not who is
  to blame.
- Transparent replay stays exactly as narrow as ADR-0052 made it.
- The recorded diagnostic and the returned error never disagree.
- One protocol's legitimate fields never make another protocol's request
  malformed.

## Considered Options

- Option 1: Keep resets terminal; callers parse the message to retry.
- Option 2: Replay resets transparently inside the transport.
- Option 3: Type the reset, mark it caller-retryable, never replay it, and
  drain the session on `PROTOCOL_ERROR`.

## Decision Outcome

Chosen option: "Option 3".

**Typed reset.** A peer `RST_STREAM` with any code other than a pre-head
`REFUSED_STREAM` becomes
`NetError::StreamReset { stream_id, code, before_head }`. It is recorded as
`NET-E-HTTP2-STREAM-RESET` (class `reset`, phase `http2`). It is retryable
except for `HTTP_1_1_REQUIRED`, which no further HTTP/2 attempt can satisfy.
It is never a stale-connection signature, so `may_replay` never re-sends it:
the peer may have processed the stream, and only the caller knows what a
duplicate costs. That is the ADR-0052 contract applied to one more failure
shape.

**Drain on `PROTOCOL_ERROR`.** A peer that resets a stream with
`PROTOCOL_ERROR` has judged something this connection carried as malformed.
`H2ClientSession` stops admitting streams, lets in-flight streams finish, and
exits when the last one does. This is the same `draining` state a `GOAWAY`
sets, so a caller's retry lands on a fresh connection. Other reset codes are
stream-scoped and leave the session usable.

**One source for the record.** `h2_error_traced` maps first and derives the
record's code, phase and verdict from the mapped `NetError`. Locally detected
codec violations stay `NET-E-HTTP2-PROTOCOL` / terminal. GOAWAY and
`REFUSED_STREAM` refusals are `NET-E-HTTP2-REFUSED` / retryable. Transport
I/O keeps its own code.

**Readable codes.** `netune_http2::error_code::{name, describe}` render
`PROTOCOL_ERROR (0x1)`. `H2Error` and `NetError` messages use them. Diagnostic
fields stay numeric for machines.

**No connection-specific fields on multiplexed requests.** `request_parts`
drops `connection`, every field its tokens nominate, `keep-alive`,
`proxy-connection`, `transfer-encoding`, `upgrade`, and `te` unless it is
exactly `trailers`. HTTP/1.1 heads are untouched, so a fingerprint that needs
these fields keeps them where they are legal. Non-UTF-8 field values are
carried lossily instead of being replaced by an empty string.

### Invariants & Behavioral Boundaries

- `[INV-TRANSPORT-16]` A peer stream reset is a typed `NetError::StreamReset`,
  retryable by the caller (except `HTTP_1_1_REQUIRED`) and never replayed by
  the transport. A `PROTOCOL_ERROR` reset drains its session without failing
  in-flight siblings. *Enforced by*:
  `inv_transport_16_a_peer_reset_before_the_head_is_typed_and_caller_retryable`,
  `inv_transport_16_http_1_1_required_is_the_one_terminal_reset`,
  `inv_transport_06_a_bare_post_is_not_replayed_on_a_stale_socket` (reset
  cases),
  `inv_transport_16_a_protocol_error_reset_drains_the_session_but_spares_in_flight_streams`,
  `any_other_reset_leaves_the_session_usable`.
- `[INV-TRANSPORT-17]` An HTTP/2 or HTTP/3 request never carries a
  connection-specific field. *Enforced by*:
  `inv_transport_17_connection_specific_fields_never_reach_a_multiplexed_request`.

### Consequences

- **Positive**: transient edge resets are absorbed by the caller's retry
  policy; diagnostics say which side failed and why; requests built for
  HTTP/1.1 identities are valid on h2 and h3.
- **Negative & Trade-offs**: a server that deterministically resets a
  malformed request is retried until the caller's budget runs out. The drain
  guarantees each retry is a fresh connection, and the distinct code makes
  the loop visible. A consumer that matched `NetError::Protocol` for resets
  must match `NetError::StreamReset` instead.

## Rejected Alternatives & Negative Knowledge

### Option 1 (Rejected)

- **Why considered**: no API change.
- **Why rejected**: a terminal verdict for a transient condition is a wrong
  answer, and parsing message text is exactly what typed errors exist to
  prevent.

### Option 2 (Rejected)

- **Why considered**: it hides the most failures.
- **Why rejected**: only `REFUSED_STREAM` and streams above a `GOAWAY`'s last
  stream ID prove the peer did not process the request (RFC 9113 §8.7).
  Replaying any other reset could duplicate a non-idempotent side effect,
  which ADR-0052 forbids.

### Never-indexed HPACK literals for credentials (Rejected)

- **Why considered**: RFC 7541 §7.1.3 recommends them for `authorization` and
  `cookie`.
- **Why rejected**: the impersonated Go `net/http` encoder indexes them, so
  the change alters wire identity. The compression side channel it closes
  needs attacker-controlled input on the same connection, which egress to a
  chosen origin does not offer. It played no part in this failure.

## Links

- Related ADRs: [ADR-0052](0052-replay-and-exchange-bounds.md),
  [ADR-0053](0053-unified-multiplexed-protocols-and-pool-governance.md),
  [ADR-0041](0041-diagnostic-spine-side-table.md)
- RFC 9113 §5.4.2, §7, §8.2.2, §8.7; RFC 9114 §4.2; RFC 9110 §7.6.1
