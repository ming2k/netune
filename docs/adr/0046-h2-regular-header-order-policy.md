---
id: ADR-0046
title: "HTTP/2 Regular-Header Order Is a Per-Request Policy"
status: accepted
date: 2026-11-15
scope: [protocol/http2, transport/customizability, trace/model]
superseded_by: null
---

# 0046. HTTP/2 Regular-Header Order Is a Per-Request Policy

- Status: Accepted
- Date: 2026-11-15
- Deciders: Ming Li
- Amends: [ADR-0020](0020-split-multiplexed-profiles.md)
- Related: [ADR-0019](0019-connection-plan-and-wire-profile-registry.md)

---

## Context and Problem Statement

`H2Fingerprint::go()` already reproduces the Go `net/http` connection framing
exactly (measured against the Antigravity CLI's Clearcut traffic), but it
covers only the *pseudo*-header order (`:authority, :method, :path, :scheme`).
For regular headers, `order_request_headers` passes the caller's list through
unchanged — so a netune h2 request presents a *fixed* regular-header order
across every request on a connection.

Go does not have a fixed regular-header order. `net/http` writes regular
headers by iterating a map, so each request emits them in a fresh random order
(captured on the Clearcut path: `content-type, authorization, content-length,
accept-encoding, user-agent`). The fingerprint documentation already states
the conclusion: "there is no stable regular-header ordering to impersonate,
and a stack that emits a *fixed* order is the outlier."

A strict server-side fingerprint (JA4H-class) reads the regular-header order.
The current behaviour is therefore worse than no emulation: it is a
deterministic outlier in the one dimension the connection profile does not
cover.

## Decision Drivers

- The request profile must decide regular-header order as *policy data*, not
  leave it to caller accident.
- Matching a randomized behaviour means matching the distribution, not any
  single capture; the emulation must vary per request.
- Determinism in tests: every wire decision must be reproducible from a seed,
  not from wall-clock entropy ([`INV-TRACE-01`] spirit: no unexplained
  nondeterminism on the wire path).
- No new dependency: the workspace has no `rand` dependency and the PRNG is
  protocol logic, not a domain needing an external crate.

## Considered Options

- Option 1: Preserve caller order (today's behaviour).
- Option 2: Fixed canonical order for all stacks.
- Option 3: A named `RegularHeaderOrder` policy on `H2RequestProfile`, with a
  per-request randomized variant seeded by a caller-supplied value.

## Decision Outcome

Chosen option: "Option 3". `H2RequestProfile` gains a
`regular_header_order` field, breaking the derived structure:

```text
pub enum RegularHeaderOrder {
    /// Emit regular headers in the caller's order, unchanged.
    CallerOrder,
    /// Shuffle regular headers per request (Go map-iteration emulation).
    /// `seed` selects the permutation; the same seed yields the same order.
    GoMapRandom,
    /// Emit regular headers in a fixed declared order.
    Fixed(&'static [&'static str]),
}
```

`order_request_headers` takes the seed as a parameter; the connection carries
a per-connection seed and derives per-request values, so a seeded test
reproduces the exact wire sequence. `H2Fingerprint::go()` selects
`GoMapRandom`; browser profiles keep an explicit policy instead of inheriting
whatever the caller does.

### Honesty boundary: distribution equivalence, not byte equality

Randomizing regular headers makes netune's traffic *indistinguishable in
distribution* from Go's, not equal to any given capture. No single request
matches any single captured request — and Go's own requests have the same
property. Documentation states this explicitly; the claim is on the
distribution, never on individual bytes.

## Invariants & Behavioral Boundaries

- **`[INV-CUSTOM-21]` Regular-Header Order Is Named Policy**: the regular
  (non-pseudo) header order of an h2 request is a named variant of
  `RegularHeaderOrder` on `H2RequestProfile`, never a boolean, never ambient
  caller accident. *Enforced by*: the type and its exhaustive use in
  `H2RequestProfile::order_regular_headers`.

- **`[INV-CUSTOM-22]` The Go Profile Does Not Present a Fixed Order**: a
  request profile named `go-nethttp` emits the application's regular headers
  as a seeded per-request rotation of the caller's order (Go's map-iteration
  model, collapse rule included), followed by the transport-stamped tail in
  Go's order. The seed reproduces the order exactly, the multiset never
  changes, and across a connection the distinct orders vary but never exceed
  the entry count (amended 2026-12-01; see below).
  *Enforced by*: `H2Fingerprint::go()` construction and the seeded-rotation
  tests in `crates/netune-http2` (per-request variation, bounded rotation
  set, collapse rule).

## Consequences

- **Positive**:
  - The h2 request identity no longer contains a deterministic outlier.
  - The policy is testable: a seed reproduces the exact permutation.
- **Negative & Trade-offs**:
  - **Breaking**: `H2RequestProfile` literals and `order_request_headers`
    callers must supply the policy and the seed (the `0.0.x` line is already
    patch-breaking by policy).
  - The emulation is behavioural, not byte-exact: a fingerprinting regime that
    correlates header order *across* requests from one connection may still
    distinguish a seeded PRNG from Go's map iteration with enough samples.
    That limit is stated rather than hidden.

## Rejected Alternatives & Negative Knowledge

### Option 1 (Rejected): preserve caller order

- **Why considered**: zero code change; Go's order is random, so any order is
  "compatible".
- **Why rejected**: a fixed order across requests is the one property Go never
  has; it is a positive fingerprint signal, and the crate's own documentation
  already declared it the outlier.

### Option 2 (Rejected): fixed canonical order for all stacks

- **Why considered**: simplest policy, no PRNG.
- **Why rejected**: same failure as Option 1, with the order now canonically
  netune's instead of the caller's; and it erases the `CallerOrder` case where
  a caller genuinely wants exact control (raw headers remain the final word).

## Links

- Related ADRs: [ADR-0019](0019-connection-plan-and-wire-profile-registry.md),
  [ADR-0020](0020-split-multiplexed-profiles.md)
- Tests: `crates/netune-http2/src/fingerprint.rs`

## Amendment (2026-12-01): provenance-exact stamping, verified against a real Go runtime

Two further approximations were closed on the same day, and the result is
now differential-tested against a real Go toolchain.

**1. Provenance.** The tail pins *headers the transport stamped itself*, not
*header names*. Go keeps the two apart: an application-set `user-agent` or
`accept-encoding` is an ordinary map entry (it participates in the map
iteration), while the transport's own default `user-agent`, the
`accept-encoding: gzip` it offers when the application named none, and the
`content-length` it computes (ignoring any application-set value) go into
the fixed tail. `netune::Request` therefore carries a
`transport_stamped` provenance list, populated where the client stamps
(`follow`'s default user-agent), and the HTTP/2 wire path applies Go's
stamping rules itself: it replaces an application-set `content-length`
with the computed one (Go's `shouldSendReqContentLength`: positive lengths
always, zero only on POST/PUT/PATCH), offers `accept-encoding: gzip` under
the same `ClientConfig::accept_encoding_gzip` predicate as HTTP/1.1 (never
over a caller's encoding, on `HEAD`, or on a `Range` request), and passes
the stamped names to `H2RequestProfile::order_regular_headers`, the one
ordering path the encoder and `H2Fingerprint::order_request_headers` share.
The tail itself is part of the `GoMapRandom` policy, not a separate profile
field that could disagree with it. A tail name the application set is an
ordinary map entry. An explicit `raw_headers` head is never stamped.

**2. The stamping rules themselves were settled empirically, not by
reasoning.** `crates/netune-server/tests/go_h2_oracle.rs`
(`NETUNE_GO_ORACLE=1`, standard-library Go client, HPACK-decoded field
order) pins, per scenario: a bodyless GET carries **no** `content-length`;
an empty POST carries `content-length: 0` as the first tail entry; a
known-length POST carries `content-length: {len}` ahead of
`accept-encoding` and the default `user-agent`; an application-set
`user-agent`/`accept-encoding` stays in the map (observed as a rotation of
the app's insertion order) and the transport adds **no second**
`accept-encoding`. The same capture re-verified the connection half of
`H2Fingerprint::go()` against the live runtime: SETTINGS `(2,0), (4,4194304),
(5,1048576), (6,10485760)` in Go's `writeSettings` order plus the 1 GiB
connection `WINDOW_UPDATE`.

The residual on the tail side shrinks to its true remainder: a caller that
wants its own `user-agent`/`accept-encoding` treated as transport-stamped
models a different identity and should keep the default stamping — the
provenance is now a first-class, inspectable fact
(`Request::transport_stamped()`), not an inference.

[`Request::transport_stamped`]: ../../crates/netune/src/exchange.rs

### The rotation set (same day)

The map order was a second approximation, closed alongside the tail. The
original emulation shuffled the map headers with a seeded Fisher-Yates — an
arbitrary permutation. Go's map iterator does not produce arbitrary
permutations. A map of up to eight entries is a single eight-slot group
(Swiss-table `internal/runtime/maps` since go1.24; one bucket of the earlier
`runtime/map.go`, whose growth is likewise guarded past eight keys).
Insertion with no deletions fills slots `0..n-1` in key order, and each
iterator draws one random offset `o` in `0..8` and visits slots
`(o + i) % 8`, skipping empty ones — so **the emitted order is a rotation of
the insertion order by `o`, collapsing to rotation 0 when `o >= n`** (the
scan crosses empty slots before wrapping). The boundary and the collapse
rule are verified against a real Go runtime (go1.27.4): a fresh four-key header
map iterated 400 times yields exactly 4 distinct orders — all rotations of
the insertion order, rotation 0 dominating; eight keys yield exactly 8;
nine keys yield 326 distinct orders in 400 iterations.

That structure is fingerprint-relevant: within one process the set of
possible orders is at most `n` rotations of one fixed base — never the `n!`
permutations a shuffle produces — so a regime correlating header order
across requests from one connection can distinguish an arbitrary shuffler
from Go by order-set size alone. `GoMapRandom` therefore rotates a fixed
base (the caller's order, the stand-in for the app's insertion order) by an
offset drawn the way Go draws it: uniform over `0..8` from a splitmix64
stream, with the same collapse rule. This is byte-exact for maps of up to
eight entries — the counts the Go lanes actually carry — and structurally
faithful beyond: for nine or more entries Go partitions keys across groups
by its per-process hash seed, which no external observer can reproduce, so
netune keeps the one-bucket rotation and states the grouping limit.

`[INV-CUSTOM-22]` is restated accordingly: the per-request order is a seeded
rotation of the caller's order (reproducible, multiset-preserving), the
distinct-order set across a connection is bounded by the entry count, and
the collapse rule is part of the contract. The original "different orders
with probability 1" claim was wrong under the collapse rule and is retired.

The HTTP/1.1 side gains the matching exactness the same day:
`H1WireProfile` gains a `CallerHeaderSort` policy, and
`H1WireProfile::antigravity_cli()` selects
`CallerHeaderSort::CanonicalKey`, reproducing Go `Header.writeSubset`'s rule
(caller's own headers sorted by canonical key) for every header the profile
does not pin. Previously unnamed caller headers kept caller-relative order —
an order a Go transport cannot produce once a connection carries custom
endpoint headers.
