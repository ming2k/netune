//! Akamai HTTP/2 fingerprinting and browser impersonation profiles.
//!
//! Web Application Firewalls (WAFs) and bot-management services (Cloudflare,
//! Akamai, DataDome) inspect the initial HTTP/2 negotiation signature:
//! 1. The exact sequence and values of the initial `SETTINGS` frame.
//! 2. The initial connection-level `WINDOW_UPDATE` increment.
//! 3. The ordering of HTTP/2 pseudo-headers (`:method`, `:authority`, `:scheme`, `:path`).
//! 4. Stream priority dependencies and headers framing flags.
//!
//! [`H2Fingerprint`] is a pure declarative model allowing exact replication of
//! major modern browser fingerprints.

use crate::frame::*;

/// Declared HTTP/2 pseudo-header order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PseudoHeaderOrder {
    /// Chrome / Chromium: `:method`, `:authority`, `:scheme`, `:path`.
    MethodAuthoritySchemePath,
    /// Firefox: `:method`, `:path`, `:authority`, `:scheme`.
    MethodPathAuthorityScheme,
    /// Safari: `:method`, `:scheme`, `:authority`, `:path`.
    MethodSchemeAuthorityPath,
    /// Go `net/http` (golang.org/x/net/http2): `:authority`, `:method`, `:path`,
    /// `:scheme`. Go writes `:authority` first — the one major stack that does —
    /// which makes the pseudo-header order alone a Go marker.
    AuthorityMethodPathScheme,
    /// Custom explicit order.
    Custom(&'static [&'static str]),
}

/// How regular (non-pseudo) headers are ordered within a HEADERS block
/// ([ADR-0046](https://github.com/ming2k/netune/blob/main/docs/adr/0046-h2-regular-header-order-policy.md)).
///
/// The order is named policy, never ambient caller accident
/// (`[INV-CUSTOM-21]`). Note the honesty boundary for [`RegularHeaderOrder::GoMapRandom`]:
/// the rotation model reproduces Go's *structure* — a fixed per-process
/// base order and a bounded rotation set — and is byte-exact for maps
/// small enough to hold in one bucket (≤8 entries, verified against a real
/// Go runtime); bucket *grouping* for
/// larger maps depends on Go's per-process hash seed, which is
/// unobservable. The transport-stamped tail (see
/// [`H2RequestProfile::order_regular_headers`]) is exact, not sampled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegularHeaderOrder {
    /// Emit regular headers in the caller's order, unchanged. The right
    /// policy for a stack with a fixed, fingerprintable order the caller
    /// controls explicitly (browsers), and the escape hatch for a caller
    /// that wants exact control.
    CallerOrder,
    /// Vary regular headers per request, emulating Go `net/http`'s
    /// map-iteration order. Go's iterator draws one random offset per request
    /// and walks slots from it, so the emitted order is a
    /// **rotation of the insertion order** (collapsing to the insertion
    /// order itself when the offset lands past the entry count) — the
    /// per-request variation is a bounded rotation set, never an arbitrary
    /// permutation. The seed is the connection's header-order seed mixed
    /// with the stream id, so two requests on one connection can present
    /// different rotations (`[INV-CUSTOM-22]`). The same seed yields the
    /// same order: every wire decision is reproducible.
    ///
    /// The policy also carries Go's transport-stamped tail: the headers Go's
    /// transport writes itself (`internal/httpcommon.EncodeHeaders`) follow
    /// the map in a fixed order — `content-length`, `accept-encoding`,
    /// `user-agent` — and are never rotated.
    GoMapRandom,
    /// Emit regular headers in a fixed declared order; headers not named in
    /// the list keep their relative order after the named ones.
    Fixed(&'static [&'static str]),
}

impl PseudoHeaderOrder {
    /// Return the list of pseudo-header names in order.
    pub fn names(&self) -> &'static [&'static str] {
        match self {
            Self::MethodAuthoritySchemePath => &[":method", ":authority", ":scheme", ":path"],
            Self::MethodPathAuthorityScheme => &[":method", ":path", ":authority", ":scheme"],
            Self::MethodSchemeAuthorityPath => &[":method", ":scheme", ":authority", ":path"],
            Self::AuthorityMethodPathScheme => &[":authority", ":method", ":path", ":scheme"],
            Self::Custom(list) => list,
        }
    }
}

/// The connection-fixed half of an HTTP/2 identity.
///
/// This is what a peer observes during the preface and SETTINGS exchange, and
/// therefore what can make two HTTP/2 connections non-interchangeable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2ConnectionProfile {
    /// Name of the connection profile (e.g. "chrome-130", "go-nethttp").
    pub name: &'static str,
    /// In-order initial SETTINGS key-value parameters.
    pub settings: Vec<(u16, u32)>,
    /// Connection-level initial WINDOW_UPDATE size increment.
    pub initial_connection_window_update: Option<u32>,
    /// Header Table Size advertised to the peer's HPACK encoder.
    pub header_table_size: u32,
    /// Whether to send connection preface with priority frames.
    pub send_priority_frames: bool,
}

/// The request-fixed half of an HTTP/2 identity.
///
/// Pseudo-header and regular-header order change one HEADERS block, not the
/// connection. They must not key a pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2RequestProfile {
    /// Human-readable profile name.
    pub name: &'static str,
    /// Pseudo-header emission order for `HEADERS`.
    pub pseudo_headers_order: PseudoHeaderOrder,
    /// How regular (non-pseudo) headers are ordered (`[INV-CUSTOM-21]`).
    pub regular_header_order: RegularHeaderOrder,
}

/// The headers Go's transport stamps after the application's header map, in
/// Go's order (`internal/httpcommon.EncodeHeaders`): the computed
/// `content-length`, the `accept-encoding: gzip` offer, and the default
/// `user-agent`. Part of [`RegularHeaderOrder::GoMapRandom`]'s contract.
pub(crate) const GO_TRANSPORT_TAIL: &[&str] = &["content-length", "accept-encoding", "user-agent"];

impl H2RequestProfile {
    /// Construct a custom HTTP/2 request header-ordering profile.
    pub const fn new(
        name: &'static str,
        pseudo_headers_order: PseudoHeaderOrder,
        regular_header_order: RegularHeaderOrder,
    ) -> Self {
        Self {
            name,
            pseudo_headers_order,
            regular_header_order,
        }
    }

    /// Order one request's regular (non-pseudo) headers by this profile's
    /// [`RegularHeaderOrder`] policy — the single ordering path the session
    /// encoder and [`H2Fingerprint::order_request_headers`] share.
    ///
    /// `stamped` names the headers the *transport* wrote for this request
    /// (Go: the `content-length` it computed, the `accept-encoding: gzip` it
    /// offered, the default `user-agent` it supplied). Under
    /// [`RegularHeaderOrder::GoMapRandom`] those that belong to Go's
    /// transport tail are pinned after the map, in Go's order, and never
    /// rotated; a tail name the *application* set is an ordinary map entry
    /// and rotates like any other. Absent names are skipped — Go writes only
    /// what it has. The other policies model stacks without such a tail and
    /// ignore `stamped`.
    ///
    /// `seed` is the request seed: the connection's header-order seed mixed
    /// with the stream id (`seed ^ stream_id`), so requests on one connection
    /// vary and a fixed seed reproduces the exact order (`[INV-CUSTOM-22]`).
    pub fn order_regular_headers<'a, S: AsRef<str>>(
        &self,
        extra_headers: &'a [(String, String)],
        stamped: &[S],
        seed: u64,
    ) -> Vec<(&'a str, &'a str)> {
        let mut regular: Vec<(&'a str, &'a str)> = extra_headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str()))
            .collect();
        match self.regular_header_order {
            RegularHeaderOrder::CallerOrder => {}
            RegularHeaderOrder::GoMapRandom => {
                // Extract the tail by *ordered* removal so the remainder keeps
                // the caller's relative order (a `swap_remove` would permute
                // it and break the rotation semantics), rotate the remainder
                // like Go's map iterator, then re-attach the tail.
                let mut tail = Vec::with_capacity(GO_TRANSPORT_TAIL.len());
                for tail_name in GO_TRANSPORT_TAIL {
                    if !stamped
                        .iter()
                        .any(|name| name.as_ref().eq_ignore_ascii_case(tail_name))
                    {
                        continue;
                    }
                    if let Some(index) = regular
                        .iter()
                        .position(|(name, _)| name.eq_ignore_ascii_case(tail_name))
                    {
                        tail.push(regular.remove(index));
                    }
                }
                rotate_like_go_map(&mut regular, seed);
                regular.extend(tail);
            }
            RegularHeaderOrder::Fixed(names) => {
                regular.sort_by_key(|(name, _)| {
                    names
                        .iter()
                        .position(|candidate| candidate.eq_ignore_ascii_case(name))
                        .unwrap_or(names.len())
                });
            }
        }
        regular
    }
}

/// A connection profile paired with the request profile it normally uses.
///
/// The pair is a convenience for presets. The connection half keys the pool;
/// the request half can be applied per exchange without opening a new socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H2Fingerprint {
    /// Connection-scoped SETTINGS and initial window profile.
    pub connection: H2ConnectionProfile,
    /// Per-request header-ordering profile.
    pub request: H2RequestProfile,
}

impl H2Fingerprint {
    /// Modern Chromium baseline (Chrome 130+).
    ///
    /// Akamai H2 Hash: `1:65536,2:0,3:1000,4:6291456,6:262144|15663105|0|m,a,s,p`
    pub fn chrome() -> Self {
        Self {
            connection: H2ConnectionProfile {
                name: "chrome-130",
                settings: vec![
                    (SETTING_HEADER_TABLE_SIZE, 65536),
                    (SETTING_ENABLE_PUSH, 0),
                    (SETTING_MAX_CONCURRENT_STREAMS, 1000),
                    (SETTING_INITIAL_WINDOW_SIZE, 6291456),
                    (SETTING_MAX_HEADER_LIST_SIZE, 262144),
                ],
                initial_connection_window_update: Some(15663105),
                header_table_size: 65536,
                send_priority_frames: false,
            },
            request: H2RequestProfile {
                name: "chrome-130",
                pseudo_headers_order: PseudoHeaderOrder::MethodAuthoritySchemePath,
                regular_header_order: RegularHeaderOrder::CallerOrder,
            },
        }
    }

    /// Modern Safari baseline (macOS / iOS Safari 18+).
    ///
    /// Akamai H2 Hash: `2:0,4:2097152,3:100|10485760|0|m,s,a,p`
    pub fn safari() -> Self {
        Self {
            connection: H2ConnectionProfile {
                name: "safari-18",
                settings: vec![
                    (SETTING_ENABLE_PUSH, 0),
                    (SETTING_INITIAL_WINDOW_SIZE, 2097152),
                    (SETTING_MAX_CONCURRENT_STREAMS, 100),
                ],
                initial_connection_window_update: Some(10485760),
                header_table_size: 4096,
                send_priority_frames: false,
            },
            request: H2RequestProfile {
                name: "safari-18",
                pseudo_headers_order: PseudoHeaderOrder::MethodSchemeAuthorityPath,
                regular_header_order: RegularHeaderOrder::CallerOrder,
            },
        }
    }

    /// Modern Firefox baseline (Firefox 132+).
    ///
    /// Akamai H2 Hash: `1:65536,4:131072,5:16384|12517377|0|m,p,a,s`
    pub fn firefox() -> Self {
        Self {
            connection: H2ConnectionProfile {
                name: "firefox-132",
                settings: vec![
                    (SETTING_HEADER_TABLE_SIZE, 65536),
                    (SETTING_INITIAL_WINDOW_SIZE, 131072),
                    (SETTING_MAX_FRAME_SIZE, 16384),
                ],
                initial_connection_window_update: Some(12517377),
                header_table_size: 65536,
                send_priority_frames: true,
            },
            request: H2RequestProfile {
                name: "firefox-132",
                pseudo_headers_order: PseudoHeaderOrder::MethodPathAuthorityScheme,
                regular_header_order: RegularHeaderOrder::CallerOrder,
            },
        }
    }

    /// The Go `net/http` client identity (`golang.org/x/net/http2`).
    ///
    /// Live-captured from Google Antigravity CLI 1.5.3 (`agy`, Go 1.28),
    /// re-verified on 1.5.9 (2026-11) and **re-verified on 1.5.12
    /// (2026-11-19, decrypted MITM)**: as of 1.5.12 this framing is what the
    /// CLI's *h2* connections put on the wire — Clearcut telemetry to
    /// `play.googleapis.com` and the auto-updater on `*.run.app`. The unary
    /// Cloud Code API and the model-streaming lane
    /// (`v1internal:streamGenerateContent?alt=sse`) are **HTTP/1.1** in this
    /// lineage and never reach this fingerprint. The values are
    /// `golang.org/x/net/http2` defaults, not the CLI's:
    ///
    /// - `SETTINGS`: `ENABLE_PUSH=0`, `INITIAL_WINDOW_SIZE=4194304`,
    ///   `MAX_FRAME_SIZE=1048576`, `MAX_HEADER_LIST_SIZE=10485760` — in that
    ///   order, which is Go's `writeSettings` order (1.5.12 capture: exact).
    /// - connection `WINDOW_UPDATE` of `1073741824` (Go's 1 GiB transport cap;
    ///   1.5.12 capture: exact).
    /// - no `HEADER_TABLE_SIZE` setting (HPACK decoder table stays the 4096
    ///   default) and no `MAX_CONCURRENT_STREAMS` (Go never sends it).
    /// - no PRIORITY frames (Go never sends them; 1.5.12 capture:
    ///   `HEADERS` flags `0x4`/`0x5`, no priority bits).
    /// - pseudo-headers in Go's order: `:authority`, `:method`, `:path`,
    ///   `:scheme` (Go `internal/httpcommon.EncodeHeaders`; 1.5.12 capture:
    ///   exact).
    /// - **regular headers follow Go's map-iteration model per request**
    ///   ([`RegularHeaderOrder::GoMapRandom`]): Go iterates the caller's
    ///   `http.Header` map for the application's own headers, and its
    ///   iterator walks the map's cells from a per-request random offset —
    ///   so the order is a rotation of a fixed base, varying per request,
    ///   not an arbitrary permutation. The headers the transport stamps are
    ///   **not** part of that map: Go's `EncodeHeaders` writes
    ///   `content-length`, then `accept-encoding: gzip`, then the default
    ///   `user-agent` in a fixed tail after the map, and this profile pins
    ///   exactly that tail (see [`H2RequestProfile::order_regular_headers`])
    ///   — a stamped header is never rotated, and absent names are skipped. (A Go
    ///   application that sets its own `accept-encoding` or `user-agent`
    ///   would put those in the map instead; such a caller models a different
    ///   identity and should register a custom request profile.) The request
    ///   seed is the connection's header-order seed mixed with the stream
    ///   id, so the sequence is reproducible from a fixed seed. The model is
    ///   byte-exact for maps of up to eight entries (verified against a real
    ///   Go runtime) — the counts the Go lanes
    ///   actually carry — and structurally faithful beyond.
    ///
    /// Akamai H2 Hash: `2:0,4:4194304,5:1048576,6:10485760|1073741824|0|a,m,p,s`
    pub fn go() -> Self {
        Self {
            connection: H2ConnectionProfile {
                name: "go-nethttp",
                settings: vec![
                    (SETTING_ENABLE_PUSH, 0),
                    (SETTING_INITIAL_WINDOW_SIZE, 4_194_304),
                    (SETTING_MAX_FRAME_SIZE, 1_048_576),
                    (SETTING_MAX_HEADER_LIST_SIZE, 10_485_760),
                ],
                initial_connection_window_update: Some(1_073_741_824),
                header_table_size: 4096,
                send_priority_frames: false,
            },
            request: H2RequestProfile {
                name: "go-nethttp",
                pseudo_headers_order: PseudoHeaderOrder::AuthorityMethodPathScheme,
                regular_header_order: RegularHeaderOrder::GoMapRandom,
            },
        }
    }

    /// Order the pseudo-headers and regular headers of one request according
    /// to this fingerprint's policy.
    ///
    /// `seed` is the request seed (see
    /// [`H2RequestProfile::order_regular_headers`]). Every header in
    /// `extra_headers` that belongs to the profile's transport tail is
    /// treated as transport-stamped — the request a caller composes when it
    /// writes the head explicitly. The client's live wire path passes the
    /// exact provenance instead.
    pub fn order_request_headers<'a>(
        &self,
        method: &'a str,
        authority: &'a str,
        scheme: &'a str,
        path: &'a str,
        extra_headers: &'a [(String, String)],
        seed: u64,
    ) -> Vec<(&'a str, &'a str)> {
        let mut ordered = self.request.pseudo_headers_order.order(&[
            (":method", method),
            (":authority", authority),
            (":scheme", scheme),
            (":path", path),
        ]);
        ordered.extend(
            self.request
                .order_regular_headers(extra_headers, GO_TRANSPORT_TAIL, seed),
        );
        ordered
    }
}

impl PseudoHeaderOrder {
    /// Order the request pseudo-headers by this policy. A custom order that
    /// omits one must not silently drop it: whatever was not named follows in
    /// the input's order.
    pub(crate) fn order<'a>(&self, pseudo: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
        let mut out = Vec::with_capacity(pseudo.len());
        for name in self.names() {
            if let Some((key, value)) = pseudo.iter().find(|(key, _)| *key == *name) {
                out.push((*key, *value));
            }
        }
        for (key, value) in pseudo {
            if !out.iter().any(|(existing, _)| existing == key) {
                out.push((*key, *value));
            }
        }
        out
    }
}

/// Emulate Go's map iteration over the caller's header map.
///
/// Go does not emit an arbitrary permutation. A map of up to eight entries
/// is a single eight-slot group (Swiss-table `internal/runtime/maps` since
/// go1.24; one bucket of the earlier `runtime/map.go`, whose growth is
/// likewise guarded past eight keys). Insertion with no deletions fills
/// slots `0..n-1` in key order, and each iterator draws one random offset
/// `o` in `0..8` and visits slots `(o + i) % 8`, skipping empty ones. The
/// emitted order is therefore a **rotation of the insertion order** by `o`,
/// collapsing to rotation 0 whenever `o >= n` (slots `n..7` are empty and
/// the scan reaches them before wrapping).
///
/// That structure is the fingerprint-relevant property: within one process
/// the set of possible orders is at most `n` rotations of one fixed base
/// order — never the `n!` permutations an arbitrary shuffle produces, so a
/// regime correlating header order across requests can tell the difference.
/// netune therefore rotates a fixed base (the caller's order, the stand-in
/// for the app's insertion order) by an offset drawn the way Go draws it:
/// uniform over `0..8` from a splitmix64 stream, with the same `o >= n`
/// collapse.
///
/// Verified against a real Go runtime (go1.27.4): a fresh four-key header
/// map iterated 400 times
/// yields exactly 4 distinct orders — all rotations of the insertion order,
/// with rotation 0 dominating (the collapse rule); eight keys yield exactly
/// 8; nine keys — one entry past the single group — yield 326 distinct orders in
/// 400 iterations, confirming both the boundary and the collapse.
///
/// Beyond eight entries Go partitions keys across buckets by its
/// per-process hash seed, which no external observer can reproduce; netune
/// keeps the one-bucket rotation for every size — structurally faithful
/// (fixed base, finite rotation set, exact collapse rule) and byte-exact
/// for the header counts the Go-profile lanes actually carry. The limit is
/// stated, not hidden.
fn rotate_like_go_map<T>(items: &mut [T], seed: u64) {
    let state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let cell_offset = (z & 7) as usize;
    let rotation = if cell_offset < items.len() {
        cell_offset
    } else {
        0
    };
    items.rotate_left(rotation);
}

#[cfg(test)]
mod tests;
