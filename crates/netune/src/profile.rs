//! Wire-profile identities: the parts of a request that are chosen, not
//! discovered.
//!
//! A [`ConnectionIdentity`] is fixed at connection establishment. An
//! [`H1WireProfile`] is per request: HTTP/1 header order and casing do not make
//! two sockets interchangeable, so they must not key the pool. An HTTP/2
//! fingerprint is split the same way: SETTINGS and the connection window are
//! connection identity; pseudo-header order is a request profile.
//!
//! The registries are cold-path values. Unknown profile names fail in
//! [`crate::Client::plan`] before a socket is opened.

use std::collections::HashMap;
use std::fmt;

use netune_http1::RequestHead;
use netune_trace::ConnectionIdentity;

use crate::connect::Target;
use crate::error::NetError;
use crate::pool::PoolKey;

/// A stable name for a wire profile.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProfileId(String);

impl ProfileId {
    /// Wrap a profile name string as a [`ProfileId`].
    pub fn new(name: impl Into<String>) -> Self {
        Self(name.into())
    }

    /// Borrow the profile name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl From<&str> for ProfileId {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

/// How an HTTP/1 profile spells header names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderCasing {
    /// Emit header names in canonical lowercase (`content-type`).
    Lowercase,
    /// Emit header names in HTTP/1 Title-Case (`Content-Type`).
    TitleCase,
}

/// How an HTTP/1 profile orders the caller's own headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CallerHeaderSort {
    /// Headers the profile does not name keep the relative order the caller
    /// supplied them in.
    #[default]
    KeepRelativeOrder,
    /// Headers the profile does not name are sorted by canonical header key —
    /// Go `net/http`'s `Header.writeSubset` rule, compared byte-wise on Go's
    /// `CanonicalMIMEHeaderKey` form (not on the lower-cased name: `_`, `^`
    /// and `` ` `` sort between upper- and lower-case letters, so the two
    /// orders differ).
    CanonicalKey,
}

/// A declarative HTTP/1 wire identity.
///
/// `order` is a list of lower-case header names. Headers not named in it keep
/// their relative order after the named ones (or are canonical-key sorted,
/// see [`CallerHeaderSort`]). The profile is applied only when the caller has
/// not already supplied `raw_headers`; an explicit raw head is the caller's
/// final word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H1WireProfile {
    id: ProfileId,
    casing: HeaderCasing,
    order: Vec<String>,
    tail_order: Vec<String>,
    caller_sort: CallerHeaderSort,
}

impl H1WireProfile {
    /// Construct a custom HTTP/1 wire profile.
    pub fn new(
        id: impl Into<ProfileId>,
        casing: HeaderCasing,
        order: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            id: id.into(),
            casing,
            order: order.into_iter().map(Into::into).collect(),
            tail_order: Vec::new(),
            caller_sort: CallerHeaderSort::default(),
        }
    }

    /// Pin headers that belong *after* all unnamed caller headers (for example
    /// transport-stamped `accept-encoding` in Go `net/http`).
    #[must_use]
    pub fn with_tail_order(
        mut self,
        tail_order: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        self.tail_order = tail_order.into_iter().map(Into::into).collect();
        self
    }

    /// Set how headers the profile does not name are ordered.
    #[must_use]
    pub fn with_caller_sort(mut self, caller_sort: CallerHeaderSort) -> Self {
        self.caller_sort = caller_sort;
        self
    }

    /// Borrow the profile's identifier.
    pub fn id(&self) -> &ProfileId {
        &self.id
    }

    /// The project's quiet, lower-case HTTP/1 identity.
    pub fn netune() -> Self {
        Self::new(
            "netune",
            HeaderCasing::Lowercase,
            [
                "host",
                "user-agent",
                "accept",
                "content-type",
                "content-length",
                "connection",
            ],
        )
    }

    /// A browser-shaped title-case identity for the common request headers.
    pub fn browser() -> Self {
        Self::new(
            "browser",
            HeaderCasing::TitleCase,
            [
                "host",
                "user-agent",
                "accept",
                "accept-language",
                "accept-encoding",
                "content-type",
                "content-length",
                "connection",
            ],
        )
    }

    /// Chromium's common HTTP/1.1 request-header order.
    pub fn chrome() -> Self {
        Self::new(
            "chrome",
            HeaderCasing::TitleCase,
            [
                "host",
                "connection",
                "sec-ch-ua",
                "sec-ch-ua-mobile",
                "sec-ch-ua-platform",
                "upgrade-insecure-requests",
                "user-agent",
                "accept",
                "sec-fetch-site",
                "sec-fetch-mode",
                "sec-fetch-user",
                "sec-fetch-dest",
                "referer",
                "accept-encoding",
                "accept-language",
                "cookie",
                "content-type",
                "content-length",
            ],
        )
    }

    /// Go `net/http`'s HTTP/1.1 order, as the shipped `agy` 1.5.12 puts it on
    /// the wire (live capture 2026-11-19, every lane of the CLI; the 1.5.20
    /// bundle re-extraction of 2026-12-01 found the same client unchanged):
    /// `Host`, `User-Agent`, then the automatic `Content-Length` or
    /// `Transfer-Encoding: chunked`, then the caller's own headers, then the
    /// transport-stamped `Accept-Encoding: gzip` last.
    ///
    /// Go's exact rule for the caller's own headers is "sorted by canonical
    /// key" (`Header.writeSubset`), which this profile reproduces: the fixed
    /// list pins the transport-stamped positions, and every caller header it
    /// does not name is sorted by canonical key ([`CallerHeaderSort::
    /// CanonicalKey`]) — the observed sequences for the header sets the CLI's
    /// Cloud Code calls carry (`Authorization`, `Content-Type` sort naturally
    /// in that order) fall out of the same rule.
    pub fn antigravity_cli() -> Self {
        Self::new(
            "antigravity-cli",
            HeaderCasing::TitleCase,
            [
                "host",
                "user-agent",
                "content-length",
                "transfer-encoding",
                "authorization",
                "content-type",
            ],
        )
        .with_tail_order(["accept-encoding"])
        .with_caller_sort(CallerHeaderSort::CanonicalKey)
    }

    /// Apply this profile to `head` in place.
    ///
    /// A head that already carries `raw_headers` is left untouched: the caller
    /// explicitly opted into exact bytes, and a profile must not silently
    /// rewrite them.
    pub fn apply(&self, head: &mut RequestHead) {
        if head.raw_headers.is_some() {
            return;
        }

        let mut entries: Vec<(String, String)> = head
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_ascii_lowercase(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();
        match self.caller_sort {
            CallerHeaderSort::KeepRelativeOrder => {
                entries.sort_by_key(|(name, _)| self.position(name));
            }
            // Go `Header.writeSubset` sorts the caller's own headers by
            // canonical key. The named (transport-stamped) positions are
            // primary; ties — every header the profile does not name — are
            // broken by the key, which is exactly Go's rule for that group.
            CallerHeaderSort::CanonicalKey => {
                entries.sort_by(|a, b| {
                    self.position(&a.0)
                        .cmp(&self.position(&b.0))
                        .then_with(|| go_canonical_key(&a.0).cmp(go_canonical_key(&b.0)))
                });
            }
        }

        head.raw_headers = Some(
            entries
                .into_iter()
                .map(|(name, value)| (self.spell(&name), value))
                .collect(),
        );
    }

    fn position(&self, name: &str) -> (u8, usize) {
        if let Some(pos) = self
            .order
            .iter()
            .position(|candidate| candidate.eq_ignore_ascii_case(name))
        {
            return (0, pos);
        }
        if let Some(pos) = self
            .tail_order
            .iter()
            .position(|candidate| candidate.eq_ignore_ascii_case(name))
        {
            return (2, pos);
        }
        (1, 0)
    }

    fn spell(&self, name: &str) -> String {
        match self.casing {
            HeaderCasing::Lowercase => name.to_ascii_lowercase(),
            HeaderCasing::TitleCase => title_case(name),
        }
    }
}

/// Go `textproto.CanonicalMIMEHeaderKey`'s byte sequence for a header name:
/// the first letter and every letter after `-` upper-cased, the rest
/// lower-cased. A name holding a byte outside Go's token set is returned
/// unchanged by Go and is here too.
fn go_canonical_key(name: &str) -> impl Iterator<Item = u8> + '_ {
    let is_token = name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte));
    let mut upper = true;
    name.bytes().map(move |byte| {
        if !is_token {
            return byte;
        }
        let mapped = if upper {
            byte.to_ascii_uppercase()
        } else {
            byte.to_ascii_lowercase()
        };
        upper = byte == b'-';
        mapped
    })
}

fn title_case(name: &str) -> String {
    // A few names have casing that title-casing cannot infer. They are the
    // headers a browser fingerprint actually cares about.
    match name {
        "sec-ch-ua" => return "Sec-CH-UA".to_string(),
        "sec-ch-ua-mobile" => return "Sec-CH-UA-Mobile".to_string(),
        "sec-ch-ua-platform" => return "Sec-CH-UA-Platform".to_string(),
        "etag" => return "ETag".to_string(),
        "www-authenticate" => return "WWW-Authenticate".to_string(),
        "dnt" => return "DNT".to_string(),
        "accept-ch" => return "Accept-CH".to_string(),
        "te" => return "TE".to_string(),
        "content-md5" => return "Content-MD5".to_string(),
        _ => {}
    }
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

/// How a request relates to HTTP/2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http2Mode {
    /// HTTP/1.1 only.
    Off,
    /// HTTP/2 when the connection negotiates it over ALPN, HTTP/1.1 otherwise.
    Negotiate,
    /// HTTP/2 by prior knowledge: a mandate or an explicit HTTP/2 profile. A
    /// keep-alive HTTP/1.1 connection never serves this request.
    Force,
}

/// Which transport protocol family and resolved protocol profiles a plan carries.
#[derive(Debug, Clone)]
pub enum PlannedTransport {
    /// TCP-based transport (HTTP/1.1 and/or HTTP/2).
    Tcp {
        /// Whether, and how insistently, this request speaks HTTP/2.
        http2: Http2Mode,
        /// Resolved HTTP/2 connection+request fingerprint, when planned.
        #[cfg(feature = "http2")]
        h2: Option<netune_http2::H2Fingerprint>,
        /// The request half, when an H2 connection is planned. Deliberately
        /// separate from `identity`: it changes a HEADERS block, not a socket.
        #[cfg(feature = "http2")]
        h2_request: Option<netune_http2::H2RequestProfile>,
    },
    /// QUIC-based HTTP/3 transport (`--features http3`).
    #[cfg(feature = "http3")]
    Http3 {
        /// Resolved QUIC transport profile.
        quic: std::sync::Arc<netune_quic::profile::QuicProfile>,
        /// Resolved HTTP/3 connection SETTINGS profile.
        settings: netune_http3::H3SettingsProfile,
        /// Resolved HTTP/3 per-request header ordering profile.
        request: netune_http3::H3RequestProfile,
    },
}

/// The resolved plan for one request.
///
/// The plan is built before a socket is opened. It contains the connection
/// identity (which keys the pool) and the per-request wire profiles (which do
/// not).
#[derive(Debug, Clone)]
pub struct ConnectionPlan {
    /// Original target requested by the caller.
    pub target: Target,
    /// Resolved connection identity used as part of [`PoolKey`].
    pub identity: ConnectionIdentity,
    /// Resolved HTTP/1.1 wire profile.
    pub h1: H1WireProfile,
    /// Protocol family and resolved protocol-specific profiles.
    pub transport: PlannedTransport,
}

impl ConnectionPlan {
    /// Derive the [`PoolKey`] for this connection plan.
    pub fn pool_key(&self) -> PoolKey {
        PoolKey::new(self.target.authority.clone(), self.identity.clone())
    }

    /// Return the planned HTTP/2 negotiation mode (`Off` for HTTP/3).
    pub const fn http2_mode(&self) -> Http2Mode {
        match &self.transport {
            PlannedTransport::Tcp { http2, .. } => *http2,
            #[cfg(feature = "http3")]
            PlannedTransport::Http3 { .. } => Http2Mode::Off,
        }
    }

    /// Borrow the resolved HTTP/2 fingerprint, if planned.
    #[cfg(feature = "http2")]
    pub fn h2_fingerprint(&self) -> Option<&netune_http2::H2Fingerprint> {
        match &self.transport {
            PlannedTransport::Tcp { h2, .. } => h2.as_ref(),
            #[cfg(feature = "http3")]
            PlannedTransport::Http3 { .. } => None,
        }
    }

    /// Return the resolved HTTP/2 per-request header profile, if planned.
    #[cfg(feature = "http2")]
    pub fn h2_request(&self) -> Option<netune_http2::H2RequestProfile> {
        match &self.transport {
            PlannedTransport::Tcp { h2_request, .. } => *h2_request,
            #[cfg(feature = "http3")]
            PlannedTransport::Http3 { .. } => None,
        }
    }

    /// Borrow the resolved QUIC and HTTP/3 profiles when this plan targets HTTP/3.
    #[cfg(feature = "http3")]
    pub fn h3_plan(
        &self,
    ) -> Option<(
        &netune_quic::profile::QuicProfile,
        &netune_http3::H3SettingsProfile,
        &netune_http3::H3RequestProfile,
    )> {
        match &self.transport {
            PlannedTransport::Http3 {
                quic,
                settings,
                request,
            } => Some((quic, settings, request)),
            PlannedTransport::Tcp { .. } => None,
        }
    }

    /// Whether this plan routes over HTTP/3.
    pub const fn is_http3(&self) -> bool {
        #[cfg(feature = "http3")]
        {
            matches!(self.transport, PlannedTransport::Http3 { .. })
        }
        #[cfg(not(feature = "http3"))]
        {
            false
        }
    }
}

/// Built-in and caller-supplied HTTP/1 wire profiles.
#[derive(Debug, Clone)]
pub struct H1Registry {
    profiles: HashMap<ProfileId, H1WireProfile>,
}

impl Default for H1Registry {
    fn default() -> Self {
        let mut profiles = HashMap::new();
        for profile in [
            H1WireProfile::netune(),
            H1WireProfile::browser(),
            H1WireProfile::chrome(),
            H1WireProfile::antigravity_cli(),
        ] {
            profiles.insert(profile.id().clone(), profile);
        }
        Self { profiles }
    }
}

impl H1Registry {
    /// Register or replace an HTTP/1 wire profile.
    pub fn with_profile(mut self, profile: H1WireProfile) -> Self {
        self.profiles.insert(profile.id().clone(), profile);
        self
    }

    /// Resolve a profile by id or return a configuration error.
    pub fn resolve(&self, id: &ProfileId) -> Result<&H1WireProfile, NetError> {
        self.profiles.get(id).ok_or_else(|| {
            NetError::Connect(crate::error::ConnectError::config(
                netune_trace::DiagnosticPhase::Dispatch,
                format!(
                    "unknown HTTP/1 wire profile {id:?}; registered: {}",
                    self.names().join(", ")
                ),
            ))
        })
    }

    /// Return the default `"netune"` HTTP/1 wire profile.
    pub fn default_profile(&self) -> &H1WireProfile {
        match self.profiles.get(&ProfileId::new("netune")) {
            Some(profile) => profile,
            // The constructor always registers this profile; a registry that
            // loses it is a construction bug, not a runtime condition.
            None => unreachable!("the built-in netune H1 profile is always registered"),
        }
    }

    fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.profiles.keys().map(ProfileId::as_str).collect();
        names.sort_unstable();
        names
    }
}

/// Built-in and caller-supplied HTTP/2 connection profiles.
#[cfg(feature = "http2")]
#[derive(Debug, Clone)]
pub struct H2Registry {
    profiles: HashMap<ProfileId, netune_http2::H2Fingerprint>,
}

#[cfg(feature = "http2")]
impl Default for H2Registry {
    fn default() -> Self {
        let mut profiles = HashMap::new();
        for fingerprint in [
            netune_http2::H2Fingerprint::chrome(),
            netune_http2::H2Fingerprint::safari(),
            netune_http2::H2Fingerprint::firefox(),
            netune_http2::H2Fingerprint::go(),
        ] {
            profiles.insert(ProfileId::new(fingerprint.connection.name), fingerprint);
        }
        Self { profiles }
    }
}

/// Built-in and caller-supplied HTTP/2 request profiles.
#[cfg(feature = "http2")]
#[derive(Debug, Clone)]
pub struct H2RequestRegistry {
    profiles: HashMap<ProfileId, netune_http2::H2RequestProfile>,
}

#[cfg(feature = "http2")]
impl Default for H2RequestRegistry {
    fn default() -> Self {
        let mut profiles = HashMap::new();
        for fingerprint in [
            netune_http2::H2Fingerprint::chrome(),
            netune_http2::H2Fingerprint::safari(),
            netune_http2::H2Fingerprint::firefox(),
            netune_http2::H2Fingerprint::go(),
        ] {
            profiles.insert(
                ProfileId::new(fingerprint.request.name),
                fingerprint.request,
            );
        }
        Self { profiles }
    }
}

#[cfg(feature = "http2")]
impl H2RequestRegistry {
    /// Register or replace an HTTP/2 request-header profile under `id`.
    pub fn with_profile(
        mut self,
        id: impl Into<ProfileId>,
        profile: netune_http2::H2RequestProfile,
    ) -> Self {
        self.profiles.insert(id.into(), profile);
        self
    }

    /// Resolve an HTTP/2 request profile by `id` or return a configuration error.
    pub fn resolve(&self, id: &ProfileId) -> Result<&netune_http2::H2RequestProfile, NetError> {
        self.profiles.get(id).ok_or_else(|| {
            NetError::Connect(crate::error::ConnectError::config(
                netune_trace::DiagnosticPhase::Dispatch,
                format!(
                    "unknown HTTP/2 request profile {id:?}; registered: {}",
                    self.names().join(", ")
                ),
            ))
        })
    }

    fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.profiles.keys().map(ProfileId::as_str).collect();
        names.sort_unstable();
        names
    }
}

#[cfg(feature = "http2")]
impl H2Registry {
    /// Register or replace an HTTP/2 fingerprint profile under `id`.
    pub fn with_profile(
        mut self,
        id: impl Into<ProfileId>,
        profile: netune_http2::H2Fingerprint,
    ) -> Self {
        self.profiles.insert(id.into(), profile);
        self
    }

    /// Resolve an HTTP/2 fingerprint profile by `id` or return a configuration error.
    pub fn resolve(&self, id: &ProfileId) -> Result<&netune_http2::H2Fingerprint, NetError> {
        self.profiles.get(id).ok_or_else(|| {
            NetError::Connect(crate::error::ConnectError::config(
                netune_trace::DiagnosticPhase::Dispatch,
                format!(
                    "unknown HTTP/2 profile {id:?}; registered: {}",
                    self.names().join(", ")
                ),
            ))
        })
    }

    /// The H2 identity paired with a TLS profile name.
    pub fn default_for_tls(
        &self,
        tls_profile: Option<&str>,
    ) -> Option<(&ProfileId, &netune_http2::H2Fingerprint)> {
        let id = match tls_profile {
            Some("safari-current") => "safari-18",
            Some("firefox-current") => "firefox-132",
            // Go-shaped TLS identities pair with Go's HTTP/2 transport profile.
            Some("antigravity-cli-stream") | Some("go-standard") | Some("netune-default") => {
                "go-nethttp"
            }
            // The CLI's HTTP/1.1 paths open no h2 connection at all, so they
            // pair with none (ADR-0047, [INV-TLS-10]).
            Some("antigravity-cli-unary") => return None,
            _ => "chrome-130",
        };
        self.profiles.get_key_value(&ProfileId::new(id))
    }

    fn names(&self) -> Vec<&str> {
        let mut names: Vec<&str> = self.profiles.keys().map(ProfileId::as_str).collect();
        names.sort_unstable();
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Method;

    #[test]
    fn h1_profile_orders_and_spells_headers() {
        let mut head = RequestHead::new(Method::GET, "/")
            .with_header("accept", "*/*")
            .with_header("user-agent", "netune")
            .with_header("host", "example.test");
        H1WireProfile::browser().apply(&mut head);
        let raw = head.raw_headers.expect("raw head");
        assert_eq!(
            raw,
            vec![
                ("Host".to_string(), "example.test".to_string()),
                ("User-Agent".to_string(), "netune".to_string()),
                ("Accept".to_string(), "*/*".to_string()),
            ]
        );
    }

    #[test]
    fn an_explicit_raw_head_is_not_rewritten() {
        let mut head = RequestHead::new(Method::GET, "/").with_raw_header("X-Exact", "yes");
        H1WireProfile::browser().apply(&mut head);
        assert_eq!(
            head.raw_headers,
            Some(vec![("X-Exact".to_string(), "yes".to_string())])
        );
    }

    /// The `antigravity-cli` wire profile reproduces the decrypted head the
    /// shipped `agy` 1.5.12 puts on the wire (live capture 2026-11-19):
    /// `Host`, `User-Agent`, the automatic `Content-Length` (or
    /// `Transfer-Encoding`), then the caller's own headers, then the
    /// transport-stamped `Accept-Encoding: gzip` last — Title-Case
    /// throughout. The input order here is deliberately scrambled: the
    /// profile, not the caller, owns the order.
    #[test]
    fn antigravity_cli_profile_reproduces_the_captured_head_order() {
        let mut head = RequestHead::new(Method::POST, "/v1internal:loadCodeAssist")
            .with_header("accept-encoding", "gzip")
            .with_header("content-type", "application/json")
            .with_header("authorization", "Bearer x")
            .with_header(
                "user-agent",
                "antigravity/cli/1.5.12 (aidev_client; os_type=linux; arch=amd64; \
             cl=1024904911; auth_method=consumer)",
            )
            .with_header("content-length", "38")
            .with_header("host", "daily-cloudcode-pa.googleapis.com");
        H1WireProfile::antigravity_cli().apply(&mut head);
        let raw = head.raw_headers.expect("raw head");
        let names: Vec<&str> = raw.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Host",
                "User-Agent",
                "Content-Length",
                "Authorization",
                "Content-Type",
                "Accept-Encoding",
            ],
            "the 1.5.12 captured order"
        );
    }

    /// The `antigravity-cli` profile is not just the captured six-header
    /// sequence: any caller header it does not name is sorted by canonical
    /// key, which is Go `Header.writeSubset`'s rule for the caller's own
    /// headers. Without this, a connection carrying custom endpoint headers
    /// (e.g. session-affinity markers) would present an order the real CLI —
    /// a Go transport — can never produce.
    #[test]
    fn antigravity_cli_sorts_unnamed_caller_headers_by_canonical_key() {
        let mut head = RequestHead::new(Method::POST, "/v1internal:loadCodeAssist")
            .with_header("accept-encoding", "gzip")
            .with_header("x-zulu", "1")
            .with_header("authorization", "Bearer x")
            .with_header("x-alpha", "2")
            .with_header("content-type", "application/json")
            .with_header("user-agent", "antigravity/cli/1.5.20 (test)")
            .with_header("content-length", "9")
            .with_header("host", "daily-cloudcode-pa.googleapis.com");
        H1WireProfile::antigravity_cli().apply(&mut head);
        let raw = head.raw_headers.expect("raw head");
        let names: Vec<&str> = raw.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "Host",
                "User-Agent",
                "Content-Length",
                "Authorization",
                "Content-Type",
                "X-Alpha",
                "X-Zulu",
                "Accept-Encoding",
            ],
            "stamped positions first, unnamed caller headers canonical-sorted, Accept-Encoding last"
        );
    }

    /// The comparison is on Go's canonical form, not on the lower-cased name:
    /// `X-Ab` sorts before `X-_y` in Go (`A` < `_`), while `x-_y` < `x-ab`.
    #[test]
    fn canonical_key_sort_compares_go_canonical_forms() {
        let mut head = RequestHead::new(Method::POST, "/")
            .with_header("x-_y", "1")
            .with_header("x-ab", "2");
        H1WireProfile::antigravity_cli().apply(&mut head);
        let raw = head.raw_headers.expect("raw head");
        let names: Vec<&str> = raw.iter().map(|(name, _)| name.as_str()).collect();
        let ab = names
            .iter()
            .position(|name| name.eq_ignore_ascii_case("x-ab"));
        let underscore = names
            .iter()
            .position(|name| name.eq_ignore_ascii_case("x-_y"));
        assert!(ab < underscore, "Go's canonical order: {names:?}");
    }

    /// The other profiles keep the historical behaviour: unnamed caller
    /// headers preserve their relative order (they model stacks whose order
    /// templates are caller-composed, not Go's writeSubset).
    #[test]
    fn browser_profile_keeps_unnamed_caller_headers_in_relative_order() {
        let mut head = RequestHead::new(Method::GET, "/")
            .with_header("x-zulu", "1")
            .with_header("accept", "*/*")
            .with_header("x-alpha", "2");
        H1WireProfile::browser().apply(&mut head);
        let raw = head.raw_headers.expect("raw head");
        let names: Vec<&str> = raw.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            ["Accept", "X-Zulu", "X-Alpha"],
            "browser profile: named headers pin their position, unnamed keep caller order"
        );
    }

    #[test]
    fn unknown_profile_names_fail_loudly() {
        let registry = H1Registry::default();
        let error = registry
            .resolve(&ProfileId::new("does-not-exist"))
            .expect_err("unknown profile must fail");
        assert!(error.to_string().contains("unknown HTTP/1 wire profile"));
    }

    #[cfg(feature = "http2")]
    #[test]
    fn h2_defaults_follow_the_tls_pairing_and_custom_profiles_are_first_class() {
        let registry = H2Registry::default();
        assert_eq!(
            registry
                .default_for_tls(Some("safari-current"))
                .map(|(id, _)| id.as_str()),
            Some("safari-18")
        );
        assert_eq!(
            registry
                .default_for_tls(Some("antigravity-cli-stream"))
                .map(|(id, _)| id.as_str()),
            Some("go-nethttp")
        );
        // The unary path opens no h2 connection, so it pairs with none.
        assert!(
            registry
                .default_for_tls(Some("antigravity-cli-unary"))
                .is_none()
        );
        assert_eq!(
            registry.default_for_tls(None).map(|(id, _)| id.as_str()),
            Some("chrome-130")
        );

        let registry = registry.with_profile("my-chrome", netune_http2::H2Fingerprint::chrome());
        assert!(registry.resolve(&ProfileId::new("my-chrome")).is_ok());
    }
}
