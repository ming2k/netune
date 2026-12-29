//! Redirect resolution: where a `Location` points and what follows it there.
//!
//! A redirect changes the destination, never the identity the caller chose:
//! the TLS profile, the wire-shaping policy and the protocol mandate travel to
//! the new authority, and only the authority and the verified server name are
//! taken from the `Location`.

use http::StatusCode;
use netune_http1::IncomingResponse;

use crate::connect::{HttpProtocol, Target};
use crate::error::NetError;

/// The `Location` of a redirecting response, if any.
pub(crate) fn redirect_location(head: &IncomingResponse) -> Option<String> {
    match head.status.as_u16() {
        301 | 302 | 303 | 307 | 308 => head
            .headers
            .get(http::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty()),
        _ => None,
    }
}

/// Whether this status turns a non-`HEAD` request into a `GET` with no body.
pub(crate) fn redirect_to_get(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301..=303)
}

/// Resolve a `Location` against the request that produced it.
pub(crate) fn resolve_location(
    current: &Target,
    current_path: &str,
    location: &str,
) -> Result<(Target, String), NetError> {
    // Strip any URI fragment (`#...`), which is client-local and never sent on the wire.
    let location = location.split('#').next().unwrap_or(location);

    if let Some((scheme, rest)) = split_scheme(location) {
        if scheme.eq_ignore_ascii_case("https") {
            let (authority, path) = split_authority(rest, 443)?;
            let name = crate::connect::authority_host(&authority).to_string();
            let mut target = Target::tls(authority, name);
            // A redirect changes the destination, not the identity the caller
            // selected. Only the authority and the verified server name follow the
            // new location.
            target.identity.tls_profile = current.identity.tls_profile.clone();
            target.identity.tls_engine = current.identity.tls_engine.clone();
            target.identity.evasion = current.identity.evasion;
            target.identity.h2_profile = current.identity.h2_profile.clone();
            target.identity.h3_profile = current.identity.h3_profile.clone();
            target.identity.h3_settings_profile = current.identity.h3_settings_profile.clone();
            target.protocol = current.protocol;
            target.h1_profile = current.h1_profile.clone();
            target.h2_request_profile = current.h2_request_profile.clone();
            target.h3_request_profile = current.h3_request_profile.clone();
            return Ok((target, path));
        }
        if scheme.eq_ignore_ascii_case("http") {
            if current.protocol == HttpProtocol::Http3 {
                return Err(NetError::Connect(crate::error::ConnectError::config(
                    netune_trace::DiagnosticPhase::Dispatch,
                    "cannot follow a redirect to plaintext http:// while HTTP/3 is required",
                )));
            }
            let (authority, path) = split_authority(rest, 80)?;
            let mut target = Target::plain(authority);
            target.identity.evasion = current.identity.evasion;
            target.identity.h2_profile = current.identity.h2_profile.clone();
            target.protocol = current.protocol;
            target.h1_profile = current.h1_profile.clone();
            target.h2_request_profile = current.h2_request_profile.clone();
            return Ok((target, path));
        }
        return Err(NetError::Protocol(format!(
            "cannot follow redirect to unsupported scheme: {scheme}"
        )));
    }
    if let Some(rest) = location.strip_prefix("//") {
        let (authority, path) = split_authority(rest, default_port(current))?;
        let mut target = current.clone();
        target.authority = authority;
        if target.identity.tls_server_name.is_some() {
            target.identity.tls_server_name =
                Some(crate::connect::authority_host(&target.authority).to_string());
        }
        return Ok((target, path));
    }
    if location.starts_with('/') {
        return Ok((current.clone(), location.to_string()));
    }
    if location.starts_with('?') {
        let base_path = current_path.split('?').next().unwrap_or("/");
        let base_path = if base_path.is_empty() { "/" } else { base_path };
        return Ok((current.clone(), format!("{base_path}{location}")));
    }
    if location.is_empty() {
        let current_without_fragment = current_path.split('#').next().unwrap_or("/");
        let path = if current_without_fragment.is_empty() {
            "/"
        } else {
            current_without_fragment
        };
        return Ok((current.clone(), path.to_string()));
    }
    // Relative reference: replace the last path segment (ignoring any query on `current_path`).
    let path_only = current_path.split('?').next().unwrap_or(current_path);
    let base = path_only
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    Ok((current.clone(), format!("{base}/{location}")))
}

/// Detect an RFC 3986 URI scheme (`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ) ":"`).
/// For `http://` / `https://`, returns `(scheme, rest_after_slashes)`; for any
/// other valid scheme (such as `javascript:`, `data:`, `ftp:`), returns
/// `(scheme, rest)` so callers reject non-HTTP redirects instead of treating
/// them as relative paths.
fn split_scheme(location: &str) -> Option<(&str, &str)> {
    let colon = location.find(':')?;
    let scheme = &location[..colon];
    let mut bytes = scheme.bytes();
    let first = bytes.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')) {
        return None;
    }
    let after_colon = &location[colon + 1..];
    if (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
        && let Some(rest) = after_colon.strip_prefix("//")
    {
        return Some((scheme, rest));
    }
    // Any other scheme (or `http:foo` without `//`) is rejected as unsupported.
    if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") {
        return Some((location, after_colon));
    }
    Some((scheme, after_colon))
}

fn default_port(target: &Target) -> u16 {
    if target.tls_server_name().is_some() {
        443
    } else {
        80
    }
}

/// Split `host[:port][/path][?query]` into `(host:port, path)`.
fn split_authority(rest: &str, default_port: u16) -> Result<(String, String), NetError> {
    let split_at = rest.find(['/', '?']);
    let (authority, path) = match split_at {
        Some(index) => {
            let tail = &rest[index..];
            if tail.starts_with('?') {
                (&rest[..index], format!("/{tail}"))
            } else {
                (&rest[..index], tail.to_string())
            }
        }
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(NetError::Protocol("redirect Location has no host".into()));
    }
    let authority = crate::connect::normalize_authority(authority, default_port);
    Ok((authority, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use netune_trace::EvasionPolicy;

    #[test]
    fn inv_custom_05_absolute_redirect_preserves_the_identity() {
        let original = Target::tls("a.example:443", "a.example")
            .with_tls_profile("chrome-current")
            .with_evasion(EvasionPolicy::sni_split())
            .with_protocol(HttpProtocol::Http2);

        let (next, path) = resolve_location(&original, "/start", "https://b.example/next")
            .expect("resolve absolute redirect");

        assert_eq!(path, "/next");
        assert_eq!(next.authority, "b.example:443");
        assert_eq!(next.identity.tls_profile.as_deref(), Some("chrome-current"));
        assert_eq!(next.identity.tls_server_name.as_deref(), Some("b.example"));
        assert_eq!(next.identity.evasion, EvasionPolicy::sni_split());
        assert_eq!(next.protocol, HttpProtocol::Http2);
    }

    #[test]
    fn an_absolute_downgrade_drops_tls_but_keeps_evasion() {
        let original =
            Target::tls("a.example:443", "a.example").with_evasion(EvasionPolicy::sni_split());

        let (next, path) = resolve_location(&original, "/start", "http://b.example/next")
            .expect("resolve absolute downgrade");

        assert_eq!(path, "/next");
        assert!(next.tls_server_name().is_none());
        assert_eq!(next.identity.evasion, EvasionPolicy::sni_split());
    }

    #[test]
    fn redirect_location_unbrackets_ipv6_tls_server_name() {
        let original = Target::tls("a.example:443", "a.example");
        let (next, path) = resolve_location(&original, "/start", "https://[::1]:8443/next")
            .expect("resolve ipv6 absolute redirect");
        assert_eq!(path, "/next");
        assert_eq!(next.authority, "[::1]:8443");
        assert_eq!(next.tls_server_name(), Some("::1"));

        let (rel, path) = resolve_location(&next, "/next", "//[2001:db8::9]/v2")
            .expect("resolve ipv6 protocol-relative redirect");
        assert_eq!(path, "/v2");
        assert_eq!(rel.authority, "[2001:db8::9]:443");
        assert_eq!(rel.tls_server_name(), Some("2001:db8::9"));
    }

    #[test]
    fn redirect_handles_case_insensitive_scheme_fragments_queries_and_rejects_non_http() {
        let original = Target::tls("a.example:443", "a.example");

        let (next, path) = resolve_location(&original, "/a/b?old=1", "HTTPS://b.example?q=1#frag")
            .expect("case-insensitive scheme + query without slash + fragment");
        assert_eq!(next.authority, "b.example:443");
        assert_eq!(path, "/?q=1");

        let (same, path) =
            resolve_location(&original, "/items?page=1", "?page=2#top").expect("query-only");
        assert_eq!(same.authority, "a.example:443");
        assert_eq!(path, "/items?page=2");

        let (_, path) =
            resolve_location(&original, "/v1/old?x=1/2", "new#sec").expect("relative path");
        assert_eq!(path, "/v1/new");

        assert!(resolve_location(&original, "/", "javascript:alert(1)").is_err());
        assert!(resolve_location(&original, "/", "ftp://files.example/a").is_err());
    }
}
