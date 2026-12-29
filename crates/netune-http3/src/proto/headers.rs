// SPDX-License-Identifier: MIT

//! HTTP/3 field-section conversion and validation (RFC 9114 Section 4).
//!
//! QPACK is byte-oriented; this module is the boundary where `http` types become
//! ordered field lines and back. It enforces the HTTP/3 rules that a generic
//! header map cannot express: pseudo-header placement, required request
//! pseudo-fields, lowercase names, and forbidden connection-specific fields.

use http::header::{HOST, HeaderMap, HeaderName, HeaderValue};
use http::uri::{Authority, PathAndQuery, Scheme, Uri};
use http::{Method, Request, Response, StatusCode, Version};

use crate::qpack::HeaderField;

/// RFC 9220 extended-CONNECT protocol carried on an `http::Request` extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedConnectProtocol(pub String);

/// The order in which request pseudo-headers and regular headers are emitted
/// into the QPACK header block.
///
/// This is a wire-order policy, not a connection setting. Pseudo-fields omitted
/// from `pseudo` are appended in the protocol's default order so a request
/// cannot lose a required pseudo-header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHeaderOrder {
    /// Ordered pseudo-header names (e.g. `:method`, `:scheme`).
    pub pseudo: Vec<&'static str>,
    /// Ordered lowercase regular header names emitted before remaining headers.
    pub regular: Vec<&'static str>,
}

impl Default for RequestHeaderOrder {
    fn default() -> Self {
        Self {
            pseudo: vec![
                ":method",
                ":scheme",
                ":authority",
                ":path",
                ":status",
                ":protocol",
            ],
            regular: Vec::new(),
        }
    }
}

impl RequestHeaderOrder {
    /// Construct a request header ordering from pseudo-header and regular header lists.
    pub fn new(
        pseudo: impl IntoIterator<Item = &'static str>,
        regular: impl IntoIterator<Item = &'static str>,
    ) -> Self {
        Self {
            pseudo: pseudo.into_iter().collect(),
            regular: regular.into_iter().collect(),
        }
    }

    fn ordered_pseudo(&self) -> Vec<&'static str> {
        let mut order = Vec::new();
        for name in self.pseudo.iter().copied() {
            if !order.contains(&name) {
                order.push(name);
            }
        }
        for required in Self::default().pseudo {
            if !order.contains(&required) {
                order.push(required);
            }
        }
        order
    }
}

/// A malformed HTTP/3 field section.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    /// A pseudo-header appeared in a context where it is disallowed.
    #[error("HTTP/3 pseudo-header {0} is not allowed here")]
    UnexpectedPseudo(&'static str),
    /// A pseudo-header appeared more than once in the same field section.
    #[error("duplicate HTTP/3 pseudo-header {0}")]
    DuplicatePseudo(&'static str),
    /// A pseudo-header appeared after a regular header field.
    #[error("HTTP/3 pseudo-header {0} appears after a regular header")]
    PseudoAfterRegular(String),
    /// A required pseudo-header was absent from the field section.
    #[error("missing HTTP/3 pseudo-header {0}")]
    MissingPseudo(&'static str),
    /// A header name was invalid or contained uppercase/disallowed bytes.
    #[error("invalid HTTP/3 header name")]
    InvalidName,
    /// A header or pseudo-header value was invalid.
    #[error("invalid HTTP/3 header value")]
    InvalidValue,
    /// Both `:authority` and `Host` were present with different values.
    #[error("HTTP/3 authority and Host disagree")]
    ContradictedAuthority,
    /// A connection-specific header forbidden in HTTP/3 was present.
    #[error("HTTP/3 connection-specific header {0} is forbidden")]
    ForbiddenHeader(&'static str),
    /// The `te` header was present with a value other than `trailers`.
    #[error("HTTP/3 `te` must be `trailers`")]
    InvalidTe,
    /// [`ExtendedConnectProtocol`] was attached to a non-`CONNECT` request.
    #[error("extended CONNECT is not supported")]
    ExtendedConnectUnsupported,
    /// Reconstructing the `http::Uri` from decoded pseudo-headers failed.
    #[error("invalid HTTP/3 request URI: {0}")]
    InvalidUri(String),
    /// Constructing the `http::Request` or `http::Response` failed.
    #[error("HTTP/3 HTTP type error: {0}")]
    Http(String),
}

/// Encode a request head into ordered QPACK field lines.
pub fn encode_request(
    request: &Request<()>,
    order: &RequestHeaderOrder,
) -> Result<Vec<HeaderField>, HeaderError> {
    let method = request.method();
    let uri = request.uri();
    let mut authority = uri.authority().map(|a| a.as_str().to_string());
    if let Some(host) = request.headers().get(HOST) {
        let host = host.to_str().map_err(|_| HeaderError::InvalidValue)?;
        if let Some(existing) = &authority {
            if existing != host {
                return Err(HeaderError::ContradictedAuthority);
            }
        } else {
            authority = Some(host.to_string());
        }
    }

    let scheme = uri.scheme_str().unwrap_or("https");
    let path = uri.path_and_query().map_or("/", PathAndQuery::as_str);
    let is_connect = *method == Method::CONNECT;
    let protocol = request.extensions().get::<ExtendedConnectProtocol>();
    if protocol.is_some() && !is_connect {
        return Err(HeaderError::ExtendedConnectUnsupported);
    }
    if !is_connect && authority.is_none() {
        return Err(HeaderError::MissingPseudo(":authority"));
    }

    let mut available: Vec<(&'static str, Vec<u8>)> = Vec::new();
    available.push((":method", method.as_str().as_bytes().to_vec()));
    if !is_connect || protocol.is_some() {
        available.push((":scheme", scheme.as_bytes().to_vec()));
        available.push((":path", path.as_bytes().to_vec()));
    }
    if let Some(authority) = authority {
        if authority.is_empty() {
            return Err(HeaderError::InvalidValue);
        }
        available.push((":authority", authority.into_bytes()));
    }
    if let Some(protocol) = protocol {
        if protocol.0.is_empty() || !protocol.0.is_ascii() {
            return Err(HeaderError::InvalidValue);
        }
        available.push((":protocol", protocol.0.as_bytes().to_vec()));
    }

    let mut fields = Vec::new();
    for name in order.ordered_pseudo() {
        if let Some((_, value)) = available.iter().find(|(candidate, _)| *candidate == name) {
            fields.push(HeaderField::new(name.as_bytes(), value.clone()));
        }
    }

    let mut regular = Vec::new();
    for name in request.headers().keys() {
        let name_bytes = name.as_str().as_bytes();
        for value in request.headers().get_all(name) {
            validate_regular(name, value)?;
            regular.push((name_bytes.to_vec(), value.as_bytes().to_vec()));
        }
    }
    emit_regular(order, regular, &mut fields);
    Ok(fields)
}

/// Encode a response head into QPACK field lines.
pub fn encode_response(response: &Response<()>) -> Result<Vec<HeaderField>, HeaderError> {
    let mut fields = vec![HeaderField::new(
        b":status".as_slice(),
        response.status().as_str().as_bytes().to_vec(),
    )];
    let mut regular = Vec::new();
    for name in response.headers().keys() {
        let name_bytes = name.as_str().as_bytes();
        for value in response.headers().get_all(name) {
            validate_regular(name, value)?;
            regular.push((name_bytes.to_vec(), value.as_bytes().to_vec()));
        }
    }
    emit_regular(&RequestHeaderOrder::default(), regular, &mut fields);
    Ok(fields)
}

/// Encode a trailer section. Pseudo-headers are forbidden.
pub fn encode_trailers(trailers: &HeaderMap) -> Result<Vec<HeaderField>, HeaderError> {
    let mut regular = Vec::new();
    validate_trailers(trailers)?;
    for name in trailers.keys() {
        let name_bytes = name.as_str().as_bytes();
        for value in trailers.get_all(name) {
            validate_regular(name, value)?;
            regular.push((name_bytes.to_vec(), value.as_bytes().to_vec()));
        }
    }
    let mut fields = Vec::new();
    emit_regular(&RequestHeaderOrder::default(), regular, &mut fields);
    Ok(fields)
}

/// Decode a request field section.
pub fn decode_request(fields: &[HeaderField]) -> Result<Request<()>, HeaderError> {
    let mut method = None;
    let mut scheme = None;
    let mut authority = None;
    let mut path = None;
    let mut protocol: Option<Vec<u8>> = None;
    let mut headers = HeaderMap::new();
    let mut seen_regular = false;

    for field in fields {
        if field.name.first() == Some(&b':') {
            if seen_regular {
                return Err(HeaderError::PseudoAfterRegular(
                    String::from_utf8_lossy(&field.name).into_owned(),
                ));
            }
            match field.name.as_slice() {
                b":method" => {
                    set_once(
                        &mut method,
                        ":method",
                        Method::from_bytes(&field.value).map_err(|_| HeaderError::InvalidValue)?,
                    )?;
                }
                b":scheme" => {
                    set_once(
                        &mut scheme,
                        ":scheme",
                        Scheme::try_from(field.value.as_slice())
                            .map_err(|_| HeaderError::InvalidValue)?,
                    )?;
                }
                b":authority" => {
                    if field.value.is_empty() {
                        return Err(HeaderError::InvalidValue);
                    }
                    set_once(
                        &mut authority,
                        ":authority",
                        Authority::try_from(field.value.as_slice())
                            .map_err(|_| HeaderError::InvalidValue)?,
                    )?;
                }
                b":path" => {
                    if field.value.is_empty() {
                        return Err(HeaderError::InvalidValue);
                    }
                    set_once(
                        &mut path,
                        ":path",
                        PathAndQuery::try_from(field.value.as_slice())
                            .map_err(|_| HeaderError::InvalidValue)?,
                    )?;
                }
                b":protocol" => {
                    if field.value.is_empty() {
                        return Err(HeaderError::InvalidValue);
                    }
                    set_once(&mut protocol, ":protocol", field.value.clone())?;
                }
                b":status" => return Err(HeaderError::UnexpectedPseudo(":status")),
                _ => return Err(HeaderError::InvalidName),
            }
        } else {
            seen_regular = true;
            insert_regular(&mut headers, field)?;
        }
    }

    let method = method.ok_or(HeaderError::MissingPseudo(":method"))?;
    let is_connect = method == Method::CONNECT;
    if protocol.is_some() && !is_connect {
        return Err(HeaderError::UnexpectedPseudo(":protocol"));
    }
    if is_connect && protocol.is_none() {
        // RFC 9114 §4.4: plain CONNECT MUST omit :scheme and :path and MUST include :authority.
        if scheme.is_some() {
            return Err(HeaderError::UnexpectedPseudo(":scheme"));
        }
        if path.is_some() {
            return Err(HeaderError::UnexpectedPseudo(":path"));
        }
        if authority.is_none() {
            return Err(HeaderError::MissingPseudo(":authority"));
        }
    } else {
        if scheme.is_none() {
            return Err(HeaderError::MissingPseudo(":scheme"));
        }
        if path.is_none() {
            return Err(HeaderError::MissingPseudo(":path"));
        }
    }

    let mut host_values = headers.get_all(HOST).iter();
    if let Some(first_host) = host_values.next() {
        let first_str = first_host.to_str().map_err(|_| HeaderError::InvalidValue)?;
        let first_auth = Authority::try_from(first_str).map_err(|_| HeaderError::InvalidValue)?;
        for extra_host in host_values {
            let extra_str = extra_host.to_str().map_err(|_| HeaderError::InvalidValue)?;
            if !extra_str.eq_ignore_ascii_case(first_str) {
                return Err(HeaderError::ContradictedAuthority);
            }
        }
        if let Some(existing) = &authority {
            if !existing.as_str().eq_ignore_ascii_case(first_str) {
                return Err(HeaderError::ContradictedAuthority);
            }
        } else {
            authority = Some(first_auth);
        }
    }

    let mut builder = Uri::builder();
    if let Some(scheme) = scheme {
        builder = builder.scheme(scheme);
    }
    if let Some(authority) = authority {
        builder = builder.authority(authority);
    }
    if let Some(path) = path {
        builder = builder.path_and_query(path);
    }
    let uri = builder
        .build()
        .map_err(|error| HeaderError::InvalidUri(error.to_string()))?;

    let protocol = match protocol {
        Some(protocol) => Some(String::from_utf8(protocol).map_err(|_| HeaderError::InvalidValue)?),
        None => None,
    };
    Request::builder()
        .method(method)
        .uri(uri)
        .version(Version::HTTP_3)
        .body(())
        .map(|mut request| {
            *request.headers_mut() = headers;
            if let Some(protocol) = protocol {
                request
                    .extensions_mut()
                    .insert(ExtendedConnectProtocol(protocol));
            }
            request
        })
        .map_err(|error| HeaderError::Http(error.to_string()))
}

/// Decode a response field section.
pub fn decode_response(fields: &[HeaderField]) -> Result<Response<()>, HeaderError> {
    let mut status = None;
    let mut headers = HeaderMap::new();
    let mut seen_regular = false;

    for field in fields {
        if field.name.first() == Some(&b':') {
            if seen_regular {
                return Err(HeaderError::PseudoAfterRegular(
                    String::from_utf8_lossy(&field.name).into_owned(),
                ));
            }
            match field.name.as_slice() {
                b":status" => {
                    set_once(
                        &mut status,
                        ":status",
                        StatusCode::from_bytes(&field.value)
                            .map_err(|_| HeaderError::InvalidValue)?,
                    )?;
                }
                b":method" => return Err(HeaderError::UnexpectedPseudo(":method")),
                b":scheme" => return Err(HeaderError::UnexpectedPseudo(":scheme")),
                b":authority" => return Err(HeaderError::UnexpectedPseudo(":authority")),
                b":path" => return Err(HeaderError::UnexpectedPseudo(":path")),
                b":protocol" => return Err(HeaderError::UnexpectedPseudo(":protocol")),
                _ => return Err(HeaderError::InvalidName),
            }
        } else {
            seen_regular = true;
            insert_regular(&mut headers, field)?;
        }
    }

    let status = status.ok_or(HeaderError::MissingPseudo(":status"))?;
    Response::builder()
        .status(status)
        .version(Version::HTTP_3)
        .body(())
        .map(|mut response| {
            *response.headers_mut() = headers;
            response
        })
        .map_err(|error| HeaderError::Http(error.to_string()))
}

/// Decode a trailer field section.
pub fn decode_trailers(fields: &[HeaderField]) -> Result<HeaderMap, HeaderError> {
    let mut headers = HeaderMap::new();
    for field in fields {
        if field.name.first() == Some(&b':') {
            return Err(match field.name.as_slice() {
                b":status" => HeaderError::UnexpectedPseudo(":status"),
                b":method" => HeaderError::UnexpectedPseudo(":method"),
                b":scheme" => HeaderError::UnexpectedPseudo(":scheme"),
                b":authority" => HeaderError::UnexpectedPseudo(":authority"),
                b":path" => HeaderError::UnexpectedPseudo(":path"),
                b":protocol" => HeaderError::UnexpectedPseudo(":protocol"),
                _ => HeaderError::InvalidName,
            });
        }
        insert_regular(&mut headers, field)?;
    }
    validate_trailers(&headers)?;
    Ok(headers)
}

fn validate_trailers(fields: &HeaderMap) -> Result<(), HeaderError> {
    for name in ["content-length", "host", "te", "trailer"] {
        if fields.contains_key(name) {
            return Err(HeaderError::ForbiddenHeader(name));
        }
    }
    Ok(())
}

fn set_once<T>(slot: &mut Option<T>, name: &'static str, value: T) -> Result<(), HeaderError> {
    if slot.is_some() {
        return Err(HeaderError::DuplicatePseudo(name));
    }
    *slot = Some(value);
    Ok(())
}

fn insert_regular(headers: &mut HeaderMap, field: &HeaderField) -> Result<(), HeaderError> {
    let name = HeaderName::from_lowercase(&field.name).map_err(|_| HeaderError::InvalidName)?;
    let value = HeaderValue::from_bytes(&field.value).map_err(|_| HeaderError::InvalidValue)?;
    validate_regular(&name, &value)?;
    headers.append(name, value);
    Ok(())
}

fn validate_regular(name: &HeaderName, value: &HeaderValue) -> Result<(), HeaderError> {
    match name.as_str() {
        "connection" => Err(HeaderError::ForbiddenHeader("connection")),
        "proxy-connection" => Err(HeaderError::ForbiddenHeader("proxy-connection")),
        "keep-alive" => Err(HeaderError::ForbiddenHeader("keep-alive")),
        "transfer-encoding" => Err(HeaderError::ForbiddenHeader("transfer-encoding")),
        "upgrade" => Err(HeaderError::ForbiddenHeader("upgrade")),
        "te" if value.as_bytes() != b"trailers".as_slice() => Err(HeaderError::InvalidTe),
        _ => Ok(()),
    }
}

fn emit_regular(
    order: &RequestHeaderOrder,
    regular: Vec<(Vec<u8>, Vec<u8>)>,
    fields: &mut Vec<HeaderField>,
) {
    let mut used = vec![false; regular.len()];
    for wanted in &order.regular {
        for (index, (name, value)) in regular.iter().enumerate() {
            if !used[index] && name.as_slice() == wanted.as_bytes() {
                used[index] = true;
                fields.push(HeaderField::new(name.clone(), value.clone()));
            }
        }
    }
    for (index, (name, value)) in regular.into_iter().enumerate() {
        if !used[index] {
            fields.push(HeaderField::new(name, value));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request<()> {
        Request::builder()
            .method("GET")
            .uri("https://example.com/path?q=1")
            .header("user-agent", "netune")
            .header("accept", "*/*")
            .header("x-test", "one")
            .header("x-test", "two")
            .body(())
            .expect("request")
    }

    #[test]
    fn profile_order_is_applied_before_qpack() {
        let fields = encode_request(
            &request(),
            &RequestHeaderOrder::new(
                [":method", ":authority", ":scheme", ":path"],
                ["user-agent", "accept"],
            ),
        )
        .expect("encode");
        let names: Vec<&[u8]> = fields.iter().map(|field| field.name.as_slice()).collect();
        assert_eq!(
            names,
            vec![
                b":method".as_slice(),
                b":authority".as_slice(),
                b":scheme".as_slice(),
                b":path".as_slice(),
                b"user-agent".as_slice(),
                b"accept".as_slice(),
                b"x-test".as_slice(),
                b"x-test".as_slice(),
            ]
        );
        assert_eq!(fields[7].value, b"two");
    }

    #[test]
    fn extended_connect_round_trips_through_the_protocol_extension() {
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .uri("https://example.test/session")
            .body(())
            .expect("request");
        request
            .extensions_mut()
            .insert(ExtendedConnectProtocol("webtransport".to_string()));
        let fields = encode_request(&request, &RequestHeaderOrder::default()).expect("encode");
        assert!(
            fields
                .iter()
                .any(|field| { field.name == b":protocol" && field.value == b"webtransport" })
        );
        let decoded = decode_request(&fields).expect("decode");
        assert_eq!(
            decoded.extensions().get::<ExtendedConnectProtocol>(),
            Some(&ExtendedConnectProtocol("webtransport".to_string()))
        );
    }

    #[test]
    fn duplicate_pseudo_entries_in_a_profile_are_emitted_once() {
        let fields = encode_request(
            &request(),
            &RequestHeaderOrder::new([":method", ":method"], []),
        )
        .expect("encode");
        assert_eq!(
            fields
                .iter()
                .filter(|field| field.name == b":method")
                .count(),
            1
        );
    }

    #[test]
    fn request_round_trip_preserves_method_uri_and_fields() {
        let fields = encode_request(&request(), &RequestHeaderOrder::default()).expect("encode");
        let decoded = decode_request(&fields).expect("decode");
        assert_eq!(decoded.method(), Method::GET);
        assert_eq!(decoded.uri().scheme_str(), Some("https"));
        assert_eq!(
            decoded.uri().authority().map(|a| a.as_str()),
            Some("example.com")
        );
        assert_eq!(
            decoded.uri().path_and_query().map(|p| p.as_str()),
            Some("/path?q=1")
        );
        assert_eq!(decoded.headers()["user-agent"], "netune");
        assert_eq!(decoded.headers().get_all("x-test").iter().count(), 2);
    }

    #[test]
    fn response_round_trip() {
        let response = Response::builder()
            .status(200)
            .header("content-type", "text/plain")
            .body(())
            .expect("response");
        let fields = encode_response(&response).expect("encode");
        assert_eq!(fields[0].name, b":status");
        assert_eq!(fields[0].value, b"200");
        let decoded = decode_response(&fields).expect("decode");
        assert_eq!(decoded.status(), StatusCode::OK);
        assert_eq!(decoded.headers()["content-type"], "text/plain");
    }

    #[test]
    fn forbidden_and_misordered_fields_are_rejected() {
        let fields = vec![
            HeaderField::new(b"x-test".as_slice(), b"one".as_slice()),
            HeaderField::new(b":method".as_slice(), b"GET".as_slice()),
        ];
        assert!(matches!(
            decode_request(&fields),
            Err(HeaderError::PseudoAfterRegular(_))
        ));

        let fields = vec![
            HeaderField::new(b":method".as_slice(), b"GET".as_slice()),
            HeaderField::new(b":scheme".as_slice(), b"https".as_slice()),
            HeaderField::new(b":path".as_slice(), b"/".as_slice()),
            HeaderField::new(b"connection".as_slice(), b"close".as_slice()),
        ];
        assert!(matches!(
            decode_request(&fields),
            Err(HeaderError::ForbiddenHeader("connection"))
        ));
    }

    #[test]
    fn extended_connect_without_a_path_is_rejected() {
        let fields = vec![
            HeaderField::new(b":method".as_slice(), b"CONNECT".as_slice()),
            HeaderField::new(b":scheme".as_slice(), b"https".as_slice()),
            HeaderField::new(b":authority".as_slice(), b"localhost".as_slice()),
            HeaderField::new(b":protocol".as_slice(), b"webtransport-h3".as_slice()),
        ];
        assert!(matches!(
            decode_request(&fields),
            Err(HeaderError::MissingPseudo(":path"))
        ));
    }

    #[test]
    fn trailers_reject_pseudo_headers() {
        let fields = vec![HeaderField::new(b":status".as_slice(), b"200".as_slice())];
        assert!(matches!(
            decode_trailers(&fields),
            Err(HeaderError::UnexpectedPseudo(_))
        ));
    }
}
