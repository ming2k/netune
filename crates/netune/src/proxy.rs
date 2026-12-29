//! Proxies: HTTP `CONNECT` and SOCKS5.
//!
//! A proxy changes *where the socket goes*, not what travels through it, so the
//! connector chain keeps its shape: `TlsRouterConnector<ProxyConnector<TcpConnector>>`
//! connects to the proxy, tunnels to the target, and only then runs the TLS
//! handshake with the target's certificate. The trace therefore still shows the
//! target's `TlsStart`/`TlsEnd`, and `tcp_us` measures the hop to the proxy —
//! which is what actually happened.
//!
//! Both handshakes are bounded and typed: a proxy that answers garbage, refuses
//! the tunnel, or demands credentials we do not have produces a [`NetError`],
//! never a silently truncated stream. The bound covers the whole tunnel
//! exchange and defaults to 10 s; use
//! [`ProxyConnector::with_handshake_timeout`] to change it.
//!
//! The proxy hop itself is plaintext. `https://` proxy URLs are therefore
//! refused rather than silently downgraded: terminate TLS to the proxy outside
//! this connector if the hop must be encrypted.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use bytes::{Buf, BytesMut};
use netune_http1::{Http1Reader, Limits};
use netune_trace::{DiagnosticPhase, EventKind, TraceCollector};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::connect::{
    Connector, Established, Target, Transport, normalize_authority, parse_authority,
};
use crate::error::{ConnectError, NetError};

/// Which proxy to use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Proxy {
    /// HTTP `CONNECT` tunnel over a plaintext hop
    /// (`http://user:pass@host:port`). An `https://` URL is refused, not
    /// downgraded.
    Http {
        /// Proxy `host:port` authority.
        authority: String,
        /// Optional `(username, password)` basic-auth credentials.
        credentials: Option<(String, String)>,
    },
    /// SOCKS5 (`socks5://user:pass@host:port`); `socks5h` is treated as SOCKS5
    /// with remote name resolution, which is what we ask for anyway.
    Socks5 {
        /// Proxy `host:port` authority.
        authority: String,
        /// Optional `(username, password)` username/password authentication.
        credentials: Option<(String, String)>,
    },
}

impl Proxy {
    /// Parse a proxy URL.
    pub fn parse(url: &str) -> Result<Self, NetError> {
        let (scheme, rest) = url.split_once("://").ok_or_else(|| {
            NetError::Connect(ConnectError::config(
                DiagnosticPhase::Proxy,
                format!("proxy url has no scheme: {url}"),
            ))
        })?;
        // Strip any trailing path/query/fragment before splitting `@`, so an
        // `@` inside a path never gets mistaken for userinfo.
        let authority_part = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        let (userinfo, raw_authority) = match authority_part.rsplit_once('@') {
            Some((userinfo, authority)) => (Some(userinfo), authority),
            None => (None, authority_part),
        };
        if raw_authority.is_empty() {
            return Err(NetError::Connect(ConnectError::config(
                DiagnosticPhase::Proxy,
                "proxy url has no host",
            )));
        }
        let credentials = userinfo.map(|userinfo| match userinfo.split_once(':') {
            Some((user, password)) => (user.to_string(), password.to_string()),
            None => (userinfo.to_string(), String::new()),
        });
        let scheme_lower = scheme.to_ascii_lowercase();
        match scheme_lower.as_str() {
            "http" => Ok(Self::Http {
                authority: normalize_authority(raw_authority, 80),
                credentials,
            }),
            // Accepting `https://` here would silently dial the proxy in
            // plaintext and put `Proxy-Authorization` on the wire unencrypted;
            // TLS to the proxy is not implemented, so refuse rather than
            // downgrade.
            "https" => Err(NetError::Connect(ConnectError::config(
                DiagnosticPhase::Proxy,
                "https proxy URLs are not supported: the proxy hop is plaintext HTTP CONNECT; \
                 use http:// or terminate TLS outside this connector",
            ))),
            "socks5" | "socks5h" => Ok(Self::Socks5 {
                authority: normalize_authority(raw_authority, 1080),
                credentials,
            }),
            other => Err(NetError::Connect(ConnectError::config(
                DiagnosticPhase::Proxy,
                format!("unsupported proxy scheme: {other}"),
            ))),
        }
    }

    pub(crate) fn authority(&self) -> &str {
        match self {
            Self::Http { authority, .. } | Self::Socks5 { authority, .. } => authority,
        }
    }

    pub(crate) fn credentials(&self) -> Option<&(String, String)> {
        match self {
            Self::Http { credentials, .. } | Self::Socks5 { credentials, .. } => {
                credentials.as_ref()
            }
        }
    }

    /// Route identity: scheme and authority, never credentials.
    pub(crate) fn route_identity(&self) -> String {
        match self {
            Self::Http { authority, .. } => format!("http:{authority}"),
            Self::Socks5 { authority, .. } => format!("socks5:{authority}"),
        }
    }
}

/// A connector that reaches `target` through `proxy`.
pub struct ProxyConnector<C: Connector> {
    inner: C,
    proxy: Proxy,
    handshake_timeout: Option<Duration>,
}

impl<C: Connector> ProxyConnector<C> {
    /// Wrap `inner` to tunnel outbound connections through `proxy`.
    pub fn new(inner: C, proxy: Proxy) -> Self {
        Self {
            inner,
            proxy,
            handshake_timeout: Some(crate::handshake::DEFAULT_HANDSHAKE_TIMEOUT),
        }
    }

    /// Replace the proxy-tunnel bound. `None` removes it; only do that when an
    /// outer deadline exists that reports the stall as a connection failure.
    #[must_use]
    pub fn with_handshake_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.handshake_timeout = timeout;
        self
    }
}

impl<C: Connector> Connector for ProxyConnector<C> {
    fn socket_shape(&self) -> Option<String> {
        self.inner.socket_shape()
    }

    fn route_shape(&self) -> Option<String> {
        Some(self.proxy.route_identity())
    }

    fn egress_confinement(&self) -> Option<crate::connect::EgressConfinement> {
        self.inner.egress_confinement()
    }

    async fn connect(
        &self,
        target: &Target,
        recorder: &TraceCollector,
    ) -> Result<Established, NetError> {
        // The socket goes to the proxy; the target is named inside the tunnel.
        let hop = Target::plain(self.proxy.authority().to_string());
        let established = self.inner.connect(&hop, recorder).await?;
        let stream = established.stream;

        let handshake = async {
            match &self.proxy {
                Proxy::Http { credentials, .. } => {
                    http_connect(stream, &target.authority, credentials.as_ref()).await
                }
                Proxy::Socks5 { credentials, .. } => {
                    let mut stream = stream;
                    socks5_connect(&mut stream, &target.authority, credentials.as_ref()).await?;
                    Ok(stream)
                }
            }
        };
        let stream = match crate::handshake::bound(
            self.handshake_timeout,
            DiagnosticPhase::Proxy,
            "proxy handshake",
            self.proxy.authority(),
            recorder,
            handshake,
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => {
                recorder.record_error(error.diagnostic());
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        recorder.mark(EventKind::ProxyTunnel, 0, 0);

        // Apply wire-shaping policy inside the established tunnel so TLS
        // ClientHello writes (not the proxy CONNECT/SOCKS5 handshake) are split.
        let stream = crate::evasion::SegmentingIo::apply_policy(stream, target.evasion());

        Ok(Established {
            stream,
            local_port: established.local_port,
            socket: established.socket,
            alpn: None,
            alpn_protocol: None,
        })
    }
}

/// Preserves bytes read past the HTTP `CONNECT` response head (for example an
/// eager peer greeting coalesced in the same TCP segment) while forwarding
/// `socket_tap()` to the underlying transport.
struct PrefixedTransport {
    prefix: BytesMut,
    inner: Box<dyn Transport>,
}

impl Transport for PrefixedTransport {
    fn socket_tap(&mut self) -> Option<&mut netune_trace::SocketTap> {
        self.inner.socket_tap()
    }
}

impl AsyncRead for PrefixedTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let take = this.prefix.len().min(buf.remaining());
            buf.put_slice(&this.prefix[..take]);
            this.prefix.advance(take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Establish an HTTP `CONNECT` tunnel to `authority`, preserving any bytes read
/// past the proxy's `200` response head.
async fn http_connect(
    mut stream: Box<dyn Transport>,
    authority: &str,
    credentials: Option<&(String, String)>,
) -> Result<Box<dyn Transport>, NetError> {
    // Direct connector callers bypass `Client::plan`, so validate here too: the
    // authority is interpolated into a request line and a `Host` header.
    netune_http1::validate_host_field(authority.as_bytes()).map_err(|error| {
        NetError::Connect(ConnectError::config(
            DiagnosticPhase::Proxy,
            format!("proxy CONNECT authority is invalid: {error}"),
        ))
    })?;
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: keep-alive\r\n"
    );
    if let Some((user, password)) = credentials {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        request.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|error| {
            NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, authority, error))
        })?;
    stream.flush().await.map_err(|error| {
        NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, authority, error))
    })?;

    let mut reader = Http1Reader::with_limits(stream, Limits::default());
    let head = reader
        .read_response_head(&http::Method::CONNECT)
        .await
        .map_err(|error| {
            NetError::Connect(
                ConnectError::proxy(authority, format!("proxy CONNECT response: {error}"))
                    .with_source(error),
            )
        })?;
    if !head.status.is_success() {
        return Err(NetError::Connect(ConnectError::proxy(
            authority,
            format!("proxy refused the tunnel: HTTP {}", head.status),
        )));
    }
    let (stream, leftover) = reader.into_inner();
    if leftover.is_empty() {
        Ok(stream)
    } else {
        Ok(Box::new(PrefixedTransport {
            prefix: leftover,
            inner: stream,
        }))
    }
}

/// Complete the RFC 1928 method negotiation and optional RFC 1929
/// username/password subnegotiation on `stream`.
///
/// Shared by TCP `CONNECT` and UDP `ASSOCIATE` so both paths enforce identical
/// greeting, authentication, and flush semantics.
pub(crate) async fn socks5_handshake(
    stream: &mut Box<dyn Transport>,
    peer: &str,
    credentials: Option<&(String, String)>,
) -> Result<(), NetError> {
    // Greeting: offer user/pass auth when we have it, then "no auth".
    let greeting: &[u8] = if credentials.is_some() {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream.write_all(greeting).await.map_err(|error| {
        NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, peer, error))
    })?;
    stream.flush().await.map_err(|error| {
        NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, peer, error))
    })?;
    let mut chosen = [0u8; 2];
    stream.read_exact(&mut chosen).await.map_err(|error| {
        NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, peer, error))
    })?;
    if chosen[0] != 0x05 {
        return Err(NetError::Connect(ConnectError::proxy(
            peer,
            "socks5: not a SOCKS5 proxy",
        )));
    }
    match chosen[1] {
        0x00 => Ok(()),
        0x02 => {
            let (user, password) = credentials.ok_or_else(|| {
                NetError::Connect(ConnectError::proxy(
                    peer,
                    "socks5: proxy requires credentials",
                ))
            })?;
            if user.len() > 255 || password.len() > 255 {
                return Err(NetError::Connect(ConnectError::config(
                    DiagnosticPhase::Proxy,
                    "socks5: credential too long",
                )));
            }
            let mut auth = vec![0x01, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(password.len() as u8);
            auth.extend_from_slice(password.as_bytes());
            stream.write_all(&auth).await.map_err(|error| {
                NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, peer, error))
            })?;
            stream.flush().await.map_err(|error| {
                NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, peer, error))
            })?;
            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).await.map_err(|error| {
                NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, peer, error))
            })?;
            if reply[0] != 0x01 || reply[1] != 0x00 {
                return Err(NetError::Connect(ConnectError::proxy(
                    peer,
                    "socks5: authentication rejected",
                )));
            }
            Ok(())
        }
        0xFF => Err(NetError::Connect(ConnectError::proxy(
            peer,
            "socks5: no acceptable auth method",
        ))),
        other => Err(NetError::Connect(ConnectError::proxy(
            peer,
            format!("socks5: unsupported auth method {other}"),
        ))),
    }
}

/// Establish a SOCKS5 tunnel to `authority` (domain name resolution is left to
/// the proxy, which is the point of using one).
async fn socks5_connect(
    stream: &mut Box<dyn Transport>,
    authority: &str,
    credentials: Option<&(String, String)>,
) -> Result<(), NetError> {
    let (host, port) = split_authority(authority)?;
    let host = host.to_string();

    socks5_handshake(stream, authority, credentials).await?;

    // CONNECT with an ATYP=domain request.
    if host.len() > 255 {
        return Err(NetError::Connect(ConnectError::config(
            DiagnosticPhase::Proxy,
            "socks5: host too long",
        )));
    }
    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&request).await.map_err(|error| {
        NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, authority, error))
    })?;
    stream.flush().await.map_err(|error| {
        NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, authority, error))
    })?;

    let mut reply = [0u8; 4];
    stream.read_exact(&mut reply).await.map_err(|error| {
        NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, authority, error))
    })?;
    if reply[0] != 0x05 || reply[1] != 0x00 {
        return Err(NetError::Connect(ConnectError::proxy(
            authority,
            format!("socks5: connect failed (code {:#04x})", reply[1]),
        )));
    }
    // Drain the bound address, whose length depends on ATYP.
    match reply[3] {
        0x01 => {
            let mut rest = [0u8; 4 + 2];
            stream.read_exact(&mut rest).await.map_err(|error| {
                NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, authority, error))
            })?;
        }
        0x04 => {
            let mut rest = [0u8; 16 + 2];
            stream.read_exact(&mut rest).await.map_err(|error| {
                NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, authority, error))
            })?;
        }
        0x03 => {
            let mut length = [0u8; 1];
            stream.read_exact(&mut length).await.map_err(|error| {
                NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, authority, error))
            })?;
            let mut rest = vec![0u8; length[0] as usize + 2];
            stream.read_exact(&mut rest).await.map_err(|error| {
                NetError::Connect(ConnectError::io(DiagnosticPhase::Proxy, authority, error))
            })?;
        }
        other => {
            return Err(NetError::Connect(ConnectError::proxy(
                authority,
                format!("socks5: unknown address type {other}"),
            )));
        }
    }
    Ok(())
}

fn split_authority(authority: &str) -> Result<(&str, u16), NetError> {
    let (host, port) = parse_authority(authority).map_err(|reason| {
        NetError::Connect(ConnectError::config(
            DiagnosticPhase::Proxy,
            format!("invalid target authority {authority:?}: {reason}"),
        ))
    })?;
    let port = port.ok_or_else(|| {
        NetError::Connect(ConnectError::config(
            DiagnosticPhase::Proxy,
            format!("authority has no port: {authority}"),
        ))
    })?;
    Ok((host, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_urls_parse_with_and_without_credentials() {
        assert_eq!(
            Proxy::parse("http://127.0.0.1:8080").expect("parse"),
            Proxy::Http {
                authority: "127.0.0.1:8080".into(),
                credentials: None
            }
        );
        assert_eq!(
            Proxy::parse("socks5://user:secret@proxy.example:1080").expect("parse"),
            Proxy::Socks5 {
                authority: "proxy.example:1080".into(),
                credentials: Some(("user".into(), "secret".into()))
            }
        );
        assert_eq!(
            Proxy::parse("socks5h://proxy.example:1080/").expect("parse"),
            Proxy::Socks5 {
                authority: "proxy.example:1080".into(),
                credentials: None
            }
        );
    }

    #[test]
    fn an_unknown_scheme_is_refused() {
        let error = Proxy::parse("ftp://proxy.example:21").expect_err("unsupported");
        assert_eq!(error.class(), "connect");
    }

    #[tokio::test]
    async fn a_connect_authority_with_control_bytes_is_refused_before_writing() {
        let (client, _proxy) = tokio::io::duplex(64);
        let stream: Box<dyn Transport> = Box::new(client);
        let error = match http_connect(stream, "evil.example\r\nX-Injected: 1", None).await {
            Ok(_) => panic!("a control byte must not reach the proxy request line"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("authority is invalid"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn http_connect_preserves_coalesced_post_head_bytes() {
        let (client, mut proxy) = tokio::io::duplex(256);
        let server = tokio::spawn(async move {
            let mut req = [0u8; 256];
            let _ = proxy.read(&mut req).await.expect("read connect");
            proxy
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nEARLY-TLS-RECORD")
                .await
                .expect("write response + coalesced payload");
        });
        let mut tunneled = http_connect(Box::new(client), "example.test:443", None)
            .await
            .expect("connect");
        let mut early = [0u8; 16];
        tunneled.read_exact(&mut early).await.expect("read early");
        assert_eq!(&early, b"EARLY-TLS-RECORD");
        server.await.expect("server");
    }

    #[test]
    fn proxy_parse_defaults_ports_and_ignores_at_in_path() {
        assert_eq!(
            Proxy::parse("socks5://proxy.example/foo@bar").expect("parse"),
            Proxy::Socks5 {
                authority: "proxy.example:1080".into(),
                credentials: None,
            }
        );
        assert_eq!(
            Proxy::parse("HTTP://proxy.example").expect("parse"),
            Proxy::Http {
                authority: "proxy.example:80".into(),
                credentials: None,
            }
        );
    }

    #[test]
    fn an_https_proxy_is_refused_instead_of_downgraded_to_plaintext() {
        let error = Proxy::parse("https://proxy.example:8443").expect_err("unsupported");
        assert_eq!(error.class(), "connect");
        assert!(
            error.to_string().contains("plaintext"),
            "the refusal must explain why: {error}"
        );
    }

    #[test]
    fn authority_splitting_handles_ipv6_literals() {
        assert_eq!(
            split_authority("example.com:443").expect("split"),
            ("example.com", 443)
        );
        assert_eq!(split_authority("[::1]:8443").expect("split"), ("::1", 8443));
        assert!(split_authority("example.com").is_err());
    }
}
