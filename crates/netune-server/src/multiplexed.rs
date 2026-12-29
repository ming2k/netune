//! Translation shared by HTTP/2 and HTTP/3. Framing and stream termination
//! stay with each wire adapter.
use bytes::Bytes;
use http::{HeaderMap, HeaderName, Method, Version, header};
use netune_http1::{BodyKind, IncomingRequest, TargetForm};
use netune_trace::TraceCollector;
use tokio::time::Instant;

use crate::body::BodySource;
use crate::dispatch::Prepared;
use crate::handler::{Handler, Response};
use crate::listener::Listener;

pub(crate) struct StreamRequest {
    pub method: Method,
    pub path: Bytes,
    pub headers: HeaderMap,
    pub version: Version,
    pub received_at: Instant,
}

impl StreamRequest {
    pub(crate) async fn dispatch(
        self,
        config: &Listener,
        handler: &dyn Handler,
        source: &mut dyn BodySource,
        recorder: &TraceCollector,
        stream: u32,
    ) -> Response {
        let form = if self.path.as_ref() == b"*" {
            TargetForm::Asterisk
        } else if self.method == Method::CONNECT && self.path.is_empty() {
            TargetForm::Authority
        } else {
            TargetForm::Origin
        };
        let head = IncomingRequest::new(
            self.method,
            self.path,
            form,
            self.version,
            self.headers,
            BodyKind::StreamEnd,
        );
        match Prepared::new(head, config, recorder, stream, self.received_at) {
            Ok(request) => request.run(handler, source).await.response,
            Err(status) => Response::with_status(status, Bytes::new()),
        }
    }
}

/// Remove both fixed hop-by-hop fields and every field named by Connection.
/// Stream framing is owned by the codec; `content-length` is retained so
/// representation metadata (including `HEAD` responses) survives intact, while
/// `te` is a request-only field.
pub(crate) fn response_headers(mut headers: HeaderMap) -> HeaderMap {
    let nominated: Vec<_> = headers
        .get_all(header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&b| b == b','))
        .filter_map(|token| HeaderName::from_bytes(token.trim_ascii()).ok())
        .collect();
    for name in nominated {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "upgrade",
        "transfer-encoding",
        "te",
    ] {
        headers.remove(name);
    }
    crate::date::stamp(&mut headers);
    headers
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn connection_options_are_removed_across_all_field_lines() {
        let mut fields = HeaderMap::new();
        fields.append(
            header::CONNECTION,
            HeaderValue::from_static("Keep-Alive, X-One"),
        );
        fields.append(header::CONNECTION, HeaderValue::from_static(" x-two "));
        for name in [
            "x-one",
            "x-two",
            "keep-alive",
            "proxy-connection",
            "upgrade",
            "transfer-encoding",
            "te",
            "content-length",
            "x-end-to-end",
        ] {
            fields.insert(name, HeaderValue::from_static("value"));
        }
        let clean = response_headers(fields);
        assert_eq!(clean.len(), 3);
        assert!(clean.contains_key(header::DATE));
        assert_eq!(clean[header::CONTENT_LENGTH], "value");
        assert_eq!(clean["x-end-to-end"], "value");
    }
}
