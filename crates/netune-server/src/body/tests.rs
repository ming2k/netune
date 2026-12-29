use super::*;
use crate::ServerConfig;

/// A body source over a fixed list of chunks, so the reader's accounting is testable
/// without a socket or a codec.
struct Chunks {
    chunks: std::collections::VecDeque<Bytes>,
}

impl BodySource for Chunks {
    fn next_chunk(&mut self) -> ChunkFuture<'_> {
        Box::pin(async move { Ok(self.chunks.pop_front()) })
    }
}

fn recorder() -> TraceCollector {
    TraceCollector::start_ingress(64)
}

#[tokio::test]
async fn every_chunk_is_handed_over_and_the_end_is_recorded() {
    let mut source = Chunks {
        chunks: [Bytes::from_static(b"hello"), Bytes::from_static(b" world")]
            .into_iter()
            .collect(),
    };
    let recorder = recorder();
    let mut budget = BodyBudget::new(&ServerConfig::for_tests().listening());
    let mut body = RequestBody::new(&mut source, recorder.clone(), 0, &mut budget);
    assert_eq!(
        body.read_to_end().await.expect("body").as_ref(),
        b"hello world"
    );
    assert!(body.is_finished());
    assert_eq!(body.bytes_read(), 11);

    let log = recorder.log();
    assert!(log.first_of(EventKind::RequestBodyStart).is_some());
    assert_eq!(
        log.first_of(EventKind::RequestBodyEnd).map(|event| event.a),
        Some(11)
    );
}

#[tokio::test]
async fn a_handler_ceiling_is_enforced_before_the_buffer_grows_past_it() {
    let mut source = Chunks {
        chunks: [Bytes::from_static(b"0123456789")].into_iter().collect(),
    };
    let mut budget = BodyBudget::new(&ServerConfig::for_tests().listening());
    let mut body = RequestBody::new(&mut source, recorder(), 0, &mut budget);
    let error = body
        .read_to_end_within(4)
        .await
        .expect_err("over the handler's own ceiling");
    assert_eq!(error.class(), "limit");
}

#[tokio::test]
async fn reading_a_finished_body_is_not_an_error() {
    let mut source = Chunks {
        chunks: std::collections::VecDeque::new(),
    };
    let mut budget = BodyBudget::new(&ServerConfig::for_tests().listening());
    let mut body = RequestBody::new(&mut source, recorder(), 0, &mut budget);
    assert!(body.next_chunk().await.expect("end").is_none());
    assert!(body.next_chunk().await.expect("end again").is_none());
}

#[tokio::test(start_paused = true)]
async fn body_deadline_is_cumulative_even_when_more_data_is_ready() {
    let mut source = Chunks {
        chunks: [Bytes::from_static(b"a"), Bytes::from_static(b"b")].into(),
    };
    let config = ServerConfig::for_tests().listening();
    let mut budget = BodyBudget::new(&config);
    let recorder = recorder();
    let mut body = RequestBody::new(&mut source, recorder.clone(), 3, &mut budget);
    tokio::time::advance(config.body_timeout / 2).await;
    assert!(body.next_chunk().await.expect("first").is_some());
    tokio::time::advance(config.body_timeout / 2).await;
    assert!(
        matches!(body.next_chunk().await, Err(HttpError::Io(e)) if e.kind() == std::io::ErrorKind::TimedOut)
    );
    assert_eq!(budget.failure, Some(http::StatusCode::REQUEST_TIMEOUT));
    assert_eq!(source.chunks.len(), 1);
    assert_diagnostic(&recorder, 3, DiagnosticCode::SERVER_BODY_TIMEOUT);
}

#[tokio::test]
async fn fragmented_body_limit_is_terminal_before_delivery() {
    let mut source = Chunks {
        chunks: [
            Bytes::from_static(b"ab"),
            Bytes::from_static(b"c"),
            Bytes::from_static(b"d"),
        ]
        .into(),
    };
    let config = ServerConfig::for_tests()
        .with_limits(netune_http1::Limits::for_ingress().with_max_body_bytes(2))
        .listening();
    let mut budget = BodyBudget::new(&config);
    let recorder = recorder();
    let mut body = RequestBody::new(&mut source, recorder.clone(), 5, &mut budget);
    assert_eq!(
        body.next_chunk()
            .await
            .expect("at limit")
            .expect("data")
            .len(),
        2
    );
    assert!(matches!(
        body.next_chunk().await,
        Err(HttpError::LimitExceeded(_))
    ));
    assert!(body.next_chunk().await.is_err());
    assert_eq!(body.bytes_read(), 2);
    assert!(!body.is_finished());
    assert_eq!(source.chunks.len(), 1);
    assert_diagnostic(&recorder, 5, DiagnosticCode::SERVER_LIMIT);
}

fn assert_diagnostic(recorder: &TraceCollector, stream: u32, code: DiagnosticCode) {
    let diagnostics = recorder.diagnostics();
    assert_eq!(diagnostics.len(), 1);
    let record = diagnostics.last_error().expect("recorded failure");
    assert_eq!(record.code, code);
    assert!(recorder.log().iter().any(|event| event.stream == stream
        && event.a == code.raw()
        && event.b == record.sequence));
}

#[tokio::test]
async fn a_declared_length_must_match_the_consumed_stream() {
    for length in [1, 3] {
        let mut source = Chunks {
            chunks: [Bytes::from_static(b"ab")].into(),
        };
        let mut budget = BodyBudget::new(&ServerConfig::for_tests().listening());
        budget.declared = Some(length);
        let mut body = RequestBody::new(&mut source, recorder(), 1, &mut budget);
        assert!(body.read_to_end().await.is_err());
        assert!(!body.is_finished());
        assert_eq!(budget.failure, Some(http::StatusCode::BAD_REQUEST));
    }
}

#[tokio::test]
async fn buffered_capacity_follows_the_last_bytes_clone() {
    let config = ServerConfig::for_tests()
        .with_exchange_limits(2, 4)
        .listening();
    let collect = || async {
        let mut source = Chunks {
            chunks: [Bytes::from_static(b"ab"), Bytes::from_static(b"cd")].into(),
        };
        let mut budget = BodyBudget::new(&config);
        RequestBody::new(&mut source, recorder(), 0, &mut budget)
            .read_to_end()
            .await
    };
    let bytes = collect().await.expect("first");
    let retained = bytes.clone();
    drop(bytes);
    assert!(collect().await.is_err());
    drop(retained);
    assert_eq!(collect().await.expect("released").as_ref(), b"abcd");
}
