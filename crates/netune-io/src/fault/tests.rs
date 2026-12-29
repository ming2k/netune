use super::*;

#[test]
fn an_empty_script_admits_everything() {
    let mut script = FaultScript::empty();
    let now = Instant::now();
    for _ in 0..10 {
        assert_eq!(script.admit(now), Admit::Read(None));
        script.delivered(16);
    }
}

#[test]
fn a_delay_blocks_until_its_deadline_then_admits() {
    let mut script = FaultScript::new(vec![(0, Fault::Delay(Duration::from_millis(50)))]);
    let now = Instant::now();
    match script.admit(now) {
        Admit::Wait(deadline) => assert!(deadline > now, "the stall is in the future"),
        other => panic!("expected a wait, got {other:?}"),
    }
    // Still waiting before the deadline…
    assert!(matches!(
        script.admit(now + Duration::from_millis(10)),
        Admit::Wait(_)
    ));
    // …admitting after it, exactly once (the fault is retired).
    assert!(matches!(
        script.admit(now + Duration::from_millis(60)),
        Admit::Read(None)
    ));
    assert!(matches!(
        script.admit(now + Duration::from_millis(70)),
        Admit::Read(None)
    ));
}

#[test]
fn a_split_caps_reads_within_its_span() {
    let mut script = FaultScript::new(vec![(
        0,
        Fault::Split {
            span: 10,
            per_read: 4,
        },
    )]);
    let now = Instant::now();
    assert_eq!(script.admit(now), Admit::Read(Some(4)));
    script.delivered(4);
    assert_eq!(
        script.admit(now),
        Admit::Read(Some(4)),
        "still within the span"
    );
    script.delivered(4);
    assert_eq!(script.admit(now), Admit::Read(Some(4)));
    script.delivered(4);
    // 12 > span 10: the split is done, reads are uncapped.
    assert_eq!(script.admit(now), Admit::Read(None));
}

#[test]
fn truncate_reports_eof_at_its_offset() {
    let mut script = FaultScript::new(vec![(8, Fault::Truncate)]);
    let now = Instant::now();
    assert_eq!(
        script.admit(now),
        Admit::Read(Some(8)),
        "before the offset, a read stops at the offset"
    );
    script.delivered(8);
    assert_eq!(script.admit(now), Admit::Eof);
}

#[test]
fn reset_reports_a_connection_error_at_its_offset() {
    let mut script = FaultScript::new(vec![(16, Fault::Reset)]);
    let now = Instant::now();
    script.delivered(15);
    assert_eq!(script.admit(now), Admit::Read(Some(1)));
    script.delivered(1);
    assert!(matches!(script.admit(now), Admit::Reset));
}

#[test]
fn a_read_never_runs_past_the_next_fault() {
    // The whole payload is available at once. Without a cap the first read
    // would deliver all of it and the reset at byte 16 would never be seen.
    let mut script = FaultScript::new(vec![(16, Fault::Reset)]);
    let now = Instant::now();
    assert_eq!(script.admit(now), Admit::Read(Some(16)));
    script.delivered(16);
    assert!(matches!(script.admit(now), Admit::Reset));
    // With every fault spent, reads are uncapped.
    assert_eq!(script.admit(now), Admit::Read(None));
}

#[test]
fn faults_fire_in_offset_order() {
    let mut script = FaultScript::new(vec![
        (
            4,
            Fault::Split {
                span: 4,
                per_read: 2,
            },
        ),
        (12, Fault::Reset),
    ]);
    let now = Instant::now();
    // Before the split's offset, a read stops at that offset…
    assert_eq!(script.admit(now), Admit::Read(Some(4)));
    script.delivered(4);
    // …then the split caps reads for its 4-byte span…
    assert_eq!(script.admit(now), Admit::Read(Some(2)));
    script.delivered(2);
    assert_eq!(script.admit(now), Admit::Read(Some(2)));
    script.delivered(2);
    // (delivered = 8, past the span) …and then a read stops at the reset's
    // offset.
    assert_eq!(script.admit(now), Admit::Read(Some(4)));
    script.delivered(4);
    // …until the reset at offset 12.
    assert!(matches!(script.admit(now), Admit::Reset));
}

// -- end to end: the wrapper drives a real stream ----------------------
//
// The state machine is pure; these tests prove the `AsyncRead` impl
// actually enforces it against live bytes, over a tokio duplex pair.

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// A duplex stream that has `data` sitting in it, wrapped in `FaultIo`.
async fn faulted_stream(
    data: &'static [u8],
    faults: impl IntoIterator<Item = (usize, Fault)>,
) -> (FaultIo<DuplexStream>, tokio::task::JoinHandle<()>) {
    let (mut writer, reader) = tokio::io::duplex(64);
    let feeder = tokio::spawn(async move {
        writer.write_all(data).await.expect("feed");
    });
    (
        FaultIo::new(reader, Arc::new(Mutex::new(FaultScript::new(faults)))),
        feeder,
    )
}

#[tokio::test]
async fn an_empty_script_passes_every_byte_through() {
    let (mut stream, feeder) = faulted_stream(b"hello world", []).await;
    let mut got: Vec<u8> = Vec::new();
    stream.read_to_end(&mut got).await.expect("read");
    assert_eq!(got, b"hello world", "chaos off is a provable passthrough");
    feeder.await.expect("feeder");
}

#[tokio::test]
async fn a_split_is_enforced_as_a_cap_per_read() {
    let (mut stream, feeder) = faulted_stream(
        b"abcdefgh",
        [(
            0,
            Fault::Split {
                span: 8,
                per_read: 3,
            },
        )],
    )
    .await;
    let mut first = [0u8; 16];
    let read = stream.read(&mut first).await.expect("read");
    assert_eq!(
        read, 3,
        "the first read is capped at per_read, not the buffer"
    );
    let second = stream.read(&mut first).await.expect("read");
    assert_eq!(second, 3, "and the next one too");
    feeder.await.expect("feeder");
}

#[tokio::test]
async fn a_truncate_ends_the_stream_before_the_data_does() {
    let (mut stream, feeder) = faulted_stream(b"0123456789", [(4, Fault::Truncate)]).await;
    // A reader that wants everything gets EOF after 4 bytes.
    let mut chunk = [0u8; 64];
    let read = stream.read(&mut chunk).await.expect("read");
    assert!(read >= 4, "the first read carries the pre-offset bytes");
    let read = stream.read(&mut chunk).await.expect("read");
    assert_eq!(read, 0, "then EOF, though 6 more bytes were in flight");
    feeder.await.expect("feeder");
}

#[tokio::test]
async fn a_reset_is_a_connection_error_mid_stream() {
    let (mut stream, feeder) = faulted_stream(b"0123456789", [(4, Fault::Reset)]).await;
    let mut chunk = [0u8; 64];
    let read = stream.read(&mut chunk).await.expect("first read");
    assert!(read >= 4);
    let error = stream
        .read(&mut chunk)
        .await
        .expect_err("the next read is a reset");
    assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    feeder.await.expect("feeder");
}

#[tokio::test]
async fn a_delay_stalls_the_reader_until_it_passes() {
    let (mut stream, feeder) =
        faulted_stream(b"abcdef", [(0, Fault::Delay(Duration::from_millis(80)))]).await;
    let started = Instant::now();
    let mut got: Vec<u8> = Vec::new();
    stream.read_to_end(&mut got).await.expect("read");
    assert_eq!(got, b"abcdef");
    assert!(
        started.elapsed() >= Duration::from_millis(70),
        "the read path really waited: {:?}",
        started.elapsed()
    );
    feeder.await.expect("feeder");
}

#[test]
fn chained_zero_delays_do_not_overflow_the_stack() {
    let faults = std::iter::repeat_n((0, Fault::Delay(Duration::ZERO)), 50_000);
    let mut script = FaultScript::new(faults);
    assert_eq!(script.admit(Instant::now()), Admit::Read(None));
}

#[tokio::test]
async fn chained_zero_delays_stream_cleanly_through_fault_io() {
    let faults = std::iter::repeat_n((0, Fault::Delay(Duration::ZERO)), 10_000);
    let (mut stream, feeder) = faulted_stream(b"ok", faults).await;
    let mut got = Vec::new();
    stream.read_to_end(&mut got).await.expect("read");
    assert_eq!(got, b"ok");
    feeder.await.expect("feeder");
}

#[test]
fn split_per_read_zero_clamps_to_one_and_saturates_overflows() {
    let mut script = FaultScript::new([
        (
            0,
            Fault::Split {
                span: 2,
                per_read: 0,
            },
        ),
        (
            2,
            Fault::Split {
                span: usize::MAX,
                per_read: 0,
            },
        ),
    ]);
    let now = Instant::now();
    assert_eq!(script.admit(now), Admit::Read(Some(1)));
    script.delivered(1);
    assert_eq!(script.admit(now), Admit::Read(Some(1)));
    script.delivered(1);
    assert_eq!(script.admit(now), Admit::Read(Some(1)));
    script.delivered(usize::MAX);
    assert_eq!(script.admit(now), Admit::Read(None));
}

#[test]
fn extreme_delay_duration_does_not_panic_on_overflow() {
    let mut script = FaultScript::new([(0, Fault::Delay(Duration::MAX))]);
    let now = Instant::now();
    match script.admit(now) {
        Admit::Wait(deadline) => assert!(deadline > now),
        other => panic!("expected Wait, got {other:?}"),
    }
}

#[tokio::test]
async fn split_per_read_zero_never_emits_fake_eof() {
    let (mut stream, feeder) = faulted_stream(
        b"abcd",
        [(
            0,
            Fault::Split {
                span: 3,
                per_read: 0,
            },
        )],
    )
    .await;
    let mut buf = [0u8; 8];
    assert_eq!(stream.read(&mut buf).await.expect("first"), 1);
    assert_eq!(buf[0], b'a');
    assert_eq!(stream.read(&mut buf).await.expect("second"), 1);
    assert_eq!(buf[0], b'b');
    assert_eq!(stream.read(&mut buf).await.expect("third"), 1);
    assert_eq!(buf[0], b'c');
    let mut rest = Vec::new();
    stream.read_to_end(&mut rest).await.expect("rest");
    assert_eq!(rest, b"d");
    feeder.await.expect("feeder");
}

#[tokio::test(flavor = "current_thread")]
async fn repeated_polling_during_delay_does_not_spawn_tasks() {
    let (mut writer, reader) = tokio::io::duplex(64);
    writer.write_all(b"delayed").await.expect("write");
    drop(writer);

    let mut stream = FaultIo::new(
        reader,
        Arc::new(Mutex::new(FaultScript::new([(
            0,
            Fault::Delay(Duration::from_millis(60)),
        )]))),
    );

    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut raw = [0u8; 16];
    let tasks_before = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();

    for _ in 0..100 {
        let mut buf = ReadBuf::new(&mut raw);
        let poll = Pin::new(&mut stream).poll_read(&mut cx, &mut buf);
        assert!(matches!(poll, Poll::Pending));
        assert!(stream.sleep.is_some());
    }

    let tasks_after = tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks();
    assert_eq!(
        tasks_after, tasks_before,
        "polling during a delay must reuse the owned Sleep without spawning tasks"
    );

    tokio::time::sleep(Duration::from_millis(80)).await;
    let mut buf = ReadBuf::new(&mut raw);
    let poll = Pin::new(&mut stream).poll_read(&mut cx, &mut buf);
    assert!(matches!(poll, Poll::Ready(Ok(()))));
    assert_eq!(buf.filled(), b"delayed");
    assert!(stream.sleep.is_none());
}

#[tokio::test]
async fn fault_io_forwards_vectored_writes() {
    struct VectoredSink {
        vectored_calls: usize,
        scalar_calls: usize,
        written: Vec<u8>,
    }

    impl AsyncWrite for VectoredSink {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.scalar_calls += 1;
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            bufs: &[IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            self.vectored_calls += 1;
            let mut total = 0;
            for slice in bufs {
                self.written.extend_from_slice(slice);
                total += slice.len();
            }
            Poll::Ready(Ok(total))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    let sink = VectoredSink {
        vectored_calls: 0,
        scalar_calls: 0,
        written: Vec::new(),
    };
    let mut io = FaultIo::new(sink, Arc::new(Mutex::new(FaultScript::empty())));
    assert!(io.is_write_vectored());
    let n = io
        .write_vectored(&[IoSlice::new(b"foo"), IoSlice::new(b"bar")])
        .await
        .expect("vectored write");
    assert_eq!(n, 6);
    let inner = io.into_inner();
    assert_eq!(inner.vectored_calls, 1);
    assert_eq!(inner.scalar_calls, 0);
    assert_eq!(inner.written, b"foobar");
}
