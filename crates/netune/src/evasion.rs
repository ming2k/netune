//! Evasion transport wrappers: wire segmentation and sub-record splitting (ADR-0006).
//!
//! Deep Packet Inspection (DPI) devices and middleboxes inspect TLS handshakes
//! by matching plaintext Server Name Indication (SNI) patterns within individual
//! TCP segments.
//!
//! [`SegmentingIo`] splits outgoing writes (such as the initial TLS ClientHello flight)
//! into smaller chunks across distinct TCP writes. By pacing chunks with small inter-chunk
//! gaps, the transport forces the OS kernel to flush each slice into an independent TCP packet,
//! preventing pattern matching by stateless DPI filters.

use netune_trace::EvasionPolicy;
use std::cmp::min;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

/// A transport wrapper that limits maximum write chunk size during early flight bytes.
pub struct SegmentingIo<T> {
    inner: T,
    chunk_size: usize,
    /// Only segment the first `limit` bytes (e.g. handshake phase), then pass through full writes.
    segment_limit: usize,
    /// Total bytes written through this stream so far.
    written: usize,
    /// Optional gap between sliced chunks to force separate TCP frames on the wire.
    inter_chunk_gap: Option<Duration>,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl<T: crate::connect::Transport> crate::connect::Transport for SegmentingIo<T> {
    fn socket_tap(&mut self) -> Option<&mut netune_trace::SocketTap> {
        self.inner.socket_tap()
    }
}

impl<T> SegmentingIo<T> {
    /// Wrap `inner` to chunk outgoing writes into slices of at most `chunk_size` bytes
    /// for the first `segment_limit` bytes.
    pub fn new(inner: T, chunk_size: usize, segment_limit: usize) -> Self {
        Self {
            inner,
            chunk_size: chunk_size.max(1),
            segment_limit,
            written: 0,
            inter_chunk_gap: None,
            sleep: None,
        }
    }

    /// Wrap `inner` according to a named evasion policy.
    ///
    /// `EvasionPolicy::None` returns `None`, so the caller keeps the bare stream
    /// without wrapping it in a pass-through type.
    pub fn for_policy(inner: T, policy: EvasionPolicy) -> Option<Self> {
        match policy {
            EvasionPolicy::None => None,
            EvasionPolicy::SniSplit {
                chunk_size,
                segment_limit,
                gap_us,
            } => {
                let mut wrapped = Self::new(inner, chunk_size as usize, segment_limit as usize);
                if gap_us > 0 {
                    wrapped.inter_chunk_gap = Some(Duration::from_micros(u64::from(gap_us)));
                }
                Some(wrapped)
            }
        }
    }

    /// Wrap `inner` according to a named evasion policy, returning it boxed.
    pub(crate) fn apply_policy(
        inner: T,
        policy: EvasionPolicy,
    ) -> Box<dyn crate::connect::Transport>
    where
        T: crate::connect::Transport + 'static,
    {
        match policy {
            EvasionPolicy::None => Box::new(inner),
            policy => match SegmentingIo::for_policy(inner, policy) {
                Some(wrapped) => Box::new(wrapped),
                None => unreachable!("non-None EvasionPolicy always builds SegmentingIo"),
            },
        }
    }

    /// Construct the preset tuned for SNI segmentation from [`EvasionPolicy::sni_split`].
    pub fn for_sni(inner: T) -> Self {
        match Self::for_policy(inner, EvasionPolicy::sni_split()) {
            Some(wrapped) => wrapped,
            None => unreachable!("EvasionPolicy::sni_split always yields a SegmentingIo"),
        }
    }

    /// Set an inter-chunk delay to guarantee discrete TCP segment transmission.
    pub fn with_gap(mut self, gap: Duration) -> Self {
        self.inter_chunk_gap = Some(gap);
        self
    }

    /// Access the underlying transport.
    pub fn get_ref(&self) -> &T {
        &self.inner
    }

    /// Access the underlying transport mutably.
    pub fn get_mut(&mut self) -> &mut T {
        &mut self.inner
    }

    /// Consume this wrapper and return the inner transport.
    pub fn into_inner(self) -> T {
        self.inner
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for SegmentingIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for SegmentingIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if let Some(mut sleep) = self.sleep.take()
            && sleep.as_mut().poll(cx).is_pending()
        {
            self.sleep = Some(sleep);
            return Poll::Pending;
        }

        let to_write = if self.written < self.segment_limit {
            min(
                buf.len(),
                min(self.chunk_size, self.segment_limit - self.written),
            )
        } else {
            buf.len()
        };

        match Pin::new(&mut self.inner).poll_write(cx, &buf[..to_write]) {
            Poll::Ready(Ok(n)) => {
                self.written = self.written.saturating_add(n);
                if self.written < self.segment_limit
                    && let Some(gap) = self.inter_chunk_gap
                {
                    self.sleep = Some(Box::pin(tokio::time::sleep(gap)));
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncWriteExt;

    #[derive(Default, Clone)]
    struct ChunkRecorder {
        chunks: Arc<Mutex<Vec<usize>>>,
        data: Arc<Mutex<Vec<u8>>>,
    }

    impl AsyncWrite for ChunkRecorder {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.chunks.lock().unwrap().push(buf.len());
            self.data.lock().unwrap().extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn segmenting_io_caps_write_sizes_during_initial_flight() {
        let recorder = ChunkRecorder::default();
        let mut segmented = SegmentingIo::new(recorder.clone(), 10, 25);

        // First write: 20 bytes -> should be written in chunks of at most 10.
        let data = b"0123456789abcdefghij";
        segmented.write_all(data).await.expect("write_all");

        // Second write: 10 bytes -> first 5 are capped (20 + 5 = 25 limit), subsequent bytes bypass.
        segmented.write_all(b"KLMNOPQRST").await.expect("write_all");

        let recorded_chunks = recorder.chunks.lock().unwrap().clone();
        assert_eq!(recorded_chunks, vec![10, 10, 5, 5]);

        let all_data = recorder.data.lock().unwrap().clone();
        assert_eq!(all_data, b"0123456789abcdefghijKLMNOPQRST");
    }
}
