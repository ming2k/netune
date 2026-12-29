//! Byte-path observation strategies.
//!
//! A [`Tap`] is owned by the transport wrapper (`TimedIo`), not shared through
//! an `Arc<Mutex<...>>`. The type parameter is the cost switch: `NoTap` is a
//! zero-sized type whose methods inline to nothing, `Counters` is allocation-free
//! and reads no clock, and `Ring` owns the bounded event ring and the attempt's
//! clock origin.
//!
//! The hot path must never see `Box<dyn Tap>`: a boxed tap reintroduces the
//! allocation, vtable and indirect call that this module exists to remove.

use std::sync::Arc;
use std::time::Instant;

use crate::event::{Event, EventKind, TimeSource};
use crate::log::EventLog;
use crate::record::{Flow, TraceSink};
use crate::trace::{Fidelity, TraceMeta};

/// A strategy for observing bytes crossing one transport stream.
///
/// Implementations are consumed when the stream ends: [`Tap::finish`] returns
/// the artifact the orchestrator merges into the attempt's trace. `NoTap` and
/// `Counters` deliberately never read a clock; only `Ring` does.
pub trait Tap: Send + Unpin + 'static {
    /// The artifact produced when the stream is consumed.
    type Output: Send + 'static;

    /// What this tap can truthfully report in a trace envelope.
    fn fidelity(&self) -> Fidelity;

    /// Record one successful read of `bytes` from the transport.
    #[inline(always)]
    fn read(&mut self, _bytes: usize, _source: TimeSource) {}

    /// Record one successful write of `bytes` to the transport.
    #[inline(always)]
    fn wrote(&mut self, _bytes: usize) {}

    /// Consume the tap and hand its artifact to the cold path.
    fn finish(self) -> Self::Output;
}

/// The zero-cost tap: no clock, no allocation, no event.
///
/// The wrapper compiles to the inner stream. This is the type a caller selects
/// when it can prove it needs no observation at all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NoTap;

impl Tap for NoTap {
    type Output = ();

    #[inline(always)]
    fn fidelity(&self) -> Fidelity {
        Fidelity::none()
    }

    #[inline(always)]
    fn finish(self) {}
}

/// Constant-time byte and call counters.
///
/// This is the default L0 observation: it answers "how many bytes and calls"
/// without a clock, an allocation, or a lock. It is deliberately not a
/// substitute for an event timeline; a consumer that needs ordering selects
/// [`Ring`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counters {
    /// Total bytes read from the underlying stream.
    pub read_bytes: u64,
    /// Total bytes written to the underlying stream.
    pub write_bytes: u64,
    /// Number of read operations that moved at least 1 byte.
    pub reads: u64,
    /// Number of write operations that moved at least 1 byte.
    pub writes: u64,
}

impl Tap for Counters {
    type Output = Self;

    #[inline(always)]
    fn fidelity(&self) -> Fidelity {
        Fidelity::l0()
    }

    #[inline(always)]
    fn read(&mut self, bytes: usize, _source: TimeSource) {
        self.reads = self.reads.saturating_add(1);
        self.read_bytes = self.read_bytes.saturating_add(bytes as u64);
    }

    #[inline(always)]
    fn wrote(&mut self, bytes: usize) {
        self.writes = self.writes.saturating_add(1);
        self.write_bytes = self.write_bytes.saturating_add(bytes as u64);
    }

    #[inline(always)]
    fn finish(self) -> Self {
        self
    }
}

/// The artifact a byte-path tap hands to the cold path.
///
/// The inner [`EventLog`] is readable but cannot be constructed outside this
/// crate, so a caller cannot manufacture `Read`/`Write` events and inject them
/// through [`crate::TraceCollector::merge`]. Only a [`Tap`] produces a `TapLog`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TapLog {
    log: EventLog,
    sink_dropped: u32,
}

impl TapLog {
    /// Number of retained events in this tap log.
    pub fn len(&self) -> usize {
        self.log.len()
    }

    /// Whether no events were recorded.
    pub fn is_empty(&self) -> bool {
        self.log.is_empty()
    }

    /// Number of events evicted due to ring capacity.
    pub fn dropped(&self) -> u32 {
        self.log.dropped()
    }

    /// Number of byte-path events declined by the attached [`TraceSink`].
    pub fn sink_dropped(&self) -> u32 {
        self.sink_dropped
    }

    pub(crate) fn into_parts(self) -> (EventLog, u32) {
        (self.log, self.sink_dropped)
    }
}

impl std::ops::Deref for TapLog {
    type Target = EventLog;

    fn deref(&self) -> &Self::Target {
        &self.log
    }
}

/// An owned, bounded event ring for one byte path.
///
/// The ring shares the attempt's origin with the cold-path [`crate::TraceCollector`],
/// so its absolute offsets can be merged with control events without a second
/// clock domain. A sink, when present, receives each event as it is recorded and
/// must not block (`TraceSink`'s contract).
#[derive(Debug)]
pub struct Ring {
    origin: Instant,
    log: EventLog,
    meta: TraceMeta,
    sink: Option<Arc<dyn TraceSink>>,
    sink_dropped: u32,
}

impl Ring {
    /// Create a ring tap against `origin` with a bounded capacity.
    ///
    /// The generated identity is used only when a sink is installed through
    /// [`Ring::new`]; a caller that already owns a collector should use
    /// [`Ring::new_with_meta`] so the byte events carry the same identity.
    pub fn new(origin: Instant, capacity: usize, sink: Option<Arc<dyn TraceSink>>) -> Self {
        Self::new_with_meta(origin, capacity, TraceMeta::egress(), sink)
    }

    /// Create a ring tap bound to an existing trace identity.
    pub fn new_with_meta(
        origin: Instant,
        capacity: usize,
        meta: TraceMeta,
        sink: Option<Arc<dyn TraceSink>>,
    ) -> Self {
        Self {
            origin,
            log: EventLog::with_capacity(capacity),
            meta,
            sink,
            sink_dropped: 0,
        }
    }

    /// The origin shared with the attempt's control recorder.
    pub fn origin(&self) -> Instant {
        self.origin
    }

    /// Number of byte-path events declined by the attached [`TraceSink`].
    pub fn sink_dropped(&self) -> u32 {
        self.sink_dropped
    }

    fn now_ns(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    fn emit(&mut self, event: Event) {
        if let Some(sink) = &self.sink
            && sink.event(&self.meta, event) == Flow::Drop
        {
            self.sink_dropped = self.sink_dropped.saturating_add(1);
        }
    }
}

impl Tap for Ring {
    type Output = TapLog;

    fn fidelity(&self) -> Fidelity {
        Fidelity::l1()
    }

    fn read(&mut self, bytes: usize, source: TimeSource) {
        let at_ns = self.now_ns();
        let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
        let b = u32::from(source.code());
        self.log.push_at(at_ns, EventKind::Read, bytes, b);
        self.emit(Event {
            at_ns,
            stream: 0,
            kind: EventKind::Read,
            a: bytes,
            b,
        });
    }

    fn wrote(&mut self, bytes: usize) {
        let at_ns = self.now_ns();
        let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
        self.log.push_at(at_ns, EventKind::Write, bytes, 0);
        self.emit(Event {
            at_ns,
            stream: 0,
            kind: EventKind::Write,
            a: bytes,
            b: 0,
        });
    }

    fn finish(self) -> Self::Output {
        TapLog {
            log: self.log,
            sink_dropped: self.sink_dropped,
        }
    }
}

/// The tap a long-lived socket carries: one strategy per attempt, switched at
/// attempt boundaries.
///
/// A pooled connection outlives the attempt that opened it, so its tap cannot
/// be a type parameter fixed at connect time, and it must not be a shared
/// handle either: a shared handle would put an `Arc` and a lock on every read.
/// This enum is the third option. It is owned by value by the socket wrapper,
/// costs one predictable branch per syscall, and is replaced wholesale when
/// the next attempt takes the connection ([`SocketTap::Off`] while idle).
///
/// It sits *on the socket*, beneath any TLS layer, so a `Read` it records is a
/// socket read and [`TimeSource::Syscall`] means what it says for plaintext
/// and TLS connections alike.
#[derive(Debug, Default)]
pub enum SocketTap {
    /// No observation.
    #[default]
    Off,
    /// L0 counters of socket bytes and calls.
    Counters(Counters),
    /// The L1 event ring.
    Ring(Ring),
}

/// What a [`SocketTap`] hands to the cold path when an attempt releases it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TapArtifact {
    /// The tap was off, or the stream has no socket to observe.
    None,
    /// Socket byte and call totals for the attempt.
    Counters(Counters),
    /// The attempt's socket timeline.
    Log(TapLog),
}

impl TapArtifact {
    /// The fidelity this artifact proves the attempt was observed at.
    pub const fn fidelity(&self) -> Fidelity {
        match self {
            Self::None => Fidelity::none(),
            Self::Counters(_) => Fidelity::l0(),
            Self::Log(_) => Fidelity::l1(),
        }
    }
}

impl Tap for SocketTap {
    type Output = TapArtifact;

    fn fidelity(&self) -> Fidelity {
        match self {
            Self::Off => Fidelity::none(),
            Self::Counters(_) => Fidelity::l0(),
            Self::Ring(_) => Fidelity::l1(),
        }
    }

    #[inline]
    fn read(&mut self, bytes: usize, source: TimeSource) {
        match self {
            Self::Off => {}
            Self::Counters(counters) => counters.read(bytes, source),
            Self::Ring(ring) => ring.read(bytes, source),
        }
    }

    #[inline]
    fn wrote(&mut self, bytes: usize) {
        match self {
            Self::Off => {}
            Self::Counters(counters) => counters.wrote(bytes),
            Self::Ring(ring) => ring.wrote(bytes),
        }
    }

    fn finish(self) -> TapArtifact {
        match self {
            Self::Off => TapArtifact::None,
            Self::Counters(counters) => TapArtifact::Counters(counters.finish()),
            Self::Ring(ring) => TapArtifact::Log(ring.finish()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_tap_is_zero_sized_and_keeps_its_fidelity_honest() {
        assert_eq!(std::mem::size_of::<NoTap>(), 0);
        assert_eq!(std::mem::size_of::<Counters>(), 32);
        assert_eq!(NoTap.fidelity(), Fidelity::none());
    }

    #[test]
    fn a_socket_tap_reports_the_fidelity_of_the_strategy_it_holds() {
        let mut tap = SocketTap::Off;
        tap.read(10, TimeSource::Syscall);
        assert_eq!(tap.fidelity(), Fidelity::none());
        assert_eq!(tap.finish(), TapArtifact::None);

        let mut tap = SocketTap::Counters(Counters::default());
        tap.read(10, TimeSource::Syscall);
        tap.wrote(4);
        match tap.finish() {
            TapArtifact::Counters(counters) => {
                assert_eq!((counters.read_bytes, counters.write_bytes), (10, 4));
            }
            other => panic!("expected counters, got {other:?}"),
        }

        let mut tap = SocketTap::Ring(Ring::new(Instant::now(), 8, None));
        tap.wrote(4);
        let artifact = tap.finish();
        assert_eq!(artifact.fidelity(), Fidelity::l1());
        match artifact {
            TapArtifact::Log(log) => assert_eq!(log.len(), 1),
            other => panic!("expected a log, got {other:?}"),
        }
    }

    #[test]
    fn counters_do_not_read_a_clock() {
        // The type has no clock field; this is a compile-time property, and the
        // arithmetic is the only observable behaviour.
        let mut counters = Counters::default();
        counters.read(10, TimeSource::Syscall);
        counters.wrote(5);
        let counters = counters.finish();
        assert_eq!(counters.reads, 1);
        assert_eq!(counters.read_bytes, 10);
        assert_eq!(counters.writes, 1);
        assert_eq!(counters.write_bytes, 5);
    }

    #[test]
    fn ring_records_at_absolute_offsets_against_its_origin() {
        let origin = Instant::now();
        let mut ring = Ring::new(origin, 8, None);
        ring.read(3, TimeSource::Syscall);
        ring.wrote(4);
        let log = ring.finish();
        let events: Vec<_> = log.iter().collect();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind, EventKind::Read);
        assert_eq!(events[0].a, 3);
        assert_eq!(events[1].kind, EventKind::Write);
        assert_eq!(events[1].a, 4);
        assert!(events[1].at_ns >= events[0].at_ns);
    }

    #[test]
    fn ring_counts_sink_drops() {
        #[derive(Debug)]
        struct DropAll;
        impl TraceSink for DropAll {
            fn event(&self, _meta: &TraceMeta, _event: Event) -> Flow {
                Flow::Drop
            }
        }

        let mut ring = Ring::new(Instant::now(), 8, Some(Arc::new(DropAll)));
        ring.read(12, TimeSource::Syscall);
        ring.wrote(8);
        assert_eq!(ring.sink_dropped(), 2);
        let tap_log = ring.finish();
        assert_eq!(tap_log.sink_dropped(), 2);
    }
}
