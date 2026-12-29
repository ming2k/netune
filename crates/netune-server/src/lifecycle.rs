//! Connection identity is stable. Each admitted request owns one slot
//! until its response finishes, fails, or is cancelled.
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use netune_trace::{Fidelity, TraceCollector, TraceId};
use tokio::sync::OwnedSemaphorePermit;

use crate::listener::Listener;
use crate::{IngressTrace, ServedProtocol};

/// Lifetime totals independent of event retention. At connection close,
/// admitted equals completed plus failed plus cancelled.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ExchangeCounters {
    /// Requests admitted to the transport.
    pub admitted: u64,
    /// Responses fully written, including HTTP error responses.
    pub completed: u64,
    /// Requests refused by capacity policy before dispatch.
    pub rejected: u64,
    /// Transport failures after admission.
    pub failed: u64,
    /// Admitted requests interrupted by peer or connection shutdown.
    pub cancelled: u64,
}

/// Terminal transport result, independent of the application status code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExchangeOutcome {
    /// A complete response was written.
    Completed,
    /// Transport failure interrupted the response.
    Failed,
    /// The peer or server cancelled the request.
    Cancelled,
}

/// Identity and outcome of an admitted request.
#[derive(Debug, Clone)]
pub struct ExchangeRecord {
    /// Connection-local ordinal in admission order, starting at one.
    pub id: u64,
    /// HTTP/2 or HTTP/3 wire stream, including QUIC stream zero.
    pub wire_stream: Option<u64>,
    /// Key used by events in this connection log.
    pub event_stream: u32,
    /// Caller-propagated identity, independent of the connection id.
    pub trace_id: Option<TraceId>,
    /// Terminal transport result.
    pub outcome: ExchangeOutcome,
}

#[derive(Debug)]
struct Active {
    _permit: OwnedSemaphorePermit,
    record: ExchangeRecord,
}

#[derive(Debug, Default)]
struct Ledger {
    closed: bool,
    active: BTreeMap<u32, Active>,
    totals: ExchangeCounters,
    recent: VecDeque<ExchangeRecord>,
}

impl Ledger {
    fn finish(&mut self, key: u32, outcome: ExchangeOutcome, capacity: usize) {
        let Some(mut active) = self.active.remove(&key) else {
            return;
        };
        match outcome {
            ExchangeOutcome::Completed => self.totals.completed += 1,
            ExchangeOutcome::Failed => self.totals.failed += 1,
            ExchangeOutcome::Cancelled => self.totals.cancelled += 1,
        }
        if capacity > 0 {
            active.record.outcome = outcome;
            if self.recent.len() == capacity {
                self.recent.pop_front();
            }
            self.recent.push_back(active.record);
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Connection {
    listener: Arc<Listener>,
    pub(crate) trace: TraceCollector,
    ledger: Arc<Mutex<Ledger>>,
    capacity: usize,
}

impl std::ops::Deref for Connection {
    type Target = TraceCollector;
    fn deref(&self) -> &TraceCollector {
        &self.trace
    }
}

impl Connection {
    pub(crate) fn try_admit(
        &self,
        key: u32,
        wire_stream: Option<u64>,
        headers: &http::HeaderMap,
    ) -> bool {
        let Some(permit) = self.listener.try_exchange() else {
            return false;
        };
        let mut ledger = self.ledger.lock().unwrap_or_else(|e| e.into_inner());
        if ledger.closed || ledger.active.contains_key(&key) {
            return false;
        }
        ledger.totals.admitted += 1;
        let trace_id = self
            .listener
            .trace_propagation
            .header()
            .filter(|_| self.capacity > 0)
            .and_then(|name| headers.get(name))
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .map(TraceId::new);
        let record = ExchangeRecord {
            id: ledger.totals.admitted,
            wire_stream,
            event_stream: key,
            trace_id,
            outcome: ExchangeOutcome::Cancelled,
        };
        ledger.active.insert(
            key,
            Active {
                _permit: permit,
                record,
            },
        );
        true
    }

    pub(crate) fn finish(&self, key: u32, outcome: ExchangeOutcome) {
        self.ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .finish(key, outcome, self.capacity);
    }

    pub(crate) fn reject(&self, stream: u32) {
        crate::diagnostic::record_error_stream(
            self,
            stream,
            netune_trace::DiagnosticCode::SERVER_SHED,
            netune_trace::DiagnosticPhase::Server,
            "exchange capacity exhausted",
        );
        self.ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .totals
            .rejected += 1;
    }
}

/// Only the connection owner publishes. This guard also runs when the
/// listener aborts a connection at its drain deadline.
pub(crate) struct Report {
    peer: SocketAddr,
    local: SocketAddr,
    protocol: ServedProtocol,
    pub(crate) connection: Connection,
}

impl Report {
    pub(crate) fn selected(&mut self, protocol: ServedProtocol, via: crate::config::ProtocolVia) {
        self.protocol = protocol;
        crate::config::emit_listener(
            &self.connection.listener.listener_sink,
            crate::ListenerEvent::ProtocolSelected {
                peer: self.peer,
                protocol,
                via,
            },
        );
    }

    pub(crate) fn new(
        config: Arc<Listener>,
        peer: SocketAddr,
        local: SocketAddr,
        protocol: ServedProtocol,
    ) -> Self {
        let capacity = if config.trace_sink.is_some() {
            config.trace_capacity
        } else {
            0
        };
        let trace = if capacity == 0 {
            TraceCollector::disabled()
        } else {
            TraceCollector::start_ingress(capacity)
        };
        let connection = Connection {
            listener: config,
            trace,
            ledger: Arc::default(),
            capacity,
        };
        Self {
            peer,
            local,
            protocol,
            connection,
        }
    }
}

impl Drop for Report {
    fn drop(&mut self) {
        let connection = &self.connection;
        let mut ledger = connection.ledger.lock().unwrap_or_else(|e| e.into_inner());
        ledger.closed = true;
        while let Some(&key) = ledger.active.keys().next() {
            ledger.finish(key, ExchangeOutcome::Cancelled, connection.capacity);
        }
        let Some(observer) = &connection.listener.trace_sink else {
            return;
        };
        let totals = ledger.totals;
        let records = std::mem::take(&mut ledger.recent).into();
        drop(ledger);
        let fidelity = match self.protocol {
            ServedProtocol::Http1 => Fidelity::l1(),
            ServedProtocol::Http2 | ServedProtocol::Http3 => Fidelity::l0(),
        };
        let snapshot = connection.snapshot(fidelity);
        let trace = IngressTrace {
            meta: snapshot.meta,
            peer: self.peer,
            local: self.local,
            protocol: self.protocol,
            exchanges: u32::try_from(totals.completed).unwrap_or(u32::MAX),
            totals,
            records,
            fidelity,
            log: snapshot.log,
            diagnostics: snapshot.diagnostics,
        };
        // Observer code must not trigger a second panic during unwinding.
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            observer.connection_finished(trace)
        }))
        .is_err()
        {
            crate::config::emit_listener(
                &connection.listener.listener_sink,
                crate::ListenerEvent::TaskFailed {
                    error: "connection observer panicked".into(),
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ServerConfig;

    #[test]
    fn a_live_key_cannot_be_replaced_or_reopened_after_reporting() {
        let observer = Arc::new(crate::CollectingObserver::default());
        let listener = ServerConfig::for_tests()
            .with_exchange_limits(2, 128)
            .with_trace_sink(observer.clone())
            .listening();
        let address = SocketAddr::from(([127, 0, 0, 1], 80));
        let report = Report::new(listener.clone(), address, address, ServedProtocol::Http1);
        let connection = report.connection.clone();
        let headers = http::HeaderMap::new();
        assert!(connection.try_admit(0, None, &headers));
        assert!(!connection.try_admit(0, None, &headers));
        connection.finish(0, ExchangeOutcome::Completed);
        assert!(connection.try_admit(0, None, &headers));
        drop(report);
        assert!(!connection.try_admit(0, None, &headers));
        let totals = observer.take()[0].totals;
        assert_eq!(totals.admitted, 2);
        assert_eq!(totals.completed, 1);
        assert_eq!(totals.cancelled, 1);
    }

    #[test]
    fn abort_releases_listener_capacity_and_publishes_once() {
        let observer = Arc::new(crate::CollectingObserver::default());
        let config = ServerConfig::for_tests()
            .with_exchange_limits(1, 128)
            .with_trace_sink(observer.clone())
            .listening();
        let address = SocketAddr::from(([127, 0, 0, 1], 80));
        let open = || Report::new(config.clone(), address, address, ServedProtocol::Http2);
        let first = open();
        let second = open();
        let headers = http::HeaderMap::new();
        assert!(first.connection.try_admit(1, Some(1), &headers));
        assert!(!second.connection.try_admit(1, Some(1), &headers));
        second.connection.reject(1);
        let late = first.connection.clone();
        drop(first);
        late.finish(1, ExchangeOutcome::Completed);
        assert!(second.connection.try_admit(3, Some(3), &headers));
        second.connection.finish(3, ExchangeOutcome::Failed);
        drop(second);
        let reports = observer.take();
        assert_eq!(reports.len(), 2);
        assert_eq!(
            reports[0].totals,
            ExchangeCounters {
                admitted: 1,
                cancelled: 1,
                ..Default::default()
            }
        );
        assert_eq!(
            reports[1].totals,
            ExchangeCounters {
                admitted: 1,
                rejected: 1,
                failed: 1,
                ..Default::default()
            }
        );
    }
}
