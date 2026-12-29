//! Pure failure diagnosis over a recorded trace.
//!
//! `diagnose` reads no clock and performs no I/O. It answers the review
//! questions a raw event log makes a human reconstruct: what failed, in which
//! phase, was the last phase reached, is retry safe, and how much of the record
//! is actually present.

use std::fmt;

use crate::diagnostic::{
    DiagnosticCode, DiagnosticLevel, DiagnosticPhase, DiagnosticRecord, DiagnosticTable,
    RetryVerdict, Sensitivity,
};
use crate::event::EventKind;
use crate::log::EventLog;
use crate::trace::{Fidelity, TraceMeta};

/// How an attempt ended, as far as the record can prove.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum Outcome {
    /// A completion marker is present and no terminal error was recorded.
    Succeeded,
    /// A terminal error was recorded.
    Failed,
    /// The record ends without a completion or an error.
    Incomplete,
}

/// A pure root-cause summary of one trace.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Diagnosis {
    /// Unique trace identifier from `TraceMeta`.
    pub trace_id: String,
    /// Terminal outcome of the traced attempt or connection.
    pub outcome: Outcome,
    /// Primary terminal diagnostic record, if any failure occurred.
    pub terminal: Option<DiagnosticRecord>,
    /// Last transport phase observed in the trace.
    pub last_phase: DiagnosticPhase,
    /// Overall retry verdict derived from the terminal diagnostic.
    pub retry: RetryVerdict,
    /// Number of retained events in the log.
    pub event_count: usize,
    /// Events evicted because the ring buffer filled.
    pub dropped_events: u32,
    /// Diagnostic records evicted because the diagnostic table filled.
    pub dropped_diagnostics: u32,
    /// Fidelity level achieved by the trace.
    pub fidelity: Fidelity,
    /// Actionable diagnostic checks suggested for operators.
    pub next_checks: Vec<String>,
}

impl Diagnosis {
    /// Render a concise human-readable report for a runbook or an issue.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "trace {}: {:?} after {} event(s), last phase {:?}\n",
            self.trace_id, self.outcome, self.event_count, self.last_phase
        ));
        if let Some(terminal) = &self.terminal {
            out.push_str(&format!(
                "  code: {} ({:?}, {:?})\n",
                terminal.code, terminal.level, terminal.retry
            ));
            if !terminal.message.is_empty() && terminal.message_sensitivity != Sensitivity::Secret {
                out.push_str(&format!("  message: {}\n", terminal.message));
            }
            for field in &terminal.fields {
                if field.sensitivity != Sensitivity::Secret {
                    out.push_str(&format!("  {}: {}\n", field.key, field.value));
                }
            }
            if let Some(cause) = &terminal.cause
                && terminal.cause_sensitivity != Sensitivity::Secret
            {
                out.push_str(&format!("  cause: {cause}\n"));
            }
        } else {
            out.push_str("  code: none recorded\n");
        }
        out.push_str(&format!(
            "  retry: {:?}, fidelity: {:?}, dropped events: {}, dropped diagnostics: {}\n",
            self.retry, self.fidelity, self.dropped_events, self.dropped_diagnostics
        ));
        for check in &self.next_checks {
            out.push_str(&format!("  next: {check}\n"));
        }
        out
    }
}

impl fmt::Display for Diagnosis {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render_text())
    }
}

/// Diagnose one attempt from its recorded envelope, log and diagnostics.
pub fn diagnose(
    meta: &TraceMeta,
    fidelity: Fidelity,
    log: &EventLog,
    diagnostics: &DiagnosticTable,
) -> Diagnosis {
    let mut last_phase = DiagnosticPhase::Dispatch;
    let mut last_error: Option<(DiagnosticCode, u32)> = None;
    let mut completed = false;
    let mut saw_retry = false;

    for event in log.iter() {
        last_phase = phase_of(event.kind).unwrap_or(last_phase);
        match event.kind {
            EventKind::Error => {
                last_error = Some((DiagnosticCode::from_raw(event.a), event.b));
            }
            EventKind::Retry => {
                last_error = None;
                completed = false;
                saw_retry = true;
            }
            EventKind::Validated | EventKind::ResponseEnd | EventKind::H3Finished => {
                completed = true;
            }
            _ => {}
        }
    }

    let terminal = last_error
        .map(|(code, sequence)| {
            diagnostics
                .get(sequence)
                .cloned()
                .unwrap_or_else(|| DiagnosticRecord::new(code).with_message(code.symbol()))
        })
        // A disabled timeline has no `Error` event, but its diagnostic table is
        // still the record of the failure. Evidence is not a function of the
        // observation tier. Do not resurrect an earlier attempt's error after a
        // retry cleared it or after the timeline proved completion.
        .or_else(|| {
            (!saw_retry && !completed)
                .then(|| diagnostics.last_error().cloned())
                .flatten()
        });

    let outcome = if terminal.is_some() {
        Outcome::Failed
    } else if completed {
        Outcome::Succeeded
    } else {
        Outcome::Incomplete
    };

    let retry = terminal
        .as_ref()
        .map_or(RetryVerdict::Conditional, |record| record.retry);

    // When the record ends at the origin event itself, the diagnostic's phase
    // is the only phase fact available. A transport event always wins when one
    // exists, because it is evidence rather than classification.
    let last_phase = if matches!(
        last_phase,
        DiagnosticPhase::Dispatch | DiagnosticPhase::Unknown
    ) {
        terminal.as_ref().map_or(last_phase, |record| record.phase)
    } else {
        last_phase
    };

    let next_checks = next_checks(terminal.as_ref().map(|record| record.code), last_phase);

    Diagnosis {
        trace_id: meta.id.to_string(),
        outcome,
        terminal,
        last_phase,
        retry,
        event_count: log.len(),
        dropped_events: log.dropped(),
        dropped_diagnostics: diagnostics.dropped(),
        fidelity,
        next_checks,
    }
}

fn phase_of(kind: EventKind) -> Option<DiagnosticPhase> {
    // Byte-path I/O, socket telemetry, bookkeeping and diagnostics can occur
    // inside any phase; preserve the enclosing transport phase rather than
    // overwriting it.
    match kind {
        EventKind::Dispatch | EventKind::Retry | EventKind::Redirect => {
            Some(DiagnosticPhase::Dispatch)
        }
        EventKind::DnsStart | EventKind::DnsEnd => Some(DiagnosticPhase::Dns),
        EventKind::TcpStart | EventKind::TcpEnd => Some(DiagnosticPhase::Tcp),
        EventKind::TlsStart | EventKind::TlsEnd | EventKind::TlsInfo => Some(DiagnosticPhase::Tls),
        EventKind::ProxyTunnel => Some(DiagnosticPhase::Proxy),
        EventKind::ConnectReused | EventKind::ConnectStaleDiscarded => Some(DiagnosticPhase::Pool),
        EventKind::RequestWriteStart | EventKind::RequestWriteEnd => Some(DiagnosticPhase::Request),
        EventKind::HeadComplete
        | EventKind::BodyStart
        | EventKind::ChunkBoundary
        | EventKind::Trailers
        | EventKind::BodyEnd
        | EventKind::ProtocolFrame
        | EventKind::Payload
        | EventKind::Validated => Some(DiagnosticPhase::Response),
        EventKind::WsFrame => Some(DiagnosticPhase::WebSocket),
        EventKind::QuicStart | EventKind::QuicEnd | EventKind::QuicStreamOpen => {
            Some(DiagnosticPhase::Quic)
        }
        EventKind::H3StreamStart | EventKind::H3HeadComplete | EventKind::H3Finished => {
            Some(DiagnosticPhase::Http3)
        }
        EventKind::IngressDispatch => Some(DiagnosticPhase::Listener),
        EventKind::IngressTlsEnd => Some(DiagnosticPhase::Tls),
        EventKind::RequestHeadComplete
        | EventKind::RequestBodyStart
        | EventKind::RequestBodyEnd => Some(DiagnosticPhase::Request),
        EventKind::HandlerStart | EventKind::HandlerEnd => Some(DiagnosticPhase::Server),
        EventKind::ResponseHeadSent | EventKind::ResponseChunkSent | EventKind::ResponseEnd => {
            Some(DiagnosticPhase::Response)
        }
        EventKind::UdpOpen | EventKind::UdpDatagram => Some(DiagnosticPhase::Unknown),
        EventKind::Read
        | EventKind::Write
        | EventKind::Segment
        | EventKind::TcpInfo
        | EventKind::TimeJump
        | EventKind::DiagnosticDropped
        | EventKind::Error
        | EventKind::Note => None,
    }
}

fn next_checks(code: Option<DiagnosticCode>, phase: DiagnosticPhase) -> Vec<String> {
    let mut checks = Vec::new();
    match phase {
        DiagnosticPhase::Dns => {
            checks.push("check the resolver, the resolved addresses and egress confinement".into())
        }
        DiagnosticPhase::Tcp => {
            checks.push("check the route, socket options and the configured connect bound".into())
        }
        DiagnosticPhase::Tls => {
            checks.push("check the TLS profile, SNI, trust store and TLS alert".into())
        }
        DiagnosticPhase::Proxy => {
            checks.push("check the proxy scheme, CONNECT/SOCKS5 reply and auth outcome".into())
        }
        DiagnosticPhase::Pool => {
            checks.push("check pool age, identity and the stale-socket discard event".into())
        }
        DiagnosticPhase::Http1 => checks
            .push("check the HTTP/1 grammar rule, declared framing and configured limit".into()),
        DiagnosticPhase::Http2 => {
            checks.push("check SETTINGS, GOAWAY, RST_STREAM and the stream id".into())
        }
        DiagnosticPhase::Quic => {
            checks.push("check the QUIC handshake, transport close code and path MTU".into())
        }
        DiagnosticPhase::Http3 => {
            checks.push("check the H3 control stream, QPACK state and SETTINGS".into())
        }
        DiagnosticPhase::WebSocket => {
            checks.push("check the upgrade response, subprotocol and close code".into())
        }
        DiagnosticPhase::Server => {
            checks.push("check the handler outcome, panic record and configured timeout".into())
        }
        DiagnosticPhase::Listener => {
            checks.push("check listener admission, shed and accept events".into())
        }
        DiagnosticPhase::Drain => {
            checks.push("check the drain deadline and in-flight connection count".into())
        }
        DiagnosticPhase::Sink => checks.push("check sink lag and drop counters".into()),
        DiagnosticPhase::Trace => checks.push("check ring and diagnostic-table drop counts".into()),
        DiagnosticPhase::Dispatch
        | DiagnosticPhase::Request
        | DiagnosticPhase::Response
        | DiagnosticPhase::Unknown => {
            checks.push("inspect the last successful phase and the terminal diagnostic".into())
        }
    }
    if let Some(code) = code {
        checks.push(format!(
            "look up {} in docs/reference/diagnostics.md",
            code.symbol()
        ));
        if code.level() == DiagnosticLevel::Error {
            checks
                .push("attach the trace bundle to the failure report before changing code".into());
        }
    }
    checks
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostic::DiagnosticCode;
    use crate::trace::{Direction, TraceId};

    fn meta() -> TraceMeta {
        TraceMeta::new(
            TraceId::new("01924f4e-0000-7000-8000-000000000001"),
            Direction::Egress,
        )
    }

    #[test]
    fn a_terminal_error_is_reported_with_its_detail() {
        let mut log = EventLog::with_capacity(16);
        log.push_at(0, EventKind::Dispatch, 0, 0);
        let mut diagnostics = DiagnosticTable::default();
        let sequence = diagnostics.push(
            DiagnosticRecord::new(DiagnosticCode::EGRESS_TLS_FAILED)
                .with_message("certificate verify failed")
                .with_field("authority", "api.example.invalid:443"),
        );
        log.push_at(
            5_000_000,
            EventKind::Error,
            DiagnosticCode::EGRESS_TLS_FAILED.raw(),
            sequence,
        );

        let diagnosis = diagnose(&meta(), Fidelity::l1(), &log, &diagnostics);
        assert_eq!(diagnosis.outcome, Outcome::Failed);
        assert_eq!(
            diagnosis.terminal.as_ref().map(|record| record.code),
            Some(DiagnosticCode::EGRESS_TLS_FAILED)
        );
        assert_eq!(diagnosis.last_phase, DiagnosticPhase::Tls);
        assert!(
            diagnosis
                .render_text()
                .contains("certificate verify failed")
        );
    }

    #[test]
    fn a_trace_without_a_terminal_error_is_incomplete_not_failed() {
        let mut log = EventLog::with_capacity(8);
        log.push_at(0, EventKind::Dispatch, 0, 0);
        let diagnosis = diagnose(&meta(), Fidelity::l0(), &log, &DiagnosticTable::default());
        assert_eq!(diagnosis.outcome, Outcome::Incomplete);
        assert!(diagnosis.terminal.is_none());
    }

    #[test]
    fn a_completed_attempt_is_successful() {
        let mut log = EventLog::with_capacity(8);
        log.push_at(0, EventKind::Dispatch, 0, 0);
        log.push_at(1, EventKind::Validated, 0, 0);
        let diagnosis = diagnose(&meta(), Fidelity::l1(), &log, &DiagnosticTable::default());
        assert_eq!(diagnosis.outcome, Outcome::Succeeded);
    }

    #[test]
    fn render_text_redacts_secret_message_cause_and_fields() {
        let mut log = EventLog::with_capacity(8);
        log.push_at(0, EventKind::Dispatch, 0, 0);
        let mut diagnostics = DiagnosticTable::default();
        let sequence = diagnostics.push(
            DiagnosticRecord::new(DiagnosticCode::EGRESS_PROXY_FAILED)
                .with_secret_message("secret-proxy-token-msg")
                .with_secret_cause("secret-proxy-password-cause")
                .with_secret_field("authorization", "Bearer top-secret")
                .with_public_field("authority", "proxy.example.invalid:8080"),
        );
        log.push_at(
            1,
            EventKind::Error,
            DiagnosticCode::EGRESS_PROXY_FAILED.raw(),
            sequence,
        );

        let diagnosis = diagnose(&meta(), Fidelity::l0(), &log, &diagnostics);
        let rendered = diagnosis.render_text();
        assert!(
            rendered.contains("proxy.example.invalid:8080"),
            "{rendered}"
        );
        assert!(!rendered.contains("secret-proxy-token-msg"), "{rendered}");
        assert!(
            !rendered.contains("secret-proxy-password-cause"),
            "{rendered}"
        );
        assert!(!rendered.contains("Bearer top-secret"), "{rendered}");
        assert!(!rendered.contains("  message:"), "{rendered}");
        assert!(!rendered.contains("  cause:"), "{rendered}");
    }

    #[test]
    fn retry_clears_previous_error_when_later_attempt_succeeds() {
        let mut log = EventLog::with_capacity(16);
        log.push_at(0, EventKind::Dispatch, 0, 0);
        log.push_at(1, EventKind::TcpStart, 0, 0);
        let mut diagnostics = DiagnosticTable::default();
        let sequence = diagnostics
            .push(DiagnosticRecord::new(DiagnosticCode::EGRESS_TCP_FAILED).with_message("reset"));
        log.push_at(
            2,
            EventKind::Error,
            DiagnosticCode::EGRESS_TCP_FAILED.raw(),
            sequence,
        );
        log.push_at(3, EventKind::Retry, 2, 0);
        log.push_at(4, EventKind::TcpStart, 0, 0);
        log.push_at(5, EventKind::TcpEnd, 0, 0);
        log.push_at(6, EventKind::HeadComplete, 0, 0);
        log.push_at(7, EventKind::Validated, 0, 0);

        let diagnosis = diagnose(&meta(), Fidelity::l1(), &log, &diagnostics);
        assert_eq!(diagnosis.outcome, Outcome::Succeeded);
        assert!(diagnosis.terminal.is_none());
        assert_eq!(diagnosis.last_phase, DiagnosticPhase::Response);
    }

    #[test]
    fn retry_without_completion_or_second_error_is_incomplete() {
        let mut log = EventLog::with_capacity(16);
        log.push_at(0, EventKind::Dispatch, 0, 0);
        let mut diagnostics = DiagnosticTable::default();
        let sequence = diagnostics
            .push(DiagnosticRecord::new(DiagnosticCode::EGRESS_TCP_FAILED).with_message("reset"));
        log.push_at(
            1,
            EventKind::Error,
            DiagnosticCode::EGRESS_TCP_FAILED.raw(),
            sequence,
        );
        log.push_at(2, EventKind::Retry, 2, 0);
        log.push_at(3, EventKind::TcpStart, 0, 0);

        let diagnosis = diagnose(&meta(), Fidelity::l1(), &log, &diagnostics);
        assert_eq!(diagnosis.outcome, Outcome::Incomplete);
        assert!(diagnosis.terminal.is_none());
        assert_eq!(diagnosis.last_phase, DiagnosticPhase::Tcp);
    }

    #[test]
    fn byte_io_tcp_info_udp_and_redirect_do_not_misclassify_as_response() {
        // Write + TcpInfo during request upload stays in Request phase.
        let mut req_log = EventLog::with_capacity(16);
        req_log.push_at(0, EventKind::Dispatch, 0, 0);
        req_log.push_at(1, EventKind::RequestWriteStart, 0, 0);
        req_log.push_at(2, EventKind::Write, 512, 0);
        req_log.push_at(3, EventKind::Segment, 512, 0);
        req_log.push_at(4, EventKind::TcpInfo, 20_000, 1);
        let req_diag = diagnose(
            &meta(),
            Fidelity::l1(),
            &req_log,
            &DiagnosticTable::default(),
        );
        assert_eq!(req_diag.last_phase, DiagnosticPhase::Request);

        // Read/Write during TLS stays in Tls phase.
        let mut tls_log = EventLog::with_capacity(16);
        tls_log.push_at(0, EventKind::Dispatch, 0, 0);
        tls_log.push_at(1, EventKind::TlsStart, 0, 0);
        tls_log.push_at(2, EventKind::Write, 256, 0);
        tls_log.push_at(3, EventKind::Read, 256, 0);
        let tls_diag = diagnose(
            &meta(),
            Fidelity::l1(),
            &tls_log,
            &DiagnosticTable::default(),
        );
        assert_eq!(tls_diag.last_phase, DiagnosticPhase::Tls);

        // UdpOpen / UdpDatagram never report Response.
        let mut udp_log = EventLog::with_capacity(16);
        udp_log.push_at(0, EventKind::Dispatch, 0, 0);
        udp_log.push_at(1, EventKind::DnsStart, 0, 0);
        udp_log.push_at(2, EventKind::DnsEnd, 0, 0);
        udp_log.push_at(3, EventKind::UdpOpen, 1, 0);
        udp_log.push_at(4, EventKind::UdpDatagram, 64, 0);
        let udp_diag = diagnose(
            &meta(),
            Fidelity::l0(),
            &udp_log,
            &DiagnosticTable::default(),
        );
        assert_eq!(udp_diag.last_phase, DiagnosticPhase::Unknown);

        // Redirect resets to Dispatch (not Response).
        let mut redir_log = EventLog::with_capacity(16);
        redir_log.push_at(0, EventKind::Dispatch, 0, 0);
        redir_log.push_at(1, EventKind::RequestWriteEnd, 64, 0);
        redir_log.push_at(2, EventKind::Redirect, 302, 0);
        let redir_diag = diagnose(
            &meta(),
            Fidelity::l0(),
            &redir_log,
            &DiagnosticTable::default(),
        );
        assert_eq!(redir_diag.last_phase, DiagnosticPhase::Dispatch);
    }
}
