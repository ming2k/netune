//! Ingress diagnostic mapping shared by protocol adapters.
use netune_http1::HttpError;
use netune_trace::{DiagnosticCode, DiagnosticPhase, DiagnosticRecord, TraceCollector};

pub(crate) fn code_for(error: &HttpError) -> DiagnosticCode {
    match error.class() {
        "protocol" => DiagnosticCode::SERVER_PROTOCOL,
        "limit" => DiagnosticCode::SERVER_LIMIT,
        "incomplete" => DiagnosticCode::SERVER_INCOMPLETE,
        _ => DiagnosticCode::SERVER_IO,
    }
}

pub(crate) fn record_error(
    recorder: &TraceCollector,
    code: DiagnosticCode,
    phase: DiagnosticPhase,
    message: impl Into<String>,
) {
    recorder.record_error(
        DiagnosticRecord::new(code)
            .with_phase(phase)
            .with_message(message),
    );
}

pub(crate) fn record_error_stream(
    recorder: &TraceCollector,
    stream: u32,
    code: DiagnosticCode,
    phase: DiagnosticPhase,
    message: impl Into<String>,
) {
    recorder.record_error_stream(
        stream,
        DiagnosticRecord::new(code)
            .with_phase(phase)
            .with_message(message),
    );
}
