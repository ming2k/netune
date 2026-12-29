//! Native diagnostic sinks and review bundles.
//!
//! `netune-trace` owns the record and deliberately owns no presentation or file
//! I/O. This crate is the optional leaf that turns a trace into a development
//! log line, a JSONL stream, or a reviewable bundle. It never opens a socket and
//! never depends on an orchestrator.
//!
//! The sinks are not a logging facade: they receive the same [`TraceMeta`] and
//! [`Event`] the transport recorded, so a sink cannot invent a second timeline.
//!
//! # Example
//!
//! ```rust
//! use netune_diagnostics::RedactionPolicy;
//!
//! let prod = RedactionPolicy::public_only();
//! assert!(!prod.include_internal);
//! assert!(!prod.include_messages);
//! ```

#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]
#![deny(missing_docs)]

use std::fmt;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use netune_trace::{
    Diagnosis, DiagnosticField, DiagnosticRecord, DiagnosticTable, Event, Flow, Sensitivity,
    TraceMeta, TraceSink, TraceSnapshot, TraceSummary,
};

/// Which diagnostic fields a sink or bundle may render.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RedactionPolicy {
    /// Keep `Internal` fields. `Secret` fields are always removed.
    pub include_internal: bool,
    /// Keep `Internal` message and cause text. `Secret` text is always removed.
    pub include_messages: bool,
}

impl Default for RedactionPolicy {
    /// The production-safe default: only `Public` fields and text survive.
    fn default() -> Self {
        Self::public_only()
    }
}

impl RedactionPolicy {
    /// The strict policy: only `Public` fields and text survive.
    pub const fn public_only() -> Self {
        Self {
            include_internal: false,
            include_messages: false,
        }
    }

    /// Full local diagnosis: internal fields and messages survive; secret text
    /// is still removed.
    pub const fn internal() -> Self {
        Self {
            include_internal: true,
            include_messages: true,
        }
    }

    pub(crate) fn allows(self, sensitivity: Sensitivity) -> bool {
        match sensitivity {
            Sensitivity::Public => true,
            Sensitivity::Internal => self.include_internal,
            Sensitivity::Secret => false,
        }
    }

    pub(crate) fn allows_text(self, sensitivity: Sensitivity) -> bool {
        match sensitivity {
            Sensitivity::Public => true,
            Sensitivity::Internal => self.include_messages,
            Sensitivity::Secret => false,
        }
    }
}

/// A sink that writes one JSON object per line.
pub struct JsonLinesSink {
    writer: Mutex<Box<dyn Write + Send>>,
}

impl fmt::Debug for JsonLinesSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JsonLinesSink").finish_non_exhaustive()
    }
}

impl JsonLinesSink {
    /// Create a JSONL sink writing to `writer`.
    pub fn new(writer: impl Write + Send + 'static) -> Self {
        Self {
            writer: Mutex::new(Box::new(writer)),
        }
    }

    /// Create a JSONL sink writing directly to `stderr`.
    pub fn stderr() -> Self {
        Self::new(io::stderr())
    }

    fn write_event(&self, meta: &TraceMeta, event: Event) -> Flow {
        #[derive(serde::Serialize)]
        struct Line<'a> {
            trace: &'a TraceMeta,
            event: Event,
        }
        let line = serde_json::to_vec(&Line { trace: meta, event });
        match line {
            Ok(bytes) => {
                let mut writer = self
                    .writer
                    .lock()
                    .unwrap_or_else(|error| error.into_inner());
                if writer.write_all(&bytes).is_ok() && writer.write_all(b"\n").is_ok() {
                    Flow::Continue
                } else {
                    Flow::Drop
                }
            }
            Err(_) => Flow::Drop,
        }
    }
}

impl TraceSink for JsonLinesSink {
    fn event(&self, meta: &TraceMeta, event: Event) -> Flow {
        self.write_event(meta, event)
    }
}

/// A sink that writes a compact human-readable line to stderr.
#[derive(Debug, Default, Clone, Copy)]
pub struct StderrSink;

impl TraceSink for StderrSink {
    fn trace_started(&self, meta: &TraceMeta) {
        eprintln!(
            "{} {:?} started (build {})",
            meta.id, meta.direction, meta.build_version
        );
    }

    fn event(&self, meta: &TraceMeta, event: Event) -> Flow {
        eprintln!(
            "{} {:?} +{}ns {:?} stream={} a={} b={}",
            meta.id, meta.direction, event.at_ns, event.kind, event.stream, event.a, event.b
        );
        Flow::Continue
    }

    fn trace_finished(&self, meta: &TraceMeta, summary: &TraceSummary) {
        eprintln!(
            "{} finished: {} events, {} diagnostics, {} dropped, sink dropped {}",
            meta.id,
            summary.events,
            summary.diagnostics,
            summary.dropped_events + summary.dropped_diagnostics,
            summary.sink_dropped
        );
    }
}

/// A sink that forwards to several sinks.
#[derive(Debug, Default)]
pub struct FanoutSink {
    sinks: Vec<Arc<dyn TraceSink>>,
}

impl FanoutSink {
    /// Construct a fanout sink forwarding events to all sinks in `sinks`.
    pub fn new(sinks: Vec<Arc<dyn TraceSink>>) -> Self {
        Self { sinks }
    }

    /// Append another sink to this fanout list.
    pub fn push(mut self, sink: Arc<dyn TraceSink>) -> Self {
        self.sinks.push(sink);
        self
    }
}

impl TraceSink for FanoutSink {
    fn trace_started(&self, meta: &TraceMeta) {
        for sink in &self.sinks {
            sink.trace_started(meta);
        }
    }

    fn event(&self, meta: &TraceMeta, event: Event) -> Flow {
        let mut flow = Flow::Continue;
        for sink in &self.sinks {
            if sink.event(meta, event) == Flow::Drop {
                flow = Flow::Drop;
            }
        }
        flow
    }

    fn trace_finished(&self, meta: &TraceMeta, summary: &TraceSummary) {
        for sink in &self.sinks {
            sink.trace_finished(meta, summary);
        }
    }
}

/// A written review bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceBundle {
    /// Directory containing the written bundle files.
    pub directory: std::path::PathBuf,
}

impl TraceBundle {
    /// Write a manifest, the trace, and the diagnosis to `directory`.
    ///
    /// The operation is deliberately explicit: the default transport never
    /// writes a file. A caller chooses `OnFailure` or `Always` at its boundary.
    pub fn write(
        directory: impl Into<std::path::PathBuf>,
        snapshot: &TraceSnapshot,
        diagnosis: &Diagnosis,
        notes: Option<&str>,
        policy: RedactionPolicy,
    ) -> io::Result<Self> {
        let directory = directory.into();
        create_secure_dir(&directory)?;

        let mut trace = snapshot.clone();
        trace.diagnostics = redact_table(&trace.diagnostics, policy);
        let diagnosis = redact_diagnosis(diagnosis, policy);

        let mut files = vec!["trace.json", "diagnosis.json", "diagnosis.txt"];
        if notes.is_some() {
            files.push("notes.md");
        }

        #[derive(serde::Serialize)]
        struct Manifest<'a> {
            bundle_schema: u32,
            trace_id: &'a str,
            created_unix_ns: u64,
            build_version: &'a str,
            direction: netune_trace::Direction,
            include_internal_fields: bool,
            files: &'a [&'a str],
        }
        let manifest = Manifest {
            bundle_schema: 1,
            trace_id: snapshot.meta.id.as_str(),
            created_unix_ns: snapshot.meta.started_unix_ns,
            build_version: &snapshot.meta.build_version,
            direction: snapshot.meta.direction,
            include_internal_fields: policy.include_internal,
            files: &files,
        };
        write_json(&directory.join("manifest.json"), &manifest)?;
        write_json(&directory.join("trace.json"), &trace)?;
        write_json(&directory.join("diagnosis.json"), &diagnosis)?;
        write_text(&directory.join("diagnosis.txt"), &diagnosis.render_text())?;
        if let Some(notes) = notes {
            write_text(&directory.join("notes.md"), notes)?;
        }

        Ok(Self { directory })
    }

    /// Return the path to `manifest.json` inside this bundle directory.
    pub fn manifest_path(&self) -> std::path::PathBuf {
        self.directory.join("manifest.json")
    }
}

fn create_secure_dir(path: &std::path::Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    // Ensure mode 0o700 even if the directory already existed with broader permissions.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn create_secure_file(path: &std::path::Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    // Enforce mode 0o600 on the open fd before writing in case the file already existed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

fn write_json(path: &std::path::Path, value: &impl serde::Serialize) -> io::Result<()> {
    let file = create_secure_file(path)?;
    let mut writer = io::BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, value).map_err(io::Error::other)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn write_text(path: &std::path::Path, text: &str) -> io::Result<()> {
    let mut file = create_secure_file(path)?;
    file.write_all(text.as_bytes())?;
    file.flush()
}

fn redact_table(table: &DiagnosticTable, policy: RedactionPolicy) -> DiagnosticTable {
    table.map_records(|record| redact_record(record, policy))
}

fn redact_record(record: &DiagnosticRecord, policy: RedactionPolicy) -> DiagnosticRecord {
    let mut record = record.clone();
    record
        .fields
        .retain(|field| policy.allows(field.sensitivity));
    if !policy.allows_text(record.message_sensitivity) {
        record.message.clear();
    }
    if !policy.allows_text(record.cause_sensitivity) {
        record.cause = None;
    }
    record
}

fn redact_diagnosis(diagnosis: &Diagnosis, policy: RedactionPolicy) -> Diagnosis {
    let mut diagnosis = diagnosis.clone();
    if let Some(terminal) = &diagnosis.terminal {
        diagnosis.terminal = Some(redact_record(terminal, policy));
    }
    diagnosis
}

/// A field that is safe to show, for a caller building its own renderer.
pub fn visible_fields(
    record: &DiagnosticRecord,
    policy: RedactionPolicy,
) -> impl Iterator<Item = &DiagnosticField> {
    record
        .fields
        .iter()
        .filter(move |field| policy.allows(field.sensitivity))
}

#[cfg(test)]
mod tests {
    use super::*;
    use netune_trace::{
        DiagnosticCode, DiagnosticRecord, DiagnosticTable, EventKind, Fidelity, TraceMeta,
        TraceSnapshot,
    };

    fn snapshot() -> TraceSnapshot {
        let mut diagnostics = DiagnosticTable::default();
        diagnostics.push(
            DiagnosticRecord::new(DiagnosticCode::EGRESS_TLS_FAILED)
                .with_message("verify failed")
                .with_public_field("authority", "api.example.invalid:443")
                .with_secret_field("authorization", "Bearer secret"),
        );
        let mut log = netune_trace::EventLog::with_capacity(8);
        log.push_at(0, EventKind::Dispatch, 0, 0);
        log.push_at(
            5,
            EventKind::Error,
            DiagnosticCode::EGRESS_TLS_FAILED.raw(),
            1,
        );
        TraceSnapshot::new(TraceMeta::egress(), Fidelity::l1(), log, diagnostics)
    }

    #[test]
    fn a_bundle_redacts_secret_fields() {
        let snapshot = snapshot();
        let diagnosis = snapshot.diagnose();
        let directory = std::env::temp_dir().join(format!(
            "netune-bundle-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let bundle = TraceBundle::write(
            &directory,
            &snapshot,
            &diagnosis,
            Some("reproducer"),
            RedactionPolicy::default(),
        )
        .expect("write bundle");
        let trace = std::fs::read_to_string(bundle.directory.join("trace.json")).expect("trace");
        assert!(trace.contains("api.example.invalid"));
        assert!(!trace.contains("Bearer secret"));
        assert!(!trace.contains("verify failed"));
        assert!(bundle.manifest_path().exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = std::fs::metadata(&bundle.directory)
                .expect("dir metadata")
                .permissions()
                .mode()
                & 0o777;
            let file_mode = std::fs::metadata(bundle.directory.join("trace.json"))
                .expect("file metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700);
            assert_eq!(file_mode, 0o600);
        }
        std::fs::remove_dir_all(bundle.directory).ok();
    }

    #[test]
    fn jsonl_sink_writes_the_envelope_with_every_event() {
        let buffer = Arc::new(Mutex::new(Vec::<u8>::new()));
        struct Shared(Arc<Mutex<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let sink = JsonLinesSink::new(Shared(Arc::clone(&buffer)));
        let meta = TraceMeta::egress();
        assert_eq!(
            sink.event(&meta, Event::new(1, EventKind::Read, 7, 10, 0)),
            Flow::Continue
        );
        let text = String::from_utf8(buffer.lock().unwrap().clone()).expect("utf8");
        assert!(text.contains(meta.id.as_str()));
        assert!(text.contains("\"stream\":7"));
    }

    #[test]
    fn redact_table_preserves_sequences_and_dropped_count_after_eviction() {
        let mut diagnostics = DiagnosticTable::new(2);
        let seq1 = diagnostics
            .push(DiagnosticRecord::new(DiagnosticCode::EGRESS_IO).with_public_message("evicted"));
        let seq2 = diagnostics.push(
            DiagnosticRecord::new(DiagnosticCode::EGRESS_TCP_FAILED)
                .with_public_message("retained-two")
                .with_secret_field("token", "secret-two"),
        );
        let seq3 = diagnostics.push(
            DiagnosticRecord::new(DiagnosticCode::EGRESS_TLS_FAILED)
                .with_public_message("retained-three")
                .with_secret_cause("secret-cause"),
        );
        assert_eq!((seq1, seq2, seq3), (1, 2, 3));
        assert_eq!(diagnostics.dropped(), 1);

        let redacted = redact_table(&diagnostics, RedactionPolicy::internal());
        assert_eq!(redacted.capacity(), 2);
        assert_eq!(redacted.dropped(), 1);
        assert_eq!(redacted.get(seq1), None);
        let two = redacted.get(seq2).expect("sequence 2 preserved");
        assert_eq!(two.sequence, 2);
        assert_eq!(two.message, "retained-two");
        assert!(two.fields.is_empty());
        let three = redacted.get(seq3).expect("sequence 3 preserved");
        assert_eq!(three.sequence, 3);
        assert_eq!(three.message, "retained-three");
        assert!(three.cause.is_none());

        // Verify EventKind::Error pointing to sequence 3 still resolves after redaction.
        let mut log = netune_trace::EventLog::with_capacity(8);
        log.push_at(0, EventKind::Dispatch, 0, 0);
        log.push_at(
            5,
            EventKind::Error,
            DiagnosticCode::EGRESS_TLS_FAILED.raw(),
            seq3,
        );
        let snapshot = TraceSnapshot::new(TraceMeta::egress(), Fidelity::l0(), log, redacted);
        let diagnosis = snapshot.diagnose();
        let terminal = diagnosis.terminal.expect("terminal diagnostic");
        assert_eq!(terminal.sequence, 3);
        assert_eq!(terminal.message, "retained-three");
    }

    #[test]
    fn manifest_files_include_notes_md_only_when_notes_are_present() {
        let snapshot = snapshot();
        let diagnosis = snapshot.diagnose();
        let base = std::env::temp_dir().join(format!(
            "netune-manifest-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));

        let with_notes_dir = base.join("with-notes");
        let with_notes = TraceBundle::write(
            &with_notes_dir,
            &snapshot,
            &diagnosis,
            Some("operator notes"),
            RedactionPolicy::default(),
        )
        .expect("write with notes");
        let manifest_with: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(with_notes.manifest_path()).expect("read manifest"),
        )
        .expect("parse manifest");
        let files_with: Vec<&str> = manifest_with["files"]
            .as_array()
            .expect("files array")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect();
        assert_eq!(
            files_with,
            vec!["trace.json", "diagnosis.json", "diagnosis.txt", "notes.md"]
        );

        let without_notes_dir = base.join("without-notes");
        let without_notes = TraceBundle::write(
            &without_notes_dir,
            &snapshot,
            &diagnosis,
            None,
            RedactionPolicy::default(),
        )
        .expect("write without notes");
        let manifest_without: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(without_notes.manifest_path()).expect("read manifest"),
        )
        .expect("parse manifest");
        let files_without: Vec<&str> = manifest_without["files"]
            .as_array()
            .expect("files array")
            .iter()
            .map(|v| v.as_str().expect("str"))
            .collect();
        assert_eq!(
            files_without,
            vec!["trace.json", "diagnosis.json", "diagnosis.txt"]
        );

        std::fs::remove_dir_all(&base).ok();
    }
}
