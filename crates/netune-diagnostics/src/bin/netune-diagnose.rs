//! Offline review tool for a netune trace bundle.
//!
//! Usage:
//!   netune-diagnose inspect `<bundle-dir>`
//!   netune-diagnose diff `<left-bundle-dir>` `<right-bundle-dir>`
//!
//! The tool reads only the bundle's `trace.json` and `diagnosis.txt`. It never
//! opens a socket and never writes into the bundle.

use std::io::Read as _;
use std::path::Path;
use std::process::ExitCode;

use netune_trace::TraceSnapshot;

/// Maximum bundle file size loaded into memory (64 MiB).
const MAX_BUNDLE_FILE_BYTES: u64 = 64 * 1024 * 1024;

const USAGE: &str = "\
usage: netune-diagnose inspect <bundle-dir>
       netune-diagnose diff <left-bundle-dir> <right-bundle-dir>
       netune-diagnose --help | --version";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [flag] if flag == "-h" || flag == "--help" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        [flag] if flag == "-V" || flag == "--version" => {
            println!("netune-diagnose {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [command, directory] if command == "inspect" => inspect(directory),
        [command, left, right] if command == "diff" => diff(left, right),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("netune-diagnose: {error}");
            ExitCode::FAILURE
        }
    }
}

fn inspect(directory: &str) -> Result<(), Box<dyn std::error::Error>> {
    let rendered = Path::new(directory).join("diagnosis.txt");
    match read_bounded(&rendered) {
        Ok(text) => {
            print!("{text}");
            return Ok(());
        }
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io_err| io_err.kind() == std::io::ErrorKind::NotFound) => {}
        Err(error) => return Err(error),
    }
    let snapshot = read_snapshot(directory)?;
    print!("{}", snapshot.diagnose().render_text());
    Ok(())
}

fn diff(left: &str, right: &str) -> Result<(), Box<dyn std::error::Error>> {
    let left = read_snapshot(left)?;
    let right = read_snapshot(right)?;
    print!("{}", netune_trace::diff(&left, &right).render_text());
    Ok(())
}

fn read_snapshot(directory: &str) -> Result<TraceSnapshot, Box<dyn std::error::Error>> {
    let path = Path::new(directory).join("trace.json");
    let text = read_bounded(&path)?;
    Ok(serde_json::from_str(&text)?)
}

fn read_bounded(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if metadata.len() > MAX_BUNDLE_FILE_BYTES {
        return Err(format!(
            "{} exceeds maximum supported size of {} bytes ({} bytes)",
            path.display(),
            MAX_BUNDLE_FILE_BYTES,
            metadata.len()
        )
        .into());
    }
    let mut buf = Vec::new();
    let bytes_read = file.take(MAX_BUNDLE_FILE_BYTES + 1).read_to_end(&mut buf)?;
    if bytes_read as u64 > MAX_BUNDLE_FILE_BYTES {
        return Err(format!(
            "{} exceeds maximum supported size of {} bytes",
            path.display(),
            MAX_BUNDLE_FILE_BYTES
        )
        .into());
    }
    Ok(String::from_utf8(buf)?)
}
