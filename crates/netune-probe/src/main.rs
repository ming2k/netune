//! `netune-probe`: per-segment capture for one TCP flow (ADR-0001, L2).
//!
//! ```text
//! sudo setcap cap_net_raw+ep target/release/netune-probe
//! netune-probe --interface lo --local 127.0.0.1:51234 --remote 127.0.0.1:443
//! ```
//!
//! Emits one JSON object per segment on stdout, so it composes with anything.
//! `--duration` bounds the run; the probe is a window, not a daemon.

#[cfg(target_os = "linux")]
fn main() {
    let options = match Options::parse(std::env::args().skip(1)) {
        Ok(Some(options)) => options,
        Ok(None) => {
            Options::usage();
            std::process::exit(0);
        }
        Err(error) => {
            eprintln!("netune-probe: {error}");
            Options::usage();
            std::process::exit(2);
        }
    };

    let mut capture = match netune_probe::capture::Capture::open(
        &options.interface,
        options.local,
        options.remote,
    ) {
        Ok(capture) => capture,
        Err(error) => {
            eprintln!(
                "netune-probe: cannot capture on {}: {error} \
                     (AF_PACKET needs CAP_NET_RAW; run `setcap cap_net_raw+ep <binary>`)",
                options.interface
            );
            std::process::exit(1);
        }
    };

    let deadline = match options.duration {
        Some(duration) => match std::time::Instant::now().checked_add(duration) {
            Some(deadline) => Some(deadline),
            None => {
                eprintln!("netune-probe: --duration exceeds representable clock deadline");
                std::process::exit(2);
            }
        },
        None => None,
    };
    loop {
        let next = match deadline {
            Some(deadline) => {
                let Some(remaining) = deadline.checked_duration_since(std::time::Instant::now())
                else {
                    break;
                };
                if remaining.is_zero() {
                    break;
                }
                capture.next_segment_timeout(remaining)
            }
            None => capture.next_segment().map(Some),
        };
        match next {
            Ok(Some(segment)) => println!(
                "{{\"at_ns\":{},\"dir\":\"{}\",\"len\":{},\"flags\":\"{}\",\"seq\":{},\"ack\":{}}}",
                segment.at_ns,
                if segment.outbound { "out" } else { "in" },
                segment.payload_len,
                flags(&segment),
                segment.seq,
                segment.ack,
            ),
            Ok(None) => break,
            Err(error) => {
                eprintln!("netune-probe: {error}");
                std::process::exit(1);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn flags(segment: &netune_probe::Segment) -> String {
    use netune_probe::packet::{FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_RST, FLAG_SYN};
    let mut out = String::new();
    for (flag, letter) in [
        (FLAG_SYN, 'S'),
        (FLAG_ACK, 'A'),
        (FLAG_PSH, 'P'),
        (FLAG_FIN, 'F'),
        (FLAG_RST, 'R'),
    ] {
        if segment.flags & flag != 0 {
            out.push(letter);
        }
    }
    out
}

#[cfg(target_os = "linux")]
struct Options {
    interface: String,
    local: ([u8; 4], u16),
    remote: ([u8; 4], u16),
    duration: Option<std::time::Duration>,
}

#[cfg(target_os = "linux")]
impl Options {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Option<Self>, String> {
        let mut interface = "lo".to_string();
        let mut local = None;
        let mut remote = None;
        let mut duration = None;
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--help" | "-h" => return Ok(None),
                "--interface" | "-i" => {
                    interface = args.next().ok_or("--interface needs a value")?;
                }
                "--local" => {
                    local = Some(parse_endpoint(
                        &args.next().ok_or("--local needs a value")?,
                    )?)
                }
                "--remote" => {
                    remote = Some(parse_endpoint(
                        &args.next().ok_or("--remote needs a value")?,
                    )?);
                }
                "--duration" => {
                    let seconds: f64 = args
                        .next()
                        .ok_or("--duration needs a value")?
                        .parse()
                        .map_err(|_| "--duration must be a finite positive number of seconds")?;
                    if !seconds.is_finite() || seconds <= 0.0 {
                        return Err("--duration must be a finite positive number of seconds".into());
                    }
                    let parsed = std::time::Duration::try_from_secs_f64(seconds)
                        .map_err(|_| "--duration is out of range")?;
                    if parsed.is_zero() {
                        return Err("--duration must be positive".into());
                    }
                    duration = Some(parsed);
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        Ok(Some(Self {
            interface,
            local: local.ok_or("--local is required")?,
            remote: remote.ok_or("--remote is required")?,
            duration,
        }))
    }

    fn usage() {
        println!(
            "netune-probe — per-segment capture for one TCP flow\n\n\
             USAGE:\n  netune-probe --local <ip:port> --remote <ip:port> [--interface <name>] [--duration <secs>]\n\n\
             Requires CAP_NET_RAW: sudo setcap cap_net_raw+ep <binary>"
        );
    }
}

#[cfg(target_os = "linux")]
fn parse_endpoint(text: &str) -> Result<([u8; 4], u16), String> {
    let (host, port) = text
        .rsplit_once(':')
        .ok_or_else(|| format!("expected ip:port, got {text}"))?;
    let ip = netune_probe::capture::parse_ipv4(host)
        .ok_or_else(|| format!("expected an IPv4 literal, got {host}"))?;
    let port = port
        .parse::<u16>()
        .map_err(|_| format!("invalid port in {text}"))?;
    Ok((ip, port))
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!(
        "netune-probe: AF_PACKET capture is Linux-only; the syscall tap (L1) \
         remains available on this platform"
    );
    std::process::exit(1);
}

#[cfg(all(test, target_os = "linux"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn parse(extra: &[&str]) -> Result<Option<Options>, String> {
        let mut args = vec!["--local", "127.0.0.1:5000", "--remote", "127.0.0.1:443"];
        args.extend_from_slice(extra);
        Options::parse(args.into_iter().map(str::to_string))
    }

    #[test]
    fn duration_rejects_non_finite_zero_negative_and_overflow() {
        for bad in ["inf", "-inf", "nan", "NaN", "-1", "0", "0.0", "1e300"] {
            assert!(
                parse(&["--duration", bad]).is_err(),
                "--duration {bad} must be rejected without panicking"
            );
        }
    }

    #[test]
    fn duration_accepts_valid_positive_seconds() {
        let opts = parse(&["--duration", "0.25"])
            .expect("valid duration")
            .expect("not --help");
        assert_eq!(opts.duration, Some(std::time::Duration::from_millis(250)));
    }
}
