# Contributor Environment & Setup

This document describes how to build `netune` locally. For test strategy and commands, see [`testing.md`](testing.md).

---

## 1. Toolchain

- **Rust**: `1.95.0`, pinned in `rust-toolchain.toml` (the workspace declares `rust-version = "1.95"`).
- **Components**: `rustfmt`, `clippy`.
- **Test runner**: `cargo-nextest`.

If `rustup` is installed, the pinned toolchain is selected automatically when you enter the repository. Verify with:

```bash
rustc --version   # expect 1.95.0
cargo --version
```

Install the test runner once:

```bash
cargo install cargo-nextest --locked
```

---

## 2. Build & Run Locally

```bash
# Whole workspace, every target and feature
cargo check --all-targets --all-features
cargo check --all-targets --no-default-features

# Build specific crates
cargo build -p netune
cargo build -p netune-server
cargo build -p netune-probe

# Docs, with warnings treated as errors (as CI does)
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
```

To exercise a live client/server loopback round-trip or fetch from a local
origin (see [Serve HTTP/1.1 and HTTP/2](../../how-to/serve-http.md) for a
runnable handler):

```bash
# Loopback client/server interop suite
cargo nextest run -p workspace-tests --test e2e -E 'test(interop::)'

# CLI fetch example against a local endpoint
cargo run -p netune --example fetch -- http://127.0.0.1:8080/health
```

- **Packet capture permissions**: `netune-probe` requires Linux `CAP_NET_RAW`
  when capturing on raw Ethernet/IPv4 interfaces or transmitting with
  `--features inject`.
- **Port contention**: integration and E2E suites bind ephemeral ports (`:0`)
  so parallel test runs never collide.

---

## 3. Verify Before Sending a Change

```bash
# `--workspace` is required: the root itself is the external-test package
cargo nextest run --workspace --all-features
cargo nextest run -p netune-probe --features inject
cargo clippy --all-targets --all-features -- -D warnings
cargo clippy --all-targets --no-default-features -- -D warnings
cargo fmt --check
python3 .github/scripts/check-docs.py
python3 .github/scripts/check-architecture.py
cargo test --doc --workspace --all-features
```

These are the same gates CI runs; see [`workflow.md`](workflow.md) for the full list, including the documentation integrity gate and the code-to-doc synchronization rules.

---

## 4. Repository Layout

| Path | Contents |
| :--- | :--- |
| `crates/netune` | Egress orchestrator (DNS, TCP, TLS, pool, proxies, HTTP/1.1, H2, H3, WS, confinement). |
| `crates/netune-server` | Ingress orchestrator (accept loop, admission control, H1/H2/H3 dispatch, TLS termination, drain). |
| `crates/netune-http1`, `netune-http2`, `netune-ws` | Pure HTTP/1.1, HTTP/2, and WebSocket codecs; never open sockets. |
| `crates/netune-quic`, `netune-http3`, `netune-webtransport` | Owned QUIC, HTTP/3 + QPACK, and experimental draft-17 WebTransport layers. |
| `crates/netune-tls` | Owned egress fingerprint TLS engine (Preview, opt-in via `TlsProfile` or `netune-tls`). |
| `crates/netune-trace`, `netune-io`, `netune-diagnostics`, `netune-egress` | Trace model, shared byte-path taps/faults, native diagnostic sinks/bundles, and egress IP confinement. |
| `crates/netune-probe` | L2 Ethernet/IPv4/TCP parse and build; transmit only behind `--features inject`. |
| `crates/test-support` | Test-only fixtures; a `dev-dependency` everywhere, never in a shipping graph. |
| `tests/integration`, `tests/e2e` | The two workspace-level external-test entry points and their module directories. |
| `docs/adr/` | Ratified architectural decision records. |
| `docs/dev/` | Contributor root: `architecture.md`, `guides/` (setup, testing, workflow, release, runbooks), `standards/`, `security/`, `postmortems/`. |
| `.github/scripts/` | Documentation and architecture integrity gates and their self-tests. |

---

## 5. Local Conventions

- Do not commit `target/`, editor swap files, or machine-specific tool directories (see `.gitignore`).
- Build artifacts and caches are local; a clean clone must always build with `cargo check --workspace` equivalents.
- If a command needs elevated privileges, it belongs to an explicit opt-in path and must never be part of the default test run.
