## What changed

<!-- One concern per PR. Explain why, not only what. -->

## Failure record (required for any bug fix)

- Symptom:
- Terminal diagnostic code (`NET-E-...` / `NET-W-...`):
- Trace id or review bundle:
- Detection gap (which test or gate should have caught it):
- Regression test name (`diag_<code>_<symptom>`):
- Postmortem (required for Sev 1/Sev 2):

## Verification

- [ ] `cargo check --all-targets --all-features` and `cargo check --all-targets --no-default-features`
- [ ] `cargo nextest run --workspace --all-features` (and `--no-default-features` / `netune-probe --features inject` when relevant)
- [ ] `cargo test --doc --workspace --all-features`
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` and `cargo clippy --all-targets --no-default-features -- -D warnings`
- [ ] `cargo fmt --check`
- [ ] `cargo deny check advisories licenses sources bans`
- [ ] `python3 .github/scripts/check-docs.py` and `python3 .github/scripts/test-check-docs.py`
- [ ] `python3 .github/scripts/check-architecture.py` and `python3 .github/scripts/test-check-architecture.py`

## Documentation

- [ ] Public API, diagnostic code, or failure behaviour is documented in the same commit.
- [ ] A new or changed invariant is ratified in an ADR and indexed in `docs/dev/standards/invariants.md`.
- [ ] A new runbook or postmortem is listed in its index.
