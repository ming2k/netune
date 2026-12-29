# Contributor Documentation

[Project governance](../governance.md) · [Engineering standards](standards/README.md) · [Guides](guides/index.md) · [Postmortems](postmortems/index.md)

Contributor-only documentation for `netune`. User-facing material lives under
the other `docs/` sections; see the [documentation index](../index.md).

## Pages

| Page | Purpose |
| :--- | :--- |
| [Setup, Build & Run](guides/setup.md) | Toolchain, build prerequisites, local examples, and workspace layout |
| [Automated Verification & Testing](guides/testing.md) | Test tiers, runner commands, determinism rules, fuzzing, and doctests |
| [Architecture Governance](architecture.md) | Workspace topology, orchestrator/leaf layering, and structural red-lines |
| [System Invariants](standards/invariants.md) | Invariant admissibility matrix, 3-condition gate, and active invariant families |
| [Operational Workflows & Review Gates](guides/workflow.md) | Verification commands, code-to-doc trigger matrix, and release hygiene |
| [Release & Versioning](guides/release-and-versioning.md) | Lockstep versioning, git tagging workflow, and release automation |
| [Owned TLS Security Audit](security/tls-audit.md) | Audit scope, threat model, unsafe/FFI inventory, evidence map, and acceptance criteria for `netune-tls` |
| [Runbooks](guides/runbooks/index.md) | First-response and trace-bundle diagnostic playbooks |
| [Postmortems](postmortems/index.md) | Blameless incident records, evidence bundles, and verified action items |
