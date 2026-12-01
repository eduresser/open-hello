# Tasks: Release supply chain

> feature: release-supply-chain

## T-119 — Attestations and signatures in the release workflow [pending]
- Refs: US-046, AC-152, AC-153, AC-154
- Files: .github/workflows/release.yml, packaging/nfpm.yaml, scripts/package.sh, README.md, crates/openhello-cli/tests/packaging.rs
- Notes: actions/attest-build-provenance with id-token and attestations write on the publish job only; GPG key from a protected environment (ASM-046, ASM-047, Q-013).
- Effort: high

## T-120 — Pin every release input [pending]
- Refs: US-047, AC-155
- Files: .github/workflows/release.yml, crates/openhello-cli/tests/packaging.rs
- Notes: runs after T-119 (shared files).
- Effort: medium

## T-121 — Dependency advisory gate [pending]
- Refs: US-047, AC-156
- Files: .github/workflows/release.yml, Cargo.lock
- Notes: cargo-audit or cargo-deny at a pinned version; bump rustix to >= 1.1.6. Runs after T-120.
- Effort: low

## T-122 — install.sh: build as the user, install from a root-owned copy, checked calibration [pending]
- Refs: US-048, AC-157, AC-158
- Files: scripts/install.sh, crates/openhello-cli/tests/packaging.rs
- Effort: medium
