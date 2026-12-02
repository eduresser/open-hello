# Tasks: Release supply chain

> feature: release-supply-chain

## T-120 — Pin every release input [pending]
- Refs: US-047, AC-155
- Files: .github/workflows/release.yml, crates/openhello-cli/tests/packaging.rs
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
