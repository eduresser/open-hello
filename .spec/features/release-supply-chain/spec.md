# Spec: Release supply chain

> feature: release-supply-chain
> status: draft

## Context

The security audit of 2026-12-01 found that releases are unsigned (openSUSE users pass `--allow-unsigned-rpm`), `SHA256SUMS` is produced by the same job it should protect, the release workflow installs nfpm without a checksum, runs `curl | sh` for rustup and uses mutable action tags and image tags, and passes the release tag straight into a shell; `scripts/install.sh` runs `cargo build` as root and installs binaries from a directory the invoking user owns; and `--calibration-url` downloads without a checksum.

Owner decision (2026-12-02): no package signing and no provenance attestations. Signing was shipped in v1.1.0 and withdrawn: direct downloads only protect users who imported the project key, and a package repository signs with its own key. Releases keep the unsigned packages and `SHA256SUMS`.

## Stories

### US-047 — Build inputs cannot change silently

As the maintainer, I want every tool and action the release uses to be pinned and checked, so that a compromised upstream cannot slip into a release.

#### AC-155 — The release workflow pins and checks every input

- **Given** `.github/workflows/release.yml`
- **When** the packaging test reads it
- **Then** every `uses:` is pinned to a full commit SHA, every container image to a digest, the Rust toolchain to a fixed version installed with a checked hash, nfpm is checked against a pinned SHA-256 before use, and the release tag reaches shell steps only through `env:`

#### AC-156 — Releases fail on known dependency advisories

- **Given** a dependency with a RustSec advisory reachable in the shipped crates
- **When** the release or CI workflow runs
- **Then** the dependency audit step fails the run (exceptions only through a reviewed ignore list with a reason)

### US-048 — Installing from source never runs my user's files as root

As a user installing from source, I want the build to run as me and the install to copy only checked files, so that nothing my user account can change ends up running as root.

#### AC-157 — install.sh builds as the invoking user and installs from a root-owned copy

- **Given** `sudo scripts/install.sh` run by a user
- **When** it builds and installs
- **Then** `cargo build --locked` runs as that user, the binaries are copied into a root-owned temporary directory, and only those copies are installed

#### AC-158 — A calibration download needs a checksum

- **Given** `--calibration-url` without `--calibration-sha256`, or with a hash that does not match
- **When** install.sh runs
- **Then** it stops with an error before extracting anything, and extraction always runs as the invoking user with no owner preservation

## Out of scope

- Package signing and build provenance attestations (owner, 2026-12-02).
- A signed package repository (openSUSE Build Service, PPA, COPR) — possible follow-up.
- Reproducible builds.

## Open questions

| ID | Question | Status | Answer |
|---|---|---|---|
| Q-012 | Provenance only, or provenance plus GPG signing? | answered | Neither: signing withdrawn after v1.1.0 (owner, 2026-12-02) |
