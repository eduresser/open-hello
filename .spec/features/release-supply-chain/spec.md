# Spec: Release supply chain

> feature: release-supply-chain
> status: draft

## Context

The security audit of 2026-12-01 found that releases are unsigned (openSUSE users pass `--allow-unsigned-rpm`), `SHA256SUMS` is produced by the same job it should protect, the release workflow installs nfpm without a checksum, runs `curl | sh` for rustup and uses mutable action tags and image tags, and passes the release tag straight into a shell; `scripts/install.sh` runs `cargo build` as root and installs binaries from a directory the invoking user owns; and `--calibration-url` downloads without a checksum.

Owner decision (2026-12-01): GitHub build provenance attestations plus GPG-signed packages.

## Stories

### US-046 — I can check a package really comes from this repository

As a user installing OpenHello, I want to verify that a package was built by this repository's release workflow and signed by the project, so that a tampered download is rejected.

#### AC-152 — Every release asset has a build provenance attestation

- **Given** a published release
- **When** a user runs `gh attestation verify <package> --repo eduresser/open-hello`
- **Then** it succeeds for every package and for SHA256SUMS

#### AC-153 — Packages are signed and install without the unsigned flag

- **Given** the project's public signing key imported as the README shows
- **When** the user installs the deb, rpm or Arch package
- **Then** the package manager verifies the signature, openSUSE needs no `--allow-unsigned-rpm`, and the README no longer tells anyone to use it

#### AC-154 — SHA256SUMS is signed

- **Given** a release
- **When** the user downloads SHA256SUMS and SHA256SUMS.asc
- **Then** `gpg --verify SHA256SUMS.asc SHA256SUMS` succeeds with the project key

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

- A signed package repository (openSUSE Build Service, PPA, COPR) — possible follow-up.
- Reproducible builds.

## Assumptions

| ID | Assumption | Status | Resolution |
|---|---|---|---|
| ASM-046 | The owner creates a dedicated GPG signing key and stores it as a secret of a protected GitHub environment with required reviewers | open | — |
| ASM-047 | nfpm can sign deb, rpm and Arch packages in one run with the same key | invalidated | nfpm 2.48 signs deb and rpm (`signature.key_file`) but has no Arch signature; `scripts/sign-release.sh` adds the detached `.pkg.tar.zst.sig` pacman checks next to a local package, plus `SHA256SUMS.asc`, with the same key. apt never checks a local `.deb` signature, so for Debian/Ubuntu the check is `SHA256SUMS.asc` until a signed apt repository exists (2026-12-02). |

## Open questions

| ID | Question | Status | Answer |
|---|---|---|---|
| Q-012 | Provenance only, or provenance plus GPG signing? | answered | Provenance plus GPG signing (owner, 2026-12-01) |
| Q-013 | Where is the public key published (repository file, keys.openpgp.org, release asset)? | answered | All three: KEYS file in the repository, a copy in every release, keys.openpgp.org; the README shows the fingerprint (owner, 2026-12-01) |
