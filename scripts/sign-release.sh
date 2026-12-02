#!/usr/bin/env bash
# usage: scripts/sign-release.sh DIST_DIR KEY_FILE
# nfpm signs the deb and rpm itself; pacman and SHA256SUMS need detached signatures.
set -euo pipefail
shopt -s nullglob

DIST="${1:?usage: scripts/sign-release.sh DIST_DIR KEY_FILE}"
KEY="${2:?usage: scripts/sign-release.sh DIST_DIR KEY_FILE}"

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT
gpg --batch --quiet --import "$KEY"

sign=(gpg --batch --yes --pinentry-mode loopback --passphrase "${NFPM_PASSPHRASE:-}" --detach-sign)
for pkg in "$DIST"/*.pkg.tar.zst; do
  "${sign[@]}" --output "$pkg.sig" "$pkg"
done
"${sign[@]}" --armor --output "$DIST/SHA256SUMS.asc" "$DIST/SHA256SUMS"
gpg --batch --armor --export > "$DIST/openhello-signing-key.asc"
