# Tasks: TPM secret hardening

> feature: tpm-secret-hardening

## T-111 — noda for random-auth objects, PIN throttle, lockout headroom [pending]
- Refs: US-041, AC-140, AC-141, AC-142
- Files: crates/openhello-keyd/src/tpm.rs, crates/openhello-keyd/src/protector.rs, crates/openhello-keyd/src/token_socket.rs, crates/openhello-keyd/src/unlock_socket.rs, crates/openhello-keyd/tests/protectors.rs
- Notes: never send lockoutAuth (TPM lockout memory); throttle state persisted in keyd's state dir. Settles ASM-040, ASM-041.
- Effort: high

## T-112 — Socket deadlines and per-uid limits [pending]
- Refs: US-041, AC-143
- Files: crates/openhello-keyd/src/unlock_socket.rs, crates/openhello-keyd/src/token_socket.rs, crates/openhello-keyd/tests/token_proxy.rs
- Notes: runs after T-111 (shared files).
- Effort: medium

## T-113 — SetPin needs the current PIN [pending]
- Refs: US-042, AC-144
- Files: crates/openhello-keyd/src/dbus_service.rs, crates/openhello-keyd/src/protector.rs, crates/openhello-keyd/io.openhello.Keyd1.policy, crates/openhello-cli/src/keyd_client.rs, crates/openhello-keyd/tests/dbus_service.rs
- Notes: runs after T-111 (shared protector.rs).
- Effort: medium

## T-114 — Template key: auth value, name check, migration [pending]
- Refs: US-043, AC-145, AC-146, AC-147
- Files: crates/storage-adapter-templates/src/tpm_key.rs, crates/storage-adapter-templates/src/store.rs, crates/storage-adapter-templates/src/purge.rs, crates/storage-adapter-templates/tests/template_store.rs
- Notes: auth file 0600 owned by the openhellod user (see privilege-separation T-102). Settles ASM-043 for templates.
- Effort: high

## T-115 — Login-secret key: auth value, name check, migration [pending]
- Refs: US-043, AC-145, AC-146, AC-147
- Files: crates/openhello-keyd/src/login_secret.rs, crates/openhello-keyd/tests/login_secret.rs
- Effort: high

## T-116 — No secrets on command lines, close-on-exec memfd [pending]
- Refs: US-043, AC-148
- Files: crates/openhello-keyd/src/tpm.rs, crates/openhello-keyd/src/provision.rs, crates/openhello-keyd/tests/provisioning.rs
- Notes: replace tpm2_ptool with the PKCS#11 C API (ASM-042); remove std::env::set_var in the threaded process. Runs after T-111 (shared tpm.rs).
- Effort: high

## T-117 — Seal only the account's real password, hold only during enrollment [pending]
- Refs: US-044, AC-149, AC-150
- Files: crates/openhello-keyd/src/login_secret.rs, crates/openhello-keyd/src/token_socket.rs, crates/openhello-keyd/tests/token_release.rs
- Notes: settles ASM-044. Runs after T-112 and T-115 (shared files).
- Effort: medium

## T-118 — Ticket expiry on the boot-time clock [pending]
- Refs: US-045, AC-151
- Files: crates/openhello-ticket/src/lib.rs
- Effort: low
