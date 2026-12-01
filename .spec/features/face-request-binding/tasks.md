# Tasks: Face request binding

> feature: face-request-binding

## T-089 — PAM: face only for the requesting user's own account [done]
- Refs: US-029, AC-096, AC-097, AC-098, AC-099
- Files: crates/openhello-pam/src/lib.rs, crates/openhello-pam/src/session.rs, crates/openhello-cli/tests/pam_sudo.rs
- Notes: when the requester is not root, return PAM_IGNORE unless uid_of(PAM_USER) equals the requester uid; root-run lockers/DMs use the owner of the requesting session. Settles ASM-030.
- Effort: high

## T-090 — PAM: locality from logind only, remote-session veto, pidfd [done]
- Refs: US-030, AC-100, AC-101, AC-102, AC-104
- Files: crates/openhello-pam/src/session.rs, crates/openhello-pam/src/lib.rs, crates/openhello-pam/src/debug.rs, crates/openhello-cli/tests/pam_sudo.rs
- Notes: drop DISPLAY/XDG/SSH_CONNECTION and PAM_TTY as signals; greeter signal only for the display-manager cgroup; refuse while /run/systemd/users/<uid> lists a Remote=yes session. Runs after T-089 (shared files).
- Effort: high

## T-091 — PAM: service allow list as data [done]
- Refs: US-030, AC-103
- Files: crates/openhello-pam/src/lib.rs, packaging/package/openhello.env, crates/openhello-cli/tests/pam_sudo.rs
- Notes: replace DENIED_SERVICES with an allow list in the root-owned config; default list depends on Q-008. No per-DE code: the list is data.
- Effort: medium

## T-092 — pam enable: face line after faillock, jump over the password module only [done]
- Refs: US-031, AC-105, AC-106
- Files: crates/openhello-cli/src/pam_enable.rs, crates/openhello-cli/tests/pam_enable.rs, crates/openhello-cli/tests/pam_release_stacks.rs, tests/fixtures/pam-stacks/README.md
- Notes: settles ASM-033 on the fixture stacks first; `pam upgrade` migrates existing installs.
- Effort: high

## T-093 — PAM: hand-over failure returns ignore [pending]
- Refs: US-031, AC-107
- Files: crates/openhello-pam/src/lib.rs, crates/openhello-pam/src/challenge.rs, crates/openhello-keyd/src/token_socket.rs, crates/openhello-auth-proto/src/lib.rs, crates/openhello-keyd/tests/token_release.rs
- Notes: keyd says explicitly "secret withheld" vs "no secret".
- Effort: medium

## T-094 — openhellod: caller checks on Verify, VerifyForSignIn and Identify [pending]
- Refs: US-032, AC-108, AC-109
- Files: crates/openhellod/src/dbus_service.rs, crates/openhellod/tests/dbus_service.rs, packaging/io.openhello.Biometrics1.conf, crates/openhello-cli/src/main.rs
- Notes: caller uid from the bus credentials; root or same uid; Identify root-only; CLI `identify` documents that it needs sudo.
- Effort: medium

## T-095 — openhellod: match reuse at most once in 10 s, cleared on Lock [pending]
- Refs: US-032, AC-110
- Files: crates/openhellod/src/dbus_service.rs, crates/openhellod/tests/dbus_service.rs
- Notes: settles ASM-031 on the VMs listed in the VM test workflow memory. Runs after T-094 (shared files).
- Effort: medium

## T-096 — Ticket bound to the PAM challenge [pending]
- Refs: US-032, AC-111
- Files: crates/openhello-ticket/src/lib.rs, crates/openhellod/src/ticket_client.rs, crates/openhellod/src/core.rs, crates/openhellod/src/dbus_service.rs, crates/openhello-keyd/src/protector.rs, crates/openhello-keyd/src/token_socket.rs, crates/openhello-pam/src/challenge.rs, crates/openhello-keyd/tests/token_release.rs
- Notes: VerifyForSignIn takes the challenge digest; the ticket carries it; keyd grants only for that digest.
- Effort: high

## T-097 — openhellod: per-uid attempt budget across requests [pending]
- Refs: US-032, AC-112
- Files: crates/openhellod/src/core.rs, crates/openhellod/tests/dbus_service.rs
- Notes: in-memory sliding window, no persistence (attempt policy: no persistent lockout). Settles ASM-032.
- Effort: medium

## T-098 — PAM: no aborts, no code after unload [pending]
- Refs: US-033, AC-113, AC-114, AC-115
- Files: crates/openhello-pam/src/lib.rs, crates/openhello-pam/Cargo.toml, crates/openhello-cli/tests/pam_sudo.rs
- Notes: thread::Builder, catch_unwind on every export, RTLD_NODELETE or joined workers, per-thread signal handling; rust-version >= 1.81.
- Effort: high

## T-099 — README: same-user and wrapper-managed stack limitations [pending]
- Refs: US-034, AC-116, AC-159
- Files: README.md, crates/openhello-cli/tests/packaging.rs
- Notes: AC-159 settled by T-092's finding (Q-014, owner 2026-12-01): on openSUSE/Fedora the face line sits outside the password module's managed substack, so it cannot be scoped to skip only the password module there; document as a known limitation, not worsened by this feature.
- Effort: low
