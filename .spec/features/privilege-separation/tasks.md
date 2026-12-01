# Tasks: Privilege separation

> feature: privilege-separation

## T-100 — Grant only to full administrators [pending]
- Refs: US-035, AC-117, AC-118, AC-119, AC-120
- Files: crates/openhellod/src/sudo_policy.rs, crates/openhellod/src/polkit_admin.rs, crates/openhellod/src/dbus_service.rs, crates/openhello-cli/src/admin.rs, crates/openhellod/io.openhello.Biometrics1.policy, crates/openhello-gui-core/src/strings.rs, packaging/package/postinstall.sh, crates/openhellod/tests/sudo_policy.rs, crates/openhellod/tests/polkit_admin.rs, crates/openhello-cli/tests/admin.rs, crates/openhello-cli/tests/packaging.rs
- Notes: never call use_own_identity on Unavailable/OwnPassword; settles ASM-035 with fake_sudo fixtures; Q-009 decides the install-time path.
- Effort: high

## T-101 — Grants follow the account and never stay half written [pending]
- Refs: US-036, AC-121, AC-122, AC-123
- Files: crates/openhellod/src/polkit_admin.rs, crates/openhellod/src/sudo_policy.rs, crates/openhellod/src/dbus_service.rs, crates/openhellod/src/main.rs, crates/openhellod/tests/polkit_admin.rs, crates/openhellod/tests/sudo_policy.rs
- Notes: polkit rule keyed by name and uid; prune on start; rollback; purge restores unconditionally. Runs after T-100 (shared files).
- Effort: medium

## T-102 — openhellod unprivileged, admin writes in a root helper [pending]
- Refs: US-037, AC-124, AC-125
- Files: packaging/openhellod.service, packaging/io.openhello.Biometrics1.conf, packaging/nfpm.yaml, packaging/package/postinstall.sh, crates/openhellod/src/main.rs, crates/openhellod/src/dbus_service.rs, crates/openhello-keyd/src/config.rs, packaging/openhello-keyd.service, crates/openhello-cli/tests/packaging.rs
- Notes: new unit `openhello-admin.socket/.service` and its binary (create alongside); keyd ticket socket allowed_uid becomes the openhello user; /var/lib/openhello ownership migrates on upgrade. Settles ASM-036, ASM-037. Verify on the four VMs before closing.
- Effort: xhigh

## T-103 — keyd: narrow writes, ticket key only to openhellod, no core dumps [pending]
- Refs: US-037, AC-126, AC-127, AC-128
- Files: packaging/openhello-keyd.service, crates/openhello-keyd/src/ticket_socket.rs, crates/openhello-keyd/src/certificate.rs, crates/openhello-keyd/src/main.rs, crates/openhellod/src/main.rs, crates/openhello-keyd/tests/token_proxy.rs
- Notes: move the pkcs11 subject map under /etc/openhello/auth; identify openhellod by cgroup or SO_PEERPIDFD, or pass the key by LoadCredential; LimitCORE=0 and PR_SET_DUMPABLE=0 in both daemons. Runs after T-102 (shared unit files).
- Effort: high

## T-104 — SELinux: connect only to keyd's socket [pending]
- Refs: US-037, AC-129
- Files: packaging/selinux/openhello.cil, crates/openhello-cli/tests/packaging.rs
- Notes: define openhello_var_run_t with a file transition for /run/openhello; test on the owner's openSUSE (polkit helper memory).
- Effort: medium

## T-105 — Absolute helper paths, no test hooks in package scripts [pending]
- Refs: US-037, AC-130
- Files: crates/openhellod/src/sudo_policy.rs, packaging/package/postinstall.sh, packaging/package/preremove.sh, crates/openhello-cli/tests/packaging.rs
- Notes: call /usr/bin/openhello-cli; tests inject paths through a non-shipped wrapper instead of env.
- Effort: low
