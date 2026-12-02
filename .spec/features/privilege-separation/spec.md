# Spec: Privilege separation

> feature: privilege-separation
> status: in-implementation

## Context

The security audit of 2026-12-01 found that the polkit admin rule written by "Use my face for admin prompts" (window, CLI and package install) is granted to accounts that are not full administrators, so a user with a narrow sudo rule becomes root through `pkexec`; grants survive account deletion; and openhellod, which parses camera frames and runs ONNX inference as root, can still write `/etc/sudoers.d` and `/etc/polkit-1`, so a parsing bug becomes permanent root. keyd hands its ticket key to any root peer and can rewrite all of `/etc/openhello`, daemons may write secrets to core dumps, and the SELinux module is broader than needed.

Owner decision (2026-12-01): the everyday use does not change; the admin switch keeps working for real administrators on openSUSE-style systems.

## Stories

### US-035 — Only real administrators get face for admin prompts

As the administrator, I want the admin-prompt switch to work only for accounts that are already full administrators, so that it never promotes anyone.

#### AC-117 — The switch refuses an account that is not a full administrator

- **Given** a user whose sudo rights are narrower than `(ALL) ALL` (for example only `apt-get upgrade`) or none
- **When** the window switch, `openhello-cli admin own-password UID` or the D-Bus method asks to turn it on
- **Then** nothing is written to `/etc/sudoers.d` or `/etc/polkit-1/rules.d`, and the window and CLI say "this account is not an administrator"

#### AC-118 — Installing the package as a narrow sudo user grants nothing

- **Given** the package is installed or upgraded through `sudo` by a user who may run only the package manager
- **When** the post-install script runs
- **Then** no sudoers drop-in or polkit rule is written for that user

#### AC-119 — A real administrator on openSUSE still gets face for admin prompts

- **Given** an openSUSE administrator (`ALL ALL=(ALL) ALL` with `Defaults targetpw`) who installs the package with `sudo` or flips the switch
- **When** the grant runs
- **Then** both files are written as before and `sudo`/`pkexec` accept their face or own password, exactly as before this feature

#### AC-120 — The authorization prompt says what the switch really does

- **Given** the polkit action that turns the switch on
- **When** the prompt is shown
- **Then** its message says the account becomes an administrator that can use its own password or face for admin prompts

### US-036 — Grants never outlive the account

As the administrator, I want a grant to disappear with the account, so that a new account reusing a name or uid never inherits admin rights.

#### AC-121 — A recreated account with the same name or uid is not an administrator

- **Given** a grant for bob (uid 1001), after which bob is deleted and a new account reuses the name "bob" or the uid 1001
- **When** the new account uses `pkexec` or `sudo`
- **Then** the polkit rule does not match (it checks both name and uid) and the stale sudoers drop-in is gone

#### AC-122 — Grants for deleted accounts are removed at service start

- **Given** drop-ins for a uid that no longer exists
- **When** openhellod (or the admin helper) starts or the sudo policy is read
- **Then** those drop-ins are removed and a log line names the uid

#### AC-123 — No half grant is left behind

- **Given** the polkit step fails after the sudoers file was written, or the keyd purge fails during "Delete face data"
- **When** the operation ends
- **Then** the sudoers file is rolled back, and purge always removes both admin files whatever the keyd outcome

### US-037 — A bug in camera or model code cannot give root

As the owner, I want the daemon that parses camera frames to run with as little power as possible, so that a bug there cannot take over the machine.

#### AC-124 — The biometrics daemon runs without root powers

- **Given** the installed openhellod.service
- **When** it runs
- **Then** it runs as a dedicated `openhello` user with no capabilities, `@privileged` denied and no write access to `/etc/sudoers.d` or `/etc/polkit-1`, and face sign-in, enrollment, test and "Delete face data" (including keyd dropping the login key) still work

#### AC-125 — Admin files are written only by a small helper that re-checks everything

- **Given** the admin switch is turned on or off
- **When** openhellod forwards the request
- **Then** a separate root helper accepts only "use-own UID" or "restore UID" from openhellod's service, re-checks that the uid is a full administrator (AC-117) and writes the files; any other caller or command is refused

#### AC-126 — keyd can write only its own files under /etc/openhello

- **Given** the installed openhello-keyd.service
- **When** keyd runs
- **Then** it can write `/etc/openhello/auth` only, and `openhello.env` and `engine.json` are read-only to it

#### AC-127 — Only openhellod receives the ticket key

- **Given** a root process that is not openhellod (outside openhellod.service)
- **When** it asks keyd's ticket socket for the ticket key
- **Then** keyd refuses and logs the refused peer; openhellod still gets the key

#### AC-128 — Daemons never write secrets to core dumps

- **Given** openhellod or openhello-keyd crashes
- **When** the kernel would write a core dump
- **Then** none is written (core limit 0 and the process is marked non-dumpable)

#### AC-129 — The SELinux module only opens what the polkit helper needs

- **Given** the shipped SELinux module on an enforcing system
- **When** policykit_auth_t connects to sockets
- **Then** it may connect only to keyd's token socket type, not to any unconfined service or any socket in /run

#### AC-130 — Privileged helpers are run by absolute path and package scripts ignore test variables

- **Given** a root shell with a user-writable PATH or `OPENHELLO_PKG_*` variables set
- **When** the admin code runs `visudo`/`sudo`, or the package scripts run
- **Then** fixed absolute paths are used and the `OPENHELLO_PKG_*` overrides are ignored

#### AC-160 — openhellod can still get a real polkit decision while unprivileged

- **Given** openhellod runs as the dedicated `openhello` user (AC-124) and a caller asks for an action gated by real polkit (enrolling, capturing, committing or discarding a face sample, deleting face data, or switching the admin prompt to the caller's own password)
- **When** openhellod would ask polkit's `CheckAuthorization` directly
- **Then** polkit itself refuses that question outright, because only uid 0 or the subject's own uid may ask it about another identity, and openhellod is neither — so openhellod instead asks the already-root admin helper to perform the check on its behalf, and the user still sees the real interactive prompt and the real decision, exactly as when openhellod ran as root

## Out of scope

- Confining both daemons in their own SELinux domains (follow-up; this feature only narrows the existing module).
- Changing who may enroll (already correct).

## Assumptions

| ID | Assumption | Status | Resolution |
|---|---|---|---|
| ASM-035 | "Full administrator" = `sudo -l -U user` lists `(ALL) ALL` or `(ALL : ALL) ALL`. Under openSUSE `targetpw` every user lists `ALL ALL=(ALL) ALL`, so there the real gate is knowing the root password: the installer typed it for `sudo`, and the window switch asks for it through `auth_admin` | open | — |
| ASM-036 | openhellod works as a dedicated user with SupplementaryGroups=video tss (camera, emitter XU ioctl, TPM template key) | open | T-102 implemented and unit-tested this; real group-membership device access only provable on the VM pass (see T-102's report in the privilege-separation execution log). |
| ASM-037 | The admin helper can be a socket-activated root service that identifies openhellod by its cgroup | invalidated | T-102: the codebase's established peer-identification pattern (keyd's ticket socket) uses SO_PEERCRED uid, not cgroup; the helper matches that instead — simpler and consistent, no behavior change needed. |
| ASM-048 | Running openhellod as the dedicated `openhello` user would not disturb its own calls into real polkit | invalidated | Found on the owner's fedora-kde VM (2026-12-02): polkit's `CheckAuthorization` refuses outright — "Only trusted callers (e.g. uid 0 or an action owner)" — any question about a subject whose uid differs from the caller's own uid, unless the caller is uid 0. Every action routed through `PolkitAuthorizer` (all of enroll, purge, both sudo-switch actions) silently failed this way once openhellod stopped running as root; `Verify`/`VerifyForSignIn`/`Identify` were unaffected since they never consult real polkit. AC-160 is the fix: proxy the check through the already-root admin helper. |
| ASM-049 | keyd's ticket socket (root:root, mode 0600) would still accept connections from openhellod once openhellod stopped running as root | invalidated | Found on the same VM pass (2026-12-02), same day as ASM-048: a root-owned, 0600 socket file denies connect() to any other uid at the filesystem layer, before keyd's own SO_PEERCRED `peer_allowed` check ever runs — the face matched (`verify ... accepted=true`) but the ticket could never reach keyd (`delivery=unavailable`), so sudo/pkexec always fell back to the password. Fixed: keyd now chowns the ticket socket file to `allowed_uid` after binding (best-effort — without `CAP_CHOWN` this only warns, so a dev/test run without root is unaffected); `openhello-keyd.service`'s `CapabilityBoundingSet` gained `CAP_CHOWN` so this actually takes effect in production, where the unit otherwise strips it even from root. |
| ASM-050 | The unprivileged openhellod's own D-Bus calls to keyd (purge on "Delete face data") would still be accepted | invalidated | Same VM pass (2026-12-02): keyd refused `io.openhello.keyd.purge` from caller uid 971 because it only accepted root or the key's owner, so the template was deleted but the TPM login key stayed. Fixed: keyd's `ServicePeerAuthorizer` accepts Purge (and only Purge) from the `openhello` service uid — the same uid its ticket socket already trusts — since openhellod has already enforced polkit and same-uid for that request. |

## Open questions

| ID | Question | Status | Answer |
|---|---|---|---|
| Q-009 | Should package installation still grant the installing administrator automatically, or only through the window switch? | answered | Automatic, but only for a full administrator (owner, 2026-12-01). Matches Windows: only members of Administrators elevate with their own credential; a standard user needs an administrator's credentials. Keeps the openSUSE fix (sudo/pkexec asking for root) working with no extra step |
| Q-015 | T-104 found that scoping `connectto` to keyd specifically (instead of the broad `unconfined_service_t`) needs a dedicated SELinux domain for keyd, which needs labeling its binary's exec context in `packaging/nfpm.yaml` (outside T-104's scope). Worth a follow-up task now, or accept as a known, not-worsened limitation? | answered | Accept and document (2026-12-01, model recommendation, owner agreed): the remaining exposure is already bounded by T-104's own `sock_file` narrowing (connectto alone, without matching read/write on the target socket's type, has little practical value), while a hand-written full domain transition cannot be validated in this environment (no SELinux tooling) and risks breaking keyd outright on an enforcing system such as the openSUSE VM about to be tested. Revisit as its own task once real SELinux tooling/a VM is available to validate it. |
