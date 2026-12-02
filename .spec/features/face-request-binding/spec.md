# Spec: Face request binding

> feature: face-request-binding
> status: in-implementation

## Context

The security audit of 2026-12-01 found that a face match is not tied to who is asking: user B can run `sudo -u alice` or pick Alice in a polkit prompt and Alice's face, seen at the desk, authorizes B; locality is decided partly from environment variables the caller controls; any local user can drive the camera through `Verify`/`Identify`; a sign-in decision is reusable for 60 s; the face line in the common stack skips faillock and second factors; and a failed password release grants on the face alone.

Owner decision (2026-12-01): the everyday use does not change (the owner runs `sudo`, unlocks the screen or answers polkit and the face replaces typing the password, with no extra gesture); everything else is tightened as far as possible. Malware running as the owner in the owner's own active session is an accepted risk, as in Windows Hello, and is documented.

## Stories

### US-029 — My face only answers requests made by me

As the owner, I want my face to authorize only requests that I make for my own account, so that another user cannot borrow my face while I sit at the desk.

#### AC-096 — Another user asking for my account gets a password prompt

- **Given** Alice has an enrolled face and is in front of the camera, and Bob has a local session
- **When** Bob runs `sudo -u alice -i` (or `su`-like elevation where the PAM user is Alice and the requesting process belongs to Bob)
- **Then** OpenHello does not turn the camera on and returns "ignore", so Bob is asked for Alice's password

#### AC-097 — A polkit prompt answered for another identity does not use the face

- **Given** Bob's polkit agent offers Alice as the administrator identity (polkit-1 service, PAM user Alice, requesting peer Bob)
- **When** Bob selects Alice
- **Then** OpenHello returns "ignore" without a camera request and polkit asks for Alice's password

#### AC-098 — My own sudo and polkit prompts still accept my face

- **Given** the owner with an enrolled face, in their local active session
- **When** they run `sudo` (including on openSUSE with the OpenHello sudoers drop-in) or answer a polkit prompt for their own identity
- **Then** the face signs them in with no password prompt, exactly as before this feature

#### AC-099 — Sign-in services that run as root still recognize the session owner

- **Given** a screen locker or login manager that runs PAM as root on behalf of the owner's session
- **When** the owner unlocks with the face
- **Then** the face is accepted, because the PAM user is the owner of the session that requested it

### US-030 — My face is used only from my local, active session

As the owner, I want the face to be refused when the request does not come from my local active session, so that someone connected remotely as me cannot use my face at the desk.

#### AC-100 — Environment variables never make a request local

- **Given** a setuid host (sudo) started from a process with no local session that sets `DISPLAY`, `WAYLAND_DISPLAY` or `XDG_SESSION_TYPE` itself, or that only has a terminal (PAM_TTY)
- **When** OpenHello decides where the request came from
- **Then** it ignores those variables and the terminal, and uses only logind data for the caller's session (Remote=no, Active=yes, on a seat); without such a session the face is not used and the password is asked

#### AC-101 — While I have a remote session open, the face is refused for my account

- **Given** the owner has any session with Remote=yes (for example SSH) listed by logind
- **When** any process, including a user service started with `systemd-run --user` or a tmux server from the desktop, asks for the owner's face
- **Then** OpenHello returns "ignore", the password is asked, and the debug log names the reason ("remote session open")

#### AC-102 — A visible login screen does not make unrelated processes local

- **Given** a login screen (greeter) is shown on seat0
- **When** a process that is not in the display manager's service asks for a face sign-in (for example a network service that includes common-auth)
- **Then** OpenHello returns "ignore"

#### AC-103 — Only sign-in services on the allow list use the face

- **Given** the default allow list (sudo, sudo-i, polkit-1, display-manager and screen-locker services) kept as data in the root-owned configuration
- **When** a PAM service that is not on the list (for example cups, dovecot, vsftpd, xrdp-sesman) runs the common stack
- **Then** OpenHello returns "ignore" without a camera request

#### AC-104 — The caller's identity cannot be swapped by PID reuse

- **Given** a request whose requesting process exits and whose PID is reused by another process before OpenHello reads its session
- **When** OpenHello decides locality
- **Then** it reads the session through a process handle taken when the request arrived (pidfd / SO_PEERPIDFD) and refuses when that process is gone

### US-031 — The face does not skip other protections in the stack

As the administrator, I want the face to replace only the password, so that account lockout and second factors keep working.

#### AC-105 — An account locked by faillock cannot be opened by face

- **Given** a stack with `pam_faillock preauth` and an account currently locked by it
- **When** `openhello-cli pam enable` has placed the face line and the owner tries the face
- **Then** the face line runs after faillock preauth, the sign-in is refused as locked, and the face never ends the stack before it

#### AC-106 — A second factor after the password is still asked after a face sign-in

- **Given** a stack with a required second factor (for example `pam_u2f` or `pam_google_authenticator`) after the password module
- **When** the owner signs in with the face
- **Then** the second factor is still asked (the face line jumps over the password module only), and `pam status` reports how the line was placed

#### AC-107 — A failed password hand-over never grants on the face alone

- **Given** keyd released the sealed password after a face match
- **When** storing it for the next module fails (pam_set_item or pam_set_data error), or keyd withheld a secret it holds
- **Then** OpenHello returns "ignore" and the password is asked, instead of granting the sign-in by itself

### US-032 — Nobody else can drive my camera or reuse my match

As the owner, I want only my own sign-ins to turn on the camera and use a match, so that other users cannot watch who is at the desk, keep the camera busy, or reuse my match.

#### AC-108 — Another user cannot run a face check on my account

- **Given** a non-root caller whose uid differs from the target uid
- **When** it calls `Verify` or `VerifyForSignIn` on io.openhello.Biometrics1
- **Then** the call is refused with "access denied", the camera stays off and no ticket is issued

#### AC-109 — Only root can ask who is in front of the camera

- **Given** a non-root caller
- **When** it calls `Identify`
- **Then** the call is refused with "access denied" and the camera stays off

#### AC-110 — A face match is reused at most once and only for a few seconds

- **Given** a sign-in process whose face matched
- **When** the same process asks again (a lock screen re-running PAM)
- **Then** the earlier match is reused at most once and only within 10 seconds, after which a new face check is needed; a logind Lock signal for the session clears it immediately

#### AC-111 — A match made for one request cannot be spent by another

- **Given** two concurrent face requests for the same uid with different PAM challenges
- **When** the ticket from one match reaches keyd
- **Then** keyd only lets it sign the challenge of the request that produced it, and the other request gets "refused"

#### AC-112 — Repeated requests cannot multiply the face attempts

- **Given** a target uid that has used 9 scored face attempts within the last 60 seconds, across any number of requests or callers
- **When** another face request for that uid arrives
- **Then** it falls back to the password without a camera request until the window frees up, and no persistent lockout is created

### US-033 — OpenHello never crashes sudo or the lock screen

As the owner, I want a broken OpenHello to fall back to the password, so that I am never locked out or left with a crashed lock screen.

#### AC-113 — A host that cannot start threads falls back to the password

- **Given** a sudo started with a process limit (RLIMIT_NPROC) that prevents new threads
- **When** OpenHello runs
- **Then** it returns "ignore" and sudo asks for the password, with no abort

#### AC-114 — A panic inside OpenHello falls back to the password

- **Given** an internal panic during authentication
- **When** any exported PAM function runs
- **Then** the panic is contained and the function returns "ignore"

#### AC-115 — No OpenHello code runs after the host unloads the module

- **Given** a face request that timed out while a worker was still waiting
- **When** the host ends the PAM transaction and unloads modules
- **Then** the host keeps running normally (the module stays resident or its workers are joined before returning), and signal handlers are restored only for the thread that changed them

### US-034 — The accepted same-user risk is written down

As the owner, I want the documentation to say what the face cannot protect against, so that users decide knowingly.

#### AC-116 — README states the same-user malware limitation

- **Given** the README section "Known limitations"
- **When** a reader looks for what the face does not protect
- **Then** it says that a program already running as the user can trigger `sudo` while the user is in front of the camera, as with Windows Hello, and that the face is refused for other users, remote sessions and other services

#### AC-159 — README states the wrapper-managed stack limitation

- **Given** the README section "Known limitations"
- **When** a reader on openSUSE or Fedora looks for what the face line's placement guarantees
- **Then** it says that on these two distributions the face line sits outside the password module's own managed substack (pam-config, authselect), so it cannot be made to skip only the password module there; a face success there is refused by faillock/a second factor exactly as before this feature, but if faillock preauth or a second factor is later added inside that managed file, the face would skip it too

## Out of scope

- A gesture or confirmation dialog for elevation (owner decision: no extra gesture).
- Graphical login through a greeter (already out of scope of the product).
- Liveness and printed-photo resistance (accepted risk, see README).

## Assumptions

| ID | Assumption | Status | Resolution |
|---|---|---|---|
| ASM-030 | For every requester the "requesting user" can be read reliably: getuid() for setuid sudo, SO_PEERCRED of stdin for the socket-activated polkit helper, the session owner for root-run lockers and login managers | confirmed | T-089: holds, disambiguated structurally (ruid vs euid, then presence of a connected peer on stdin), not by PAM service name. A fully-root process with a stray connected socket on its stdin fd could be misclassified as the polkit helper; T-090/T-091 narrow this further if needed. |
| ASM-031 | Lock screens that re-run PAM every second need at most one reuse of a match within 10 s (KDE starts a new greeter per lock; checked on GNOME, Cinnamon and XFCE before closing) | open | — |
| ASM-032 | 9 scored attempts per uid per 60 s never bothers a legitimate owner (3 full requests) | confirmed | T-097: exact by construction — 3 full requests × 3 attempts = 9, the refusal threshold is the 10th attempt (a would-be 4th request), so no legitimate 3-request sequence is ever refused. |
| ASM-033 | A face line with `[success=N default=ignore]` that jumps over the password module can be placed on the four supported distributions' stacks without breaking the existing jump counts | confirmed | T-092: holds on the two distros OpenHello edits directly (Debian, Arch), verified against real packaged common-auth in containers, with N computed from the stack's own structure (never hardcoded). Does NOT hold on the two wrapper-managed distros (openSUSE pam-config, Fedora authselect): the face line lives outside the password module's own substack there, so it can only skip the whole substack call, never one line inside it. Left as bare `sufficient` on those two (unchanged, not worsened) — see Q-014. |
| ASM-034 | The owner rarely keeps an SSH session open to their own laptop; refusing the face while one is open is acceptable | confirmed | T-090 implemented exactly this (AC-101), as the owner specified before this feature was built; no objection raised since. |
| ASM-051 | The login manager's PAM helper runs in a cgroup named `display-manager.service` (AC-102) | invalidated | Fedora-KDE VM (2026-12-02): `display-manager.service` is an alias symlink on Fedora, Debian and Arch, and cgroups carry the real unit (`plasmalogin.service`, `sddm.service`, `gdm.service`); it only matched on openSUSE, where it is a real unit. The greeter check now also accepts whatever unit the root-owned `display-manager.service` alias points to — no list of login-manager names. On SELinux the login manager (xdm_t) also needed read on that symlink (systemd_unit_file_t) and its socket rule moved from var_run_t to openhello_var_run_t, which T-104 had left behind. |

## Open questions

| ID | Question | Status | Answer |
|---|---|---|---|
| Q-007 | Same-user malware in the owner's active session: block with a gesture or accept? | answered | Accept and document, no gesture, as Windows Hello (owner, 2026-12-01) |
| Q-008 | Which screen-locker and display-manager service names go on the default allow list beyond sudo, sudo-i and polkit-1? | answered | Every known one, as data in the config (owner, 2026-12-01): kde, kscreensaver, gdm-password, sddm, lightdm, xscreensaver, cinnamon-screensaver, mate-screensaver, xfce4-screensaver, swaylock, hyprlock, i3lock, plus sudo, sudo-i, polkit-1. Extended 2026-12-02 after the fedora-kde VM showed the KDE 6 login screen ignored: plasmalogin (KDE's new login manager, replacing SDDM there), greetd, ly, lxdm, cosmic-greeter, gtklock, waylock |
| Q-014 | On openSUSE (pam-config) and Fedora (authselect), AC-106 (second factor still runs after a face success) cannot be met without editing the tool-managed stack file directly, which risks a later `pam-config`/`authselect` run silently wiping the edit. Accept the gap (bare `sufficient`, documented) for v1, or take the risk of editing the managed file? | answered | Accept and document (owner, 2026-12-01): harmless on both distros' default stacks today (neither ships faillock preauth or a second factor inside the managed file); editing a tool-managed file risks a silent, worse regression on a future `pam-config`/`authselect` run. T-099 (README limitations) covers this. |
