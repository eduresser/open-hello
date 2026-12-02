# Spec: TPM secret hardening

> feature: tpm-secret-hardening
> status: draft

## Context

The security audit of 2026-12-01 found that any enrolled user can drive the TPM's global dictionary-attack counter into lockout (wrong PINs or recovery codes in a loop on a 0666 socket, objects with random auth values not marked `noda`), which stops face login for everyone and, on dual boot, Windows PIN and BitLocker; the PIN can be replaced without the current one; the template key and the login-secret key have no auth value and their identity in the TPM is not checked; token secrets appear on command lines during provisioning; keyd seals any password a root peer sends; and ticket expiry follows the wall clock.

Owner decision (2026-12-01): protect TPM objects with a random auth value plus a check of the object's name, without binding to Secure Boot state (no re-enrollment after firmware updates), unless Windows Hello is found to do better.

## Stories

### US-041 — One user cannot lock the TPM for everyone

As the owner, I want wrong guesses by any user to be stopped before they reach the TPM's lockout, so that face login and other TPM users (including Windows on dual boot) keep working.

#### AC-140 — Guessing a recovery code or using the token never raises the TPM lockout counter

- **Given** objects whose auth value is a random secret (recovery blob, tpm2-pkcs11 seal object and signing key)
- **When** wrong values are tried against them
- **Then** the TPM lockout counter does not change (the objects are marked `noda`) and only OpenHello's own limit applies

#### AC-141 — Wrong PINs are slowed down per user, across restarts

- **Given** a user who has typed 5 wrong PINs
- **When** they (or a program running as them) try again, even after keyd restarts or over new connections
- **Then** keyd refuses further attempts with "too many attempts, wait N seconds" with growing delays, before any PIN reaches the TPM

#### AC-142 — PIN attempts stop before the TPM locks out

- **Given** the TPM lockout counter is within 3 of its maximum
- **When** a PIN attempt arrives
- **Then** keyd refuses it without sending it to the TPM and logs "lockout headroom"

#### AC-143 — One user cannot block recovery or sign-in for others by holding connections

- **Given** a user who opens many slow connections to the unlock or token sockets
- **When** other users or root sign-in services connect
- **Then** each connection has an absolute deadline, the per-uid connection limit refuses the flood, and root PAM flows are counted by the uid they serve, so others still get through

### US-042 — Changing my PIN needs my current PIN

As the owner, I want a PIN change to require the current PIN, so that a program running as me cannot replace it silently.

#### AC-144 — SetPin requires the current PIN when one exists

- **Given** a user with a PIN
- **When** `SetPin` is called without the correct current PIN
- **Then** the PIN is unchanged, the call returns "current PIN is wrong", and the attempt counts toward the PIN limit (AC-141)

### US-043 — OpenHello's TPM objects are usable only by OpenHello

As the owner, I want the keys protecting my face data and my sealed password to need a secret only OpenHello holds, and to be checked before use, so that other TPM users cannot read, plant or delete them.

#### AC-145 — The template key and login-secret key need OpenHello's auth value

- **Given** the template key and the login-secret key created by this version
- **When** any program unseals them with no auth value or a wrong one
- **Then** the TPM refuses, while OpenHello, which keeps a random auth value in a file readable only by its daemon, unseals them

#### AC-146 — A foreign object at OpenHello's handle is refused and never evicted

- **Given** a TPM object at a user's handle whose name differs from the one OpenHello recorded at creation
- **When** OpenHello is about to unseal it, seal under it, or purge it
- **Then** it refuses, does not evict it, and logs "unexpected TPM object"

#### AC-147 — Keys created before this version are migrated

- **Given** a user enrolled with an older version (keys without auth value or recorded name)
- **When** the user next signs in with the face or keyd starts
- **Then** the keys are re-created with an auth value and name and the old ones evicted, without asking the user to enroll again

#### AC-148 — Secrets never appear on command lines or leak to child processes

- **Given** a token being provisioned and a PIN being passed to the TPM
- **When** another local user lists running processes (`/proc/*/cmdline`) at that moment, or keyd starts a child process
- **Then** no seal auth, object auth or PIN is visible, and the PIN memfd is not inherited (close-on-exec)

### US-044 — Only my real password is sealed

As the owner, I want keyd to seal only a password that matches my account, so that a wrong or old password never replaces the right one.

#### AC-149 — A password that does not match the account is not sealed

- **Given** a seal request whose password does not match the user's /etc/shadow entry
- **When** keyd handles it
- **Then** it refuses, and the stored secret is unchanged

#### AC-150 — Typed passwords are kept in memory only for users enrolling

- **Given** a root sign-in where a user with no enrollment in progress types a password
- **When** keyd receives the capture
- **Then** it does not keep it in memory; only users with an enrollment in progress have it held (15 min)

### US-045 — Clock changes cannot revive an old ticket

As the owner, I want tickets to expire by elapsed time, so that a clock change cannot make a used ticket valid again.

#### AC-151 — Ticket expiry ignores wall-clock jumps

- **Given** a ticket that was issued and used
- **When** the wall clock jumps forward by more than 5 s and then back
- **Then** replaying the ticket is still refused (expiry uses the boot-time clock)

## Out of scope

- Binding keys to Secure Boot state (PCR 7) — owner decision, unless T-110 shows Windows Hello does it.
- Clearing or changing the TPM lockout parameters (owned by Windows on dual boot).

## Assumptions

| ID | Assumption | Status | Resolution |
|---|---|---|---|
| ASM-040 | tpm2-pkcs11 accepts `noda` on its seal object and signing key without breaking token login | open | — |
| ASM-041 | 5 wrong PINs, then delays doubling from 30 s, is acceptable to the owner | open | — |
| ASM-042 | The tpm2-pkcs11 C API (C_InitToken/C_InitPIN/C_GenerateKeyPair) can replace tpm2_ptool for provisioning | open | — |
| ASM-043 | Migrating existing keys silently at next sign-in or keyd start is safe (the old ones keep working until the new ones are written) | open | — |
| ASM-044 | crypt_r against /etc/shadow is available to keyd (root) on all supported distributions, including yescrypt hashes | open | — |
| ASM-045 | Windows Hello protects its keys with a PIN-derived auth value and TPM anti-hammering, not with PCR binding (to be checked in T-110) | open | — |

## Open questions

| ID | Question | Status | Answer |
|---|---|---|---|
| Q-011 | Auth value only, or also Secure Boot (PCR 7) binding? | answered | Random auth value plus name check, unless Windows Hello does better (owner, 2026-12-01) |
