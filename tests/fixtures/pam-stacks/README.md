# Released password on real distribution PAM stacks (T-079)

Spike for AC-090, ASM-025 and ASM-026. Run with `cargo test -p openhello-cli --test pam_release_stacks` (needs podman).

## Method

- One root container per distribution, built from `<distro>.Containerfile`: the distribution image, its compiler and PAM headers, `sudo`, and the `sddm` package's own PAM files (extracted from the package, not edited). User `hello` with password `Correct-Horse-7` in the real `/etc/shadow`.
- `run.sh` compiles three stubs and runs the real `openhello-cli pam enable` (the host build, mounted at `/opt/openhello-cli`):
  - `pam_openhello_stub.c` installed as `pam_openhello.so`: in authenticate, sets PAM_AUTHTOK from `/run/pamstack/release` when present, returns PAM_IGNORE; logs PAM_AUTHTOK in authenticate and setcred. With the `capture` argument (the second line `pam enable` places, T-083) it only logs, as `OPENHELLO capture`.
  - `pam_keyring_stub.c` installed as `pam_kwallet5.so`, so the unmodified `sddm` file loads it at the distribution's own keyring position; logs PAM_AUTHTOK.
  - `client.c`: `pam_start("sddm", "hello")`, `pam_authenticate`, then `pam_setcred(PAM_ESTABLISH_CRED)` on success; prints every conversation prompt.
- openSUSE only: `pam-config -a --kwallet5` first, which is what the `pam_kwallet` package runs in `%post`.
- Scenarios: `release` (correct password released, conversation answers empty), `wrong-token` (stale password released, conversation answers the correct one), `typed` (nothing released, conversation answers the correct password), `typed-wrong` (nothing released, conversation answers a wrong password).

## Stacks (lines on the sddm auth path after `pam enable`)

| Distro | Login manager file | Common stack after enable | Password module | Keyring position |
|---|---|---|---|---|
| openSUSE Tumbleweed | `/usr/lib/pam.d/sddm`: `auth substack common-auth` | `/etc/pam.d/common-auth` wrapper: `auth sufficient pam_openhello.so` + `auth include common-auth-pc` | `auth required pam_unix.so try_first_pass` | `auth optional pam_kwallet5.so` inside `common-auth-pc`, **before** pam_unix |
| Fedora 44 | `/etc/pam.d/sddm`: `auth substack password-auth` | `/etc/pam.d/system-auth` and `/etc/pam.d/password-auth` wrappers: `auth sufficient pam_openhello.so` + `auth substack /etc/authselect/<name>` | `auth sufficient pam_unix.so nullok` | `-auth optional pam_kwallet5.so` in sddm, after the substack |
| Debian 13 | `/etc/pam.d/sddm`: `@include common-auth` | `/etc/pam.d/common-auth`: `auth sufficient pam_openhello.so` first | `auth [success=1 default=ignore] pam_unix.so nullok` | `-auth optional pam_kwallet5.so` in sddm, after the include |
| Arch | `/etc/pam.d/sddm`: `auth include system-login` -> `auth include system-auth` | `/etc/pam.d/system-auth`: `auth sufficient pam_openhello.so` first (before `pam_faillock.so preauth`) | `auth [success=1 default=bad] pam_unix.so try_first_pass nullok` | `-auth optional pam_kwallet5.so` in sddm, after the include |

Fedora: `sudo` includes `system-auth`, sddm uses `password-auth`. `pam enable` takes the stack `sudo` includes plus every other stack with `auth` lines that two or more services include, unless it includes one already chosen (Arch `system-login`) or sits inside one. On Fedora that adds `password-auth` (`remote` from util-linux and the login manager); `fingerprint-auth` has one includer and is left alone. The image installs util-linux because every real Fedora has it.

## Results

| Distro | Release: granted | Prompts | Keyring saw password | Verdict |
|---|---|---|---|---|
| openSUSE Tumbleweed | yes | 0 | yes | GO |
| Fedora 44 | yes | 0 | yes | GO |
| Debian 13 | yes | 0 | yes | GO |
| Arch | yes | 0 | yes | GO |

ASM-026 holds: every pam_unix variant (`try_first_pass`, `nullok` only on Fedora and Debian) used the PAM_AUTHTOK set by the first-line module without prompting.

## Wrong (stale) token

On every stack where OpenHello sits (openSUSE, Debian, Arch, Fedora) the result is `pam_authenticate = PAM_AUTH_ERR` with **zero prompts**: pam_unix does not ask again after rejecting the existing token, `try_first_pass` included. AC-080 as written (prompt for the password) does not happen on its own. On openSUSE the keyring stub runs before pam_unix, so it also received the stale token.

## setcred (ASM-025)

- After a typed-password success, `pam_sm_setcred` of the first-line module **is** called (openSUSE, Debian, Arch, Fedora), even though its authenticate returned PAM_IGNORE.
- PAM_AUTHTOK is **unset** in every setcred call, for OpenHello and the keyring stub, after both typed and released passwords. Inferred cause: libpam clears PAM_AUTHTOK at the end of `pam_authenticate` (`_pam_sanitize`).
- In the typed scenario OpenHello's own authenticate saw PAM_AUTHTOK unset (it runs before the prompt). Only modules after pam_unix saw the typed password (Debian, Arch, Fedora keyring stub); on openSUSE the keyring stub before pam_unix saw it unset.

ASM-025 is false: the typed password cannot be read in setcred.

## Capture line after the password check (T-083, ASM-029)

`pam enable` also places `auth optional pam_openhello.so capture` after the last `auth` line of the common stack (appending keeps every `[success=N]` jump valid). Run by `capture_line_placed_by_enable_sees_only_the_typed_password_that_pam_unix_verified`.

| Distro | Capture line position | `typed`: capture saw | `typed-wrong` |
|---|---|---|---|
| openSUSE Tumbleweed | wrapper `common-auth`: after `auth include common-auth-pc` (so after `auth required pam_unix.so try_first_pass`) | `Correct-Horse-7`, setcred called | runs (pam_unix is `required`, the stack continues) and sees the wrong password; AUTH 7, no setcred |
| Debian 13 | `common-auth`: after `auth required pam_permit.so` | `Correct-Horse-7`, setcred called | does not run (`pam_deny.so` is `requisite`); AUTH 7 |
| Arch | `system-auth`: after `auth required pam_faillock.so authsucc`, before the account lines | `Correct-Horse-7`, setcred called | does not run (`pam_faillock.so authfail` is `default=die`); AUTH 7 |
| Fedora 44 | wrapper `password-auth`: after `auth substack /etc/authselect/password-auth` | `Correct-Horse-7`, setcred called | runs (the substack failure does not end the wrapper) and sees the wrong password; AUTH 7, no setcred |

ASM-029 holds on openSUSE, Debian and Arch: the capture line runs after pam_unix verified the typed password and still sees it in PAM_AUTHTOK. In setcred PAM_AUTHTOK is unset again, so the module stashes the password during authenticate. A failed sign-in can still reach the capture line (openSUSE), so the module seals only in setcred, which applications call only after a successful pam_authenticate. In the `release` scenario the capture line sees the released password; the real module skips it because OpenHello marked the release.

## Face line placement after faillock, jumping only over the password module (T-092, AC-105, AC-106, ASM-033)

Before T-092 the face line was a bare `auth sufficient pam_openhello.so`, inserted before every other `auth` line of the common stack (directly or, for a Fedora/authselect-style wrapper, before the `auth substack <target>` line). On a real match (`pam_sm_authenticate` returning `PAM_SUCCESS`) that ended the whole auth phase right there: before `pam_faillock.so preauth` could refuse a locked account (AC-105), and before any `auth required` second factor placed after the password module (AC-106). The stub module used by this container harness always returns `PAM_IGNORE`, so neither bug nor fix changes anything these container tests observe (`released`/`stale-token`/`typed`/`capture` scenarios all still pass unchanged); the structural proof lives in `crates/openhello-cli/tests/pam_enable.rs`.

`pam enable`/`pam upgrade` now scan the common stack's own `auth`-phase lines for the first one whose module is `pam_unix.so`, `pam_unix2.so` or `pam_sss.so` (the password module OpenHello stands in for) and insert the face line **immediately before it** — after any lockout pre-check (`pam_faillock.so preauth`) or other module (e.g. Arch's `pam_systemd_home.so`) that already ran ahead of it. The face line's control is no longer bare `sufficient`; it is `auth [success=N default=ignore] pam_openhello.so`, where **N = 1 (the password module itself) + whatever that module's own control already skips on success** (0 for `required`/`requisite`, its own declared `success=N`, or the rest of the auth phase for `sufficient`/`success=done`). A face success therefore lands exactly where a real password success would have landed — jumping over the password module only, never over faillock's bookkeeping or a second factor placed afterward. A stack with no recognized password module falls back to the old bare `sufficient` line at the top (unchanged, conservative default). `pam upgrade` recomputes this placement for an already-installed line and rewrites it in place if it differs (position or form), so an older install is migrated, not just left with a fresh capture line.

Verified on the real packaged stacks from this harness (`pam enable` run inside each container, no services named):

| Distro | Path | Computed N | Placement |
|---|---|---|---|
| Debian 13 | `common-auth`: `auth [success=1 default=ignore] pam_unix.so nullok` then `requisite pam_deny.so` / `required pam_permit.so` | 2 | face line first (no pre-check in this stack), jumps over `pam_unix.so` and `pam_deny.so`, landing on `pam_permit.so` — exactly what a real `pam_unix` success does |
| Arch | `system-auth`: `required pam_faillock.so preauth`, `-auth [success=2 default=ignore] pam_systemd_home.so`, `[success=1 default=bad] pam_unix.so`, `[default=die] pam_faillock.so authfail`, ... | 2 | face line after `preauth` **and** `pam_systemd_home.so`, before `pam_unix.so`; jumps over `pam_unix.so` and `authfail`, landing on `pam_permit.so` — AC-105 holds (faillock preauth always runs first) |

openSUSE (pam-config `common-auth-pc`) and Fedora (authselect `system-auth`/`password-auth`) are reached only through a generated wrapper (`enable` refuses to edit a file owned by `pam-config`/`authselect`, since a later run of that tool would silently wipe a direct edit). PAM's `substack`/`include` isolate jump scope, so a `[success=N]` in the wrapper can only skip the whole substack call, never a specific line inside it — there is no way, short of editing the managed file directly, to let the face line jump over just the password module while still requiring a second factor placed inside that same managed file. The wrapper therefore keeps the bare `sufficient` line, unchanged by T-092: not worsened (same behavior as before), but AC-106 is not satisfied for a second factor placed inside a pam-config/authselect-managed file. In practice neither distro's default managed stack carries `pam_faillock preauth` or a second factor, so this gap is currently latent; it is tracked as an open follow-up rather than fixed here.
