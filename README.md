# open-hello

Face login for Linux, modeled on Windows Hello: your face unlocks a key held in the TPM instead of standing in for a password. Works with `sudo`, the lock screen, and any PAM-authenticated service — falls back to the password when the face isn't recognized.

## Requirements

- An infrared (IR) camera exposed as a V4L2 node, the "Windows Hello certified" kind.
- TPM 2.0.
- Linux (x86_64) with systemd, D-Bus and PAM. No dependency on a specific distribution or desktop environment.

The packages declare their own dependencies (`tpm2-tools`, `tpm2-pkcs11`, `polkit` and others), and the package manager installs them.

## Installation

Download the package for your distribution from the [latest release](https://github.com/eduresser/open-hello/releases/latest) and install it with the package manager:

| Distribution | Package | Command |
|---|---|---|
| Debian, Ubuntu | `openhello_<version>-1_amd64.deb` | `sudo apt install ./openhello_*.deb` |
| Fedora, RHEL and derivatives | `openhello-<version>-1.x86_64.rpm` | `sudo dnf install ./openhello-*.rpm` |
| openSUSE | `openhello-<version>-1.x86_64.rpm` | `sudo zypper install --allow-unsigned-rpm ./openhello-*.rpm` |
| Arch Linux | `openhello-<version>-1-x86_64.pkg.tar.zst` | `sudo pacman -U ./openhello-*.pkg.tar.zst` |

The packages are not signed. To check the download, compare it with the `SHA256SUMS` file of the release: `sha256sum -c --ignore-missing SHA256SUMS`.

Installing the package:

- installs the services, the models and ONNX Runtime, and starts the daemons;
- enables the PAM module in the common authentication stack on the first install, and keeps your choice on upgrades;
- lets the administrator who ran the install use their own face or password for `sudo` and `pkexec` where the distribution asks for the root password;
- loads the SELinux module when SELinux is enabled.

After installing, set `OPENHELLO_DEVICE` in `/etc/openhello/openhello.env` to your IR camera node (the default is `/dev/video2`), restart the services with `sudo systemctl restart openhellod openhello-keyd`, and open **Open Hello** to enroll your face.

To remove, use the package manager (`sudo apt remove openhello`, `sudo dnf remove openhello`, `sudo zypper remove openhello` or `sudo pacman -R openhello`). Removal disables the PAM module and the services. Run `openhello-cli purge` before removing if you also want to erase your face data and the key.

### From source

Use the script on a distribution without a package, or to run a build from the repository. It needs `tpm2-tools`, `tpm2-pkcs11` (PKCS#11 module and `tpm2_ptool`), `polkit` and a C compiler; it checks each item and lists what is missing, but does not install packages.

```bash
sudo scripts/install.sh
```

The script builds the project, downloads the models and ONNX Runtime with checksum verification, installs the services and enables the PAM module in the common authentication stack. Do not mix it with the package: the package warns when a copy from the script is still in `/usr/local/bin`.

The face recognition window is optional: with the fontconfig and FreeType development files installed, the script also builds it and installs the `openhello-gui` command and a menu entry; otherwise it skips the window and names the packages to install for your distribution, with everything else unaffected.

Options:

| Option | Effect |
|---|---|
| `--dry-run` | Shows what would be done without changing the system |
| `--skip-checks` | Skips the requirements check |
| `--no-pam` | Installs without enabling PAM |
| `--no-gui` | Skips the face recognition window |

## Usage

### Face recognition window

Open **Open Hello** from the application menu, or run `openhello-gui`.

<p align="center">
  <img src="docs/screenshots/welcome.png" width="32%" alt="Welcome screen with the Get started button">
  <img src="docs/screenshots/capture.png" width="32%" alt="Capture screen with the camera preview, the face oval and the progress bar">
  <img src="docs/screenshots/saving.png" width="32%" alt="Saving screen shown after the last sample">
</p>
<p align="center">
  <img src="docs/screenshots/done.png" width="32%" alt="All set screen with the admin prompts switch">
  <img src="docs/screenshots/home.png" width="32%" alt="Main screen with a successful test and the admin prompts switch turned on">
</p>

1. **Get started** asks for your password once, through polkit.
2. Look at the camera — the oval turns green per accepted sample, with a progress bar.
3. **Saving your face…** stores the face and creates the login key in the TPM (a few seconds).
4. **Test** checks recognition: green text when it works, red with the reason when it doesn't.

The main screen, shown whenever a face is set up, offers **Test**, **Set up again** and **Delete face data**.

**Use my face for admin prompts.** On distributions where `sudo`/`pkexec` ask for the root password (openSUSE, for example), a switch on the setup-done and main screens lets your face — or your own password — answer instead: on, OpenHello adds a user-scoped sudoers drop-in and polkit rule; off, it removes them. Each toggle requires administrator authentication, and deleting your face data also turns it off. Hidden where `sudo` already accepts your own password.

Demo mode runs the window without hardware: `openhello-gui --demo` (`--demo-enrolled`, `--demo-sudo` for other states). `--trace-input` logs UI events to stderr for debugging lost clicks.

### Command line

```bash
openhello-cli enroll        # enroll your face
openhello-cli verify        # test recognition
openhello-cli identify      # identify who is in front of the camera
openhello-cli purge         # erase biometric data and the key

sudo openhello-cli pam status    # show where the module is enabled
sudo openhello-cli pam enable    # enable in the common authentication stack
sudo openhello-cli pam disable   # undo

sudo openhello-cli admin status UID         # whose password sudo and pkexec ask for
sudo openhello-cli admin own-password UID   # same as turning the window switch on
sudo openhello-cli admin restore UID        # same as turning it off
```

Enroll from an active graphical session: polkit requires a local session to authorize the operation.

Each authentication request allows 3 recognition attempts within 10 seconds, then falls back to the password; there is no persistent lockout.

## Known limitations

- Protection against a printed photo is weak. The risk was accepted for this version.
- Without the hardware isolation of Windows ("Enhanced Sign-in Security"), the anti-spoofing is weaker than Windows Hello's.
- Fingerprint stays with the system's native `fprintd`; open-hello handles face only.
- Graphical login through a display-manager greeter is not yet in scope.
- A program already running as the signed-in user can trigger `sudo` while that user is in front of the camera, and the face would authorize it — the same limitation Windows Hello has; OpenHello does not ask for an extra gesture to confirm intent. The face is refused for another user's account, a remote session (SSH), and any PAM service not on the explicit allow list.
- On openSUSE (pam-config) and Fedora (authselect), the face line lives outside the password module's own managed stack file, so it cannot be scoped to skip only the password module there. If an administrator later adds `pam_faillock` preauth or a second authentication factor inside that managed file, a face success would skip it too (pre-existing behavior, not introduced by this feature).

## Repository layout

| Path | Contents |
|---|---|
| `crates/openhellod` | Biometrics daemon |
| `crates/openhello-keyd` | Key and token daemon |
| `crates/openhello-pam` | PAM module |
| `crates/openhello-pkcs11` | Intermediate PKCS#11 module |
| `crates/openhello-cli` | Command line |
| `crates/openhello-gui` | Face recognition window (Slint) |
| `crates/openhello-gui-core` | Window logic: setup flow, texts, daemon client |
| `crates/sensor-adapter-ir` | V4L2 capture and IR emitter |
| `crates/engine-adapter-face` | Detection, embedding and calibration |
| `crates/storage-adapter-templates` | Encrypted template storage |
| `packaging/` | systemd services, D-Bus policies and PAM snippets |
| `.spec/` | Specifications and requirement traceability |

## Development

```bash
cargo build --workspace
cargo test --workspace
```

Some tests use a simulated TPM (`swtpm`) and need the `libtss2-tcti-swtpm` library. If it is not installed on the system, point `OPENHELLO_SWTPM_TCTI_LIB` to the `libtss2-tcti-swtpm.so.0` file.

Packages (deb, rpm and Arch) are built from one `nfpm` definition with `scripts/package.sh <version>`; publishing a GitHub release runs the same build and installs each package on minimal images of the supported distributions.

## License

Apache-2.0.
