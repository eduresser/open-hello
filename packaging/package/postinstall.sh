#!/bin/sh
# Runs after install and after upgrade on deb, rpm and Arch; PAM is enabled only the first time so a later `pam disable` survives upgrades.
set -u

STATE_DIR="${OPENHELLO_PKG_STATE_DIR:-/var/lib/openhello}"
SYSTEMD_RUN_DIR="${OPENHELLO_PKG_SYSTEMD_RUN_DIR:-/run/systemd/system}"
PAM_DECIDED="$STATE_DIR/pam-enabled-by-package"
ADMIN_DECIDED="$STATE_DIR/admin-own-password-by-package"
INSTALLER_UID="${SUDO_UID:-${PKEXEC_UID:-}}"
SELINUX_MODULE="${OPENHELLO_PKG_SELINUX_MODULE:-/usr/share/openhello/selinux/openhello.cil}"

SERVICE_ACCOUNT="${OPENHELLO_PKG_SERVICE_ACCOUNT:-openhello}"
GETENT="${OPENHELLO_PKG_GETENT:-getent}"
GROUPADD="${OPENHELLO_PKG_GROUPADD:-groupadd}"
USERADD="${OPENHELLO_PKG_USERADD:-useradd}"
USERMOD="${OPENHELLO_PKG_USERMOD:-usermod}"

warn() { echo "openhello: $*" >&2; }

nologin_shell() {
  for candidate in /usr/sbin/nologin /sbin/nologin /bin/false; do
    [ -x "$candidate" ] && { echo "$candidate"; return; }
  done
  echo /bin/false
}

# The service account is created here, before the state directory is chowned and before
# openhellod.service (which runs as this account) is started.
if ! "$GETENT" group "$SERVICE_ACCOUNT" >/dev/null 2>&1; then
  "$GROUPADD" -r "$SERVICE_ACCOUNT" 2>/dev/null || warn "could not create the $SERVICE_ACCOUNT group; openhellod will not start unprivileged"
fi
if ! "$GETENT" passwd "$SERVICE_ACCOUNT" >/dev/null 2>&1; then
  "$USERADD" --system --no-create-home --shell "$(nologin_shell)" --gid "$SERVICE_ACCOUNT" "$SERVICE_ACCOUNT" 2>/dev/null \
    || warn "could not create the $SERVICE_ACCOUNT system account; openhellod will not start unprivileged"
else
  "$USERMOD" --gid "$SERVICE_ACCOUNT" "$SERVICE_ACCOUNT" 2>/dev/null || true
fi
for extra_group in video tss; do
  if "$GETENT" group "$extra_group" >/dev/null 2>&1; then
    "$USERMOD" --append --groups "$extra_group" "$SERVICE_ACCOUNT" 2>/dev/null || warn "could not add $SERVICE_ACCOUNT to the $extra_group group"
  else
    warn "the $extra_group group does not exist; $SERVICE_ACCOUNT may be unable to reach the camera or the TPM"
  fi
done

mkdir -p -m 0700 "$STATE_DIR"
chown "$SERVICE_ACCOUNT:$SERVICE_ACCOUNT" "$STATE_DIR" 2>/dev/null || warn "could not give $SERVICE_ACCOUNT ownership of $STATE_DIR"

if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled && command -v semodule >/dev/null 2>&1; then
  semodule -i "$SELINUX_MODULE" || warn "could not load the SELinux module; pkexec and other polkit prompts will ask for the password"
fi

openhello-cli pam migrate >/dev/null 2>&1 || warn "could not migrate PAM files left by an earlier installer; run: sudo openhello-cli pam migrate"

if [ ! -e "$PAM_DECIDED" ]; then
  if openhello-cli pam enable; then
    : > "$PAM_DECIDED"
  else
    warn "could not enable face sign-in in the common PAM stack; passwords are untouched. Enable later with: sudo openhello-cli pam enable"
  fi
else
  openhello-cli pam upgrade >/dev/null 2>&1 || warn "could not add the password capture line to the common PAM stack; run: sudo openhello-cli pam upgrade"
fi

# Whoever ran the install through sudo or pkexec already proved they are an administrator.
if [ ! -e "$ADMIN_DECIDED" ] && [ -n "$INSTALLER_UID" ] && [ "$INSTALLER_UID" != 0 ]; then
  if openhello-cli admin own-password "$INSTALLER_UID" >/dev/null; then
    : > "$ADMIN_DECIDED"
  else
    warn "sudo and admin prompts keep asking for the root password; open Open Hello to let them accept your face"
  fi
fi

if [ -d "$SYSTEMD_RUN_DIR" ]; then
  systemctl daemon-reload || true
  systemctl reload dbus 2>/dev/null || true
  systemctl enable openhello-keyd.service openhellod.service openhello-admin.socket || true
  systemctl reset-failed openhello-keyd.service openhellod.service openhello-admin.service 2>/dev/null || true
  systemctl restart openhello-keyd.service || true
  systemctl restart openhello-admin.socket || true
  systemctl try-restart openhello-admin.service 2>/dev/null || true
  systemctl restart openhellod.service || true
fi

command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q /usr/share/applications || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t /usr/share/icons/hicolor || true

if [ -x /usr/local/bin/openhello-cli ]; then
  warn "an older copy from scripts/install.sh is still in /usr/local/bin and hides this package; remove /usr/local/bin/openhello-cli and /usr/local/bin/openhello-gui"
fi

echo "Open Hello installed. Check OPENHELLO_DEVICE (the IR camera node) in /etc/openhello/openhello.env, then open Open Hello to enroll a face."
exit 0
