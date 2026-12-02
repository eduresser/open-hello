use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

use openhello_cli::pam_enable::run;

const DEBIAN_SUDO: &str = "#%PAM-1.0\n\nsession    required   pam_env.so readenv=1 user_readenv=0\nsession    required   pam_limits.so\n\n@include common-auth\n@include common-account\n@include common-session-noninteractive\n";
const SUSE_SUDO: &str = "#%PAM-1.0\nauth      include       system-auth\naccount   include       system-auth\nsession   include       system-auth\n";
const FEDORA_SUDO: &str = "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\npassword   include      system-auth\nsession    include      system-auth\n";
const OUR_LINE: &str = "auth sufficient pam_openhello.so";
const OLD_STACK: &str =
    "#%PAM-1.0\nauth    sufficient  pam_openhello.so\nauth    required    pam_pkcs11.so\n";

struct Tree {
    dir: tempfile::TempDir,
}

impl Tree {
    fn new() -> Tree {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("etc/pam.d")).unwrap();
        fs::create_dir_all(dir.path().join("usr/lib/pam.d")).unwrap();
        Tree { dir }
    }
    fn etc(&self, name: &str) -> PathBuf {
        self.dir.path().join("etc/pam.d").join(name)
    }
    fn vendor(&self, name: &str) -> PathBuf {
        self.dir.path().join("usr/lib/pam.d").join(name)
    }
    fn put(&self, name: &str, content: &str) {
        fs::write(self.etc(name), content).unwrap();
    }
    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.etc(name)).unwrap()
    }
    fn pam(&self, args: &[&str]) -> (Result<(), String>, String) {
        let mut all: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        all.push("--root".into());
        all.push(self.dir.path().to_str().unwrap().into());
        let mut out = Vec::new();
        let result = run(&all, &mut out).map_err(|f| f.message);
        (result, String::from_utf8(out).unwrap())
    }
}

fn with_line(content: &str, before: &str) -> String {
    content.replacen(before, &format!("{OUR_LINE}\n{before}"), 1)
}

fn names(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    found.sort();
    found
}

// @covers:AC-027-pam-enable
#[test]
fn enable_on_debian_sudo_goes_before_include_common_auth() {
    let tree = Tree::new();
    tree.put("sudo", DEBIAN_SUDO);
    let (result, _) = tree.pam(&["enable", "sudo"]);
    result.unwrap();
    let after = tree.read("sudo");
    assert_eq!(after, with_line(DEBIAN_SUDO, "@include common-auth"));
    let ours = after.find(OUR_LINE).unwrap();
    assert!(ours < after.find("@include common-auth").unwrap());
    assert!(ours > after.find("session    required   pam_limits.so").unwrap());
}

// @covers:AC-027-pam-enable
#[test]
fn enable_on_auth_include_stacks_goes_before_first_auth() {
    for original in [SUSE_SUDO, FEDORA_SUDO] {
        let tree = Tree::new();
        tree.put("sudo", original);
        tree.pam(&["enable", "sudo"]).0.unwrap();
        assert_eq!(tree.read("sudo"), with_line(original, "auth "));
    }
}

// @covers:AC-027-pam-enable
#[test]
fn enable_appends_module_arguments() {
    let tree = Tree::new();
    tree.put("sudo", SUSE_SUDO);
    tree.pam(&[
        "enable",
        "sudo",
        "--arg",
        "authdir=/etc/openhello/auth",
        "--arg",
        "trusted_uid=0",
    ])
    .0
    .unwrap();
    assert!(tree.read("sudo").starts_with("#%PAM-1.0\nauth sufficient pam_openhello.so authdir=/etc/openhello/auth trusted_uid=0\nauth      include"));
}

// @covers:AC-027-pam-enable
#[test]
fn enable_accepts_a_bare_flag_such_as_debug() {
    let tree = Tree::new();
    tree.put("sudo", SUSE_SUDO);
    tree.pam(&["enable", "sudo", "--arg", "debug"]).0.unwrap();
    assert!(tree
        .read("sudo")
        .starts_with("#%PAM-1.0\nauth sufficient pam_openhello.so debug\n"));
    for rejected in ["bad arg", "=x", "a;b", ""] {
        let other = Tree::new();
        other.put("sudo", SUSE_SUDO);
        assert!(
            other.pam(&["enable", "sudo", "--arg", rejected]).0.is_err(),
            "{rejected:?}"
        );
        assert_eq!(other.read("sudo"), SUSE_SUDO, "{rejected:?}");
    }
}

// @covers:AC-027-pam-enable
#[test]
fn enable_copies_the_vendor_file_first() {
    let tree = Tree::new();
    fs::write(tree.vendor("sudo"), DEBIAN_SUDO).unwrap();
    fs::set_permissions(tree.vendor("sudo"), fs::Permissions::from_mode(0o640)).unwrap();
    tree.pam(&["enable", "sudo"]).0.unwrap();
    assert_eq!(
        tree.read("sudo"),
        with_line(DEBIAN_SUDO, "@include common-auth")
    );
    assert_eq!(
        fs::metadata(tree.etc("sudo")).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(
        fs::read_to_string(tree.vendor("sudo")).unwrap(),
        DEBIAN_SUDO
    );
}

// @covers:AC-027-pam-enable
#[test]
fn enable_fails_clearly_when_the_service_exists_nowhere() {
    let tree = Tree::new();
    let (result, _) = tree.pam(&["enable", "no-such-service"]);
    assert!(result
        .unwrap_err()
        .contains("no PAM service file for `no-such-service`"));
}

// @covers:AC-027-pam-enable
#[test]
fn backup_is_written_once_with_the_original_content() {
    let tree = Tree::new();
    tree.put("sudo", DEBIAN_SUDO);
    tree.pam(&["enable", "sudo"]).0.unwrap();
    tree.pam(&["disable", "sudo"]).0.unwrap();
    tree.put("sudo", SUSE_SUDO);
    tree.pam(&["enable", "sudo"]).0.unwrap();
    assert_eq!(tree.read("sudo.openhello.bak"), DEBIAN_SUDO);
}

// @covers:AC-027-pam-enable
#[test]
fn enable_is_idempotent() {
    let tree = Tree::new();
    tree.put("sudo", DEBIAN_SUDO);
    tree.pam(&["enable", "sudo"]).0.unwrap();
    let once = tree.read("sudo");
    let (result, out) = tree.pam(&["enable", "sudo"]);
    result.unwrap();
    assert_eq!(tree.read("sudo"), once);
    assert_eq!(once.matches(OUR_LINE).count(), 1);
    assert!(out.contains("already enabled"));
}

// @covers:AC-027-pam-enable
#[test]
fn symlinked_service_is_refused_and_left_untouched() {
    let tree = Tree::new();
    let managed = tree.dir.path().join("managed-sudo");
    fs::write(&managed, DEBIAN_SUDO).unwrap();
    symlink(&managed, tree.etc("sudo")).unwrap();
    for action in ["enable", "disable"] {
        let (result, _) = tree.pam(&[action, "sudo"]);
        assert!(result.unwrap_err().contains("is a symlink"));
    }
    assert_eq!(fs::read_to_string(&managed).unwrap(), DEBIAN_SUDO);
    assert!(fs::symlink_metadata(tree.etc("sudo"))
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(!tree.etc("sudo.openhello.bak").exists());
}

// @covers:AC-027-pam-enable
#[test]
fn shared_stacks_are_refused() {
    let tree = Tree::new();
    for stack in [
        "common-auth",
        "system-auth",
        "password-auth",
        "common-account",
        "common-session",
        "common-password",
        "system-login",
        "postlogin",
    ] {
        tree.put(stack, SUSE_SUDO);
        let (result, _) = tree.pam(&["enable", stack]);
        assert!(result.unwrap_err().contains("shared stack"), "{stack}");
        assert_eq!(tree.read(stack), SUSE_SUDO);
    }
}

// @covers:AC-027-pam-enable
#[test]
fn invalid_service_names_are_refused() {
    let tree = Tree::new();
    tree.put("sudo", SUSE_SUDO);
    for bad in ["../sudo", "a/b", "Sudo", "sudo x", ".hidden", "sudo;rm"] {
        let (result, _) = tree.pam(&["enable", bad]);
        assert!(
            result.unwrap_err().contains("not a valid service name"),
            "{bad}"
        );
    }
    assert_eq!(names(&tree.dir.path().join("etc/pam.d")), ["sudo"]);
}

// @covers:AC-027-pam-enable
#[test]
fn disable_removes_only_our_line_and_keeps_the_rest_byte_for_byte() {
    for original in [DEBIAN_SUDO, SUSE_SUDO, FEDORA_SUDO] {
        let tree = Tree::new();
        tree.put("sudo", original);
        tree.pam(&["enable", "sudo"]).0.unwrap();
        tree.pam(&["disable", "sudo"]).0.unwrap();
        assert_eq!(tree.read("sudo"), original);
        let (result, out) = tree.pam(&["disable", "sudo"]);
        result.unwrap();
        assert!(out.contains("not enabled"));
        assert_eq!(tree.read("sudo"), original);
    }
}

// @covers:AC-027-pam-enable
#[test]
fn disable_keeps_a_file_without_trailing_newline_and_unrelated_lines() {
    let tree = Tree::new();
    let original = "auth required pam_unix.so\n# auth sufficient pam_openhello.so note\nauth optional pam_openhello_other.so\naccount required pam_permit.so";
    tree.put("login", original);
    tree.pam(&["enable", "login"]).0.unwrap();
    tree.pam(&["disable", "login"]).0.unwrap();
    assert_eq!(tree.read("login"), original);
}

// @covers:AC-027-pam-enable
#[test]
fn file_mode_survives_the_rewrite() {
    let tree = Tree::new();
    tree.put("sudo", DEBIAN_SUDO);
    fs::set_permissions(tree.etc("sudo"), fs::Permissions::from_mode(0o640)).unwrap();
    tree.pam(&["enable", "sudo"]).0.unwrap();
    assert_eq!(
        fs::metadata(tree.etc("sudo")).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(
        fs::metadata(tree.etc("sudo.openhello.bak"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert!(names(&tree.dir.path().join("etc/pam.d"))
        .iter()
        .all(|n| !n.ends_with(".tmp")));
}

// @covers:AC-027-pam-enable
#[test]
fn status_lists_every_service() {
    let tree = Tree::new();
    tree.put("sudo", DEBIAN_SUDO);
    tree.put("login", SUSE_SUDO);
    tree.put("polkit-1", FEDORA_SUDO);
    symlink(tree.etc("polkit-1"), tree.etc("other")).unwrap();
    tree.pam(&["enable", "sudo"]).0.unwrap();
    let (result, out) = tree.pam(&["status"]);
    result.unwrap();
    assert!(out.contains("sudo: enabled (per-service line)\n"));
    assert!(out.contains("login: disabled\n"));
    assert!(out.contains("polkit-1: disabled\n"));
    assert!(out.contains("other: symlink"));
}

// @covers:AC-027-pam-enable
#[test]
fn enable_migrates_the_earlier_installer_and_says_what_it_removed() {
    let tree = Tree::new();
    let old_sudo = DEBIAN_SUDO.replacen(
        "@include common-auth",
        "auth include sudo-openhello\n@include common-auth",
        1,
    );
    tree.put("sudo", &old_sudo);
    tree.put("sudo.openhello.bak", DEBIAN_SUDO);
    tree.put("sudo-openhello", OLD_STACK);
    tree.put("openhello-lockscreen", OLD_STACK);
    tree.put(
        "polkit-1",
        "auth include openhello-lockscreen\nauth required pam_unix.so\n",
    );
    let (result, out) = tree.pam(&["enable", "sudo"]);
    result.unwrap();
    assert_eq!(
        tree.read("sudo"),
        with_line(DEBIAN_SUDO, "@include common-auth")
    );
    assert_eq!(tree.read("polkit-1"), "auth required pam_unix.so\n");
    assert_eq!(
        names(&tree.dir.path().join("etc/pam.d")),
        [
            "polkit-1",
            "polkit-1.openhello.bak",
            "sudo",
            "sudo.openhello.bak"
        ]
    );
    assert_eq!(tree.read("sudo.openhello.bak"), DEBIAN_SUDO);
    assert_eq!(
        tree.read("polkit-1.openhello.bak"),
        "auth include openhello-lockscreen\nauth required pam_unix.so\n"
    );
    for removed in ["sudo-openhello", "openhello-lockscreen"] {
        assert!(out.contains(removed), "{removed}: {out}");
    }
}

// @covers:AC-027-pam-enable
#[test]
fn migrate_alone_keeps_third_party_files_with_our_old_names() {
    let tree = Tree::new();
    let foreign = "#%PAM-1.0\nauth required pam_faillock.so\n";
    tree.put("openhello-lockscreen", foreign);
    tree.put("sudo-openhello", OLD_STACK);
    let (result, out) = tree.pam(&["migrate"]);
    result.unwrap();
    assert_eq!(tree.read("openhello-lockscreen"), foreign);
    assert!(!tree.etc("sudo-openhello").exists());
    assert!(out.contains("kept"));
    let (_, again) = tree.pam(&["migrate"]);
    assert!(!again.contains("removed"));
}

// @covers:AC-027-pam-enable
#[test]
fn unwritable_directory_fails_without_corrupting_the_service() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let tree = Tree::new();
    tree.put("sudo", DEBIAN_SUDO);
    let dir = tree.dir.path().join("etc/pam.d");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();
    let (result, _) = tree.pam(&["enable", "sudo"]);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(result.unwrap_err().contains("cannot write"));
    assert_eq!(tree.read("sudo"), DEBIAN_SUDO);
    assert_eq!(names(&dir), ["sudo"]);
}

// @covers:AC-027-pam-enable
#[test]
fn partial_failure_still_enables_the_other_services_and_exits_nonzero() {
    let tree = Tree::new();
    tree.put("sudo", SUSE_SUDO);
    let (result, out) = tree.pam(&["enable", "common-auth", "sudo"]);
    assert!(result.unwrap_err().contains("common-auth"));
    assert!(out.contains("sudo: enabled"));
    assert!(tree.read("sudo").contains(OUR_LINE));
}

// @covers:AC-027-pam-enable
#[test]
fn binary_exits_nonzero_for_a_symlink_and_zero_for_success() {
    let tree = Tree::new();
    tree.put("sudo", SUSE_SUDO);
    let root = tree.dir.path().to_str().unwrap();
    let bin = env!("CARGO_BIN_EXE_openhello-cli");
    let ok = Command::new(bin)
        .args(["pam", "enable", "sudo", "--root", root])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    symlink(tree.etc("sudo"), tree.etc("linked")).unwrap();
    let refused = Command::new(bin)
        .args(["pam", "enable", "linked", "--root", root])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("symlink"));
}

// @covers:AC-027-pam-enable
#[test]
fn usage_errors_exit_with_code_two() {
    let tree = Tree::new();
    let root = tree.dir.path().to_str().unwrap();
    let bin = env!("CARGO_BIN_EXE_openhello-cli");
    let output = Command::new(bin)
        .args(["pam", "bogus", "--root", root])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
}

const DEBIAN_COMMON_AUTH: &str = "#\n# /etc/pam.d/common-auth - authentication settings common to all services\n#\n\n# here are the per-package modules (the \"Primary\" block)\nauth\t[success=2 default=ignore]\tpam_unix.so nullok\nauth\t[success=1 default=ignore]\tpam_sss.so use_first_pass\n# here's the fallback if no module succeeds\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n";
const SYSTEM_AUTH: &str = "auth      required  pam_faillock.so preauth\nauth      [success=1 default=bad] pam_unix.so try_first_pass nullok\nauth      required  pam_deny.so\n";
const COMMON_LINE: &str = "auth sufficient pam_openhello.so";
const CAPTURE_LINE: &str = "auth optional pam_openhello.so capture";
const RETIRED_COMMON_LINE: &str =
    "auth sufficient pam_openhello.so allowlist=/etc/openhello/pam-services";
const RETIRED_SERVICES_FILE: &str = "# Services where pam_openhello may use the camera; read through allowlist=/etc/openhello/pam-services.\nsudo\npolkit-1\n";

fn retired_services(tree: &Tree) -> PathBuf {
    tree.dir.path().join("etc/openhello/pam-services")
}

fn written_files(tree: &Tree) -> Vec<String> {
    let mut found = names(&tree.dir.path().join("etc/pam.d"));
    found.retain(|n| !n.ends_with(".openhello.bak"));
    found
}

fn debian() -> Tree {
    let tree = Tree::new();
    tree.put("sudo", DEBIAN_SUDO);
    tree.put("common-auth", DEBIAN_COMMON_AUTH);
    tree
}

// @covers:AC-027-pam-common-stack
#[test]
fn enable_without_services_inserts_before_pam_unix_in_the_debian_common_auth() {
    let tree = debian();
    tree.pam(&["enable"]).0.unwrap();
    let after = tree.read("common-auth");
    let our_debian_line = "auth [success=3 default=ignore] pam_openhello.so";
    let ours = after.find(our_debian_line).unwrap();
    assert!(
        ours < after
            .find("auth\t[success=2 default=ignore]\tpam_unix.so nullok")
            .unwrap()
    );
    assert!(ours > after.find("# here are the per-package modules").unwrap());
    assert!(after.ends_with(&format!("pam_permit.so\n{CAPTURE_LINE}\n")), "{after}");
    assert_eq!(
        after
            .replacen(&format!("{our_debian_line}\n"), "", 1)
            .replacen(&format!("{CAPTURE_LINE}\n"), "", 1),
        DEBIAN_COMMON_AUTH
    );
    assert_eq!(tree.read("sudo"), DEBIAN_SUDO);
}

// @covers:AC-027-pam-common-stack
#[test]
fn enable_without_services_handles_the_auth_include_layouts() {
    for (sudo, stack) in [(SUSE_SUDO, SYSTEM_AUTH), (FEDORA_SUDO, SYSTEM_AUTH)] {
        let tree = Tree::new();
        tree.put("sudo", sudo);
        fs::write(tree.vendor("system-auth"), stack).unwrap();
        tree.pam(&["enable", "--arg", "debug"]).0.unwrap();
        let preauth = "auth      required  pam_faillock.so preauth\n";
        let rest = stack.strip_prefix(preauth).unwrap();
        assert_eq!(
            tree.read("system-auth"),
            format!("{preauth}auth [success=2 default=ignore] pam_openhello.so debug\n{rest}{CAPTURE_LINE} debug\n")
        );
        assert_eq!(tree.read("sudo"), sudo);
        assert_eq!(
            fs::read_to_string(tree.vendor("system-auth")).unwrap(),
            stack
        );
    }
}

const FEDORA_SYSTEM_AUTH: &str = "auth required pam_env.so\nauth sufficient pam_fprintd.so\nauth sufficient pam_unix.so nullok\nauth required pam_deny.so\n\naccount required pam_unix.so\npassword sufficient pam_unix.so yescrypt shadow nullok use_authtok\n-session optional pam_systemd.so\nsession required pam_unix.so\n";
const FEDORA_PASSWORD_AUTH: &str = "auth required pam_env.so\nauth sufficient pam_unix.so nullok\nauth required pam_deny.so\naccount required pam_unix.so\nsession required pam_unix.so\n";
const FEDORA_FINGERPRINT_AUTH: &str = "auth [success=done default=bad] pam_fprintd.so\nauth required pam_deny.so\n";

fn fedora_authselect() -> Tree {
    let tree = Tree::new();
    let managed = tree.dir.path().join("etc/authselect");
    fs::create_dir_all(&managed).unwrap();
    for (name, content) in [
        ("system-auth", FEDORA_SYSTEM_AUTH),
        ("password-auth", FEDORA_PASSWORD_AUTH),
        ("fingerprint-auth", FEDORA_FINGERPRINT_AUTH),
    ] {
        fs::write(managed.join(name), content).unwrap();
        symlink(format!("/etc/authselect/{name}"), tree.etc(name)).unwrap();
    }
    tree.put("sudo", FEDORA_SUDO);
    tree.put("su", "auth substack system-auth\n");
    tree.put("config-util", "auth include system-auth\n");
    tree.put("vpnc", "auth include config-util\n");
    tree.put("vpnc-disconnect", "auth include config-util\n");
    tree.put("gdm-password", "auth substack password-auth\nauth optional pam_gnome_keyring.so\n");
    tree.put("sshd", "auth substack password-auth\n");
    tree.put("gdm-fingerprint", "auth substack fingerprint-auth\n");
    tree
}

// @covers:AC-027-pam-common-stack
#[test]
fn authselect_symlinks_become_wrappers_for_every_shared_stack_and_disable_restores_them() {
    let tree = fedora_authselect();
    let (result, out) = tree.pam(&["enable"]);
    result.unwrap();
    assert_eq!(out.matches("enabled through a wrapper").count(), 2, "{out}");
    let forwarded = [("system-auth", &["account", "password", "session"][..]), ("password-auth", &["account", "session"][..])];
    for (name, phases) in forwarded {
        assert_eq!(link_of(&tree, name), None, "{out}");
        let target = format!("/etc/authselect/{name}");
        let mut expected = vec![OUR_LINE.to_string(), format!("auth substack {target}"), CAPTURE_LINE.to_string()];
        expected.extend(phases.iter().map(|phase| format!("{phase} include {target}")));
        let rules: Vec<String> = tree.read(name).lines().filter(|l| !l.starts_with('#')).map(String::from).collect();
        assert_eq!(rules, expected);
    }
    assert_eq!(link_of(&tree, "fingerprint-auth"), Some(PathBuf::from("/etc/authselect/fingerprint-auth")));
    assert_eq!(tree.read("config-util"), "auth include system-auth\n");
    let managed = tree.dir.path().join("etc/authselect");
    assert_eq!(fs::read_to_string(managed.join("password-auth")).unwrap(), FEDORA_PASSWORD_AUTH);

    let (_, status) = tree.pam(&["status"]);
    assert!(status.contains("common stack: password-auth, line present, capture line present"), "{status}");

    tree.pam(&["disable"]).0.unwrap();
    for name in ["system-auth", "password-auth"] {
        assert_eq!(link_of(&tree, name), Some(PathBuf::from(format!("/etc/authselect/{name}"))));
    }
}

// @covers:AC-027-pam-common-stack
#[test]
fn a_shared_stack_that_includes_the_sudo_stack_is_not_enabled_twice() {
    let tree = arch();
    let system_login = "auth required pam_shells.so\nauth include system-auth\n";
    tree.put("system-login", system_login);
    tree.put("system-local-login", "auth include system-login\n");
    tree.put("system-remote-login", "auth include system-login\n");
    tree.pam(&["enable"]).0.unwrap();
    assert_eq!(tree.read("system-login"), system_login);
    assert!(tree
        .read("system-auth")
        .contains("auth [success=2 default=ignore] pam_openhello.so"));
}

// @covers:AC-027-pam-common-stack
#[test]
fn sudo_without_a_common_stack_include_is_reported_clearly() {
    let tree = Tree::new();
    tree.put(
        "sudo",
        "auth required pam_unix.so\naccount required pam_permit.so\n",
    );
    let (result, _) = tree.pam(&["enable"]);
    let message = result.unwrap_err();
    assert!(message.contains("sudo includes no common auth stack"));
    assert!(message.contains("pam enable"));
    assert!(!retired_services(&tree).exists());
}

// @covers:AC-027-pam-common-stack
#[test]
fn enable_without_services_is_idempotent_with_a_single_backup() {
    let tree = debian();
    tree.pam(&["enable"]).0.unwrap();
    let once = tree.read("common-auth");
    let (result, out) = tree.pam(&["enable"]);
    result.unwrap();
    assert_eq!(tree.read("common-auth"), once);
    assert_eq!(once.matches("pam_openhello.so").count(), 2);
    assert!(out.contains("already enabled"));
    assert_eq!(tree.read("common-auth.openhello.bak"), DEBIAN_COMMON_AUTH);
}

// @covers:AC-027-pam-common-stack
#[test]
fn enable_without_services_removes_the_per_service_lines_added_earlier() {
    let tree = debian();
    tree.put("polkit-1", "auth required pam_unix.so\n");
    tree.pam(&["enable", "sudo", "polkit-1"]).0.unwrap();
    assert!(tree.read("sudo").contains(OUR_LINE));
    let (result, out) = tree.pam(&["enable"]);
    result.unwrap();
    assert_eq!(tree.read("sudo"), DEBIAN_SUDO);
    assert_eq!(tree.read("polkit-1"), "auth required pam_unix.so\n");
    assert!(out.contains("sudo: removed 1 per-service line"));
    let all: usize = ["sudo", "polkit-1", "common-auth"]
        .iter()
        .map(|n| tree.read(n).matches("pam_openhello.so").count())
        .sum();
    assert_eq!(all, 2);
}

// @covers:AC-028-pam-common-stack
#[test]
fn disable_without_services_restores_every_touched_file_byte_for_byte() {
    let tree = debian();
    tree.put("polkit-1", "auth required pam_unix.so\n");
    tree.pam(&["enable", "polkit-1"]).0.unwrap();
    tree.pam(&["enable"]).0.unwrap();
    tree.pam(&["enable", "sudo"]).0.unwrap();
    let (result, _) = tree.pam(&["disable"]);
    result.unwrap();
    assert_eq!(tree.read("common-auth"), DEBIAN_COMMON_AUTH);
    assert_eq!(tree.read("sudo"), DEBIAN_SUDO);
    assert_eq!(tree.read("polkit-1"), "auth required pam_unix.so\n");
    assert!(!retired_services(&tree).exists());
    let (_, again) = tree.pam(&["disable"]);
    assert!(again.contains("not enabled anywhere"));
}

// @covers:AC-028-pam-common-stack
#[test]
fn enable_writes_no_data_file_and_leaves_only_the_common_stack_line() {
    let tree = debian();
    tree.pam(&["enable"]).0.unwrap();
    assert!(!retired_services(&tree).exists());
    assert!(!tree.dir.path().join("etc/openhello").exists());
    assert_eq!(written_files(&tree), ["common-auth", "sudo"]);
    assert!(!tree.read("common-auth").contains("allowlist"));
}

// @covers:AC-028-pam-common-stack
#[test]
fn a_common_stack_line_with_the_retired_allowlist_argument_is_rewritten_once() {
    let tree = debian();
    tree.put(
        "common-auth",
        &with_retired_line(DEBIAN_COMMON_AUTH, " debug"),
    );
    let (result, out) = tree.pam(&["enable"]);
    result.unwrap();
    assert_eq!(
        tree.read("common-auth"),
        format!(
            "{}{CAPTURE_LINE}\n",
            DEBIAN_COMMON_AUTH.replacen(
                "auth\t[success=2",
                &format!("{COMMON_LINE} debug\nauth\t[success=2"),
                1
            )
        )
    );
    assert!(out.contains("migrated"));
    assert_eq!(
        tree.read("common-auth.openhello.bak"),
        with_retired_line(DEBIAN_COMMON_AUTH, " debug")
    );
    let once = tree.read("common-auth");
    let (_, again) = tree.pam(&["enable"]);
    assert_eq!(tree.read("common-auth"), once);
    assert!(!again.contains("migrated"));
    assert_eq!(once.matches("pam_openhello.so").count(), 2);
    tree.pam(&["disable"]).0.unwrap();
    assert_eq!(tree.read("common-auth"), DEBIAN_COMMON_AUTH,);
}

fn with_retired_line(content: &str, extra: &str) -> String {
    content.replacen(
        "auth\t[success=2",
        &format!("{RETIRED_COMMON_LINE}{extra}\nauth\t[success=2"),
        1,
    )
}

// @covers:AC-028-pam-common-stack
#[test]
fn the_retired_services_file_is_deleted_only_when_it_carries_the_tools_header() {
    let tree = debian();
    fs::create_dir_all(retired_services(&tree).parent().unwrap()).unwrap();
    fs::write(retired_services(&tree), RETIRED_SERVICES_FILE).unwrap();
    let (result, out) = tree.pam(&["enable"]);
    result.unwrap();
    assert!(!retired_services(&tree).exists());
    assert!(out.contains("removed retired"));

    let edited = debian();
    fs::create_dir_all(retired_services(&edited).parent().unwrap()).unwrap();
    fs::write(retired_services(&edited), "sudo\n").unwrap();
    edited.pam(&["enable"]).0.unwrap();
    assert_eq!(
        fs::read_to_string(retired_services(&edited)).unwrap(),
        "sudo\n"
    );
}

// @covers:AC-028-pam-common-stack
#[test]
fn status_reports_the_common_stack_and_per_service_lines() {
    let tree = debian();
    let (_, before) = tree.pam(&["status"]);
    assert!(before.contains("common stack: common-auth, line absent"));
    assert!(!before.contains("allowlist"));
    tree.pam(&["enable"]).0.unwrap();
    tree.put("polkit-1", "auth required pam_unix.so\n");
    tree.pam(&["enable", "polkit-1"]).0.unwrap();
    let (result, out) = tree.pam(&["status"]);
    result.unwrap();
    assert!(out.contains("common stack: common-auth, line present"));
    assert!(out.contains("polkit-1: enabled (per-service line)"));
}

const TUMBLEWEED_SUDO: &str = "#%PAM-1.0\nauth     include        common-auth\naccount  include        common-account\npassword include        common-password\nsession  optional       pam_keyinit.so revoke\nsession  include        common-session-nonlogin\n";
const TUMBLEWEED_COMMON_AUTH_PC: &str = "#%PAM-1.0\n# generated by pam-config\nauth\toptional\tpam_kwallet5.so\nauth\trequired\tpam_unix.so\ttry_first_pass\n";

fn tumbleweed() -> Tree {
    let tree = Tree::new();
    fs::write(tree.vendor("sudo"), TUMBLEWEED_SUDO).unwrap();
    tree.put("common-auth-pc", TUMBLEWEED_COMMON_AUTH_PC);
    symlink("common-auth-pc", tree.etc("common-auth")).unwrap();
    tree
}

fn link_of(tree: &Tree, name: &str) -> Option<PathBuf> {
    fs::read_link(tree.etc(name)).ok()
}

// @covers:AC-027-pam-common-stack
#[test]
fn pam_config_symlink_becomes_a_wrapper_that_includes_the_generated_stack() {
    let tree = tumbleweed();
    let (result, out) = tree.pam(&["enable"]);
    result.unwrap();
    assert!(out.contains("wrapper that includes common-auth-pc"), "{out}");
    assert_eq!(link_of(&tree, "common-auth"), None);
    let wrapper = tree.read("common-auth");
    let rules: Vec<&str> = wrapper.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(rules, [OUR_LINE, "auth substack common-auth-pc", CAPTURE_LINE]);
    assert!(wrapper.starts_with("# open-hello wrapper"), "{wrapper}");
    assert_eq!(tree.read("common-auth-pc"), TUMBLEWEED_COMMON_AUTH_PC);
    assert!(!tree.etc("sudo").exists());
    assert!(!tree.etc("common-auth.openhello.bak").exists());
}

// @covers:AC-027-pam-common-stack
#[test]
fn wrapper_enable_is_idempotent_and_carries_module_arguments() {
    let tree = tumbleweed();
    tree.pam(&["enable", "--arg", "debug"]).0.unwrap();
    let first = tree.read("common-auth");
    let (result, out) = tree.pam(&["enable", "--arg", "debug"]);
    result.unwrap();
    assert!(out.contains("already enabled"), "{out}");
    assert_eq!(tree.read("common-auth"), first);
    assert!(first.contains(&format!("{OUR_LINE} debug\n")), "{first}");
}

// @covers:AC-027-pam-common-stack
#[test]
fn disable_restores_the_original_symlink() {
    let tree = tumbleweed();
    tree.pam(&["enable"]).0.unwrap();
    let (result, out) = tree.pam(&["disable"]);
    result.unwrap();
    assert!(out.contains("restored the symlink to common-auth-pc"), "{out}");
    assert_eq!(link_of(&tree, "common-auth"), Some(PathBuf::from("common-auth-pc")));
    assert_eq!(tree.read("common-auth"), TUMBLEWEED_COMMON_AUTH_PC);
    assert_eq!(written_files(&tree), ["common-auth", "common-auth-pc"]);
}

// @covers:AC-027-pam-common-stack
#[test]
fn a_wrapper_the_admin_extended_keeps_their_lines_on_disable() {
    let tree = tumbleweed();
    tree.pam(&["enable"]).0.unwrap();
    let extended = format!("{}auth optional pam_echo.so\n", tree.read("common-auth"));
    tree.put("common-auth", &extended);
    tree.pam(&["disable"]).0.unwrap();
    assert_eq!(link_of(&tree, "common-auth"), None);
    let after = tree.read("common-auth");
    assert!(!after.contains(OUR_LINE), "{after}");
    assert!(after.contains("auth substack common-auth-pc\nauth optional pam_echo.so\n"), "{after}");
}

// @covers:AC-027-pam-common-stack
#[test]
fn a_symlink_to_a_missing_sibling_is_still_refused() {
    let tree = Tree::new();
    fs::write(tree.vendor("sudo"), TUMBLEWEED_SUDO).unwrap();
    fs::write(tree.vendor("common-auth"), TUMBLEWEED_COMMON_AUTH_PC).unwrap();
    symlink("common-auth-pc", tree.etc("common-auth")).unwrap();
    let message = tree.pam(&["enable"]).0.unwrap_err();
    assert!(message.contains("is a symlink"), "{message}");
    assert_eq!(link_of(&tree, "common-auth"), Some(PathBuf::from("common-auth-pc")));
}

const ARCH_SUDO: &str = "#%PAM-1.0\nauth\t\tinclude\t\tsystem-auth\naccount\t\tinclude\t\tsystem-auth\nsession\t\tinclude\t\tsystem-auth\n";
const ARCH_SYSTEM_AUTH: &str = "#%PAM-1.0\n\nauth       required                    pam_faillock.so      preauth\n-auth      [success=2 default=ignore]  pam_systemd_home.so\nauth       [success=1 default=bad]     pam_unix.so          try_first_pass nullok\nauth       [default=die]               pam_faillock.so      authfail\nauth       optional                    pam_permit.so\nauth       required                    pam_env.so\nauth       required                    pam_faillock.so      authsucc\n\naccount    required                    pam_unix.so\nsession    required                    pam_unix.so\n";
const ARCH_LAST_AUTH: &str = "auth       required                    pam_faillock.so      authsucc\n";

fn arch() -> Tree {
    let tree = Tree::new();
    tree.put("sudo", ARCH_SUDO);
    fs::write(tree.vendor("system-auth"), ARCH_SYSTEM_AUTH).unwrap();
    tree
}

fn auth_rules(text: &str) -> Vec<String> {
    text.lines()
        .filter(|l| l.starts_with("auth") || l.starts_with("-auth"))
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

// @spec:AC-082
#[test]
fn enable_places_the_capture_line_after_the_last_auth_line_of_each_layout() {
    let tree = debian();
    tree.pam(&["enable"]).0.unwrap();
    let rules = auth_rules(&tree.read("common-auth"));
    assert_eq!(
        rules.first().map(String::as_str),
        Some("auth [success=3 default=ignore] pam_openhello.so")
    );
    assert_eq!(rules.last().map(String::as_str), Some(CAPTURE_LINE));
    assert_eq!(rules[rules.len() - 2], "auth required pam_permit.so");

    let tree = arch();
    tree.pam(&["enable", "--arg", "debug"]).0.unwrap();
    let pam_unix_line = "auth       [success=1 default=bad]     pam_unix.so          try_first_pass nullok\n";
    assert_eq!(
        tree.read("system-auth"),
        ARCH_SYSTEM_AUTH
            .replacen(
                pam_unix_line,
                &format!("auth [success=2 default=ignore] pam_openhello.so debug\n{pam_unix_line}"),
                1
            )
            .replacen(
                ARCH_LAST_AUTH,
                &format!("{ARCH_LAST_AUTH}{CAPTURE_LINE} debug\n"),
                1
            )
    );

    let tree = tumbleweed();
    tree.pam(&["enable"]).0.unwrap();
    assert!(tree
        .read("common-auth")
        .ends_with(&format!("auth substack common-auth-pc\n{CAPTURE_LINE}\n")));
}

// @spec:AC-082
#[test]
fn enable_appends_the_capture_line_to_a_stack_without_trailing_newline() {
    let tree = Tree::new();
    tree.put("sudo", SUSE_SUDO);
    tree.put("system-auth", "auth required pam_unix.so");
    tree.pam(&["enable"]).0.unwrap();
    assert_eq!(
        tree.read("system-auth"),
        format!("auth [success=1 default=ignore] pam_openhello.so\nauth required pam_unix.so\n{CAPTURE_LINE}\n")
    );
}

// @spec:AC-082
#[test]
fn disable_removes_both_lines_and_restores_each_layout() {
    let tree = debian();
    tree.pam(&["enable"]).0.unwrap();
    let (result, out) = tree.pam(&["disable"]);
    result.unwrap();
    assert!(out.contains("common-auth: disabled, removed 2 line(s)"), "{out}");
    assert_eq!(tree.read("common-auth"), DEBIAN_COMMON_AUTH);

    let tree = arch();
    tree.pam(&["enable"]).0.unwrap();
    tree.pam(&["disable"]).0.unwrap();
    assert_eq!(tree.read("system-auth"), ARCH_SYSTEM_AUTH);

    let tree = tumbleweed();
    tree.pam(&["enable"]).0.unwrap();
    tree.pam(&["disable"]).0.unwrap();
    assert_eq!(link_of(&tree, "common-auth"), Some(PathBuf::from("common-auth-pc")));
}

// @spec:AC-082
#[test]
fn status_reports_the_capture_line() {
    let tree = debian();
    let (_, before) = tree.pam(&["status"]);
    assert!(before.contains("common stack: common-auth, line absent, capture line absent"), "{before}");
    tree.pam(&["enable"]).0.unwrap();
    let (_, after) = tree.pam(&["status"]);
    assert!(after.contains("common stack: common-auth, line present, capture line present"), "{after}");
    tree.put("common-auth", &with_line(DEBIAN_COMMON_AUTH, "auth\t[success=2"));
    let (_, older) = tree.pam(&["status"]);
    assert!(older.contains("common stack: common-auth, line present, capture line absent"), "{older}");
}

// @spec:AC-082
#[test]
fn enable_over_an_earlier_enable_only_adds_the_missing_capture_line() {
    let tree = debian();
    let earlier = with_line(DEBIAN_COMMON_AUTH, "auth\t[success=2");
    tree.put("common-auth", &earlier);
    let (result, out) = tree.pam(&["enable"]);
    result.unwrap();
    assert!(out.contains("common-auth: added the capture line"), "{out}");
    assert_eq!(tree.read("common-auth"), format!("{earlier}{CAPTURE_LINE}\n"));
    let (_, again) = tree.pam(&["enable"]);
    assert!(again.contains("already enabled"), "{again}");
    assert_eq!(tree.read("common-auth"), format!("{earlier}{CAPTURE_LINE}\n"));
    assert_eq!(tree.read("common-auth.openhello.bak"), earlier);
}

const EARLIER_WRAPPER: &str = "# open-hello wrapper: `openhello-cli pam disable` restores the symlink to common-auth-pc\nauth sufficient pam_openhello.so\nauth include common-auth-pc\n";

fn earlier_tumbleweed() -> Tree {
    let tree = Tree::new();
    fs::write(tree.vendor("sudo"), TUMBLEWEED_SUDO).unwrap();
    tree.put("common-auth-pc", TUMBLEWEED_COMMON_AUTH_PC);
    tree.put("common-auth", EARLIER_WRAPPER);
    tree
}

// @spec:AC-082
#[test]
fn an_earlier_wrapper_gains_the_capture_line_and_disable_still_restores_the_symlink() {
    for action in ["enable", "upgrade"] {
        let tree = earlier_tumbleweed();
        tree.pam(&[action]).0.unwrap();
        assert_eq!(tree.read("common-auth"), format!("{EARLIER_WRAPPER}{CAPTURE_LINE}\n"), "{action}");
        let (result, out) = tree.pam(&["disable"]);
        result.unwrap();
        assert!(out.contains("restored the symlink to common-auth-pc"), "{action}: {out}");
        assert_eq!(link_of(&tree, "common-auth"), Some(PathBuf::from("common-auth-pc")));
    }
}

// @spec:AC-082
#[test]
fn upgrade_adds_the_capture_line_only_where_the_first_line_is_and_never_re_enables() {
    let tree = debian();
    tree.put(
        "common-auth",
        &DEBIAN_COMMON_AUTH.replacen("auth\t[success=2", &format!("{COMMON_LINE} debug\nauth\t[success=2"), 1),
    );
    let (result, out) = tree.pam(&["upgrade"]);
    result.unwrap();
    assert!(out.contains("common-auth: added the capture line"), "{out}");
    let upgraded = tree.read("common-auth");
    assert!(upgraded.ends_with(&format!("pam_permit.so\n{CAPTURE_LINE} debug\n")), "{upgraded}");
    let (_, again) = tree.pam(&["upgrade"]);
    assert!(again.contains("capture line already present"), "{again}");
    assert_eq!(tree.read("common-auth"), upgraded);

    tree.pam(&["disable"]).0.unwrap();
    let (result, out) = tree.pam(&["upgrade"]);
    result.unwrap();
    assert!(out.contains("common-auth: not enabled, left alone"), "{out}");
    assert_eq!(tree.read("common-auth"), DEBIAN_COMMON_AUTH);

    let never_enabled = tumbleweed();
    never_enabled.pam(&["upgrade"]).0.unwrap();
    assert_eq!(link_of(&never_enabled, "common-auth"), Some(PathBuf::from("common-auth-pc")));

    let without_common = Tree::new();
    let (result, out) = without_common.pam(&["upgrade"]);
    result.unwrap();
    assert!(out.contains("nothing to upgrade"), "{out}");
    assert!(without_common.pam(&["upgrade", "sudo"]).0.is_err());
}

// @spec:AC-105
#[test]
fn face_line_runs_after_faillock_preauth_and_jumps_only_over_pam_unix() {
    let tree = arch();
    tree.pam(&["enable", "--arg", "debug"]).0.unwrap();
    let rules = auth_rules(&tree.read("system-auth"));
    let preauth_at = rules
        .iter()
        .position(|r| r.contains("pam_faillock.so") && r.contains("preauth"))
        .unwrap();
    let ours_at = rules
        .iter()
        .position(|r| r.starts_with("auth [success="))
        .unwrap();
    let pam_unix_at = rules.iter().position(|r| r.contains("pam_unix.so")).unwrap();
    assert!(preauth_at < ours_at, "{rules:?}");
    assert!(ours_at < pam_unix_at, "{rules:?}");
    assert_eq!(rules[ours_at], "auth [success=2 default=ignore] pam_openhello.so debug");
}

const DEBIAN_COMMON_AUTH_WITH_SECOND_FACTOR: &str = "#\n# /etc/pam.d/common-auth - authentication settings common to all services\n#\n\n# here are the per-package modules (the \"Primary\" block)\nauth\t[success=2 default=ignore]\tpam_unix.so nullok\nauth\t[success=1 default=ignore]\tpam_sss.so use_first_pass\n# here's the fallback if no module succeeds\nauth\trequisite\t\t\tpam_deny.so\n# site-added second factor, required after the password check succeeds\nauth\trequired\t\t\tpam_google_authenticator.so\nauth\trequired\t\t\tpam_permit.so\n";

// @spec:AC-106
#[test]
fn face_line_jumps_over_the_password_module_only_and_the_second_factor_still_runs() {
    let tree = Tree::new();
    tree.put("sudo", DEBIAN_SUDO);
    tree.put("common-auth", DEBIAN_COMMON_AUTH_WITH_SECOND_FACTOR);
    tree.pam(&["enable"]).0.unwrap();
    let rules = auth_rules(&tree.read("common-auth"));
    assert_eq!(rules[0], "auth [success=3 default=ignore] pam_openhello.so", "{rules:?}");
    let pam_unix_at = rules.iter().position(|r| r.contains("pam_unix.so")).unwrap();
    let second_factor_at = rules
        .iter()
        .position(|r| r.contains("pam_google_authenticator.so"))
        .unwrap();
    assert!(pam_unix_at > 0 && pam_unix_at < second_factor_at, "{rules:?}");
    let landing = 0 + 1 + 3;
    assert_eq!(
        landing, second_factor_at,
        "a face success must land exactly on the second factor, never skip past it: {rules:?}"
    );
}

// @spec:AC-105 @spec:AC-106
#[test]
fn upgrade_moves_an_earlier_installed_face_line_from_the_top_to_after_faillock_preauth() {
    let tree = arch();
    tree.put("system-auth", &with_line(ARCH_SYSTEM_AUTH, "auth "));
    let (result, out) = tree.pam(&["upgrade"]);
    result.unwrap();
    assert!(out.contains("moved the face line after the pre-checks"), "{out}");
    let after = tree.read("system-auth");
    let rules = auth_rules(&after);
    let preauth_at = rules.iter().position(|r| r.contains("preauth")).unwrap();
    let ours_at = rules.iter().position(|r| r.starts_with("auth [success=")).unwrap();
    let pam_unix_at = rules.iter().position(|r| r.contains("pam_unix.so")).unwrap();
    assert!(preauth_at < ours_at, "{rules:?}");
    assert!(ours_at < pam_unix_at, "{rules:?}");
    assert_eq!(rules[ours_at], "auth [success=2 default=ignore] pam_openhello.so");
    assert!(after.contains(CAPTURE_LINE), "{after}");

    let (_, again) = tree.pam(&["upgrade"]);
    assert!(!again.contains("moved the face line"), "{again}");
    assert_eq!(tree.read("system-auth"), after);
}
