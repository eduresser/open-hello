use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Sandbox {
    dir: tempfile::TempDir,
}

impl Sandbox {
    fn new(pam_enable_exit: i32) -> Sandbox {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("bin")).unwrap();
        fs::create_dir(dir.path().join("systemd")).unwrap();
        let log = dir.path().join("calls");
        for (tool, exit) in [
            ("openhello-cli", pam_enable_exit),
            ("systemctl", 0),
            ("semodule", 0),
            ("groupadd", 0),
            ("useradd", 0),
            ("usermod", 0),
        ] {
            let script = format!(
                "#!/bin/sh\necho \"{tool} $*\" >> {log}\n[ \"$1 $2\" = \"pam enable\" ] && exit {exit}\n[ \"$1 $2\" = \"admin own-password\" ] && exit ${{FAKE_SUDO_EXIT:-0}}\nexit ${{FAKE_{ENV}_EXIT:-0}}\n",
                log = log.display(),
                ENV = tool.to_uppercase().replace('-', "_"),
            );
            let path = dir.path().join("bin").join(tool);
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let selinux = dir.path().join("bin/selinuxenabled");
        fs::write(&selinux, "#!/bin/sh\nexit ${FAKE_SELINUX:-1}\n").unwrap();
        fs::set_permissions(&selinux, fs::Permissions::from_mode(0o755)).unwrap();
        let getent = dir.path().join("bin/getent");
        fs::write(
            &getent,
            format!(
                "#!/bin/sh\necho \"getent $*\" >> {log}\ncase \"$1 $2\" in\n  \"group openhello\"|\"passwd openhello\") [ -n \"$FAKE_GETENT_ACCOUNT_EXISTS\" ] && exit 0 || exit 2 ;;\n  \"group video\") exit ${{FAKE_GETENT_VIDEO_EXIT:-0}} ;;\n  \"group tss\") exit ${{FAKE_GETENT_TSS_EXIT:-0}} ;;\n  *) exit 2 ;;\nesac\n",
                log = log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&getent, fs::Permissions::from_mode(0o755)).unwrap();
        Sandbox { dir }
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn run(&self, script: &str, args: &[&str]) -> (i32, String) {
        self.run_with(script, args, &[])
    }

    // Shipped scripts hardcode real system paths and call openhello-cli by absolute path
    // (@spec:AC-130). Tests never set those paths through environment overrides: instead this
    // rewrites a private copy of the real script, substituting the sandbox's paths for the
    // shipped ones, so the script's actual logic still runs end to end.
    fn sandboxed_script(&self, script: &str) -> PathBuf {
        let original = fs::read_to_string(repo().join("packaging/package").join(script)).unwrap();
        let rewritten = original
            .replace("/var/lib/openhello", &self.state().to_string_lossy())
            .replace("/run/systemd/system", &self.dir.path().join("systemd").to_string_lossy())
            .replace("/etc/sudoers.d", &self.sudoers().to_string_lossy())
            .replace("/etc/polkit-1/rules.d", &self.polkit_rules().to_string_lossy())
            .replace("/usr/share/openhello/selinux/openhello.cil", "/pkg/openhello.cil")
            .replace("/usr/bin/openhello-cli", "openhello-cli");
        let path = self.dir.path().join(script);
        fs::write(&path, rewritten).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn run_with(&self, script: &str, args: &[&str], env: &[(&str, &str)]) -> (i32, String) {
        let path = format!("{}:{}", self.dir.path().join("bin").display(), std::env::var("PATH").unwrap());
        let out = Command::new("sh")
            .env_remove("SUDO_UID")
            .env_remove("PKEXEC_UID")
            .envs(env.iter().copied())
            .arg(self.sandboxed_script(script))
            .args(args)
            .env("PATH", path)
            .output()
            .unwrap();
        (out.status.code().unwrap(), String::from_utf8_lossy(&out.stderr).into_owned())
    }

    fn sudoers(&self) -> PathBuf {
        self.dir.path().join("sudoers.d")
    }

    fn polkit_rules(&self) -> PathBuf {
        self.dir.path().join("rules.d")
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.dir.path().join("calls")).unwrap_or_default()
    }
}

// @spec:AC-130
#[test]
fn shipped_scripts_use_absolute_paths_and_ignore_openhello_pkg_variables() {
    for script in ["postinstall.sh", "preremove.sh"] {
        let text = fs::read_to_string(repo().join("packaging/package").join(script)).unwrap();
        assert!(!text.contains("OPENHELLO_PKG_"), "{script} still reads a test override: {text}");
        assert!(text.contains("/usr/bin/openhello-cli"), "{script} must call openhello-cli by absolute path: {text}");
        assert!(!text.contains("\nopenhello-cli "), "{script} must not call openhello-cli by bare name: {text}");
    }

    let sandbox = Sandbox::new(0);
    let (status, _) = sandbox.run_with(
        "postinstall.sh",
        &["configure"],
        &[
            ("OPENHELLO_PKG_STATE_DIR", "/nonexistent-should-be-ignored"),
            ("OPENHELLO_PKG_SELINUX_MODULE", "/nonexistent-should-be-ignored.cil"),
        ],
    );
    assert_eq!(status, 0);
    assert!(sandbox.state().join("pam-enabled-by-package").exists(), "the sandbox's own state dir must still be used");
    assert!(!Path::new("/nonexistent-should-be-ignored").exists());
}

#[test]
fn first_install_enables_pam_once_and_starts_both_daemons() {
    let sandbox = Sandbox::new(0);
    let (status, _) = sandbox.run("postinstall.sh", &["configure"]);
    assert_eq!(status, 0);
    let calls = sandbox.calls();
    assert!(calls.contains("openhello-cli pam migrate"), "{calls}");
    assert!(calls.contains("openhello-cli pam enable\n"), "{calls}");
    assert!(!calls.contains("pam upgrade"), "{calls}");
    assert!(calls.contains("systemctl enable openhello-keyd.service openhellod.service"), "{calls}");
    assert!(calls.contains("systemctl restart openhellod.service"), "{calls}");
    assert!(sandbox.state().join("pam-enabled-by-package").exists());
}

#[test]
fn upgrade_keeps_the_owner_pam_choice_and_restarts_daemons() {
    let sandbox = Sandbox::new(0);
    sandbox.run("postinstall.sh", &["configure"]);
    fs::remove_file(sandbox.dir.path().join("calls")).unwrap();
    let (status, _) = sandbox.run("postinstall.sh", &["2"]);
    assert_eq!(status, 0);
    let calls = sandbox.calls();
    assert!(!calls.contains("pam enable"), "{calls}");
    assert!(calls.contains("systemctl restart openhello-keyd.service"), "{calls}");
}

#[test]
fn upgrade_adds_the_capture_line_through_pam_upgrade_and_never_enables_again() {
    let sandbox = Sandbox::new(0);
    sandbox.run("postinstall.sh", &["configure"]);
    fs::remove_file(sandbox.dir.path().join("calls")).unwrap();
    let (status, _) = sandbox.run("postinstall.sh", &["2"]);
    assert_eq!(status, 0);
    let calls = sandbox.calls();
    assert!(calls.contains("openhello-cli pam upgrade\n"), "{calls}");
    assert!(!calls.contains("pam enable"), "{calls}");
    let migrate = calls.find("pam migrate").unwrap();
    assert!(migrate < calls.find("pam upgrade").unwrap(), "{calls}");
}

#[test]
fn failed_pam_enable_still_installs_and_retries_next_time() {
    let sandbox = Sandbox::new(3);
    let (status, stderr) = sandbox.run("postinstall.sh", &["1"]);
    assert_eq!(status, 0);
    assert!(stderr.contains("passwords are untouched"), "{stderr}");
    assert!(!sandbox.state().join("pam-enabled-by-package").exists());
    assert!(sandbox.calls().contains("systemctl restart openhellod.service"));
}

#[test]
fn without_running_systemd_no_service_is_touched() {
    let sandbox = Sandbox::new(0);
    fs::remove_dir(sandbox.dir.path().join("systemd")).unwrap();
    let (status, _) = sandbox.run("postinstall.sh", &["configure"]);
    assert_eq!(status, 0);
    assert!(!sandbox.calls().contains("systemctl"), "{}", sandbox.calls());
}

#[test]
fn upgrades_never_disable_pam_or_stop_daemons() {
    for argument in ["upgrade", "failed-upgrade", "1"] {
        let sandbox = Sandbox::new(0);
        let (status, _) = sandbox.run("preremove.sh", &[argument]);
        assert_eq!(status, 0);
        assert_eq!(sandbox.calls(), "", "{argument}");
    }
}

#[test]
fn removal_disables_pam_forgets_the_choice_and_stops_daemons() {
    for argument in ["remove", "0", "0.2.0-1"] {
        let sandbox = Sandbox::new(0);
        sandbox.run("postinstall.sh", &["configure"]);
        let (status, _) = sandbox.run("preremove.sh", &[argument]);
        assert_eq!(status, 0);
        let calls = sandbox.calls();
        assert!(calls.contains("openhello-cli pam disable"), "{argument}: {calls}");
        assert!(calls.contains("systemctl disable --now openhellod.service openhello-keyd.service"), "{argument}: {calls}");
        assert!(!sandbox.state().join("pam-enabled-by-package").exists(), "{argument}");
    }
}

fn packaged_destinations() -> Vec<String> {
    fs::read_to_string(repo().join("packaging/nfpm.yaml"))
        .unwrap()
        .lines()
        .filter_map(|line| line.trim().strip_prefix("dst: "))
        .map(str::to_string)
        .collect()
}

#[test]
fn every_path_the_units_and_config_use_is_in_the_package() {
    let destinations = packaged_destinations();
    let mut referenced = Vec::new();
    for unit in ["openhellod.service", "openhello-keyd.service", "openhello-admin.service"] {
        let text = fs::read_to_string(repo().join("packaging").join(unit)).unwrap();
        for word in text.replace("@LIBEXECDIR@", "/usr/libexec/openhello").split_whitespace() {
            let word = word.rsplit('=').next().unwrap().trim_start_matches('-');
            if word.starts_with("/usr/") {
                referenced.push(word.to_string());
            }
        }
    }
    referenced.push("/usr/share/openhello/models/yunet.onnx".into());
    referenced.push("/usr/share/openhello/models/glintr100.onnx".into());
    assert!(referenced.len() > 5, "{referenced:?}");
    for path in referenced {
        assert!(destinations.contains(&path), "{path} is used but not packaged");
    }
}

#[test]
fn pam_module_lands_in_each_family_module_directory() {
    let destinations = packaged_destinations();
    for dir in ["/usr/lib/x86_64-linux-gnu/security", "/usr/lib64/security", "/usr/lib/security"] {
        assert!(destinations.contains(&format!("{dir}/pam_openhello.so")), "{dir}");
    }
}

#[test]
fn packaged_config_matches_the_paths_the_daemon_reads() {
    let env = fs::read_to_string(repo().join("packaging/package/openhello.env")).unwrap();
    assert!(env.lines().any(|l| l == "ORT_DYLIB_PATH=/usr/lib/openhello/libonnxruntime.so"), "{env}");
    let engine = fs::read_to_string(repo().join("packaging/package/engine.json")).unwrap();
    assert_eq!(engine.trim(), r#"{"models_dir": "/usr/share/openhello/models"}"#);
}

#[test]
fn removal_drops_only_the_sudo_and_polkit_files_openhello_wrote_and_upgrades_keep_them() {
    for (argument, kept) in [("upgrade", true), ("1", true), ("remove", false), ("0", false)] {
        let sandbox = Sandbox::new(0);
        fs::create_dir(sandbox.sudoers()).unwrap();
        fs::create_dir(sandbox.polkit_rules()).unwrap();
        fs::write(sandbox.sudoers().join("openhello-uid1000"), "Defaults:#1000 !targetpw\n").unwrap();
        fs::write(sandbox.sudoers().join("admin"), "Defaults env_reset\n").unwrap();
        fs::write(sandbox.polkit_rules().join("49-openhello-uid1000.rules"), "polkit.addAdminRule(function() {});\n").unwrap();
        fs::write(sandbox.polkit_rules().join("50-libvirt.rules"), "polkit.addRule(function() {});\n").unwrap();
        sandbox.run("preremove.sh", &[argument]);
        assert_eq!(sandbox.sudoers().join("openhello-uid1000").exists(), kept, "{argument}");
        assert_eq!(sandbox.polkit_rules().join("49-openhello-uid1000.rules").exists(), kept, "{argument}");
        assert!(sandbox.sudoers().join("admin").exists(), "{argument}");
        assert!(sandbox.polkit_rules().join("50-libvirt.rules").exists(), "{argument}");
    }
}

#[test]
fn the_administrator_who_installed_through_sudo_or_pkexec_gets_sudo_with_their_own_password_once() {
    for variable in ["SUDO_UID", "PKEXEC_UID"] {
        let sandbox = Sandbox::new(0);
        let (status, _) = sandbox.run_with("postinstall.sh", &["configure"], &[(variable, "1000")]);
        assert_eq!(status, 0);
        assert!(sandbox.calls().contains("openhello-cli admin own-password 1000"), "{variable}: {}", sandbox.calls());
        assert!(sandbox.state().join("admin-own-password-by-package").exists());
        fs::remove_file(sandbox.dir.path().join("calls")).unwrap();
        sandbox.run_with("postinstall.sh", &["2"], &[(variable, "1000")]);
        assert!(!sandbox.calls().contains("admin own-password"), "{variable}: {}", sandbox.calls());
    }
}

#[test]
fn an_install_without_a_known_administrator_leaves_sudo_alone() {
    for env in [vec![], vec![("SUDO_UID", "0")], vec![("SUDO_UID", "")]] {
        let sandbox = Sandbox::new(0);
        let (status, _) = sandbox.run_with("postinstall.sh", &["configure"], &env);
        assert_eq!(status, 0);
        assert!(!sandbox.calls().contains("admin own-password"), "{env:?}: {}", sandbox.calls());
        assert!(!sandbox.state().join("admin-own-password-by-package").exists());
    }
}

#[test]
fn a_refused_sudo_change_still_installs_explains_and_retries_on_the_next_install() {
    let sandbox = Sandbox::new(0);
    let (status, stderr) = sandbox.run_with("postinstall.sh", &["configure"], &[("SUDO_UID", "1000"), ("FAKE_SUDO_EXIT", "3")]);
    assert_eq!(status, 0);
    assert!(stderr.contains("open Open Hello"), "{stderr}");
    assert!(!sandbox.state().join("admin-own-password-by-package").exists());
    assert!(sandbox.calls().contains("systemctl restart openhellod.service"));
}

#[test]
fn removal_forgets_the_sudo_decision_so_a_reinstall_applies_it_again() {
    let sandbox = Sandbox::new(0);
    sandbox.run_with("postinstall.sh", &["configure"], &[("SUDO_UID", "1000")]);
    sandbox.run("preremove.sh", &["remove"]);
    assert!(!sandbox.state().join("admin-own-password-by-package").exists());
}

#[test]
fn the_selinux_module_is_loaded_and_removed_only_where_selinux_is_enabled() {
    let enforcing = Sandbox::new(0);
    enforcing.run_with("postinstall.sh", &["configure"], &[("FAKE_SELINUX", "0")]);
    assert!(enforcing.calls().contains("semodule -i /pkg/openhello.cil"), "{}", enforcing.calls());
    enforcing.run_with("preremove.sh", &["upgrade"], &[("FAKE_SELINUX", "0")]);
    assert!(!enforcing.calls().contains("semodule -r"), "upgrades keep the module");
    enforcing.run_with("preremove.sh", &["remove"], &[("FAKE_SELINUX", "0")]);
    assert!(enforcing.calls().contains("semodule -r openhello"), "{}", enforcing.calls());

    let without = Sandbox::new(0);
    without.run("postinstall.sh", &["configure"]);
    without.run("preremove.sh", &["remove"]);
    assert!(!without.calls().contains("semodule"), "{}", without.calls());
}

#[test]
fn the_packaged_selinux_module_only_widens_the_polkit_helper_login_manager_and_runtime_directory_owner_domains() {
    let module = fs::read_to_string(repo().join("packaging/selinux/openhello.cil")).unwrap();
    let rules: Vec<&str> = module.lines().filter(|l| !l.trim().is_empty() && !l.starts_with(';')).collect();
    assert!(!rules.is_empty());
    for rule in rules {
        let is_allow = rule.starts_with("(allow policykit_auth_t ") || rule.starts_with("(allow xdm_t ") || rule.starts_with("(allow init_t ");
        let is_type_decl = rule.starts_with("(type openhello_var_run_t")
            || rule.starts_with("(roletype object_r openhello_var_run_t")
            || rule.starts_with("(typeattributeset ")
            || rule.starts_with("(filecon ");
        assert!(is_allow || is_type_decl, "{rule}");
    }
    assert!(packaged_destinations().contains(&"/usr/share/openhello/selinux/openhello.cil".to_string()));
}

// @spec:AC-129
#[test]
fn the_polkit_helper_connects_only_to_keyds_own_socket_type_not_every_var_run_t_socket() {
    let module = fs::read_to_string(repo().join("packaging/selinux/openhello.cil")).unwrap();

    assert!(module.contains("(type openhello_var_run_t)"), "{module}");
    assert!(
        module.contains(r#"(filecon "/run/openhello(/.*)?" any (system_u object_r openhello_var_run_t"#),
        "{module}"
    );
    assert!(
        module.contains("(allow policykit_auth_t openhello_var_run_t (dir (getattr open search)))"),
        "{module}"
    );
    assert!(
        module.contains("(allow policykit_auth_t openhello_var_run_t (sock_file (getattr write)))"),
        "{module}"
    );

    // the generic var_run_t grant for the polkit helper's dir/sock_file access is gone: only
    // keyd's own runtime directory type is reachable now.
    assert!(!module.contains("(allow policykit_auth_t var_run_t (dir"), "{module}");
    assert!(!module.contains("(allow policykit_auth_t var_run_t (sock_file"), "{module}");
}

// @spec:AC-102
#[test]
fn the_login_manager_reaches_keyds_socket_and_reads_the_display_manager_alias() {
    let module = fs::read_to_string(repo().join("packaging/selinux/openhello.cil")).unwrap();
    for rule in [
        "(allow xdm_t openhello_var_run_t (dir (getattr open search)))",
        "(allow xdm_t openhello_var_run_t (sock_file (getattr write)))",
        "(allow xdm_t systemd_unit_file_t (lnk_file (read)))",
    ] {
        assert!(module.contains(rule), "{rule}\n{module}");
    }
    assert!(!module.contains("(allow xdm_t var_run_t"), "the login manager must not keep every var_run_t socket: {module}");
}

// @spec:AC-120
#[test]
fn the_sudo_own_password_polkit_prompt_says_the_account_becomes_an_administrator() {
    let policy = fs::read_to_string(repo().join("crates/openhellod/io.openhello.Biometrics1.policy")).unwrap();
    let action = policy.split("id=\"io.openhello.biometrics.sudo-own-password\"").nth(1).unwrap();
    let message = action.split("<message>").nth(1).unwrap().split("</message>").next().unwrap();
    assert!(message.contains("administrator"), "{message}");
    assert!(message.contains("own password or face") || message.contains("own password or its face"), "{message}");
}

#[test]
fn readme_documents_the_same_user_and_wrapper_managed_stack_limitations() {
    let readme = fs::read_to_string(repo().join("README.md")).unwrap();
    let section = readme
        .split("## Known limitations")
        .nth(1)
        .unwrap()
        .split("\n## ")
        .next()
        .unwrap();

    // @spec:AC-116
    assert!(section.contains("sudo"), "{section}");
    assert!(section.contains("Windows Hello"), "{section}");
    assert!(section.contains("another user's account"), "{section}");
    assert!(section.contains("remote session"), "{section}");
    assert!(section.contains("allow list"), "{section}");

    // @spec:AC-159
    assert!(section.contains("pam-config"), "{section}");
    assert!(section.contains("authselect"), "{section}");
    assert!(section.contains("managed stack file") || section.contains("managed substack"), "{section}");
    assert!(section.contains("pam_faillock"), "{section}");
    assert!(section.contains("not worsened"), "{section}");
}

// @spec:AC-124
#[test]
fn openhellod_service_runs_unprivileged_with_no_access_to_the_admin_files() {
    let unit = fs::read_to_string(repo().join("packaging/openhellod.service")).unwrap();
    assert!(unit.lines().any(|l| l == "User=openhello"), "{unit}");
    assert!(unit.lines().any(|l| l == "SupplementaryGroups=video tss"), "{unit}");
    assert!(unit.lines().any(|l| l == "CapabilityBoundingSet="), "{unit}");
    assert!(!unit.contains("CAP_DAC_OVERRIDE") && !unit.contains("CAP_SETUID") && !unit.contains("CAP_SETGID"), "{unit}");
    assert!(!unit.contains("ReadWritePaths"), "{unit}");
    assert!(unit.contains("SystemCallFilter=~@privileged"), "{unit}");
    assert!(unit.contains("DeviceAllow=char-video4linux rw"), "the camera must stay reachable: {unit}");
    assert!(unit.contains("DeviceAllow=/dev/tpmrm0 rw"), "template-key unseal still needs the TPM: {unit}");
}

#[test]
fn a_camera_that_appears_after_boot_starts_openhellod_without_manual_steps() {
    let rule = fs::read_to_string(repo().join("packaging/udev/60-openhello.rules")).unwrap();
    assert!(rule.contains(r#"SUBSYSTEM=="video4linux""#) && rule.contains(r#"ENV{SYSTEMD_WANTS}+="openhellod.service""#), "{rule}");
    assert!(packaged_destinations().contains(&"/usr/lib/udev/rules.d/60-openhello.rules".to_string()));
    let unit = fs::read_to_string(repo().join("packaging/openhellod.service")).unwrap();
    assert!(unit.lines().any(|l| l == "RestartSec=2"), "five instant restarts would exhaust the start limit before a late camera appears: {unit}");
}

// @spec:AC-127
#[test]
fn keyd_can_hand_its_ticket_socket_to_the_unprivileged_openhellod() {
    let unit = fs::read_to_string(repo().join("packaging/openhello-keyd.service")).unwrap();
    let lines: Vec<&str> = unit.lines().collect();
    assert!(lines.contains(&"CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_CHOWN"), "{unit}");
    let deny = lines.iter().position(|l| l.starts_with("SystemCallFilter=~") && l.contains("@privileged")).expect("keyd denies @privileged");
    let chown = lines.iter().position(|l| *l == "SystemCallFilter=@chown").expect("@privileged also denies chown");
    assert!(chown > deny, "@chown must be re-allowed after the @privileged deny: {unit}");
}

// @spec:AC-125
#[test]
fn the_admin_helper_unit_keeps_the_root_powers_openhellod_gave_up() {
    let unit = fs::read_to_string(repo().join("packaging/openhello-admin.service")).unwrap();
    assert!(unit.contains("CapabilityBoundingSet=CAP_DAC_OVERRIDE CAP_SETUID CAP_SETGID"), "{unit}");
    assert!(unit.contains("ReadWritePaths=-/etc/sudoers.d -/etc/polkit-1"), "{unit}");
    assert!(!unit.lines().any(|l| l.starts_with("User=")), "the helper must stay root: {unit}");

    let socket = fs::read_to_string(repo().join("packaging/openhello-admin.socket")).unwrap();
    assert!(socket.contains("ListenStream=/run/openhello/admin.sock"), "{socket}");
    assert!(socket.contains("SocketGroup=openhello"), "only the service account's group may connect: {socket}");
    assert!(socket.contains("SocketMode=0660"), "{socket}");
    assert!(socket.contains("Accept=no"), "{socket}");

    assert!(packaged_destinations().contains(&"/usr/libexec/openhello/openhello-admin".to_string()));
    assert!(packaged_destinations().contains(&"/usr/lib/systemd/system/openhello-admin.service".to_string()));
    assert!(packaged_destinations().contains(&"/usr/lib/systemd/system/openhello-admin.socket".to_string()));
}

// @spec:AC-124
#[test]
fn the_dbus_policy_lets_the_service_account_own_the_bus_name() {
    let policy = fs::read_to_string(repo().join("packaging/io.openhello.Biometrics1.conf")).unwrap();
    assert!(policy.contains(r#"user="openhello""#), "{policy}");
    assert!(!policy.contains(r#"user="root""#), "openhellod no longer runs as root: {policy}");
}

// @spec:AC-124
#[test]
fn postinstall_creates_the_service_account_once_before_the_state_directory_is_chowned() {
    let sandbox = Sandbox::new(0);
    let (status, _) = sandbox.run("postinstall.sh", &["configure"]);
    assert_eq!(status, 0);
    let calls = sandbox.calls();
    assert!(calls.contains("groupadd -r openhello"), "{calls}");
    assert!(calls.contains("--system") && calls.contains("--no-create-home") && calls.contains("--gid openhello openhello"), "{calls}");
    assert!(
        calls.contains("--shell /usr/sbin/nologin") || calls.contains("--shell /sbin/nologin") || calls.contains("--shell /bin/false"),
        "{calls}"
    );
    assert!(calls.contains("usermod --append --groups video openhello"), "{calls}");
    assert!(calls.contains("usermod --append --groups tss openhello"), "{calls}");
    let postinstall = fs::read_to_string(repo().join("packaging/package/postinstall.sh")).unwrap();
    assert!(postinstall.contains("chown \"$SERVICE_ACCOUNT:$SERVICE_ACCOUNT\" \"$STATE_DIR\""), "{postinstall}");

    fs::remove_file(sandbox.dir.path().join("calls")).unwrap();
    let (status, _) = sandbox.run_with("postinstall.sh", &["2"], &[("FAKE_GETENT_ACCOUNT_EXISTS", "1")]);
    assert_eq!(status, 0);
    let calls = sandbox.calls();
    assert!(!calls.contains("groupadd"), "an existing account is never recreated: {calls}");
    assert!(!calls.contains("useradd"), "an existing account is never recreated: {calls}");
    assert!(calls.contains("usermod --gid openhello openhello"), "{calls}");
    assert!(calls.contains("usermod --append --groups video openhello"), "group membership is refreshed every run: {calls}");
}

// @spec:AC-124
#[test]
fn a_missing_device_group_is_a_warning_not_a_failed_install() {
    let sandbox = Sandbox::new(0);
    let (status, stderr) = sandbox.run_with("postinstall.sh", &["configure"], &[("FAKE_GETENT_TSS_EXIT", "2")]);
    assert_eq!(status, 0);
    assert!(stderr.contains("tss") && stderr.contains("does not exist"), "{stderr}");
    assert!(!sandbox.calls().contains("usermod --append --groups tss"), "{}", sandbox.calls());
}

// @spec:AC-125
#[test]
fn postinstall_enables_and_restarts_the_socket_activated_admin_helper() {
    let sandbox = Sandbox::new(0);
    let (status, _) = sandbox.run("postinstall.sh", &["configure"]);
    assert_eq!(status, 0);
    let calls = sandbox.calls();
    assert!(calls.contains("systemctl enable openhello-keyd.service openhellod.service openhello-admin.socket"), "{calls}");
    assert!(calls.contains("systemctl restart openhello-admin.socket"), "{calls}");
}

fn gpg(home: &Path, args: &[&str]) -> std::process::Output {
    Command::new("gpg").env("GNUPGHOME", home).args(["--batch", "--quiet"]).args(args).output().unwrap()
}

// @spec:AC-153
// @spec:AC-154
#[test]
fn the_release_signs_the_arch_package_and_checksums_with_a_key_users_can_import() {
    let dir = tempfile::tempdir().unwrap();
    let signer = dir.path().join("signer");
    fs::create_dir(&signer).unwrap();
    fs::set_permissions(&signer, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(gpg(&signer, &["--passphrase", "", "--quick-gen-key", "OpenHello Test <test@invalid>", "ed25519", "sign", "1d"]).status.success());
    let key = dir.path().join("key.asc");
    fs::write(&key, gpg(&signer, &["--armor", "--export-secret-keys"]).stdout).unwrap();
    let dist = dir.path().join("dist");
    fs::create_dir(&dist).unwrap();
    fs::write(dist.join("openhello-1-1-x86_64.pkg.tar.zst"), b"package").unwrap();
    fs::write(dist.join("SHA256SUMS"), b"sums").unwrap();

    let out = Command::new(repo().join("scripts/sign-release.sh")).arg(&dist).arg(&key).output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));

    let user = dir.path().join("user");
    fs::create_dir(&user).unwrap();
    fs::set_permissions(&user, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(gpg(&user, &["--import", dist.join("openhello-signing-key.asc").to_str().unwrap()]).status.success());
    let secret = gpg(&user, &["--list-secret-keys"]);
    assert!(secret.stdout.is_empty(), "the published key must not carry the private part");
    for (signature, file) in [("openhello-1-1-x86_64.pkg.tar.zst.sig", "openhello-1-1-x86_64.pkg.tar.zst"), ("SHA256SUMS.asc", "SHA256SUMS")] {
        let verify = gpg(&user, &["--verify", dist.join(signature).to_str().unwrap(), dist.join(file).to_str().unwrap()]);
        assert!(verify.status.success(), "{signature}: {}", String::from_utf8_lossy(&verify.stderr));
    }
    fs::write(dist.join("SHA256SUMS"), b"tampered").unwrap();
    assert!(!gpg(&user, &["--verify", dist.join("SHA256SUMS.asc").to_str().unwrap(), dist.join("SHA256SUMS").to_str().unwrap()]).status.success());
}

// @spec:AC-153
#[test]
fn the_release_refuses_to_publish_unsigned_packages_and_opensuse_installs_without_the_unsigned_flag() {
    let workflow = fs::read_to_string(repo().join(".github/workflows/release.yml")).unwrap();
    assert!(workflow.contains("refusing to release unsigned packages"));
    assert!(!workflow.contains("--allow-unsigned-rpm"));
    assert!(workflow.contains("signed with a key other than the one in KEYS"));
    assert!(!fs::read_to_string(repo().join("README.md")).unwrap().contains("--allow-unsigned-rpm"));
    let nfpm = fs::read_to_string(repo().join("packaging/nfpm.yaml")).unwrap();
    assert_eq!(nfpm.matches("key_file: ${OPENHELLO_SIGNING_KEY}").count(), 2);
}
