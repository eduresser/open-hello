#[path = "../../openhellod/tests/support/fake_sudo.rs"]
mod fake_sudo;

use std::fs;
use std::process::Command;

use fake_sudo::{my_uid, FakeSudo, Reads, Visudo, TUMBLEWEED_DEFAULTS};

const ONLY_APT_UPGRADE: &str = "    (root) /usr/bin/apt-get upgrade";

fn cli(fake: &FakeSudo, args: &[&str]) -> (i32, String, String) {
    let path = format!("{}:{}", fake.dir.path().display(), std::env::var("PATH").unwrap());
    let out = Command::new(env!("CARGO_BIN_EXE_openhello-cli"))
        .arg("admin")
        .args(args)
        .env("PATH", path)
        .output()
        .unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stdout).trim().to_string(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

// @spec:AC-119
#[test]
fn status_own_password_and_restore_round_trip_through_sudo_and_polkit() {
    let fake = FakeSudo::new(TUMBLEWEED_DEFAULTS, Visudo::Accepts, Reads::DropIns);
    let (uid, root) = (my_uid().to_string(), fake.dir.path().to_str().unwrap().to_string());
    let rule = fake.dir.path().join(format!("etc/polkit-1/rules.d/49-openhello-uid{uid}.rules"));
    let status = |fake: &FakeSudo| cli(fake, &["status", &uid, "--root", &root]);
    assert_eq!(status(&fake), (0, "sudo: root-password\npolkit: system-default".into(), String::new()));
    assert_eq!(cli(&fake, &["own-password", &uid, "--root", &root]).1, "sudo: own-password\npolkit: own-password");
    assert!(fake.drop_in(my_uid()).exists());
    assert!(std::fs::read_to_string(&rule).unwrap().contains("\"unix-user:0\""), "root password before, root kept");
    assert_eq!(status(&fake).1, "sudo: own-password\npolkit: own-password");
    assert_eq!(cli(&fake, &["restore", &uid, "--root", &root]).1, "sudo: restored\npolkit: restored");
    assert_eq!(cli(&fake, &["restore", &uid, "--root", &root]).1, "sudo: nothing to restore\npolkit: nothing to restore");
    assert_eq!(status(&fake).1, "sudo: root-password\npolkit: system-default");
}

#[test]
fn a_rejected_drop_in_exits_three_and_leaves_no_file() {
    let fake = FakeSudo::new(TUMBLEWEED_DEFAULTS, Visudo::Rejects, Reads::DropIns);
    let (code, _, stderr) = cli(&fake, &["own-password", &my_uid().to_string(), "--root", fake.dir.path().to_str().unwrap()]);
    assert_eq!(code, 3);
    assert!(stderr.contains("visudo rejected"), "{stderr}");
    assert!(fake.entries().is_empty());
    assert!(!fake.dir.path().join("etc/polkit-1").exists(), "polkit stays untouched when sudo fails");
}

#[test]
fn writing_the_real_directory_requires_root_and_bad_arguments_exit_two() {
    let fake = FakeSudo::new(TUMBLEWEED_DEFAULTS, Visudo::Accepts, Reads::DropIns);
    if my_uid() != 0 {
        let (code, _, stderr) = cli(&fake, &["own-password", &my_uid().to_string()]);
        assert_eq!(code, 3);
        assert!(stderr.contains("requires root"), "{stderr}");
    }
    for args in [vec![], vec!["grant", "1000"], vec!["status"], vec!["status", "ana"], vec!["status", "1000", "--force"]] {
        assert_eq!(cli(&fake, &args).0, 2, "{args:?}");
    }
    assert!(!fs::exists(fake.drop_in_dir()).unwrap());
}

#[test]
fn an_administrator_whose_sudo_already_took_their_own_password_gets_a_polkit_rule_without_root() {
    let fake = FakeSudo::new("    env_reset, use_pty", Visudo::Accepts, Reads::DropIns);
    let (uid, root) = (my_uid().to_string(), fake.dir.path().to_str().unwrap().to_string());
    assert_eq!(cli(&fake, &["own-password", &uid, "--root", &root]).1, "sudo: own-password\npolkit: own-password");
    let rule = fs::read_to_string(fake.dir.path().join(format!("etc/polkit-1/rules.d/49-openhello-uid{uid}.rules"))).unwrap();
    assert!(!rule.contains("unix-user:0"), "{rule}");
    assert!(fake.entries().is_empty(), "no sudo drop-in is needed");
}

// @spec:AC-117
#[test]
fn own_password_refuses_an_account_with_only_a_narrow_sudo_grant_and_writes_nothing() {
    let fake = FakeSudo::with_commands("    env_reset, use_pty", Visudo::Accepts, Reads::DropIns, ONLY_APT_UPGRADE);
    let (uid, root) = (my_uid().to_string(), fake.dir.path().to_str().unwrap().to_string());
    let (code, _, stderr) = cli(&fake, &["own-password", &uid, "--root", &root]);
    assert_eq!(code, 3);
    assert!(stderr.contains("this account is not an administrator"), "{stderr}");
    assert!(fake.entries().is_empty());
    assert!(!fake.dir.path().join("etc/polkit-1").exists());
}

// @spec:AC-118
#[test]
fn own_password_refuses_an_account_with_no_sudo_rights_and_writes_nothing() {
    let fake = FakeSudo::with_commands(TUMBLEWEED_DEFAULTS, Visudo::Accepts, Reads::DropIns, "    (ALL) ALL");
    let (uid, root) = ("4000000001".to_string(), fake.dir.path().to_str().unwrap().to_string());
    let (code, _, stderr) = cli(&fake, &["own-password", &uid, "--root", &root]);
    assert_eq!(code, 3);
    assert!(stderr.contains("this account is not an administrator"), "{stderr}");
    assert!(fake.entries().is_empty());
    assert!(!fake.dir.path().join("etc/polkit-1").exists());
}
