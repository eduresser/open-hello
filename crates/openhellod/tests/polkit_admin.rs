use std::fs;
use std::os::unix::fs::PermissionsExt;

use openhellod::polkit_admin::{admin_rule, PolkitAdminStore};

fn my_uid() -> u32 {
    unsafe { libc::getuid() }
}

fn my_name() -> String {
    let out = std::process::Command::new("id").arg("-un").output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn the_rule_makes_only_that_user_and_uid_their_own_administrator_and_can_keep_root_as_a_choice() {
    assert_eq!(
        admin_rule("ana", 1000, false),
        "polkit.addAdminRule(function(action, subject) {\n    if (subject.user == \"ana\" && polkit.spawn([\"id\", \"-u\", \"ana\"]).trim() == \"1000\") {\n        return [\"unix-user:ana\"];\n    }\n});\n"
    );
    assert_eq!(
        admin_rule("ana", 1000, true),
        "polkit.addAdminRule(function(action, subject) {\n    if (subject.user == \"ana\" && polkit.spawn([\"id\", \"-u\", \"ana\"]).trim() == \"1000\") {\n        return [\"unix-user:ana\", \"unix-user:0\"];\n    }\n});\n"
    );
}

#[test]
fn the_rule_is_written_before_the_distro_default_readable_by_polkitd_and_removed_on_restore() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("polkit-1/rules.d");
    let store = PolkitAdminStore::new(&rules);
    assert!(!store.is_own(my_uid()));
    store.use_own_identity(my_uid(), true).unwrap();
    store.use_own_identity(my_uid(), false).unwrap();
    let path = rules.join(format!("49-openhello-uid{}.rules", my_uid()));
    assert_eq!(fs::read_to_string(&path).unwrap(), admin_rule(&my_name(), my_uid(), false));
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644);
    assert_eq!(fs::metadata(&rules).unwrap().permissions().mode() & 0o777, 0o755);
    assert_eq!(fs::read_dir(&rules).unwrap().count(), 1, "no staging file is left behind");
    assert!(store.is_own(my_uid()));
    assert_eq!(store.restore(my_uid()), Ok(true));
    assert_eq!(store.restore(my_uid()), Ok(false));
    assert!(!store.is_own(my_uid()));
}

#[test]
fn a_uid_without_an_account_gets_no_rule() {
    let dir = tempfile::tempdir().unwrap();
    let store = PolkitAdminStore::new(dir.path());
    let error = store.use_own_identity(4_000_000_000, true).unwrap_err();
    assert!(error.contains("no plain user name"), "{error}");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

// @spec:AC-121
#[test]
fn the_rule_checks_both_name_and_uid_so_a_reused_name_with_a_different_uid_does_not_match() {
    let rule = admin_rule("bob", 1001, false);
    assert!(rule.contains("subject.user == \"bob\""));
    assert!(rule.contains("polkit.spawn([\"id\", \"-u\", \"bob\"]).trim() == \"1001\""));
}

// @spec:AC-122
#[test]
fn prune_stale_removes_rules_whose_uid_no_longer_resolves_to_an_account() {
    let dir = tempfile::tempdir().unwrap();
    let rules = dir.path().join("polkit-1/rules.d");
    let store = PolkitAdminStore::new(&rules);
    store.use_own_identity(my_uid(), false).unwrap();
    fs::create_dir_all(&rules).unwrap();
    let stale = rules.join("49-openhello-uid4000000000.rules");
    fs::write(&stale, admin_rule("ghost", 4_000_000_000, false)).unwrap();
    assert_eq!(store.prune_stale(), vec![4_000_000_000]);
    assert!(!stale.exists());
    assert!(store.is_own(my_uid()));
}
