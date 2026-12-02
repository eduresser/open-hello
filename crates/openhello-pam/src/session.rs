use std::path::Path;

const SESSION_DIR: &str = "/run/systemd/sessions";
const USER_DIR: &str = "/run/systemd/users";
const ROOT_UID: u32 = 0;
const DISPLAY_MANAGER_UNIT: &str = "display-manager.service";

#[derive(Debug, PartialEq, Eq)]
pub enum Locality {
    Remote,
    Local,
    Unknown,
}

pub struct Probes<'a> {
    pub rhost: bool,
    pub tty: bool,
    pub env: &'a dyn Fn(&str) -> Option<String>,
    pub cgroup: &'a dyn Fn() -> Option<String>,
    pub session: &'a dyn Fn(&str) -> Option<String>,
    pub user: &'a dyn Fn(&str) -> Option<String>,
    pub sessions: &'a dyn Fn() -> Vec<String>,
    pub display_manager: &'a dyn Fn() -> Option<String>,
}

// AC-100: environment variables and PAM_TTY are caller-supplied on a setuid host and prove
// nothing about where the request comes from; only logind's own record of the caller's session
// (or, failing that, the display-manager's own cgroup with a local greeter shown) counts.
pub fn locate(probes: &Probes) -> Locality {
    if probes.rhost || (probes.env)("SSH_CONNECTION").is_some() {
        return Locality::Remote;
    }
    match logind_session_locality(probes) {
        Some(locality) => locality,
        None if local_greeter_signal(probes) => Locality::Local,
        None => Locality::Unknown,
    }
}

pub fn describe(probes: &Probes) -> String {
    let cgroup = (probes.cgroup)();
    let unit = |cgroup: &Option<String>| {
        cgroup
            .as_deref()
            .and_then(|text| text.trim().rsplit('/').next())
            .unwrap_or("none")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '@'))
            .take(80)
            .collect::<String>()
    };
    let peer = socket_peer_pid(libc::STDIN_FILENO);
    format!(
        "locality cgroup={} peer_pid={} logind={:?} rhost={} tty={}",
        unit(&cgroup),
        peer.map_or("none".to_string(), |pid| pid.to_string()),
        logind_session_locality(probes),
        probes.rhost,
        probes.tty,
    )
}

// AC-102: the greeter-present signal only benefits a process that is itself part of the
// display manager's own cgroup, never an unrelated system service that happens to run while
// a greeter is shown on some seat.
pub fn is_login_manager_helper(probes: &Probes) -> bool {
    local_greeter_signal(probes)
}

fn local_greeter_signal(probes: &Probes) -> bool {
    (probes.cgroup)().is_some_and(|cgroup| is_display_manager_cgroup(&cgroup, (probes.display_manager)().as_deref()))
        && local_greeter_present(probes)
}

// display-manager.service is usually an alias (Fedora, Debian, Arch); cgroups carry the real unit name.
fn is_display_manager_cgroup(cgroup: &str, alias_target: Option<&str>) -> bool {
    cgroup
        .lines()
        .flat_map(|line| line.split('/'))
        .any(|part| part == DISPLAY_MANAGER_UNIT || Some(part) == alias_target)
}

pub fn process_display_manager() -> Option<String> {
    ["/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"]
        .iter()
        .find_map(|dir| std::fs::read_link(Path::new(dir).join(DISPLAY_MANAGER_UNIT)).ok())
        .and_then(|target| target.file_name()?.to_str().map(str::to_string))
        .filter(|unit| {
            unit.ends_with(".service")
                && unit.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@'))
        })
}

fn in_user_tree(cgroup: &str) -> bool {
    session_id(cgroup).is_some()
        || cgroup
            .lines()
            .flat_map(|line| line.split('/'))
            .any(|part| part.starts_with("user-") && part.ends_with(".slice"))
}

// polkit 126+ runs its agent helper as a socket-activated system service; the agent on the
// other end of stdin lives in the requesting session, so its cgroup is the one to judge.
pub fn requester_cgroup(own: Option<String>, peer: impl FnOnce() -> Option<String>) -> Option<String> {
    match own {
        Some(own) if in_user_tree(&own) => Some(own),
        own => peer().filter(|cgroup| in_user_tree(cgroup)).or(own),
    }
}

pub fn socket_peer_pid(fd: i32) -> Option<i32> {
    peer_credentials(fd).map(|c| c.pid)
}

pub fn socket_peer_uid(fd: i32) -> Option<u32> {
    peer_credentials(fd).map(|c| c.uid)
}

fn peer_credentials(fd: i32) -> Option<libc::ucred> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut credentials as *mut libc::ucred).cast(), &mut length)
    };
    (rc == 0 && credentials.pid > 0).then_some(credentials)
}

// Setuid (sudo): ruid is the invoker. Unprivileged (interactive service): ruid==euid, trust it.
// Fully root (polkit-agent-helper-1, socket-activated): identify the peer on stdin, if any.
pub fn requester_uid(ruid: u32, euid: u32, stdin_peer: impl FnOnce() -> Option<u32>) -> Option<u32> {
    if ruid != euid || euid != ROOT_UID {
        Some(ruid)
    } else {
        stdin_peer()
    }
}

// No peer on stdin means a root-run sign-in service (locker, login manager) speaking for its own
// session owner (AC-099): nothing to bind against, so the request is not refused on this basis.
pub fn same_account(requester: Option<u32>, target: u32) -> bool {
    match requester {
        Some(uid) if uid != ROOT_UID => uid == target,
        _ => true,
    }
}

fn local_greeter_present(probes: &Probes) -> bool {
    (probes.sessions)().iter().any(|text| {
        let has = |entry: &str| text.lines().any(|line| line.trim() == entry);
        has("CLASS=greeter") && has("REMOTE=0")
    })
}

// AC-101: the owner having any Remote=yes session open elsewhere refuses the face for that
// uid outright, independent of whether the current request's own locality looks fine.
pub fn remote_session_open(probes: &Probes, uid: u32) -> bool {
    let uid_line = format!("UID={uid}");
    (probes.sessions)().iter().any(|text| {
        let has = |entry: &str| text.lines().any(|line| line.trim() == entry);
        has(&uid_line) && has("REMOTE=1")
    })
}

// AC-100: local requires logind's own verdict for the caller's session (Remote=no, Active=yes,
// on a seat); Remote=yes always wins regardless of Active/Seat.
fn logind_session_locality(probes: &Probes) -> Option<Locality> {
    let cgroup = (probes.cgroup)()?;
    let id = session_id(&cgroup).or_else(|| display_session_id(&cgroup, probes))?;
    let text = (probes.session)(&id)?;
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    if field("REMOTE=").map(|value| value != "0")? {
        return Some(Locality::Remote);
    }
    let active = field("ACTIVE=").is_some_and(|value| value != "0");
    let seated = field("SEAT=").is_some_and(|value| !value.is_empty());
    (active && seated).then_some(Locality::Local)
}

fn session_id(cgroup: &str) -> Option<String> {
    cgroup
        .lines()
        .flat_map(|line| line.split('/'))
        .find_map(|part| part.strip_prefix("session-")?.strip_suffix(".scope"))
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(str::to_string)
}

fn display_session_id(cgroup: &str, probes: &Probes) -> Option<String> {
    let uid = cgroup
        .lines()
        .flat_map(|line| line.split('/'))
        .find_map(|part| part.strip_prefix("user-")?.strip_suffix(".slice"))
        .filter(|uid| !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()))?;
    (probes.user)(uid)?
        .lines()
        .find_map(|line| line.strip_prefix("DISPLAY="))
        .map(str::trim)
        .filter(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(str::to_string)
}

pub fn process_env(name: &str) -> Option<String> {
    std::env::var_os(name).map(|v| v.to_string_lossy().into_owned())
}

pub fn process_cgroup() -> Option<String> {
    requester_cgroup(std::fs::read_to_string("/proc/self/cgroup").ok(), || {
        peer_cgroup(libc::STDIN_FILENO)
    })
}

// AC-104: while a pidfd stays open the kernel will not recycle its pid, so translating it to a
// pid and reading /proc/<pid>/cgroup before closing it cannot land on an unrelated process that
// reused the original pid. SO_PEERPIDFD needs Linux 6.5+; older kernels fall back to a recheck.
fn peer_cgroup(fd: i32) -> Option<String> {
    match peer_pidfd(fd) {
        Some(pidfd) => {
            let cgroup = pidfd_pid(pidfd).and_then(real_cgroup);
            unsafe { libc::close(pidfd) };
            cgroup
        }
        None => socket_peer_pid(fd).and_then(pid_cgroup_rechecked),
    }
}

fn peer_pidfd(fd: i32) -> Option<i32> {
    let mut pidfd: libc::c_int = -1;
    let mut length = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&mut pidfd as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    (rc == 0 && pidfd >= 0).then_some(pidfd)
}

fn pidfd_pid(pidfd: i32) -> Option<i32> {
    std::fs::read_to_string(format!("/proc/self/fdinfo/{pidfd}"))
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("Pid:"))
        .and_then(|value| value.trim().parse().ok())
}

fn real_stat(pid: i32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()
}

fn real_cgroup(pid: i32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()
}

fn pid_cgroup_rechecked(pid: i32) -> Option<String> {
    cgroup_via_recheck(pid, &real_stat, &real_cgroup)
}

// No pidfd: compare the process's start time (stat field 22, stable across its lifetime) before
// and after the cgroup read, refusing instead of granting when the pid turns out to have changed
// identity in between (AC-104's minimum fallback).
fn cgroup_via_recheck(
    pid: i32,
    stat: &dyn Fn(i32) -> Option<String>,
    cgroup: &dyn Fn(i32) -> Option<String>,
) -> Option<String> {
    let before = start_time(&stat(pid)?)?.to_string();
    let text = cgroup(pid)?;
    let after = start_time(&stat(pid)?)?.to_string();
    (before == after).then_some(text)
}

fn start_time(stat: &str) -> Option<&str> {
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)
}

pub fn process_session(id: &str) -> Option<String> {
    std::fs::read_to_string(Path::new(SESSION_DIR).join(id)).ok()
}

pub fn process_sessions() -> Vec<String> {
    std::fs::read_dir(SESSION_DIR)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry.file_name().to_str().is_some_and(|name| {
                !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric())
            })
        })
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .collect()
}

pub fn process_user(uid: &str) -> Option<String> {
    std::fs::read_to_string(Path::new(USER_DIR).join(uid)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy)]
    struct Case<'a> {
        env: &'a [(&'a str, &'a str)],
        cgroup: Option<&'a str>,
        session: Option<&'a str>,
        user: Option<&'a str>,
        sessions: &'a [&'a str],
        rhost: bool,
        tty: bool,
        display_manager: Option<&'a str>,
    }

    const SESSION_CGROUP: &str = "0::/user.slice/user-1000.slice/session-7.scope\n";

    fn run(case: Case) -> Locality {
        let env = |name: &str| {
            case.env
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        };
        let cgroup = || case.cgroup.map(str::to_string);
        let session = |id: &str| {
            assert_eq!(id, "7");
            case.session.map(str::to_string)
        };
        let user = |uid: &str| {
            assert_eq!(uid, "1000");
            case.user.map(str::to_string)
        };
        let sessions = || case.sessions.iter().map(|s| s.to_string()).collect();
        let display_manager = || case.display_manager.map(str::to_string);
        locate(&Probes {
            sessions: &sessions,
            display_manager: &display_manager,
            rhost: case.rhost,
            tty: case.tty,
            env: &env,
            cgroup: &cgroup,
            session: &session,
            user: &user,
        })
    }

    const NOTHING: Case = Case {
        env: &[],
        cgroup: None,
        session: None,
        user: None,
        sessions: &[],
        rhost: false,
        tty: false,
        display_manager: None,
    };

    // @covers:AC-028-pam-local-session
    #[test]
    fn a_process_with_no_session_signal_is_not_local() {
        assert_eq!(run(NOTHING), Locality::Unknown);
        let cron = Case {
            cgroup: Some("0::/system.slice/cron.service\n"),
            ..NOTHING
        };
        assert_eq!(run(cron), Locality::Unknown);
    }

    // @spec:AC-100
    #[test]
    fn no_environment_variable_or_tty_makes_a_session_local_on_its_own() {
        for env in [
            &[("WAYLAND_SOCKET", "3")][..],
            &[("WAYLAND_DISPLAY", "wayland-0")],
            &[("DISPLAY", ":0")],
            &[("XDG_SESSION_TYPE", "wayland")],
            &[("XDG_SESSION_TYPE", "x11")],
            &[("XDG_SESSION_TYPE", "mir")],
            &[("XDG_SESSION_TYPE", "tty")],
            &[("XDG_SESSION_TYPE", "unspecified")],
        ] {
            assert_eq!(run(Case { env, ..NOTHING }), Locality::Unknown, "{env:?}");
        }
        let tty = Case {
            tty: true,
            ..NOTHING
        };
        assert_eq!(run(tty), Locality::Unknown);
        let graphical_env_but_no_logind_session = Case {
            env: &[("DISPLAY", ":0"), ("XDG_SESSION_TYPE", "wayland")],
            tty: true,
            cgroup: Some(SESSION_CGROUP),
            session: None,
            ..NOTHING
        };
        assert_eq!(
            run(graphical_env_but_no_logind_session),
            Locality::Unknown
        );
    }

    // @spec:AC-100
    #[test]
    fn only_a_logind_session_with_remote_no_active_yes_and_a_seat_is_local() {
        let complete = Case {
            cgroup: Some(SESSION_CGROUP),
            session: Some("USER=1000\nREMOTE=0\nACTIVE=1\nSEAT=seat0\n"),
            ..NOTHING
        };
        assert_eq!(run(complete), Locality::Local);

        let missing_active = Case {
            cgroup: Some(SESSION_CGROUP),
            session: Some("REMOTE=0\nSEAT=seat0\n"),
            ..NOTHING
        };
        assert_eq!(run(missing_active), Locality::Unknown);

        let missing_seat = Case {
            cgroup: Some(SESSION_CGROUP),
            session: Some("REMOTE=0\nACTIVE=1\n"),
            ..NOTHING
        };
        assert_eq!(run(missing_seat), Locality::Unknown);

        let empty_seat = Case {
            cgroup: Some(SESSION_CGROUP),
            session: Some("REMOTE=0\nACTIVE=1\nSEAT=\n"),
            ..NOTHING
        };
        assert_eq!(run(empty_seat), Locality::Unknown);

        let inactive = Case {
            cgroup: Some(SESSION_CGROUP),
            session: Some("REMOTE=0\nACTIVE=0\nSEAT=seat0\n"),
            ..NOTHING
        };
        assert_eq!(run(inactive), Locality::Unknown);

        let remote = Case {
            cgroup: Some(SESSION_CGROUP),
            session: Some("REMOTE=1\nACTIVE=1\nSEAT=seat0\n"),
            ..NOTHING
        };
        assert_eq!(run(remote), Locality::Remote);

        let remote_without_active_or_seat = Case {
            cgroup: Some(SESSION_CGROUP),
            session: Some("REMOTE=1\n"),
            ..NOTHING
        };
        assert_eq!(run(remote_without_active_or_seat), Locality::Remote);
    }

    // @spec:AC-100
    #[test]
    fn ssh_wins_over_an_inherited_display_and_a_fully_local_session_file() {
        let case = Case {
            env: &[
                ("SSH_CONNECTION", "10.0.0.1 22 10.0.0.2 22"),
                ("DISPLAY", ":0"),
            ],
            cgroup: Some(SESSION_CGROUP),
            session: Some("REMOTE=0\nACTIVE=1\nSEAT=seat0\n"),
            ..NOTHING
        };
        assert_eq!(run(case), Locality::Remote);
        let rhost = Case {
            rhost: true,
            tty: true,
            ..NOTHING
        };
        assert_eq!(run(rhost), Locality::Remote);
    }

    // @spec:AC-100
    #[test]
    fn an_unreadable_session_file_or_cgroup_leaves_locality_unknown_with_no_environment_fallback() {
        let unreadable_session = Case {
            env: &[("WAYLAND_SOCKET", "3")],
            cgroup: Some(SESSION_CGROUP),
            session: None,
            ..NOTHING
        };
        assert_eq!(run(unreadable_session), Locality::Unknown);
        let no_cgroup = Case {
            env: &[("XDG_SESSION_TYPE", "x11")],
            ..NOTHING
        };
        assert_eq!(run(no_cgroup), Locality::Unknown);
    }

    const SERVICE_CGROUP: &str =
        "0::/user.slice/user-1000.slice/user@1000.service/background.slice/polkit-agent.service\n";

    // @covers:AC-028-pam-local-session
    #[test]
    fn a_user_service_has_no_session_scope_so_the_users_display_session_decides() {
        let local = Case {
            cgroup: Some(SERVICE_CGROUP),
            user: Some("NAME=eduresser\nDISPLAY=7\n"),
            session: Some("REMOTE=0\nACTIVE=1\nSEAT=seat0\n"),
            ..NOTHING
        };
        assert_eq!(run(local), Locality::Local);
        let remote = Case {
            cgroup: Some(SERVICE_CGROUP),
            user: Some("DISPLAY=7\n"),
            session: Some("REMOTE=1\n"),
            ..NOTHING
        };
        assert_eq!(run(remote), Locality::Remote);
        for user in [
            None,
            Some("NAME=eduresser\n"),
            Some("DISPLAY=\n"),
            Some("DISPLAY=../x\n"),
        ] {
            let unknown = Case {
                cgroup: Some(SERVICE_CGROUP),
                user,
                session: Some("REMOTE=0\nACTIVE=1\nSEAT=seat0\n"),
                ..NOTHING
            };
            assert_eq!(run(unknown), Locality::Unknown, "{user:?}");
        }
        let system = Case {
            cgroup: Some("0::/system.slice/cron.service\n"),
            user: Some("DISPLAY=7\n"),
            session: Some("REMOTE=0\nACTIVE=1\nSEAT=seat0\n"),
            ..NOTHING
        };
        assert_eq!(run(system), Locality::Unknown);
    }

    // @covers:AC-028-pam-local-session
    #[test]
    fn session_ids_are_taken_only_from_a_session_scope_component() {
        assert_eq!(session_id(SESSION_CGROUP).as_deref(), Some("7"));
        assert_eq!(session_id("0::/system.slice/cron.service"), None);
        assert_eq!(session_id("0::/x/session-..%2f.scope"), None);
        assert_eq!(session_id("0::/x/session-.scope"), None);
    }

    const GREETER_CGROUP: &str = "0::/system.slice/display-manager.service\n";

    // @spec:AC-102
    #[test]
    fn a_login_manager_helper_is_local_when_logind_has_a_local_greeter_session() {
        let greeter = Case {
            cgroup: Some(GREETER_CGROUP),
            sessions: &[
                "CLASS=user\nREMOTE=0\n",
                "CLASS=greeter\nSEAT=seat0\nREMOTE=0\n",
            ],
            ..NOTHING
        };
        assert_eq!(run(greeter), Locality::Local);
    }

    // @spec:AC-102
    #[test]
    fn a_greeter_session_does_not_make_remote_or_unrelated_processes_local() {
        let remote_greeter = Case {
            cgroup: Some(GREETER_CGROUP),
            sessions: &["CLASS=greeter\nREMOTE=1\n"],
            ..NOTHING
        };
        assert_eq!(run(remote_greeter), Locality::Unknown);
        let user_only = Case {
            cgroup: Some(GREETER_CGROUP),
            sessions: &["CLASS=user\nREMOTE=0\n"],
            ..NOTHING
        };
        assert_eq!(run(user_only), Locality::Unknown);
        let ssh = Case {
            env: &[("SSH_CONNECTION", "10.0.0.1 22 10.0.0.2 22")],
            sessions: &["CLASS=greeter\nREMOTE=0\n"],
            ..NOTHING
        };
        assert_eq!(run(ssh), Locality::Remote);
        // The vulnerability this AC closes: a service with its own system-unit cgroup (not
        // user-tree, not display-manager.service) must stay Unknown even though a local
        // greeter is shown on some seat, e.g. an xrdp-sesman or cups process running at the
        // same time the desk's greeter is up.
        let unrelated_system_service = Case {
            cgroup: Some("0::/system.slice/xrdp-sesman.service\n"),
            sessions: &["CLASS=greeter\nREMOTE=0\n"],
            ..NOTHING
        };
        assert_eq!(run(unrelated_system_service), Locality::Unknown);
    }

    // @spec:AC-102
    #[test]
    fn the_login_manager_helper_is_outside_every_user_session_and_every_unrelated_service_with_a_local_greeter()
    {
        let greeters: &[&str] = &["CLASS=greeter\nREMOTE=0\n"];
        let helper = Case {
            cgroup: Some(GREETER_CGROUP),
            sessions: greeters,
            ..NOTHING
        };
        assert!(helper_of(helper));
        for cgroup in [
            Some(SESSION_CGROUP),
            Some(SERVICE_CGROUP),
            Some("0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.scope\n"),
            Some("0::/system.slice/cron.service\n"),
            Some("0::/system.slice/xrdp-sesman.service\n"),
            None,
        ] {
            let other = Case {
                cgroup,
                sessions: greeters,
                ..NOTHING
            };
            assert!(!helper_of(other), "{cgroup:?}");
        }
        let no_greeter = Case {
            cgroup: Some(GREETER_CGROUP),
            ..NOTHING
        };
        assert!(!helper_of(no_greeter));
    }

    // @spec:AC-102
    #[test]
    fn a_login_manager_behind_the_display_manager_alias_is_recognised_by_its_real_unit() {
        let greeters: &[&str] = &["CLASS=greeter\nREMOTE=0\n"];
        let plasmalogin = Case {
            cgroup: Some("0::/system.slice/plasmalogin.service\n"),
            sessions: greeters,
            display_manager: Some("plasmalogin.service"),
            ..NOTHING
        };
        assert!(helper_of(plasmalogin));
        assert_eq!(run(plasmalogin), Locality::Local);
        let other_dm_enabled = Case { display_manager: Some("sddm.service"), ..plasmalogin };
        assert!(!helper_of(other_dm_enabled));
        let no_alias = Case { display_manager: None, ..plasmalogin };
        assert!(!helper_of(no_alias));
        let no_greeter = Case { sessions: &[], ..plasmalogin };
        assert!(!helper_of(no_greeter));
    }

    fn helper_of(case: Case) -> bool {
        let env = |_: &str| None;
        let cgroup = || case.cgroup.map(str::to_string);
        let session = |_: &str| None;
        let user = |_: &str| None;
        let sessions = || case.sessions.iter().map(|s| s.to_string()).collect();
        let display_manager = || case.display_manager.map(str::to_string);
        is_login_manager_helper(&Probes {
            display_manager: &display_manager,
            rhost: false,
            tty: false,
            env: &env,
            cgroup: &cgroup,
            session: &session,
            user: &user,
            sessions: &sessions,
        })
    }

    const HELPER_CGROUP: &str = "0::/system.slice/system-polkit\\x2dagent\\x2dhelper.slice/polkit-agent-helper@3-1234-1000.service\n";

    // @covers:AC-028-pam-local-session
    #[test]
    fn a_socket_activated_polkit_helper_is_judged_by_the_session_of_the_agent_it_serves() {
        let agent = Some(SERVICE_CGROUP.to_string());
        assert_eq!(requester_cgroup(Some(HELPER_CGROUP.into()), || agent.clone()), agent);
        assert_eq!(requester_cgroup(Some(SESSION_CGROUP.into()), || panic!("own session wins")), Some(SESSION_CGROUP.into()));
        assert_eq!(requester_cgroup(Some(HELPER_CGROUP.into()), || None), Some(HELPER_CGROUP.into()));
        let system_peer = Some("0::/system.slice/cron.service\n".to_string());
        assert_eq!(requester_cgroup(Some(HELPER_CGROUP.into()), || system_peer), Some(HELPER_CGROUP.into()));
        assert_eq!(requester_cgroup(None, || agent.clone()), agent);
    }

    #[test]
    fn the_peer_of_a_unix_socket_is_the_process_on_the_other_end_and_other_fds_have_none() {
        use std::os::fd::AsRawFd;
        let (left, _right) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(socket_peer_pid(left.as_raw_fd()), Some(std::process::id() as i32));
        assert_eq!(socket_peer_uid(left.as_raw_fd()), Some(unsafe { libc::getuid() }));
        let file = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(socket_peer_pid(file.as_raw_fd()), None);
        assert_eq!(socket_peer_pid(-1), None);
    }

    // @covers:AC-096-requester-resolution
    #[test]
    fn a_setuid_caller_is_identified_by_its_real_uid_without_consulting_the_peer() {
        assert_eq!(
            requester_uid(1000, 0, || panic!("setuid never needs the peer")),
            Some(1000)
        );
    }

    // @covers:AC-098-requester-resolution
    #[test]
    fn an_unprivileged_caller_is_identified_by_its_own_uid() {
        assert_eq!(
            requester_uid(1000, 1000, || panic!("unprivileged never needs the peer")),
            Some(1000)
        );
    }

    // @spec:AC-099
    #[test]
    fn a_fully_root_caller_with_no_stdin_peer_resolves_to_no_requester_and_is_not_bound() {
        assert_eq!(requester_uid(0, 0, || None), None);
        assert!(same_account(None, 1000));
    }

    #[test]
    fn a_fully_root_caller_with_a_stdin_peer_is_identified_by_that_peer() {
        assert_eq!(requester_uid(0, 0, || Some(2000)), Some(2000));
    }

    // @covers:AC-096-same-account
    #[test]
    fn same_account_rejects_a_non_root_requester_for_a_different_target() {
        assert!(!same_account(Some(1000), 1001));
        assert!(same_account(Some(1000), 1000));
    }

    #[test]
    fn same_account_treats_a_root_requester_like_no_requester() {
        assert!(same_account(Some(0), 1000));
    }

    fn remote_open(sessions: &[&str], uid: u32) -> bool {
        let env = |_: &str| None;
        let cgroup = || None;
        let session = |_: &str| None;
        let user = |_: &str| None;
        let sessions = || sessions.iter().map(|s| s.to_string()).collect();
        let display_manager = || None;
        remote_session_open(
            &Probes {
                display_manager: &display_manager,
                rhost: false,
                tty: false,
                env: &env,
                cgroup: &cgroup,
                session: &session,
                user: &user,
                sessions: &sessions,
            },
            uid,
        )
    }

    // @spec:AC-101
    #[test]
    fn a_remote_session_open_for_the_target_uid_is_detected_regardless_of_other_sessions() {
        let sessions = [
            "UID=1000\nREMOTE=0\n",
            "UID=1000\nREMOTE=1\n",
            "UID=2000\nREMOTE=0\n",
        ];
        assert!(remote_open(&sessions, 1000));
        assert!(!remote_open(&sessions, 2000));
        assert!(!remote_open(&sessions, 3000));
    }

    // @spec:AC-101
    #[test]
    fn no_remote_session_for_the_target_uid_means_the_veto_does_not_fire() {
        assert!(!remote_open(&["UID=1000\nREMOTE=0\n", "UID=2000\nREMOTE=1\n"], 1000));
        assert!(!remote_open(&[], 1000));
    }

    fn fake_stat(starttime: u64) -> String {
        format!("1 (sh) S {}{starttime} 0 0", "0 ".repeat(18))
    }

    // @spec:AC-104
    #[test]
    fn the_cgroup_is_refused_when_the_process_identity_changes_between_the_two_proc_reads() {
        assert_eq!(start_time(&fake_stat(12345)), Some("12345"));
        let same_pid = |_pid: i32| Some(fake_stat(12345));
        let changed_pid = {
            let call = std::cell::Cell::new(0);
            move |_pid: i32| {
                let n = call.get();
                call.set(n + 1);
                Some(fake_stat(if n == 0 { 12345 } else { 99999 }))
            }
        };
        let cgroup = |_pid: i32| Some("0::/user.slice/user-1000.slice/session-7.scope\n".to_string());

        assert_eq!(
            cgroup_via_recheck(1, &same_pid, &cgroup).as_deref(),
            Some("0::/user.slice/user-1000.slice/session-7.scope\n")
        );
        assert_eq!(cgroup_via_recheck(1, &changed_pid, &cgroup), None);

        let gone = |_pid: i32| None;
        assert_eq!(cgroup_via_recheck(1, &gone, &cgroup), None);
        let no_cgroup = |_pid: i32| None;
        assert_eq!(cgroup_via_recheck(1, &same_pid, &no_cgroup), None);
    }

    #[test]
    fn start_time_is_read_past_the_parenthesised_command_whatever_it_contains() {
        assert_eq!(
            start_time("4242 (sh (weird) name) S 1 1 1 0 -1 4 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0"),
            Some("777")
        );
        assert_eq!(start_time("no-parens-here"), None);
    }

    // @spec:AC-104
    #[test]
    fn a_pidfd_obtained_from_a_live_unix_socket_peer_resolves_to_the_connecting_process() {
        use std::os::fd::AsRawFd;
        let (left, _right) = std::os::unix::net::UnixStream::pair().unwrap();
        match peer_pidfd(left.as_raw_fd()) {
            Some(pidfd) => {
                let pid = pidfd_pid(pidfd).expect("a live pidfd must resolve to a pid");
                assert_eq!(pid, std::process::id() as i32);
                assert!(real_cgroup(pid).is_some());
                unsafe { libc::close(pidfd) };
            }
            None => {
                eprintln!("SO_PEERPIDFD unsupported on this kernel (needs Linux 6.5+); skipping");
            }
        }
        let file = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(peer_pidfd(file.as_raw_fd()), None);
    }
}
