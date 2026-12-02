use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

use zbus::zvariant::Value;

use crate::polkit::{ALLOW_USER_INTERACTION, POLKIT_INTERFACE, POLKIT_NAME, POLKIT_PATH};
use crate::polkit_admin::PolkitAdminStore;
use crate::sudo_policy::{SudoPolicy, SudoPolicyStore};

pub const OP_STATUS: u8 = 1;
pub const OP_USE_OWN: u8 = 2;
pub const OP_RESTORE: u8 = 3;
pub const OP_CHECK_AUTH: u8 = 4;

pub const STATUS_REFUSED: u8 = 0;
pub const STATUS_OK: u8 = 1;
pub const STATUS_NOT_ADMIN: u8 = 2;
pub const STATUS_FAILED: u8 = 3;
pub const STATUS_AUTHORIZED: u8 = 4;
pub const STATUS_DENIED: u8 = 5;

pub const SWITCHED_POLICY: &str = "switched";
pub const DEFAULT_SOCKET: &str = "/run/openhello/admin.sock";

const MAX_PAYLOAD: usize = 256;
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
pub struct AdminHelperConfig {
    pub path: PathBuf,
    pub allowed_uid: u32,
    pub expected_exe: Option<PathBuf>,
}

pub struct AdminHelperSocket {
    path: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl AdminHelperSocket {
    pub fn bind(sudo: Arc<SudoPolicyStore>, admin: Arc<PolkitAdminStore>, config: AdminHelperConfig) -> Result<Self, String> {
        if config.path.exists() {
            fs::remove_file(&config.path).map_err(|e| format!("cannot replace {}: {e}", config.path.display()))?;
        }
        let listener = UnixListener::bind(&config.path).map_err(|e| format!("cannot bind {}: {e}", config.path.display()))?;
        fs::set_permissions(&config.path, fs::Permissions::from_mode(0o660)).map_err(|e| format!("cannot secure {}: {e}", config.path.display()))?;
        let path = config.path.clone();
        Ok(Self::serve(listener, sudo, admin, config, Some(path)))
    }

    pub fn serve(
        listener: UnixListener,
        sudo: Arc<SudoPolicyStore>,
        admin: Arc<PolkitAdminStore>,
        config: AdminHelperConfig,
        unlink_on_drop: Option<PathBuf>,
    ) -> Self {
        Self::serve_with_check_auth(listener, sudo, admin, check_auth, config, unlink_on_drop)
    }

    fn serve_with_check_auth(
        listener: UnixListener,
        sudo: Arc<SudoPolicyStore>,
        admin: Arc<PolkitAdminStore>,
        check_auth_fn: CheckAuthFn,
        config: AdminHelperConfig,
        unlink_on_drop: Option<PathBuf>,
    ) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let config = Arc::new(config);
        let thread = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(stream) = stream {
                        let sudo = sudo.clone();
                        let admin = admin.clone();
                        let config = config.clone();
                        std::thread::spawn(move || serve_connection(&sudo, &admin, check_auth_fn, &config, stream));
                    }
                }
            })
        };
        Self { path: unlink_on_drop, stop, thread: Some(thread) }
    }
}

impl Drop for AdminHelperSocket {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(path) = &self.path {
            let _ = UnixStream::connect(path);
            if let Some(thread) = self.thread.take() {
                let _ = thread.join();
            }
            let _ = fs::remove_file(path);
        } else if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

type CheckAuthFn = fn(&str, &str) -> (u8, String);

fn serve_connection(sudo: &SudoPolicyStore, admin: &PolkitAdminStore, check_auth_fn: CheckAuthFn, config: &AdminHelperConfig, mut stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    if !peer_allowed(&stream, config) {
        let _ = stream.write_all(&[STATUS_REFUSED, 0, 0]);
        return;
    }
    while let Some((op, payload)) = read_frame(&mut stream) {
        let (status, message) = dispatch(sudo, admin, check_auth_fn, op, &payload);
        if write_frame(&mut stream, status, message.as_bytes()).is_err() {
            return;
        }
    }
}

fn malformed() -> (u8, String) {
    (STATUS_REFUSED, "malformed request".to_string())
}

fn dispatch(sudo: &SudoPolicyStore, admin: &PolkitAdminStore, check_auth_fn: CheckAuthFn, op: u8, payload: &[u8]) -> (u8, String) {
    match op {
        OP_STATUS => decode_uid(payload).map_or_else(malformed, |uid| (STATUS_OK, status_policy(sudo, uid))),
        OP_USE_OWN => decode_uid(payload).map_or_else(malformed, |uid| use_own(sudo, admin, uid)),
        OP_RESTORE => decode_uid(payload).map_or_else(malformed, |uid| restore(sudo, admin, uid)),
        OP_CHECK_AUTH => decode_check_auth(payload).map_or_else(malformed, |(_uid, action_id, bus_name)| check_auth_fn(&action_id, &bus_name)),
        _ => (STATUS_REFUSED, "unknown operation".to_string()),
    }
}

fn check_auth(action_id: &str, bus_name: &str) -> (u8, String) {
    let system = match zbus::blocking::Connection::system() {
        Ok(system) => system,
        Err(e) => return (STATUS_FAILED, format!("cannot reach the system bus: {e}")),
    };
    let subject = ("system-bus-name", HashMap::from([("name", Value::from(bus_name))]));
    let details: HashMap<&str, &str> = HashMap::new();
    let reply = match system.call_method(
        Some(POLKIT_NAME),
        POLKIT_PATH,
        Some(POLKIT_INTERFACE),
        "CheckAuthorization",
        &(subject, action_id, details, ALLOW_USER_INTERACTION, ""),
    ) {
        Ok(reply) => reply,
        Err(e) => return (STATUS_FAILED, format!("polkit CheckAuthorization failed: {e}")),
    };
    match reply.body().deserialize::<(bool, bool, HashMap<String, String>)>() {
        Ok((true, _, _)) => (STATUS_AUTHORIZED, String::new()),
        Ok((false, _, _)) => (STATUS_DENIED, String::new()),
        Err(e) => (STATUS_FAILED, format!("unexpected polkit reply: {e}")),
    }
}

fn status_policy(sudo: &SudoPolicyStore, uid: u32) -> String {
    match sudo.detect(uid) {
        SudoPolicy::OwnPassword if sudo.is_switched(uid) => SWITCHED_POLICY.to_string(),
        policy => policy.as_str().to_string(),
    }
}

fn use_own(sudo: &SudoPolicyStore, admin: &PolkitAdminStore, uid: u32) -> (u8, String) {
    if !sudo.is_full_administrator(uid) {
        return (STATUS_NOT_ADMIN, "this account is not an administrator".to_string());
    }
    let before = sudo.detect(uid);
    let policy = match sudo.use_own_password(uid) {
        Ok(policy) => policy,
        Err(reason) => return (STATUS_FAILED, reason),
    };
    if let Err(reason) = admin.use_own_identity(uid, before != SudoPolicy::OwnPassword) {
        if before == SudoPolicy::RootPassword {
            let _ = sudo.restore(uid);
        }
        return (STATUS_FAILED, reason);
    }
    (STATUS_OK, policy.as_str().to_string())
}

fn restore(sudo: &SudoPolicyStore, admin: &PolkitAdminStore, uid: u32) -> (u8, String) {
    let (sudo_result, admin_result) = (sudo.restore(uid), admin.restore(uid));
    match (&sudo_result, &admin_result) {
        (Ok(_), Ok(_)) => (STATUS_OK, sudo.detect(uid).as_str().to_string()),
        _ => {
            let reason = sudo_result.err().into_iter().chain(admin_result.err()).collect::<Vec<_>>().join("; ");
            (STATUS_FAILED, reason)
        }
    }
}

fn decode_uid(payload: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(payload.try_into().ok()?))
}

fn decode_check_auth(payload: &[u8]) -> Option<(u32, String, String)> {
    let uid = u32::from_be_bytes(payload.get(0..4)?.try_into().ok()?);
    let mut cursor = 4usize;
    let action_len = *payload.get(cursor)? as usize;
    cursor += 1;
    let action_id = String::from_utf8(payload.get(cursor..cursor + action_len)?.to_vec()).ok()?;
    cursor += action_len;
    let bus_len = *payload.get(cursor)? as usize;
    cursor += 1;
    let bus_name = String::from_utf8(payload.get(cursor..cursor + bus_len)?.to_vec()).ok()?;
    cursor += bus_len;
    (cursor == payload.len()).then_some((uid, action_id, bus_name))
}

fn read_frame(stream: &mut UnixStream) -> Option<(u8, Vec<u8>)> {
    let mut header = [0u8; 3];
    stream.read_exact(&mut header).ok()?;
    let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
    if len > MAX_PAYLOAD {
        let _ = stream.write_all(&[STATUS_REFUSED, 0, 0]);
        return None;
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).ok()?;
    Some((header[0], payload))
}

fn write_frame(stream: &mut UnixStream, status: u8, message: &[u8]) -> std::io::Result<()> {
    let mut frame = vec![status];
    frame.extend_from_slice(&(message.len() as u16).to_be_bytes());
    frame.extend_from_slice(message);
    stream.write_all(&frame)
}

fn peer_allowed(stream: &UnixStream, config: &AdminHelperConfig) -> bool {
    let Some((uid, pid)) = peer_credentials(stream) else {
        return false;
    };
    if uid != config.allowed_uid {
        return false;
    }
    match &config.expected_exe {
        Some(expected) => matches!(fs::read_link(format!("/proc/{pid}/exe")), Ok(actual) if &actual == expected),
        None => true,
    }
}

fn peer_credentials(stream: &UnixStream) -> Option<(u32, i32)> {
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&mut cred as *mut libc::ucred).cast(), &mut len) };
    (rc == 0).then_some((cred.uid, cred.pid))
}

pub fn uid_for_user_name(name: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(name).ok()?;
    let mut buffer = vec![0u8; 4096];
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe { libc::getpwnam_r(cname.as_ptr(), &mut entry, buffer.as_mut_ptr().cast(), buffer.len(), &mut found) };
    (rc == 0 && !found.is_null()).then_some(entry.pw_uid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream as ClientStream;

    fn pair() -> (UnixStream, ClientStream) {
        UnixStream::pair().unwrap()
    }

    fn request(stream: &mut ClientStream, op: u8, uid: u32) -> (u8, Vec<u8>) {
        let mut frame = vec![op, 0, 4];
        frame.extend_from_slice(&uid.to_be_bytes());
        stream.write_all(&frame).unwrap();
        let mut header = [0u8; 3];
        stream.read_exact(&mut header).unwrap();
        let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
        let mut message = vec![0u8; len];
        stream.read_exact(&mut message).unwrap();
        (header[0], message)
    }

    fn request_check_auth(stream: &mut ClientStream, uid: u32, action_id: &str, bus_name: &str) -> (u8, Vec<u8>) {
        let mut payload = Vec::new();
        payload.extend_from_slice(&uid.to_be_bytes());
        payload.push(action_id.len() as u8);
        payload.extend_from_slice(action_id.as_bytes());
        payload.push(bus_name.len() as u8);
        payload.extend_from_slice(bus_name.as_bytes());
        let mut frame = vec![OP_CHECK_AUTH, 0, 0];
        frame[1..3].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(&payload);
        stream.write_all(&frame).unwrap();
        let mut header = [0u8; 3];
        stream.read_exact(&mut header).unwrap();
        let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
        let mut message = vec![0u8; len];
        stream.read_exact(&mut message).unwrap();
        (header[0], message)
    }

    fn unused_check_auth(_action_id: &str, _bus_name: &str) -> (u8, String) {
        panic!("check_auth must not be called for a non-check-auth operation");
    }

    fn echoing_check_auth(action_id: &str, bus_name: &str) -> (u8, String) {
        (STATUS_AUTHORIZED, format!("{action_id}|{bus_name}"))
    }

    fn denying_check_auth(_action_id: &str, _bus_name: &str) -> (u8, String) {
        (STATUS_DENIED, String::new())
    }

    fn failing_check_auth(_action_id: &str, _bus_name: &str) -> (u8, String) {
        (STATUS_FAILED, "polkit unreachable".to_string())
    }

    fn my_uid() -> u32 {
        unsafe { libc::getuid() }
    }

    fn stores() -> (SudoPolicyStore, PolkitAdminStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let sudo = SudoPolicyStore::new(dir.path().join("sudoers.d"), "/nonexistent/sudo", "/nonexistent/visudo");
        let admin = PolkitAdminStore::new(dir.path().join("rules.d"));
        (sudo, admin, dir)
    }

    #[test]
    fn a_peer_whose_uid_does_not_match_is_refused_before_any_frame_is_read() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid() + 1, expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, unused_check_auth, &config, server));
        let mut reply = [0u8; 3];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [STATUS_REFUSED, 0, 0]);
    }

    #[test]
    fn a_peer_whose_uid_matches_can_ask_for_status_of_an_unknown_account() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, unused_check_auth, &config, server));
        let (status, message) = request(&mut client, OP_STATUS, my_uid());
        assert_eq!(status, STATUS_OK);
        assert_eq!(message, b"unavailable");
    }

    #[test]
    fn use_own_refuses_a_uid_that_is_not_a_full_administrator() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, unused_check_auth, &config, server));
        let (status, message) = request(&mut client, OP_USE_OWN, my_uid());
        assert_eq!(status, STATUS_NOT_ADMIN);
        assert_eq!(message, b"this account is not an administrator");
    }

    #[test]
    fn restore_is_idempotent_when_nothing_was_ever_granted() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, unused_check_auth, &config, server));
        let (status, message) = request(&mut client, OP_RESTORE, my_uid());
        assert_eq!(status, STATUS_OK);
        assert_eq!(message, b"unavailable");
    }

    #[test]
    fn an_unexpected_executable_is_refused_even_with_a_matching_uid() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: Some("/nonexistent/openhellod".into()) };
        std::thread::spawn(move || serve_connection(&sudo, &admin, unused_check_auth, &config, server));
        let mut reply = [0u8; 3];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [STATUS_REFUSED, 0, 0]);
    }

    #[test]
    fn an_oversized_payload_is_refused_and_closes_the_connection() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, unused_check_auth, &config, server));
        let mut frame = vec![OP_STATUS, 0xFF, 0xFF];
        client.write_all(&mut frame).unwrap();
        let mut reply = [0u8; 3];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [STATUS_REFUSED, 0, 0]);
    }

    #[test]
    fn resolving_a_user_name_finds_the_running_tests_own_account_and_fails_for_nonsense() {
        let name = std::process::Command::new("id").arg("-un").output().unwrap().stdout;
        let name = String::from_utf8_lossy(&name).trim().to_string();
        assert_eq!(uid_for_user_name(&name), Some(my_uid()));
        assert_eq!(uid_for_user_name("no-such-openhello-test-account"), None);
    }

    // @spec:AC-160
    #[test]
    fn check_auth_round_trips_the_decoded_action_id_and_bus_name_to_the_checker() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, echoing_check_auth, &config, server));
        let (status, message) = request_check_auth(&mut client, 1000, "io.openhello.biometrics.purge", ":1.77");
        assert_eq!(status, STATUS_AUTHORIZED);
        assert_eq!(message, b"io.openhello.biometrics.purge|:1.77");
    }

    #[test]
    fn check_auth_maps_a_denied_answer_to_status_denied() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, denying_check_auth, &config, server));
        let (status, _) = request_check_auth(&mut client, 1000, "io.openhello.biometrics.enroll-begin", ":1.1");
        assert_eq!(status, STATUS_DENIED);
    }

    #[test]
    fn check_auth_maps_a_polkit_failure_to_status_failed_with_the_reason() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, failing_check_auth, &config, server));
        let (status, message) = request_check_auth(&mut client, 1000, "io.openhello.biometrics.enroll-begin", ":1.1");
        assert_eq!(status, STATUS_FAILED);
        assert_eq!(message, b"polkit unreachable");
    }

    #[test]
    fn a_malformed_check_auth_payload_is_refused_without_calling_the_checker() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, unused_check_auth, &config, server));
        let frame = vec![OP_CHECK_AUTH, 0, 2, 0, 0];
        client.write_all(&frame).unwrap();
        let mut header = [0u8; 3];
        client.read_exact(&mut header).unwrap();
        let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
        let mut message = vec![0u8; len];
        client.read_exact(&mut message).unwrap();
        assert_eq!(header[0], STATUS_REFUSED);
        assert_eq!(message, b"malformed request");
    }

    fn slow_check_auth(_action_id: &str, _bus_name: &str) -> (u8, String) {
        std::thread::sleep(Duration::from_millis(300));
        (STATUS_AUTHORIZED, String::new())
    }

    #[test]
    fn a_slow_check_auth_request_does_not_stall_a_concurrent_status_request() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("admin.sock");
        let sudo = Arc::new(SudoPolicyStore::new(dir.path().join("sudoers.d"), "/nonexistent/sudo", "/nonexistent/visudo"));
        let admin = Arc::new(PolkitAdminStore::new(dir.path().join("rules.d")));
        let config = AdminHelperConfig { path: socket.clone(), allowed_uid: my_uid(), expected_exe: None };
        let listener = UnixListener::bind(&socket).unwrap();
        // Drop needs a path to reconnect to in order to wake the blocked accept-loop thread; None
        // (as production uses for a systemd-activated listener that is never dropped while serving)
        // would otherwise hang this test's `drop(helper)` forever.
        let helper = AdminHelperSocket::serve_with_check_auth(listener, sudo, admin, slow_check_auth, config, Some(socket.clone()));

        let mut slow = ClientStream::connect(&socket).unwrap();
        let slow_thread = std::thread::spawn(move || request_check_auth(&mut slow, my_uid(), "io.openhello.biometrics.purge", ":1.1"));
        std::thread::sleep(Duration::from_millis(50));

        let started = std::time::Instant::now();
        let mut fast = ClientStream::connect(&socket).unwrap();
        let (status, message) = request(&mut fast, OP_STATUS, my_uid());
        assert!(started.elapsed() < Duration::from_millis(250), "the fast request waited on the slow one: {:?}", started.elapsed());
        assert_eq!(status, STATUS_OK);
        assert_eq!(message, b"unavailable");

        let (slow_status, _) = slow_thread.join().unwrap();
        assert_eq!(slow_status, STATUS_AUTHORIZED);
        drop(helper);
    }
}
