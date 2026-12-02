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

use crate::polkit_admin::PolkitAdminStore;
use crate::sudo_policy::{SudoPolicy, SudoPolicyStore};

pub const OP_STATUS: u8 = 1;
pub const OP_USE_OWN: u8 = 2;
pub const OP_RESTORE: u8 = 3;

pub const STATUS_REFUSED: u8 = 0;
pub const STATUS_OK: u8 = 1;
pub const STATUS_NOT_ADMIN: u8 = 2;
pub const STATUS_FAILED: u8 = 3;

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
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(stream) = stream {
                        serve_connection(&sudo, &admin, &config, stream);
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

fn serve_connection(sudo: &SudoPolicyStore, admin: &PolkitAdminStore, config: &AdminHelperConfig, mut stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    if !peer_allowed(&stream, config) {
        let _ = stream.write_all(&[STATUS_REFUSED, 0, 0]);
        return;
    }
    while let Some((op, payload)) = read_frame(&mut stream) {
        let Some(uid) = decode_uid(&payload) else {
            let _ = write_frame(&mut stream, STATUS_REFUSED, b"malformed request");
            return;
        };
        let (status, message) = dispatch(sudo, admin, op, uid);
        if write_frame(&mut stream, status, message.as_bytes()).is_err() {
            return;
        }
    }
}

fn dispatch(sudo: &SudoPolicyStore, admin: &PolkitAdminStore, op: u8, uid: u32) -> (u8, String) {
    match op {
        OP_STATUS => (STATUS_OK, status_policy(sudo, uid)),
        OP_USE_OWN => use_own(sudo, admin, uid),
        OP_RESTORE => restore(sudo, admin, uid),
        _ => (STATUS_REFUSED, "unknown operation".to_string()),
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
        std::thread::spawn(move || serve_connection(&sudo, &admin, &config, server));
        let mut reply = [0u8; 3];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [STATUS_REFUSED, 0, 0]);
    }

    #[test]
    fn a_peer_whose_uid_matches_can_ask_for_status_of_an_unknown_account() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, &config, server));
        let (status, message) = request(&mut client, OP_STATUS, my_uid());
        assert_eq!(status, STATUS_OK);
        assert_eq!(message, b"unavailable");
    }

    #[test]
    fn use_own_refuses_a_uid_that_is_not_a_full_administrator() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, &config, server));
        let (status, message) = request(&mut client, OP_USE_OWN, my_uid());
        assert_eq!(status, STATUS_NOT_ADMIN);
        assert_eq!(message, b"this account is not an administrator");
    }

    #[test]
    fn restore_is_idempotent_when_nothing_was_ever_granted() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, &config, server));
        let (status, message) = request(&mut client, OP_RESTORE, my_uid());
        assert_eq!(status, STATUS_OK);
        assert_eq!(message, b"unavailable");
    }

    #[test]
    fn an_unexpected_executable_is_refused_even_with_a_matching_uid() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: Some("/nonexistent/openhellod".into()) };
        std::thread::spawn(move || serve_connection(&sudo, &admin, &config, server));
        let mut reply = [0u8; 3];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, [STATUS_REFUSED, 0, 0]);
    }

    #[test]
    fn an_oversized_payload_is_refused_and_closes_the_connection() {
        let (server, mut client) = pair();
        let (sudo, admin, _dir) = stores();
        let config = AdminHelperConfig { path: "/unused".into(), allowed_uid: my_uid(), expected_exe: None };
        std::thread::spawn(move || serve_connection(&sudo, &admin, &config, server));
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
}
