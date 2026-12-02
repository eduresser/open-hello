use std::os::unix::io::FromRawFd;
use std::os::unix::net::UnixListener;
use std::process::ExitCode;
use std::sync::Arc;

use openhellod::admin_helper::{uid_for_user_name, AdminHelperConfig, AdminHelperSocket, DEFAULT_SOCKET};
use openhellod::logging::{Level, Logger};
use openhellod::polkit_admin::PolkitAdminStore;
use openhellod::sudo_policy::SudoPolicyStore;

const ACCOUNT_ENV: &str = "OPENHELLO_ADMIN_ACCOUNT";
const SOCKET_ENV: &str = "OPENHELLO_ADMIN_SOCKET";
const ALLOWED_UID_ENV: &str = "OPENHELLO_ADMIN_ALLOWED_UID";
const EXPECTED_EXE_ENV: &str = "OPENHELLO_ADMIN_EXPECTED_EXE";
const LOG_LEVEL_ENV: &str = "OPENHELLO_ADMIN_LOG_LEVEL";
const DEFAULT_ACCOUNT: &str = "openhello";

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn allowed_uid() -> Result<u32, String> {
    if let Some(text) = env(ALLOWED_UID_ENV) {
        return text.parse().map_err(|_| format!("{ALLOWED_UID_ENV} must be a numeric uid, got `{text}`"));
    }
    let account = env(ACCOUNT_ENV).unwrap_or_else(|| DEFAULT_ACCOUNT.to_string());
    uid_for_user_name(&account).ok_or_else(|| format!("the `{account}` system account does not exist; set {ALLOWED_UID_ENV}"))
}

fn activated_listener() -> Option<UnixListener> {
    let fds: usize = env("LISTEN_FDS")?.parse().ok()?;
    let pid: u32 = env("LISTEN_PID")?.parse().ok()?;
    if pid != std::process::id() || fds == 0 {
        return None;
    }
    Some(unsafe { UnixListener::from_raw_fd(3) })
}

fn run() -> Result<(), String> {
    let log_level = env(LOG_LEVEL_ENV).map(|text| Level::parse(&text).ok_or_else(|| format!("{LOG_LEVEL_ENV} must be error|warn|info|debug|trace, got `{text}`"))).transpose()?.unwrap_or(Level::Info);
    let logger = Logger::stderr(log_level);
    let config = AdminHelperConfig {
        path: env(SOCKET_ENV).unwrap_or_else(|| DEFAULT_SOCKET.to_string()).into(),
        allowed_uid: allowed_uid()?,
        expected_exe: env(EXPECTED_EXE_ENV).map(Into::into),
    };
    let sudo = Arc::new(SudoPolicyStore::system());
    let admin = Arc::new(PolkitAdminStore::system());
    for uid in sudo.prune_stale() {
        logger.log(Level::Info, "sudo-policy-pruned", &[("uid", openhellod::logging::Value::Uid(uid))]);
    }
    for uid in admin.prune_stale() {
        logger.log(Level::Info, "polkit-admin-pruned", &[("uid", openhellod::logging::Value::Uid(uid))]);
    }
    let _socket = match activated_listener() {
        Some(listener) => AdminHelperSocket::serve(listener, sudo, admin, config, None),
        None => AdminHelperSocket::bind(sudo, admin, config)?,
    };
    logger.log(Level::Info, "admin-helper-ready", &[]);
    loop {
        std::thread::park();
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("openhello-admin: {problem}");
            ExitCode::FAILURE
        }
    }
}
