use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use openhello_keyd::config::{AuthMode, BusKind, DaemonConfig};
use openhello_keyd::dbus_service::{
    Authorizer, RootOnlyAuthorizer, Service, ServicePeerAuthorizer, BUS_NAME, OBJECT_PATH,
};
use openhello_keyd::polkit::{DbusPolkit, PolkitAuthorizer};
use openhello_keyd::logging::{log, Level, Value};
use openhello_keyd::{
    LockoutOutcome, LockoutPolicy, Protectors, TicketSocket, TokenSocket, UnlockSocket,
};

const STOP_POLL: Duration = Duration::from_millis(200);

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn request_stop(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

const LEGACY_MAPFILE: &str = "/etc/openhello/pkcs11-subject-map";

fn migrate_legacy_mapfile(current: &Path, legacy: &Path) -> Result<(), String> {
    if current == legacy || current.exists() {
        return Ok(());
    }
    match std::fs::symlink_metadata(legacy) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("cannot check {}: {e}", legacy.display())),
    }
    if let Some(dir) = current.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)
            .map_err(|e| format!("cannot prepare {}: {e}", dir.display()))?;
    }
    rename_or_copy(legacy, current).map_err(|e| {
        format!(
            "cannot migrate {} to {}: {e}",
            legacy.display(),
            current.display()
        )
    })
}

fn rename_or_copy(from: &Path, to: &Path) -> std::io::Result<()> {
    match std::fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            std::fs::copy(from, to)?;
            std::fs::remove_file(from)
        }
        Err(e) => Err(e),
    }
}

fn run(config: DaemonConfig) -> Result<(), String> {
    openhello_keyd::logging::set_level(config.log_level);
    migrate_legacy_mapfile(&config.keyd.mapfile, Path::new(LEGACY_MAPFILE))?;
    let protectors = Arc::new(Protectors::new(config.keyd).map_err(|e| e.to_string())?);
    let outcome = protectors
        .ensure_lockout_policy(&LockoutPolicy::RECOMMENDED)
        .map_err(|e| format!("cannot apply the TPM lockout policy: {e}"))?;
    if let LockoutOutcome::KeptExisting(state) = outcome {
        log(
            Level::Warn,
            "lockout-policy-kept",
            &[
                ("reason", Value::Label("lockoutAuth is owned by another system")),
                ("max_tries", Value::Count(state.max_tries.into())),
                ("recovery_time_s", Value::Count(state.recovery_time_s.into())),
                ("lockout_recovery_time_s", Value::Count(state.lockout_recovery_time_s.into())),
            ],
        );
    }
    protectors.keyd().backfill_auth_keys();
    let service_uid = config.ticket.allowed_uid;
    let _ticket_socket =
        TicketSocket::bind(protectors.clone(), config.ticket).map_err(|e| e.to_string())?;
    let _unlock_socket =
        UnlockSocket::bind(protectors.clone(), config.unlock).map_err(|e| e.to_string())?;
    let _token_socket =
        TokenSocket::bind(protectors.clone(), config.token).map_err(|e| e.to_string())?;
    let authorizer: Arc<dyn Authorizer> = match config.auth {
        AuthMode::Polkit => Arc::new(PolkitAuthorizer::new(Arc::new(DbusPolkit))),
        AuthMode::RootOnly => Arc::new(RootOnlyAuthorizer),
    };
    let authorizer: Arc<dyn Authorizer> = Arc::new(ServicePeerAuthorizer::new(authorizer, service_uid));
    let service = Service::new(protectors, authorizer);

    unsafe {
        libc::signal(
            libc::SIGTERM,
            request_stop as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            request_stop as *const () as libc::sighandler_t,
        );
    }
    async_io::block_on(async {
        let builder = match config.bus {
            BusKind::System => zbus::connection::Builder::system(),
            BusKind::Session => zbus::connection::Builder::session(),
        };
        let _connection = builder
            .and_then(|b| b.name(BUS_NAME))
            .and_then(|b| b.serve_at(OBJECT_PATH, service))
            .map_err(|e| format!("cannot configure D-Bus: {e}"))?
            .build()
            .await
            .map_err(|e| format!("cannot claim {BUS_NAME}: {e}"))?;
        while !STOP.load(Ordering::SeqCst) {
            async_io::Timer::after(STOP_POLL).await;
        }
        Ok(())
    })
}

fn disable_core_dumps() {
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
}

fn main() -> ExitCode {
    disable_core_dumps();
    let config = match DaemonConfig::from_env() {
        Ok(config) => config,
        Err(problem) => {
            eprintln!("openhello-keyd: {problem}");
            return ExitCode::from(2);
        }
    };
    match run(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("openhello-keyd: {problem}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabling_core_dumps_clears_the_process_dumpable_flag() {
        disable_core_dumps();
        let dumpable = unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) };
        assert_eq!(dumpable, 0);
    }

    #[test]
    fn an_existing_legacy_mapfile_is_moved_once_and_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("pkcs11-subject-map");
        let current = dir.path().join("auth/pkcs11-subject-map");
        std::fs::write(&legacy, "CN=openhello-uid-1000 -> ana\n").unwrap();

        migrate_legacy_mapfile(&current, &legacy).unwrap();
        assert!(!legacy.exists());
        assert_eq!(
            std::fs::read_to_string(&current).unwrap(),
            "CN=openhello-uid-1000 -> ana\n"
        );

        std::fs::write(&legacy, "CN=openhello-uid-2000 -> bia\n").unwrap();
        migrate_legacy_mapfile(&current, &legacy).unwrap();
        assert_eq!(
            std::fs::read_to_string(&current).unwrap(),
            "CN=openhello-uid-1000 -> ana\n",
            "an already-migrated mapping file is never overwritten"
        );
        assert!(
            legacy.exists(),
            "a stray legacy file is left in place, not lost"
        );
    }

    #[test]
    fn migration_is_a_no_op_without_a_legacy_file_or_when_the_path_is_unchanged() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("pkcs11-subject-map");
        let current = dir.path().join("auth/pkcs11-subject-map");
        migrate_legacy_mapfile(&current, &legacy).unwrap();
        assert!(!current.exists());

        migrate_legacy_mapfile(&legacy, &legacy).unwrap();
        assert!(!legacy.exists());
    }
}
