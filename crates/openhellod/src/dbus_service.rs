use std::future::Future;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_lite::StreamExt;

use zbus::message::Header;
use zbus::message::Message;
use zbus::names::ErrorName;
use zbus::{fdo, interface, Connection};

use crate::admin_helper;
use crate::backends::DaemonError;
use crate::core::Biometrics;
use crate::logging::{Level, Logger, Value};
use crate::polkit::{PolkitClient, PolkitFuture};

pub const BUS_NAME: &str = "io.openhello.Biometrics1";
pub const OBJECT_PATH: &str = "/io/openhello/Biometrics1";
// Lock screens re-run PAM every second while shown and drop an earlier success on each new run, so one process
// keeps its face decision for this window instead of looping the camera or losing the unlock; the decision is
// still consumed on its first reuse (AC-110), so the window only bounds how late that one reuse can land.
pub const SIGN_IN_COOLDOWN: Duration = Duration::from_secs(10);

type ProcessKey = (u32, u64);

#[derive(Clone, Copy)]
struct Decision {
    at: Instant,
    uid: u32,
    matched: bool,
}

#[derive(Debug)]
pub enum ServiceError {
    Fdo(fdo::Error),
    CameraBusy(String),
    SensorStuck(String),
    NoCamera(String),
    TpmUnavailable(String),
    AlreadyDecided(String),
}

impl ServiceError {
    fn cause(&self) -> Option<(&'static str, &str)> {
        match self {
            ServiceError::Fdo(_) => None,
            ServiceError::CameraBusy(message) => Some(("io.openhello.Error.CameraBusy", message)),
            ServiceError::SensorStuck(message) => Some(("io.openhello.Error.SensorStuck", message)),
            ServiceError::NoCamera(message) => Some(("io.openhello.Error.NoCamera", message)),
            ServiceError::TpmUnavailable(message) => Some(("io.openhello.Error.TpmUnavailable", message)),
            ServiceError::AlreadyDecided(message) => Some(("io.openhello.Error.AlreadyDecided", message)),
        }
    }
}

impl From<fdo::Error> for ServiceError {
    fn from(error: fdo::Error) -> Self {
        ServiceError::Fdo(error)
    }
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self, self.cause()) {
            (ServiceError::Fdo(error), _) => error.fmt(f),
            (_, Some((name, message))) => write!(f, "{name}: {message}"),
            (_, None) => Ok(()),
        }
    }
}

impl std::error::Error for ServiceError {}

impl zbus::DBusError for ServiceError {
    fn name(&self) -> ErrorName<'_> {
        match self.cause() {
            Some((name, _)) => ErrorName::from_static_str_unchecked(name),
            None => match self {
                ServiceError::Fdo(error) => error.name(),
                _ => ErrorName::from_static_str_unchecked("org.freedesktop.DBus.Error.Failed"),
            },
        }
    }

    fn description(&self) -> Option<&str> {
        match self {
            ServiceError::Fdo(error) => error.description(),
            _ => self.cause().map(|(_, message)| message),
        }
    }

    fn create_reply(&self, call: &Header) -> zbus::Result<Message> {
        match self {
            ServiceError::Fdo(error) => error.create_reply(call),
            _ => Message::error(call, self.name())?.build(&(self.description().unwrap_or_default(),)),
        }
    }
}

const ADMIN_IO_TIMEOUT: Duration = Duration::from_secs(5);
// CheckAuthorization blocks while the person types a password into the polkit dialog.
const ADMIN_AUTH_TIMEOUT: Duration = Duration::from_secs(300);

enum AdminOutcome {
    Ok(String),
    NotAdmin(String),
    Failed(String),
    Unavailable,
}

enum AuthOutcome {
    Authorized,
    Denied,
    Failed(String),
    Unavailable,
}

#[derive(Clone)]
struct AdminClient {
    path: PathBuf,
}

impl AdminClient {
    fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    fn exchange(&self, op: u8, payload: &[u8], reply_timeout: Duration) -> Option<(u8, String)> {
        let mut stream = UnixStream::connect(&self.path).ok()?;
        let _ = stream.set_read_timeout(Some(reply_timeout));
        let _ = stream.set_write_timeout(Some(ADMIN_IO_TIMEOUT));
        let mut frame = vec![op];
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        stream.write_all(&frame).ok()?;
        let mut header = [0u8; 3];
        stream.read_exact(&mut header).ok()?;
        let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
        let mut message = vec![0u8; len];
        stream.read_exact(&mut message).ok()?;
        Some((header[0], String::from_utf8_lossy(&message).into_owned()))
    }

    fn request(&self, op: u8, uid: u32) -> AdminOutcome {
        let Some((status, message)) = self.exchange(op, &uid.to_be_bytes(), ADMIN_IO_TIMEOUT) else {
            return AdminOutcome::Unavailable;
        };
        match status {
            admin_helper::STATUS_OK => AdminOutcome::Ok(message),
            admin_helper::STATUS_NOT_ADMIN => AdminOutcome::NotAdmin(message),
            admin_helper::STATUS_FAILED => AdminOutcome::Failed(message),
            _ => AdminOutcome::Unavailable,
        }
    }

    fn check_authorization(&self, uid: u32, action_id: &str, bus_name: &str) -> AuthOutcome {
        let mut payload = Vec::with_capacity(4 + 1 + action_id.len() + 1 + bus_name.len());
        payload.extend_from_slice(&uid.to_be_bytes());
        payload.push(action_id.len() as u8);
        payload.extend_from_slice(action_id.as_bytes());
        payload.push(bus_name.len() as u8);
        payload.extend_from_slice(bus_name.as_bytes());
        let Some((status, message)) = self.exchange(admin_helper::OP_CHECK_AUTH, &payload, ADMIN_AUTH_TIMEOUT) else {
            return AuthOutcome::Unavailable;
        };
        match status {
            admin_helper::STATUS_AUTHORIZED => AuthOutcome::Authorized,
            admin_helper::STATUS_DENIED => AuthOutcome::Denied,
            admin_helper::STATUS_FAILED => AuthOutcome::Failed(message),
            _ => AuthOutcome::Unavailable,
        }
    }
}

pub struct AdminProxiedPolkit {
    admin: AdminClient,
}

impl AdminProxiedPolkit {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { admin: AdminClient::new(path) }
    }
}

impl PolkitClient for AdminProxiedPolkit {
    fn is_authorized<'a>(&'a self, action_id: &'a str, bus_name: &'a str) -> PolkitFuture<'a> {
        let admin = self.admin.clone();
        let action_id = action_id.to_string();
        let bus_name = bus_name.to_string();
        Box::pin(async move {
            // The target uid is only for the helper's own logging/parity with its other ops; by the
            // time PolkitAuthorizer reaches the client, it has already enforced caller.uid == target_uid
            // (or caller.uid == 0), and polkit's own decision depends only on bus_name, so 0 is inert here.
            match blocking::unblock(move || admin.check_authorization(0, &action_id, &bus_name)).await {
                AuthOutcome::Authorized => Ok(true),
                AuthOutcome::Denied => Ok(false),
                AuthOutcome::Failed(reason) => Err(reason),
                AuthOutcome::Unavailable => Err("admin helper unavailable".to_string()),
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    EnrollBegin,
    EnrollCapture,
    EnrollFrame,
    EnrollCommit,
    EnrollDiscard,
    Purge,
    SudoOwnPassword,
    SudoRootPassword,
}

impl Action {
    pub fn polkit_id(self) -> &'static str {
        match self {
            Action::EnrollBegin => "io.openhello.biometrics.enroll-begin",
            Action::EnrollCapture => "io.openhello.biometrics.enroll-capture",
            Action::EnrollFrame => "io.openhello.biometrics.enroll-frame",
            Action::EnrollCommit => "io.openhello.biometrics.enroll-commit",
            Action::EnrollDiscard => "io.openhello.biometrics.enroll-discard",
            Action::Purge => "io.openhello.biometrics.purge",
            Action::SudoOwnPassword => "io.openhello.biometrics.sudo-own-password",
            Action::SudoRootPassword => "io.openhello.biometrics.sudo-root-password",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub bus_name: String,
    pub uid: u32,
}

pub type AuthFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

pub trait Authorizer: Send + Sync {
    fn authorize<'a>(&'a self, action: Action, caller: &'a Caller, target_uid: u32) -> AuthFuture<'a>;
}

pub struct RootOnlyAuthorizer;

impl Authorizer for RootOnlyAuthorizer {
    fn authorize<'a>(&'a self, _: Action, caller: &'a Caller, _: u32) -> AuthFuture<'a> {
        Box::pin(async move {
            if caller.uid == 0 {
                Ok(())
            } else {
                Err("only root may perform this operation".to_string())
            }
        })
    }
}

pub struct Service {
    core: Arc<Mutex<Biometrics>>,
    authorizer: Arc<dyn Authorizer>,
    logger: Logger,
    enrollment_owners: Arc<Mutex<HashMap<String, zbus::Task<()>>>>,
    admin: Arc<AdminClient>,
    sign_in_decisions: Arc<Mutex<HashMap<ProcessKey, Decision>>>,
    sign_in_cooldown: Duration,
}

struct CallerWatch {
    gone: Arc<AtomicBool>,
    _task: Option<zbus::Task<()>>,
}

impl CallerWatch {
    async fn start(conn: &Connection, header: &Header<'_>) -> Self {
        let gone = Arc::new(AtomicBool::new(false));
        let task = match header.sender() {
            Some(sender) => watch_name(conn, sender.as_str(), gone.clone()).await,
            None => None,
        };
        Self { gone, _task: task }
    }

    fn flag(&self) -> Arc<AtomicBool> {
        self.gone.clone()
    }
}

async fn watch_name(conn: &Connection, name: &str, gone: Arc<AtomicBool>) -> Option<zbus::Task<()>> {
    let bus = fdo::DBusProxy::new(conn).await.ok()?;
    let mut changes = bus.receive_name_owner_changed_with_args(&[(0, name)]).await.ok()?;
    let unique = zbus::names::BusName::try_from(name.to_string()).ok()?;
    if !bus.name_has_owner(unique).await.ok()? {
        gone.store(true, Ordering::SeqCst);
        return None;
    }
    Some(conn.executor().spawn(
        async move {
            while let Some(change) = changes.next().await {
                if change.args().is_ok_and(|args| args.new_owner().is_none()) {
                    gone.store(true, Ordering::SeqCst);
                    break;
                }
            }
        },
        "openhellod-caller-watch",
    ))
}

impl Service {
    pub fn new(core: Biometrics, authorizer: Arc<dyn Authorizer>) -> Self {
        let logger = core.logger().clone();
        Self {
            core: Arc::new(Mutex::new(core)),
            authorizer,
            logger,
            enrollment_owners: Arc::default(),
            admin: Arc::new(AdminClient::new(admin_helper::DEFAULT_SOCKET)),
            sign_in_decisions: Arc::default(),
            sign_in_cooldown: SIGN_IN_COOLDOWN,
        }
    }

    pub fn with_sign_in_cooldown(mut self, cooldown: Duration) -> Self {
        self.sign_in_cooldown = cooldown;
        self
    }

    fn recent_decision(&self, process: ProcessKey, uid: u32) -> Option<bool> {
        let mut decisions = self.sign_in_decisions.lock().ok()?;
        let cooldown = self.sign_in_cooldown;
        decisions.retain(|_, decision| decision.at.elapsed() < cooldown);
        match decisions.get(&process) {
            Some(decision) if decision.uid == uid => {
                let matched = decision.matched;
                decisions.remove(&process);
                Some(matched)
            }
            _ => None,
        }
    }

    fn remember_decision(&self, process: ProcessKey, uid: u32, matched: bool) {
        if let Ok(mut decisions) = self.sign_in_decisions.lock() {
            decisions.insert(process, Decision { at: Instant::now(), uid, matched });
        }
    }

    async fn verify_caller(
        &self,
        uid: u32,
        challenge: Option<[u8; openhello_ticket::CHALLENGE_DIGEST_LEN]>,
        conn: &Connection,
        header: &Header<'_>,
    ) -> Result<bool, ServiceError> {
        let watch = CallerWatch::start(conn, header).await;
        let gone = watch.flag();
        self.with_core(move |core| core.verify_cancellable(uid, challenge, &|| gone.load(Ordering::SeqCst))).await
    }

    pub fn with_admin_socket(mut self, path: impl Into<PathBuf>) -> Self {
        self.admin = Arc::new(AdminClient::new(path));
        self
    }

    async fn restore_sudo_policy(&self, uid: u32) {
        let admin = self.admin.clone();
        match blocking::unblock(move || admin.request(admin_helper::OP_RESTORE, uid)).await {
            AdminOutcome::Ok(_) => {
                self.logger.log(Level::Info, "sudo-policy-restored", &[("uid", Value::Uid(uid))]);
            }
            AdminOutcome::Failed(reason) => {
                self.logger.log(Level::Warn, "sudo-policy-restore-failed", &[("uid", Value::Uid(uid)), ("reason", Value::Reason(reason))]);
            }
            AdminOutcome::Unavailable => {
                self.logger.log(Level::Warn, "sudo-policy-restore-failed", &[("uid", Value::Uid(uid)), ("reason", Value::Reason("admin helper unavailable".into()))]);
            }
            AdminOutcome::NotAdmin(_) => {}
        }
    }

    async fn with_core<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&mut Biometrics) -> Result<T, DaemonError> + Send + 'static,
    ) -> Result<T, ServiceError> {
        let core = self.core.clone();
        let outcome = blocking::unblock(move || {
            let mut guard = core.lock().map_err(|_| DaemonError::Backend("core lock poisoned".into()))?;
            operation(&mut guard)
        })
        .await;
        outcome.map_err(|error| failure(&self.logger, error))
    }

    async fn authorize(&self, conn: &Connection, header: &Header<'_>, action: Action, target_uid: u32) -> fdo::Result<()> {
        let caller = resolve_caller(conn, header).await?;
        self.authorizer
            .authorize(action, &caller, target_uid)
            .await
            .map_err(|reason| {
                self.logger.log(
                    Level::Warn,
                    "authorization-refused",
                    &[("action", Value::Label(action.polkit_id())), ("caller_uid", Value::Uid(caller.uid)), ("target_uid", Value::Uid(target_uid))],
                );
                fdo::Error::AuthFailed(format!("{}: {reason}", action.polkit_id()))
            })
    }

    async fn authorize_own_uid(&self, conn: &Connection, header: &Header<'_>, target_uid: u32) -> fdo::Result<()> {
        let caller = resolve_caller(conn, header).await?;
        if caller.uid == 0 || caller.uid == target_uid {
            return Ok(());
        }
        self.logger.log(
            Level::Warn,
            "authorization-refused",
            &[("action", Value::Label("get-status")), ("caller_uid", Value::Uid(caller.uid)), ("target_uid", Value::Uid(target_uid))],
        );
        Err(fdo::Error::AuthFailed(format!("uid {} may not read the status of uid {target_uid}", caller.uid)))
    }

    async fn authorize_own_uid_for(&self, conn: &Connection, header: &Header<'_>, target_uid: u32, action: &'static str) -> fdo::Result<()> {
        let caller = resolve_caller(conn, header).await?;
        if caller.uid == 0 || caller.uid == target_uid {
            return Ok(());
        }
        self.logger.log(
            Level::Warn,
            "authorization-refused",
            &[("action", Value::Label(action)), ("caller_uid", Value::Uid(caller.uid)), ("target_uid", Value::Uid(target_uid))],
        );
        Err(fdo::Error::AuthFailed(format!("uid {} may not run a face check for uid {target_uid}", caller.uid)))
    }

    async fn authorize_root_only(&self, conn: &Connection, header: &Header<'_>, action: &'static str) -> fdo::Result<()> {
        let caller = resolve_caller(conn, header).await?;
        if caller.uid == 0 {
            return Ok(());
        }
        self.logger.log(Level::Warn, "authorization-refused", &[("action", Value::Label(action)), ("caller_uid", Value::Uid(caller.uid))]);
        Err(fdo::Error::AuthFailed(format!("uid {} may not {action}", caller.uid)))
    }

    async fn discard_when_owner_leaves(&self, conn: &Connection, header: &Header<'_>, handle: &str) {
        let Some(sender) = header.sender() else { return };
        let Ok(bus) = fdo::DBusProxy::new(conn).await else { return };
        let Ok(mut changes) = bus.receive_name_owner_changed_with_args(&[(0, sender.as_str())]).await else { return };
        let still_there = match zbus::names::BusName::try_from(sender.to_string()) {
            Ok(name) => bus.name_has_owner(name).await.unwrap_or(true),
            Err(_) => true,
        };
        let (core, owners, logger, key) = (self.core.clone(), self.enrollment_owners.clone(), self.logger.clone(), handle.to_string());
        let task = conn.executor().spawn(
            async move {
                let left = !still_there || loop {
                    match changes.next().await {
                        Some(change) if change.args().is_ok_and(|args| args.new_owner().is_none()) => break true,
                        Some(_) => {}
                        None => break false,
                    }
                };
                if left {
                    let session = key.clone();
                    let _ = blocking::unblock(move || match core.lock() {
                        Ok(mut core) => core.enroll_discard(&session).is_ok(),
                        Err(_) => false,
                    })
                    .await;
                    logger.log(Level::Info, "enrollment-abandoned", &[]);
                    owners.lock().map(|mut owners| owners.remove(&key)).ok();
                }
            },
            "openhellod-enrollment-owner",
        );
        if let Ok(mut owners) = self.enrollment_owners.lock() {
            owners.insert(handle.to_string(), task);
        }
    }

    fn release_enrollment_owner(&self, handle: &str) {
        if let Ok(mut owners) = self.enrollment_owners.lock() {
            owners.remove(handle);
        }
    }

    async fn session_uid(&self, handle: &str) -> Result<u32, ServiceError> {
        let handle = handle.to_string();
        self.with_core(move |core| core.session_uid(&handle)).await
    }
}

fn failure(logger: &Logger, error: DaemonError) -> ServiceError {
    if !matches!(error, DaemonError::Cancelled) {
        logger.log(Level::Error, "operation-failed", &[("reason", Value::reason(&error))]);
    }
    let message = error.user_message().to_string();
    match error {
        DaemonError::InvalidRequest(_) => fdo::Error::InvalidArgs(message).into(),
        DaemonError::CameraBusy(_) => ServiceError::CameraBusy(message),
        DaemonError::SensorStuck(_) => ServiceError::SensorStuck(message),
        DaemonError::NoCamera(_) => ServiceError::NoCamera(message),
        DaemonError::TpmUnavailable(_) => ServiceError::TpmUnavailable(message),
        _ => fdo::Error::Failed(message).into(),
    }
}

fn sealed_memory_file(pixels: &[u8]) -> std::io::Result<std::fs::File> {
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::FileExt;

    let raw = unsafe { libc::memfd_create(c"openhello-enroll-frame".as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING) };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let file = unsafe { std::fs::File::from_raw_fd(raw) };
    file.write_all_at(pixels, 0)?;
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    if unsafe { libc::fcntl(raw, libc::F_ADD_SEALS, seals) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

async fn caller_process(conn: &Connection, header: &Header<'_>) -> Option<ProcessKey> {
    let sender = header.sender()?;
    let dbus = fdo::DBusProxy::new(conn).await.ok()?;
    let pid = dbus.get_connection_unix_process_id(sender.clone().into()).await.ok()?;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    Some((pid, process_start_time(&stat)?))
}

pub fn process_start_time(stat: &str) -> Option<u64> {
    stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()
}

async fn resolve_caller(conn: &Connection, header: &Header<'_>) -> fdo::Result<Caller> {
    let sender = header.sender().ok_or_else(|| fdo::Error::AuthFailed("message has no sender".into()))?;
    let dbus = fdo::DBusProxy::new(conn).await?;
    let uid = dbus.get_connection_unix_user(sender.clone().into()).await?;
    Ok(Caller { bus_name: sender.to_string(), uid })
}

#[interface(name = "io.openhello.Biometrics1")]
impl Service {
    async fn enroll_begin(
        &self,
        uid: u32,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, ServiceError> {
        self.authorize(conn, &header, Action::EnrollBegin, uid).await?;
        let handle = self.with_core(move |core| core.enroll_begin(uid)).await?;
        self.discard_when_owner_leaves(conn, &header, &handle).await;
        Ok(handle)
    }

    async fn enroll_capture(
        &self,
        handle: String,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(String, String, u32, u32), ServiceError> {
        let uid = self.session_uid(&handle).await?;
        self.authorize(conn, &header, Action::EnrollCapture, uid).await?;
        let progress = self.with_core(move |core| core.enroll_capture(&handle)).await?;
        Ok((progress.verdict.as_str().into(), progress.state.as_str().into(), progress.filled, progress.required))
    }

    async fn enroll_frame(
        &self,
        handle: String,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(zbus::zvariant::OwnedFd, u32, u32), ServiceError> {
        let uid = self.session_uid(&handle).await?;
        self.authorize(conn, &header, Action::EnrollFrame, uid).await?;
        let frame = self.with_core(move |core| core.enroll_frame(&handle)).await?;
        let (width, height) = (frame.width, frame.height);
        let file = sealed_memory_file(&frame.pixels).map_err(|error| failure(&self.logger, DaemonError::Backend(format!("preview memory file: {error}"))))?;
        Ok((std::os::fd::OwnedFd::from(file).into(), width, height))
    }

    async fn enroll_commit(
        &self,
        handle: String,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, ServiceError> {
        let uid = self.session_uid(&handle).await?;
        self.authorize(conn, &header, Action::EnrollCommit, uid).await?;
        self.release_enrollment_owner(&handle);
        self.with_core(move |core| core.enroll_commit(&handle)).await?;
        Ok(true)
    }

    async fn enroll_discard(
        &self,
        handle: String,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(), ServiceError> {
        let uid = self.session_uid(&handle).await?;
        self.authorize(conn, &header, Action::EnrollDiscard, uid).await?;
        self.release_enrollment_owner(&handle);
        self.with_core(move |core| core.enroll_discard(&handle)).await
    }

    async fn verify(
        &self,
        uid: u32,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, ServiceError> {
        self.authorize_own_uid_for(conn, &header, uid, "run a face check").await?;
        self.verify_caller(uid, None, conn, &header).await
    }

    async fn verify_for_sign_in(
        &self,
        uid: u32,
        challenge_digest: Vec<u8>,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, ServiceError> {
        self.authorize_own_uid_for(conn, &header, uid, "run a face check").await?;
        let challenge_digest: [u8; openhello_ticket::CHALLENGE_DIGEST_LEN] =
            challenge_digest.try_into().map_err(|_| {
                ServiceError::from(fdo::Error::InvalidArgs(format!(
                    "challenge digest must be {} bytes",
                    openhello_ticket::CHALLENGE_DIGEST_LEN
                )))
            })?;
        let process = caller_process(conn, &header).await;
        match process.and_then(|p| self.recent_decision(p, uid)) {
            Some(true) => {
                self.logger.log(Level::Info, "sign-in-match-reused", &[("uid", Value::Uid(uid))]);
                self.with_core(move |core| {
                    core.reissue_ticket(uid, Some(challenge_digest));
                    Ok(())
                })
                .await?;
                return Ok(true);
            }
            Some(false) => {
                self.logger.log(Level::Info, "sign-in-repeat-skipped", &[("uid", Value::Uid(uid))]);
                return Err(ServiceError::AlreadyDecided("face already checked for this sign-in; use the password".into()));
            }
            None => {}
        }
        let verdict = self.verify_caller(uid, Some(challenge_digest), conn, &header).await?;
        if let Some(process) = process {
            self.remember_decision(process, uid, verdict);
        }
        Ok(verdict)
    }

    async fn identify(
        &self,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<(bool, u32), ServiceError> {
        self.authorize_root_only(conn, &header, "ask who is in front of the camera").await?;
        let watch = CallerWatch::start(conn, &header).await;
        let gone = watch.flag();
        let matched = self.with_core(move |core| core.identify_cancellable(&|| gone.load(Ordering::SeqCst))).await?;
        Ok((matched.is_some(), matched.unwrap_or(0)))
    }

    async fn purge(
        &self,
        uid: u32,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, ServiceError> {
        self.authorize(conn, &header, Action::Purge, uid).await?;
        let purged = self.with_core(move |core| core.purge(uid)).await;
        self.restore_sudo_policy(uid).await;
        purged?;
        Ok(true)
    }

    async fn get_sudo_policy(
        &self,
        uid: u32,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, ServiceError> {
        self.authorize_own_uid(conn, &header, uid).await?;
        let admin = self.admin.clone();
        Ok(match blocking::unblock(move || admin.request(admin_helper::OP_STATUS, uid)).await {
            AdminOutcome::Ok(policy) => policy,
            _ => "unavailable".to_string(),
        })
    }

    async fn restore_root_password_for_sudo(
        &self,
        uid: u32,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, ServiceError> {
        self.authorize(conn, &header, Action::SudoRootPassword, uid).await?;
        let admin = self.admin.clone();
        match blocking::unblock(move || admin.request(admin_helper::OP_RESTORE, uid)).await {
            AdminOutcome::Ok(policy) => {
                self.logger.log(Level::Info, "sudo-policy-restored", &[("uid", Value::Uid(uid)), ("policy", Value::Reason(policy.clone()))]);
                Ok(policy)
            }
            AdminOutcome::Failed(reason) | AdminOutcome::NotAdmin(reason) => {
                self.logger.log(Level::Error, "sudo-policy-restore-failed", &[("uid", Value::Uid(uid)), ("reason", Value::Reason(reason))]);
                Err(fdo::Error::Failed("sudo could not be changed; check the service logs".into()).into())
            }
            AdminOutcome::Unavailable => {
                self.logger.log(Level::Error, "sudo-policy-restore-failed", &[("uid", Value::Uid(uid)), ("reason", Value::Reason("admin helper unavailable".into()))]);
                Err(fdo::Error::Failed("sudo could not be changed; check the service logs".into()).into())
            }
        }
    }

    async fn use_own_password_for_sudo(
        &self,
        uid: u32,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<String, ServiceError> {
        self.authorize(conn, &header, Action::SudoOwnPassword, uid).await?;
        let admin = self.admin.clone();
        match blocking::unblock(move || admin.request(admin_helper::OP_USE_OWN, uid)).await {
            AdminOutcome::Ok(policy) => {
                self.logger.log(Level::Info, "sudo-policy-changed", &[("uid", Value::Uid(uid)), ("policy", Value::Reason(policy.clone()))]);
                Ok(policy)
            }
            AdminOutcome::NotAdmin(_) => {
                self.logger.log(Level::Warn, "sudo-policy-not-administrator", &[("uid", Value::Uid(uid))]);
                Err(fdo::Error::AuthFailed("this account is not an administrator".into()).into())
            }
            AdminOutcome::Failed(reason) => {
                self.logger.log(Level::Error, "sudo-policy-change-failed", &[("uid", Value::Uid(uid)), ("reason", Value::Reason(reason))]);
                Err(fdo::Error::Failed("sudo could not be changed; check the service logs".into()).into())
            }
            AdminOutcome::Unavailable => {
                self.logger.log(Level::Error, "sudo-policy-change-failed", &[("uid", Value::Uid(uid)), ("reason", Value::Reason("admin helper unavailable".into()))]);
                Err(fdo::Error::Failed("sudo could not be changed; check the service logs".into()).into())
            }
        }
    }

    async fn check_ready(&self) -> Result<(), ServiceError> {
        self.with_core(|core| core.check_ready()).await
    }

    async fn get_status(
        &self,
        uid: u32,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> Result<bool, ServiceError> {
        self.authorize_own_uid(conn, &header, uid).await?;
        self.with_core(move |core| core.face_enrolled(uid)).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::admin_helper::{AdminHelperConfig, AdminHelperSocket};
    use crate::polkit_admin::PolkitAdminStore;
    use crate::sudo_policy::SudoPolicyStore;

    use super::*;

    fn my_uid() -> u32 {
        unsafe { libc::getuid() }
    }

    // AdminHelperSocket's Drop reconnects to its socket path to wake its accept-loop thread, so the
    // TempDir (which would delete that path) must be declared, and so dropped, after the socket.
    fn helper(allowed_uid: u32) -> (tempfile::TempDir, AdminHelperSocket, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("admin.sock");
        let sudo = Arc::new(SudoPolicyStore::new(dir.path().join("sudoers.d"), "/nonexistent/sudo", "/nonexistent/visudo"));
        let admin = Arc::new(PolkitAdminStore::new(dir.path().join("rules.d")));
        let config = AdminHelperConfig { path: socket.clone(), allowed_uid, expected_exe: None };
        let helper = AdminHelperSocket::bind(sudo, admin, config).unwrap();
        (dir, helper, socket)
    }

    #[test]
    fn the_client_reports_unavailable_when_nothing_listens() {
        let client = AdminClient::new("/nonexistent/openhello-admin-test.sock");
        assert!(matches!(client.request(admin_helper::OP_STATUS, 1000), AdminOutcome::Unavailable));
    }

    #[test]
    fn status_and_a_non_administrator_use_own_round_trip_through_the_real_helper_socket() {
        let (_dir, _helper, socket) = helper(my_uid());
        let client = AdminClient::new(socket);
        match client.request(admin_helper::OP_STATUS, my_uid()) {
            AdminOutcome::Ok(policy) => assert_eq!(policy, "unavailable"),
            _ => panic!("expected the helper to report an unavailable sudo policy"),
        }
        match client.request(admin_helper::OP_USE_OWN, my_uid()) {
            AdminOutcome::NotAdmin(reason) => assert_eq!(reason, "this account is not an administrator"),
            _ => panic!("expected the helper to refuse a non-administrator"),
        }
    }

    // @spec:AC-125
    #[test]
    fn a_peer_whose_uid_the_helper_does_not_expect_gets_nothing_back() {
        let (_dir, _helper, socket) = helper(my_uid() + 1);
        let client = AdminClient::new(socket);
        assert!(matches!(client.request(admin_helper::OP_STATUS, my_uid()), AdminOutcome::Unavailable));
    }

    fn fake_admin_server(status: u8, message: &'static [u8]) -> (tempfile::TempDir, PathBuf) {
        fake_admin_server_after(Duration::ZERO, status, message)
    }

    fn fake_admin_server_after(delay: Duration, status: u8, message: &'static [u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("admin.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut header = [0u8; 3];
                if stream.read_exact(&mut header).is_ok() {
                    let len = usize::from(u16::from_be_bytes([header[1], header[2]]));
                    let mut payload = vec![0u8; len];
                    let _ = stream.read_exact(&mut payload);
                    std::thread::sleep(delay);
                    let mut reply = vec![status];
                    reply.extend_from_slice(&(message.len() as u16).to_be_bytes());
                    reply.extend_from_slice(message);
                    let _ = stream.write_all(&reply);
                }
            }
        });
        (dir, socket)
    }

    // @spec:AC-160
    #[test]
    fn admin_proxied_polkit_maps_a_real_polkit_decision_through_the_admin_helper_wire_protocol() {
        let (_dir, socket) = fake_admin_server(admin_helper::STATUS_AUTHORIZED, b"");
        let client = AdminProxiedPolkit::new(socket);
        let result = async_io::block_on(client.is_authorized("io.openhello.biometrics.purge", ":1.9"));
        assert_eq!(result, Ok(true));
    }

    // @spec:AC-160
    #[test]
    fn a_password_typed_slower_than_the_admin_io_timeout_still_authorizes() {
        let (_dir, socket) = fake_admin_server_after(ADMIN_IO_TIMEOUT + Duration::from_secs(1), admin_helper::STATUS_AUTHORIZED, b"");
        let client = AdminProxiedPolkit::new(socket);
        let result = async_io::block_on(client.is_authorized("io.openhello.biometrics.enroll-begin", ":1.9"));
        assert_eq!(result, Ok(true));
    }

    #[test]
    fn admin_proxied_polkit_maps_denied_to_ok_false() {
        let (_dir, socket) = fake_admin_server(admin_helper::STATUS_DENIED, b"");
        let client = AdminProxiedPolkit::new(socket);
        let result = async_io::block_on(client.is_authorized("io.openhello.biometrics.enroll-begin", ":1.9"));
        assert_eq!(result, Ok(false));
    }

    #[test]
    fn admin_proxied_polkit_maps_failed_to_an_error_carrying_the_reason() {
        let (_dir, socket) = fake_admin_server(admin_helper::STATUS_FAILED, b"polkit unreachable");
        let client = AdminProxiedPolkit::new(socket);
        let result = async_io::block_on(client.is_authorized("io.openhello.biometrics.enroll-begin", ":1.9"));
        assert_eq!(result, Err("polkit unreachable".to_string()));
    }

    #[test]
    fn admin_proxied_polkit_reports_unavailable_when_nothing_listens() {
        let client = AdminProxiedPolkit::new("/nonexistent/openhello-admin-test.sock");
        let result = async_io::block_on(client.is_authorized("io.openhello.biometrics.enroll-begin", ":1.9"));
        assert!(result.is_err());
    }
}
