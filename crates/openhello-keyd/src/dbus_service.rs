use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use zbus::message::Header;
use zbus::{fdo, interface, Connection};
use zeroize::Zeroizing;

use crate::logging::{log, Level, Value};
use crate::{KeydError, Protectors};

pub const BUS_NAME: &str = "io.openhello.Keyd1";
pub const OBJECT_PATH: &str = "/io/openhello/Keyd1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Provision,
    SetPin,
    Purge,
}

impl Action {
    pub fn polkit_id(self) -> &'static str {
        match self {
            Action::Provision => "io.openhello.keyd.provision",
            Action::SetPin => "io.openhello.keyd.set-pin",
            Action::Purge => "io.openhello.keyd.purge",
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
    fn authorize<'a>(
        &'a self,
        action: Action,
        caller: &'a Caller,
        target_uid: u32,
    ) -> AuthFuture<'a>;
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

// openhellod runs as a dedicated account and has already enforced polkit and same-uid for its own
// Purge before asking keyd to drop that uid's key; no other non-root caller gets this shortcut.
pub struct ServicePeerAuthorizer {
    inner: Arc<dyn Authorizer>,
    service_uid: u32,
}

impl ServicePeerAuthorizer {
    pub fn new(inner: Arc<dyn Authorizer>, service_uid: u32) -> Self {
        Self { inner, service_uid }
    }
}

impl Authorizer for ServicePeerAuthorizer {
    fn authorize<'a>(
        &'a self,
        action: Action,
        caller: &'a Caller,
        target_uid: u32,
    ) -> AuthFuture<'a> {
        if action == Action::Purge && self.service_uid != 0 && caller.uid == self.service_uid {
            return Box::pin(async { Ok(()) });
        }
        self.inner.authorize(action, caller, target_uid)
    }
}

pub struct Service {
    protectors: Arc<Protectors>,
    authorizer: Arc<dyn Authorizer>,
}

impl Service {
    pub fn new(protectors: Arc<Protectors>, authorizer: Arc<dyn Authorizer>) -> Self {
        Self {
            protectors,
            authorizer,
        }
    }

    async fn authorize(
        &self,
        conn: &Connection,
        header: &Header<'_>,
        action: Action,
        target_uid: u32,
    ) -> fdo::Result<()> {
        let caller = resolve_caller(conn, header).await?;
        self.authorizer
            .authorize(action, &caller, target_uid)
            .await
            .map_err(|reason| {
                log(
                    Level::Warn,
                    "authorization-refused",
                    &[
                        ("action", Value::Label(action.polkit_id())),
                        ("caller_uid", Value::Uid(caller.uid)),
                        ("target_uid", Value::Uid(target_uid)),
                    ],
                );
                fdo::Error::AuthFailed(format!("{}: {reason}", action.polkit_id()))
            })
    }

    async fn authorize_own_uid(
        &self,
        conn: &Connection,
        header: &Header<'_>,
        target_uid: u32,
    ) -> fdo::Result<()> {
        let caller = resolve_caller(conn, header).await?;
        if caller.uid == 0 || caller.uid == target_uid {
            return Ok(());
        }
        log(
            Level::Warn,
            "authorization-refused",
            &[
                ("action", Value::Label("get-status")),
                ("caller_uid", Value::Uid(caller.uid)),
                ("target_uid", Value::Uid(target_uid)),
            ],
        );
        Err(fdo::Error::AuthFailed(format!(
            "uid {} may not read the status of uid {target_uid}",
            caller.uid
        )))
    }

    async fn run<T: Send + 'static>(
        &self,
        action: Action,
        uid: u32,
        operation: impl FnOnce(&Protectors) -> Result<T, KeydError> + Send + 'static,
    ) -> fdo::Result<T> {
        let protectors = self.protectors.clone();
        let outcome = blocking::unblock(move || operation(&protectors)).await;
        if outcome.is_ok() {
            log(
                Level::Info,
                "operation-done",
                &[
                    ("action", Value::Label(action.polkit_id())),
                    ("uid", Value::Uid(uid)),
                ],
            );
        }
        outcome.map_err(|error| {
            log(
                Level::Error,
                "operation-failed",
                &[
                    ("action", Value::Label(action.polkit_id())),
                    ("uid", Value::Uid(uid)),
                    ("reason", Value::Reason(error.to_string())),
                ],
            );
            match error {
                KeydError::InvalidPin | KeydError::InvalidUid(_) | KeydError::InvalidSecret => {
                    fdo::Error::InvalidArgs(error.to_string())
                }
                _ => fdo::Error::Failed(error.to_string()),
            }
        })
    }
}

async fn resolve_caller(conn: &Connection, header: &Header<'_>) -> fdo::Result<Caller> {
    let sender = header
        .sender()
        .ok_or_else(|| fdo::Error::AuthFailed("message has no sender".into()))?;
    let dbus = fdo::DBusProxy::new(conn).await?;
    let uid = dbus.get_connection_unix_user(sender.clone().into()).await?;
    Ok(Caller {
        bus_name: sender.to_string(),
        uid,
    })
}

#[interface(name = "io.openhello.Keyd1")]
impl Service {
    async fn provision(
        &self,
        uid: u32,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<String> {
        self.authorize(conn, &header, Action::Provision, uid)
            .await?;
        let code = self
            .run(Action::Provision, uid, move |p| {
                let code = p.provision_protectors(uid)?;
                p.keyd().backfill_auth_keys();
                Ok(code)
            })
            .await?;
        Ok(code.reveal().to_string())
    }

    async fn set_pin(
        &self,
        uid: u32,
        pin: String,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<bool> {
        let pin = Zeroizing::new(pin);
        self.authorize(conn, &header, Action::SetPin, uid).await?;
        self.run(Action::SetPin, uid, move |p| p.set_pin(uid, &pin))
            .await?;
        Ok(true)
    }

    async fn purge(
        &self,
        uid: u32,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<bool> {
        self.authorize(conn, &header, Action::Purge, uid).await?;
        self.run(Action::Purge, uid, move |p| p.purge(uid)).await?;
        Ok(true)
    }

    async fn get_status(
        &self,
        uid: u32,
        #[zbus(connection)] conn: &Connection,
        #[zbus(header)] header: Header<'_>,
    ) -> fdo::Result<(bool, bool)> {
        self.authorize_own_uid(conn, &header, uid).await?;
        let protectors = self.protectors.clone();
        blocking::unblock(move || protectors.status(uid))
            .await
            .map_err(|error| match error {
                KeydError::InvalidUid(_) => fdo::Error::InvalidArgs(error.to_string()),
                _ => fdo::Error::Failed(error.to_string()),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Recording(Mutex<Vec<(Action, u32)>>);

    impl Authorizer for Recording {
        fn authorize<'a>(&'a self, action: Action, caller: &'a Caller, _: u32) -> AuthFuture<'a> {
            self.0.lock().unwrap().push((action, caller.uid));
            Box::pin(async { Err("inner refused".to_string()) })
        }
    }

    fn caller(uid: u32) -> Caller {
        Caller { bus_name: ":1.7".into(), uid }
    }

    #[test]
    // @spec:AC-124
    fn only_openhellods_service_account_may_purge_another_uids_key_without_polkit() {
        let inner = Arc::new(Recording(Mutex::new(vec![])));
        let authorizer = ServicePeerAuthorizer::new(inner.clone(), 971);
        assert!(async_io::block_on(authorizer.authorize(Action::Purge, &caller(971), 1000)).is_ok());
        assert!(inner.0.lock().unwrap().is_empty());

        assert!(async_io::block_on(authorizer.authorize(Action::Provision, &caller(971), 1000)).is_err());
        assert!(async_io::block_on(authorizer.authorize(Action::Purge, &caller(1001), 1000)).is_err());
        assert_eq!(*inner.0.lock().unwrap(), vec![(Action::Provision, 971), (Action::Purge, 1001)]);

        let unset = ServicePeerAuthorizer::new(inner.clone(), 0);
        assert!(async_io::block_on(unset.authorize(Action::Purge, &caller(0), 1000)).is_err());
    }
}
