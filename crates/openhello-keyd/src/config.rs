use std::ffi::CString;
use std::path::PathBuf;

use crate::logging::Level;
use crate::{KeydConfig, TicketSocketConfig, TokenSocketConfig, UnlockSocketConfig};

pub const DEFAULT_TICKET_SOCKET: &str = "/run/openhello/keyd-ticket.sock";
pub const DEFAULT_UNLOCK_SOCKET: &str = "/run/openhello/keyd-unlock.sock";
pub const DEFAULT_TOKEN_SOCKET: &str = "/run/openhello/keyd-token.sock";
pub const OPENHELLOD_ACCOUNT: &str = "openhello";

pub fn uid_for_user_name(name: &str) -> Option<u32> {
    let cname = CString::new(name).ok()?;
    let mut buffer = vec![0u8; 4096];
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe { libc::getpwnam_r(cname.as_ptr(), &mut entry, buffer.as_mut_ptr().cast(), buffer.len(), &mut found) };
    (rc == 0 && !found.is_null()).then_some(entry.pw_uid)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusKind {
    System,
    Session,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMode {
    Polkit,
    RootOnly,
}

#[derive(Debug)]
pub struct DaemonConfig {
    pub keyd: KeydConfig,
    pub ticket: TicketSocketConfig,
    pub unlock: UnlockSocketConfig,
    pub token: TokenSocketConfig,
    pub bus: BusKind,
    pub auth: AuthMode,
    pub log_level: Level,
}

impl DaemonConfig {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|name| std::env::var(name).ok(), uid_for_user_name)
    }

    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        resolve_uid: impl Fn(&str) -> Option<u32>,
    ) -> Result<Self, String> {
        let get = |name: &str| lookup(name).filter(|v| !v.is_empty());
        let store = get("OPENHELLO_KEYD_STORE_DIR")
            .ok_or("OPENHELLO_KEYD_STORE_DIR must name the token store directory")?;
        let mut keyd = KeydConfig::new(store);
        keyd.tcti = get("OPENHELLO_KEYD_TCTI");
        if let Some(mapfile) = get("OPENHELLO_KEYD_MAPFILE") {
            keyd.mapfile = PathBuf::from(mapfile);
        }
        if let Some(dir) = get("OPENHELLO_KEYD_AUTH_DIR") {
            keyd.auth_dir = PathBuf::from(dir);
        }
        keyd.prefix = get("OPENHELLO_TPM2_PKCS11_PREFIX").map(PathBuf::from);
        keyd.module = get("OPENHELLO_TPM2_PKCS11_MODULE").map(PathBuf::from);
        let allowed_uid = match get("OPENHELLO_KEYD_TICKET_UID") {
            Some(text) => text.parse().map_err(|_| {
                format!("OPENHELLO_KEYD_TICKET_UID must be a numeric uid, got `{text}`")
            })?,
            None => resolve_uid(OPENHELLOD_ACCOUNT).ok_or_else(|| {
                format!("the `{OPENHELLOD_ACCOUNT}` system account does not exist; set OPENHELLO_KEYD_TICKET_UID")
            })?,
        };
        let ticket = TicketSocketConfig {
            path: get("OPENHELLO_KEYD_TICKET_SOCKET")
                .unwrap_or_else(|| DEFAULT_TICKET_SOCKET.into())
                .into(),
            allowed_uid,
            expected_exe: get("OPENHELLO_KEYD_TICKET_EXE").map(PathBuf::from),
        };
        let unlock = UnlockSocketConfig {
            path: get("OPENHELLO_KEYD_UNLOCK_SOCKET")
                .unwrap_or_else(|| DEFAULT_UNLOCK_SOCKET.into())
                .into(),
        };
        let token = TokenSocketConfig {
            path: get("OPENHELLO_KEYD_TOKEN_SOCKET")
                .unwrap_or_else(|| DEFAULT_TOKEN_SOCKET.into())
                .into(),
        };
        let bus = match get("OPENHELLO_KEYD_BUS").as_deref() {
            None | Some("system") => BusKind::System,
            Some("session") => BusKind::Session,
            Some(other) => {
                return Err(format!(
                    "OPENHELLO_KEYD_BUS must be `system` or `session`, got `{other}`"
                ))
            }
        };
        let auth = match get("OPENHELLO_KEYD_AUTH").as_deref() {
            None | Some("polkit") => AuthMode::Polkit,
            Some("root-only") => AuthMode::RootOnly,
            Some(other) => {
                return Err(format!(
                    "OPENHELLO_KEYD_AUTH must be `polkit` or `root-only`, got `{other}`"
                ))
            }
        };
        let log_level = match get("OPENHELLO_KEYD_LOG_LEVEL") {
            None => Level::Info,
            Some(text) => Level::parse(&text).ok_or_else(|| {
                format!(
                    "OPENHELLO_KEYD_LOG_LEVEL must be error|warn|info|debug|trace, got `{text}`"
                )
            })?,
        };
        if ticket.path == unlock.path || ticket.path == token.path || unlock.path == token.path {
            return Err("the ticket, unlock and token sockets must use different paths".into());
        }
        Ok(Self {
            keyd,
            ticket,
            unlock,
            token,
            bus,
            auth,
            log_level,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    const FAKE_OPENHELLOD_UID: u32 = 64198;

    fn fake_resolver(name: &str) -> Option<u32> {
        (name == OPENHELLOD_ACCOUNT).then_some(FAKE_OPENHELLOD_UID)
    }

    fn no_such_account(_: &str) -> Option<u32> {
        None
    }

    #[test]
    fn defaults_are_secure_and_the_store_is_required() {
        let config = DaemonConfig::from_lookup(
            lookup(&[("OPENHELLO_KEYD_STORE_DIR", "/var/lib/k")]),
            fake_resolver,
        )
        .unwrap();
        assert_eq!(config.bus, BusKind::System);
        assert_eq!(config.auth, AuthMode::Polkit);
        assert_eq!(config.ticket.allowed_uid, FAKE_OPENHELLOD_UID);
        assert_eq!(config.ticket.path, PathBuf::from(DEFAULT_TICKET_SOCKET));
        assert_eq!(config.token.path, PathBuf::from(DEFAULT_TOKEN_SOCKET));
        assert!(DaemonConfig::from_lookup(lookup(&[]), fake_resolver)
            .unwrap_err()
            .contains("OPENHELLO_KEYD_STORE_DIR"));
    }

    #[test]
    fn the_ticket_uid_resolves_by_account_name_unless_overridden() {
        let overridden = DaemonConfig::from_lookup(
            lookup(&[("OPENHELLO_KEYD_STORE_DIR", "/s"), ("OPENHELLO_KEYD_TICKET_UID", "7")]),
            fake_resolver,
        )
        .unwrap();
        assert_eq!(overridden.ticket.allowed_uid, 7);
        let error = DaemonConfig::from_lookup(lookup(&[("OPENHELLO_KEYD_STORE_DIR", "/s")]), no_such_account).unwrap_err();
        assert!(error.contains("openhello"), "{error}");
        assert!(error.contains("OPENHELLO_KEYD_TICKET_UID"), "{error}");
    }

    #[test]
    fn invalid_values_are_rejected_with_the_variable_name() {
        for (name, value) in [
            ("OPENHELLO_KEYD_BUS", "mars"),
            ("OPENHELLO_KEYD_AUTH", "none"),
            ("OPENHELLO_KEYD_TICKET_UID", "root"),
            ("OPENHELLO_KEYD_LOG_LEVEL", "loud"),
        ] {
            let error = DaemonConfig::from_lookup(
                lookup(&[("OPENHELLO_KEYD_STORE_DIR", "/s"), (name, value)]),
                fake_resolver,
            )
            .unwrap_err();
            assert!(error.contains(name), "{error}");
        }
        let same = DaemonConfig::from_lookup(
            lookup(&[
                ("OPENHELLO_KEYD_STORE_DIR", "/s"),
                ("OPENHELLO_KEYD_TICKET_SOCKET", "/run/x"),
                ("OPENHELLO_KEYD_UNLOCK_SOCKET", "/run/x"),
            ]),
            fake_resolver,
        );
        assert!(same.unwrap_err().contains("different paths"));
        let clash = DaemonConfig::from_lookup(
            lookup(&[
                ("OPENHELLO_KEYD_STORE_DIR", "/s"),
                ("OPENHELLO_KEYD_TOKEN_SOCKET", "/run/y"),
                ("OPENHELLO_KEYD_UNLOCK_SOCKET", "/run/y"),
            ]),
            fake_resolver,
        );
        assert!(clash.unwrap_err().contains("different paths"));
    }

    #[test]
    fn the_real_resolver_finds_the_running_tests_own_account_and_fails_for_nonsense() {
        let name = std::process::Command::new("id").arg("-un").output().unwrap().stdout;
        let name = String::from_utf8_lossy(&name).trim().to_string();
        let uid = unsafe { libc::getuid() };
        assert_eq!(uid_for_user_name(&name), Some(uid));
        assert_eq!(uid_for_user_name("no-such-openhello-test-account"), None);
    }
}
