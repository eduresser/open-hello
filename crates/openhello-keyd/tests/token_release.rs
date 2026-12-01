mod support;

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use openhello_auth_proto::{
    auth_message, decode_public_key, request_payload, split_release_reply, CHALLENGE_LEN,
    SIGNATURE_LEN,
};
use openhello_keyd::logging::{self, Level, LogSink};
use openhello_keyd::{
    Protectors, TicketSocket, TicketSocketConfig, TokenSocket, TokenSocketConfig, OP_TICKET,
    OP_TOKEN_AUTH, OP_TOKEN_AUTH_RELEASE, OP_TOKEN_SEAL_SECRET, STATUS_ACCEPTED, TOKEN_OK,
    TOKEN_REFUSED,
};
use openhello_ticket::{challenge_digest, Issuer};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use support::{rig, Rig, TokenClient};

const OTHER_UID: u32 = 2998;
const SERVICE: &str = "login";
const CHALLENGE: [u8; CHALLENGE_LEN] = [0x6d; CHALLENGE_LEN];
const PASSWORD: &str = "Correct Horse 9 battery staple";

fn uid() -> u32 {
    let uid = unsafe { libc::getuid() };
    assert!(
        uid <= 0xFFFF,
        "run the tests as a regular user (uid {uid} is outside 0..=65535)"
    );
    uid
}

fn shadow_path(rig: &Rig) -> PathBuf {
    rig.config.store_dir.with_file_name("shadow")
}

fn shadow_line(salt: &str) -> String {
    format!(
        "user{}:$6$rounds=5000${salt}$SGFzaEZvclRoZVRlc3RVc2Vy:20000:0:99999:7:::\n",
        uid()
    )
}

fn provisioned(rig: &Rig) -> Arc<Protectors> {
    static DONE: OnceLock<Arc<Protectors>> = OnceLock::new();
    DONE.get_or_init(|| {
        let mut config = rig.config.clone();
        config.shadow_file = shadow_path(rig);
        let protectors = Arc::new(Protectors::new(config).unwrap());
        protectors.provision_protectors(uid()).unwrap();
        protectors.provision_protectors(OTHER_UID).unwrap();
        protectors
    })
    .clone()
}

struct Served {
    protectors: Arc<Protectors>,
    user: TokenSocket,
    root: TokenSocket,
    dir: tempfile::TempDir,
}

fn served(rig: &Rig) -> Served {
    rig.clear_lockout();
    std::fs::write(shadow_path(rig), shadow_line("saltsalt")).unwrap();
    let protectors = provisioned(rig);
    protectors.login_secrets().purge(uid()).unwrap();
    protectors.take_grant(uid());
    protectors.take_grant(OTHER_UID);
    let dir = tempfile::tempdir().unwrap();
    let bind = |name: &str| TokenSocketConfig {
        path: dir.path().join(name),
    };
    let user = TokenSocket::bind(protectors.clone(), bind("user.sock")).unwrap();
    let root = TokenSocket::bind_with_peer_uid(protectors.clone(), bind("root.sock"), 0).unwrap();
    Served {
        protectors,
        user,
        root,
        dir,
    }
}

impl Served {
    fn grant(&self, ticket_uid: u32) {
        self.grant_bytes(Issuer::new(self.protectors.ticket_key()).issue(ticket_uid).unwrap().encode().to_vec());
    }

    fn grant_for_challenge(&self, ticket_uid: u32, challenge: &[u8; CHALLENGE_LEN]) {
        let ticket = Issuer::new(self.protectors.ticket_key())
            .issue_for_challenge(ticket_uid, challenge_digest(challenge))
            .unwrap()
            .encode()
            .to_vec();
        self.grant_bytes(ticket);
    }

    fn grant_bytes(&self, ticket: Vec<u8>) {
        let socket = TicketSocket::bind(
            self.protectors.clone(),
            TicketSocketConfig {
                path: self.dir.path().join("ticket.sock"),
                allowed_uid: uid(),
                expected_exe: None,
            },
        )
        .unwrap();
        let mut stream = UnixStream::connect(socket.path()).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut frame = vec![OP_TICKET];
        frame.extend_from_slice(&(ticket.len() as u16).to_be_bytes());
        frame.extend_from_slice(&ticket);
        stream.write_all(&frame).unwrap();
        let mut status = [0u8; 1];
        stream.read_exact(&mut status).unwrap();
        assert_eq!(status[0], STATUS_ACCEPTED);
    }

    fn client(&self, root: bool) -> TokenClient {
        let socket = if root { &self.root } else { &self.user };
        TokenClient::connect(socket.path(), uid())
    }

    fn seal(&self, root: bool, named: u32, password: &[u8]) -> u8 {
        let payload = [named.to_be_bytes().to_vec(), password.to_vec()].concat();
        self.client(root)
            .send(OP_TOKEN_SEAL_SECRET, &payload)
            .expect("keyd answers")
            .0
    }

    fn release_on(&self, client: &mut TokenClient) -> (u8, Vec<u8>) {
        self.release_on_with_challenge(client, &CHALLENGE)
    }

    fn release_on_with_challenge(&self, client: &mut TokenClient, challenge: &[u8; CHALLENGE_LEN]) -> (u8, Vec<u8>) {
        client
            .send(
                OP_TOKEN_AUTH_RELEASE,
                &request_payload(SERVICE, challenge).unwrap(),
            )
            .expect("keyd answers")
    }

    fn release(&self, root: bool) -> (u8, Vec<u8>) {
        self.release_on(&mut self.client(root))
    }

    fn released_with_fresh_grant(&self) -> Vec<u8> {
        self.grant(uid());
        let (status, body) = self.release(true);
        assert_eq!(status, TOKEN_OK);
        let (_, _, secret) = split_release_reply(&body).unwrap();
        secret.to_vec()
    }
}

fn verifies(rig: &Rig, signature: &[u8]) -> bool {
    let text = std::fs::read_to_string(rig.config.auth_dir.join(format!("{}.pub", uid()))).unwrap();
    let key = VerifyingKey::from_sec1_bytes(&decode_public_key(&text).unwrap()).unwrap();
    key.verify_prehash(
        &auth_message(uid(), SERVICE, &CHALLENGE),
        &Signature::from_slice(signature).unwrap(),
    )
    .is_ok()
}

fn secret_dir(rig: &Rig) -> PathBuf {
    rig.config
        .store_dir
        .join("login-secrets")
        .join(uid().to_string())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn files_contain(dir: &Path, needle: &[u8]) -> bool {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            let path = entry.path();
            if path.is_dir() {
                files_contain(&path, needle)
            } else {
                contains(&std::fs::read(&path).unwrap_or_default(), needle)
            }
        })
}

#[derive(Default)]
struct Lines(Mutex<Vec<String>>);

impl LogSink for Lines {
    fn write_line(&self, line: &str) {
        self.0.lock().unwrap().push(line.to_string());
    }
}

// @spec:AC-086
#[test]
fn the_secret_is_released_once_and_only_against_a_fresh_ticket_for_that_user() {
    let rig = rig();
    let served = served(&rig);
    assert_eq!(served.seal(true, uid(), PASSWORD.as_bytes()), TOKEN_OK);

    assert_eq!(
        served.release(true),
        (TOKEN_REFUSED, Vec::new()),
        "no ticket"
    );

    served.grant(OTHER_UID);
    assert_eq!(
        served.release(true),
        (TOKEN_REFUSED, Vec::new()),
        "a ticket for another uid"
    );
    served.protectors.take_grant(OTHER_UID);

    served.grant(uid());
    let mut client = served.client(true);
    let (status, body) = served.release_on(&mut client);
    assert_eq!(status, TOKEN_OK);
    let (signature, state, secret) = split_release_reply(&body).unwrap();
    assert_eq!(signature.len(), SIGNATURE_LEN);
    assert!(verifies(&rig, signature));
    assert_eq!(state, openhello_auth_proto::RELEASE_SECRET);
    assert_eq!(secret, PASSWORD.as_bytes());

    assert_eq!(
        served.release_on(&mut client),
        (TOKEN_REFUSED, Vec::new()),
        "the ticket is spent on the same connection"
    );
    assert_eq!(
        served.release(true),
        (TOKEN_REFUSED, Vec::new()),
        "the ticket is spent for new connections"
    );
    let mut plain = served.client(true);
    assert_eq!(
        plain
            .send(
                OP_TOKEN_AUTH,
                &request_payload(SERVICE, &CHALLENGE).unwrap()
            )
            .unwrap(),
        (TOKEN_REFUSED, Vec::new()),
        "nor can plain AUTH reuse it"
    );
}

// @spec:AC-111
#[test]
fn a_ticket_bound_to_one_challenge_refuses_to_sign_a_different_one() {
    let rig = rig();
    let served = served(&rig);
    assert_eq!(served.seal(true, uid(), PASSWORD.as_bytes()), TOKEN_OK);

    served.grant_for_challenge(uid(), &CHALLENGE);
    let other_challenge = [0x11u8; CHALLENGE_LEN];
    let mut client = served.client(true);
    assert_eq!(
        served.release_on_with_challenge(&mut client, &other_challenge),
        (TOKEN_REFUSED, Vec::new()),
        "a match bound to one PAM challenge must not sign a different one"
    );

    let (status, body) = served.release_on(&mut client);
    assert_eq!(
        status, TOKEN_OK,
        "the same grant still signs the challenge it was actually minted for"
    );
    let (signature, state, secret) = split_release_reply(&body).unwrap();
    assert!(verifies(&rig, signature));
    assert_eq!(state, openhello_auth_proto::RELEASE_SECRET);
    assert_eq!(secret, PASSWORD.as_bytes());
}

// @spec:AC-111
#[test]
fn a_grant_with_no_bound_challenge_still_signs_any_challenge_as_before() {
    let rig = rig();
    let served = served(&rig);
    assert_eq!(served.seal(true, uid(), PASSWORD.as_bytes()), TOKEN_OK);

    served.grant(uid());
    let unrelated_challenge = [0x22u8; CHALLENGE_LEN];
    let mut client = served.client(true);
    let (status, _) = served.release_on_with_challenge(&mut client, &unrelated_challenge);
    assert_eq!(
        status, TOKEN_OK,
        "a grant from a plain Verify/Identify call (no PAM request) is unaffected by AC-111"
    );
}

// @spec:AC-087
#[test]
fn only_a_root_peer_seals_and_bad_requests_leave_the_secret_unchanged() {
    let rig = rig();
    let served = served(&rig);

    assert_eq!(
        served.seal(false, uid(), b"attacker password"),
        TOKEN_REFUSED
    );
    assert!(!secret_dir(&rig).exists(), "nothing was sealed");

    assert_eq!(served.seal(true, uid(), PASSWORD.as_bytes()), TOKEN_OK);
    let stored = std::fs::read(secret_dir(&rig).join("secret.bin")).unwrap();

    assert_eq!(
        served.seal(false, uid(), b"attacker password"),
        TOKEN_REFUSED
    );
    for (named, password) in [
        (OTHER_UID, &b"other user"[..]),
        (uid(), &b""[..]),
        (uid(), &[0xff, 0xfe][..]),
        (uid(), &b"nul\0inside"[..]),
        (uid(), &[b'x'; 513][..]),
    ] {
        assert_eq!(served.seal(true, named, password), TOKEN_REFUSED);
    }
    let mut short = served.client(true);
    assert_eq!(
        short.send(OP_TOKEN_SEAL_SECRET, &[0, 0]).unwrap().0,
        TOKEN_REFUSED
    );
    assert_eq!(
        std::fs::read(secret_dir(&rig).join("secret.bin")).unwrap(),
        stored
    );
    assert_eq!(served.released_with_fresh_grant(), PASSWORD.as_bytes());

    std::fs::write(shadow_path(&rig), "someone:$6$x$y:1::\n").unwrap();
    assert_eq!(
        served.seal(true, uid(), b"no shadow entry"),
        TOKEN_REFUSED,
        "an account outside /etc/shadow cannot be sealed"
    );
}

// @spec:AC-088
#[test]
fn the_password_never_reaches_non_root_replies_logs_or_the_store() {
    let rig = rig();
    let served = served(&rig);
    let lines = Arc::new(Lines::default());
    logging::configure(Level::Trace, lines.clone());

    let mut outsider = served.client(false);
    let payload = [uid().to_be_bytes().to_vec(), PASSWORD.as_bytes().to_vec()].concat();
    assert_eq!(
        outsider.send(OP_TOKEN_SEAL_SECRET, &payload).unwrap().0,
        TOKEN_REFUSED
    );
    assert_eq!(served.seal(true, uid(), PASSWORD.as_bytes()), TOKEN_OK);
    served.grant(uid());
    let (status, body) = served.release_on(&mut outsider);
    assert_eq!(status, TOKEN_OK);
    assert_eq!(split_release_reply(&body).unwrap().2, b"");
    assert_eq!(served.released_with_fresh_grant(), PASSWORD.as_bytes());
    assert_eq!(
        served.seal(true, OTHER_UID, PASSWORD.as_bytes()),
        TOKEN_REFUSED
    );
    std::fs::write(shadow_path(&rig), shadow_line("changed")).unwrap();
    assert_eq!(served.released_with_fresh_grant(), b"");

    logging::set_level(Level::Info);
    let logged = lines.0.lock().unwrap().join("\n");
    assert!(logged.contains("token-secret-sealed"));
    assert!(logged.contains("token-seal-refused"));
    assert!(!logged.contains(PASSWORD));
    assert!(!contains(&outsider.received, PASSWORD.as_bytes()));
    assert!(!files_contain(&rig.config.store_dir, PASSWORD.as_bytes()));
}

// @spec:AC-080
#[test]
fn a_changed_shadow_entry_withholds_and_discards_the_secret() {
    let rig = rig();
    let served = served(&rig);
    assert_eq!(served.seal(true, uid(), PASSWORD.as_bytes()), TOKEN_OK);
    assert!(secret_dir(&rig).join("secret.bin").exists());

    std::fs::write(shadow_path(&rig), shadow_line("othersalt")).unwrap();
    served.grant(uid());
    let (status, body) = served.release(true);
    assert_eq!(status, TOKEN_OK, "the face still signs in alone");
    let (signature, state, secret) = split_release_reply(&body).unwrap();
    assert!(verifies(&rig, signature));
    assert_eq!(
        state,
        openhello_auth_proto::RELEASE_NONE,
        "a stale password is discarded, not withheld: the face still signs in alone (AC-080)"
    );
    assert!(secret.is_empty());
    assert!(!secret_dir(&rig).exists(), "the stale secret is gone");

    std::fs::write(shadow_path(&rig), shadow_line("saltsalt")).unwrap();
    assert_eq!(served.released_with_fresh_grant(), b"");
}

// @spec:AC-107
#[test]
fn a_damaged_secret_is_withheld_distinctly_from_no_secret_ever_being_held() {
    let rig = rig();
    let served = served(&rig);
    assert_eq!(served.seal(true, uid(), PASSWORD.as_bytes()), TOKEN_OK);
    let secret_file = secret_dir(&rig).join("secret.bin");
    let mut stored = std::fs::read(&secret_file).unwrap();
    stored[0] ^= 0xff;
    std::fs::write(&secret_file, &stored).unwrap();

    let lines = Arc::new(Lines::default());
    logging::configure(Level::Trace, lines.clone());

    served.grant(uid());
    let (status, body) = served.release(true);
    assert_eq!(status, TOKEN_OK, "the face match itself still succeeds");
    let (signature, state, secret) = split_release_reply(&body).unwrap();
    assert!(verifies(&rig, signature));
    assert_eq!(
        state,
        openhello_auth_proto::RELEASE_WITHHELD,
        "a damaged secret must be distinguishable from no secret ever being held"
    );
    assert!(secret.is_empty());

    logging::set_level(Level::Info);
    let logged = lines.0.lock().unwrap().join("\n");
    assert!(logged.contains("token-release-withheld"));
}

#[test]
fn a_non_root_peer_gets_the_same_reply_shape_with_or_without_a_secret() {
    let rig = rig();
    let served = served(&rig);
    let shape = |served: &Served| {
        served.grant(uid());
        let (status, body) = served.release(false);
        assert_eq!(status, TOKEN_OK);
        assert!(verifies(&rig, &body[..SIGNATURE_LEN]));
        (body.len(), body[SIGNATURE_LEN..].to_vec())
    };

    let without = shape(&served);
    assert_eq!(served.seal(true, uid(), PASSWORD.as_bytes()), TOKEN_OK);
    let with = shape(&served);

    assert_eq!(
        without,
        (
            SIGNATURE_LEN + 1 + 2,
            [vec![openhello_auth_proto::RELEASE_NONE], vec![0, 0]].concat()
        )
    );
    assert_eq!(with, without);
    assert_eq!(served.released_with_fresh_grant(), PASSWORD.as_bytes());
}

const NEVER_ENROLLED_UID: u32 = 2990;
const RESTARTED_UID: u32 = 2991;
const NEWEST_UID: u32 = 2992;

struct Fresh {
    protectors: Arc<Protectors>,
    root: TokenSocket,
    _dir: tempfile::TempDir,
}

fn unprovisioned(rig: &Rig, ttl: Duration, uids: &[u32]) -> Fresh {
    rig.clear_lockout();
    let lines: String = uids
        .iter()
        .map(|uid| {
            format!(
                "user{uid}:$6$rounds=5000$saltsalt$SGFzaEZvclRoZVRlc3RVc2Vy:20000:0:99999:7:::\n"
            )
        })
        .collect();
    std::fs::write(shadow_path(rig), lines).unwrap();
    let mut config = rig.config.clone();
    config.shadow_file = shadow_path(rig);
    config.pending_password_ttl = ttl;
    let protectors = Arc::new(Protectors::new(config).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let root = TokenSocket::bind_with_peer_uid(
        protectors.clone(),
        TokenSocketConfig {
            path: dir.path().join("root.sock"),
        },
        0,
    )
    .unwrap();
    Fresh {
        protectors,
        root,
        _dir: dir,
    }
}

impl Fresh {
    fn seal(&self, uid: u32, password: &[u8]) -> u8 {
        let payload = [uid.to_be_bytes().to_vec(), password.to_vec()].concat();
        TokenClient::connect(self.root.path(), uid)
            .send(OP_TOKEN_SEAL_SECRET, &payload)
            .expect("keyd answers")
            .0
    }
}

fn nothing_stored_for(rig: &Rig, uid: u32) -> bool {
    let out = rig.tpm2("tpm2_getcap", &["handles-persistent"]);
    assert!(out.status.success());
    let handle = format!("0x{:x}", 0x8109_0000u32 | uid);
    !String::from_utf8_lossy(&out.stdout)
        .to_ascii_lowercase()
        .contains(&handle)
        && !rig
            .config
            .store_dir
            .join("login-secrets")
            .join(uid.to_string())
            .exists()
}

fn released_for(protectors: &Protectors, uid: u32) -> Option<String> {
    let secrets = protectors.login_secrets();
    let entry = secrets.shadow_entry(uid).unwrap().unwrap();
    secrets
        .release(uid, &entry)
        .unwrap()
        .map(|secret| secret.as_str().to_string())
}

// @spec:AC-092
#[test]
fn a_password_for_a_user_who_never_finishes_enrolling_lives_only_in_memory_and_expires() {
    let rig = rig();
    let expiring = unprovisioned(&rig, Duration::from_millis(300), &[NEVER_ENROLLED_UID]);

    assert_eq!(
        expiring.seal(NEVER_ENROLLED_UID, PASSWORD.as_bytes()),
        TOKEN_OK
    );
    assert!(nothing_stored_for(&rig, NEVER_ENROLLED_UID));
    assert!(!files_contain(&rig.config.store_dir, PASSWORD.as_bytes()));
    std::thread::sleep(Duration::from_millis(400));
    expiring
        .protectors
        .provision_protectors(NEVER_ENROLLED_UID)
        .unwrap();
    assert!(nothing_stored_for(&rig, NEVER_ENROLLED_UID), "expired");
    assert_eq!(released_for(&expiring.protectors, NEVER_ENROLLED_UID), None);
    drop(expiring);

    let before = unprovisioned(&rig, Duration::from_secs(900), &[RESTARTED_UID]);
    assert_eq!(before.seal(RESTARTED_UID, PASSWORD.as_bytes()), TOKEN_OK);
    drop(before);
    let restarted = unprovisioned(&rig, Duration::from_secs(900), &[RESTARTED_UID]);
    restarted
        .protectors
        .provision_protectors(RESTARTED_UID)
        .unwrap();
    assert!(nothing_stored_for(&rig, RESTARTED_UID), "keyd restarted");
    assert_eq!(released_for(&restarted.protectors, RESTARTED_UID), None);
}

#[test]
fn the_newest_pending_password_is_sealed_when_the_user_is_provisioned() {
    let rig = rig();
    let fresh = unprovisioned(&rig, Duration::from_secs(900), &[NEWEST_UID]);

    assert_eq!(fresh.seal(NEWEST_UID, b"Older-Password-1"), TOKEN_OK);
    assert_eq!(fresh.seal(NEWEST_UID, PASSWORD.as_bytes()), TOKEN_OK);
    assert!(nothing_stored_for(&rig, NEWEST_UID));

    fresh.protectors.provision_protectors(NEWEST_UID).unwrap();
    assert_eq!(
        released_for(&fresh.protectors, NEWEST_UID).as_deref(),
        Some(PASSWORD)
    );
    assert!(!files_contain(&rig.config.store_dir, PASSWORD.as_bytes()));
}

#[test]
fn a_provisioned_user_is_sealed_at_once() {
    let rig = rig();
    let served = served(&rig);
    assert_eq!(served.seal(true, uid(), PASSWORD.as_bytes()), TOKEN_OK);
    assert!(secret_dir(&rig).join("secret.bin").exists());
    assert_eq!(
        released_for(&served.protectors, uid()).as_deref(),
        Some(PASSWORD)
    );
}
