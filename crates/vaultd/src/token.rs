//! Security keys: asking one through `vault-token`, and checking what it
//! says.
//!
//! A key is used two ways. To unlock, its hmac-secret output for a fixed
//! salt, given only after user verification, is stretched into the key
//! that unwraps the master key, as a password is. For consent and for
//! freshness, it signs a challenge the core just made up, and the core
//! checks the signature against the public key it saved, sealed, when the
//! key was added. Neither needs the helper to be honest.

use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{DerSignature, VerifyingKey};
use sha2::{Digest, Sha256};
use vaultd_proto::frame;
use vaultd_proto::token::{Asserted, Enrolled, TokenError, TokenEvent, TokenRequest};

use crate::consent::spawn_with_socket;

/// Authenticator data flags.
const UP: u8 = 0x01;
const UV: u8 = 0x04;
/// The most one request may take: waiting for a key, for a choice of
/// keys, and for the touch.
const ASK_MAX: Duration = Duration::from_secs(120);

/// What a key is doing while the core waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    /// No key is plugged in.
    Insert,
    /// A key waits for a touch or a fingerprint.
    Touch,
    Choices(vaultd_proto::token::KeyChoices),
    Using(vaultd_proto::token::KeyKind),
}

/// Asks a key.
pub trait Ask: Send + Sync {
    /// Runs one request. `progress` hears what the key waits for; once
    /// `stop` says so the request is given up.
    fn ask(
        &self,
        request: TokenRequest,
        progress: &mut dyn FnMut(Progress),
        stop: &dyn Fn() -> bool,
    ) -> Result<TokenEvent, TokenError>;
}

/// How the core reaches security keys.
#[derive(Clone, Default)]
pub enum Tokens {
    /// Not at all.
    #[default]
    None,
    /// By starting this program for each request.
    Program(PathBuf),
    /// Some other way. Tests use it.
    Custom(Arc<dyn Ask>),
}

impl Tokens {
    pub fn available(&self) -> bool {
        !matches!(self, Tokens::None)
    }

    fn ask(
        &self,
        request: TokenRequest,
        progress: &mut dyn FnMut(Progress),
        stop: &dyn Fn() -> bool,
    ) -> Result<TokenEvent, TokenError> {
        match self {
            Tokens::None => Err(TokenError::Other(
                "vault-token is not installed next to vaultd".into(),
            )),
            Tokens::Program(program) => ask_program(program, request, progress, stop),
            Tokens::Custom(ask) => ask.ask(request, progress, stop),
        }
    }

    pub fn candidates(&self) -> Result<Vec<vaultd_proto::token::DeviceInfo>, TokenError> {
        self.inventory(TokenRequest::Candidates)
    }

    pub fn devices(&self) -> Result<Vec<vaultd_proto::token::DeviceInfo>, TokenError> {
        self.inventory(TokenRequest::Devices)
    }

    fn inventory(
        &self,
        request: TokenRequest,
    ) -> Result<Vec<vaultd_proto::token::DeviceInfo>, TokenError> {
        match self.ask(request, &mut |_| {}, &|| false)? {
            TokenEvent::Devices(devices) => Ok(devices),
            TokenEvent::Failed(why) => Err(why),
            _ => Err(TokenError::Other("vault-token answered out of turn".into())),
        }
    }

    pub fn enroll(
        &self,
        request: TokenRequest,
        progress: &mut dyn FnMut(Progress),
        stop: &dyn Fn() -> bool,
    ) -> Result<(Enrolled, Asserted), TokenError> {
        match self.ask(request, progress, stop)? {
            TokenEvent::Registered { enrolled, proof } => Ok((enrolled, proof)),
            TokenEvent::Failed(why) => Err(why),
            _ => Err(TokenError::Other("vault-token answered out of turn".into())),
        }
    }

    pub fn probe(&self) -> Result<(), TokenError> {
        match self.ask(TokenRequest::Probe, &mut |_| {}, &|| false)? {
            TokenEvent::Ready => Ok(()),
            TokenEvent::Failed(why) => Err(why),
            _ => Err(TokenError::Other("vault-token answered out of turn".into())),
        }
    }

    pub fn assert(
        &self,
        request: TokenRequest,
        progress: &mut dyn FnMut(Progress),
        stop: &dyn Fn() -> bool,
    ) -> Result<Asserted, TokenError> {
        match self.ask(request, progress, stop)? {
            TokenEvent::Asserted(asserted) => Ok(asserted),
            TokenEvent::Failed(why) => Err(why),
            _ => Err(TokenError::Other("vault-token answered out of turn".into())),
        }
    }
}

/// The relying party a store's credentials are made for.
pub fn rp(store_id: &[u8; 16]) -> String {
    format!("vaultd:{}", vaultd_proto::hex::encode(store_id))
}

/// The hmac-secret salt whose output unlocks the store.
pub fn unlock_salt(store_id: &[u8; 16]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"vaultd unlock\0");
    hash.update(store_id);
    hash.finalize().into()
}

/// A challenge for a key to sign: never the same twice.
pub fn challenge(store_id: &[u8; 16], purpose: &str) -> [u8; 32] {
    let mut nonce = [0u8; 32];
    vaultd_proto::random_bytes(&mut nonce);
    let mut hash = Sha256::new();
    hash.update(b"vaultd ");
    hash.update(purpose.as_bytes());
    hash.update([0]);
    hash.update(store_id);
    hash.update(nonce);
    hash.finalize().into()
}

/// Whether `public_key`, 64 bytes of x and y, is a point on P-256.
pub fn valid_public_key(public_key: &[u8]) -> bool {
    verifying_key(public_key).is_some()
}

fn verifying_key(public_key: &[u8]) -> Option<VerifyingKey> {
    if public_key.len() != 64 {
        return None;
    }
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..].copy_from_slice(public_key);
    VerifyingKey::from_sec1_bytes(&sec1).ok()
}

/// Checks an assertion: made for this relying party, with the user
/// present and verified, signed over this challenge by this key, and with
/// a counter past the last one seen. Returns the new counter.
pub fn verify(
    public_key: &[u8],
    rp: &str,
    challenge: &[u8; 32],
    counter: u32,
    asserted: &Asserted,
) -> Result<u32, &'static str> {
    let data = &asserted.auth_data;
    if data.len() < 37 {
        return Err("authenticator data too short");
    }
    let rp_hash: [u8; 32] = Sha256::digest(rp.as_bytes()).into();
    if data[..32] != rp_hash {
        return Err("made for another relying party");
    }
    let flags = data[32];
    if flags & UP == 0 {
        return Err("the user was not present");
    }
    if flags & UV == 0 {
        return Err("the user was not verified");
    }
    let key = verifying_key(public_key).ok_or("bad public key")?;
    let signature = DerSignature::try_from(&asserted.signature[..]).map_err(|_| "bad signature")?;
    let mut signed = data.clone();
    signed.extend_from_slice(challenge);
    key.verify(&signed, &signature)
        .map_err(|_| "the signature does not match")?;
    let new = u32::from_be_bytes([data[33], data[34], data[35], data[36]]);
    // Keys that keep no counter always say 0.
    if (new != 0 || counter != 0) && new <= counter {
        return Err("the signature counter went backwards: the key may have been cloned");
    }
    Ok(new)
}

fn ask_program(
    program: &std::path::Path,
    request: TokenRequest,
    progress: &mut dyn FnMut(Progress),
    stop: &dyn Fn() -> bool,
) -> Result<TokenEvent, TokenError> {
    let failed = |err: io::Error| TokenError::Other(format!("vault-token: {err}"));
    let (ours, theirs) = UnixStream::pair().map_err(failed)?;
    let mut command = Command::new(program);
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let child = spawn_with_socket(command, OwnedFd::from(theirs)).map_err(failed)?;
    let mut child = Reaped(child);
    let payload = frame::encode(&request).map_err(failed)?;
    drop(request);
    frame::send(ours.as_fd(), &payload, None).map_err(failed)?;
    let deadline = Instant::now() + ASK_MAX;
    loop {
        let cancelled = stop();
        if cancelled || Instant::now() >= deadline {
            // Interrupt HID polling so the helper can cancel the device
            // before closing it. Reaped still bounds unresponsive helpers.
            // SAFETY: this child has not yet been waited on, so its PID
            // cannot have been reused.
            unsafe {
                libc::kill(child.0.id() as libc::pid_t, libc::SIGUSR1);
            }
            let until = Instant::now() + Duration::from_millis(200);
            while Instant::now() < until {
                if child.0.try_wait().ok().flatten().is_some() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            return Err(if cancelled {
                TokenError::Cancelled
            } else {
                TokenError::NoTouch
            });
        }
        if !readable(&ours, Duration::from_millis(60)).map_err(failed)? {
            continue;
        }
        let Some(frame) = frame::recv(ours.as_fd()).map_err(failed)? else {
            let _ = child.0.wait();
            return Err(TokenError::Other(
                "vault-token exited without an answer".into(),
            ));
        };
        match frame::decode::<TokenEvent>(&frame.payload).map_err(failed)? {
            TokenEvent::Insert => progress(Progress::Insert),
            TokenEvent::Touch => progress(Progress::Touch),
            TokenEvent::Choices(choices) => progress(Progress::Choices(choices)),
            TokenEvent::Using(kind) => progress(Progress::Using(kind)),
            last => return Ok(last),
        }
    }
}

/// A helper that is killed if it is still there when the core is done
/// with it.
struct Reaped(Child);

impl Drop for Reaped {
    fn drop(&mut self) {
        if let Ok(None) = self.0.try_wait() {
            let _ = self.0.kill();
        }
        let _ = self.0.wait();
    }
}

fn readable(sock: &UnixStream, wait: Duration) -> io::Result<bool> {
    let mut poll = libc::pollfd {
        fd: sock.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one pollfd on the stack, for a live descriptor.
    let ready = unsafe { libc::poll(&mut poll, 1, wait.as_millis() as libc::c_int) };
    match ready {
        n if n > 0 => Ok(true),
        0 => Ok(false),
        _ => {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(err)
            }
        }
    }
}

/// A security key in software, for tests. It behaves like a key with a
/// fingerprint reader, or with a PIN once one is set.
#[doc(hidden)]
pub mod soft {
    use std::sync::Mutex;

    use hmac::{Hmac, KeyInit, Mac};
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};
    use sha2::{Digest, Sha256};
    use vaultd_proto::Secret;
    use vaultd_proto::token::{Asserted, Enrolled, TokenError, TokenEvent, TokenRequest};

    use super::{Ask, Progress};

    struct Credential {
        id: Vec<u8>,
        rp: String,
        key: SigningKey,
        random: [u8; 32],
    }

    #[derive(Default)]
    struct State {
        credentials: Vec<Credential>,
        counter: u32,
        pin: Option<String>,
        unplugged: bool,
        untouched: bool,
        /// Report this flag byte instead of the true one.
        flags: Option<u8>,
        requests: u32,
    }

    #[derive(Default)]
    pub struct SoftKey {
        state: Mutex<State>,
    }

    impl SoftKey {
        pub fn new() -> SoftKey {
            SoftKey::default()
        }

        /// From now on the key verifies by PIN only, and wants this one.
        pub fn set_pin(&self, pin: &str) {
            self.state().pin = Some(pin.into());
        }

        pub fn unplug(&self, unplugged: bool) {
            self.state().unplugged = unplugged;
        }

        /// Nobody touches the key.
        pub fn ignore(&self, untouched: bool) {
            self.state().untouched = untouched;
        }

        /// Report these flags in what it signs.
        pub fn lie_about_flags(&self, flags: u8) {
            self.state().flags = Some(flags);
        }

        /// Turns the counter back, as a clone of the key would.
        pub fn rewind(&self) {
            let mut state = self.state();
            state.counter = state.counter.saturating_sub(2);
        }

        pub fn requests(&self) -> u32 {
            self.state().requests
        }

        fn state(&self) -> std::sync::MutexGuard<'_, State> {
            self.state.lock().expect("software test key state poisoned")
        }

        fn verify_user(state: &State, pin: Option<&Secret>) -> Result<(), TokenError> {
            match (&state.pin, pin) {
                (None, _) => Ok(()),
                (Some(_), None) => Err(TokenError::PinRequired),
                (Some(want), Some(got)) if want.as_bytes() == got.expose() => Ok(()),
                (Some(_), Some(_)) => Err(TokenError::PinWrong { retries: 7 }),
            }
        }
    }

    fn random<const N: usize>() -> [u8; N] {
        let mut bytes = [0u8; N];
        vaultd_proto::random_bytes(&mut bytes);
        bytes
    }

    impl Ask for SoftKey {
        fn ask(
            &self,
            request: TokenRequest,
            progress: &mut dyn FnMut(Progress),
            _stop: &dyn Fn() -> bool,
        ) -> Result<TokenEvent, TokenError> {
            let mut state = self.state();
            state.requests += 1;
            if state.unplugged {
                progress(Progress::Insert);
                return Ok(TokenEvent::Failed(TokenError::NoKey));
            }
            Ok(match request {
                TokenRequest::Probe => TokenEvent::Ready,
                TokenRequest::Candidates | TokenRequest::Devices => {
                    TokenEvent::Devices(vec![vaultd_proto::token::DeviceInfo {
                        path: "soft".into(),
                        product: "Soft Key".into(),
                        kind: Default::default(),
                    }])
                }
                TokenRequest::Register {
                    device,
                    rp,
                    pin,
                    proof,
                    salt,
                    ..
                } => {
                    if device.as_deref().is_some_and(|id| id != "soft") {
                        return Ok(TokenEvent::Failed(TokenError::NoKey));
                    }
                    if let Err(why) = Self::verify_user(&state, pin.as_ref()) {
                        return Ok(TokenEvent::Failed(why));
                    }
                    progress(Progress::Touch);
                    if state.untouched {
                        return Ok(TokenEvent::Failed(TokenError::NoTouch));
                    }
                    let key = loop {
                        if let Ok(key) = SigningKey::from_slice(&random::<32>()) {
                            break key;
                        }
                    };
                    let point = key.verifying_key().to_sec1_point(false);
                    let credential = Credential {
                        id: random::<24>().to_vec(),
                        rp: rp.clone(),
                        key,
                        random: random(),
                    };
                    let enrolled = Enrolled {
                        credential: credential.id.clone(),
                        public_key: point.as_bytes()[1..].to_vec(),
                        aaguid: vec![0x5f; 16],
                        product: "Soft Key".into(),
                    };
                    state.credentials.push(credential);
                    drop(state);
                    let assertion = TokenRequest::Assert {
                        hints: Vec::new(),
                        device,
                        rp,
                        credentials: vec![enrolled.credential.clone()],
                        challenge: proof,
                        salt: Some(salt),
                        pin,
                        no_wait: true,
                    };
                    match self.ask(assertion, progress, _stop)? {
                        TokenEvent::Asserted(proof) => TokenEvent::Registered { enrolled, proof },
                        other => other,
                    }
                }
                TokenRequest::Assert {
                    hints: _,
                    rp,
                    credentials,
                    challenge,
                    salt,
                    pin,
                    no_wait: _,
                    device,
                } => {
                    if device.as_deref().is_some_and(|id| id != "soft") {
                        return Ok(TokenEvent::Failed(TokenError::NoKey));
                    }
                    if let Err(why) = Self::verify_user(&state, pin.as_ref()) {
                        return Ok(TokenEvent::Failed(why));
                    }
                    progress(Progress::Touch);
                    if state.untouched {
                        return Ok(TokenEvent::Failed(TokenError::NoTouch));
                    }
                    state.counter += 1;
                    let counter = state.counter;
                    let flags = state.flags.unwrap_or(0x05);
                    let Some(credential) = state
                        .credentials
                        .iter()
                        .find(|c| c.rp == rp && credentials.contains(&c.id))
                    else {
                        return Ok(TokenEvent::Failed(TokenError::NotEnrolled));
                    };
                    let mut auth_data = Sha256::digest(rp.as_bytes()).to_vec();
                    auth_data.push(flags);
                    auth_data.extend_from_slice(&counter.to_be_bytes());
                    let mut signed = auth_data.clone();
                    signed.extend_from_slice(&challenge);
                    let signature: Signature = credential.key.sign(&signed);
                    let hmac = salt.map(|salt| {
                        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(&credential.random)
                            .expect("any key length");
                        mac.update(&salt);
                        Secret::new(mac.finalize().into_bytes().to_vec())
                    });
                    TokenEvent::Asserted(Asserted {
                        kind: Default::default(),
                        credential: credential.id.clone(),
                        auth_data,
                        signature: signature.to_der().as_bytes().to_vec(),
                        hmac,
                        product: "Soft Key".into(),
                    })
                }
            })
        }
    }
}
