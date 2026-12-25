//! The module as PAM loads it: the real libpam reads a service file from a
//! directory of this test's own, a fixture module stands in for `pam_unix`
//! and asks for the passwords, and the module under test is given a core
//! served from the test process and the `vaultctl` built next to it.
//! Nothing here needs root, so what is not covered is the change of user in
//! the child.

use std::collections::VecDeque;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::ptr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use vaultd::consent::{Prompter, Settings};
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd::token::{Ask, Progress, Tokens, soft::SoftKey};
use vaultd_proto::token::{DeviceInfo, KeyChoices, KeyKind, TokenError, TokenEvent, TokenRequest};
use vaultd_proto::{Call, Client, Credential, Id, Init, Reply, Secret, StoreState, Unlock};

const PAM_SUCCESS: c_int = 0;
const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;
const PAM_BUF_ERR: c_int = 5;

#[repr(C)]
struct Message {
    style: c_int,
    text: *const c_char,
}

#[repr(C)]
struct Response {
    text: *mut c_char,
    retcode: c_int,
}

type Converse = extern "C" fn(c_int, *mut *const Message, *mut *mut Response, *mut c_void) -> c_int;

#[repr(C)]
struct Conversation {
    converse: Converse,
    data: *mut c_void,
}

#[link(name = "pam")]
unsafe extern "C" {
    fn pam_start_confdir(
        service: *const c_char,
        user: *const c_char,
        conversation: *const Conversation,
        confdir: *const c_char,
        pamh: *mut *mut c_void,
    ) -> c_int;
    fn pam_authenticate(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_open_session(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_chauthtok(pamh: *mut c_void, flags: c_int) -> c_int;
    fn pam_end(pamh: *mut c_void, status: c_int) -> c_int;
}

/// What the person at the keyboard types, in order.
type Typed = Mutex<VecDeque<&'static str>>;

extern "C" fn converse(
    count: c_int,
    messages: *mut *const Message,
    responses: *mut *mut Response,
    data: *mut c_void,
) -> c_int {
    let count = usize::try_from(count).unwrap();
    // SAFETY: `data` is the `Typed` the transaction was started with, and
    // PAM passes `count` messages and takes ownership of the answers.
    unsafe {
        let typed = &*data.cast::<Typed>();
        let answers = libc::calloc(count, size_of::<Response>()).cast::<Response>();
        if answers.is_null() {
            return PAM_BUF_ERR;
        }
        for i in 0..count {
            let message = &**messages.add(i);
            if matches!(message.style, PAM_PROMPT_ECHO_OFF | PAM_PROMPT_ECHO_ON) {
                let line = typed.lock().unwrap().pop_front().unwrap_or_else(|| {
                    panic!(
                        "asked {:?} with nothing left to type",
                        CStr::from_ptr(message.text)
                    )
                });
                (*answers.add(i)).text = libc::strdup(CString::new(line).unwrap().as_ptr());
            }
        }
        *responses = answers;
    }
    PAM_SUCCESS
}

/// A library cargo built for this test run. Older versions of cargo put
/// it next to this test binary or one directory up. Newer ones give every
/// package a directory of its own, `build/<package>/<hash>/out`, and this
/// binary is in one of those.
fn built(name: &str) -> PathBuf {
    let exe = std::env::current_exe().unwrap();
    let near = exe.ancestors().skip(1).take(2).map(|dir| dir.join(name));
    let apart = exe.ancestors().nth(4).into_iter().flat_map(|build| {
        let inside = |dir: PathBuf| std::fs::read_dir(dir).into_iter().flatten().flatten();
        inside(build.to_owned())
            .flat_map(move |package| inside(package.path()))
            .map(|hash| hash.path().join("out").join(name))
    });
    // Of several builds of the same library, the one made last.
    let found = near
        .chain(apart)
        .filter(|path| path.exists())
        .max_by_key(|path| path.metadata().and_then(|meta| meta.modified()).ok());
    found.unwrap_or_else(|| panic!("{name} is missing; `cargo test --workspace` builds it"))
}

fn user_name() -> CString {
    // SAFETY: getpwuid returns static storage or null.
    unsafe {
        let entry = libc::getpwuid(libc::getuid());
        assert!(!entry.is_null(), "this user has no passwd entry");
        CStr::from_ptr((*entry).pw_name).to_owned()
    }
}

/// How a test's service file differs from the usual one.
#[derive(Default)]
struct Stack {
    /// Arguments for the fixture in the password stack.
    asker: &'static str,
    /// Give the module a helper that never finishes, and one second.
    stuck_helper: bool,
    /// Give the module a helper that is not installed.
    missing_helper: bool,
    tokens: Option<Tokens>,
    key_options: Option<&'static str>,
}

struct Rig {
    dir: PathBuf,
    socket: PathBuf,
    core: Arc<Core>,
    typed: Box<Typed>,
    handle: *mut c_void,
}

impl Rig {
    /// A store whose password is "login-pw", and a PAM transaction for the
    /// current user. The core is not listening yet.
    fn new(name: &str) -> Rig {
        Rig::with(name, Stack::default())
    }

    fn with(name: &str, stack: Stack) -> Rig {
        // Only here so that cargo builds the fixture for these tests.
        let _ = pam_asker::pam_sm_setcred;
        let asker = built("libpam_asker.so");
        let asker = asker.display();
        let dir = std::env::temp_dir().join(format!("pam-vaultd-{name}-{}", Id::random()));
        std::fs::create_dir_all(dir.join("pam.d")).unwrap();
        let socket = dir.join("core.sock");
        let core = Arc::new(
            Core::open(
                &dir.join("data"),
                Config {
                    kdf: Some(KdfParams::TESTING),
                    journal: None,
                    relayers: vec![std::env::current_exe().unwrap()],
                    audit_keep: None,
                    consent: Settings {
                        prompter: Prompter::None,
                        tokens: stack
                            .tokens
                            .unwrap_or_else(|| Tokens::Custom(Arc::new(SoftKey::new()))),
                        ..Settings::default()
                    },
                },
            )
            .unwrap(),
        );

        let module = built("libpam_vaultd.so");
        let (helper, limit) = if stack.stuck_helper {
            let helper = dir.join("stuck");
            std::fs::write(&helper, "#!/bin/sh\nexec sleep 60\n").unwrap();
            std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o755)).unwrap();
            (helper, "timeout=1")
        } else if stack.missing_helper {
            (dir.join("not-installed"), "")
        } else {
            (built("vaultctl"), "")
        };
        let ours = format!(
            "{} helper={} socket={} {limit}",
            module.display(),
            helper.display(),
            socket.display()
        );
        let extra = stack.asker;
        let auth = match stack.key_options {
            Some(options) => format!("auth required {ours} key {options}"),
            None => format!("auth required {asker}\nauth optional {ours}"),
        };
        std::fs::write(
            dir.join("pam.d/vaultd-test"),
            format!(
                "{auth}\n\
                 account required pam_permit.so\n\
                 password required {asker} {extra}\n\
                 password optional {ours}\n\
                 session required pam_permit.so\n\
                 session optional {ours}\n"
            ),
        )
        .unwrap();

        let typed: Box<Typed> = Box::default();
        let conversation = Conversation {
            converse,
            data: ptr::from_ref::<Typed>(&typed).cast_mut().cast(),
        };
        let confdir = CString::new(dir.join("pam.d").to_str().unwrap()).unwrap();
        let mut handle = ptr::null_mut();
        // SAFETY: every pointer outlives the call; PAM copies what it keeps,
        // and `typed` is boxed so its address holds until `pam_end`.
        let rc = unsafe {
            pam_start_confdir(
                c"vaultd-test".as_ptr(),
                user_name().as_ptr(),
                &conversation,
                confdir.as_ptr(),
                &mut handle,
            )
        };
        assert_eq!(rc, PAM_SUCCESS);
        Rig {
            dir,
            socket,
            core,
            typed,
            handle,
        }
    }

    /// Starts the core listening and sets the store up, locked.
    fn listen(&self) {
        let listener = server::listen(&self.socket).unwrap();
        let core = Arc::clone(&self.core);
        thread::spawn(move || server::serve(listener, core));
        let mut admin = self.client();
        if self.state() == StoreState::Uninitialised {
            admin
                .call(Call::Init(Init {
                    password: Secret::from("login-pw"),
                }))
                .unwrap();
            admin.call(Call::Lock).unwrap();
        }
    }

    fn client(&self) -> Client {
        Client::connect(&self.socket, "test").unwrap().0
    }

    fn state(&self) -> StoreState {
        match self.client().call(Call::Status).unwrap() {
            Reply::Status(status) => status.state,
            other => panic!("unexpected reply: {other:?}"),
        }
    }

    fn opens_with(&self, password: &str) -> bool {
        self.client().call(Call::Lock).unwrap();
        self.client()
            .call(Call::Unlock(Unlock {
                credential: Credential::Password(Secret::from(password)),
            }))
            .is_ok()
    }

    fn types(&self, lines: &[&'static str]) {
        self.typed.lock().unwrap().extend(lines);
    }

    fn authenticate(&self) -> c_int {
        // SAFETY: a live transaction.
        unsafe { pam_authenticate(self.handle, 0) }
    }

    fn open_session(&self) -> c_int {
        // SAFETY: a live transaction.
        unsafe { pam_open_session(self.handle, 0) }
    }

    fn change_password(&self) -> c_int {
        // SAFETY: a live transaction.
        unsafe { pam_chauthtok(self.handle, 0) }
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        // SAFETY: the transaction this rig started; `typed` is still alive.
        unsafe { pam_end(self.handle, PAM_SUCCESS) };
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn the_login_password_opens_a_store_that_can_be_reached() {
    let rig = Rig::new("unlock");
    rig.listen();
    assert_eq!(rig.state(), StoreState::Locked);

    // Unlocking a screen: the core is there when the password is checked.
    rig.types(&["login-pw"]);
    assert_eq!(rig.authenticate(), PAM_SUCCESS);
    assert_eq!(rig.state(), StoreState::Unlocked);
    assert!(rig.typed.lock().unwrap().is_empty());
}

#[test]
fn a_first_login_opens_the_store_once_the_session_exists() {
    let rig = Rig::new("session");
    // At a first login the user's services are not running when the
    // password is checked. It is kept for the session step.
    rig.types(&["login-pw"]);
    assert_eq!(rig.authenticate(), PAM_SUCCESS);
    rig.listen();
    assert_eq!(rig.state(), StoreState::Locked);
    assert_eq!(rig.open_session(), PAM_SUCCESS);
    assert_eq!(rig.state(), StoreState::Unlocked);

    // The password was given up when it was used: a second session step
    // finds nothing to work with.
    rig.client().call(Call::Lock).unwrap();
    assert_eq!(rig.open_session(), PAM_SUCCESS);
    assert_eq!(rig.state(), StoreState::Locked);
}

#[test]
fn another_password_leaves_the_store_locked_and_the_login_alone() {
    let rig = Rig::new("differs");
    rig.listen();
    rig.types(&["not-the-store-password"]);
    assert_eq!(rig.authenticate(), PAM_SUCCESS);
    assert_eq!(rig.state(), StoreState::Locked);
    assert_eq!(rig.open_session(), PAM_SUCCESS);
    assert_eq!(rig.state(), StoreState::Locked);
}

#[test]
fn a_core_that_never_appears_does_not_hold_the_login_up_for_long() {
    let rig = Rig::new("absent");
    rig.types(&["login-pw"]);
    assert_eq!(rig.authenticate(), PAM_SUCCESS);
    let started = Instant::now();
    assert_eq!(rig.open_session(), PAM_SUCCESS);
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[test]
fn a_helper_that_hangs_is_cut_off() {
    let rig = Rig::with(
        "hangs",
        Stack {
            stuck_helper: true,
            ..Stack::default()
        },
    );
    rig.listen();
    rig.types(&["login-pw"]);
    let started = Instant::now();
    assert_eq!(rig.authenticate(), PAM_SUCCESS);
    let took = started.elapsed();
    assert!(took >= Duration::from_millis(900), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
    assert_eq!(rig.state(), StoreState::Locked);
}

/// The helper is gone before the module writes the password to it. With
/// nobody left to read, that write must not be what ends the program that
/// is logging someone in, so the signal is given back its usual meaning
/// for as long as this takes.
#[test]
fn a_helper_that_is_not_installed_leaves_the_login_alone() {
    let rig = Rig::with(
        "missing",
        Stack {
            missing_helper: true,
            ..Stack::default()
        },
    );
    rig.listen();
    // SAFETY: changes how this process takes one signal and puts it back;
    // nothing else in these tests writes to a pipe or socket nobody reads.
    let before = unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    for _ in 0..50 {
        rig.types(&["login-pw"]);
        assert_eq!(rig.authenticate(), PAM_SUCCESS);
        assert_eq!(rig.open_session(), PAM_SUCCESS);
    }
    // SAFETY: as above.
    unsafe { libc::signal(libc::SIGPIPE, before) };
    assert_eq!(rig.state(), StoreState::Locked);
}

#[test]
fn changing_the_login_password_changes_the_stores() {
    let rig = Rig::new("passwd");
    rig.listen();
    rig.types(&["login-pw", "next-pw"]);
    assert_eq!(rig.change_password(), PAM_SUCCESS);
    assert!(rig.typed.lock().unwrap().is_empty());
    assert!(!rig.opens_with("login-pw"));
    assert!(rig.opens_with("next-pw"));
}

#[test]
fn a_wrong_old_password_changes_nothing() {
    let rig = Rig::new("passwd-wrong");
    rig.listen();
    rig.types(&["not-it", "next-pw"]);
    assert_eq!(rig.change_password(), PAM_SUCCESS);
    assert!(!rig.opens_with("next-pw"));
    assert!(rig.opens_with("login-pw"));
}

#[test]
fn a_password_set_without_the_old_one_leaves_the_store_as_it_is() {
    // Root giving somebody a new password does not type the old one.
    let rig = Rig::with(
        "passwd-root",
        Stack {
            asker: "no_old",
            ..Stack::default()
        },
    );
    rig.listen();
    rig.types(&["next-pw"]);
    assert_eq!(rig.change_password(), PAM_SUCCESS);
    assert!(!rig.opens_with("next-pw"));
    assert!(rig.opens_with("login-pw"));
}

#[test]
fn verify_only_and_login_authenticate_but_only_login_opens_the_store() {
    for (options, expected) in [
        ("verify_only", StoreState::Locked),
        ("verify_only picker", StoreState::Locked),
        ("picker", StoreState::Unlocked),
        ("", StoreState::Unlocked),
    ] {
        let rig = Rig::with(
            "key",
            Stack {
                key_options: Some(options),
                ..Stack::default()
            },
        );
        rig.listen();
        enroll(&rig);
        assert_eq!(rig.authenticate(), PAM_SUCCESS);
        assert_eq!(rig.state(), expected);
    }
}

fn enroll(rig: &Rig) {
    let mut admin = rig.client();
    admin
        .call(Call::Unlock(Unlock {
            credential: Credential::Password(Secret::from("login-pw")),
        }))
        .unwrap();
    admin
        .call(Call::KeyAdd(vaultd_proto::KeyAdd {
            label: "test".into(),
            pin: None,
        }))
        .unwrap();
    admin.call(Call::Lock).unwrap();
}

// The preferred device waits until the user switches. Only the second key
// can actually prove possession of the credential enrolled by this fixture.
struct Pair(SoftKey);

impl Ask for Pair {
    fn ask(
        &self,
        request: TokenRequest,
        progress: &mut dyn FnMut(Progress),
        stop: &dyn Fn() -> bool,
    ) -> Result<TokenEvent, TokenError> {
        if let TokenRequest::Assert { device, .. } = &request {
            progress(Progress::Choices(KeyChoices {
                devices: vec![
                    DeviceInfo {
                        path: "phone".into(),
                        product: "nod".into(),
                        kind: KeyKind::FaceId,
                    },
                    DeviceInfo {
                        path: "soft".into(),
                        product: "YubiKey FIDO+CCID".into(),
                        kind: KeyKind::Fingerprint,
                    },
                ],
                selected: Some(device.clone().unwrap_or_else(|| "phone".into())),
            }));
            if device.as_deref() != Some("soft") {
                let deadline = Instant::now() + Duration::from_secs(2);
                while !stop() && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(5));
                }
                return Err(TokenError::Cancelled);
            }
            thread::sleep(Duration::from_millis(70));
        }
        self.0.ask(request, progress, stop)
    }
}

#[test]
fn picker_redirects_a_live_request_and_rejects_invalid_answers() {
    for (answer, success) in [("2", true), ("3", false), ("+2", false), ("invalid", false)] {
        let rig = Rig::with(
            "picker",
            Stack {
                tokens: Some(Tokens::Custom(Arc::new(Pair(SoftKey::new())))),
                key_options: Some("picker"),
                ..Stack::default()
            },
        );
        rig.listen();
        enroll(&rig);
        rig.types(&[answer]);
        rig.types(&["0"; 32]);
        assert_eq!(rig.authenticate() == PAM_SUCCESS, success);
        assert!(rig.typed.lock().unwrap().len() <= 32);
        assert_eq!(rig.state() == StoreState::Unlocked, success);
    }
}
