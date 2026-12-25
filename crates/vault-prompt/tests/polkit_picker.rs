//! Run the prompt in a separate process: hardening must actually hide
//! its executable from the disposable core. No system PAM or devices.
use std::os::fd::AsFd;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use vault_prompt::selection::PolkitPrompt;
use vaultd::consent::{Prompter, Settings};
use vaultd::core::{Caller, Config, Core, Session};
use vaultd::crypto::KdfParams;
use vaultd::events::Sink;
use vaultd::token::{Ask, Progress, Tokens, soft::SoftKey};
use vaultd_proto::token::{DeviceInfo, KeyChoices, KeyKind, TokenError, TokenEvent, TokenRequest};
use vaultd_proto::*;

struct Reader(SoftKey, AtomicBool);

impl Ask for Reader {
    fn ask(
        &self,
        request: TokenRequest,
        progress: &mut dyn FnMut(Progress),
        stop: &dyn Fn() -> bool,
    ) -> Result<TokenEvent, TokenError> {
        if let TokenRequest::Assert { hints, .. } = &request {
            let devices = vec![
                DeviceInfo {
                    path: "soft".into(),
                    product: "Soft Key".into(),
                    kind: KeyKind::Fingerprint,
                },
                DeviceInfo {
                    path: "nod".into(),
                    product: "nod (Face ID)".into(),
                    kind: KeyKind::FaceId,
                },
            ];
            progress(Progress::Choices(KeyChoices::rank(devices, hints)));
            let until = Instant::now() + Duration::from_secs(5);
            while Instant::now() < until && !stop() && !self.1.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(10));
            }
            return Err(TokenError::NoTouch);
        }
        self.0.ask(request, progress, stop)
    }
}

#[test]
fn hardened_picker() {
    if let Some(path) = std::env::var_os("VAULT_TEST_POLKIT_PICKER") {
        let registration = PolkitPrompt::prepare(path.into()).unwrap();
        vault_prompt::harden();
        let (wake, ready) = std::sync::mpsc::channel();
        let picker = registration.picker(move || {
            let _ = wake.send(());
        });
        let mut choices = KeyChoices::default();
        ready
            .recv_timeout(Duration::from_secs(4))
            .expect("no repaint while the reader is busy");
        picker.poll(&mut choices);
        assert_eq!(choices.devices.len(), 1);
        assert_eq!(choices.prompt_kind(), KeyKind::Fingerprint);
        return;
    }

    let dir = std::env::temp_dir().join(format!("vault-polkit-{}", Id::random()));
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("s");
    let program = std::env::current_exe().unwrap();
    let reader = Arc::new(Reader(SoftKey::new(), AtomicBool::new(false)));
    let core = Arc::new(
        Core::open(
            &dir.join("data"),
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: None,
                audit_keep: None,
                relayers: vec![],
                consent: Settings {
                    prompter: Prompter::Attached {
                        program: program.clone(),
                        wait: Duration::from_secs(1),
                    },
                    tokens: Tokens::Custom(reader.clone()),
                    ..Settings::default()
                },
            },
        )
        .unwrap(),
    );
    let listener = vaultd::server::listen(&socket).unwrap();
    let server = core.clone();
    thread::spawn(move || vaultd::server::serve(listener, server));
    let (mut owner, _) = Client::connect(&socket, "test").unwrap();
    owner
        .call(Call::Init(Init {
            password: Secret::from("pw"),
        }))
        .unwrap();
    owner
        .call(Call::KeyAdd(KeyAdd {
            label: "reader".into(),
            pin: None,
        }))
        .unwrap();

    // Simulate the root PAM helper inside the test core.
    let mut pam = Session::admin(Sink::new().unwrap());
    let pidfd = vaultd::subject::pidfd_open(std::process::id()).unwrap();
    let subject = core.inspector().inspect(pidfd.as_fd());
    let caller = Caller {
        subject: &subject,
        pidfd: pidfd.as_fd(),
        relayer: None,
        file: None,
        portal_app: None,
        portal_owner: false,
    };
    core.dispatch(
        &mut pam,
        &caller,
        Call::Hello(Hello {
            version: PROTOCOL_VERSION,
            channel: Channel::Direct,
            client: "test".into(),
        }),
    )
    .unwrap();
    core.dispatch(&mut pam, &caller, Call::BeginPolkit).unwrap();
    let mut child = Command::new(program)
        .args(["--exact", "hardened_picker"])
        .env("VAULT_TEST_POLKIT_PICKER", &socket)
        .spawn()
        .unwrap();
    thread::scope(|scope| {
        scope.spawn(|| {
            let _ = core.dispatch(&mut pam, &caller, Call::KeyVerify);
        });
        let result = child.wait().unwrap();
        reader.1.store(true, Ordering::Release);
        assert!(result.success());
    });
    std::fs::remove_dir_all(&dir).unwrap();
}
