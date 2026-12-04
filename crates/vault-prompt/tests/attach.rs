//! The prompt started for the core, not by it, on a real compositor.
//!
//! A core that runs as a user of its own cannot start the prompt on the
//! owner's display. It says that one is wanted, the session's front end
//! starts `vault-prompt --attach`, and that connects to the core. Here
//! the test is the front end. The core is the test's own user's, which
//! makes no difference to any of this.

mod rig;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rig::{PROMPT, Sway, wait_for};
use vaultd::consent::{Prompter, Settings};
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::*;

const SOON: Option<Duration> = Some(Duration::from_secs(10));

fn consent(reply: Result<Reply, ClientError>) -> ConsentInfo {
    match reply {
        Ok(Reply::Consent(info)) => info,
        other => panic!("expected a consent ticket, got {other:?}"),
    }
}

fn await_prompt_wanted(front_end: &mut Client) {
    loop {
        match front_end.next_event(SOON).unwrap() {
            Some(Event::PromptWanted) => return,
            Some(_) => {}
            None => panic!("the core never said it wants a prompt"),
        }
    }
}

/// A core that leaves starting the prompt to others, with a store that
/// has the password "pw" and is locked.
fn core(dir: &Path) -> (PathBuf, Client) {
    let socket = dir.join("s");
    let core = Core::open(
        &dir.join("data"),
        Config {
            kdf: Some(KdfParams::TESTING),
            journal: None,
            relayers: Vec::new(),
            audit_keep: None,
            consent: Settings {
                prompter: Prompter::Attached {
                    program: PathBuf::from(PROMPT),
                    wait: Duration::from_secs(10),
                },
                ..Settings::default()
            },
        },
    )
    .unwrap();
    let listener = server::listen(&socket).unwrap();
    std::thread::spawn(move || server::serve(listener, Arc::new(core)));
    let (mut admin, _) = Client::connect(&socket, "admin").unwrap();
    admin
        .call(Call::Init(Init {
            password: Secret::from("pw"),
        }))
        .unwrap();
    admin.call(Call::Lock).unwrap();
    (socket, admin)
}

fn ask(client: &mut Client) -> ConsentInfo {
    let ticket = consent(client.call(Call::StartConsent(StartConsent {
        what: ConsentWhat::Unlock,
        display: BTreeMap::new(),
    })));
    assert_eq!(ticket.state, ConsentState::Pending);
    ticket
}

fn state(client: &mut Client) -> StoreState {
    match client.call(Call::Status).unwrap() {
        Reply::Status(status) => status.state,
        other => panic!("unexpected reply: {other:?}"),
    }
}

#[test]
fn a_prompt_started_for_the_core_connects_and_is_answered() {
    let Some(sway) = Sway::start("attach") else {
        return;
    };
    let (socket, mut admin) = core(&sway.dir);
    let socket = socket.to_str().unwrap();
    let (mut front_end, _) = Client::connect(Path::new(socket), "front end").unwrap();
    front_end.call(Call::Subscribe).unwrap();
    let (mut client, _) = Client::connect(Path::new(socket), "client").unwrap();

    // Started with nothing to ask, the prompt shows nothing and leaves.
    let idle = sway.prompt(&["--attach", socket]);
    assert_eq!(idle.outcome(), "");
    assert!(sway.overlays().is_empty());

    let ticket = ask(&mut client);
    await_prompt_wanted(&mut front_end);
    let prompt = sway.prompt(&["--attach", socket]);
    wait_for("the overlay", || !sway.overlays().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    sway.type_text("pw");
    sway.press("Return");
    let done = client
        .wait_consent(&ticket.id, SOON)
        .unwrap()
        .expect("an end");
    assert_eq!(done.state, ConsentState::Granted);
    assert_eq!(state(&mut admin), StoreState::Unlocked);
    wait_for("the overlay to go", || sway.overlays().is_empty());
    assert_eq!(prompt.outcome(), "");

    // Escape at such a prompt says no, as at any.
    admin.call(Call::Lock).unwrap();
    let ticket = ask(&mut client);
    await_prompt_wanted(&mut front_end);
    let _prompt = sway.prompt(&["--attach", socket]);
    wait_for("the overlay", || !sway.overlays().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    sway.press("Escape");
    let done = client
        .wait_consent(&ticket.id, SOON)
        .unwrap()
        .expect("an end");
    assert_eq!(done.state, ConsentState::Dismissed);
    assert_eq!(state(&mut admin), StoreState::Locked);
}

#[test]
fn a_prompt_with_no_display_leaves_the_request_to_a_terminal() {
    let dir = std::env::temp_dir().join(format!("vault-prompt-attach-{}", Id::random()));
    std::fs::create_dir_all(&dir).unwrap();
    let (socket, mut admin) = core(&dir);
    let (mut front_end, _) = Client::connect(&socket, "front end").unwrap();
    front_end.call(Call::Subscribe).unwrap();
    let (mut client, _) = Client::connect(&socket, "client").unwrap();

    let ticket = ask(&mut client);
    await_prompt_wanted(&mut front_end);
    let prompt = Command::new(PROMPT)
        .arg("--attach")
        .arg(&socket)
        .env("XDG_RUNTIME_DIR", &dir)
        .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
        .env_remove("WAYLAND_DISPLAY")
        .env_remove("WAYLAND_SOCKET")
        .env_remove("DISPLAY")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(prompt.status.code(), Some(3), "{prompt:?}");

    // The request is still there, for `vaultctl consent`.
    std::thread::sleep(Duration::from_millis(300));
    let Reply::Consents(waiting) = admin.call(Call::ListConsents).unwrap() else {
        panic!("not a list");
    };
    assert_eq!(waiting.len(), 1);
    consent(admin.call(Call::AnswerConsent(AnswerConsent {
        id: ticket.id,
        password: Some(Secret::from("pw")),
        lifetime: None,
    })));
    let done = client
        .wait_consent(&ticket.id, SOON)
        .unwrap()
        .expect("an end");
    assert_eq!(done.state, ConsentState::Granted);
    let _ = std::fs::remove_dir_all(&dir);
}
