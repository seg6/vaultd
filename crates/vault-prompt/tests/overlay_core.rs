//! The core starting the real prompter on a real compositor.
//!
//! There is one test in this file and it must stay that way: it changes
//! the process environment, which is only sound while nothing else runs.

mod rig;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rig::{PROMPT, Sway, wait_for};
use vaultd::consent::{Prompter, Settings};
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::*;

/// Long enough to type a password in, short enough to wait out.
const TIME_TO_ANSWER: Duration = Duration::from_secs(4);

fn consent(reply: Result<Reply, ClientError>) -> ConsentInfo {
    match reply {
        Ok(Reply::Consent(info)) => info,
        other => panic!("expected a consent ticket, got {other:?}"),
    }
}

#[test]
fn the_core_is_answered_through_the_overlay_and_takes_it_away_in_time() {
    let Some(sway) = Sway::start("core") else {
        return;
    };
    // The core shows prompts on the display it was started on. For this
    // one that is the test's own sway, whatever the test was started on.
    // SAFETY: the only test of this binary; no other thread reads the
    // environment while it is changed.
    unsafe {
        std::env::set_var("WAYLAND_DISPLAY", sway.dir.join("wayland-1"));
        std::env::set_var("XDG_RUNTIME_DIR", &sway.dir);
        std::env::set_var("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent");
        std::env::remove_var("WAYLAND_SOCKET");
        std::env::remove_var("DISPLAY");
    }

    let socket = sway.dir.join("s");
    let core = Core::open(
        &sway.dir.join("data"),
        Config {
            kdf: Some(KdfParams::TESTING),
            journal: None,
            relayers: vec![std::env::current_exe().unwrap()],
            audit_keep: None,
            consent: Settings {
                prompter: Prompter::Program(PathBuf::from(PROMPT)),
                timeout: TIME_TO_ANSWER,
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
    let (mut client, _) = Client::connect(&socket, "client").unwrap();
    let ask = |client: &mut Client| {
        consent(client.call(Call::StartConsent(StartConsent {
            what: ConsentWhat::Unlock,
            display: BTreeMap::new(),
        })))
    };
    let state = |client: &mut Client| {
        let Reply::Status(status) = client.call(Call::Status).unwrap() else {
            panic!("not a status");
        };
        status.state
    };

    // The password typed into the overlay opens the store.
    let ticket = ask(&mut client);
    assert_eq!(ticket.state, ConsentState::Pending);
    wait_for("the overlay", || !sway.overlays().is_empty());
    std::thread::sleep(Duration::from_millis(300));
    sway.type_text("pw");
    sway.press("Return");
    let done = client
        .wait_consent(&ticket.id, Some(Duration::from_secs(10)))
        .unwrap()
        .expect("an end to the request");
    assert_eq!(done.state, ConsentState::Granted);
    assert_eq!(state(&mut admin), StoreState::Unlocked);
    wait_for("the overlay to go", || sway.overlays().is_empty());

    // A prompt nobody answers is taken away when its time is up, and the
    // keyboard with it.
    admin.call(Call::Lock).unwrap();
    let ticket = ask(&mut client);
    assert_eq!(ticket.state, ConsentState::Pending);
    wait_for("the overlay", || !sway.overlays().is_empty());
    let done = client
        .wait_consent(&ticket.id, Some(TIME_TO_ANSWER + Duration::from_secs(10)))
        .unwrap()
        .expect("an end to the request");
    assert_eq!(done.state, ConsentState::Dismissed);
    wait_for("the overlay to go", || sway.overlays().is_empty());
    assert_eq!(state(&mut admin), StoreState::Locked);

    let window = sway.window(&["--demo", "unlock"]);
    sway.type_text("demo");
    sway.press("Return");
    assert!(window.outcome().contains("demo: accepted"));
}
