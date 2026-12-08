//! The core starting the real prompter.
//!
//! There is one test in this file and it must stay that way: it changes
//! the process environment, which is only sound while nothing else runs.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use vaultd::consent::{Prompter, Settings};
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::*;

fn consent(reply: Result<Reply, ClientError>) -> ConsentInfo {
    match reply {
        Ok(Reply::Consent(info)) => info,
        other => panic!("expected a consent ticket, got {other:?}"),
    }
}

#[test]
fn without_a_display_the_prompter_bows_out_and_a_terminal_answers() {
    // SAFETY: the only test of this binary; no other thread reads the
    // environment while it is changed.
    unsafe {
        std::env::remove_var("WAYLAND_DISPLAY");
        std::env::remove_var("DISPLAY");
    }

    let dir = std::env::temp_dir().join(format!("vault-prompt-it-{}", Id::random()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("s");
    let core = Core::open(
        &dir.join("data"),
        Config {
            kdf: Some(KdfParams::TESTING),
            journal: None,
            relayers: vec![std::env::current_exe().unwrap()],
            audit_keep: None,
            consent: Settings {
                prompter: Prompter::Program(PathBuf::from(env!("CARGO_BIN_EXE_vault-prompt"))),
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

    // The prompter is started, finds nowhere to put a window and says so
    // with its exit status. The request must survive that.
    let (mut client, _) = Client::connect(&socket, "client").unwrap();
    let ticket = consent(client.call(Call::StartConsent(StartConsent {
        what: ConsentWhat::Unlock,
        // A display that does not exist, to be sure no window opens even
        // where the test is run from a desktop session.
        display: BTreeMap::from([("WAYLAND_DISPLAY".to_owned(), "wayland-none".to_owned())]),
    })));
    assert_eq!(ticket.state, ConsentState::Pending);
    assert_eq!(
        client.next_event(Some(Duration::from_secs(3))).unwrap(),
        None,
        "the request ended instead of waiting for a terminal"
    );

    let started = Instant::now();
    let done = consent(admin.call(Call::AnswerConsent(AnswerConsent {
        key: None,
        id: ticket.id,
        password: Some(Secret::from("pw")),
        lifetime: None,
    })));
    assert_eq!(done.state, ConsentState::Granted);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(
        client
            .wait_consent(&ticket.id, Some(Duration::from_secs(5)))
            .unwrap(),
        Some(done)
    );
    let Reply::Status(status) = client.call(Call::Status).unwrap() else {
        panic!("not a status");
    };
    assert_eq!(status.state, StoreState::Unlocked);

    let Reply::Audit(log) = admin
        .call(Call::AuditTail(AuditTail { count: 10 }))
        .unwrap()
    else {
        panic!("not an audit log");
    };
    let details: Vec<String> = log
        .iter()
        .filter_map(|entry| entry.record.detail.clone())
        .collect();
    assert!(
        details
            .iter()
            // The answering program by its file name: `vaultctl consent`.
            .any(|detail| detail.ends_with(" consent")),
        "{details:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
