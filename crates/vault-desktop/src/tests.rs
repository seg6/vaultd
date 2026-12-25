//! Exercise the real egui controls without a window or an installed store.

use super::*;
use std::os::fd::AsFd;
use std::sync::Arc;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::token::{Tokens, soft::SoftKey};
use vaultd_proto::{ById, Channel, Client, Init, Reply, Search, Secret};

/// The launcher supplies a private bus, release services and an empty vault.
#[test]
#[ignore = "run with python3 tests/try-desktop.py --check"]
fn disposable_gh_demo() {
    let root = PathBuf::from(std::env::var_os("VAULTD_DEMO_DIR").expect("missing demo directory"));
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").unwrap();
    assert!(address.starts_with(&format!("unix:path={}/", root.display())));
    let gh = model::resolve("gh").unwrap();
    let request = || {
        std::process::Command::new(&gh)
            .current_dir(&root)
            .env_clear()
            .env("HOME", &root)
            .env("GH_CONFIG_DIR", &root)
            .env("GH_NO_UPDATE_NOTIFIER", "1")
            .env("DBUS_SESSION_BUS_ADDRESS", &address)
            .args(["auth", "token", "--hostname", "github.com"])
            .output()
            .unwrap()
    };
    vault_prompt::harden();
    let ctx = egui::Context::default();
    design::install(&ctx, Some(egui::Theme::Dark));
    let backend = Backend::new(root.join("core.sock"), ctx.clone());
    let mut screen = Screen {
        ctx,
        app: Desktop::new(backend),
        clipboard: None,
    };
    screen.settle();
    screen.click("Vault password");
    screen.paint(vec![egui::Event::Text("demo".into())]);
    screen.click("Verify");
    screen.click("New secret");
    screen.click("Repository token");
    screen.paint(vec![egui::Event::Text("GitHub token".into())]);
    screen.click("Secret value");
    screen.paint(vec![egui::Event::Text("sample-only".into())]);
    assert_eq!(screen.form().label, "GitHub token");
    assert!(!screen.form().secret.is_empty());
    screen.click("Create secret");
    screen.click("Program name or absolute path");
    screen.paint(vec![egui::Event::Text("gh".into())]);
    screen.click("Detect lookup");
    assert!(!request().status.success());
    screen.connect_observed("demo");
    let result = request();
    assert!(result.status.success());
    assert!(result.stdout == b"sample-only\n");
    screen.app.poll();
    screen.settle();
    assert!(
        screen
            .paint(vec![])
            .iter()
            .any(|t| t.0 == "Secret released")
    );
    screen.click("View secret");
    screen.click("Applications");
    screen.click("Check access");
    screen.settle();
    let ws = screen.ws();
    let Some(Dialog::Check(check)) = &mut ws.dialog else {
        panic!()
    };
    assert!(check.result(ws.data.revision).is_some());
    assert!(check.result(ws.data.revision.wrapping_add(1)).is_none());
    check.op = vaultd_proto::Op::Write;
    assert!(check.result(ws.data.revision).is_none());
    screen.settle();
    screen.settle();
    let ws = screen.ws();
    let Some(Dialog::Check(check)) = &ws.dialog else {
        panic!()
    };
    assert!(check.result(ws.data.revision).is_some());
    screen.click("Done");
    screen.click("Lookups");
    screen.click("Manage");
    screen.click("Test connection");
    let retry = screen.paint(vec![]);
    assert!(retry.iter().any(|t| t.0 == "Waiting for a read"));
    assert!(!retry.iter().any(|t| t.0 == "Secret released"));
    screen.disconnect("demo");
    assert!(!request().status.success());
    screen.click("Security");
    screen.click("Lock vault");
}

struct Screen {
    app: Desktop,
    ctx: egui::Context,
    clipboard: Option<String>,
}

impl Screen {
    fn paint(&mut self, events: Vec<egui::Event>) -> Vec<(String, egui::Pos2)> {
        self.paint_at(egui::vec2(1000., 730.), events)
    }

    fn paint_at(
        &mut self,
        size: egui::Vec2,
        events: Vec<egui::Event>,
    ) -> Vec<(String, egui::Pos2)> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
            events,
            ..Default::default()
        };
        let mut out = self.ctx.run_ui(input, |ui| self.app.render(ui));
        for command in out.platform_output.commands {
            if let egui::OutputCommand::CopyText(text) = command {
                self.clipboard = Some(text);
            }
        }
        out.textures_delta.clear();
        out.shapes
            .into_iter()
            .filter_map(|s| match s.shape {
                egui::Shape::Text(t) => {
                    Some((t.galley.text().into(), t.visual_bounding_rect().center()))
                }
                _ => None,
            })
            .collect()
    }

    fn check_new_secret_layout(&mut self) {
        for size in [egui::vec2(1250., 796.), egui::vec2(760., 530.)] {
            for _ in 0..4 {
                self.paint_at(size, vec![]);
            }
            let labels = self.paint_at(size, vec![]);
            let pos = |text: &str| {
                labels
                    .iter()
                    .find(|t| t.0 == text)
                    .unwrap_or_else(|| panic!("missing {text} at {size:?}"))
                    .1
            };
            let center = size.x / 2.;
            let password = pos("Password");
            let token = pos("API token");
            assert!((password.y - token.y).abs() < 2.);
            assert!((center - 156. ..center - 112.).contains(&password.x));
            assert!((center..center + 28.).contains(&token.x));
            assert!((center + 135. ..center + 180.).contains(&pos("Secure note").x));
            let search = pos("Search secrets");
            if size.x > 1000. {
                assert!(pos("Applications").x < 200.);
                assert!((250. ..350.).contains(&search.x));
                let create = pos("Create secret");
                assert!(create.x > token.x && create.y < size.y - 20.);
            } else {
                assert!(!labels.iter().any(|t| t.0 == "Applications"));
                assert!((80. ..220.).contains(&search.x));
            }
        }
        self.settle();
    }

    fn ws(&mut self) -> &mut Workspace {
        let Session::Ready(ws) = &mut self.app.session else {
            panic!("no workspace: {}", self.app.error)
        };
        ws
    }

    fn form(&mut self) -> &mut Form {
        let Some(Dialog::Form(f)) = &mut self.ws().dialog else {
            panic!("no form")
        };
        f
    }

    fn wait(&mut self) {
        let end = Instant::now() + Duration::from_secs(8);
        while self.app.pending() {
            assert!(Instant::now() < end, "worker timeout");
            self.app.tick(&self.ctx);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn settle(&mut self) {
        self.wait();
        assert!(self.app.error.is_empty(), "{}", self.app.error);
        // Areas measure their contents before centering. Allow the next
        // frame to establish hit rectangles for the new modal.
        for _ in 0..4 {
            self.paint(vec![]);
        }
    }

    fn scroll_dialog(&mut self) {
        self.settle();
        let pos = egui::pos2(510., 420.);
        self.paint(vec![egui::Event::PointerMoved(pos)]);
        self.paint(vec![egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0., -180.),
            phase: egui::TouchPhase::Move,
            source: egui::MouseWheelSource::Unknown,
            modifiers: Default::default(),
        }]);
        for _ in 0..24 {
            self.paint(vec![]);
        }
    }

    fn connect_observed(&mut self, password: &str) {
        self.app.poll();
        // A digest or a long executable path can push the actions below
        // the fold. "Connect" is also a step label above the button.
        self.scroll_dialog();
        self.click("Review connection");
        assert!(matches!(
            self.ws().dialog,
            Some(Dialog::Flow(Flow {
                step: Step::Review { .. },
                ..
            }))
        ));
        self.scroll_dialog();
        self.click("Connect");
        self.approve(password);
    }

    fn disconnect(&mut self, password: &str) {
        self.click("Manage connection");
        self.scroll_dialog();
        self.click("Disconnect");
        self.click("Disconnect");
        self.approve(password);
        assert!(self.ws().data.lookups.connections.is_empty());
    }

    fn approve(&mut self, password: &str) {
        self.settle();
        assert!(self.ws().approval.is_some());
        self.paint(vec![egui::Event::Text(password.into())]);
        self.click("Verify");
    }

    fn click(&mut self, label: &str) {
        self.settle();
        let texts = self.paint(vec![]);
        let pos = texts
            .iter()
            .rev()
            .find(|t| t.0 == label)
            .unwrap_or_else(|| panic!("missing {label} in {texts:?}"))
            .1;
        assert!(
            pos.y < 730. && pos.x < 1000.,
            "{label} outside window at {pos:?}"
        );
        for pressed in [true, false] {
            self.paint(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: Default::default(),
                },
            ]);
        }
        self.settle()
    }
}

#[test]
fn desktop_creates_connects_and_observes_a_release() {
    let (mut screen, _owner, root) = review_fixture();
    let socket = root.join("core.sock");
    let exe = std::env::current_exe().unwrap();
    let (mut relay, _) = Client::connect_on(&socket, "test", Channel::Relayed).unwrap();
    let pid = vaultd::subject::pidfd_open(std::process::id()).unwrap();
    let search = || {
        Call::Search(Search {
            attrs: [("service".into(), "demo".into())].into(),
            collection: None,
        })
    };
    screen.click("New secret");
    screen.form().label = "A token".into();
    screen.form().secret.push("only-public-test-data");
    screen.check_new_secret_layout();
    screen.click("Create secret");
    let Some(Dialog::Flow(f)) = &mut screen.ws().dialog else {
        panic!()
    };
    f.exe = exe.display().to_string();
    screen.click("Detect lookup");
    assert!(
        matches!(relay.call_with_fd(search(), Some(pid.as_fd())).unwrap(), Reply::Items(v) if v.is_empty())
    );
    screen.connect_observed("pw");
    let Reply::Items(items) = relay.call_with_fd(search(), Some(pid.as_fd())).unwrap() else {
        panic!()
    };
    assert_eq!(items.len(), 1);
    let id = items[0].id;
    let Reply::Secret(s) = relay
        .call_with_fd(Call::GetSecret(ById { id }), Some(pid.as_fd()))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(s.secret.expose(), b"only-public-test-data");
    screen.app.poll();
    screen.settle();
    let labels = screen.paint(vec![]);
    assert!(labels.iter().any(|t| t.0 == "Secret released"));
    assert!(matches!(screen.ws().dialog, Some(Dialog::Connection(_))));
    assert!(!labels.iter().any(|t| t.0.contains("only-public-test-data")));
    screen.disconnect("pw");
    screen.click("My secrets");
    screen.click("Edit");
    screen.form().secret.push("replacement-test-data");
    screen.click("Replace secret");
    screen.approve("pw");
    assert!(screen.ws().dialog.is_none());
    assert_eq!(screen.ws().nav.selected, Some(id));
    screen.click("Security");
    screen.click("Lock vault");
    assert!(matches!(screen.app.session, Session::Gate(_)));
    std::fs::remove_dir_all(&root).unwrap();
}

// Deliberately defer receipt of a poll response until both input events have
// been processed. Normal Screen::click drains the worker before every click.
impl Screen {
    fn click_during_poll(&mut self, label: &str) {
        assert!(self.app.pending() && !self.app.blocked());
        let pos = self
            .paint(vec![])
            .into_iter()
            .rev()
            .find(|t| t.0 == label)
            .unwrap()
            .1;
        for pressed in [true, false] {
            self.paint(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: Default::default(),
                },
            ]);
        }
    }
}

fn start_vault(tokens: Tokens) -> (Client, PathBuf) {
    let root = std::env::temp_dir().join(format!("vault-desktop-{}", Id::random()));
    let socket = root.join("core.sock");
    let exe = std::env::current_exe().unwrap();
    let core = Core::open(
        &root,
        Config {
            kdf: Some(KdfParams::TESTING),
            journal: None,
            audit_keep: None,
            consent: vaultd::consent::Settings {
                tokens,
                ..Default::default()
            },
            relayers: vec![exe.clone()],
        },
    )
    .unwrap();
    let listener = vaultd::server::listen(&socket).unwrap();
    std::thread::spawn(move || vaultd::server::serve(listener, Arc::new(core)));
    let (mut owner, _) = Client::connect(&socket, "test").unwrap();
    owner
        .call(Call::Init(Init {
            password: Secret::from("pw"),
        }))
        .unwrap();
    (owner, root)
}

fn open_desktop(root: &std::path::Path, key_present: fn() -> bool) -> Screen {
    let ctx = egui::Context::default();
    design::install(&ctx, Some(egui::Theme::Dark));
    let backend = Backend::new(root.join("core.sock"), ctx.clone());
    let mut screen = Screen {
        ctx,
        app: Desktop::with_key_probe(backend, key_present),
        clipboard: None,
    };
    screen.settle();
    screen
}

fn review_fixture() -> (Screen, Client, PathBuf) {
    let (owner, root) = start_vault(Tokens::None);
    let mut screen = open_desktop(&root, || true);
    let Session::Gate(gate) = &mut screen.app.session else {
        panic!()
    };
    gate.proof.push("pw");
    screen.click("Verify");

    (screen, owner, root)
}

fn enrolled_key() -> (Arc<SoftKey>, Client, PathBuf) {
    let key = Arc::new(SoftKey::new());
    let (mut owner, root) = start_vault(Tokens::Custom(key.clone()));
    owner
        .call(Call::KeyAdd(vaultd_proto::KeyAdd {
            label: "Desktop test".into(),
            pin: None,
        }))
        .unwrap();
    (key, owner, root)
}

#[test]
fn connected_optional_key_is_preferred_for_unlock_login_and_approval() {
    let (key, mut owner, root) = enrolled_key();
    owner.call(Call::Lock).unwrap();
    let before = key.requests();
    let mut screen = open_desktop(&root, || true);
    screen.wait();
    assert!(matches!(screen.app.session, Session::Ready(_)));
    assert_eq!(key.requests(), before + 1);
    screen.app.dispatch(Message::LockDesktop);
    screen.settle();
    assert!(matches!(&screen.app.session, Session::Gate(gate)
        if !gate.automatic && gate.method == Method::Touch && gate.can_switch));
    assert_eq!(key.requests(), before + 1);

    let mut screen = open_desktop(&root, || true);
    screen.wait();
    assert!(matches!(screen.app.session, Session::Ready(_)));
    assert_eq!(key.requests(), before + 2);
    screen.click("Settings");
    screen.click("5 minutes");
    screen.click("15 minutes");
    screen.click("Save changes");
    screen.settle();
    assert_eq!(
        screen.ws().data.settings.idle,
        vaultd_proto::IdleTimeout::Fifteen
    );
    assert_eq!(key.requests(), before + 3);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn optional_key_retries_three_times_across_status_updates() {
    let (key, _owner, root) = enrolled_key();
    key.ignore(true);
    let before = key.requests();
    let mut screen = open_desktop(&root, || true);
    for attempt in 1..=3 {
        screen.wait();
        assert_eq!(key.requests(), before + attempt);
        if attempt < 3 {
            screen.app.dispatch(Message::SwitchMethod(Method::Password));
            assert!(matches!(&screen.app.session, Session::Gate(gate)
                if gate.method == Method::Touch && gate.automatic && !gate.show_switch()));
            screen.paint(vec![]);
        }
    }
    assert!(matches!(&screen.app.session, Session::Gate(gate)
        if gate.method == Method::Password && gate.show_switch()));
    screen.paint(vec![]);
    screen.paint(vec![egui::Event::Text("pw".into())]);
    screen.app.dispatch(Message::Verify);
    screen.settle();
    assert!(matches!(screen.app.session, Session::Ready(_)));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn missing_optional_key_starts_with_password_and_manual_key_still_works() {
    let (key, _owner, root) = enrolled_key();
    let before = key.requests();
    let mut screen = open_desktop(&root, || false);
    assert!(matches!(&screen.app.session, Session::Gate(gate)
        if gate.method == Method::Password && gate.can_switch));
    assert_eq!(key.requests(), before);
    key.set_pin("1234");
    screen.click("Use security key");
    screen.settle();
    assert!(matches!(&screen.app.session, Session::Gate(gate) if gate.method == Method::Pin));
    screen.click("Use password");
    screen.paint(vec![egui::Event::Text("pw".into())]);
    screen.click("Verify");
    assert!(matches!(screen.app.session, Session::Ready(_)));
    assert_eq!(key.requests(), before + 1);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn password_unlock_prompts_for_required_touch_after_policy_is_read() {
    let (key, mut owner, root) = enrolled_key();
    owner
        .call(Call::SetKeyConsent(vaultd_proto::SetKeyConsent {
            touch: true,
        }))
        .unwrap();
    owner.call(Call::Lock).unwrap();
    let before = key.requests();
    let mut screen = open_desktop(&root, || false);
    screen.paint(vec![egui::Event::Text("pw".into())]);
    screen.click("Unlock");
    screen.settle();
    assert_eq!(key.requests(), before + 1);
    assert!(matches!(screen.app.session, Session::Ready(_)));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn lock_survives_navigation_during_poll() {
    let (mut screen, mut owner, root) = review_fixture();
    screen.click("Security");
    screen.app.poll();
    screen.click_during_poll("Lock vault");
    assert!(matches!(screen.app.session, Session::Waiting));
    screen.app.dispatch(Message::Navigate(model::Section::Apps));
    screen.settle();
    let Reply::Status(st) = owner.call(Call::Status).unwrap() else {
        panic!()
    };
    std::fs::remove_dir_all(&root).unwrap();
    assert_eq!(st.state, StoreState::Locked);
}

#[test]
fn cancel_does_not_save_a_queued_create() {
    let (mut screen, _owner, root) = review_fixture();
    screen.click("New secret");
    screen.form().label = "A token".into();
    screen.form().secret.push("sample-only");
    screen.settle();

    screen.app.poll();
    screen.click_during_poll("Create secret");
    assert!(screen.app.blocked());
    screen.app.dispatch(Message::Cancel);
    assert!(matches!(screen.ws().dialog, Some(Dialog::Form(_))));
    screen.app.dispatch(Message::Save);
    screen.settle();
    assert_eq!(screen.ws().data.inventory.items.len(), 1);
    assert!(matches!(screen.ws().dialog, Some(Dialog::Flow(_))));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn stale_editor_cannot_overwrite_a_newer_secret() {
    let (mut screen, mut owner, root) = review_fixture();
    screen.click("New secret");
    screen.form().label = "A token".into();
    screen.form().secret.push("sample-only");
    screen.settle();

    screen.click("Create secret");
    screen.click("Finish later");
    screen.click("Edit");
    let id = screen.ws().nav.selected.unwrap();
    screen.form().secret.push("draft");

    owner
        .call(Call::EditPersonal(vaultd_proto::EditPersonal {
            target: screen.ws().data.inventory.target(id).unwrap(),
            detail: None,
            label: "New label".into(),
            value: Some(Secret::from("newer")),
            keep: vec![],
        }))
        .unwrap();
    // Submit before receiving any event. The daemon must reject this.
    screen.app.dispatch(Message::Save);
    screen.ws().approval.as_mut().unwrap().gate.proof.push("pw");
    screen.app.dispatch(Message::Verify);
    screen.wait();
    assert!(screen.app.error.contains("changed"), "{}", screen.app.error);
    assert!(screen.ws().dialog.is_none());
    let Reply::Secret(sec) = owner.call(Call::GetSecret(ById { id })).unwrap() else {
        panic!()
    };
    std::fs::remove_dir_all(&root).unwrap();
    assert!(
        sec.secret.expose() == b"newer",
        "A stale edit replaced the newer secret"
    );
}

#[test]
fn poll_reconciles_deleted_item() {
    let (mut screen, mut owner, root) = review_fixture();
    screen.click("New secret");
    screen.form().label = "A token".into();
    screen.form().secret.push("sample-only");
    screen.settle();

    screen.click("Create secret");
    screen.click("Finish later");
    screen.click("Edit");
    let id = screen.ws().nav.selected.unwrap();
    screen.form().secret.push("draft");

    owner.call(Call::DeleteItem(ById { id })).unwrap();
    screen.app.poll();
    screen.wait();
    assert!(screen.app.error.contains("changed"), "{}", screen.app.error);
    assert!(screen.ws().dialog.is_none());
    assert!(screen.ws().data.inventory.item(id).is_none());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn desktop_deadline_retires_pending_poll_and_draft() {
    let (mut screen, _owner, root) = review_fixture();
    screen.click("New secret");
    screen.form().secret.push("sample-only");
    screen.app.poll();
    // Even a ready reply must not revive the old workspace.
    screen.ws().data.expires = Instant::now();
    screen.app.tick(&screen.ctx);
    assert!(matches!(screen.app.session, Session::Waiting));
    screen.wait();
    assert!(matches!(screen.app.session, Session::Gate(_)));
    assert!(
        matches!(&screen.app.session, Session::Gate(gate) if gate.notice.is_some_and(|text| text.contains("expired")))
    );
    assert!(!screen.paint(vec![]).iter().any(|t| t.0 == "Create secret"));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn unsaved_draft_requires_discard_and_does_not_reappear() {
    let (mut screen, _owner, root) = review_fixture();
    screen.click("New secret");
    screen.form().label = "Draft".into();
    screen.form().secret.push("discard-me");
    screen.click("Cancel");
    screen.click("Keep editing");
    assert!(!screen.form().secret.is_empty());
    screen.click("Cancel");
    screen.click("Discard");
    screen.click("New secret");
    assert!(screen.form().secret.is_empty());
    assert!(screen.form().label.is_empty());
    assert!(screen.ws().data.inventory.items.is_empty());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn note_is_masked_until_confirmed_and_expires_then_can_be_deleted() {
    let (mut screen, mut owner, root) = review_fixture();
    screen.click("New secret");
    screen.click("Secure note");
    screen.form().label = "Recovery codes".into();
    screen.click("Secret value");
    screen.paint(vec![egui::Event::Paste("sample-one\nsample-two".into())]);
    assert!(!screen.form().secret.filtered());
    screen.click("Create secret");
    let id = screen.ws().nav.selected.unwrap();
    assert!(screen.ws().dialog.is_none());
    screen.click("Reveal");
    assert!(matches!(screen.ws().dialog, Some(Dialog::Reveal(_))));
    screen.click("Show secret");
    screen.approve("pw");
    let Some(Dialog::Visible { value, until, .. }) = &mut screen.ws().dialog else {
        panic!()
    };
    assert!(value.expose() == b"sample-one\nsample-two");
    *until = Instant::now();
    screen.app.tick(&screen.ctx);
    assert!(screen.ws().dialog.is_none());
    screen.click("Reveal");
    screen.click("Show secret");
    screen.approve("pw");
    screen.click("Hide");
    assert!(screen.ws().dialog.is_none());
    screen.click("Reveal");
    screen.click("Show secret");
    screen.approve("pw");
    assert!(screen.clipboard.is_none());
    screen.click("Copy value");
    assert_eq!(screen.clipboard.as_deref(), Some("sample-one\nsample-two"));
    assert!(screen.ws().dialog.is_none());
    screen.click("Reveal");
    screen.click("Show secret");
    screen.approve("pw");
    assert!(matches!(screen.ws().dialog, Some(Dialog::Visible { .. })));
    let input = egui::RawInput {
        focused: false,
        ..Default::default()
    };
    let _ = screen.ctx.run_ui(input, |ui| screen.app.tick(ui.ctx()));
    assert!(screen.ws().dialog.is_none());
    screen.click("Reveal");
    screen.app.dispatch(Message::ConfirmReveal);
    screen.ws().approval.as_mut().unwrap().gate.proof.push("pw");
    screen.app.dispatch(Message::Verify);
    assert!(screen.app.pending());
    let input = egui::RawInput {
        focused: false,
        ..Default::default()
    };
    let _ = screen.ctx.run_ui(input, |ui| screen.app.tick(ui.ctx()));
    assert!(screen.ws().dialog.is_none());
    screen.paint(vec![]);
    screen.settle();
    assert!(screen.ws().dialog.is_none());
    screen.click("Edit");
    screen.form().label = "Unsaved".into();
    screen.click("Delete");
    screen.click("Cancel");
    assert_eq!(screen.form().label, "Unsaved");
    screen.click("Delete");
    screen.click("Delete secret");
    screen.approve("pw");
    assert!(screen.ws().data.inventory.items.is_empty());
    assert!(owner.call(Call::GetItem(ById { id })).is_err());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn password_metadata_edit_preserves_value_and_invalidates_old_decisions() {
    let (mut screen, mut owner, root) = review_fixture();
    screen.click("New secret");
    screen.click("Password");
    screen.form().label = "Router".into();
    screen.form().detail = "guest".into();
    screen.form().secret.push("sample");
    screen.click("Create secret");
    screen.click("Finish later");
    let id = screen.ws().nav.selected.unwrap();
    let target = screen.ws().data.inventory.target(id).unwrap();
    screen.click("Edit");
    assert_eq!(screen.form().detail, "guest");
    screen.form().detail = "admin".into();
    screen.click("Save changes");
    let it = screen.ws().data.inventory.item(id).unwrap();
    assert_eq!(it.meta.attrs["vaultd:username"], "admin");
    assert_ne!(it.revision, Some(target.revision));
    assert!(owner.call(Call::RevealPersonal(target)).is_err());
    assert!(owner.call(Call::DeletePersonal(target)).is_err());
    let Reply::Secret(sec) = owner
        .call(Call::RevealPersonal(
            screen.ws().data.inventory.target(id).unwrap(),
        ))
        .unwrap()
    else {
        panic!()
    };
    assert!(sec.secret.expose() == b"sample");
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn subscription_invalidates_inventory_without_navigation() {
    let (mut screen, mut owner, root) = review_fixture();
    screen.click("New secret");
    screen.form().label = "Test".into();
    screen.form().secret.push("sample");
    screen.click("Create secret");
    screen.click("Finish later");
    let id = screen.ws().nav.selected.unwrap();
    screen.click("Edit");
    owner.call(Call::DeleteItem(ById { id })).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while screen.ws().data.inventory.item(id).is_some() {
        assert!(Instant::now() < deadline, "no inventory invalidation");
        screen.app.tick(&screen.ctx);
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(screen.ws().dialog.is_none());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn idle_session_counts_focused_input_but_not_background_frames() {
    let (mut screen, _owner, root) = review_fixture();
    screen.click("New secret");
    screen.form().label = "Unfinished".into();
    screen.form().secret.push("sample-only");
    let ws = screen.ws();
    assert!(ws.data.expires > Instant::now() + Duration::from_secs(290));
    ws.input_at = None;
    let before = ws.data.expires;
    screen.paint(vec![egui::Event::PointerMoved(egui::pos2(31., 18.))]);
    assert!(screen.ws().input_at.is_none());
    screen.app.poll();
    screen.wait();
    assert!(screen.ws().data.expires <= before + Duration::from_millis(10));
    let input = egui::RawInput {
        focused: false,
        events: vec![egui::Event::Text("x".into())],
        ..Default::default()
    };
    let _ = screen.ctx.run_ui(input, |ui| screen.app.render(ui));
    assert!(screen.ws().input_at.is_none());
    screen.paint(vec![egui::Event::Text("x".into())]);
    assert!(screen.ws().input_at.is_some());
    screen.app.poll();
    screen.wait();
    assert!(screen.ws().input_at.is_none());
    assert!(!screen.form().secret.is_empty());
    assert!(screen.ws().data.inventory.items.is_empty());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn scrollbar_at_window_edge_reaches_the_end_of_centered_settings() {
    for width in [760., 1000., 1800.] {
        let (mut screen, _owner, root) = review_fixture();
        screen.click("Settings");
        let size = egui::vec2(width, 530.);
        for _ in 0..5 {
            screen.paint_at(size, vec![]);
        }
        let visible = |labels: &[(String, egui::Pos2)]| {
            labels
                .iter()
                .any(|(label, pos)| label == "Protocol" && pos.y < size.y)
        };
        let initial = screen.paint_at(size, vec![]);
        assert!(!visible(&initial));
        if width >= 970. {
            let center = |label: &str| initial.iter().find(|t| t.0 == label).unwrap().1;
            assert!(center("Security").y - center("Default").y >= design::NAV_HEIGHT);
        }
        let x = width - 6.;
        let start = egui::pos2(x, 32.);
        let end = egui::pos2(x, size.y - 5.);
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        screen.paint_at(
            size,
            vec![egui::Event::PointerMoved(start), button(start, true)],
        );
        screen.paint_at(size, vec![egui::Event::PointerMoved(end)]);
        screen.paint_at(size, vec![button(end, false)]);
        assert!(visible(&screen.paint_at(size, vec![])), "width {width}");
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[test]
fn changing_security_settings_requires_proof_and_survives_reconnection() {
    let (mut screen, mut owner, root) = review_fixture();
    let settings = DesktopSettings {
        idle: vaultd_proto::IdleTimeout::Fifteen,
        reveal: vaultd_proto::Approval::Recent,
        screen_lock: false,
        ..Default::default()
    };
    screen.click("Settings");
    screen.click("5 minutes");
    screen.click("15 minutes");
    let draft = screen.ws().nav.settings.as_mut().unwrap();
    assert_eq!(draft.idle, settings.idle);
    draft.screen_lock = settings.screen_lock;
    draft.reveal = settings.reveal;
    screen.click("Save changes");
    screen.click("Cancel");
    assert_eq!(screen.ws().data.settings, DesktopSettings::default());
    screen.click("Save changes");
    screen.approve("pw");
    assert_eq!(screen.ws().data.settings, settings);
    screen.app.simulate_lock(backend::Reason::Screen);
    screen.app.tick(&screen.ctx);
    assert!(matches!(screen.app.session, Session::Ready(_)));
    screen.app.simulate_lock(backend::Reason::Suspend);
    screen.app.tick(&screen.ctx);
    screen.wait();
    let Session::Gate(gate) = &mut screen.app.session else {
        panic!()
    };
    gate.proof.push("pw");
    screen.app.dispatch(Message::Verify);
    screen.settle();
    assert_eq!(screen.ws().data.settings, settings);
    assert!(screen.ws().data.expires > Instant::now() + Duration::from_secs(890));
    let Reply::Status(st) = owner.call(Call::Status).unwrap() else {
        panic!()
    };
    assert_eq!(st.state, StoreState::Unlocked);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn screen_lock_retires_pending_read_without_locking_other_apps() {
    let (mut screen, mut owner, root) = review_fixture();
    screen.click("New secret");
    screen.form().secret.push("discard");
    screen.app.poll();
    screen.app.simulate_lock(backend::Reason::Screen);
    screen.app.tick(&screen.ctx);
    screen.wait();
    let Session::Gate(gate) = &screen.app.session else {
        panic!()
    };
    assert!(gate.proof.is_empty() && !gate.automatic);
    let Reply::Status(st) = owner.call(Call::Status).unwrap() else {
        panic!()
    };
    assert!(st.authenticated && st.state == StoreState::Unlocked);
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
#[ignore = "real clock integration test, about 70 seconds"]
fn focused_input_outlives_proof_then_idle_polling_locks_the_window() {
    let (mut screen, mut owner, root) = review_fixture();
    screen.app.dispatch(Message::SaveSettings(DesktopSettings {
        idle: vaultd_proto::IdleTimeout::One,
        ..Default::default()
    }));
    screen.approve("pw");
    let start = Instant::now();
    let mut typed = false;
    let mut past_proof = false;
    while start.elapsed() < Duration::from_secs(76) {
        screen.app.tick(&screen.ctx);
        screen.wait();
        if matches!(screen.app.session, Session::Gate(_)) {
            break;
        }
        if !typed && start.elapsed() >= Duration::from_secs(10) {
            screen.click("New secret");
            screen.click("Repository token");
            screen.paint(vec![egui::Event::Text("Still working".into())]);
            typed = true;
        }
        if !past_proof && start.elapsed() >= Duration::from_secs(62) {
            assert!(screen.ws().data.recent_until <= Instant::now());
            assert_eq!(screen.form().label, "Still working");
            past_proof = true;
        }
        screen.paint(vec![]);
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(typed && past_proof);
    assert!(matches!(screen.app.session, Session::Gate(_)));
    assert!(start.elapsed() >= Duration::from_secs(69));
    assert!(
        matches!(owner.call(Call::Status), Ok(Reply::Status(s)) if s.state == StoreState::Unlocked)
    );
    std::fs::remove_dir_all(&root).unwrap();
}
