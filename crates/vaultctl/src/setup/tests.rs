use super::apply::{undo_all, undo_one};
use super::files::{backup_of, write_file};
use super::journal::Done;
use super::plan::{AUTOSTART, set_preferred};
use super::*;
use crate::installation::{CORE, FRONT};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;
use vault_session::import::Provider;

// Exercise the executor with fixed steps, independent of discovery.
fn carry_out(
    host: &mut Host,
    steps: &[Step],
    store: &mut dyn FnMut(&Step) -> Result<()>,
) -> Result<bool> {
    apply_reviewed(host, steps, |_| Ok(steps.to_vec()), store)
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!(
            "vaultctl-setup-{name}-{}",
            vaultd_proto::Id::random()
        ));
        fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }

    fn file(&self, path: &str, text: &str) -> PathBuf {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A user service manager: units and their states, and every command
/// it was given.
#[derive(Default)]
struct Manager {
    states: BTreeMap<String, String>,
    ran: Vec<String>,
}

fn host(dir: &Dir, manager: Rc<RefCell<Manager>>) -> Host {
    Host {
        data_home: dir.0.join("home/.local/share"),
        data_dirs: vec![dir.0.join("usr/share")],
        config_home: dir.0.join("home/.config"),
        config_dirs: vec![dir.0.join("etc/xdg")],
        state_home: dir.0.join("home/.local/state"),
        runtime: None,
        share: dir.0.join("usr/share/vaultd"),
        desktops: vec!["sway".to_owned()],
        systemctl: Box::new(move |args| {
            let mut manager = manager.borrow_mut();
            manager.ran.push(args.join(" "));
            let (verb, units) = args.split_first().unwrap();
            let units: Vec<&str> = units
                .iter()
                .copied()
                .filter(|u| !u.starts_with('-'))
                .collect();
            match *verb {
                "is-enabled" => {
                    let text: Vec<String> = units
                        .iter()
                        .map(|unit| {
                            manager
                                .states
                                .get(*unit)
                                .cloned()
                                .unwrap_or("not-found".into())
                        })
                        .collect();
                    (true, text.join("\n") + "\n")
                }
                "enable" | "disable" | "mask" | "unmask" => {
                    let state = match *verb {
                        "enable" => "enabled",
                        "disable" | "unmask" => "disabled",
                        _ => "masked",
                    };
                    for unit in units {
                        manager.states.insert(unit.to_owned(), state.to_owned());
                    }
                    (true, String::new())
                }
                _ => (true, String::new()),
            }
        }),
        name_free: Box::new(|| Ok(true)),
    }
}

fn installed(dir: &Dir) {
    dir.file(
        "usr/share/vaultd/org.freedesktop.secrets.service",
        "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/usr/bin/vault-session\n",
    );
    dir.file(
        "usr/share/xdg-desktop-portal/portals/vaultd.portal",
        "[portal]\n",
    );
}

fn manager(states: &[(&str, &str)]) -> Rc<RefCell<Manager>> {
    Rc::new(RefCell::new(Manager {
        states: states
            .iter()
            .map(|(unit, state)| ((*unit).to_owned(), (*state).to_owned()))
            .collect(),
        ran: Vec::new(),
    }))
}

fn oo7() -> Provider {
    Provider {
        pid: Some(42),
        program: Some("/usr/libexec/oo7-daemon".to_owned()),
    }
}

#[test]
fn keyrings_are_known_by_their_programs() {
    let of = |program: &str| {
        Keyring::of(Some(&Provider {
            pid: None,
            program: Some(program.to_owned()),
        }))
    };
    assert_eq!(Keyring::of(None), Keyring::Nobody);
    assert_eq!(of("/usr/bin/gnome-keyring-daemon"), Keyring::Gnome);
    assert_eq!(of("/usr/libexec/oo7-daemon"), Keyring::Oo7);
    assert_eq!(of("/usr/bin/ksecretd"), Keyring::KWallet);
    assert_eq!(of("/usr/bin/kwalletd6"), Keyring::KWallet);
    assert_eq!(of("/usr/bin/keepassxc"), Keyring::KeePassXC);
    assert_eq!(of("/usr/bin/vault-session"), Keyring::Vaultd);
    assert_eq!(of("/usr/bin/vault-session (deleted)"), Keyring::Vaultd);
    assert!(matches!(of("/opt/thing"), Keyring::Other(_)));
}

#[test]
fn the_preferred_line_is_set_and_the_rest_kept() {
    assert_eq!(set_preferred("", "k", "v"), "[preferred]\nk=v\n");
    assert_eq!(
        set_preferred("[preferred]\ndefault=gtk\n", "k", "v"),
        "[preferred]\ndefault=gtk\nk=v\n"
    );
    assert_eq!(
        set_preferred("[preferred]\nk=gnome-keyring\ndefault=gtk\n", "k", "v"),
        "[preferred]\nk=v\ndefault=gtk\n"
    );
    assert_eq!(
        set_preferred("[preferred]\ndefault=wlr\n\n[other]\nk=x\n", "k", "v"),
        "[preferred]\ndefault=wlr\n\nk=v\n[other]\nk=x\n"
    );
    assert_eq!(
        set_preferred("# a comment\n[other]\na=b\n", "k", "v"),
        "# a comment\n[other]\na=b\n\n[preferred]\nk=v\n"
    );
}

#[test]
fn from_oo7_everything_is_planned_in_order() {
    let dir = Dir::new("oo7");
    installed(&dir);
    dir.file(
        "usr/share/xdg-desktop-portal/gnome-portals.conf",
        "[preferred]\ndefault=gnome;gtk;\norg.freedesktop.impl.portal.Secret=gnome-keyring\n",
    );
    let manager = manager(&[("oo7-daemon.service", "static")]);
    let mut host = host(&dir, Rc::clone(&manager));
    host.desktops = vec!["GNOME".to_owned()];
    let facts = Facts {
        keyring: Keyring::of(Some(&oo7())),
        store: None,
        system: false,
    };
    let steps = plan(&mut host, &facts).unwrap();
    let kinds: Vec<String> = steps
        .iter()
        .map(|step| step.describe().split(':').next().unwrap().to_owned())
        .collect();
    assert_eq!(
        kinds,
        [
            "enable and start vaultd.socket",
            "create the store",
            "import what the current keyring holds (it keeps its own copy)",
            &format!(
                "write {}",
                tilde(
                    &dir.0
                        .join("home/.local/share/dbus-1/services/org.freedesktop.secrets.service")
                )
            ),
            "mask and stop oo7-daemon.service",
            "enable and start vault-session.service",
            &format!(
                "write {}",
                tilde(&dir.0.join("home/.config/xdg-desktop-portal/portals.conf"))
            ),
            "restart xdg-desktop-portal",
        ]
    );
    // The desktop's choices are kept in the user's new file.
    let portal = steps
        .iter()
        .find_map(|step| match step {
            Step::Write { path, contents, .. } if path.ends_with("portals.conf") => {
                Some(contents.clone())
            }
            _ => None,
        })
        .unwrap();
    assert_eq!(
        portal,
        "[preferred]\ndefault=gnome;gtk;\norg.freedesktop.impl.portal.Secret=vaultd\n"
    );
}

#[test]
fn setup_then_undo_leaves_things_as_they_were() {
    let dir = Dir::new("roundtrip");
    installed(&dir);
    // GNOME Keyring as a desktop starts it, and a portals.conf of the
    // user's own.
    dir.file(
        "usr/share/dbus-1/services/org.gnome.keyring.service",
        "[D-BUS Service]\nName=org.gnome.keyring\nExec=/usr/bin/gnome-keyring-daemon\n",
    );
    dir.file(
        "usr/share/dbus-1/services/org.freedesktop.secrets.service",
        "[D-BUS Service]\nName=org.freedesktop.secrets\nExec=/usr/bin/gnome-keyring-daemon\n",
    );
    dir.file(
        "etc/xdg/autostart/gnome-keyring-secrets.desktop",
        "[Desktop Entry]\n",
    );
    let own_portal = dir.file(
        "home/.config/xdg-desktop-portal/sway-portals.conf",
        "[preferred]\ndefault=wlr;gtk\n",
    );
    let manager = manager(&[
        ("gnome-keyring-daemon.socket", "enabled"),
        ("gnome-keyring-daemon.service", "indirect"),
    ]);
    let mut host = host(&dir, Rc::clone(&manager));
    let facts = Facts {
        keyring: Keyring::Gnome,
        store: Some(StoreState::Locked),
        system: false,
    };
    let steps = plan(&mut host, &facts).unwrap();
    assert!(!steps.contains(&Step::Init), "{steps:?}");
    assert!(steps.contains(&Step::Import), "{steps:?}");
    let mut asked = Vec::new();
    carry_out(&mut host, &steps, &mut |step| {
        asked.push(step.clone());
        Ok(())
    })
    .unwrap();
    assert_eq!(asked, [Step::Import]);

    let bus = dir.0.join("home/.local/share/dbus-1/services");
    assert!(
        fs::read_to_string(bus.join("org.freedesktop.secrets.service"))
            .unwrap()
            .contains("vault-session")
    );
    assert!(
        fs::read_to_string(bus.join("org.gnome.keyring.service"))
            .unwrap()
            .contains("Exec=/bin/false")
    );
    assert!(
        dir.0
            .join("home/.config/autostart")
            .join(AUTOSTART)
            .is_file()
    );
    assert_eq!(
        fs::read_to_string(&own_portal).unwrap(),
        "[preferred]\ndefault=wlr;gtk\norg.freedesktop.impl.portal.Secret=vaultd\n"
    );
    assert_eq!(
        manager.borrow().states["gnome-keyring-daemon.socket"],
        "masked"
    );
    assert_eq!(manager.borrow().states["vault-session.service"], "enabled");

    // Nothing is left to do, so running it again changes nothing.
    let again = plan(
        &mut host,
        &Facts {
            keyring: Keyring::Vaultd,
            store: Some(StoreState::Unlocked),
            system: false,
        },
    )
    .unwrap();
    assert_eq!(again, [], "{again:?}");

    let undone = undo_all(&mut host).unwrap();
    assert!(!undone.is_empty());
    assert!(!bus.join("org.freedesktop.secrets.service").exists());
    assert!(!bus.join("org.gnome.keyring.service").exists());
    assert!(
        !dir.0
            .join("home/.config/autostart")
            .join(AUTOSTART)
            .exists()
    );
    assert_eq!(
        fs::read_to_string(&own_portal).unwrap(),
        "[preferred]\ndefault=wlr;gtk\n"
    );
    assert!(
        !own_portal
            .with_file_name("sway-portals.conf.before-vaultd")
            .exists()
    );
    let states = &manager.borrow().states;
    assert_eq!(states["gnome-keyring-daemon.socket"], "disabled");
    assert_eq!(states["vault-session.service"], "disabled");
    assert_eq!(states["vaultd.socket"], "disabled");
    assert!(!host.journal().exists());
}

#[test]
fn what_was_masked_before_setup_stays_masked_after_undo() {
    let dir = Dir::new("premasked");
    installed(&dir);
    let manager = manager(&[
        ("oo7-daemon.service", "masked"),
        ("vaultd.socket", "enabled"),
    ]);
    let mut host = host(&dir, Rc::clone(&manager));
    let facts = Facts {
        keyring: Keyring::Nobody,
        store: Some(StoreState::Unlocked),
        system: false,
    };
    let steps = plan(&mut host, &facts).unwrap();
    assert!(
        !steps.iter().any(|step| matches!(step, Step::Mask(_))),
        "{steps:?}"
    );
    carry_out(&mut host, &steps, &mut |_| Ok(())).unwrap();
    undo_all(&mut host).unwrap();
    assert_eq!(manager.borrow().states["oo7-daemon.service"], "masked");
    assert_eq!(manager.borrow().states["vaultd.socket"], "enabled");
}

#[test]
fn kwallet_keeps_the_name_until_the_next_login() {
    let dir = Dir::new("kwallet");
    installed(&dir);
    let mut host = host(&dir, manager(&[]));
    let facts = Facts {
        keyring: Keyring::KWallet,
        store: Some(StoreState::Locked),
        system: false,
    };
    let steps = plan(&mut host, &facts).unwrap();
    assert!(
        steps.contains(&Step::EnableLater(vec![FRONT.to_owned()])),
        "{steps:?}"
    );
    assert!(
        steps
            .iter()
            .any(|step| matches!(step, Step::Manual(text) if text.contains("kwriteconfig6"))),
        "{steps:?}"
    );
}

#[test]
fn a_file_in_the_way_of_the_backup_stops_setup_before_it_writes() {
    let dir = Dir::new("inway");
    let path = dir.file("a.conf", "mine\n");
    dir.file("a.conf.before-vaultd", "older\n");
    assert!(write_file(&path, "new\n").is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "mine\n");
    // The same contents again is nothing to do and nothing to record.
    assert_eq!(write_file(&path, "mine\n").unwrap(), None);
}

/// A manager that fails every command with `verb`.
fn failing(host: &mut Host, verb: &'static str) {
    let inner = std::mem::replace(&mut host.systemctl, Box::new(|_| (true, String::new())));
    let mut inner = inner;
    host.systemctl = Box::new(move |args| {
        if args.first() == Some(&verb) {
            (
                false,
                format!("Failed to {verb} unit: Unit file does not exist.\n"),
            )
        } else {
            inner(args)
        }
    });
}

#[test]
fn a_step_that_fails_is_in_the_journal_for_undo_to_find() {
    let dir = Dir::new("ahead");
    let manager = manager(&[("oo7-daemon.service", "enabled")]);
    let mut host = host(&dir, Rc::clone(&manager));
    failing(&mut host, "mask");
    let conf = dir.file("home/.config/a.conf", "mine\n");
    let steps = [
        Step::Write {
            original: files::fingerprint(&conf).unwrap(),
            portal: None,
            path: conf.clone(),
            contents: "theirs\n".to_owned(),
            why: String::new(),
        },
        Step::Mask(vec!["oo7-daemon.service".to_owned()]),
    ];
    assert!(carry_out(&mut host, &steps, &mut |_| Ok(())).is_err());
    // Whatever `mask --now` got done before it failed, undo knows to
    // look.
    let journal = Journal::load(&host.journal()).unwrap();
    assert_eq!(journal.done.len(), 2);
    assert!(matches!(journal.done[1], Done::Masked { .. }));

    let undone = undo_all(&mut host).unwrap();
    assert_eq!(undone.len(), 2);
    assert_eq!(fs::read_to_string(&conf).unwrap(), "mine\n");
    assert!(!host.journal().exists());
}

#[test]
fn undo_preserves_files_edited_after_setup() {
    let dir = Dir::new("edited");
    let mut host = host(&dir, manager(&[]));
    let path = dir.file("home/.config/example.conf", "mine");
    let change = write_file(&path, "generated").unwrap().unwrap();
    fs::write(&path, "later edits").unwrap();
    assert!(undo_one(&mut host, &change).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "later edits");
    assert_eq!(fs::read_to_string(backup_of(&path)).unwrap(), "mine");
    fs::remove_file(&path).unwrap();
    undo_one(&mut host, &change).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), "mine");
}

#[test]
fn undo_goes_on_past_what_it_cannot_reverse_and_what_is_gone() {
    let dir = Dir::new("pastit");
    let manager = manager(&[]);
    let mut host = host(&dir, Rc::clone(&manager));
    let kept = dir.file("home/.config/kept.conf", "mine\n");
    let gone = dir.file("home/.config/gone.conf", "mine\n");
    let steps = [
        Step::Write {
            original: files::fingerprint(&kept).unwrap(),
            portal: None,
            path: kept.clone(),
            contents: "theirs\n".to_owned(),
            why: String::new(),
        },
        Step::Enable(vec![CORE.to_owned()]),
        Step::Write {
            original: files::fingerprint(&gone).unwrap(),
            portal: None,
            path: gone.clone(),
            contents: "theirs\n".to_owned(),
            why: String::new(),
        },
    ];
    carry_out(&mut host, &steps, &mut |_| Ok(())).unwrap();
    // The user put one file back by hand, and wrote in it since.
    fs::remove_file(backup_of(&gone)).unwrap();
    fs::write(&gone, "mine again\n").unwrap();

    // The package is gone, units and all: nothing is enabled, and
    // nothing can be disabled.
    manager.borrow_mut().states.clear();
    failing(&mut host, "disable");
    let undone = undo_all(&mut host).unwrap();
    assert_eq!(undone.len(), 3);
    assert_eq!(fs::read_to_string(&gone).unwrap(), "mine again\n");
    assert_eq!(fs::read_to_string(&kept).unwrap(), "mine\n");
    assert!(!host.journal().exists());
}

#[test]
fn what_undo_could_not_reverse_stays_for_the_next_undo() {
    let dir = Dir::new("stays");
    let manager = manager(&[]);
    let mut host = host(&dir, Rc::clone(&manager));
    let conf = dir.file("home/.config/a.conf", "mine\n");
    let steps = [
        Step::Enable(vec![CORE.to_owned()]),
        Step::Write {
            original: files::fingerprint(&conf).unwrap(),
            portal: None,
            path: conf.clone(),
            contents: "theirs\n".to_owned(),
            why: String::new(),
        },
    ];
    carry_out(&mut host, &steps, &mut |_| Ok(())).unwrap();
    // Still enabled, and the manager will not disable it.
    failing(&mut host, "disable");
    let Err(err) = undo_all(&mut host) else {
        panic!("the unit is still enabled");
    };
    assert!(
        err.message
            .contains("cannot disable and stop vaultd.socket"),
        "{}",
        err.message
    );
    // The file was put back all the same, and only the unit is left.
    assert_eq!(fs::read_to_string(&conf).unwrap(), "mine\n");
    let journal = Journal::load(&host.journal()).unwrap();
    assert_eq!(
        journal.done,
        [Done::Enabled {
            units: vec![CORE.to_owned()]
        }]
    );
}

#[test]
fn a_name_still_held_leaves_the_front_end_for_the_next_login() {
    let dir = Dir::new("held");
    installed(&dir);
    let manager = manager(&[("vaultd.socket", "enabled")]);
    let mut host = host(&dir, Rc::clone(&manager));
    // GNOME Keyring that PAM started, without a unit to stop it by.
    host.name_free = Box::new(|| Ok(false));
    let facts = Facts {
        keyring: Keyring::Oo7,
        store: Some(StoreState::Locked),
        system: false,
    };
    let steps = plan(&mut host, &facts).unwrap();
    assert!(
        steps.contains(&Step::Enable(vec![FRONT.to_owned()])),
        "{steps:?}"
    );
    let later = carry_out(&mut host, &steps, &mut |_| Ok(())).unwrap();
    assert!(later);
    let ran = &manager.borrow().ran;
    assert!(ran.contains(&format!("enable {FRONT}")), "{ran:?}");
    assert!(!ran.contains(&format!("enable --now {FRONT}")), "{ran:?}");
}

#[test]
fn a_front_end_enabled_before_setup_is_started_and_left_enabled_by_undo() {
    let dir = Dir::new("enabled");
    installed(&dir);
    let manager = manager(&[
        ("vaultd.socket", "enabled"),
        ("vault-session.service", "enabled"),
        ("oo7-daemon.service", "static"),
    ]);
    let mut host = host(&dir, Rc::clone(&manager));
    let facts = Facts {
        keyring: Keyring::Oo7,
        store: Some(StoreState::Locked),
        system: false,
    };
    let steps = plan(&mut host, &facts).unwrap();
    assert!(
        steps.contains(&Step::Start(vec![FRONT.to_owned()])),
        "{steps:?}"
    );
    assert!(!carry_out(&mut host, &steps, &mut |_| Ok(())).unwrap());
    undo_all(&mut host).unwrap();
    let manager = manager.borrow();
    assert_eq!(manager.states["vault-session.service"], "enabled");
    assert_eq!(manager.states["oo7-daemon.service"], "disabled");
    assert!(
        manager.ran.contains(&format!("start {FRONT}")),
        "{:?}",
        manager.ran
    );
}

#[test]
fn in_system_mode_the_import_is_left_to_root() {
    let dir = Dir::new("system");
    installed(&dir);
    let mut host = host(&dir, manager(&[]));
    let facts = Facts {
        keyring: Keyring::Oo7,
        store: Some(StoreState::Locked),
        system: true,
    };
    let steps = plan(&mut host, &facts).unwrap();
    assert!(!steps.contains(&Step::Import));
    assert!(!steps.contains(&Step::Init));
    assert!(!steps.contains(&Step::Enable(vec![CORE.to_owned()])));
    assert!(
        steps
            .iter()
            .any(|step| matches!(step, Step::Manual(text) if text.contains("sudo vaultctl"))),
        "{steps:?}"
    );
}

#[test]
fn an_unreachable_manager_leaves_undo_pending() {
    let dir = Dir::new("offline");
    let mut host = host(&dir, manager(&[]));
    let steps = [
        Step::Enable(vec![CORE.into()]),
        Step::Mask(vec!["other.service".into()]),
    ];
    carry_out(&mut host, &steps, &mut |_| Ok(())).unwrap();
    let before = Journal::load(&host.journal()).unwrap();
    let original = std::mem::replace(
        &mut host.systemctl,
        Box::new(|_| (false, "manager disconnected".into())),
    );
    assert!(undo_all(&mut host).is_err());
    assert_eq!(Journal::load(&host.journal()).unwrap(), before);
    assert!(host.unit_states(&[CORE, FRONT]).is_err());
    host.systemctl = original;
    assert_eq!(undo_all(&mut host).unwrap().len(), 2);
}

#[test]
fn an_interrupted_publish_preserves_the_original_and_is_reversible() {
    let dir = Dir::new("interrupt");
    let mut host = host(&dir, manager(&[]));
    let file = dir.file("settings", "original");
    let change = files::writing(&file, "replacement").unwrap().unwrap();
    Journal { done: vec![change] }
        .save(&host.journal())
        .unwrap();
    fs::hard_link(&file, backup_of(&file)).unwrap();
    assert!(
        files::stage(&file, b"replacement", |_| Err(io::Error::other(
            "publish failed"
        )))
        .is_err()
    );
    assert_eq!(fs::read_to_string(&file).unwrap(), "original");
    undo_all(&mut host).unwrap();
    assert_eq!(fs::read_to_string(&file).unwrap(), "original");
    assert!(!backup_of(&file).exists());
    assert_eq!(
        fs::read_dir(&dir.0)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .count(),
        0
    );
}

#[test]
fn competing_setup_or_a_broken_journal_stops_before_the_first_effect() {
    let dir = Dir::new("blocked");
    let manager = manager(&[]);
    let mut host = host(&dir, Rc::clone(&manager));
    let steps = [Step::Enable(vec![CORE.into()])];
    let lock = Journal::lock(&host.journal()).unwrap();
    assert!(carry_out(&mut host, &steps, &mut |_| Ok(())).is_err());
    drop(lock);
    fs::write(host.journal(), b"{").unwrap();
    assert!(carry_out(&mut host, &steps, &mut |_| Ok(())).is_err());
    assert_eq!(fs::read(host.journal()).unwrap(), b"{");
    assert!(manager.borrow().ran.is_empty());
}

#[test]
fn undo_rejects_changes_added_after_review() {
    let dir = Dir::new("review");
    let mut host = host(&dir, manager(&[]));
    let before = Journal::load(&host.journal()).unwrap();
    carry_out(&mut host, &[Step::Enable(vec![CORE.into()])], &mut |_| {
        Ok(())
    })
    .unwrap();
    assert!(undo_reviewed(&mut host, &before).is_err());
    assert_eq!(undo_all(&mut host).unwrap().len(), 1);
}

#[test]
fn a_failed_import_stops_the_switch_and_keeps_prior_steps_reversible() {
    let dir = Dir::new("import");
    let mut host = host(&dir, manager(&[]));
    let steps = [
        Step::Enable(vec![CORE.into()]),
        Step::Import,
        Step::Enable(vec![FRONT.into()]),
    ];
    let result = carry_out(&mut host, &steps, &mut |_| {
        Err(Failure::new("source disconnected"))
    });
    assert!(result.is_err());
    assert_eq!(
        undo_all(&mut host).unwrap(),
        [Done::Enabled {
            units: vec![CORE.into()]
        }]
    );
}

#[test]
fn setup_preserves_portal_edits_made_during_review() {
    let dir = Dir::new("changed-portal");
    installed(&dir);
    let mut host = host(&dir, manager(&[]));
    let path = dir.file("home/.config/xdg-desktop-portal/portals.conf", "");
    let facts = Facts {
        keyring: Keyring::Vaultd,
        system: false,
        store: Some(StoreState::Unlocked),
    };
    let steps = plan(&mut host, &facts).unwrap();
    let edited = "[preferred]\ndefault=gtk\n";
    fs::write(&path, edited).unwrap();
    assert!(
        apply_reviewed(
            &mut host,
            &steps,
            |host| plan(host, &facts),
            &mut |_| panic!("unexpected store call")
        )
        .is_err()
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), edited);
    assert!(!host.journal().exists());
    // An unreadable preference file must not turn into a new empty base.
    fs::write(&path, [0xff]).unwrap();
    assert!(plan(&mut host, &facts).is_err());
    assert_eq!(fs::read(path).unwrap(), [0xff]);
}

#[test]
fn dangling_configuration_links_are_never_overwritten() {
    let dir = Dir::new("broken-link");
    let path = dir.0.join("portals.conf");
    std::os::unix::fs::symlink("missing", &path).unwrap();
    assert!(files::writing(&path, "replacement").is_err());
    assert_eq!(fs::read_link(path).unwrap(), Path::new("missing"));
}

#[test]
fn missing_original_preserves_the_journal_and_generated_file() {
    let dir = Dir::new("lost-original");
    let mut host = host(&dir, manager(&[]));
    let path = dir.file("home/.config/example.conf", "original");
    let steps = [Step::Write {
        original: files::fingerprint(&path).unwrap(),
        portal: None,
        path: path.clone(),
        contents: "generated".into(),
        why: String::new(),
    }];
    carry_out(&mut host, &steps, &mut |_| Ok(())).unwrap();
    fs::remove_file(backup_of(&path)).unwrap();
    let result = undo_all(&mut host);
    assert_eq!(fs::read_to_string(&path).unwrap(), "generated");
    assert!(result.is_err() && host.journal().exists());
}

#[test]
fn portal_change_during_import_preserves_other_preferences() {
    let dir = Dir::new("late-edits");
    installed(&dir);
    let mut host = host(&dir, manager(&[]));
    let path = dir.file(
        "home/.config/xdg-desktop-portal/portals.conf",
        "[preferred]\ndefault=gtk\n",
    );
    let facts = Facts {
        keyring: Keyring::Gnome,
        system: false,
        store: Some(StoreState::Unlocked),
    };
    let steps = plan(&mut host, &facts).unwrap();
    let result = apply_reviewed(&mut host, &steps, |h| plan(h, &facts), &mut |step| {
        assert_eq!(*step, Step::Import);
        fs::write(&path, "[preferred]\ndefault=kde\n").unwrap();
        Ok(())
    });
    result.unwrap();
    assert!(fs::read_to_string(&path).unwrap().contains("Secret=vaultd"));
    assert!(fs::read_to_string(&path).unwrap().contains("default=kde"));
}

#[test]
fn changing_the_secret_provider_during_import_stops_publication() {
    let dir = Dir::new("portal-conflict");
    installed(&dir);
    let mut host = host(&dir, manager(&[]));
    let path = dir.file(
        "home/.config/xdg-desktop-portal/portals.conf",
        "[preferred]\ndefault=gtk\n",
    );
    let facts = Facts {
        keyring: Keyring::Gnome,
        system: false,
        store: Some(StoreState::Unlocked),
    };
    let steps = plan(&mut host, &facts).unwrap();
    let updated = "[preferred]\ndefault=gtk\norg.freedesktop.impl.portal.Secret=other\n";
    let result = apply_reviewed(&mut host, &steps, |h| plan(h, &facts), &mut |step| {
        assert_eq!(*step, Step::Import);
        fs::write(&path, updated).unwrap();
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(fs::read_to_string(path).unwrap(), updated);
}
