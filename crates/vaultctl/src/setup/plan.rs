//! Plan the switch without changing any service or file.

use super::{Host, tilde};
use crate::installation::{
    self, CORE, FRONT, KEYRING_UNITS, activation, enabled, is_vault_session,
};
use crate::output;
use crate::session::{Failure, Result};
use std::fs;
use std::path::PathBuf;
use vault_session::bus::NAME;
use vault_session::import::Provider;
use vaultd_proto::StoreState;

/// Older versions of oo7 were started through this alias.
const OO7_ALIAS: &str = "dbus-org.freedesktop.secrets.service";

/// Other names the bus starts GNOME Keyring for.
const GNOME_KEYRING_NAMES: [&str; 2] = ["org.gnome.keyring", "org.freedesktop.impl.portal.Secret"];

/// The desktop's entry that starts GNOME Keyring at login.
pub(super) const AUTOSTART: &str = "gnome-keyring-secrets.desktop";

const PORTAL_KEY: &str = "org.freedesktop.impl.portal.Secret";

/// The keyring that holds the Secret Service now, as far as its program
/// tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keyring {
    Nobody,
    Vaultd,
    Gnome,
    Oo7,
    KWallet,
    KeePassXC,
    Other(String),
}

impl Keyring {
    pub fn of(holder: Option<&Provider>) -> Keyring {
        let Some(holder) = holder else {
            return Keyring::Nobody;
        };
        if holder.ours() {
            return Keyring::Vaultd;
        }
        let program = holder
            .program
            .as_deref()
            .and_then(|path| path.rsplit('/').next())
            .and_then(|file| file.split(' ').next())
            .unwrap_or("");
        match program {
            "gnome-keyring-daemon" | "gnome-keyring-d" => Keyring::Gnome,
            "oo7-daemon" => Keyring::Oo7,
            "kwalletd5" | "kwalletd6" | "ksecretd" => Keyring::KWallet,
            "keepassxc" | "KeePassXC" => Keyring::KeePassXC,
            _ => Keyring::Other(holder.name()),
        }
    }

    pub(super) fn name(&self) -> String {
        match self {
            Keyring::Nobody => "no keyring".to_owned(),
            Keyring::Vaultd => "vaultd".to_owned(),
            Keyring::Gnome => "GNOME Keyring".to_owned(),
            Keyring::Oo7 => "oo7".to_owned(),
            Keyring::KWallet => "KWallet".to_owned(),
            Keyring::KeePassXC => "KeePassXC".to_owned(),
            Keyring::Other(name) => name.clone(),
        }
    }
}

/// What setup found before it changes anything.
pub struct Facts {
    pub keyring: Keyring,
    /// The store's state, where vaultd answers; `None` before it runs.
    pub store: Option<StoreState>,
    /// The system keeps the store (system mode), so the core is root's.
    pub system: bool,
}

/// One step of the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Enable and start these units.
    Enable(Vec<String>),
    /// Enable these, to start at the next login: another keyring holds
    /// the name until then.
    EnableLater(Vec<String>),
    /// Start these units, which are enabled already.
    Start(Vec<String>),
    Init,
    Import,
    /// Mask and stop these units.
    Mask(Vec<String>),
    /// Put a file in place, keeping what was there.
    Write {
        path: PathBuf,
        original: Option<String>,
        portal: Option<PortalSource>,
        contents: String,
        why: String,
    },
    /// Restart the portal, so it reads its configuration again.
    RestartPortal,
    /// Something only the user can do.
    Manual(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PortalSource {
    path: Option<PathBuf>,
    setting: Option<String>,
}

impl Step {
    pub(super) fn describe(&self) -> String {
        match self {
            Step::Enable(units) => format!("enable and start {}", units.join(" and ")),
            Step::EnableLater(units) => {
                format!("enable {}, to start at the next login", units.join(" and "))
            }
            Step::Start(units) => format!("start {}", units.join(" and ")),
            Step::Init => {
                "create the store: you choose its password, and get a recovery code".to_owned()
            }
            Step::Import => {
                "import what the current keyring holds (it keeps its own copy)".to_owned()
            }
            Step::Mask(units) => format!("mask and stop {}", units.join(", ")),
            Step::Write { path, why, .. } => format!("write {}: {why}", tilde(path)),
            Step::RestartPortal => "restart xdg-desktop-portal".to_owned(),
            Step::Manual(text) => format!("by hand: {text}"),
        }
    }
}

/// Sets `key` in the `[preferred]` section of a portals.conf, adding the
/// section where there is none. Everything else stays as it was.
pub fn set_preferred(text: &str, key: &str, value: &str) -> String {
    let line = format!("{key}={value}");
    let mut out: Vec<String> = Vec::new();
    let mut in_preferred = false;
    let mut seen_section = false;
    let mut set = false;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.starts_with('[') {
            if in_preferred && !set {
                out.push(line.clone());
                set = true;
            }
            in_preferred = trimmed == "[preferred]";
            seen_section |= in_preferred;
            out.push(raw.to_owned());
            continue;
        }
        if in_preferred
            && let Some((found, _)) = trimmed.split_once('=')
            && found.trim() == key
        {
            if !set {
                out.push(line.clone());
                set = true;
            }
            continue;
        }
        out.push(raw.to_owned());
    }
    if in_preferred && !set {
        // The section runs to the end, perhaps after blank lines.
        let at = out
            .iter()
            .rposition(|l| !l.trim().is_empty())
            .map_or(out.len(), |at| at + 1);
        out.insert(at, line.clone());
        set = true;
    }
    if !seen_section {
        if out.last().is_some_and(|l| !l.trim().is_empty()) {
            out.push(String::new());
        }
        out.push("[preferred]".to_owned());
        out.push(line);
    }
    debug_assert!(set || !seen_section);
    let mut text = out.join("\n");
    text.push('\n');
    text
}

/// What setup would do, from what it found. Changes nothing.
pub fn plan(host: &mut Host, facts: &Facts) -> Result<Vec<Step>> {
    let mut steps = Vec::new();
    let ours_now = facts.keyring == Keyring::Vaultd;

    // The core, the store and the import, while the old keyring still
    // holds the name.
    if facts.system {
        if facts.keyring != Keyring::Nobody && !ours_now {
            steps.push(Step::Manual(format!(
                "this store is in system mode, so importing takes root: \
                 sudo vaultctl --owner {} import --from-secret-service",
                installation::uid()
            )));
        }
    } else {
        let states = host.unit_states(&[CORE])?;
        if !enabled(&states[0]) {
            steps.push(Step::Enable(vec![CORE.to_owned()]));
        }
        if facts.store != Some(StoreState::Locked) && facts.store != Some(StoreState::Unlocked) {
            steps.push(Step::Init);
        }
        if !ours_now && facts.keyring != Keyring::Nobody {
            steps.push(Step::Import);
        }
    }

    // The bus starts vault-session for the name.
    match activation(&host.bus_dirs(), NAME)? {
        Some(found) if is_vault_session(&found.exec) => {}
        _ => {
            let source = host.share.join("org.freedesktop.secrets.service");
            let contents = fs::read_to_string(&source).map_err(|err| {
                Failure::message(format!(
                    "cannot read {}: {}. Is vaultd installed?",
                    source.display(),
                    output::os_error(&err)
                ))
            })?;
            steps.push(Step::Write {
                original: super::files::fingerprint(&host.own_bus_file(NAME))?,
                portal: None,
                path: host.own_bus_file(NAME),
                contents,
                why: "the bus starts vault-session for the Secret Service".to_owned(),
            });
        }
    }

    // The other keyring's units.
    let mut other_units = KEYRING_UNITS.to_vec();
    other_units.push(OO7_ALIAS);
    let other_states = host.unit_states(&other_units)?;
    let gnome_installed = other_units.iter().zip(&other_states).any(|(&unit, state)| {
        matches!(
            unit,
            installation::GNOME_SOCKET | installation::GNOME_SERVICE
        ) && state != "not-found"
    });
    let to_mask: Vec<String> = other_units
        .iter()
        .zip(&other_states)
        .filter(|(_, state)| !matches!(state.as_str(), "not-found" | "masked" | "masked-runtime"))
        .map(|(unit, _)| (*unit).to_owned())
        .collect();
    if !to_mask.is_empty() {
        steps.push(Step::Mask(to_mask));
    }

    // GNOME Keyring's other bus names and its autostart entry.
    for name in GNOME_KEYRING_NAMES {
        // Only where the bus would start GNOME Keyring: a file that says
        // /bin/false there is the one setup wrote.
        if let Some(found) = activation(&host.bus_dirs(), name)?
            && found.exec.contains("gnome-keyring")
        {
            steps.push(Step::Write {
                original: super::files::fingerprint(&host.own_bus_file(name))?,
                portal: None,
                path: host.own_bus_file(name),
                contents: format!("[D-BUS Service]\nName={name}\nExec=/bin/false\n"),
                why: format!("the bus no longer starts GNOME Keyring for {name}"),
            });
        }
    }
    let autostart_installed = host
        .config_dirs
        .iter()
        .any(|dir| dir.join("autostart").join(AUTOSTART).is_file());
    let own_autostart = host.config_home.join("autostart").join(AUTOSTART);
    let hidden = fs::read_to_string(&own_autostart)
        .is_ok_and(|text| text.lines().any(|line| line.trim() == "Hidden=true"));
    if autostart_installed && !hidden {
        steps.push(Step::Write {
            original: super::files::fingerprint(&own_autostart)?,
            portal: None,
            path: own_autostart,
            contents: "[Desktop Entry]\nHidden=true\n".to_owned(),
            why: "the desktop no longer starts GNOME Keyring at login".to_owned(),
        });
    }

    // Keyrings that are turned off in their own settings.
    match &facts.keyring {
        Keyring::KWallet => steps.push(Step::Manual(
            "take KWallet off the Secret Service, then log out and back in: \
             kwriteconfig6 --file kwalletrc --group org.freedesktop.secrets --key apiEnabled false \
             (docs/switching.md has the other way, for Frameworks 6.14 and later)"
                .to_owned(),
        )),
        Keyring::KeePassXC => steps.push(Step::Manual(
            "in KeePassXC's settings, turn off its Secret Service integration".to_owned(),
        )),
        Keyring::Other(name) => steps.push(Step::Manual(format!(
            "stop {name} from providing the Secret Service; setup does not know how"
        ))),
        _ => {}
    }

    // The front end. It can take the name now only if nothing else will
    // still hold it once the units above are stopped.
    let states = host.unit_states(&[FRONT])?;
    if !enabled(&states[0]) || !ours_now {
        let stays = matches!(
            facts.keyring,
            Keyring::KWallet | Keyring::KeePassXC | Keyring::Other(_)
        ) || (facts.keyring == Keyring::Gnome && !gnome_installed);
        let front = vec![FRONT.to_owned()];
        match (enabled(&states[0]), stays) {
            (false, false) => steps.push(Step::Enable(front)),
            (false, true) => steps.push(Step::EnableLater(front)),
            (true, false) => steps.push(Step::Start(front)),
            // Enabled already, and it starts at the next login.
            (true, true) => {}
        }
    }

    if let Some(write) = portal(host)? {
        steps.push(write);
        steps.push(Step::RestartPortal);
    }
    Ok(steps)
}

pub(super) fn portal(host: &Host) -> Result<Option<Step>> {
    let portal_installed = std::iter::once(&host.data_home)
        .chain(&host.data_dirs)
        .any(|dir| {
            dir.join("xdg-desktop-portal/portals/vaultd.portal")
                .is_file()
        });
    if portal_installed {
        let own = host.config_home.join("xdg-desktop-portal");
        let mut dirs = vec![own.clone()];
        dirs.extend(
            host.config_dirs
                .iter()
                .map(|dir| dir.join("xdg-desktop-portal")),
        );
        dirs.extend(
            std::iter::once(&host.data_home)
                .chain(&host.data_dirs)
                .map(|dir| dir.join("xdg-desktop-portal")),
        );
        let found = installation::secret_portal(&dirs, &host.desktops)?;
        let picked = found
            .as_ref()
            .is_some_and(|(_, names)| names.first().is_some_and(|name| name == "vaultd"));
        if !picked {
            // The file the portal reads now, if it is the user's own, or a
            // new one of the user's that starts from it, so the desktop's
            // other choices stay.
            let source = found.as_ref().map(|(p, _)| p.clone());
            let (path, base) = match found {
                Some((file, _)) if file.starts_with(&own) => {
                    let text = fs::read_to_string(&file)?;
                    (file, text)
                }
                Some((file, _)) => (own.join("portals.conf"), fs::read_to_string(&file)?),
                None => (own.join("portals.conf"), String::new()),
            };
            let mut in_preferred = false;
            let mut setting = None;
            for line in base.lines().map(str::trim) {
                if line.starts_with('[') {
                    in_preferred = line == "[preferred]";
                }
                if in_preferred
                    && let Some((key, value)) = line.split_once('=')
                    && key.trim() == PORTAL_KEY
                {
                    setting = Some(value.trim().to_owned());
                }
            }
            let original = if source.as_ref() == Some(&path) {
                Some(super::files::digest(base.as_bytes()))
            } else {
                super::files::fingerprint(&path)?
            };
            return Ok(Some(Step::Write {
                original,
                portal: Some(PortalSource {
                    path: source,
                    setting,
                }),
                contents: set_preferred(&base, PORTAL_KEY, "vaultd"),
                path,
                why: "Flatpak apps get their keys from vaultd".to_owned(),
            }));
        }
    }

    Ok(None)
}
