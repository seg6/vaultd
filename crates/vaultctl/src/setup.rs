//! `setup`: makes vaultd the session's keyring, and `setup --undo` puts
//! back what it changed.
//!
//! It does what docs/switching.md describes, as the user and in the same
//! order: start the core, create the store, import the keyring that holds
//! the Secret Service now, let vaultd's front end take the name, keep the
//! old keyring from starting again, and point the portal at vaultd. What
//! needs root, or a program's own settings, it says and leaves alone.
//!
//! Each change it makes is written to a journal as soon as it is made, so
//! that `--undo` reverses exactly those changes and nothing a user did by
//! hand. The store and what was imported into it stay: the old keyring
//! still has everything it had.

use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};
use vault_session::bus::NAME;
use vault_session::import::Provider;
use vaultd_proto::client::unexpected;
use vaultd_proto::{Call, Init, Reply, StoreState};

use crate::doctor::{self, activation, is_vault_session};
use crate::keyring;
use crate::output::{self, Paint};
use crate::session::{Failure, Result, Session};

/// The units of vaultd itself, in the user's service manager.
const CORE: &str = "vaultd.socket";
const FRONT: &str = "vault-session.service";

/// Units through which another keyring is started. The last is an alias
/// that older versions of oo7 were started through.
const THEIR_UNITS: [&str; 4] = [
    "gnome-keyring-daemon.socket",
    "gnome-keyring-daemon.service",
    "oo7-daemon.service",
    "dbus-org.freedesktop.secrets.service",
];

/// Other names the bus starts GNOME Keyring for.
const GNOME_KEYRING_NAMES: [&str; 2] = ["org.gnome.keyring", "org.freedesktop.impl.portal.Secret"];

/// The desktop's entry that starts GNOME Keyring at login.
const AUTOSTART: &str = "gnome-keyring-secrets.desktop";

const PORTAL_KEY: &str = "org.freedesktop.impl.portal.Secret";

/// What a file is renamed to when setup puts another in its place.
const BACKUP_SUFFIX: &str = ".before-vaultd";

/// Runs `systemctl --user` with the arguments given. Gives whether it
/// succeeded and what it printed.
pub type Systemctl = Box<dyn FnMut(&[&str]) -> (bool, String)>;

/// Where setup looks and what it runs. The real one comes from the
/// environment; tests give their own directories and a stand-in for
/// systemctl.
pub struct Host {
    pub data_home: PathBuf,
    pub data_dirs: Vec<PathBuf>,
    pub config_home: PathBuf,
    pub config_dirs: Vec<PathBuf>,
    pub state_home: PathBuf,
    pub runtime: Option<PathBuf>,
    /// vaultd's own files, such as the bus file to copy.
    pub share: PathBuf,
    pub desktops: Vec<String>,
    /// Runs `systemctl --user` with these arguments. Gives whether it
    /// succeeded and what it printed.
    pub systemctl: Systemctl,
    /// Whether nobody but vault-session holds the Secret Service name,
    /// so that the front end can take it now.
    pub name_free: Box<dyn FnMut() -> bool>,
}

impl Host {
    pub fn from_env() -> Host {
        let home = doctor::home();
        let mut config_dirs = doctor::env_paths("XDG_CONFIG_DIRS", "/etc/xdg");
        config_dirs.push(PathBuf::from("/etc"));
        // vaultd's files are under the prefix this program was installed
        // with: /usr/bin/vaultctl, /usr/share/vaultd.
        let share = std::env::current_exe()
            .ok()
            .and_then(|exe| Some(exe.parent()?.parent()?.join("share/vaultd")))
            .unwrap_or_else(|| PathBuf::from("/usr/share/vaultd"));
        Host {
            data_home: doctor::env_path("XDG_DATA_HOME")
                .unwrap_or_else(|| home.join(".local/share")),
            data_dirs: doctor::env_paths("XDG_DATA_DIRS", "/usr/local/share:/usr/share"),
            config_home: doctor::env_path("XDG_CONFIG_HOME")
                .unwrap_or_else(|| home.join(".config")),
            config_dirs,
            state_home: doctor::env_path("XDG_STATE_HOME")
                .unwrap_or_else(|| home.join(".local/state")),
            runtime: doctor::env_path("XDG_RUNTIME_DIR"),
            share,
            desktops: std::env::var("XDG_CURRENT_DESKTOP")
                .unwrap_or_default()
                .split(':')
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect(),
            systemctl: Box::new(|args| {
                match Command::new("systemctl").arg("--user").args(args).output() {
                    Ok(out) => {
                        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
                        text.push_str(&String::from_utf8_lossy(&out.stderr));
                        (out.status.success(), text)
                    }
                    Err(err) => (false, format!("cannot run systemctl: {err}")),
                }
            }),
            name_free: Box::new(|| {
                vault_session::bus::connect(None).is_ok_and(|bus| {
                    vault_session::import::holder(&bus).is_none_or(|holder| holder.ours())
                })
            }),
        }
    }

    /// Where the session bus reads service files, in the order it goes by.
    fn bus_dirs(&self) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = self.runtime.iter().cloned().collect();
        dirs.push(self.data_home.clone());
        dirs.extend(self.data_dirs.iter().cloned());
        dirs.iter().map(|dir| dir.join("dbus-1/services")).collect()
    }

    /// The bus file in the user's own directory for `name`, which the bus
    /// goes by in place of the system's.
    fn own_bus_file(&self, name: &str) -> PathBuf {
        self.data_home
            .join(format!("dbus-1/services/{name}.service"))
    }

    fn journal(&self) -> PathBuf {
        self.state_home.join("vaultd/setup.json")
    }

    /// What `systemctl --user is-enabled` says about each unit.
    fn unit_states(&mut self, units: &[&str]) -> Vec<String> {
        let mut args = vec!["is-enabled"];
        args.extend(units);
        let (_, text) = (self.systemctl)(&args);
        let states: Vec<String> = text.lines().map(|line| line.trim().to_owned()).collect();
        // A unit that does not exist gives an error line and no state.
        if states.len() == units.len() {
            states
        } else {
            units
                .iter()
                .map(|unit| {
                    let (_, text) = (self.systemctl)(&["is-enabled", unit]);
                    text.lines().next().unwrap_or("").trim().to_owned()
                })
                .collect()
        }
    }

    fn run(&mut self, args: &[&str]) -> Result<()> {
        match (self.systemctl)(args) {
            (true, _) => Ok(()),
            (false, text) => Err(Failure(format!(
                "systemctl --user {} failed: {}",
                args.join(" "),
                text.trim()
            ))),
        }
    }
}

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

    fn name(&self) -> String {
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
        contents: String,
        why: String,
    },
    /// Restart the portal, so it reads its configuration again.
    RestartPortal,
    /// Something only the user can do.
    Manual(String),
}

impl Step {
    fn describe(&self) -> String {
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

/// A path with the home directory written as `~`.
fn tilde(path: &Path) -> String {
    let home = doctor::home();
    match path.strip_prefix(&home) {
        Ok(rest) if home != Path::new("/") => format!("~/{}", rest.display()),
        _ => path.display().to_string(),
    }
}

/// What setup did, in the order it did it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Done {
    Enabled {
        units: Vec<String>,
    },
    Masked {
        units: Vec<String>,
    },
    Wrote {
        path: PathBuf,
        backup: Option<PathBuf>,
    },
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Journal {
    done: Vec<Done>,
}

impl Journal {
    fn load(path: &Path) -> Result<Journal> {
        match fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|err| Failure(format!("cannot read {}: {err}", path.display()))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Journal::default()),
            Err(err) => Err(Failure(format!(
                "cannot read {}: {}",
                path.display(),
                output::os_error(&err)
            ))),
        }
    }

    fn save(&self, path: &Path) -> Result<()> {
        if self.done.is_empty() {
            return match fs::remove_file(path) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err.into()),
                _ => Ok(()),
            };
        }
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_string_pretty(self).expect("plain data");
        let new = path.with_extension("json.new");
        fs::write(&new, text + "\n")?;
        fs::rename(&new, path)?;
        Ok(())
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
                doctor::uid()
            )));
        }
    } else {
        let states = host.unit_states(&[CORE]);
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
    match activation(&host.bus_dirs(), NAME) {
        Some(found) if is_vault_session(&found.exec) => {}
        _ => {
            let source = host.share.join("org.freedesktop.secrets.service");
            let contents = fs::read_to_string(&source).map_err(|err| {
                Failure(format!(
                    "cannot read {}: {}. Is vaultd installed?",
                    source.display(),
                    output::os_error(&err)
                ))
            })?;
            steps.push(Step::Write {
                path: host.own_bus_file(NAME),
                contents,
                why: "the bus starts vault-session for the Secret Service".to_owned(),
            });
        }
    }

    // The other keyring's units.
    let states = host.unit_states(&THEIR_UNITS);
    let to_mask: Vec<String> = THEIR_UNITS
        .iter()
        .zip(&states)
        .filter(|(_, state)| {
            !matches!(
                state.as_str(),
                "" | "not-found" | "masked" | "masked-runtime"
            )
        })
        .map(|(unit, _)| (*unit).to_owned())
        .collect();
    if !to_mask.is_empty() {
        steps.push(Step::Mask(to_mask));
    }

    // GNOME Keyring's other bus names and its autostart entry.
    for name in GNOME_KEYRING_NAMES {
        // Only where the bus would start GNOME Keyring: a file that says
        // /bin/false there is the one setup wrote.
        if let Some(found) = activation(&host.bus_dirs(), name)
            && found.exec.contains("gnome-keyring")
        {
            steps.push(Step::Write {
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
    let states = host.unit_states(&[FRONT]);
    if !enabled(&states[0]) || !ours_now {
        let stays = matches!(
            facts.keyring,
            Keyring::KWallet | Keyring::KeePassXC | Keyring::Other(_)
        ) || (facts.keyring == Keyring::Gnome
            && !THEIR_UNITS[..2]
                .iter()
                .zip(&host.unit_states(&THEIR_UNITS[..2]))
                .any(|(_, state)| !matches!(state.as_str(), "" | "not-found")));
        let front = vec![FRONT.to_owned()];
        match (enabled(&states[0]), stays) {
            (false, false) => steps.push(Step::Enable(front)),
            (false, true) => steps.push(Step::EnableLater(front)),
            (true, false) => steps.push(Step::Start(front)),
            // Enabled already, and it starts at the next login.
            (true, true) => {}
        }
    }

    // The portal, for Flatpak apps that keep their own keyring file.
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
        let found = doctor::secret_portal(&dirs, &host.desktops);
        let picked = found
            .as_ref()
            .is_some_and(|(_, names)| names.first().is_some_and(|name| name == "vaultd"));
        if !picked {
            // The file the portal reads now, if it is the user's own, or a
            // new one of the user's that starts from it, so the desktop's
            // other choices stay.
            let (path, base) = match found {
                Some((file, _)) if file.starts_with(&own) => {
                    let text = fs::read_to_string(&file).unwrap_or_default();
                    (file, text)
                }
                Some((file, _)) => (
                    own.join("portals.conf"),
                    fs::read_to_string(&file).unwrap_or_default(),
                ),
                None => (own.join("portals.conf"), String::new()),
            };
            steps.push(Step::Write {
                contents: set_preferred(&base, PORTAL_KEY, "vaultd"),
                path,
                why: "Flatpak apps get their keys from vaultd".to_owned(),
            });
            steps.push(Step::RestartPortal);
        }
    }

    Ok(steps)
}

fn enabled(state: &str) -> bool {
    matches!(
        state,
        "enabled" | "enabled-runtime" | "static" | "linked" | "alias"
    )
}

/// The name a file is renamed to before another takes its place.
fn backup_of(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(BACKUP_SUFFIX);
    PathBuf::from(name)
}

/// What putting `contents` at `path` will take, without doing any of it:
/// what to record, or nothing where the file already says exactly that.
fn writing(path: &Path, contents: &str) -> Result<Option<Done>> {
    let backup = match fs::read(path) {
        Ok(old) if old == contents.as_bytes() => return Ok(None),
        Ok(_) => {
            let backup = backup_of(path);
            if fs::symlink_metadata(&backup).is_ok() {
                return Err(Failure(format!(
                    "{} is in the way of keeping {}. Move it, then run setup again.",
                    backup.display(),
                    path.display()
                )));
            }
            Some(backup)
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => None,
        Err(err) => {
            return Err(Failure(format!(
                "cannot read {}: {}",
                path.display(),
                output::os_error(&err)
            )));
        }
    };
    Ok(Some(Done::Wrote {
        path: path.to_owned(),
        backup,
    }))
}

/// Puts `contents` at `path`, keeping what was there as `backup`.
fn write(path: &Path, backup: Option<&Path>, contents: &str) -> Result<()> {
    if let Some(backup) = backup {
        fs::rename(path, backup)?;
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    fs::write(path, contents)?;
    Ok(())
}

/// Puts `contents` at `path`. Gives what was done, or nothing where the
/// file already said exactly that.
#[cfg(test)]
fn write_file(path: &Path, contents: &str) -> Result<Option<Done>> {
    let done = writing(path, contents)?;
    if let Some(Done::Wrote { path, backup }) = &done {
        write(path, backup.as_deref(), contents)?;
    }
    Ok(done)
}

/// Reverses one change. A change is recorded before it is made, so what
/// is to be reversed may never have happened, and may have been reversed
/// by hand or by the package going away since: each of those is done.
fn undo_one(host: &mut Host, done: &Done) -> Result<()> {
    match done {
        Done::Enabled { units } => {
            let mut args = vec!["disable", "--now"];
            args.extend(units.iter().map(String::as_str));
            let disabled = host.run(&args);
            // A unit whose file is gone cannot be disabled, and is not
            // enabled either.
            let names: Vec<&str> = units.iter().map(String::as_str).collect();
            match disabled {
                Err(_) if !host.unit_states(&names).iter().any(|state| enabled(state)) => Ok(()),
                other => other,
            }
        }
        Done::Masked { units } => {
            let mut args = vec!["unmask"];
            args.extend(units.iter().map(String::as_str));
            let unmasked = host.run(&args);
            let names: Vec<&str> = units.iter().map(String::as_str).collect();
            match unmasked {
                Err(_)
                    if !host
                        .unit_states(&names)
                        .iter()
                        .any(|state| state == "masked") =>
                {
                    Ok(())
                }
                other => other,
            }
        }
        Done::Wrote { path, backup } => {
            // Without the file that was kept there is nothing to put
            // back: the write never got that far, or the file was put
            // back by hand. What is at the path stays.
            if backup
                .as_ref()
                .is_some_and(|backup| fs::symlink_metadata(backup).is_err())
            {
                return Ok(());
            }
            match fs::remove_file(path) {
                Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err.into()),
                _ => {}
            }
            if let Some(backup) = backup {
                fs::rename(backup, path)?;
            }
            Ok(())
        }
    }
}

/// Carries out the steps that change files and units, recording each in
/// the journal as soon as it is made. `store` does what involves the core:
/// creating the store and importing. Gives whether the front end waits
/// for the next login, because another keyring still holds the name.
pub fn carry_out(
    host: &mut Host,
    steps: &[Step],
    store: &mut dyn FnMut(&Step) -> Result<()>,
) -> Result<bool> {
    let journal_path = host.journal();
    let mut journal = Journal::load(&journal_path)?;
    let mut later = steps
        .iter()
        .any(|step| matches!(step, Step::EnableLater(_)));
    for step in steps {
        // The front end waits for the name it serves, so it is started
        // only once nobody else holds it.
        let front = matches!(step, Step::Enable(units) | Step::Start(units)
            if units.iter().any(|unit| unit == FRONT));
        let now = !front || (host.name_free)();
        later |= !now;
        // What the step changes is written down before it is changed. A
        // setup that is stopped half way, or a step that fails after it
        // did part of its work, then leaves nothing that undo does not
        // know of. Undo takes a change that never happened in its stride.
        let change = match step {
            Step::Enable(units) | Step::EnableLater(units) => Some(Done::Enabled {
                units: units.clone(),
            }),
            Step::Mask(units) => Some(Done::Masked {
                units: units.clone(),
            }),
            Step::Write { path, contents, .. } => writing(path, contents)?,
            _ => None,
        };
        if let Some(change) = &change {
            journal.done.push(change.clone());
            journal.save(&journal_path)?;
        }
        match step {
            Step::Enable(units) | Step::EnableLater(units) => {
                let mut args = vec!["enable"];
                if matches!(step, Step::Enable(_)) && now {
                    args.push("--now");
                }
                args.extend(units.iter().map(String::as_str));
                host.run(&args)?;
            }
            Step::Start(units) => {
                if now {
                    let mut args = vec!["start"];
                    args.extend(units.iter().map(String::as_str));
                    host.run(&args)?;
                }
            }
            Step::Mask(units) => {
                let mut args = vec!["mask", "--now"];
                args.extend(units.iter().map(String::as_str));
                host.run(&args)?;
            }
            Step::Write { contents, .. } => {
                if let Some(Done::Wrote { path, backup }) = &change {
                    write(path, backup.as_deref(), contents)?;
                }
            }
            Step::RestartPortal => {
                // Nothing to restart is no failure.
                let _ = (host.systemctl)(&["try-restart", "xdg-desktop-portal.service"]);
            }
            Step::Init | Step::Import => store(step)?,
            Step::Manual(_) => {}
        }
    }
    Ok(later)
}

/// Reverses everything the journal records, newest first, and gives what
/// was reversed. A change that cannot be reversed does not stop the ones
/// before it from being reversed: it stays in the journal, for the next
/// undo, and the error names it.
pub fn undo_all(host: &mut Host) -> Result<Vec<Done>> {
    let journal_path = host.journal();
    let mut journal = Journal::load(&journal_path)?;
    let mut undone = Vec::new();
    let mut left = Vec::new();
    let mut failures = Vec::new();
    while let Some(done) = journal.done.pop() {
        match undo_one(host, &done) {
            Ok(()) => undone.push(done),
            Err(err) => {
                failures.push(format!("cannot {}: {}", describe_done(&done), err.0));
                left.push(done);
            }
        }
        // What is still to do, oldest first, after every step: an undo
        // that is stopped starts again where it was.
        let mut rest = Journal {
            done: journal.done.clone(),
        };
        rest.done.extend(left.iter().rev().cloned());
        rest.save(&journal_path)?;
    }
    if failures.is_empty() {
        Ok(undone)
    } else {
        Err(Failure(format!(
            "{}. Everything else was undone; run `vaultctl setup --undo` again once that is \
             put right.",
            failures.join("; ")
        )))
    }
}

fn describe_done(done: &Done) -> String {
    match done {
        Done::Enabled { units } => format!("disable and stop {}", units.join(" and ")),
        Done::Masked { units } => format!("unmask {}", units.join(", ")),
        Done::Wrote {
            path,
            backup: Some(_),
        } => format!("put back the earlier {}", tilde(path)),
        Done::Wrote { path, backup: None } => format!("remove {}", tilde(path)),
    }
}

fn yes(question: &str) -> bool {
    print!("{question} [y/N] ");
    let _ = io::stdout().flush();
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).is_ok() && matches!(answer.trim(), "y" | "Y" | "yes" | "Yes")
}

/// Asks before changing anything, unless told not to. Without a terminal
/// to ask on, it changes nothing.
fn agreed(assume_yes: bool) -> Result<bool> {
    if assume_yes {
        return Ok(true);
    }
    if !io::stdin().is_terminal() {
        return Err(Failure::new(
            "no terminal to ask on. Run it again with --yes to go ahead.",
        ));
    }
    Ok(yes("Go ahead?"))
}

pub struct Options {
    pub assume_yes: bool,
    pub dry_run: bool,
    pub skip_import: bool,
    pub allow_known: bool,
    pub password_fd: Option<i32>,
}

/// `setup`.
pub fn run(socket: &Path, options: Options) -> Result<()> {
    let mut host = Host::from_env();
    let bus = vault_session::bus::connect(None).map_err(|err| {
        Failure(format!(
            "cannot connect to the session bus: {err}. Run setup inside the desktop session."
        ))
    })?;
    let holder = vault_session::import::holder(&bus);
    let system = vaultd_proto::kept_by_system(doctor::uid());
    let store = Session::connect(socket, options.password_fd)
        .ok()
        .map(|session| session.hello.state);
    let facts = Facts {
        keyring: Keyring::of(holder.as_ref()),
        store,
        system,
    };
    let mut steps = plan(&mut host, &facts)?;
    if options.skip_import {
        steps.retain(|step| *step != Step::Import);
    }

    println!(
        "The Secret Service is provided by {}.",
        match &holder {
            Some(holder) => format!("{} ({})", facts.keyring.name(), holder.name()),
            None => facts.keyring.name(),
        }
    );
    let (manual, changes): (Vec<&Step>, Vec<&Step>) = steps
        .iter()
        .partition(|step| matches!(step, Step::Manual(_)));
    if changes.is_empty() {
        println!("vaultd is set up already. Nothing to change.");
    } else {
        println!("Setup will:");
        for step in &changes {
            println!("  - {}", step.describe());
        }
        println!(
            "`vaultctl setup --undo` reverses these changes. The store, and the old \
             keyring's own files, stay."
        );
    }
    for step in &manual {
        output::note(&step.describe().replacen("by hand: ", "", 1));
    }
    if options.dry_run || changes.is_empty() {
        return Ok(());
    }
    if !agreed(options.assume_yes)? {
        return Err(Failure::new("nothing was changed"));
    }

    let mut session: Option<Session> = None;
    let password_fd = options.password_fd;
    let allow_known = options.allow_known;
    let result = carry_out(&mut host, &steps, &mut |step| {
        if session.is_none() {
            session = Some(Session::connect(socket, password_fd)?);
        }
        let session = session.as_mut().expect("connected above");
        match step {
            // A store that was there all along, behind a core that was
            // not running when setup looked.
            Step::Init if session.hello.state != StoreState::Uninitialised => Ok(()),
            Step::Init => init(session),
            Step::Import => keyring::import(session, None, allow_known),
            _ => Ok(()),
        }
    });
    let later = match result {
        Ok(later) => later,
        Err(err) => {
            output::error(&err.0);
            return Err(Failure::new(
                "setup stopped there. Run `vaultctl setup` again to carry on, or \
                 `vaultctl setup --undo` to reverse what it did.",
            ));
        }
    };

    println!();
    if later {
        println!(
            "{}",
            output::paint(
                Paint::Bold,
                "Log out and back in: vault-session takes over the Secret Service at the next login."
            )
        );
    }
    println!(
        "To unlock the store at login, see \"Unlock at login\" in \
         /usr/share/doc/vaultd/guide.md. It takes root."
    );
    println!();
    // The final word on whether it all worked.
    doctor::run(socket, None, false)
}

/// Creates the store, as `vaultctl init` does, and presents its password
/// on the connection so the import does not ask for it again.
fn init(session: &mut Session) -> Result<()> {
    let password = session.new_password("New store password")?;
    let copy = vaultd_proto::Secret::new(password.expose().to_vec());
    match session.call(Call::Init(Init { password }))? {
        Reply::Init(init) => {
            println!(
                "recovery code: {}",
                output::paint(Paint::Bold, &init.recovery_code)
            );
            println!(
                "Shown once. Write it down: it unlocks the store without the password \
                 (vaultctl unlock --recovery)."
            );
        }
        other => return Err(unexpected(&other).into()),
    }
    session.present(copy)
}

/// `setup --undo`.
pub fn undo(assume_yes: bool) -> Result<()> {
    let mut host = Host::from_env();
    let journal = Journal::load(&host.journal())?;
    if journal.done.is_empty() {
        println!("Setup has changed nothing that is still in place. Nothing to undo.");
        return Ok(());
    }
    println!("Undo will:");
    for done in journal.done.iter().rev() {
        println!("  - {}", describe_done(done));
    }
    println!(
        "The store stays in ~/.local/share/vaultd. Items stored since the switch are \
         only there: `vaultctl export --plain` and docs/backup.md take them back."
    );
    if !agreed(assume_yes)? {
        return Err(Failure::new("nothing was changed"));
    }
    undo_all(&mut host)?;
    println!("Log out and back in, so the old keyring takes the Secret Service again.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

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
            name_free: Box::new(|| true),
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
                        &dir.0.join(
                            "home/.local/share/dbus-1/services/org.freedesktop.secrets.service"
                        )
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
    fn undo_goes_on_past_what_it_cannot_reverse_and_what_is_gone() {
        let dir = Dir::new("pastit");
        let manager = manager(&[]);
        let mut host = host(&dir, Rc::clone(&manager));
        let kept = dir.file("home/.config/kept.conf", "mine\n");
        let gone = dir.file("home/.config/gone.conf", "mine\n");
        let steps = [
            Step::Write {
                path: kept.clone(),
                contents: "theirs\n".to_owned(),
                why: String::new(),
            },
            Step::Enable(vec![CORE.to_owned()]),
            Step::Write {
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
            err.0.contains("cannot disable and stop vaultd.socket"),
            "{}",
            err.0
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
        host.name_free = Box::new(|| false);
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
}
