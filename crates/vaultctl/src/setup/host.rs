//! Desktop paths, systemd queries and the effects setup can perform.

use crate::installation;
use crate::session::{Failure, Result};
use std::path::PathBuf;
use std::process::Command;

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
    pub name_free: Box<dyn FnMut() -> Result<bool>>,
}

impl Host {
    pub fn from_env() -> Host {
        let home = installation::home();
        let mut config_dirs = installation::env_paths("XDG_CONFIG_DIRS", "/etc/xdg");
        config_dirs.push(PathBuf::from("/etc"));
        // vaultd's files are under the prefix this program was installed
        // with: /usr/bin/vaultctl, /usr/share/vaultd.
        let share = std::env::current_exe()
            .ok()
            .and_then(|exe| Some(exe.parent()?.parent()?.join("share/vaultd")))
            .unwrap_or_else(|| PathBuf::from("/usr/share/vaultd"));
        Host {
            data_home: installation::env_path("XDG_DATA_HOME")
                .unwrap_or_else(|| home.join(".local/share")),
            data_dirs: installation::env_paths("XDG_DATA_DIRS", "/usr/local/share:/usr/share"),
            config_home: installation::env_path("XDG_CONFIG_HOME")
                .unwrap_or_else(|| home.join(".config")),
            config_dirs,
            state_home: installation::env_path("XDG_STATE_HOME")
                .unwrap_or_else(|| home.join(".local/state")),
            runtime: installation::env_path("XDG_RUNTIME_DIR"),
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
                        if !matches!(args.first(), Some(&"is-enabled" | &"show")) || text.is_empty()
                        {
                            text.push_str(&String::from_utf8_lossy(&out.stderr));
                        }
                        (out.status.success(), text)
                    }
                    Err(err) => (false, format!("cannot run systemctl: {err}")),
                }
            }),
            name_free: Box::new(|| {
                let bus = vault_session::bus::connect(None)
                    .map_err(|err| Failure::message(err.to_string()))?;
                let binding =
                    vault_session::import::Binding::inspect(&bus).map_err(Failure::message)?;
                Ok(binding.provider().is_none_or(|holder| holder.ours()))
            }),
        }
    }

    /// Where the session bus reads service files, in the order it goes by.
    pub(super) fn bus_dirs(&self) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = self.runtime.iter().cloned().collect();
        dirs.push(self.data_home.clone());
        dirs.extend(self.data_dirs.iter().cloned());
        dirs.iter().map(|dir| dir.join("dbus-1/services")).collect()
    }

    /// The bus file in the user's own directory for `name`, which the bus
    /// goes by in place of the system's.
    pub(super) fn own_bus_file(&self, name: &str) -> PathBuf {
        self.data_home
            .join(format!("dbus-1/services/{name}.service"))
    }

    pub(super) fn journal(&self) -> PathBuf {
        self.state_home.join("vaultd/setup.json")
    }

    pub(super) fn unit_states(&mut self, units: &[&str]) -> Result<Vec<String>> {
        installation::unit_states(units, &mut self.systemctl).map_err(Failure::message)
    }

    pub(super) fn run(&mut self, args: &[&str]) -> Result<()> {
        match (self.systemctl)(args) {
            (true, _) => Ok(()),
            (false, text) => Err(Failure::message(format!(
                "systemctl --user {} failed: {}",
                args.join(" "),
                text.trim()
            ))),
        }
    }
}
