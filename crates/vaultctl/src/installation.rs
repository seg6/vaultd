//! Read-only installation facts shared by doctor and setup.

use std::fs;
use std::path::{Path, PathBuf};

/// A program of this install, which is installed next to this program.
pub(crate) fn installed(name: &str) -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join(name)))
        .filter(|path| path.is_file())
}

pub(crate) fn uid() -> u32 {
    // SAFETY: getuid cannot fail and has no preconditions.
    unsafe { libc::getuid() }
}

/// One file that tells the bus whom to start for a name.
#[derive(Debug, PartialEq)]
pub(crate) struct Activation {
    pub(crate) file: PathBuf,
    pub(crate) exec: String,
}

/// The file the bus goes by for `name`: the first directory that has one
/// wins, and within a directory the file named after the name.
pub(crate) fn activation(dirs: &[PathBuf], name: &str) -> std::io::Result<Option<Activation>> {
    use std::io::{Error, ErrorKind};
    let preferred = format!("{name}.service");
    for dir in dirs {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(Error::new(e.kind(), format!("{}: {e}", dir.display()))),
        };
        let mut files = entries
            .map(|entry| entry.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        files.retain(|p| p.extension().is_some_and(|ext| ext == "service"));
        files.sort_unstable_by_key(|file| {
            (file.file_name() != Some(preferred.as_ref()), file.clone())
        });
        for file in files {
            let text = fs::read_to_string(&file)
                .map_err(|e| Error::new(e.kind(), format!("{}: {e}", file.display())))?;
            let key = |key: &str| {
                text.lines()
                    .filter_map(|line| line.split_once('='))
                    .find(|(k, _)| k.trim() == key)
                    .map(|(_, v)| v.trim())
            };
            if key("Name") == Some(name) {
                let exec = key("Exec").filter(|v| !v.is_empty()).ok_or_else(|| {
                    Error::new(
                        ErrorKind::InvalidData,
                        format!("missing Exec in {}", file.display()),
                    )
                })?;
                return Ok(Some(Activation {
                    file,
                    exec: exec.into(),
                }));
            }
            if file.file_name() == Some(preferred.as_ref()) {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    format!("unexpected service name in {}", file.display()),
                ));
            }
        }
    }
    Ok(None)
}

pub(crate) fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

pub(crate) fn env_paths(name: &str, default: &str) -> Vec<PathBuf> {
    let value = std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| default.to_owned());
    value.split(':').map(PathBuf::from).collect()
}

pub(crate) fn home() -> PathBuf {
    env_path("HOME").unwrap_or_else(|| PathBuf::from("/"))
}

/// The directories the session bus reads its service files from, in the
/// order it goes by.
pub(crate) fn service_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    dirs.extend(env_path("XDG_RUNTIME_DIR"));
    dirs.push(env_path("XDG_DATA_HOME").unwrap_or_else(|| home().join(".local/share")));
    dirs.extend(env_paths("XDG_DATA_DIRS", "/usr/local/share:/usr/share"));
    dirs.iter().map(|dir| dir.join("dbus-1/services")).collect()
}

pub(crate) fn is_vault_session(exec: &str) -> bool {
    exec.split_whitespace()
        .next()
        .and_then(|program| Path::new(program).file_name())
        .is_some_and(|file| file == "vault-session")
}

/// Which portal backends a configuration names for the Secret portal, and
/// the file that says so: the first file found, as the portal reads one
/// file and no other.
pub(crate) fn secret_portal(
    dirs: &[PathBuf],
    desktops: &[String],
) -> std::io::Result<Option<(PathBuf, Vec<String>)>> {
    let mut candidates = dirs.iter().flat_map(|dir| {
        desktops
            .iter()
            .map(|desktop| format!("{}-portals.conf", desktop.to_lowercase()))
            .chain(["portals.conf".to_owned()])
            .map(move |name| dir.join(name))
    });
    let (file, text) = loop {
        let Some(file) = candidates.next() else {
            return Ok(None);
        };
        match fs::read_to_string(&file) {
            Ok(text) => break (file, text),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(std::io::Error::new(
                    err.kind(),
                    format!("cannot read {}: {err}", file.display()),
                ));
            }
        }
    };
    let mut preferred = false;
    let mut default = None;
    let mut secret = None;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            preferred = line == "[preferred]";
        } else if preferred && let Some((key, value)) = line.split_once('=') {
            let value = value
                .split(';')
                .map(str::trim)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect();
            match key.trim() {
                "org.freedesktop.impl.portal.Secret" => secret = Some(value),
                "default" => default = Some(value),
                _ => {}
            }
        }
    }
    Ok(Some((file, secret.or(default).unwrap_or_default())))
}

pub(crate) const CORE: &str = "vaultd.socket";
pub(crate) const FRONT: &str = "vault-session.service";
pub(crate) const GNOME_SOCKET: &str = "gnome-keyring-daemon.socket";
pub(crate) const GNOME_SERVICE: &str = "gnome-keyring-daemon.service";
pub(crate) const KEYRING_UNITS: [&str; 3] = [GNOME_SOCKET, GNOME_SERVICE, "oo7-daemon.service"];

/// A nonzero is-enabled exit status can mean a disabled or absent unit.
/// Never interpret a diagnostic or an incomplete reply as a unit state.
fn parse_unit_states(text: &str, count: usize) -> Option<Vec<String>> {
    let states: Vec<_> = text.lines().map(str::trim).collect();
    if states.len() != count
        || states.iter().any(|state| {
            !matches!(
                *state,
                "enabled"
                    | "enabled-runtime"
                    | "linked"
                    | "linked-runtime"
                    | "alias"
                    | "masked"
                    | "masked-runtime"
                    | "static"
                    | "disabled"
                    | "indirect"
                    | "generated"
                    | "transient"
                    | "not-found"
            )
        })
    {
        return None;
    }
    Some(states.into_iter().map(str::to_owned).collect())
}

pub(crate) fn enabled(state: &str) -> bool {
    matches!(
        state,
        "enabled" | "enabled-runtime" | "static" | "linked" | "linked-runtime" | "alias"
    )
}

/// Read in bulk when possible. A missing optional unit may be omitted
/// from the output, so never associate a partial list with unit names.
pub(crate) fn unit_states(
    units: &[&str],
    mut query: impl FnMut(&[&str]) -> (bool, String),
) -> Result<Vec<String>, String> {
    let mut args = vec!["is-enabled"];
    args.extend(units);
    let (_, text) = query(&args);
    if let Some(states) = parse_unit_states(&text, units.len()) {
        return Ok(states);
    }
    // Some systemd releases omit missing units from multi-unit replies.
    units
        .iter()
        .map(|unit| {
            let (_, text) = query(&["is-enabled", unit]);
            if let Some(mut states) = parse_unit_states(&text, 1) {
                return Ok(states.remove(0));
            }
            let (ok, state) = query(&["show", "--property=LoadState", "--value", unit]);
            if ok && state.trim() == "not-found" {
                return Ok("not-found".into());
            }
            Err(format!(
                "cannot determine the state of {unit}: {}",
                text.trim()
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omitted_units_do_not_shift_the_remaining_states() {
        let states = unit_states(&[CORE, "absent.service", FRONT], |args| match args {
            ["is-enabled", _, _, _] => (true, "enabled\ndisabled\n".into()),
            ["is-enabled", CORE] => (true, "enabled\n".into()),
            ["is-enabled", FRONT] => (false, "disabled\n".into()),
            ["is-enabled", "absent.service"] => (false, String::new()),
            ["show", "--property=LoadState", "--value", "absent.service"] => {
                (true, "not-found\n".into())
            }
            _ => panic!("unexpected query {args:?}"),
        })
        .unwrap();
        assert_eq!(states, ["enabled", "not-found", "disabled"]);
        assert!(unit_states(&[CORE], |_| (false, "manager offline".into())).is_err());
    }
}
