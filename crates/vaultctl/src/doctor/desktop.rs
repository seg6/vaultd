//! Check login, prompts and desktop portal selection.

use super::Report;
use crate::installation::{env_path, env_paths, home, secret_portal};
use std::fs;
use std::path::PathBuf;

/// The PAM services, by file name, whose configuration uses the module.
fn pam_services(dirs: &[PathBuf]) -> Vec<String> {
    let mut services = Vec::new();
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(text) = fs::read_to_string(entry.path()) else {
                continue;
            };
            let mut lines = text
                .lines()
                .map(|line| line.split('#').next().unwrap_or(""))
                .filter(|line| line.contains("pam_vaultd.so"))
                .peekable();
            if lines.peek().is_none() {
                continue;
            }
            if let Ok(mut name) = entry.file_name().into_string() {
                if lines.all(|line| line.split_whitespace().any(|arg| arg == "verify_only")) {
                    name.push_str(" (verify only)");
                }
                if !services.contains(&name) {
                    services.push(name);
                }
            }
        }
    }
    services.sort_unstable();
    services
}

pub(super) fn pam(report: &mut Report, system: bool) {
    let mut places = vec![
        PathBuf::from("/usr/lib/security"),
        PathBuf::from("/usr/lib64/security"),
        PathBuf::from("/lib/security"),
    ];
    // Debian keeps modules under the name of the architecture.
    if let Ok(entries) = fs::read_dir("/usr/lib") {
        places.extend(entries.flatten().map(|entry| entry.path().join("security")));
    }
    let installed = places.iter().any(|dir| dir.join("pam_vaultd.so").is_file());
    let services = pam_services(&[PathBuf::from("/etc/pam.d"), PathBuf::from("/usr/lib/pam.d")]);
    let hint = "/usr/share/vaultd/vaultd.example has the lines to add to the PAM file of \
                the login manager. Without them the store is unlocked at the first \
                prompt or with `vaultctl unlock`.";
    match (installed, services.is_empty()) {
        (true, false) => {
            report.ok(format!(
                "vaultd handles PAM authentication for {}",
                services.join(", ")
            ));
            if !system {
                report.note(
                    "login hands your login password to a core that runs as you",
                    "In user mode the core's socket is in a directory of yours, so any \
                     program of yours could listen there first and be given the password \
                     when you log in or unlock the screen. That is usually your sudo \
                     password too. vaultctl cannot tell the real core from such a program, \
                     because the kernel keeps the real one closed to your programs. In \
                     system mode the socket is in a directory of root's: \
                     `sudo vaultd-system on \"$USER\"`.",
                );
            }
        }
        (true, true) => report.note(
            "login does not unlock the store",
            &format!("pam_vaultd.so is installed, but no PAM service uses it. {hint}"),
        ),
        (false, false) => report.problem(
            format!(
                "PAM is set up to use pam_vaultd.so ({}), but the module is not installed",
                services.join(", ")
            ),
            "Install it as pam_vaultd.so in the directory of the other PAM modules.",
        ),
        (false, true) => report.note(
            "login does not unlock the store",
            &format!("pam_vaultd.so is not installed. {hint}"),
        ),
    }
}

pub(super) fn prompter(report: &mut Report) {
    let next_to = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join("vault-prompt")));
    match next_to {
        Some(path) if path.is_file() => {
            report.ok(format!("vault-prompt is installed ({})", path.display()));
        }
        Some(path) => report.note(
            format!("vault-prompt is not installed ({})", path.display()),
            "Without it there is no prompt window. Consent requests can only be \
             answered with `vaultctl consent`.",
        ),
        None => {}
    }
    if env_path("WAYLAND_DISPLAY").is_none() && env_path("DISPLAY").is_none() {
        report.note(
            "no display in this shell (WAYLAND_DISPLAY and DISPLAY unset)",
            "Inside a graphical session the prompt gets its display from the \
             systemd user manager, so this only matters outside one.",
        );
    }
}

pub(super) fn portal(report: &mut Report) {
    let data = {
        let mut dirs =
            vec![env_path("XDG_DATA_HOME").unwrap_or_else(|| home().join(".local/share"))];
        dirs.extend(env_paths("XDG_DATA_DIRS", "/usr/local/share:/usr/share"));
        dirs
    };
    let hint = "To use vaultd, add the line from /usr/share/vaultd/vaultd-portals.conf. \
                The file says where it goes.";
    if !data.iter().any(|dir| {
        dir.join("xdg-desktop-portal/portals/vaultd.portal")
            .is_file()
    }) {
        report.note(
            "vaultd.portal is not installed",
            "Sandboxed apps (Flatpak) cannot get their keys from vaultd. The file \
             belongs in /usr/share/xdg-desktop-portal/portals.",
        );
        return;
    }
    let mut dirs = vec![env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home().join(".config"))];
    dirs.extend(env_paths("XDG_CONFIG_DIRS", "/etc/xdg"));
    dirs.push(PathBuf::from("/etc"));
    dirs.extend(data);
    let dirs: Vec<PathBuf> = dirs
        .iter()
        .map(|dir| dir.join("xdg-desktop-portal"))
        .collect();
    let desktops: Vec<String> = std::env::var("XDG_CURRENT_DESKTOP")
        .unwrap_or_default()
        .split(':')
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect();
    let selected = match secret_portal(&dirs, &desktops) {
        Ok(selected) => selected,
        Err(err) => return report.problem(err.to_string(), hint),
    };
    match selected {
        Some((file, names)) if names.first().is_some_and(|name| name == "vaultd") => {
            report.ok(format!(
                "Flatpak apps get their keys from vaultd ({})",
                file.display()
            ));
        }
        Some((file, names)) => report.note(
            format!(
                "Flatpak apps get their keys from {}, not vaultd",
                match names.first() {
                    Some(name) => name.clone(),
                    None => "the portal backend the desktop picks".to_owned(),
                }
            ),
            &format!("{} selects it. {hint}", file.display()),
        ),
        None => report.note(
            "no portals.conf selects a secret portal for Flatpak apps",
            hint,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::Dir;
    use super::*;
    #[test]
    fn the_portal_reads_one_file_and_the_secret_line_goes_before_the_default() {
        let dir = Dir::new("portal");
        let dirs = [dir.0.join("home"), dir.0.join("system")];
        let desktops = ["GNOME".to_owned()];
        assert_eq!(secret_portal(&dirs, &desktops).unwrap(), None);

        // The desktop's own file: its default is who answers.
        let system = dir.file(
            "system/gnome-portals.conf",
            "[preferred]\ndefault=gnome;gtk;\n",
        );
        assert_eq!(
            secret_portal(&dirs, &desktops).unwrap(),
            Some((system, vec!["gnome".to_owned(), "gtk".to_owned()]))
        );

        // A file of the user's replaces it whole.
        let user = dir.file(
            "home/portals.conf",
            "[other]\norg.freedesktop.impl.portal.Secret=nobody\n\
             [preferred]\ndefault=gnome\norg.freedesktop.impl.portal.Secret = vaultd\n",
        );
        assert_eq!(
            secret_portal(&dirs, &desktops).unwrap(),
            Some((user, vec!["vaultd".to_owned()]))
        );

        // One named after the desktop goes before the general one.
        let named = dir.file("home/gnome-portals.conf", "[preferred]\n");
        assert_eq!(
            secret_portal(&dirs, &desktops).unwrap(),
            Some((named, Vec::new()))
        );
        assert!(
            secret_portal(&dirs, &[])
                .unwrap()
                .unwrap()
                .0
                .ends_with("home/portals.conf")
        );
    }

    #[test]
    fn a_pam_service_counts_when_a_line_that_is_not_a_comment_names_the_module() {
        let dir = Dir::new("pam");
        dir.file(
            "etc/ly",
            "auth optional pam_vaultd.so\nsession optional pam_vaultd.so\n",
        );
        dir.file(
            "etc/sshd",
            "# auth optional pam_vaultd.so\nauth include system-auth\n",
        );
        dir.file(
            "etc/swaylock",
            "auth include login\nauth optional pam_vaultd.so # opens the store\n",
        );
        dir.file(
            "etc/sudo",
            "auth sufficient pam_vaultd.so key verify_only\n",
        );
        dir.file("lib/ly", "auth optional pam_vaultd.so\n");
        assert_eq!(
            pam_services(&[dir.0.join("etc"), dir.0.join("lib"), dir.0.join("nowhere")]),
            ["ly", "sudo (verify only)", "swaylock"]
        );
    }
}
