//! The name and icon an installed application shows in menus.
//!
//! Only files installed system-wide are read: a desktop entry or icon in the
//! user's home could be put there by any program running as the user, to
//! dress itself up as another application. For the same reason nothing is
//! looked up for subjects that are not an installed package or a sandboxed
//! application.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use eframe::egui::ColorImage;
use vaultd_proto::Class;
use vaultd_proto::prompt::PromptSubject;

/// Where Flatpak puts the entries of what was installed for everyone.
const FLATPAK_EXPORTS: &str = "/var/lib/flatpak/exports/share";

const DATA_DIRS: [&str; 3] = ["/usr/share", "/usr/local/share", FLATPAK_EXPORTS];

/// Where snapd writes the desktop entries of the snaps it installed.
const SNAP_ENTRIES: &str = "/var/lib/snapd/desktop/applications";

/// Icon sizes in order of preference. The icon is drawn at 64 points, so 128
/// pixels is exact on a display scaled by two and scales down well by one.
const SIZES: [&str; 8] = [
    "128x128", "256x256", "96x96", "192x192", "64x64", "512x512", "72x72", "48x48",
];

const ICON_PIXELS: u32 = 128;
const MAX_DESKTOP_BYTES: u64 = 64 * 1024;
const MAX_ICON_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;

#[derive(Default)]
pub struct App {
    pub name: Option<String>,
    pub icon: Option<ColorImage>,
}

struct Entry {
    name: Option<String>,
    icon: Option<String>,
    exec: Option<String>,
}

pub fn lookup(subject: &PromptSubject) -> App {
    let entry = match subject.class {
        Class::Package => find_for_package(subject),
        // A Flatpak application's id is its desktop entry's name. A snap's
        // entries are named after the snap and each of its apps. Only
        // where Flatpak and snapd put their entries: a sandbox that calls
        // itself `firefox` does not get the name and icon of the Firefox
        // the system installed.
        Class::Sandboxed => named_in(&[FLATPAK_EXPORTS], &subject.name)
            .or_else(|| of_snap(SNAP_ENTRIES, &subject.name)),
        _ => None,
    };
    let Some(entry) = entry else {
        return App::default();
    };
    App {
        name: entry.name.as_deref().and_then(clean),
        icon: entry.icon.as_deref().and_then(load_icon),
    }
}

fn find_for_package(subject: &PromptSubject) -> Option<Entry> {
    let stem = Path::new(&subject.exe).file_name()?.to_str()?;
    if let Some(entry) = named(&subject.name).or_else(|| named(stem)) {
        return Some(entry);
    }
    // Otherwise the entry whose command is this executable. Launchers are
    // often wrappers, so only the command's file name is compared.
    let stem = stem.to_lowercase();
    let mut seen = 0;
    for dir in DATA_DIRS {
        let Ok(entries) = fs::read_dir(Path::new(dir).join("applications")) else {
            continue;
        };
        for file in entries.flatten() {
            seen += 1;
            if seen > MAX_ENTRIES {
                return None;
            }
            let path = file.path();
            if path.extension().is_none_or(|ext| ext != "desktop") {
                continue;
            }
            let Some(entry) = parse(&path) else { continue };
            let command = entry
                .exec
                .as_deref()
                .and_then(|exec| exec.split_whitespace().next())
                .and_then(|word| Path::new(word.trim_matches('"')).file_name())
                .and_then(|name| name.to_str())
                .map(str::to_lowercase);
            if command.as_deref() == Some(stem.as_str()) {
                return Some(entry);
            }
        }
    }
    None
}

fn named(id: &str) -> Option<Entry> {
    named_in(&DATA_DIRS, id)
}

fn named_in(dirs: &[&str], id: &str) -> Option<Entry> {
    if id.is_empty() || id.contains('/') || id.starts_with('.') {
        return None;
    }
    dirs.iter().find_map(|dir| {
        parse(
            &Path::new(dir)
                .join("applications")
                .join(format!("{id}.desktop")),
        )
    })
}

/// The entry of a snap: `<snap>_<app>.desktop`, the app named like the
/// snap first, as that is its main one.
fn of_snap(dir: &str, snap: &str) -> Option<Entry> {
    if snap.is_empty() || snap.contains('/') || snap.starts_with('.') {
        return None;
    }
    let dir = Path::new(dir);
    if let Some(entry) = parse(&dir.join(format!("{snap}_{snap}.desktop"))) {
        return Some(entry);
    }
    let prefix = format!("{snap}_");
    let mut names: Vec<String> = fs::read_dir(dir)
        .ok()?
        .flatten()
        .take(MAX_ENTRIES)
        .filter_map(|file| file.file_name().into_string().ok())
        .filter(|name| name.starts_with(&prefix) && name.ends_with(".desktop"))
        .collect();
    names.sort_unstable();
    names.iter().find_map(|name| parse(&dir.join(name)))
}

fn parse(path: &Path) -> Option<Entry> {
    let text = String::from_utf8(read_system_file(path, MAX_DESKTOP_BYTES)?).ok()?;
    Some(parse_entry(&text))
}

fn parse_entry(text: &str) -> Entry {
    let mut entry = Entry {
        name: None,
        icon: None,
        exec: None,
    };
    let mut in_main_group = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_main_group = line == "[Desktop Entry]";
            continue;
        }
        if !in_main_group {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let slot = match key.trim() {
            "Name" => &mut entry.name,
            "Icon" => &mut entry.icon,
            "Exec" => &mut entry.exec,
            _ => continue,
        };
        slot.get_or_insert_with(|| value.trim().to_owned());
    }
    entry
}

/// Reads a file only if root owns it and others cannot write to it.
fn read_system_file(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > limit {
        return None;
    }
    fs::read(path).ok()
}

fn clean(name: &str) -> Option<String> {
    let name: String = name
        .chars()
        .filter(|c| !c.is_control())
        .take(40)
        .collect::<String>()
        .trim()
        .to_owned();
    (!name.is_empty()).then_some(name)
}

fn load_icon(icon: &str) -> Option<ColorImage> {
    let path = icon_path(icon)?;
    let bytes = read_system_file(&path, MAX_ICON_BYTES)?;
    let image = image::load_from_memory_with_format(&bytes, image::ImageFormat::Png).ok()?;
    if image.width() == 0 || image.width() > 1024 || image.height() > 1024 {
        return None;
    }
    let image = if image.width() > ICON_PIXELS || image.height() > ICON_PIXELS {
        image.resize(
            ICON_PIXELS,
            ICON_PIXELS,
            image::imageops::FilterType::Lanczos3,
        )
    } else {
        image
    };
    let rgba = image.to_rgba8();
    Some(ColorImage::from_rgba_unmultiplied(
        [rgba.width() as usize, rgba.height() as usize],
        rgba.as_raw(),
    ))
}

fn icon_path(icon: &str) -> Option<PathBuf> {
    if icon.is_empty() || icon.contains("..") {
        return None;
    }
    if icon.starts_with('/') {
        let path = PathBuf::from(icon);
        return (path.extension()? == "png").then_some(path);
    }
    if icon.contains('/') {
        return None;
    }
    for dir in DATA_DIRS {
        for size in SIZES {
            let path = Path::new(dir)
                .join("icons/hicolor")
                .join(size)
                .join("apps")
                .join(format!("{icon}.png"));
            if path.is_file() {
                return Some(path);
            }
        }
    }
    let path = Path::new("/usr/share/pixmaps").join(format!("{icon}.png"));
    path.is_file().then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_main_group_of_a_desktop_entry_counts() {
        let entry = parse_entry(
            "[Desktop Entry]\nName=Chromium\nName[de]=Chrom\nExec=/usr/bin/chromium %U\n\
             Icon=chromium\n\n[Desktop Action new-window]\nName=New Window\nExec=evil\n",
        );
        assert_eq!(entry.name.as_deref(), Some("Chromium"));
        assert_eq!(entry.exec.as_deref(), Some("/usr/bin/chromium %U"));
        assert_eq!(entry.icon.as_deref(), Some("chromium"));
    }

    #[test]
    fn names_are_cleaned_before_display() {
        assert_eq!(clean("  Firefox\u{7}\n ").as_deref(), Some("Firefox"));
        assert_eq!(clean(&"x".repeat(100)).map(|name| name.len()), Some(40));
        assert_eq!(clean("\n"), None);
    }

    #[test]
    fn icon_names_cannot_leave_the_icon_directories() {
        assert!(icon_path("../../etc/passwd").is_none());
        assert!(icon_path("apps/chromium").is_none());
        assert!(icon_path("/usr/share/pixmaps/thing.svg").is_none());
        assert!(icon_path("").is_none());
    }

    #[test]
    fn a_snaps_entry_is_read_only_where_snapd_wrote_it() {
        // Written by this user and not by root: not an entry of a snap.
        let dir = std::env::temp_dir().join(format!("vault-prompt-snap-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for name in ["firefox_firefox.desktop", "firefox_other.desktop"] {
            fs::write(dir.join(name), "[Desktop Entry]\nName=Firefox\n").unwrap();
        }
        let dir_name = dir.to_str().unwrap();
        assert!(of_snap(dir_name, "firefox").is_none());
        assert!(of_snap(dir_name, "../firefox").is_none());
        assert!(of_snap(dir_name, "").is_none());
        assert!(of_snap("/nonexistent", "firefox").is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn nothing_is_looked_up_for_subjects_that_could_be_imitations() {
        for class in [
            Class::UserBinary,
            Class::Interpreter,
            Class::Opaque,
            Class::System,
        ] {
            let app = lookup(&PromptSubject {
                class,
                name: "chromium".to_owned(),
                exe: "/usr/lib/chromium/chromium".to_owned(),
                pid: 1,
                ancestry: Vec::new(),
                script: None,
            });
            assert!(app.name.is_none() && app.icon.is_none());
        }
    }

    #[test]
    fn desktop_entry_ids_cannot_be_paths() {
        assert!(named("../applications/chromium").is_none());
        assert!(named(".hidden").is_none());
        assert!(named("").is_none());
    }
}
