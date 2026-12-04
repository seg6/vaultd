//! `import --from-secret-service`: bringing over what another keyring
//! holds, and `grant add`, which lets a program read without being asked.

use std::io::{self, IsTerminal, Seek, SeekFrom, Write};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use vault_session::import::{self, Progress, Unread};
use vaultd_proto::client::unexpected;
use vaultd_proto::{
    AddGrant, Attrs, Backup, Call, CollectionRef, GrantInfo, Id, Import, Imported, Lifetime,
    ObjectMatch, Ops, Reply, Search, SubjectMatch, frame,
};

use crate::backup::memory_file;
use crate::output::{self, count, object_match, subject_match};
use crate::session::{Failure, Result, Session};

/// A program whose items are recognised by what is written into them.
struct Known {
    /// What it is called.
    name: &'static str,
    /// The `xdg:schema` of its items.
    schemas: &'static [&'static str],
    /// The value of their `application` attribute, where the schema is
    /// shared with other programs.
    application: Option<&'static str>,
    /// Where its executable is installed, on the distributions that ship
    /// it. The launcher on the search path is a script; these are what it
    /// starts.
    programs: &'static [&'static str],
}

/// The schemas of the key a Chromium-family browser encrypts its cookies
/// and passwords under.
const BROWSER_KEY: &[&str] = &[
    "chrome_libsecret_os_crypt_password_v2",
    "chrome_libsecret_os_crypt_password_v1",
];

/// The programs whose items are keys to something they encrypted
/// themselves. One that is refused its key does not wait for it: a browser
/// carries on without and destroys what it cannot decrypt, and a sandboxed
/// program is handed a new key that does not open its old keyring. So
/// these are worth settling before the programs are next started.
const KNOWN: [Known; 4] = [
    Known {
        name: "Chromium",
        schemas: BROWSER_KEY,
        application: Some("chromium"),
        programs: &[
            "/usr/lib/chromium/chromium",
            "/usr/lib64/chromium-browser/chromium-browser",
            "/usr/lib/chromium-browser/chromium-browser",
        ],
    },
    Known {
        name: "Google Chrome",
        schemas: BROWSER_KEY,
        application: Some("chrome"),
        programs: &["/opt/google/chrome/chrome"],
    },
    Known {
        name: "Brave",
        schemas: BROWSER_KEY,
        application: Some("brave"),
        programs: &["/opt/brave.com/brave/brave", "/opt/brave-bin/brave"],
    },
    // The keys sandboxed programs encrypt their own keyring files with.
    // The portal fetches them, so they are the portal's to read.
    Known {
        name: "The desktop portal",
        schemas: &["org.freedesktop.portal.Secret"],
        application: None,
        programs: &[
            "/usr/lib/xdg-desktop-portal",
            "/usr/libexec/xdg-desktop-portal",
        ],
    },
];

/// The program an item belongs to, going by its attributes, and where
/// that program is installed under `root`.
fn owner(attrs: &Attrs, root: &Path) -> Option<(&'static str, Vec<PathBuf>)> {
    let schema = attrs.get("xdg:schema")?;
    let known = KNOWN.iter().find(|known| {
        known.schemas.contains(&schema.as_str())
            && known.application.is_none_or(|application| {
                attrs.get("application").map(String::as_str) == Some(application)
            })
    })?;
    let installed: Vec<PathBuf> = known
        .programs
        .iter()
        .filter(|program| root.join(program.trim_start_matches('/')).is_file())
        .map(PathBuf::from)
        .collect();
    (!installed.is_empty()).then_some((known.name, installed))
}

/// An item that came over and the program it belongs to.
struct Owned {
    item: Id,
    label: String,
    name: &'static str,
    programs: Vec<PathBuf>,
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Takes out of `backup` every item the store already has another item
/// for with exactly the same attributes: that one was stored after the
/// keyring was left, and a program that looks its item up by attributes
/// must not find the old one next to it. Returns how many were taken out.
fn drop_superseded(session: &mut Session, backup: &mut Backup) -> Result<usize> {
    let existing: Vec<Id> = match session.call(Call::ListCollections)? {
        Reply::Collections(list) => list.iter().map(|collection| collection.id).collect(),
        other => return Err(unexpected(&other).into()),
    };
    let mut dropped = 0;
    for collection in &mut backup.collections {
        if !existing.contains(&collection.id) {
            continue;
        }
        let mut kept = Vec::with_capacity(collection.items.len());
        for item in collection.items.drain(..) {
            // Items without attributes are not looked up by them.
            let superseded = !item.attrs.is_empty() && {
                let found = match session.call(Call::Search(Search {
                    attrs: item.attrs.clone(),
                    collection: Some(CollectionRef::Id(collection.id)),
                }))? {
                    Reply::Items(found) => found,
                    other => return Err(unexpected(&other).into()),
                };
                found.iter().any(|other| {
                    other.id != item.id
                        && other
                            .meta
                            .as_ref()
                            .is_some_and(|meta| meta.attrs == item.attrs)
                })
            };
            if superseded {
                dropped += 1;
            } else {
                kept.push(item);
            }
        }
        collection.items = kept;
    }
    Ok(dropped)
}

fn add_grant(
    session: &mut Session,
    exe: &Path,
    object: ObjectMatch,
    ops: Ops,
) -> Result<GrantInfo> {
    let exe = exe.to_string_lossy().into_owned();
    match session.call_fresh(
        || {
            Call::AddGrant(AddGrant {
                exe: exe.clone(),
                object,
                ops,
            })
        },
        None,
    )? {
        Reply::Grant(grant) => Ok(grant),
        other => Err(unexpected(&other).into()),
    }
}

fn list(ops: Ops) -> String {
    let words: Vec<String> = ops.list().iter().map(ToString::to_string).collect();
    match &words[..] {
        [] => String::new(),
        [one] => one.clone(),
        [most @ .., last] => format!("{} and {last}", most.join(", ")),
    }
}

fn granted(grant: &GrantInfo) {
    output::done(&format!(
        "{} can now {} {} without asking.",
        subject_match(&grant.subject),
        list(grant.ops),
        object_match(&grant.object),
    ));
}

/// `grant add`.
pub fn grant(session: &mut Session, exe: &Path, object: ObjectMatch, ops: Ops) -> Result<()> {
    session.elevate()?;
    granted(&add_grant(session, exe, object, ops)?);
    Ok(())
}

fn yes(question: &str) -> bool {
    print!("{question} [y/N] ");
    let _ = io::stdout().flush();
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).is_ok() && matches!(answer.trim(), "y" | "Y" | "yes" | "Yes")
}

/// Settles which of the programs that own what came over may read it
/// without asking: all of them with `allow`, each one the user says yes
/// to on a terminal, and otherwise none, with the commands that do it.
fn settle(session: &mut Session, owned: &[Owned], allow: bool) -> Result<()> {
    // One question for each program, however many items are its own.
    let mut programs: Vec<(&'static str, &Path, Vec<&Owned>)> = Vec::new();
    for owned in owned {
        for program in &owned.programs {
            match programs.iter_mut().find(|(_, path, _)| *path == program) {
                Some((_, _, items)) => items.push(owned),
                None => programs.push((owned.name, program, vec![owned])),
            }
        }
    }
    if programs.is_empty() {
        return Ok(());
    }
    // What a program was let into before is not offered again: this is
    // what a second import of the same keyring finds.
    let standing = match session.request(|| Call::ListGrants)? {
        Reply::Grants(grants) => grants,
        other => return Err(unexpected(&other).into()),
    };
    let let_in = |program: &Path, item: Id| {
        // A permission names the file a path leads to.
        let program = std::fs::canonicalize(program).unwrap_or_else(|_| program.to_path_buf());
        standing.iter().any(|grant| {
            grant.lifetime == Lifetime::Persistent
                && grant.object == ObjectMatch::Item(item)
                && grant.ops == Ops::ALL
                && matches!(&grant.subject, SubjectMatch::Package { exe, .. } if Path::new(exe) == program)
        })
    };
    let asking = !allow && io::stdin().is_terminal() && io::stdout().is_terminal();
    for (name, program, mut items) in programs {
        items.retain(|owned| !let_in(program, owned.item));
        if items.is_empty() {
            continue;
        }
        let labels: Vec<String> = items
            .iter()
            .map(|owned| format!("{:?}", owned.label))
            .collect();
        let agreed = allow || {
            asking
                && yes(&format!(
                    "{name} ({}) needs {} to decrypt its own data.\n\
                     By default vaultd asks you each time, and the program may not wait \
                     for the answer.\n\
                     Let it read them without asking?",
                    program.display(),
                    labels.join(", "),
                ))
        };
        for owned in items {
            if agreed {
                granted(&add_grant(
                    session,
                    program,
                    ObjectMatch::Item(owned.item),
                    Ops::ALL,
                )?);
            } else if !asking {
                println!(
                    "vaultd will ask before {name} reads {:?}. To allow it without asking:\n    \
                     vaultctl grant add --exe {} --item {}",
                    owned.label,
                    program.display(),
                    owned.item
                );
            }
        }
    }
    Ok(())
}

fn report(done: &Imported, superseded: usize) {
    if done.collections_added + done.items_added == 0 {
        println!("Nothing to import: the store already has every item of that keyring.");
    } else {
        output::done(&format!(
            "Imported {} and {}.",
            count(done.items_added as usize, "item"),
            count(done.collections_added as usize, "collection"),
        ));
    }
    if done.items_kept > 0 {
        println!(
            "Skipped {} that the store already had from this keyring.",
            count(done.items_kept as usize, "item"),
        );
    }
    if superseded > 0 {
        println!(
            "Skipped {}: the store has a newer item with the same attributes.",
            count(superseded, "item"),
        );
    }
}

/// `import --from-secret-service`.
pub fn import(session: &mut Session, bus: Option<&str>, allow_known: bool) -> Result<()> {
    // The password first: nothing is asked of the other keyring for a
    // store that then turns out not to open.
    session.elevate()?;
    let default = match session.call(Call::ListCollections)? {
        Reply::Collections(list) => list
            .iter()
            .find(|collection| collection.aliases.iter().any(|alias| alias == "default"))
            .map(|collection| collection.id)
            .ok_or_else(|| Failure::new("the store has no default collection"))?,
        other => return Err(unexpected(&other).into()),
    };

    let source = import::read_bus(bus, &mut |progress| match progress {
        Progress::Unlocking(label) => eprintln!(
            "{label} is locked. The other keyring is asking for its password in its own window."
        ),
        Progress::UnlockingItems(label, items) => eprintln!(
            "{} in {label} are locked separately. The other keyring is asking in its own window.",
            count(items, "item"),
        ),
    })
    .map_err(Failure)?;
    println!(
        "Read {} in {} from {}.",
        count(source.items(), "item"),
        count(source.collections.len(), "collection"),
        source.provider.name(),
    );

    let mut left: Vec<Unread> = source.unread.clone();
    let (mut backup, misfits) = source.into_backup(default, now());
    left.extend(misfits);
    let superseded = drop_superseded(session, &mut backup)?;
    let owned: Vec<Owned> = backup
        .collections
        .iter()
        .flat_map(|collection| &collection.items)
        .filter_map(|item| {
            let (name, programs) = owner(&item.attrs, Path::new("/"))?;
            Some(Owned {
                item: item.id,
                label: item.label.clone(),
                name,
                programs,
            })
        })
        .collect();

    // To the core in one piece, through memory: it takes all of it or
    // none, and nothing of it is ever in a file.
    let mut file = memory_file()?;
    let mut contents = frame::encode(&backup).map_err(|err| Failure(err.to_string()))?;
    drop(backup);
    let written = file.write_all(&contents);
    // The secrets were in there in the clear.
    contents.iter_mut().for_each(|byte| *byte = 0);
    written?;
    file.seek(SeekFrom::Start(0))?;
    let done = match session.call_fresh(
        || {
            Call::Import(Import {
                passphrase: None,
                grants: false,
            })
        },
        Some(file.as_fd()),
    )? {
        Reply::Imported(done) => done,
        other => return Err(unexpected(&other).into()),
    };
    report(&done, superseded);
    settle(session, &owned, allow_known)?;

    if left.is_empty() {
        return Ok(());
    }
    eprintln!("Not imported:");
    for unread in &left {
        eprintln!("  {}: {}: {}", unread.collection, unread.what, unread.why);
    }
    Err(Failure(format!(
        "{} could not be imported. Everything else is in the store.",
        match left.len() {
            1 => "1 entry".to_owned(),
            n => format!("{n} entries"),
        }
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(pairs: &[(&str, &str)]) -> Attrs {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn a_browsers_key_is_known_by_its_attributes_where_the_browser_is_installed() {
        let root = std::env::temp_dir().join(format!("vaultctl-known-{}", Id::random()));
        let chromium = root.join("usr/lib/chromium");
        std::fs::create_dir_all(&chromium).unwrap();
        std::fs::write(chromium.join("chromium"), b"").unwrap();

        let key = |application: &str| {
            attrs(&[
                ("xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
                ("application", application),
            ])
        };
        assert_eq!(
            owner(&key("chromium"), &root),
            Some((
                "Chromium",
                vec![PathBuf::from("/usr/lib/chromium/chromium")]
            ))
        );
        // Not installed, not known, or not a browser's key at all.
        assert_eq!(owner(&key("chrome"), &root), None);
        assert_eq!(owner(&key("some electron app"), &root), None);
        assert_eq!(
            owner(
                &attrs(&[
                    ("xdg:schema", "org.gnome.keyring.Note"),
                    ("application", "chromium")
                ]),
                &root
            ),
            None
        );
        assert_eq!(owner(&attrs(&[("application", "chromium")]), &root), None);

        // A sandboxed program's key is the portal's to fetch, whichever
        // program it is for.
        let portal = attrs(&[
            ("xdg:schema", "org.freedesktop.portal.Secret"),
            ("app_id", "org.example.App"),
        ]);
        assert_eq!(owner(&portal, &root), None);
        std::fs::create_dir_all(root.join("usr/libexec")).unwrap();
        std::fs::write(root.join("usr/libexec/xdg-desktop-portal"), b"").unwrap();
        assert_eq!(
            owner(&portal, &root),
            Some((
                "The desktop portal",
                vec![PathBuf::from("/usr/libexec/xdg-desktop-portal")]
            ))
        );
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn operations_read_as_a_sentence() {
        assert_eq!(list(Ops::ALL), "read, write and delete");
        assert_eq!(list(Ops::READ), "read");
    }
}
