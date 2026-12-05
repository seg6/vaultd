//! Marked secrets go through a core, and afterwards none of them may be
//! anywhere but in the answers that were meant to carry them.
//!
//! The core here is the real program, started the way a unit starts it,
//! with a journal of the test's own to write to. Looked through at the
//! end: what it sent to the journal, what it printed, the audit log, every
//! file it keeps, and whether it could have left a core dump.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use vaultd_proto::*;

const PASSWORD: &str = "canary-9d3e71-password";
const NEW_PASSWORD: &str = "canary-9d3e71-new-password";
const WRONG_PASSWORD: &str = "canary-9d3e71-almost-the-password";
const PASSPHRASE: &str = "canary-9d3e71-passphrase";
const WRONG_PASSPHRASE: &str = "canary-9d3e71-almost-the-passphrase";
const SECRET: &str = "canary-9d3e71-secret";
const NEW_SECRET: &str = "canary-9d3e71-newer-secret";
const REFUSED_SECRET: &str = "canary-9d3e71-secret-of-a-refused-request";
const GARBLED: &str = "canary-9d3e71-inside-a-broken-request";
/// Not secrets, but the log and the journal are promised to be free of
/// them, and so is the disk for a collection that hides them.
const LABEL: &str = "canary-9d3e71-label";
const ATTRIBUTE: &str = "canary-9d3e71-attribute";

fn has(haystack: &[u8], needle: &str) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

fn files_under(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_under(&path, out);
        } else if path.is_file() {
            let bytes = std::fs::read(&path).unwrap();
            out.push((path, bytes));
        }
    }
}

fn call(client: &mut Client, call: Call) -> Reply {
    client.call(call).unwrap()
}

fn code(result: Result<Reply, ClientError>) -> ErrorCode {
    match result {
        Err(ClientError::Server(body)) => {
            assert!(!body.msg.contains("canary"), "{}", body.msg);
            body.code
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn attrs() -> Attrs {
    BTreeMap::from([("account".to_owned(), ATTRIBUTE.to_owned())])
}

#[test]
fn a_canary_secret_is_nowhere_but_in_the_answers_meant_to_carry_it() {
    let dir = std::env::temp_dir().join(format!("vaultd-canary-{}", Id::random()));
    let elsewhere = dir.join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let socket = dir.join("s");
    let journal = UnixDatagram::bind(dir.join("journal")).unwrap();
    // Read as it comes, the way journald reads. A socket nobody reads holds
    // only so many records, ten in a network namespace of a container, and
    // the core does not wait for room.
    journal
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let journal_done = Arc::new(AtomicBool::new(false));
    let journal_reader = {
        let done = journal_done.clone();
        thread::spawn(move || {
            let mut sent = Vec::new();
            let mut datagram = vec![0u8; 64 * 1024];
            loop {
                match journal.recv(&mut datagram) {
                    Ok(len) => {
                        sent.extend_from_slice(&datagram[..len]);
                        sent.push(b'\n');
                    }
                    Err(_) if done.load(Ordering::Relaxed) => return sent,
                    Err(_) => {}
                }
            }
        })
    };

    let mut core = Command::new(env!("CARGO_BIN_EXE_vaultd"))
        .arg("--socket")
        .arg(&socket)
        .arg("--data-dir")
        .arg(dir.join("data"))
        .arg("--journal-socket")
        .arg(dir.join("journal"))
        .arg("--no-prompter")
        .current_dir(&dir)
        .stdin(Stdio::null())
        .stdout(File::create(dir.join("stdout")).unwrap())
        .stderr(File::create(dir.join("stderr")).unwrap())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut client = loop {
        match Client::connect(&socket, "canary") {
            Ok((client, _)) => break client,
            Err(err) => {
                assert!(Instant::now() < deadline, "the core never answered: {err}");
                thread::sleep(Duration::from_millis(20));
            }
        }
    };

    // --- everything a secret goes through ----------------------------------

    let Reply::Init(init) = call(
        &mut client,
        Call::Init(Init {
            password: Secret::from(PASSWORD),
        }),
    ) else {
        panic!("not created");
    };
    let recovery_code = init.recovery_code;

    let create = |secret: &str, collection: &str, replace: bool| {
        Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias(collection.into()),
            label: LABEL.into(),
            attrs: attrs(),
            secret: Secret::from(secret),
            content_type: "text/plain".into(),
            replace,
        })
    };
    let Reply::Item(item) = call(&mut client, create(SECRET, "default", false)) else {
        panic!("not stored");
    };
    let id = item.id;
    let read = |client: &mut Client| match client.call(Call::GetSecret(ById { id })) {
        Ok(Reply::Secret(reply)) => String::from_utf8(reply.secret.expose().to_vec()).unwrap(),
        other => panic!("no secret: {other:?}"),
    };
    assert_eq!(read(&mut client), SECRET);
    call(
        &mut client,
        Call::UpdateItem(UpdateItem {
            id,
            label: Some(LABEL.into()),
            attrs: Some(attrs()),
            secret: Some(Secret::from(NEW_SECRET)),
            content_type: None,
        }),
    );
    assert_eq!(read(&mut client), NEW_SECRET);
    let Reply::Items(found) = call(
        &mut client,
        Call::Search(Search {
            attrs: attrs(),
            collection: None,
        }),
    ) else {
        panic!("no search");
    };
    assert_eq!(found.len(), 1);
    call(&mut client, Call::GetItem(ById { id }));

    // Requests that are refused with a secret in them.
    assert_eq!(
        code(client.call(create(REFUSED_SECRET, "no-such-collection", false))),
        ErrorCode::NotFound
    );
    let mut stranger = Client::connect(&socket, "canary").unwrap().0;
    assert_eq!(
        code(stranger.call(Call::Authenticate(Authenticate {
            password: Secret::from(WRONG_PASSWORD),
        }))),
        ErrorCode::Denied
    );
    assert_eq!(
        code(stranger.call(Call::Init(Init {
            password: Secret::from(WRONG_PASSWORD),
        }))),
        ErrorCode::Exists
    );
    // A request that is not one: a frame of the right length with a secret
    // where a request should be, and then one that claims to be too long.
    for claimed in [GARBLED.len() as u32, u32::MAX] {
        let mut raw = UnixStream::connect(&socket).unwrap();
        raw.write_all(&claimed.to_le_bytes()).unwrap();
        raw.write_all(GARBLED.as_bytes()).unwrap();
        let _ = raw.shutdown(std::net::Shutdown::Write);
        let _ = raw.read_to_end(&mut Vec::new());
    }

    // A backup, a failed attempt to read it back, and a successful one.
    let backup = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(elsewhere.join("backup"))
        .unwrap();
    let Reply::Exported(exported) = client
        .call_with_fd(
            Call::Export(Export {
                passphrase: Some(Secret::from(PASSPHRASE)),
            }),
            Some(backup.as_fd()),
        )
        .unwrap()
    else {
        panic!("no backup");
    };
    assert_eq!(exported.items, 1);
    let restore = |client: &mut Client, passphrase: &str| {
        let file = File::open(elsewhere.join("backup")).unwrap();
        client.call_with_fd(
            Call::Import(Import {
                passphrase: Some(Secret::from(passphrase)),
                grants: true,
            }),
            Some(file.as_fd()),
        )
    };
    code(restore(&mut client, WRONG_PASSPHRASE));
    restore(&mut client, PASSPHRASE).unwrap();

    // A new password, a lock, and every way back in, wrong ones first.
    call(
        &mut client,
        Call::SetPassword(SetPassword {
            password: Secret::from(NEW_PASSWORD),
        }),
    );
    call(&mut client, Call::Lock);
    let unlock = |client: &mut Client, credential: Credential| {
        client.call(Call::Unlock(Unlock { credential }))
    };
    let password = |password: &str| Credential::Password(Secret::from(password));
    assert_eq!(
        code(unlock(&mut client, password(PASSWORD))),
        ErrorCode::Denied
    );
    assert_eq!(
        code(unlock(
            &mut client,
            Credential::Recovery(Secret::from(WRONG_PASSWORD))
        )),
        ErrorCode::Denied
    );
    unlock(
        &mut client,
        Credential::Recovery(Secret::from(recovery_code.as_str())),
    )
    .unwrap();
    call(&mut client, Call::Lock);
    unlock(&mut client, password(NEW_PASSWORD)).unwrap();
    assert_eq!(read(&mut client), NEW_SECRET);

    // --- where none of it may be -------------------------------------------

    let canaries = [
        PASSWORD,
        NEW_PASSWORD,
        WRONG_PASSWORD,
        PASSPHRASE,
        WRONG_PASSPHRASE,
        SECRET,
        NEW_SECRET,
        REFUSED_SECRET,
        GARBLED,
        LABEL,
        ATTRIBUTE,
        recovery_code.as_str(),
    ];
    let clean = |what: &str, bytes: &[u8]| {
        for canary in canaries {
            assert!(
                !has(bytes, canary),
                "{canary} is in {what}:\n{}",
                String::from_utf8_lossy(bytes)
            );
        }
    };

    // The audit log, as the core hands it out.
    let Reply::Audit(log) = call(&mut client, Call::AuditTail(AuditTail { count: 1000 })) else {
        panic!("no log");
    };
    assert!(log.len() >= 15, "{} records", log.len());
    // The reply puts the current labels next to the records, for the
    // caller who may see them. The records themselves hold ids alone.
    assert!(
        log.iter()
            .any(|entry| entry.labels.values().any(|label| label == LABEL))
    );
    let records: Vec<_> = log.iter().map(|entry| &entry.record).collect();
    clean("the audit log", format!("{records:?}").as_bytes());

    // A core dump: the kernel must not be willing to write one. A process
    // that may not be dumped has its files in /proc given to root, and
    // this one also has the size of a dump limited to nothing.
    let pid = core.id();
    assert_eq!(
        std::fs::metadata(format!("/proc/{pid}/environ"))
            .unwrap()
            .uid(),
        0,
        "the core can be dumped"
    );
    let limits = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let core_size = limits
        .lines()
        .find(|line| line.starts_with("Max core file size"))
        .unwrap();
    assert_eq!(
        core_size.split_whitespace().collect::<Vec<_>>()[4..6],
        ["0", "0"],
        "{core_size}"
    );
    // And when it dies the way a crash would have it die, nothing is left.
    drop((client, stranger));
    // SAFETY: a signal for a child of this process that has not been
    // waited for, so the number is still its own.
    unsafe { libc::kill(pid as libc::pid_t, libc::SIGABRT) };
    let status = core.wait().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGABRT));
    assert!(!status.core_dumped());

    // The journal.
    journal_done.store(true, Ordering::Relaxed);
    let sent = journal_reader.join().unwrap();
    let text = String::from_utf8_lossy(&sent).into_owned();
    assert!(text.matches("VAULTD_EVENT=").count() >= 15, "{text}");
    assert!(text.contains(&format!("VAULTD_ITEM={id}")), "{text}");
    assert!(text.contains("VAULTD_EVENT=GetSecret"), "{text}");
    clean("the journal", &sent);

    // What it printed.
    let printed = std::fs::read(dir.join("stderr")).unwrap();
    assert!(has(&printed, "vaultd"), "the core printed nothing at all");
    clean("what the core printed", &printed);
    clean(
        "what the core printed",
        &std::fs::read(dir.join("stdout")).unwrap(),
    );

    // Every file it keeps, and the backup it wrote.
    let mut kept = Vec::new();
    files_under(&dir.join("data"), &mut kept);
    assert!(
        kept.iter().any(|(path, _)| path.ends_with("store.db")),
        "{:?}",
        kept.iter().map(|(path, _)| path).collect::<Vec<_>>()
    );
    for (path, bytes) in &kept {
        clean(&path.display().to_string(), bytes);
    }
    clean(
        "the backup",
        &std::fs::read(elsewhere.join("backup")).unwrap(),
    );
    // Nothing else appeared next to them: no dump, no temporary file.
    let mut around: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    around.sort();
    // (The second socket is where the core answers as an SSH agent.)
    assert_eq!(
        around,
        [
            "data",
            "elsewhere",
            "journal",
            "s",
            "s.ssh-agent.sock",
            "stderr",
            "stdout"
        ]
    );

    let _ = std::fs::remove_dir_all(&dir);
}
