//! Runs the vaultctl binary against a core served from the test process.
//!
//! vaultctl is on the core's list of generic tools, so each run is an
//! unidentified process: it never inherits a grant and reads only with the
//! password.

#[path = "../../vault-session/tests/keyring/mod.rs"]
mod keyring;

use std::io::Write;
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::{agent, server};
use vaultd_proto::{
    ById, Call, Client, ClientError, ConsentState, ConsentWhat, ErrorCode, Id, Lifetime, Ops,
    Reply, RequestAccess, StartConsent, frame,
};

struct Daemon {
    dir: PathBuf,
    socket: PathBuf,
}

struct Ran {
    ok: bool,
    stdout: String,
    stderr: String,
}

impl Daemon {
    fn start(name: &str) -> Daemon {
        let dir = std::env::temp_dir().join(format!("vaultctl-it-{name}-{}", Id::random()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s");
        let core = Core::open(
            &dir.join("data"),
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: None,
                relayers: vec![std::env::current_exe().unwrap()],
                audit_keep: None,
                consent: Settings::default(),
            },
        )
        .unwrap();
        let core = Arc::new(core);
        let listener = server::listen(&socket).unwrap();
        let agent = agent::listen(vaultd_proto::agent_socket_beside(&socket)).unwrap();
        std::thread::spawn({
            let core = Arc::clone(&core);
            move || server::serve(listener, core)
        });
        std::thread::spawn(move || agent::serve(agent, core));
        Daemon { dir, socket }
    }

    /// Runs vaultctl with `stdin` on its standard input.
    fn run(&self, args: &[&str], stdin: &str) -> Ran {
        let (ok, stdout, stderr) = self.run_bytes(args, stdin.as_bytes());
        Ran {
            ok,
            stdout: String::from_utf8(stdout).unwrap(),
            stderr,
        }
    }

    /// The same for input and output that need not be text.
    fn run_bytes(&self, args: &[&str], stdin: &[u8]) -> (bool, Vec<u8>, String) {
        let mut child = Command::new(env!("CARGO_BIN_EXE_vaultctl"))
            .arg("--socket")
            .arg(&self.socket)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(stdin).unwrap();
        let Output {
            status,
            stdout,
            stderr,
        } = child.wait_with_output().unwrap();
        (status.success(), stdout, String::from_utf8(stderr).unwrap())
    }

    /// Runs a command that must succeed, with the password lines on
    /// descriptor 0, and returns what it printed.
    fn with_password(&self, args: &[&str], lines: &str) -> String {
        let mut all = vec!["--password-fd", "0"];
        all.extend_from_slice(args);
        let ran = self.run(&all, lines);
        assert!(ran.ok, "{args:?} failed: {}", ran.stderr);
        ran.stdout
    }

    /// A store with password "pw"; returns its recovery code.
    fn init(&self) -> String {
        self.init_as("pw")
    }

    fn init_as(&self, password: &str) -> String {
        let out = self.with_password(&["init"], &format!("{password}\n"));
        let code = out
            .lines()
            .find_map(|line| line.strip_prefix("recovery code: "))
            .expect("a recovery code");
        code.to_owned()
    }

    fn add(&self, label: &str, attrs: &[&str], secret: &str) -> String {
        let mut args = vec!["item", "add", "--label", label];
        for attr in attrs {
            args.extend_from_slice(&["-a", attr]);
        }
        let ran = self.run(&args, secret);
        assert!(ran.ok, "{}", ran.stderr);
        ran.stdout.trim().to_owned()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn items_are_created_searched_and_read_and_each_read_is_logged() {
    let daemon = Daemon::start("flow");
    assert!(daemon.run(&["status"], "").stdout.contains("uninitialised"));
    daemon.init();

    let id = daemon.add("Mail", &["service=mail", "user=ada"], "hunter2\n");
    assert_eq!(id.len(), 32);

    // Without the password there is no secret, and no label either.
    let refused = daemon.run(&["--password-fd", "0", "item", "get", &id], "");
    assert!(!refused.ok);
    assert!(refused.stdout.is_empty());
    let wrong = daemon.run(&["--password-fd", "0", "item", "get", &id], "nope\n");
    assert!(!wrong.ok);
    assert!(wrong.stderr.contains("wrong password"), "{}", wrong.stderr);

    // Exactly the secret: no newline is added when the output is not a terminal.
    assert_eq!(
        daemon.with_password(&["item", "get", &id], "pw\n"),
        "hunter2"
    );
    assert_eq!(
        daemon.with_password(&["item", "get", "-a", "user=ada"], "pw\n"),
        "hunter2"
    );
    assert_eq!(
        daemon.with_password(&["item", "get", &id[..6]], "pw\n"),
        "hunter2"
    );

    let found = daemon.with_password(&["item", "search", "-a", "service=mail"], "pw\n");
    assert!(
        found.contains("Mail") && found.contains("user=ada"),
        "{found}"
    );
    assert!(found.contains(&id[..12]));
    let shown = daemon.with_password(&["item", "show", &id], "pw\n");
    assert!(
        shown.contains("service=mail") && shown.contains("text/plain"),
        "{shown}"
    );
    assert!(shown.starts_with("label:      Mail\nitem:  "), "{shown}");
    assert!(shown.contains("collection: Default ("), "{shown}");
    let gone = daemon.run(
        &[
            "--password-fd",
            "0",
            "item",
            "show",
            "00000000000000000000000000000000",
        ],
        "pw\n",
    );
    assert!(
        gone.stderr.contains("no item 000000000000"),
        "{}",
        gone.stderr
    );

    let me = daemon.run(&["whoami"], "").stdout;
    assert!(me.starts_with("program:    vaultctl\npath:  "), "{me}");
    assert!(me.contains("interpreter"), "{me}");

    let log = daemon.run(&["audit", "tail"], "").stdout;
    assert!(log.starts_with("SEQ  TIME "), "{log}");
    let rows: Vec<Vec<&str>> = log
        .lines()
        .skip(1)
        .map(|line| line.split_whitespace().collect())
        .collect();
    // SEQ, the date and the time, EVENT, OUTCOME, PROGRAM.
    let releases: Vec<&Vec<&str>> = rows
        .iter()
        .filter(|row| row[3] == "read" && row[4] == "ok")
        .collect();
    assert_eq!(releases.len(), 3, "{log}");
    assert!(releases.iter().all(|row| row[5] == "vaultctl"), "{log}");
    assert!(log.contains(&id[..12]), "{log}");
    assert_eq!(
        rows.iter()
            .filter(|row| row[3] == "read" && row[4] == "refused")
            .count(),
        5,
        "one refusal before each password, and one for the run without any: {log}"
    );
    assert!(log.contains("password required"), "{log}");
    assert!(
        !log.contains("notify") && !log.contains("interpreter"),
        "{log}"
    );
    let full = daemon.run(&["audit", "tail", "-v"], "").stdout;
    assert!(full.contains("/vaultctl (pid "), "{full}");
    assert!(
        daemon
            .run(&["audit", "verify"], "")
            .stdout
            .ends_with("records, chain intact\n")
    );

    let renamed = daemon.with_password(&["item", "rename", &id[..12], "Post"], "pw\n");
    assert!(renamed.is_empty(), "{renamed}");
    let list = daemon.with_password(&["item", "list"], "pw\n");
    assert!(list.contains("Post") && !list.contains("Mail"), "{list}");
    let shown = daemon.with_password(&["item", "show", &id], "pw\n");
    assert!(
        shown.contains("service=mail"),
        "the attributes stay: {shown}"
    );

    daemon.with_password(&["item", "rm", &id], "pw\n");
    assert!(
        !daemon
            .with_password(&["item", "list"], "pw\n")
            .contains("Post")
    );
}

#[test]
fn a_locked_store_is_unlocked_on_demand_and_recovered_with_the_code() {
    let daemon = Daemon::start("lock");
    let code = daemon.init();
    let id = daemon.add("Mail", &["service=mail"], "hunter2");

    assert!(daemon.run(&["lock"], "").ok);
    assert!(daemon.run(&["status"], "").stdout.contains("locked"));
    // Storing needs no password, except that a locked store has to be opened.
    let blocked = daemon.run(&["--password-fd", "0", "item", "add", "--label", "X"], "");
    assert!(!blocked.ok);
    assert_eq!(
        daemon.with_password(&["item", "get", &id], "pw\n"),
        "hunter2"
    );
    assert!(daemon.run(&["status"], "").stdout.contains("unlocked"));

    // What the login module runs: it opens a locked store and otherwise
    // does nothing, without reading the password it was given.
    let unlock = ["--password-fd", "0", "unlock", "--if-locked"];
    assert!(daemon.run(&unlock, "").ok);
    assert!(daemon.run(&["lock"], "").ok);
    assert!(!daemon.run(&unlock, "not-it\n").ok);
    assert!(daemon.run(&["status"], "").stdout.contains("locked"));
    assert!(daemon.run(&unlock, "pw\n").ok);
    assert!(daemon.run(&["status"], "").stdout.contains("unlocked"));

    // The password is lost: the recovery code sets a new one.
    assert!(daemon.run(&["lock"], "").ok);
    daemon.with_password(&["passwd", "--recovery"], &format!("{code}\nnew\n"));
    assert!(daemon.run(&["lock"], "").ok);
    let old = daemon.run(&["--password-fd", "0", "unlock"], "pw\n");
    assert!(!old.ok);
    daemon.with_password(&["unlock"], "new\n");
    daemon.with_password(&["passwd"], "new\nnewer\n");
    // A code that may have been seen is replaced, and is then no use.
    let rotated = daemon.with_password(&["recovery", "rotate"], "newer\n");
    let newer = rotated
        .lines()
        .find_map(|line| line.strip_prefix("recovery code: "))
        .expect("the new code is printed")
        .to_owned();
    assert_ne!(newer, code);
    assert!(daemon.run(&["lock"], "").ok);
    let stale = daemon.run(
        &["--password-fd", "0", "unlock", "--recovery"],
        &format!("{code}\n"),
    );
    assert!(!stale.ok);
    daemon.with_password(&["unlock", "--recovery"], &format!("{newer}\n"));
    assert_eq!(
        daemon.with_password(&["item", "get", &id], "newer\n"),
        "hunter2"
    );
}

#[test]
fn policy_round_trips_as_toml_and_bad_files_change_nothing() {
    let daemon = Daemon::start("policy");
    daemon.init();
    let id = daemon.add("Mail", &["service=mail"], "hunter2");

    let shown = daemon.with_password(&["policy", "show"], "pw\n");
    assert!(
        shown.contains("[[rule]]") && shown.contains("interpreter"),
        "{shown}"
    );

    let file = daemon.dir.join("policy.toml");
    let path = file.to_str().unwrap();
    for bad in [
        "",
        "rules = []\n",
        "[[rule]]\naction = \"permit\"\n",
        "[[rule]]\naction = \"ask\"\nlevel = \"touch\"\n",
    ] {
        std::fs::write(&file, bad).unwrap();
        let ran = daemon.run(&["--password-fd", "0", "policy", "set", path], "pw\n");
        assert!(!ran.ok, "accepted {bad:?}");
    }
    assert_eq!(daemon.with_password(&["policy", "show"], "pw\n"), shown);

    // What the parser says about the user's file keeps its lines.
    std::fs::write(&file, "[[rule]]\naction = \"maybe\"\n").unwrap();
    let ran = daemon.run(&["--password-fd", "0", "policy", "set", path], "pw\n");
    assert!(!ran.ok);
    assert!(
        ran.stderr.contains("is not valid, nothing was changed")
            && ran.stderr.contains("\n2 | action = \"maybe\"\n")
            && !ran.stderr.contains('?'),
        "{}",
        ran.stderr
    );
    assert_eq!(ran.stderr.matches("vaultctl:").count(), 1, "{}", ran.stderr);

    // The shown policy is valid input; add a rule that refuses this tool.
    let deny = "\n[[rule]]\nsubject.exe = \"*/vaultctl\"\nop = [\"read\"]\naction = \"deny\"\n";
    std::fs::write(&file, format!("{shown}{deny}")).unwrap();
    assert_eq!(daemon.with_password(&["policy", "set", path], "pw\n"), "");
    let refused = daemon.run(&["--password-fd", "0", "item", "get", &id], "pw\n");
    assert!(!refused.ok);
    assert!(refused.stderr.contains("denies"), "{}", refused.stderr);
    assert!(refused.stdout.is_empty());
}

#[test]
fn collections_and_grants_are_administered_with_the_password() {
    let daemon = Daemon::start("admin");
    daemon.init();

    let created = daemon.run(
        &["collection", "create", "Work", "--alias", "work", "--open"],
        "",
    );
    assert!(created.ok, "{}", created.stderr);
    let work = created.stdout.trim().to_owned();
    let ran = daemon.run(
        &[
            "item", "add", "--label", "VPN", "-c", "work", "-a", "host=vpn",
        ],
        "s3cret",
    );
    assert!(ran.ok, "{}", ran.stderr);

    // An open collection shows its labels to anyone, but not its secrets.
    let listed = daemon.run(&["item", "list", "-c", "work"], "").stdout;
    assert!(listed.contains("VPN") && listed.contains("ask"), "{listed}");
    assert!(listed.starts_with("LABEL  ITEM "), "{listed}");
    let listing = daemon.run(&["collection", "list"], "").stdout;
    assert!(
        listing.contains("Work") && listing.contains("open"),
        "{listing}"
    );
    assert!(listing.starts_with("LABEL    COLLECTION "), "{listing}");
    // So does the audit log, and it names the collection too.
    let log = daemon.run(&["audit", "tail"], "").stdout;
    let made = log
        .lines()
        .find(|line| line.contains(" create ") && line.contains("VPN ("))
        .unwrap_or_else(|| panic!("{log}"));
    assert!(
        made.contains(" ok ") && made.contains(" vaultctl "),
        "{log}"
    );
    assert!(
        log.lines()
            .any(|line| line.contains(" create ")
                && line.contains(&format!("Work ({})", &work[..12]))),
        "{log}"
    );

    assert!(!daemon.run(&["--password-fd", "0", "grant", "list"], "").ok);
    let grants = daemon.with_password(&["grant", "list"], "pw\n");
    assert_eq!(
        grants.lines().count(),
        1,
        "each run was its own process: {grants}"
    );

    assert!(
        !daemon
            .run(&["--password-fd", "0", "collection", "delete", "work"], "")
            .ok
    );
    daemon.with_password(&["collection", "delete", &work[..8]], "pw\n");
    assert!(
        !daemon
            .run(&["collection", "list"], "")
            .stdout
            .contains("Work")
    );
}

#[test]
fn a_waiting_request_is_listed_allowed_and_turned_down_from_a_terminal() {
    let daemon = Daemon::start("consent");
    daemon.init();
    let item: Id = daemon
        .add("Mail", &["host=mail"], "s3cret")
        .parse()
        .unwrap();
    assert!(
        daemon
            .run(&["consent", "list"], "")
            .stdout
            .contains("no pending requests")
    );
    assert!(!daemon.run(&["consent", "deny"], "").ok);

    // This test is the program that asks: it never held the item.
    let (mut program, _) = Client::connect(&daemon.socket, "test").unwrap();
    let ask = |program: &mut Client| match program.call(Call::StartConsent(StartConsent {
        what: ConsentWhat::Access(RequestAccess {
            items: vec![item],
            ops: Ops::READ,
            lifetime: Lifetime::Persistent,
        }),
        display: Default::default(),
    })) {
        Ok(Reply::Consent(ticket)) => ticket,
        other => panic!("no ticket: {other:?}"),
    };
    let outcome = |program: &mut Client, id: &Id| {
        let wait = Some(std::time::Duration::from_secs(10));
        program.wait_consent(id, wait).unwrap().expect("no outcome")
    };

    let ticket = ask(&mut program);
    let listed = daemon.run(&["consent", "list"], "").stdout;
    let id = ticket.id.to_string();
    let asked = format!("read {}", &item.to_string()[..12]);
    assert!(
        listed.contains(&id[..12]) && (listed.contains(&asked) || listed.contains("read 1 item")),
        "{listed}"
    );

    let wrong = daemon.run(&["--password-fd", "0", "consent", "allow"], "nope\n");
    assert!(
        !wrong.ok && wrong.stderr.contains("wrong password"),
        "{}",
        wrong.stderr
    );
    let unoffered = daemon.run(&["consent", "allow", "--for", "forever"], "");
    assert!(!unoffered.ok);

    let allowed = daemon.with_password(&["consent", "allow", &id[..8], "--for", "session"], "pw\n");
    assert!(
        allowed.contains("wants to:")
            && (allowed.contains(&asked) || allowed.contains("read 1 item")),
        "{allowed}"
    );
    assert!(
        allowed.contains("program:") && allowed.contains("path:"),
        "{allowed}"
    );
    assert!(!allowed.contains("Allowed"), "{allowed}");
    let done = outcome(&mut program, &ticket.id);
    assert_eq!(done.state, ConsentState::Granted);
    assert_eq!(done.lifetime, Some(Lifetime::Session));
    assert!(matches!(
        program.call(Call::GetSecret(ById { id: item })),
        Ok(Reply::Secret(_))
    ));

    // Locked again, the same program asks again and is turned down.
    assert!(daemon.run(&["lock"], "").ok);
    daemon.with_password(&["unlock"], "pw\n");
    let ticket = ask(&mut program);
    let denied = daemon.run(&["consent", "deny"], "");
    assert!(denied.ok && denied.stdout.is_empty(), "{}", denied.stderr);
    assert_eq!(
        outcome(&mut program, &ticket.id).state,
        ConsentState::Dismissed
    );
    assert!(matches!(
        program.call(Call::GetSecret(ById { id: item })),
        Err(ClientError::Server(body)) if body.code == ErrorCode::NeedsConsent
    ));
    let log = daemon.with_password(&["audit", "tail"], "pw\n");
    assert!(log.contains("vaultctl consent"), "{log}");
}

#[test]
fn a_store_is_checked_backed_up_and_restored() {
    use std::os::unix::fs::PermissionsExt;

    let source = Daemon::start("backup");
    source.init();
    let mail = source.add("Mail", &["service=mail", "user=ada"], "hunter2\n");
    let (ok, key, stderr) = source.run_bytes(
        &["item", "add", "--label", "Key", "-a", "kind=key"],
        &[0, 159, 146, 150, 255],
    );
    assert!(ok, "{stderr}");
    let key = String::from_utf8(key).unwrap().trim().to_owned();

    let checked = source.with_password(&["check"], "pw\n");
    assert!(
        checked.starts_with("format 2, 1 collection, 2 items, 0 grants, "),
        "{checked}"
    );
    assert_eq!(checked.lines().count(), 1, "{checked}");
    // A store that was locked for the check is locked after it.
    assert!(source.run(&["lock"], "").ok);
    source.with_password(&["check"], "pw\n");
    let status = source.run(&["status"], "").stdout;
    assert!(
        status.contains("locked") && !status.contains("unlocked"),
        "{status}"
    );
    let wrong = source.run(&["--password-fd", "0", "check"], "nope\n");
    assert!(!wrong.ok);
    source.with_password(&["unlock"], "pw\n");

    // The backup: encrypted under the store password, readable by its
    // owner only, and nothing else left lying around.
    let dir = source.dir.join("out");
    std::fs::create_dir(&dir).unwrap();
    let backup = dir.join("backup.vaultd");
    let path = |file: &std::path::Path| file.to_str().unwrap().to_owned();
    let wrote = source.with_password(&["export", &path(&backup)], "pw\n");
    assert_eq!(wrote, "");
    let bytes = std::fs::read(&backup).unwrap();
    assert!(bytes.starts_with(b"VAULTD-BACKUP\n"));
    assert!(!bytes.windows(7).any(|window| window == b"hunter2"));
    let mode =
        |file: &std::path::Path| std::fs::metadata(file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&backup), 0o600);
    let own = dir.join("own.vaultd");
    source.with_password(&["export", "--passphrase", &path(&own)], "pw\nphrase\n");

    // Everything in the clear, as a file and on standard output.
    let plain = dir.join("everything.json");
    let wrote = source.with_password(&["export", "--plain", &path(&plain)], "pw\n");
    assert_eq!(wrote, "");
    assert_eq!(mode(&plain), 0o600);
    let text = std::fs::read_to_string(&plain).unwrap();
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["format"], "vaultd-export");
    assert_eq!(json["version"], 1);
    assert_eq!(json["policy"], serde_json::Value::Null);
    let collection = &json["collections"][0];
    assert_eq!(collection["label"], "Default");
    assert_eq!(collection["aliases"][0], "default");
    let items = collection["items"].as_array().unwrap();
    let item = |id: &str| items.iter().find(|item| item["id"] == id).unwrap();
    assert_eq!(item(&mail)["secret"], "hunter2");
    assert_eq!(item(&mail)["label"], "Mail");
    assert_eq!(item(&mail)["attributes"]["user"], "ada");
    assert_eq!(item(&key)["secret_base64"], "AJ+Slv8=");
    assert!(item(&key).get("secret").is_none());
    assert!(item(&mail).get("secret_base64").is_none());
    let printed = source.with_password(&["export", "--plain", "-"], "pw\n");
    let printed: serde_json::Value = serde_json::from_str(&printed).unwrap();
    assert_eq!(printed["collections"], json["collections"]);

    let refused = source.run(&["--password-fd", "0", "export", "-"], "pw\n");
    assert!(!refused.ok && refused.stdout.is_empty());
    assert!(refused.stderr.contains("--plain"), "{}", refused.stderr);
    let refused = source.run(&["--password-fd", "0", "export", &path(&plain)], "nope\n");
    assert!(!refused.ok);
    assert_eq!(std::fs::read_to_string(&plain).unwrap(), text);
    let left: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.ends_with(".part"))
        .collect();
    assert!(left.is_empty(), "{left:?}");

    // Into a new store with another password. The backup does not open
    // with that, so its own passphrase is asked for.
    let target = Daemon::start("restore");
    target.init_as("other");
    let done = target.with_password(&["import", &path(&backup)], "other\npw\n");
    assert!(
        done.starts_with("added:   1 collection, 2 items\n"),
        "{done}"
    );
    assert!(done.contains("removed: 1 empty collection\n"), "{done}");
    assert_eq!(
        target.with_password(&["item", "get", &mail], "other\n"),
        "hunter2"
    );
    let listed = target.with_password(&["item", "list"], "other\n");
    assert!(
        listed.contains("Mail") && listed.contains("Key"),
        "{listed}"
    );
    let again = target.with_password(&["import", "--passphrase", &path(&own)], "other\nphrase\n");
    // The descriptor has one line for each prompt, and says which is
    // missing.
    let short = target.run(
        &["--password-fd", "0", "import", "--passphrase", &path(&own)],
        "other\n",
    );
    assert!(!short.ok);
    assert!(
        short.stderr.contains(
            "has no backup passphrase on it. Each prompt reads the next line, so put it on line 2."
        ),
        "{}",
        short.stderr
    );
    assert_eq!(
        again,
        "added:   nothing\nskipped: 1 collection, 2 items already in the store\n"
    );

    let wrong = target.run(
        &["--password-fd", "0", "import", &path(&backup)],
        "other\nnot it\n",
    );
    assert!(!wrong.ok);
    assert!(
        wrong.stderr.contains("wrong passphrase"),
        "{}",
        wrong.stderr
    );
    let missing = target.run(&["--password-fd", "0", "import", "/nonexistent"], "other\n");
    assert!(
        missing
            .stderr
            .contains("cannot read /nonexistent: no such file\n"),
        "{}",
        missing.stderr
    );
    let other = target.run(&["--password-fd", "0", "import", &path(&plain)], "other\n");
    assert!(
        other
            .stderr
            .contains(&format!("{} is not a vaultd backup", path(&plain))),
        "{}",
        other.stderr
    );

    // What is wrong is said, and the exit status says so too.
    let db = rusqlite::Connection::open(target.dir.join("data/store.db")).unwrap();
    db.execute(
        "UPDATE items SET secret_ct = zeroblob(length(secret_ct))",
        [],
    )
    .unwrap();
    let checked = target.run(&["--password-fd", "0", "check"], "other\n");
    assert!(!checked.ok);
    assert!(
        checked.stdout.contains("\nproblem  ")
            && checked.stdout.contains("its secret cannot be decrypted"),
        "{}",
        checked.stdout
    );
    assert!(
        checked.stderr.ends_with("vaultctl: 2 problems\n"),
        "{}",
        checked.stderr
    );
}

/// The id the line for `label` starts with in a listing.
#[test]
fn ssh_keys_are_made_listed_handed_over_and_removed() {
    let daemon = Daemon::start("ssh");
    daemon.init();
    let agent = format!("{}.ssh-agent.sock", daemon.socket.display());
    assert_eq!(daemon.run(&["ssh", "socket"], "").stdout.trim(), agent);

    let made = daemon.with_password(&["ssh", "generate", "--label", "laptop"], "pw\n");
    let line: Vec<&str> = made.split_whitespace().collect();
    assert_eq!(line[0], "ssh-ed25519");
    assert!(line[1].starts_with("AAAAC3NzaC1lZDI1NTE5AAAAI"), "{made}");
    assert_eq!(line[2], "laptop");

    let listed = daemon.with_password(&["ssh", "list"], "pw\n");
    assert!(
        listed.contains("laptop") && listed.contains("SHA256:"),
        "{listed}"
    );
    let public = daemon.with_password(&["ssh", "list", "--public"], "pw\n");
    assert_eq!(public, made);

    // The key is an item like another, and its secret is not for reading.
    let id = first_word(&listed, "laptop");
    let read = daemon.run(&["--password-fd", "0", "item", "get", &id], "pw\n");
    assert!(!read.ok);
    assert!(read.stderr.contains("never releases it"), "{}", read.stderr);
    assert!(read.stdout.is_empty());

    // A key in a file goes in through `ssh-add`, where there is one.
    let have = |program: &str| {
        std::env::var_os("PATH")
            .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(program).is_file()))
    };
    let mut keys = 1;
    if have("ssh-add") && have("ssh-keygen") {
        let file = daemon.dir.join("from-a-file");
        let made = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-C", "from a file", "-N", "", "-f"])
            .arg(&file)
            .status()
            .unwrap();
        assert!(made.success());
        let added = daemon.run(&["ssh", "add", file.to_str().unwrap()], "");
        assert!(added.ok, "{}", added.stderr);
        let listed = daemon.with_password(&["ssh", "list"], "pw\n");
        assert!(listed.contains("from a file"), "{listed}");
        keys += 1;
    } else {
        eprintln!("ssh-add is not run: OpenSSH is not on this machine");
    }

    daemon.with_password(&["ssh", "rm", "laptop"], "pw\n");
    let listed = daemon.with_password(&["ssh", "list", "--public"], "pw\n");
    assert_eq!(listed.lines().count(), keys - 1, "{listed}");
    assert!(!listed.contains("laptop"));
    let again = daemon.run(&["--password-fd", "0", "ssh", "rm", "laptop"], "pw\n");
    assert!(!again.ok);
}

#[test]
fn a_command_is_started_with_secrets_in_its_environment() {
    let daemon = Daemon::start("run");
    daemon.init();
    let token = daemon.add("token", &["service=forge"], "s3cr3t-token");
    daemon.add("database", &["service=db", "user=app"], "hunter2\n");
    let script = r#"printf '%s|%s|' "$TOKEN" "$DB"; tr '\0' ' ' < /proc/$$/cmdline; exit 7"#;
    let run = |password: &str, extra: &[&str]| {
        let mut args = vec!["--password-fd", "0", "run", "-e"];
        let first = format!("TOKEN={token}");
        args.push(&first);
        args.extend_from_slice(extra);
        args.extend_from_slice(&["--", "sh", "-c", script]);
        let mut child = Command::new(env!("CARGO_BIN_EXE_vaultctl"))
            .arg("--socket")
            .arg(&daemon.socket)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(password.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };

    // The command's own status comes back, and what it was given is in
    // its environment and not among its arguments.
    let ran = run("pw\n", &["-e", "DB=service=db,user=app"]);
    let out = String::from_utf8(ran.stdout).unwrap();
    assert_eq!(
        ran.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let parts: Vec<&str> = out.splitn(3, '|').collect();
    assert_eq!(parts[..2], ["s3cr3t-token", "hunter2"]);
    let arguments = parts[2];
    assert!(arguments.starts_with("sh -c "), "{arguments}");
    assert!(!arguments.contains("s3cr3t") && !arguments.contains("hunter2"));

    // The password every time, and a wrong one starts nothing.
    let refused = run("wrong\n", &[]);
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    assert_ne!(refused.status.code(), Some(7));
    // Nor does an item that is not there, or one of several.
    let none = run("pw\n", &["-e", "DB=service=nowhere"]);
    assert!(!none.status.success() && none.stdout.is_empty());
    assert!(String::from_utf8_lossy(&none.stderr).contains("no item matches these attributes"));

    // The log says what each secret was read for.
    let log = daemon.with_password(&["audit", "tail"], "pw\n");
    let reads = log
        .lines()
        .filter(|line| line.contains(" read ") && line.contains(", run sh"))
        .count();
    assert_eq!(reads, 2, "{log}");
}

#[test]
fn a_command_gets_variables_from_a_file_and_a_secret_on_its_input() {
    let daemon = Daemon::start("run-file");
    daemon.init();
    let token = daemon.add("token", &["service=forge"], "s3cr3t-token");
    daemon.add("database", &["service=db", "user=app"], "hunter2");
    let file = daemon.dir.join("app.env");
    std::fs::write(
        &file,
        format!(
            "# kept with the project: no secrets in it\n\
             HOST=db.example\n\
             export DB=\"vault:service=db,user=app\"\n\
             TOKEN=vault:{token}\n\
             OVERRIDDEN=from the file\n"
        ),
    )
    .unwrap();
    let script = r#"printf '%s|%s|%s|%s|' "$HOST" "$DB" "$TOKEN" "$OVERRIDDEN"; cat"#;
    let mut child = Command::new(env!("CARGO_BIN_EXE_vaultctl"))
        .arg("--socket")
        .arg(&daemon.socket)
        .args(["--password-fd", "0", "run", "--env-file"])
        .arg(&file)
        .args(["-e", &format!("OVERRIDDEN={token}")])
        .args(["--stdin", "service=db,user=app", "--", "sh", "-c", script])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"pw\n").unwrap();
    let ran = child.wait_with_output().unwrap();
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    // The command line has the last word, and the input ends after the
    // secret: `cat` finished.
    assert_eq!(
        String::from_utf8(ran.stdout).unwrap(),
        "db.example|hunter2|s3cr3t-token|s3cr3t-token|hunter2"
    );

    // A file with a mistake starts nothing, and says where it is.
    std::fs::write(&file, "HOST=db.example\nnot a variable\n").unwrap();
    let bad = daemon.run(
        &["run", "--env-file", file.to_str().unwrap(), "--", "true"],
        "",
    );
    assert!(!bad.ok);
    assert!(bad.stderr.contains("line 2"), "{}", bad.stderr);
}

/// The short id on the line of a listing that has this label.
fn first_word(listing: &str, label: &str) -> String {
    let line = listing
        .lines()
        .find(|line| line.contains(label))
        .unwrap_or_else(|| panic!("{label:?} is not in:\n{listing}"));
    line.split_whitespace()
        .find(|word| word.len() == 12 && word.chars().all(|c| c.is_ascii_hexdigit()))
        .unwrap_or_else(|| panic!("no id in {line:?}"))
        .to_owned()
}

/// The id of the item with this label, in the default collection or the
/// one named.
fn listed_id(daemon: &Daemon, collection: Option<&str>, label: &str) -> String {
    let mut args = vec!["item", "list"];
    if let Some(collection) = collection {
        args.extend_from_slice(&["-c", collection]);
    }
    first_word(&daemon.with_password(&args, "pw\n"), label)
}

#[test]
fn another_keyring_is_brought_over_and_a_program_is_let_in() {
    use keyring::{Entry, Keyring, Shelf};

    let daemon = Daemon::start("keyring");
    daemon.init();
    // Stored since the old keyring was left: the newer of the two.
    daemon.add("Mail", &["service=mail", "user=ada"], "newer");

    let mut refused = Entry::new("Refused", &[("n", "1")], b"r");
    refused.refuses = Some("org.freedesktop.Secret.Error.IsLocked");
    let mut login = Shelf::new(
        "login",
        "Login",
        vec![
            Entry::new("Mail", &[("service", "mail"), ("user", "ada")], b"older"),
            Entry::new("Git", &[("server", "example.org")], b"token"),
            Entry::new(
                "Chromium Safe Storage",
                &[
                    ("xdg:schema", "chrome_libsecret_os_crypt_password_v2"),
                    ("application", "chromium"),
                ],
                b"cookie key",
            ),
            refused,
        ],
    );
    login.locked = true;
    let work = Shelf::new("work", "Work", vec![Entry::new("VPN", &[], b"\x00\xff")]);
    let keyring = Keyring::start("cli", Some("login"), vec![login, work]);
    let from = ["import", "--from-secret-service", "--bus", &keyring.address];

    // Nothing is read for a store that does not open.
    let ran = daemon.run(&[&["--password-fd", "0"], &from[..]].concat(), "wrong\n");
    assert!(!ran.ok);
    assert!(keyring.sessions().is_empty(), "{}", ran.stderr);

    let ran = daemon.run(&[&["--password-fd", "0"], &from[..]].concat(), "pw\n");
    let me = std::env::current_exe().unwrap();
    let me = me.file_name().unwrap().to_str().unwrap();
    assert!(
        ran.stdout.starts_with(&format!(
            "read:    2 collections, 4 items, from {me} (pid {})\n\
             added:   1 collection, 3 items\n\
             skipped: 1 item older than one in the store\n",
            std::process::id()
        )),
        "{}",
        ran.stdout
    );
    assert_eq!(
        ran.stderr,
        "Login is locked. The other keyring is asking for its password in its own window.\n\
         Not imported:\n  \
         Login: Refused: org.freedesktop.Secret.Error.IsLocked: this one is not given out\n\
         vaultctl: 1 entry could not be imported. Everything else is in the store.\n"
    );
    assert!(
        !ran.ok,
        "something was left behind, and the exit status says so"
    );

    // What came over reads back, in the collections it was in.
    let git = listed_id(&daemon, None, "Git");
    assert_eq!(
        daemon.with_password(&["item", "get", &git], "pw\n"),
        "token"
    );
    let collections = daemon.run(&["collection", "list"], "").stdout;
    assert!(!collections.contains("Login"), "{collections}");
    let work = first_word(&collections, "Work");
    let (ok, vpn, _) = {
        let id = listed_id(&daemon, Some(&work), "VPN");
        daemon.run_bytes(&["--password-fd", "0", "item", "get", &id], b"pw\n")
    };
    assert!(ok);
    assert_eq!(vpn, b"\x00\xff");
    let mail = daemon.with_password(&["item", "search", "-a", "service=mail"], "pw\n");
    assert_eq!(
        mail.lines().filter(|line| line.contains("Mail")).count(),
        1,
        "{mail}"
    );
    let check = daemon.with_password(&["check"], "pw\n");
    assert!(check.starts_with("format 2, "), "{check}");

    // A browser's key is spotted where the browser is installed, and the
    // command that lets the browser in is printed for a run that has
    // nobody to ask.
    let key = listed_id(&daemon, None, "Chromium Safe Storage");
    let chromium = "/usr/lib/chromium/chromium";
    let offer = format!(
        "chromium: asked before each read of Chromium Safe Storage ({key}). To grant:\n    \
         vaultctl grant add --exe {chromium} --item {key}\n"
    );
    let installed = std::path::Path::new(chromium).is_file();
    assert_eq!(ran.stdout.contains(&offer), installed, "{}", ran.stdout);

    // A second run adds nothing, and with the word given lets the browser
    // in.
    keyring.change(|shelves| shelves[0].items.pop().map(drop).unwrap());
    let ran = daemon.run(
        &[&["--password-fd", "0"], &from[..], &["--allow-known"]].concat(),
        "pw\n",
    );
    assert!(ran.ok, "{}", ran.stderr);
    assert!(
        ran.stdout.contains("\nadded:   nothing\n"),
        "{}",
        ran.stdout
    );
    assert!(
        ran.stdout.contains(
            "\nskipped: 3 items already in the store, 1 item older than one in the store\n"
        ),
        "{}",
        ran.stdout
    );
    let grants = daemon.with_password(&["grant", "list", "-v"], "pw\n");
    assert_eq!(grants.contains(chromium), installed, "{grants}");
    // Silent on success.
    assert!(!ran.stdout.contains("can now"), "{}", ran.stdout);

    // While that keyring has the name, the look over the install says so
    // and fails.
    let looked = daemon.run(&["doctor", "-v", "--bus", &keyring.address], "");
    assert!(!looked.ok, "{}", looked.stdout);
    assert!(
        looked.stdout.contains(&format!(
            "org.freedesktop.secrets is provided by {me} (pid {})",
            std::process::id()
        )),
        "{}",
        looked.stdout
    );
    assert!(
        looked.stdout.contains("running (pid") && looked.stdout.contains("store unlocked"),
        "{}",
        looked.stdout
    );
    // The core of this test is a thread of the test, which nothing closed.
    assert!(
        looked
            .stdout
            .contains("vaultd memory readable or debuggable by other processes of uid"),
        "{}",
        looked.stdout
    );

    // Once the browser is in, a later run has nothing left to offer.
    let ran = daemon.run(&[&["--password-fd", "0"], &from[..]].concat(), "pw\n");
    assert!(ran.ok, "{}", ran.stderr);
    assert!(
        !ran.stdout.contains("grant add") && !ran.stdout.contains("asked before"),
        "{}",
        ran.stdout
    );

    // The same by hand, for any program: here a copy of this test.
    let program = daemon.dir.join("app");
    std::fs::copy(std::env::current_exe().unwrap(), &program).unwrap();
    let program = program.to_str().unwrap();
    let out = daemon.with_password(
        &[
            "grant", "add", "--exe", program, "--item", &git, "--ops", "read",
        ],
        "pw\n",
    );
    assert_eq!(out, "");
    let out = daemon.with_password(
        &["grant", "add", "--exe", program, "--collection", "default"],
        "pw\n",
    );
    assert_eq!(out, "");
    let grants = daemon.with_password(&["grant", "list"], "pw\n");
    assert!(!grants.contains(program), "{grants}");
    assert!(grants.contains("collection Default ("), "{grants}");
    let grants = daemon.with_password(&["grant", "list", "-v"], "pw\n");
    assert_eq!(grants.matches(program).count(), 2, "{grants}");
    assert!(grants.contains(&format!("{program} sha256 ")), "{grants}");
    assert!(
        grants.contains("admin") && grants.contains("MATCHES"),
        "{grants}"
    );

    // Not for a shell, and not without the password.
    let ran = daemon.run(
        &[
            "--password-fd",
            "0",
            "grant",
            "add",
            "--exe",
            "/bin/sh",
            "--item",
            &git,
        ],
        "pw\n",
    );
    assert!(!ran.ok);
    assert!(ran.stderr.contains("asked each time"), "{}", ran.stderr);
    assert!(
        !daemon
            .run(
                &[
                    "--password-fd",
                    "0",
                    "grant",
                    "add",
                    "--exe",
                    program,
                    "--item",
                    &git
                ],
                ""
            )
            .ok
    );

    // A file and a keyring are two different things to import.
    let ran = daemon.run(&["import"], "");
    assert!(!ran.ok);
    let ran = daemon.run(&["import", "backup.vaultd", "--from-secret-service"], "");
    assert!(!ran.ok);
}

/// A core that the service manager starts on demand answers on a socket
/// the service manager made, and the socket goes on naming its maker as
/// the other end. The look over the install has to try the process that
/// answers: here the socket is made by a process that then only sleeps,
/// and served from this one.
#[test]
fn doctor_tries_the_process_that_answers_and_not_the_one_that_made_the_socket() {
    let dir = std::env::temp_dir().join(format!("vaultctl-it-activated-{}", Id::random()));
    std::fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("s");

    let (mine, theirs) = UnixStream::pair().unwrap();
    let path = socket.clone();
    let mut maker = Command::new("/usr/bin/sleep");
    maker.arg("600");
    // SAFETY: binds a socket and passes it on, in the child, before the
    // program is replaced.
    unsafe {
        maker.pre_exec(move || {
            let listener = UnixListener::bind(&path)?;
            frame::send(theirs.as_fd(), b"listener", Some(listener.as_fd()))
        });
    }
    let mut maker = maker.spawn().unwrap();
    let passed = frame::recv(mine.as_fd()).unwrap().unwrap().fd.unwrap();
    let listener = UnixListener::from(passed);

    let core = Core::open(
        &dir.join("data"),
        Config {
            kdf: Some(KdfParams::TESTING),
            journal: None,
            relayers: Vec::new(),
            audit_keep: None,
            consent: Settings::default(),
        },
    )
    .unwrap();
    std::thread::spawn(move || server::serve(listener, Arc::new(core)));
    let daemon = Daemon { dir, socket };
    let (mut bus, address) = keyring::private_bus(&daemon.dir);

    let looked = daemon.run(&["doctor", "-v", "--bus", &address], "");
    maker.kill().unwrap();
    maker.wait().unwrap();
    bus.kill().unwrap();
    bus.wait().unwrap();
    assert!(
        looked
            .stdout
            .contains(&format!("running (pid {})", std::process::id())),
        "it should name this process, not {}:\n{}",
        maker.id(),
        looked.stdout
    );
}

#[test]
fn output_to_a_reader_that_stopped_reading_ends_quietly() {
    let daemon = Daemon::start("pipe");
    daemon.init();
    for args in [&["completions", "bash"][..], &["item", "list"][..]] {
        // A pipe nobody reads from any more, as after `head` exits.
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let ran = Command::new(env!("CARGO_BIN_EXE_vaultctl"))
            .arg("--socket")
            .arg(&daemon.socket)
            .args(["--password-fd", "0"])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(writer)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ran = ran;
        ran.stdin.take().unwrap().write_all(b"pw\n").unwrap();
        let output = ran.wait_with_output().unwrap();
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.is_empty(), "{args:?}: {said}");
    }
}

#[test]
fn without_a_terminal_the_password_is_asked_for_with_password_fd() {
    let daemon = Daemon::start("notty");
    daemon.init();
    let id = daemon.add("Mail", &["service=mail"], "hunter2");
    let mut command = Command::new(env!("CARGO_BIN_EXE_vaultctl"));
    command
        .arg("--socket")
        .arg(&daemon.socket)
        .args(["item", "get", &id])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: setsid only, in the child, before the program is replaced:
    // a process of a new session has no controlling terminal.
    unsafe {
        command.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let output = command.output().unwrap();
    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "vaultctl: no terminal to ask for the password on. Pass it with --password-fd.\n"
    );
}

#[test]
fn a_collection_that_is_not_there_is_named_as_typed() {
    let daemon = Daemon::start("spelling");
    daemon.init();
    let ran = daemon.run(&["item", "list", "-c", "Work"], "");
    assert!(!ran.ok);
    assert_eq!(ran.stderr, "vaultctl: no collection matches Work\n");
}
