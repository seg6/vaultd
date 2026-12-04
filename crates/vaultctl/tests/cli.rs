//! Runs the vaultctl binary against a core served from the test process.
//!
//! vaultctl is on the core's list of generic tools, so each run is an
//! unidentified process: it never inherits a grant and reads only with the
//! password.

use std::io::Write;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::Id;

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
                journal: false,
                consent: Settings::default(),
            },
        )
        .unwrap();
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || server::serve(listener, Arc::new(core)));
        Daemon { dir, socket }
    }

    /// Runs vaultctl with `stdin` on its standard input.
    fn run(&self, args: &[&str], stdin: &str) -> Ran {
        let mut child = Command::new(env!("CARGO_BIN_EXE_vaultctl"))
            .arg("--socket")
            .arg(&self.socket)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let Output {
            status,
            stdout,
            stderr,
        } = child.wait_with_output().unwrap();
        Ran {
            ok: status.success(),
            stdout: String::from_utf8(stdout).unwrap(),
            stderr: String::from_utf8(stderr).unwrap(),
        }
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
        let out = self.with_password(&["init"], "pw\n");
        let code = out
            .lines()
            .find_map(|line| line.strip_prefix("Recovery code: "))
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

    let me = daemon.run(&["whoami"], "").stdout;
    assert!(me.contains("interpreter"), "{me}");

    let log = daemon.run(&["audit", "tail"], "").stdout;
    let releases: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("GetSecret") && line.contains("released"))
        .collect();
    assert_eq!(releases.len(), 3, "{log}");
    assert!(
        releases
            .iter()
            .all(|line| line.contains("vaultctl (interpreter, pid "))
    );
    assert_eq!(
        log.lines()
            .filter(|line| line.contains("GetSecret") && line.contains("needs-consent"))
            .count(),
        5,
        "one refusal before each password, and one for the run without any: {log}"
    );
    assert!(
        daemon
            .run(&["audit", "verify"], "")
            .stdout
            .contains("chain intact")
    );

    daemon.with_password(&["item", "rm", &id], "pw\n");
    assert!(
        !daemon
            .with_password(&["item", "list"], "pw\n")
            .contains("Mail")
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

    // The password is lost: the recovery code sets a new one.
    assert!(daemon.run(&["lock"], "").ok);
    daemon.with_password(&["passwd", "--recovery"], &format!("{code}\nnew\n"));
    assert!(daemon.run(&["lock"], "").ok);
    let old = daemon.run(&["--password-fd", "0", "unlock"], "pw\n");
    assert!(!old.ok);
    daemon.with_password(&["unlock"], "new\n");
    daemon.with_password(&["passwd"], "new\nnewer\n");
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

    // The shown policy is valid input; add a rule that refuses this tool.
    let deny = "\n[[rule]]\nsubject.exe = \"*/vaultctl\"\nop = [\"read\"]\naction = \"deny\"\n";
    std::fs::write(&file, format!("{shown}{deny}")).unwrap();
    assert!(
        daemon
            .with_password(&["policy", "set", path], "pw\n")
            .contains("4 rules")
    );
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
    let listing = daemon.run(&["collection", "list"], "").stdout;
    assert!(
        listing.contains("Work") && listing.contains("open"),
        "{listing}"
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
