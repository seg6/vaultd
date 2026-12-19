//! The helper as docker runs it, against a core served from the test.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::{
    Attrs, Call, Client, CollectionRef, CreateItem, Id, Init, Reply, Search, Secret,
};

const HELPER: &str = env!("CARGO_BIN_EXE_docker-credential-vaultd");
const NOT_FOUND: &str = "credentials not found in native keychain\n";

struct Rig {
    dir: PathBuf,
    socket: PathBuf,
}

impl Rig {
    fn new() -> Rig {
        let dir = std::env::temp_dir().join(format!("vaultd-docker-{}", Id::random()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s");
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
        let listener = server::listen(&socket).unwrap();
        std::thread::spawn(move || server::serve(listener, Arc::new(core)));
        let rig = Rig { dir, socket };
        rig.client()
            .call(Call::Init(Init {
                password: Secret::new(b"pw".to_vec()),
            }))
            .unwrap();
        rig
    }

    fn client(&self) -> Client {
        Client::connect(&self.socket, "test").unwrap().0
    }

    /// Runs the helper as docker does. Its exit status, and what it wrote.
    fn helper(&self, action: &str, input: &str) -> (bool, String) {
        let mut child = Command::new(HELPER)
            .arg("--socket")
            .arg(&self.socket)
            .arg(action)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        (
            output.status.success(),
            String::from_utf8(output.stdout).unwrap(),
        )
    }

    fn login(&self, server: &str, username: &str, secret: &str) {
        let json = serde_json::json!({
            "ServerURL": server,
            "Username": username,
            "Secret": secret,
        });
        assert_eq!(
            self.helper("store", &json.to_string()),
            (true, String::new())
        );
    }

    fn get(&self, server: &str) -> (bool, String) {
        self.helper("get", &format!("{server}\n"))
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn answer(server: &str, username: &str, secret: &str) -> serde_json::Value {
    serde_json::json!({ "ServerURL": server, "Username": username, "Secret": secret })
}

#[test]
fn docker_stores_reads_lists_and_erases_a_login() {
    let rig = Rig::new();
    assert_eq!(rig.get("ghcr.io"), (false, NOT_FOUND.into()));

    rig.login("ghcr.io", "ada", "first \"token\"");
    rig.login("https://index.docker.io/v1/", "ada", "hub");
    let (ok, out) = rig.get("ghcr.io");
    assert!(ok, "{out}");
    let read: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(read, answer("ghcr.io", "ada", "first \"token\""));

    // A new login to a registry takes the old one's place, under
    // another name too.
    rig.login("ghcr.io", "grace", "second");
    let read: serde_json::Value = serde_json::from_str(&rig.get("ghcr.io").1).unwrap();
    assert_eq!(read, answer("ghcr.io", "grace", "second"));
    let (ok, out) = rig.helper("list", "");
    assert!(ok);
    let listed: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        listed,
        serde_json::json!({ "ghcr.io": "grace", "https://index.docker.io/v1/": "ada" })
    );

    assert_eq!(rig.helper("erase", "ghcr.io\n"), (true, String::new()));
    assert_eq!(rig.get("ghcr.io"), (false, NOT_FOUND.into()));
    assert_eq!(rig.helper("erase", "ghcr.io\n"), (false, NOT_FOUND.into()));
    assert!(rig.get("https://index.docker.io/v1/").0);
}

#[test]
fn what_another_program_stored_is_not_the_helper_s_to_hand_out() {
    let rig = Rig::new();
    let mut attrs = Attrs::new();
    for (key, value) in [
        ("service", "docker"),
        ("server", "ghcr.io"),
        ("username", "x"),
    ] {
        attrs.insert(key.into(), value.into());
    }
    let reply = rig.client().call(Call::CreateItem(CreateItem {
        collection: CollectionRef::Alias("default".into()),
        label: "planted".into(),
        attrs: attrs.clone(),
        secret: Secret::new(b"not docker's".to_vec()),
        content_type: "text/plain".into(),
        replace: false,
    }));
    assert!(matches!(reply, Ok(Reply::Item(_))), "{reply:?}");

    assert_eq!(rig.get("ghcr.io"), (false, NOT_FOUND.into()));
    assert_eq!(rig.helper("list", ""), (true, "{}".into()));
    // Nor does storing over it remove it.
    rig.login("ghcr.io", "ada", "mine");
    let found = rig.client().call(Call::Search(Search {
        attrs,
        collection: None,
    }));
    assert!(matches!(found, Ok(Reply::Items(items)) if items.len() == 1));
}

#[test]
fn a_locked_store_lists_nothing_and_a_missing_vaultd_is_said() {
    let rig = Rig::new();
    rig.login("ghcr.io", "ada", "token");
    rig.client().call(Call::Lock).unwrap();
    assert_eq!(rig.helper("list", ""), (true, "{}".into()));

    let gone = Rig {
        dir: rig.dir.join("none"),
        socket: rig.dir.join("nothing.sock"),
    };
    let (ok, said) = gone.get("ghcr.io");
    assert!(!ok);
    assert!(said.starts_with("vaultd is not running at "), "{said}");

    let version = Command::new(HELPER).arg("version").output().unwrap();
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("docker-credential-vaultd "));
}

#[test]
fn concurrent_logins_leave_one_complete_registry_entry() {
    let rig = Rig::new();
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|s| {
        for name in ["one", "two", "three", "four"] {
            let (barrier, rig) = (&barrier, &rig);
            s.spawn(move || {
                barrier.wait();
                rig.login("registry.example", name, name);
            });
        }
    });
    let (ok, result) = rig.get("registry.example");
    assert!(ok);
    let reply: serde_json::Value = serde_json::from_str(&result).unwrap();
    assert_eq!(reply["Username"], reply["Secret"]);
    let vaultd_proto::Reply::Items(items) = rig
        .client()
        .call(Call::Search(vaultd_proto::Search {
            attrs: [("server".into(), "registry.example".into())].into(),
            collection: None,
        }))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!(items.len(), 1);
}
