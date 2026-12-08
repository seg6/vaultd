//! The helper as git runs it: against this machine's git, a core served
//! from the test and a small web server that wants a password.
//!
//! Without git the test says so and passes; with `VAULTD_REQUIRE_GIT`
//! set it fails instead.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::{
    AnswerConsent, Attrs, Authenticate, ById, Call, Client, ClientError, ErrorCode, Id, Init,
    ItemRef, Reply, Search, Secret,
};

const HELPER: &str = env!("CARGO_BIN_EXE_git-credential-vaultd");

fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for three in bytes.chunks(3) {
        let word = three.iter().enumerate().fold(0u32, |word, (nth, byte)| {
            word | u32::from(*byte) << (16 - 8 * nth)
        });
        for nth in 0..4 {
            if nth <= three.len() {
                out.push(LETTERS[(word >> (18 - 6 * nth) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Serves the files under `root` to whoever knows the password of the
/// moment, the way a web server serves a repository to a git that asks
/// for no more than files.
fn serve(listener: TcpListener, root: PathBuf, login: Arc<Mutex<String>>) {
    fn answer(stream: TcpStream, root: &Path, login: &Mutex<String>) -> std::io::Result<()> {
        let mut reader = BufReader::new(stream.try_clone()?);
        let mut first = String::new();
        reader.read_line(&mut first)?;
        let mut authorised = false;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 || line.trim().is_empty() {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("authorization")
            {
                let expected = format!("Basic {}", base64(login.lock().unwrap().as_bytes()));
                authorised = value.trim() == expected;
            }
        }
        let path = first.split(' ').nth(1).unwrap_or("/");
        let path = path.split('?').next().unwrap_or("/");
        let mut stream = stream;
        if !authorised {
            return stream.write_all(
                b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"\r\n\
                  Content-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
        let file = root.join(path.trim_start_matches('/'));
        match std::fs::read(&file) {
            Ok(body) if !path.contains("..") => {
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n",
                    body.len()
                )?;
                stream.write_all(&body)
            }
            _ => stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            ),
        }
    }
    for stream in listener.incoming().flatten() {
        let _ = answer(stream, &root, &login);
    }
}

struct Rig {
    dir: PathBuf,
    socket: PathBuf,
    url: String,
    login: Arc<Mutex<String>>,
}

impl Rig {
    fn git(&self) -> Command {
        let mut git = Command::new("git");
        git.env("HOME", &self.dir)
            .env("GIT_CONFIG_GLOBAL", self.dir.join("gitconfig"))
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_ASKPASS", self.dir.join("askpass"))
            .env_remove("SSH_ASKPASS")
            .env_remove("http_proxy")
            .env_remove("HTTP_PROXY")
            .env("NO_PROXY", "127.0.0.1")
            .current_dir(&self.dir);
        git
    }

    fn done(&self, args: &[&str]) -> Output {
        let output = self.git().args(args).output().unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// What the user would type when git asks, or nothing at all.
    fn typing(&self, password: Option<&str>) {
        let script = match password {
            Some(password) => format!(
                "#!/bin/sh\necho asked >> \"{}\"\ncase \"$1\" in\n  Username*) echo me ;;\n  \
                 *) echo '{password}' ;;\nesac\n",
                self.dir.join("asked").display()
            ),
            None => format!(
                "#!/bin/sh\necho asked >> \"{}\"\nexit 1\n",
                self.dir.join("asked").display()
            ),
        };
        let file = self.dir.join("askpass");
        std::fs::write(&file, script).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o700)).unwrap();
        let _ = std::fs::remove_file(self.dir.join("asked"));
    }

    /// How many times git asked the user since [`Rig::typing`].
    fn asked(&self) -> usize {
        std::fs::read_to_string(self.dir.join("asked"))
            .map(|text| text.lines().count())
            .unwrap_or(0)
    }

    fn fetch(&self) -> Output {
        self.git().args(["ls-remote", &self.url]).output().unwrap()
    }

    fn client(&self) -> Client {
        Client::connect(&self.socket, "test").unwrap().0
    }

    /// The helper's items, as the user sees them with the password.
    fn stored(&self) -> Vec<ItemRef> {
        let mut attrs = Attrs::new();
        attrs.insert("service".into(), "git".into());
        let mut client = self.client();
        client
            .call(Call::Authenticate(Authenticate {
                password: Secret::new(b"pw".to_vec()),
            }))
            .unwrap();
        let reply = client.call(Call::Search(Search {
            attrs,
            collection: None,
        }));
        match reply.unwrap() {
            Reply::Items(items) => items,
            other => panic!("{other:?}"),
        }
    }

    /// Runs the helper as git would, with `lines` on its input. It must
    /// have nothing to say on standard error.
    fn helper(&self, action: &str, lines: &str) -> String {
        let (out, said) = self.helper_says(action, lines);
        assert!(said.is_empty(), "{said}");
        out
    }

    /// The same, with what the helper said on standard error.
    fn helper_says(&self, action: &str, lines: &str) -> (String, String) {
        helper_at(&self.socket, action, lines)
    }
}

/// Runs the helper against the socket at `socket`.
fn helper_at(socket: &Path, action: &str, lines: &str) -> (String, String) {
    let mut child = Command::new(HELPER)
        .arg("--socket")
        .arg(socket)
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
        .write_all(lines.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    (
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn rig() -> Option<Rig> {
    let have = std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join("git").is_file()));
    if !have {
        assert!(
            std::env::var_os("VAULTD_REQUIRE_GIT").is_none(),
            "no git on this machine"
        );
        eprintln!("not run: no git on this machine");
        return None;
    }
    let dir = std::env::temp_dir().join(format!("vaultd-git-{}", Id::random()));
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

    let web = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!(
        "http://127.0.0.1:{}/repo.git",
        web.local_addr().unwrap().port()
    );
    let login = Arc::new(Mutex::new("me:first".to_owned()));
    std::thread::spawn({
        let (root, login) = (dir.clone(), Arc::clone(&login));
        move || serve(web, root, login)
    });
    let rig = Rig {
        dir,
        socket,
        url,
        login,
    };
    rig.client()
        .call(Call::Init(Init {
            password: Secret::new(b"pw".to_vec()),
        }))
        .unwrap();

    // A repository with one commit, laid out for a server that only
    // hands out files.
    rig.done(&["config", "--global", "user.name", "tester"]);
    rig.done(&["config", "--global", "user.email", "tester@example.org"]);
    rig.done(&["config", "--global", "init.defaultBranch", "main"]);
    rig.done(&["init", "-q", "work"]);
    std::fs::write(rig.dir.join("work/file"), "hello\n").unwrap();
    rig.done(&["-C", "work", "add", "file"]);
    rig.done(&["-C", "work", "commit", "-q", "-m", "first"]);
    rig.done(&["clone", "-q", "--bare", "work", "repo.git"]);
    rig.done(&["-C", "repo.git", "update-server-info"]);
    let helper = format!("{HELPER} --socket {}", rig.socket.display());
    rig.done(&["config", "--global", "credential.helper", &helper]);
    Some(rig)
}

#[test]
fn git_stores_reads_and_erases_a_password_through_the_helper() {
    let Some(rig) = rig() else { return };

    // The first time nothing is stored: git asks the user for a name and
    // a password, they work, and git has the helper keep them.
    rig.typing(Some("first"));
    let fetched = rig.fetch();
    assert!(
        fetched.status.success(),
        "{}",
        String::from_utf8_lossy(&fetched.stderr)
    );
    assert!(String::from_utf8_lossy(&fetched.stdout).contains("refs/heads/main"));
    assert_eq!(rig.asked(), 2);
    let stored = rig.stored();
    assert_eq!(stored.len(), 1);
    let meta = stored[0].meta.as_ref().expect("names, for the password");
    assert_eq!(meta.attrs["protocol"], "http");
    assert_eq!(meta.attrs["username"], "me");
    assert!(meta.attrs["host"].starts_with("127.0.0.1:"));
    assert!(
        meta.label.starts_with("http://me@127.0.0.1:"),
        "{}",
        meta.label
    );

    // The second time the helper answers, and nobody is asked: not the
    // user by git, and not the user by the core, which knows the helper
    // for the program that stored the item.
    rig.typing(None);
    let fetched = rig.fetch();
    assert!(
        fetched.status.success(),
        "{}",
        String::from_utf8_lossy(&fetched.stderr)
    );
    assert_eq!(rig.asked(), 0);
    let mut client = rig.client();
    assert!(
        matches!(client.call(Call::ListConsents), Ok(Reply::Consents(waiting)) if waiting.is_empty())
    );

    // Another program that wants the same item is not the helper.
    match client.call(Call::GetSecret(ById { id: stored[0].id })) {
        Err(ClientError::Server(body)) => assert_eq!(body.code, ErrorCode::NeedsConsent),
        other => panic!("{other:?}"),
    }

    // The server changes its mind about the password. git is refused
    // with what the helper gave it and has the helper forget it.
    *rig.login.lock().unwrap() = "me:second".to_owned();
    let fetched = rig.fetch();
    assert!(!fetched.status.success());
    assert!(rig.stored().is_empty());

    // And the new one is kept in its place.
    rig.typing(Some("second"));
    assert!(rig.fetch().status.success());
    assert_eq!(rig.stored().len(), 1);
    rig.typing(None);
    assert!(rig.fetch().status.success());
    assert_eq!(rig.asked(), 0);
}

#[test]
fn the_helper_keeps_remotes_apart_and_forgets_only_what_was_refused() {
    let Some(rig) = rig() else { return };
    let remote = "protocol=https\nhost=example.org\n";
    assert_eq!(rig.helper("get", remote), "");
    rig.helper("store", &format!("{remote}username=me\npassword=one\n"));
    rig.helper(
        "store",
        &format!("{remote}path=a.git\nusername=you\npassword=two\n"),
    );
    assert_eq!(rig.stored().len(), 2);

    assert_eq!(rig.helper("get", remote), "username=me\npassword=one\n");
    assert_eq!(
        rig.helper("get", &format!("{remote}path=a.git\n")),
        "username=you\npassword=two\n"
    );
    // Another host, another protocol, another user, another path: nothing.
    for other in [
        "protocol=https\nhost=example.com\n",
        "protocol=http\nhost=example.org\n",
        "protocol=https\nhost=example.org\nusername=you\n",
        "protocol=https\nhost=example.org\npath=b.git\n",
    ] {
        assert_eq!(rig.helper("get", other), "", "{other}");
    }

    // Storing again replaces, and a password that was not the one
    // refused stays.
    rig.helper("store", &format!("{remote}username=me\npassword=newer\n"));
    assert_eq!(rig.stored().len(), 2);
    rig.helper("erase", &format!("{remote}username=me\npassword=one\n"));
    assert_eq!(rig.helper("get", remote), "username=me\npassword=newer\n");
    rig.helper("erase", &format!("{remote}username=me\npassword=newer\n"));
    assert_eq!(rig.helper("get", remote), "");
    assert_eq!(rig.stored().len(), 1);
    // An action git may one day have is none of the helper's business.
    assert_eq!(rig.helper("capability", ""), "");
}

#[test]
fn a_locked_store_is_asked_to_open_and_git_goes_on_without_it_otherwise() {
    let Some(rig) = rig() else { return };
    let remote = "protocol=https\nhost=example.org\n";
    rig.helper("store", &format!("{remote}username=me\npassword=one\n"));
    let mut client = rig.client();
    client.call(Call::Lock).unwrap();

    // Storing does not ask for the store to be opened, and stores
    // nothing, and says so.
    let (_, said) = rig.helper_says("store", &format!("{remote}username=other\npassword=x\n"));
    assert!(
        said.contains("password not saved, the store is locked"),
        "{said}"
    );
    assert!(
        matches!(client.call(Call::ListConsents), Ok(Reply::Consents(waiting)) if waiting.is_empty())
    );

    let answer_with = |client: &mut Client, password: Option<&str>| {
        let deadline = Instant::now() + Duration::from_secs(10);
        let waiting = loop {
            match client.call(Call::ListConsents).unwrap() {
                Reply::Consents(waiting) if !waiting.is_empty() => break waiting,
                _ => assert!(Instant::now() < deadline, "the helper asked for nothing"),
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert!(waiting[0].unlock);
        let _ = client.call(Call::AnswerConsent(AnswerConsent {
            key: None,
            id: waiting[0].id,
            password: password.map(|password| Secret::new(password.as_bytes().to_vec())),
            lifetime: None,
        }));
    };

    // Turned down: the helper answers nothing and says why, and git
    // would ask the user.
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| rig.helper_says("get", remote));
        answer_with(&mut client, None);
        let (out, said) = asking.join().unwrap();
        assert_eq!(out, "");
        assert!(
            said.contains("store not unlocked, the request was denied"),
            "{said}"
        );
    });
    // A request that waits says what it waits for.
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| rig.helper_says("get", remote));
        std::thread::sleep(Duration::from_secs(3));
        answer_with(&mut client, None);
        let (_, said) = asking.join().unwrap();
        assert!(
            said.contains("waiting for the store to be unlocked"),
            "{said}"
        );
    });
    // Opened: the answer comes as if the store had been open.
    std::thread::scope(|scope| {
        let asking = scope.spawn(|| rig.helper("get", remote));
        answer_with(&mut client, Some("pw"));
        assert_eq!(asking.join().unwrap(), "username=me\npassword=one\n");
    });
}

#[test]
fn the_helper_says_what_is_wrong_with_its_arguments_and_a_missing_vaultd() {
    let missing = Command::new(HELPER).arg("--socket").output().unwrap();
    assert_eq!(missing.status.code(), Some(2));
    let said = String::from_utf8_lossy(&missing.stderr);
    assert!(said.contains("--socket requires a path"), "{said}");

    let dir = std::env::temp_dir().join(format!("vaultd-git-{}", Id::random()));
    let socket = dir.join("nothing.sock");
    let (out, said) = helper_at(&socket, "get", "protocol=https\nhost=example.org\n");
    assert_eq!(out, "");
    assert_eq!(
        said,
        format!(
            "git-credential-vaultd: vaultd is not running at {}. Run `vaultctl doctor` for \
             details.\n",
            socket.display()
        )
    );
}
