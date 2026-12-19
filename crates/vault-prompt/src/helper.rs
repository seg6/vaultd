//! The conversation with polkit's helper, `polkit-agent-helper-1`, which
//! runs PAM for the `polkit-1` service as root and tells polkit how it went.
//!
//! The helper is reached through the socket systemd listens on for it, or
//! started as a setuid program where there is none. Either way it reads the
//! user's name (on the socket only) and the cookie, one line each, then
//! writes one line per thing PAM says, with C escapes: `PAM_PROMPT_ECHO_OFF`
//! and `PAM_PROMPT_ECHO_ON` want a line back; `PAM_ERROR_MSG` and
//! `PAM_TEXT_INFO` do not; `SUCCESS` or `FAILURE` ends it.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;

use vaultd_proto::Secret;
use zeroize::Zeroizing;

/// Where systemd listens for the helper.
pub const SOCKET: &str = "/run/polkit/agent-helper.socket";
/// The setuid helper, where there is no socket.
pub const PROGRAM: &str = "/usr/lib/polkit-1/polkit-agent-helper-1";

/// What PAM said, through the helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// It wants an answer, shown as it is typed when `echo` is set.
    Ask {
        text: String,
        echo: bool,
    },
    Error(String),
    Info(String),
    Success,
    Failure,
    /// The helper went away without saying how it went.
    Gone,
}

/// Where to find the helper. Tests use one of their own.
#[derive(Debug, Clone)]
pub enum Reach {
    Socket(PathBuf),
    Program(PathBuf),
}

impl Reach {
    /// The helper as polkit installs it.
    pub fn system() -> Reach {
        if Path::new(SOCKET).exists() {
            Reach::Socket(SOCKET.into())
        } else {
            Reach::Program(PROGRAM.into())
        }
    }
}

enum Writer {
    Socket(UnixStream),
    Program(ChildStdin),
}

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Writer::Socket(sock) => sock.write(buf),
            Writer::Program(stdin) => stdin.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Writer::Socket(sock) => sock.flush(),
            Writer::Program(stdin) => stdin.flush(),
        }
    }
}

/// One run of PAM. Dropping it ends the run.
pub struct Session {
    writer: Writer,
    child: Option<Child>,
    pub said: Receiver<Said>,
}

impl Session {
    /// Starts a run for `user` with `cookie`. `wake` is called from another
    /// thread whenever the helper has said something.
    pub fn start(
        reach: &Reach,
        user: &str,
        cookie: &Secret,
        wake: impl Fn() + Send + 'static,
    ) -> io::Result<Session> {
        let cookie = line(cookie.expose())?;
        let (writer, reader, child): (Writer, Box<dyn io::Read + Send>, _) = match reach {
            Reach::Socket(path) => {
                let sock = UnixStream::connect(path)?;
                let reader = sock.try_clone()?;
                let mut writer = Writer::Socket(sock);
                writer.write_all(line(user.as_bytes())?.as_slice())?;
                (writer, Box::new(reader), None)
            }
            Reach::Program(path) => {
                let mut child = Command::new(path)
                    .arg(user)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()?;
                let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(io::Error::other("missing helper pipes"));
                };
                (Writer::Program(stdin), Box::new(stdout), Some(child))
            }
        };
        let (tx, said) = mpsc::channel();
        // Own the child before fallible I/O so every error reaps it.
        let mut session = Session {
            writer,
            child,
            said,
        };
        session.writer.write_all(&cookie)?;
        session.writer.flush()?;

        thread::Builder::new()
            .name("polkit-helper".into())
            .spawn(move || {
                let mut lines = BufReader::new(reader);
                loop {
                    let mut raw = Zeroizing::new(Vec::new());
                    let heard = match lines.read_until(b'\n', &mut raw) {
                        Ok(0) | Err(_) => Said::Gone,
                        Ok(_) => parse(&raw),
                    };
                    let last = matches!(heard, Said::Success | Said::Failure | Said::Gone);
                    if tx.send(heard).is_err() {
                        break;
                    }
                    wake();
                    if last {
                        break;
                    }
                }
            })?;
        Ok(session)
    }

    /// Answers what PAM asked.
    pub fn answer(&mut self, answer: &Secret) -> io::Result<()> {
        self.writer.write_all(line(answer.expose())?.as_slice())?;
        self.writer.flush()
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Writer::Socket(sock) = &self.writer {
            let _ = sock.shutdown(std::net::Shutdown::Both);
        }
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// `bytes` and a newline. A newline inside would end the line early and
/// make the rest the answer to a question not yet asked.
fn line(bytes: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    if bytes.contains(&b'\n') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a line break cannot be sent to polkit's helper",
        ));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len() + 1));
    out.extend_from_slice(bytes);
    out.push(b'\n');
    Ok(out)
}

fn parse(raw: &[u8]) -> Said {
    let text = unescape(raw.strip_suffix(b"\n").unwrap_or(raw));
    let rest = |prefix: &str| text.strip_prefix(prefix).map(str::to_owned);
    if let Some(text) = rest("PAM_PROMPT_ECHO_OFF ") {
        Said::Ask { text, echo: false }
    } else if let Some(text) = rest("PAM_PROMPT_ECHO_ON ") {
        Said::Ask { text, echo: true }
    } else if let Some(text) = rest("PAM_ERROR_MSG ") {
        Said::Error(text)
    } else if let Some(text) = rest("PAM_TEXT_INFO ") {
        Said::Info(text)
    } else if text.starts_with("SUCCESS") {
        Said::Success
    } else if text.starts_with("FAILURE") {
        Said::Failure
    } else {
        // Something this agent does not know of. Shown, as polkit's own
        // agents would ignore it, it at least tells the user something.
        Said::Info(text)
    }
}

/// Undoes the escapes of GLib's `g_strescape`, as `g_strcompress` does.
fn unescape(raw: &[u8]) -> String {
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.iter().copied().peekable();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        match bytes.next() {
            Some(d @ b'0'..=b'7') => {
                let mut value = u32::from(d - b'0');
                for _ in 0..2 {
                    match bytes.peek() {
                        Some(&d @ b'0'..=b'7') => {
                            value = value * 8 + u32::from(d - b'0');
                            bytes.next();
                        }
                        _ => break,
                    }
                }
                out.push(value as u8);
            }
            Some(b'b') => out.push(0x08),
            Some(b'f') => out.push(0x0c),
            Some(b'n') => out.push(b'\n'),
            Some(b'r') => out.push(b'\r'),
            Some(b't') => out.push(b'\t'),
            Some(b'v') => out.push(0x0b),
            Some(other) => out.push(other),
            None => {}
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    #[test]
    fn what_the_helper_says_is_read_with_its_escapes_undone() {
        assert_eq!(
            parse(b"PAM_PROMPT_ECHO_OFF Password: \n"),
            Said::Ask {
                text: "Password: ".into(),
                echo: false
            }
        );
        assert_eq!(
            parse(b"PAM_TEXT_INFO Please touch the FIDO authenticator.\n"),
            Said::Info("Please touch the FIDO authenticator.".into())
        );
        assert_eq!(
            parse(b"PAM_ERROR_MSG two\\nlines \\\"quoted\\\" \\303\\251\n"),
            Said::Error("two\nlines \"quoted\" \u{e9}".into())
        );
        assert_eq!(parse(b"SUCCESS\n"), Said::Success);
        assert_eq!(parse(b"FAILURE\n"), Said::Failure);
    }

    #[test]
    fn invalid_cookie_is_rejected_before_launching_the_helper() {
        let missing = Reach::Program("/not-a-helper".into());
        let result = Session::start(&missing, "test", &Secret::from("invalid\nline"), || {});
        assert!(matches!(result, Err(err) if err.kind() == io::ErrorKind::InvalidInput));
    }

    #[test]
    fn an_answer_with_a_line_break_is_not_sent() {
        assert!(line(b"one\ntwo").is_err());
        assert_eq!(line(b"pass").unwrap().as_slice(), b"pass\n");
    }

    /// A helper of the test's own on a socket in a fresh directory. It
    /// reads the user and cookie, says `script`, and reads an answer
    /// after each question. Returns what it read.
    pub fn fake_helper(script: Vec<&'static str>) -> (Reach, thread::JoinHandle<Vec<String>>) {
        let dir = std::env::temp_dir().join(format!(
            "vault-prompt-helper-{}-{}",
            std::process::id(),
            vaultd_proto_random()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("helper.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let handle = thread::spawn(move || {
            let (sock, _) = listener.accept().unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut writer = sock;
            let mut heard = Vec::new();
            let mut read_line = |heard: &mut Vec<String>| {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                heard.push(line.trim_end_matches('\n').to_owned());
            };
            read_line(&mut heard);
            read_line(&mut heard);
            for said in script {
                writer.write_all(said.as_bytes()).unwrap();
                writer.write_all(b"\n").unwrap();
                if said.starts_with("PAM_PROMPT") {
                    read_line(&mut heard);
                }
            }
            let mut rest = Vec::new();
            let _ = reader.read_to_end(&mut rest);
            let _ = std::fs::remove_dir_all(dir);
            heard
        });
        (Reach::Socket(path), handle)
    }

    fn vaultd_proto_random() -> u64 {
        let mut bytes = [0u8; 8];
        vaultd_proto::random_bytes(&mut bytes);
        u64::from_le_bytes(bytes)
    }

    #[test]
    fn a_session_sends_user_and_cookie_and_hears_the_outcome() {
        let (reach, helper) = fake_helper(vec!["PAM_PROMPT_ECHO_OFF Password: ", "SUCCESS"]);
        let mut session = Session::start(&reach, "ada", &Secret::from("c00kie"), || {}).unwrap();
        let first = session.said.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(first, Said::Ask { echo: false, .. }));
        session.answer(&Secret::from("hunter2")).unwrap();
        let last = session.said.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(last, Said::Success);
        drop(session);
        assert_eq!(helper.join().unwrap(), ["ada", "c00kie", "hunter2"]);
    }
}
