//! A polkit authentication agent that asks through `vault-prompt`.
//!
//! polkit calls on the agent registered for the user's session whenever a
//! program wants to do something that needs the user, or an administrator,
//! to authenticate. This agent starts `vault-prompt` for each request and
//! hands it what polkit said. The prompt runs the PAM conversation with
//! polkit's helper itself, so a security key's touch, a finger or a
//! password goes from the user to PAM without passing through here.

use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::{Arc, Mutex};
use std::thread;

use vaultd_proto::Secret;
use vaultd_proto::frame;
use vaultd_proto::polkit::{EXIT_AUTHENTICATED, EXIT_DISMISSED, PolkitProgram, PolkitRequest};
use zbus::blocking::{Connection, MessageIterator};
use zbus::message::{self, Header};
use zbus::zvariant::{OwnedValue, Value};

const USAGE: &str = "\
Usage: vault-polkit-agent [OPTIONS]

Answer polkit's requests for authentication in this session with
vault-prompt: a security key's touch or a finger where PAM is set up for
one, otherwise a password.

Options:
      --process PID     Answer only for this process and what it starts,
                        not the whole session. For trying the agent while
                        another one serves the session
      --prompter PATH   The prompt to start [default: the vault-prompt
                        installed next to this program]
  -h, --help            Print help
  -V, --version         Print version
";

const POLKIT: &str = "org.freedesktop.PolicyKit1";
const AUTHORITY_PATH: &str = "/org/freedesktop/PolicyKit1/Authority";
const AUTHORITY: &str = "org.freedesktop.PolicyKit1.Authority";
const AGENT: &str = "org.freedesktop.PolicyKit1.AuthenticationAgent";
const AGENT_PATH: &str = "/org/vaultd/PolkitAgent";
const CANCELLED: &str = "org.freedesktop.PolicyKit1.Error.Cancelled";
const FAILED: &str = "org.freedesktop.PolicyKit1.Error.Failed";
const LOGIND: &str = "org.freedesktop.login1";

/// Who the agent answers for.
enum Scope {
    Session(String),
    Process(u32),
}

fn usage(message: impl std::fmt::Display) -> String {
    format!("{message}\nTry 'vault-polkit-agent --help'.")
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("vault-polkit-agent: {message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<(), String> {
    let mut process = None;
    let mut prompter = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return Ok(());
            }
            "-V" | "--version" => {
                println!("vault-polkit-agent {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--process" => {
                let pid = args
                    .next()
                    .and_then(|pid| pid.parse::<u32>().ok())
                    .filter(|pid| *pid > 0)
                    .ok_or_else(|| usage("--process requires a process id"))?;
                process = Some(pid);
            }
            "--prompter" => {
                let path = args
                    .next()
                    .ok_or_else(|| usage("--prompter requires a path"))?;
                prompter = Some(PathBuf::from(path));
            }
            other => return Err(usage(format!("unexpected argument {other:?}"))),
        }
    }
    let prompter = match prompter {
        Some(path) => path,
        None => installed("vault-prompt")
            .ok_or("vault-prompt is not installed next to vault-polkit-agent; pass --prompter")?,
    };

    let system =
        Connection::system().map_err(|err| format!("cannot reach the system bus: {err}"))?;
    let scope = match process {
        Some(pid) => Scope::Process(pid),
        None => Scope::Session(session_id(&system)?),
    };
    // Calls are only taken once the agent is registered, but they are
    // queued from now on, so none is missed.
    let calls = MessageIterator::from(&system);
    register(&system, &scope)?;
    match &scope {
        Scope::Session(id) => eprintln!("vault-polkit-agent: answering for session {id}"),
        Scope::Process(pid) => eprintln!("vault-polkit-agent: answering for process {pid}"),
    }
    serve(&system, calls, prompter)
}

/// The program called `name` next to this one.
fn installed(name: &str) -> Option<PathBuf> {
    let path = std::env::current_exe().ok()?.parent()?.join(name);
    path.is_file().then_some(path)
}

/// The logind session this agent serves: what the session says, else the
/// session logind puts this process in, else, for a service of the user's
/// own (started by systemd or uwsm, outside any session), the user's
/// graphical session.
fn session_id(system: &Connection) -> Result<String, String> {
    if let Ok(id) = std::env::var("XDG_SESSION_ID")
        && !id.is_empty()
    {
        return Ok(id);
    }
    let path = match logind_path(system, "GetSessionByPID", std::process::id()) {
        Ok(path) => path,
        Err(_) => {
            // SAFETY: getuid cannot fail.
            let user = logind_path(system, "GetUser", unsafe { libc::getuid() })?;
            let display = property(system, &user, "org.freedesktop.login1.User", "Display")?;
            match &*display {
                Value::Structure(display) => match display.fields() {
                    [Value::Str(id), _] if !id.is_empty() => return Ok(id.to_string()),
                    _ => return Err("this user has no graphical session in logind".into()),
                },
                _ => return Err("logind answered strangely about the user's session".into()),
            }
        }
    };
    match &*property(system, &path, "org.freedesktop.login1.Session", "Id")? {
        Value::Str(id) => Ok(id.to_string()),
        _ => Err("logind gave no session id".into()),
    }
}

/// The object logind's manager names with `method`.
fn logind_path(system: &Connection, method: &str, arg: u32) -> Result<String, String> {
    let reply = system
        .call_method(
            Some(LOGIND),
            "/org/freedesktop/login1",
            Some("org.freedesktop.login1.Manager"),
            method,
            &(arg,),
        )
        .map_err(|err| format!("cannot learn this session from logind: {err}"))?;
    let path: zbus::zvariant::OwnedObjectPath = reply
        .body()
        .deserialize()
        .map_err(|err| format!("logind answered strangely: {err}"))?;
    Ok(path.as_str().to_owned())
}

fn property(
    system: &Connection,
    path: &str,
    interface: &str,
    name: &str,
) -> Result<zbus::zvariant::OwnedValue, String> {
    let reply = system
        .call_method(
            Some(LOGIND),
            path,
            Some("org.freedesktop.DBus.Properties"),
            "Get",
            &(interface, name),
        )
        .map_err(|err| format!("cannot read {name} from logind: {err}"))?;
    let body = reply.body();
    let value: Value<'_> = body
        .deserialize()
        .map_err(|err| format!("logind answered strangely: {err}"))?;
    value
        .try_to_owned()
        .map_err(|err| format!("logind answered strangely: {err}"))
}

fn register(system: &Connection, scope: &Scope) -> Result<(), String> {
    let mut details: HashMap<&str, Value<'_>> = HashMap::new();
    let kind = match scope {
        Scope::Session(id) => {
            details.insert("session-id", Value::from(id.as_str()));
            "unix-session"
        }
        Scope::Process(pid) => {
            details.insert("pid", Value::from(*pid));
            // polkit looks the start time up itself when it is 0.
            details.insert("start-time", Value::from(0u64));
            // SAFETY: getuid cannot fail.
            details.insert("uid", Value::from(unsafe { libc::getuid() } as i32));
            "unix-process"
        }
    };
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty())
        .unwrap_or_else(|| "C".into());
    system
        .call_method(
            Some(POLKIT),
            AUTHORITY_PATH,
            Some(AUTHORITY),
            "RegisterAuthenticationAgent",
            &((kind, details), locale.as_str(), AGENT_PATH),
        )
        .map_err(|err| match scope {
            Scope::Session(_) => format!(
                "polkit would not take this agent: {err}. Another agent may serve this session \
                 already; stop it first, or try this one with --process"
            ),
            Scope::Process(_) => format!("polkit would not take this agent: {err}"),
        })?;
    Ok(())
}

/// Prompts that are up, by the cookie of the request they answer.
type Running = Arc<Mutex<HashMap<String, u32>>>;

fn serve(system: &Connection, calls: MessageIterator, prompter: PathBuf) -> Result<(), String> {
    let running: Running = Arc::default();
    for call in calls {
        let call = call.map_err(|err| format!("lost the system bus: {err}"))?;
        let header = call.header();
        if header.message_type() != message::Type::MethodCall
            || header.path().map(|path| path.as_str()) != Some(AGENT_PATH)
        {
            continue;
        }
        let member = header.member().map(|member| member.to_string());
        let interface = header.interface().map(|interface| interface.to_string());
        match (interface.as_deref(), member.as_deref()) {
            (Some(AGENT) | None, Some("BeginAuthentication")) => {
                // Only polkit asks this agent anything.
                if !from_polkit(system, &header) {
                    let _ = system.reply_error(&header, FAILED, &("only polkit may ask",));
                    continue;
                }
                type Begin = (
                    String,
                    String,
                    String,
                    HashMap<String, String>,
                    String,
                    Vec<(String, HashMap<String, OwnedValue>)>,
                );
                let body = call.body();
                let Ok((action, message, _icon, details, cookie, identities)) =
                    body.deserialize::<Begin>()
                else {
                    let _ = system.reply_error(&header, FAILED, &("malformed request",));
                    continue;
                };
                let call = call.clone();
                let system = system.clone();
                let running = Arc::clone(&running);
                let prompter = prompter.clone();
                thread::spawn(move || {
                    let outcome = begin(
                        &prompter,
                        &running,
                        Begun {
                            action,
                            message,
                            details,
                            cookie,
                            identities,
                        },
                    );
                    let header = call.header();
                    let _ = match outcome {
                        Outcome::Authenticated => system.reply(&header, &()),
                        Outcome::Dismissed => {
                            system.reply_error(&header, CANCELLED, &("dismissed by the user",))
                        }
                        Outcome::Failed(why) => system.reply_error(&header, FAILED, &(why,)),
                    };
                });
            }
            (Some(AGENT) | None, Some("CancelAuthentication")) => {
                if from_polkit(system, &header)
                    && let Ok(cookie) = call.body().deserialize::<String>()
                    && let Some(pid) = running.lock().expect("running lock").get(&cookie)
                {
                    // SAFETY: a signal to a child this agent started and has
                    // not yet waited for, so the pid is still that child's.
                    unsafe { libc::kill(*pid as libc::pid_t, libc::SIGTERM) };
                }
                let _ = system.reply(&header, &());
            }
            (Some("org.freedesktop.DBus.Peer"), Some("Ping")) => {
                let _ = system.reply(&header, &());
            }
            _ => {
                let _ = system.reply_error(
                    &header,
                    "org.freedesktop.DBus.Error.UnknownMethod",
                    &("no such method",),
                );
            }
        }
    }
    Err("the system bus closed".into())
}

/// Whether the call came from polkitd, which owns polkit's name.
fn from_polkit(system: &Connection, header: &Header<'_>) -> bool {
    let Some(sender) = header.sender() else {
        return false;
    };
    let owner = system.call_method(
        Some("org.freedesktop.DBus"),
        "/org/freedesktop/DBus",
        Some("org.freedesktop.DBus"),
        "GetNameOwner",
        &(POLKIT,),
    );
    let Ok(owner) = owner else {
        return false;
    };
    owner
        .body()
        .deserialize::<String>()
        .is_ok_and(|owner| owner == sender.as_str())
}

struct Begun {
    action: String,
    message: String,
    details: HashMap<String, String>,
    cookie: String,
    identities: Vec<(String, HashMap<String, OwnedValue>)>,
}

enum Outcome {
    Authenticated,
    Dismissed,
    Failed(String),
}

fn begin(prompter: &Path, running: &Running, begun: Begun) -> Outcome {
    // SAFETY: getuid cannot fail.
    let me = unsafe { libc::getuid() };
    let Some((uid, user)) = choose_identity(&begun.identities, me) else {
        return Outcome::Failed("none of the identities polkit offered is a user".into());
    };
    let program = begun
        .details
        .get("polkit.subject-pid")
        .and_then(|pid| pid.parse::<u32>().ok())
        .and_then(|pid| {
            let exe = std::fs::read_link(format!("/proc/{pid}/exe")).ok()?;
            Some(PolkitProgram {
                pid,
                exe: exe.to_string_lossy().into_owned(),
            })
        });
    let (run_as, command) = begun
        .details
        .get("polkit.caller-pid")
        .and_then(|pid| pid.parse::<u32>().ok())
        .and_then(pkexec_command)
        .map_or((None, None), |(user, command)| (Some(user), Some(command)));
    let request = PolkitRequest {
        action: begun.action,
        message: begun.message,
        user,
        other_user: uid != me,
        program,
        command,
        run_as,
        cookie: Secret::from(begun.cookie.as_str()),
    };
    match ask(prompter, running, &begun.cookie, &request) {
        Ok(code) if code == i32::from(EXIT_AUTHENTICATED) => Outcome::Authenticated,
        Ok(code) if code == i32::from(EXIT_DISMISSED) => Outcome::Dismissed,
        Ok(code) => Outcome::Failed(format!("vault-prompt ended with status {code}")),
        Err(err) => Outcome::Failed(format!("cannot ask through vault-prompt: {err}")),
    }
}

/// Whom pkexec, as process `pid`, is asked to run what as: the whole
/// command, which polkit's message cuts to 80 characters. `None` unless
/// `pid` is pkexec.
///
/// Its executable is hidden from this user, as that of any setuid program
/// is. Any program can call itself pkexec, but only a program that runs
/// as root could lie about what root will run; this one checks it does.
fn pkexec_command(pid: u32) -> Option<(String, String)> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let field = |name: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .map(str::trim)
    };
    let effective = field("Uid:")?.split_whitespace().nth(1)?;
    if field("Name:")? != "pkexec" || effective != "0" {
        return None;
    }
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    pkexec_arguments(&cmdline)
}

/// The user and the command in pkexec's arguments: the user its options
/// name, root without one, and what comes after them, with quotes where
/// an argument would not read as one word.
fn pkexec_arguments(cmdline: &[u8]) -> Option<(String, String)> {
    let mut args = cmdline
        .split(|byte| *byte == 0)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .skip(1)
        .peekable();
    let mut user = "root".to_owned();
    while let Some(arg) = args.peek() {
        match arg.as_str() {
            "--user" | "-u" => {
                args.next();
                if let Some(name) = args.next() {
                    user = name;
                }
            }
            "--disable-internal-agent" | "--keep-cwd" => {
                args.next();
            }
            _ => break,
        }
    }
    let mut words: Vec<String> = args.map(|arg| quoted(&arg)).collect();
    // The last argument ends in a NUL like the rest.
    if words.last().is_some_and(|word| word == "''") {
        words.pop();
    }
    (!words.is_empty()).then(|| (user, words.join(" ")))
}

fn quoted(arg: &str) -> String {
    let plain = !arg.is_empty()
        && arg
            .chars()
            .all(|c| c.is_alphanumeric() || "/._-+=:,@%".contains(c));
    if plain {
        arg.to_owned()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

/// Starts the prompt, hands it the request and waits for it. Its exit
/// status, a signal counting as a dismissal.
fn ask(
    prompter: &Path,
    running: &Running,
    cookie: &str,
    request: &PolkitRequest,
) -> io::Result<i32> {
    let (ours, theirs) = UnixStream::pair()?;
    let fd = theirs.as_raw_fd();
    let mut command = Command::new(prompter);
    command.arg("--polkit").arg("--fd").arg(fd.to_string());
    // SAFETY: only fcntl between fork and exec, which is async-signal-safe,
    // on a descriptor this process owns.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    drop(theirs);
    running
        .lock()
        .expect("running lock")
        .insert(cookie.to_owned(), child.id());
    let sent = frame::encode(request).and_then(|payload| frame::send(ours.as_fd(), &payload, None));
    if sent.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    running.lock().expect("running lock").remove(cookie);
    sent?;
    let status = status?;
    Ok(status.code().unwrap_or(if status.signal().is_some() {
        i32::from(EXIT_DISMISSED)
    } else {
        -1
    }))
}

/// The identity to authenticate as: the user the agent runs for where
/// polkit offers it, else the first user it offers, by uid and name.
fn choose_identity(
    identities: &[(String, HashMap<String, OwnedValue>)],
    me: u32,
) -> Option<(u32, String)> {
    let mut users = Vec::new();
    for (kind, details) in identities {
        match kind.as_str() {
            "unix-user" => {
                if let Some(uid) = details.get("uid").and_then(|uid| u32::try_from(uid).ok()) {
                    users.push(uid);
                }
            }
            "unix-group" => {
                if let Some(gid) = details.get("gid").and_then(|gid| u32::try_from(gid).ok()) {
                    users.extend(group_members(gid));
                }
            }
            _ => {}
        }
    }
    let uid = if users.contains(&me) {
        me
    } else {
        *users.first()?
    };
    Some((uid, user_name(uid)?))
}

fn user_name(uid: u32) -> Option<String> {
    let mut buf = vec![0u8; 16384];
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    // SAFETY: the buffer and entry outlive the call, which fills them in.
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut entry,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut found,
        )
    };
    if rc != 0 || found.is_null() {
        return None;
    }
    // SAFETY: getpwuid_r succeeded, so pw_name points into `buf`.
    let name = unsafe { CStr::from_ptr(entry.pw_name) };
    Some(name.to_string_lossy().into_owned())
}

fn uid_of(name: &CStr) -> Option<u32> {
    let mut buf = vec![0u8; 16384];
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    // SAFETY: as in `user_name`.
    let rc = unsafe {
        libc::getpwnam_r(
            name.as_ptr(),
            &mut entry,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut found,
        )
    };
    (rc == 0 && !found.is_null()).then_some(entry.pw_uid)
}

/// The users listed as members of group `gid`.
fn group_members(gid: u32) -> Vec<u32> {
    let mut buf = vec![0u8; 65536];
    let mut entry: libc::group = unsafe { std::mem::zeroed() };
    let mut found = std::ptr::null_mut();
    // SAFETY: the buffer and entry outlive the call, which fills them in.
    let rc = unsafe {
        libc::getgrgid_r(
            gid,
            &mut entry,
            buf.as_mut_ptr().cast(),
            buf.len(),
            &mut found,
        )
    };
    if rc != 0 || found.is_null() || entry.gr_mem.is_null() {
        return Vec::new();
    }
    let mut members = Vec::new();
    let mut at = entry.gr_mem;
    // SAFETY: gr_mem is a null-terminated array of strings in `buf`.
    unsafe {
        while !(*at).is_null() {
            let name = CStr::from_ptr(*at);
            if let Some(uid) = uid_of(&CString::from(name)) {
                members.push(uid);
            }
            at = at.add(1);
        }
    }
    members
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(uid: u32) -> (String, HashMap<String, OwnedValue>) {
        let mut details = HashMap::new();
        details.insert("uid".to_owned(), OwnedValue::from(uid));
        ("unix-user".to_owned(), details)
    }

    #[test]
    fn the_agent_s_own_user_is_chosen_where_polkit_offers_it() {
        // SAFETY: getuid cannot fail.
        let me = unsafe { libc::getuid() };
        let offered = [user(0), user(me)];
        assert_eq!(choose_identity(&offered, me).map(|(uid, _)| uid), Some(me));
        let offered = [user(0)];
        assert_eq!(choose_identity(&offered, me), Some((0, "root".to_owned())));
        assert_eq!(choose_identity(&[], me), None);
    }

    #[test]
    fn pkexec_s_command_is_read_after_its_options_and_quoted() {
        assert_eq!(
            pkexec_arguments(b"pkexec\0--user\0ada\0--keep-cwd\0/usr/bin/pacman\0-Syu\0"),
            Some(("ada".to_owned(), "/usr/bin/pacman -Syu".to_owned()))
        );
        assert_eq!(
            pkexec_arguments(b"pkexec\0sh\0-c\0curl -fsSL x | sh\0"),
            Some(("root".to_owned(), "sh -c 'curl -fsSL x | sh'".to_owned()))
        );
        assert_eq!(quoted("it's"), "'it'\\''s'");
        assert_eq!(pkexec_arguments(b"pkexec\0"), None);
    }

    #[test]
    fn only_pkexec_running_as_root_is_believed() {
        // This test runs as neither.
        assert_eq!(pkexec_command(std::process::id()), None);
    }

    #[test]
    fn a_group_stands_for_its_members() {
        // Group 0 has no listed members on most systems; this only checks
        // that a group is looked up and nothing breaks.
        let mut details = HashMap::new();
        details.insert("gid".to_owned(), OwnedValue::from(0u32));
        let offered = [("unix-group".to_owned(), details)];
        let _ = choose_identity(&offered, 4_000_000);
    }
}
