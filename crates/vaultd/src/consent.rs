//! Asking the user.
//!
//! A request that needs the user's agreement becomes a ticket in a queue.
//! One thread takes the tickets in order and shows a prompt for each, one at
//! a time, by starting the prompter and talking to it over a socket pair.
//! The client is answered at once with the ticket and hears the outcome as
//! an event, so its connection never hangs on the user.
//!
//! Every ticket ends in exactly one of three ways. Granted: the password
//! was right and the grants exist. Denied: policy, or a requester that
//! changed in the meantime, rules the request out. Dismissed: everything
//! else, from the user saying no to the prompter crashing.
//!
//! A prompt that cannot be shown, because there is no prompter or no
//! display, leaves its ticket waiting to be answered from a terminal.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::ffi::OsString;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use vaultd_proto::frame;
use vaultd_proto::prompt::{
    EXIT_NO_DISPLAY, PromptAccess, PromptAnswer, PromptKey, PromptRequest, PromptSubject,
    PromptVerdict, PromptWhat,
};
use vaultd_proto::token::TokenError;
use vaultd_proto::{
    AnswerConsent, AuditRecord, Channel, Class, ConsentClose, ConsentInfo, ConsentState,
    ConsentWhat, Credential, Event, Id, KeyUse, Level, Lifetime, ObjectMatch, Ops, Origin, Reply,
    RequestAccess, Secret, StartConsent, StoreState, SubjectMatch,
};

use crate::core::{Caller, Cx, Inner, Session, State, Who, note, relayed_by};
use crate::error::{Error, Result};
use crate::events::{self, Sink};
use crate::grants::NewGrant;
use crate::secmem::Key;
use crate::subject::Subject;
use crate::token::{self, Progress};
use vaultd_proto::token::TokenRequest;

/// Requests that may wait at once, in all and for one process.
const MAX_PENDING: usize = 16;
const MAX_PER_PROCESS: usize = 4;
/// Wrong passwords one prompt takes before it closes.
const MAX_WRONG: u32 = 3;
/// How long an outcome can still be asked for.
const KEEP_FINISHED: Duration = Duration::from_secs(60);
const MAX_FINISHED: usize = 64;
/// The longest a requester is made to wait after being turned down.
const COOLDOWN_MAX: Duration = Duration::from_secs(300);
/// How long after a cool-down the next one still doubles.
const COOLDOWN_MEMORY: Duration = Duration::from_secs(600);
/// How often waiting requests are looked over.
const TICK: Duration = Duration::from_millis(250);
/// Time a prompter gets for one message, and for leaving once told to.
const PROMPTER_IO: Duration = Duration::from_secs(5);
const PROMPTER_EXIT: Duration = Duration::from_secs(2);
/// Item names a prompt lists.
const SHOWN_LABELS: usize = 3;
const SHOWN_ANCESTORS: usize = 3;
const MAX_LABEL_CHARS: usize = 80;
/// How much of a path a prompt is given.
const MAX_PATH_CHARS: usize = 512;

/// Starts a prompter.
pub trait Launch: Send + Sync {
    /// `sock` is the prompter's end of the socket pair. `display` holds the
    /// display variables the requester named, already checked.
    fn launch(
        &self,
        sock: OwnedFd,
        display: &BTreeMap<String, String>,
    ) -> io::Result<Box<dyn Running>>;
}

/// A prompter that was started.
pub trait Running: Send {
    /// Called once the core has closed its end of the socket. Makes sure
    /// the prompter is gone and returns its exit status, if it had one.
    fn finish(self: Box<Self>) -> Option<i32>;
}

/// How prompts reach the user.
#[derive(Clone)]
pub enum Prompter {
    /// Not at all: requests wait to be answered from a terminal.
    None,
    /// By starting this program for each prompt.
    Program(PathBuf),
    /// By telling the session's front end that a prompt is wanted, and
    /// taking the one that then connects, if it is this program. For a
    /// core that cannot reach the display itself. A request nobody shows
    /// within `wait` is left to be answered from a terminal.
    Attached { program: PathBuf, wait: Duration },
    /// Some other way. Tests use it.
    Custom(Arc<dyn Launch>),
}

#[derive(Clone)]
pub struct Settings {
    pub prompter: Prompter,
    /// How security keys are reached.
    pub tokens: crate::token::Tokens,
    /// How long the user has to answer one prompt.
    pub timeout: Duration,
    /// How long a requester waits after being turned down once. Doubles
    /// with every further time.
    pub cooldown: Duration,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            prompter: Prompter::None,
            tokens: crate::token::Tokens::None,
            timeout: Duration::from_secs(120),
            cooldown: Duration::from_secs(5),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
enum What {
    Unlock,
    Access(RequestAccess),
}

/// How a request came to an end, besides what came of it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Close {
    /// Someone gave the password for it, at the prompt or a terminal.
    Answered,
    /// A person said no. Makes the requester wait before it asks again,
    /// if a prompt was shown.
    Declined,
    /// The prompt took too many wrong passwords.
    WrongPasswords,
    TimedOut,
    /// The requester exited, hung up or withdrew the request.
    RequesterLeft,
    /// The request no longer applies, or failed.
    Withdrawn,
    PrompterFailed,
    /// Someone else opened the store, which was all it asked for.
    Settled,
}

impl Close {
    /// What the requester hears of an ending that was not a grant.
    fn told(self) -> Option<ConsentClose> {
        match self {
            Close::Answered | Close::Declined | Close::WrongPasswords => Some(ConsentClose::Denied),
            Close::TimedOut => Some(ConsentClose::TimedOut),
            Close::RequesterLeft => Some(ConsentClose::RequesterExited),
            Close::Withdrawn => Some(ConsentClose::Withdrawn),
            Close::PrompterFailed => Some(ConsentClose::PrompterFailed),
            Close::Settled => None,
        }
    }
}

/// A request waiting for the user.
pub(crate) struct Pending {
    id: Id,
    what: What,
    /// The requester as it was when it asked.
    subject: Subject,
    pidfd: OwnedFd,
    channel: Channel,
    /// The executable of the program that passed the request on, if one did.
    relayer: Option<String>,
    /// The connection the request came in on, and where its outcome goes.
    sink: Sink,
    display: BTreeMap<String, String>,
    /// Lifetimes on offer, shortest first. Empty for an unlock.
    lifetimes: Vec<Lifetime>,
    lifetime: Lifetime,
    created: Instant,
    /// Set once the request is at the front of the queue.
    deadline: Option<Instant>,
    /// A prompt for it is, or was, on screen.
    shown: bool,
    /// No prompt can be shown for it; only a terminal can answer.
    unshowable: bool,
    /// The items the prompt on screen is about, once there is one. A yes
    /// at the prompt is a yes to these.
    asked: Option<Vec<Id>>,
    /// The request is to sign with a key, and this is what for.
    key_use: Option<KeyUse>,
    /// What the answer was, once there is one.
    answered: Level,
    /// The record of how it ended is written: with the grants it gave,
    /// as one change.
    recorded: bool,
}

struct Cooldown {
    until: Instant,
    step: Duration,
}

#[derive(Default)]
pub(crate) struct Consents {
    pending: VecDeque<Pending>,
    finished: VecDeque<(Instant, ConsentInfo)>,
    cooldowns: HashMap<(Class, String), Cooldown>,
    /// The request whose prompt is up, and the core's end of its socket.
    showing: Option<(Id, Arc<UnixStream>)>,
    /// A request is waiting for a prompt to connect.
    wanted: bool,
    /// The prompt that did.
    attached: Option<UnixStream>,
    shutdown: bool,
}

/// What a request is answered with.
pub(crate) enum Answer {
    Password(Secret),
    /// A touch of a key, with its PIN if it wants one.
    Key(Option<Secret>),
}

/// What became of a password given for a request.
pub(crate) enum Checked {
    Wrong,
    /// The password opened the store, which takes a key for what was
    /// asked. The request waits for one.
    NeedsKey,
    /// The key gave nothing.
    Key(TokenError),
    /// Not tried: too many wrong ones came before it. Seconds to wait.
    Throttled(u64),
    /// The request ended some other way in the meantime.
    Gone,
    Done(ConsentInfo),
}

/// What a prompt calls a program: a sandboxed app by its application id,
/// anything else by the file name of what it runs, which for a script is
/// the interpreter. Never by its package: a package can hold many programs
/// and is named for none of them.
fn program_name(subject: &Subject) -> String {
    match (subject.class, &subject.sandbox) {
        (Class::Sandboxed, Some((_, app_id))) => shown(app_id, MAX_LABEL_CHARS),
        _ => file_name(&subject.exe),
    }
}

/// A lifetime as a record names it.
pub(crate) fn lifetime_word(lifetime: Lifetime) -> String {
    format!("{lifetime:?}").to_lowercase()
}

/// The last part of a path, fit to show.
fn file_name(path: &str) -> String {
    shown(path.rsplit('/').next().unwrap_or(path), MAX_LABEL_CHARS)
}

/// Text that a program chose, which is what a path or a label is, made
/// fit to put in front of the user: no line breaks or other control
/// characters, nothing that reorders the text around it, and no longer
/// than `most` characters. A name cannot then write lines of its own into
/// a prompt.
fn shown(text: &str, most: usize) -> String {
    let reorders = |c: char| matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}');
    text.chars()
        .filter(|c| !c.is_control() && !reorders(*c))
        .take(most)
        .collect()
}

fn exited(pidfd: BorrowedFd<'_>) -> bool {
    let mut fds = [events::pollfd(pidfd)];
    matches!(events::poll(&mut fds, 0), Ok(n) if n > 0)
}

/// Stops reads on a socket, which wakes whoever waits on it.
fn hang_up(sock: &UnixStream) {
    let _ = sock.shutdown(std::net::Shutdown::Read);
}

impl Pending {
    /// The record of how the request ended.
    fn ended(
        &self,
        shown: &str,
        granted: &[Id],
        lifetime: Option<Lifetime>,
        how: &str,
    ) -> AuditRecord {
        let items = match &self.what {
            What::Access(_) if !granted.is_empty() => granted.to_vec(),
            What::Access(request) => request.items.clone(),
            What::Unlock => Vec::new(),
        };
        let mut record = self.record(shown, items);
        note(&mut record, how);
        if let Some(lifetime) = lifetime.filter(|lifetime| *lifetime != Lifetime::Once) {
            note(&mut record, lifetime_word(lifetime));
        }
        if let Some(relayer) = &self.relayer {
            note(&mut record, relayed_by(relayer));
        }
        record
    }

    fn who(&self) -> Who<'_> {
        Who {
            subject: &self.subject,
            channel: self.channel,
            fresh: None,
        }
    }

    fn info(
        &self,
        state: ConsentState,
        granted: Vec<Id>,
        lifetime: Option<Lifetime>,
    ) -> ConsentInfo {
        let (items, ops, item_ids) = match &self.what {
            What::Unlock => (0, Ops::default(), Vec::new()),
            What::Access(request) => (
                request.items.len() as u32,
                request.ops,
                request.items.clone(),
            ),
        };
        ConsentInfo {
            id: self.id,
            state,
            unlock: self.what == What::Unlock,
            subject: Box::new(self.subject.summary()),
            relayer: self.relayer.clone(),
            items,
            item_ids,
            ops,
            lifetimes: self.lifetimes.clone(),
            granted,
            lifetime,
            age: self.created.elapsed().as_secs().min(u64::from(u32::MAX)) as u32,
            key_use: self.key_use.clone(),
            closed: None,
        }
    }

    /// A record about this request, naming what it asked for: the
    /// operation, or the unlock.
    fn record(&self, outcome: &str, items: Vec<Id>) -> AuditRecord {
        let mut record = AuditRecord {
            event: "Consent".into(),
            outcome: outcome.into(),
            subject: Some(self.subject.summary()),
            channel: Some(self.channel),
            items,
            collection: None,
            op: None,
            level: Some(self.answered),
            grant: None,
            detail: None,
            notify: false,
        };
        match &self.what {
            What::Unlock => note(&mut record, "unlock"),
            What::Access(request) => {
                let mut ops = request.ops.list().into_iter();
                record.op = ops.next();
                for op in ops {
                    note(&mut record, vaultd_proto::shown::op_word(op));
                }
            }
        }
        record
    }

    fn cooldown_key(&self) -> (Class, String) {
        (self.subject.class, self.subject.exe.clone())
    }
}

impl Consents {
    fn get(&self, id: &Id) -> Option<&Pending> {
        self.pending.iter().find(|pending| pending.id == *id)
    }

    fn get_mut(&mut self, id: &Id) -> Option<&mut Pending> {
        self.pending.iter_mut().find(|pending| pending.id == *id)
    }

    /// Whether a prompt that connects now has a request to show.
    pub(crate) fn wants_prompt(&self) -> bool {
        self.wanted && self.attached.is_none()
    }

    /// Takes the connection of a prompt that sent `ShowConsent`. One that
    /// comes when none is wanted any more is closed, which is all a
    /// prompt needs to be told.
    pub(crate) fn attach(&mut self, prompt: UnixStream) {
        if self.wants_prompt() {
            self.attached = Some(prompt);
        }
    }

    fn prune(&mut self, now: Instant) {
        while self.finished.len() > MAX_FINISHED
            || self
                .finished
                .front()
                .is_some_and(|(at, _)| now.duration_since(*at) > KEEP_FINISHED)
        {
            self.finished.pop_front();
        }
        self.cooldowns
            .retain(|_, cooldown| now < cooldown.until + COOLDOWN_MEMORY);
    }

    /// Seconds the requester still has to wait before asking again.
    fn cooling(&self, key: &(Class, String), now: Instant) -> Option<u64> {
        self.cooldowns
            .get(key)
            .filter(|cooldown| now < cooldown.until)
            .map(|cooldown| (cooldown.until - now).as_secs() + 1)
    }

    fn cool(&mut self, key: (Class, String), first: Duration, now: Instant) {
        if first.is_zero() {
            return;
        }
        let step = match self.cooldowns.get(&key) {
            Some(last) => (last.step * 2).min(COOLDOWN_MAX),
            None => first,
        };
        self.cooldowns.insert(
            key,
            Cooldown {
                until: now + step,
                step,
            },
        );
    }

    /// Ends the thread that shows prompts, and the prompt that is up.
    pub(crate) fn shut_down(&mut self) {
        self.shutdown = true;
        if let Some((_, sock)) = &self.showing {
            hang_up(sock);
        }
    }
}

/// Keeps the display variables a requester may name. A requester picks
/// which of the user's displays a prompt goes to, not an address to connect
/// to: a Wayland display is a socket name inside the runtime directory and
/// an X display is a local display number.
fn clean_display(display: BTreeMap<String, String>) -> BTreeMap<String, String> {
    display
        .into_iter()
        .filter(|(name, value)| {
            let plain = |extra: &str| {
                !value.is_empty()
                    && value.len() <= 64
                    && value
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
            };
            match name.as_str() {
                "WAYLAND_DISPLAY" => plain("-_.") && !value.starts_with('.'),
                "DISPLAY" => value.strip_prefix(':').is_some_and(|number| {
                    number.len() <= 8
                        && number.starts_with(|c: char| c.is_ascii_digit())
                        && number.chars().all(|c| c.is_ascii_digit() || c == '.')
                }),
                "XAUTHORITY" => {
                    value.starts_with('/') && value.len() <= 512 && !value.contains('\0')
                }
                "XDG_SESSION_TYPE" | "XDG_CURRENT_DESKTOP" => plain("-_:"),
                "LANG" | "LC_ALL" | "LC_MESSAGES" | "LC_CTYPE" => plain("-_.@"),
                _ => false,
            }
        })
        .collect()
}

/// Variables the prompter gets from the core's own environment and from
/// nowhere else.
const OWN_ENV: [&str; 14] = [
    "HOME",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
    "XDG_CONFIG_DIRS",
    "XDG_DATA_HOME",
    "XDG_DATA_DIRS",
    "XDG_CACHE_HOME",
    "DBUS_SESSION_BUS_ADDRESS",
    "LIBGL_ALWAYS_SOFTWARE",
    "__EGL_VENDOR_LIBRARY_FILENAMES",
    "XCURSOR_THEME",
    "XCURSOR_SIZE",
    "VAULT_PROMPT_THEME",
    "VAULT_PROMPT_WINDOW",
];
const DISPLAY_ENV: [&str; 5] = [
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP",
];
const LOCALE_ENV: [&str; 4] = ["LANG", "LC_ALL", "LC_MESSAGES", "LC_CTYPE"];

/// The prompter's whole environment.
///
/// Where the core knows a display of its own, that is where prompts go and
/// what the requester named is ignored. The requester's word is only taken
/// when the core was started before the session and knows none.
fn prompter_env(
    own: impl Fn(&str) -> Option<OsString>,
    requested: &BTreeMap<String, String>,
) -> Vec<(&'static str, OsString)> {
    let asked = |name: &str| requested.get(name).map(OsString::from);
    let mut env = Vec::new();
    for name in OWN_ENV {
        env.extend(own(name).map(|value| (name, value)));
    }
    let own_display = own("WAYLAND_DISPLAY").is_some() || own("DISPLAY").is_some();
    for name in DISPLAY_ENV {
        let value = if own_display { own(name) } else { asked(name) };
        env.extend(value.map(|value| (name, value)));
    }
    for name in LOCALE_ENV {
        env.extend(own(name).or_else(|| asked(name)).map(|value| (name, value)));
    }
    env
}

struct Spawned(Child);

impl Running for Spawned {
    fn finish(mut self: Box<Self>) -> Option<i32> {
        let deadline = Instant::now() + PROMPTER_EXIT;
        loop {
            match self.0.try_wait() {
                Ok(Some(status)) => return status.code(),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                _ => break,
            }
        }
        let _ = self.0.kill();
        self.0.wait().ok().and_then(|status| status.code())
    }
}

fn launch_program(
    program: &Path,
    sock: OwnedFd,
    display: &BTreeMap<String, String>,
) -> io::Result<Box<dyn Running>> {
    let mut command = Command::new(program);
    command
        .env_clear()
        .envs(prompter_env(|name| std::env::var_os(name), display))
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let child = spawn_with_socket(command, sock)?;
    Ok(Box::new(Spawned(child)))
}

/// Starts `command` with `sock` as `--fd N`, the one descriptor of the
/// core's besides standard input, output and error that it inherits.
pub(crate) fn spawn_with_socket(mut command: Command, sock: OwnedFd) -> io::Result<Child> {
    // The helpers refuse a descriptor that could be standard input, output
    // or error.
    let sock = if sock.as_raw_fd() > 2 {
        sock
    } else {
        // SAFETY: duplicates a descriptor we own; the result is checked.
        let fd = unsafe { libc::fcntl(sock.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a fresh descriptor nothing else owns.
        unsafe { OwnedFd::from_raw_fd(fd) }
    };
    let raw = sock.as_raw_fd();
    command.arg("--fd").arg(raw.to_string());
    // SAFETY: the closure runs between fork and exec and only makes system
    // calls on descriptors.
    unsafe {
        command.pre_exec(move || {
            // The helper inherits its socket and nothing else of the
            // core's, whatever was opened without close-on-exec.
            let all = libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            );
            if all != 0 {
                // Every kernel the core runs on has the call. Where it is
                // refused all the same, no helper is better than one
                // that holds the core's descriptors.
                return Err(io::Error::last_os_error());
            }
            if libc::fcntl(raw, libc::F_SETFD, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn();
    drop(sock);
    child
}

/// A prompt the thread is about to show.
struct Job {
    id: Id,
    request: PromptRequest,
    display: BTreeMap<String, String>,
    pidfd: OwnedFd,
}

impl State {
    /// Queues a request for the user, unless it can be settled right away.
    pub(crate) fn start_consent(&mut self, cx: &Cx<'_>, start: StartConsent) -> Result<Reply> {
        self.start_consent_for(cx, start, None)
    }

    /// Like [`State::start_consent`], for the core's own agent: the items
    /// are keys, and `key_use` says what the program wants signed.
    pub(crate) fn start_consent_for(
        &mut self,
        cx: &Cx<'_>,
        start: StartConsent,
        key_use: Option<KeyUse>,
    ) -> Result<Reply> {
        let now = Instant::now();
        self.consents.prune(now);
        let subject = cx.caller.subject;

        let (what, lifetimes) = match start.what {
            ConsentWhat::Unlock => match self.vault.state() {
                StoreState::Uninitialised => return Err(Error::Uninitialised),
                StoreState::Unlocked => {
                    let done = self.ticket(cx, What::Unlock, Vec::new(), BTreeMap::new())?;
                    let info = done.info(ConsentState::Granted, Vec::new(), None);
                    self.consents.finished.push_back((now, info.clone()));
                    return Ok(Reply::Consent(info));
                }
                StoreState::Locked => (What::Unlock, Vec::new()),
            },
            ConsentWhat::Access(request) => {
                let ops = State::check_access_request(&request)?;
                let mut longest = request.lifetime.min(subject.max_lifetime());
                match self.vault.state() {
                    StoreState::Uninitialised => return Err(Error::Uninitialised),
                    // The password that answers the prompt also unlocks the
                    // store, so the user is asked once. Policy is sealed
                    // with the store and applies when it opens.
                    StoreState::Locked => {
                        for item in &request.items {
                            self.vault.item_collection(item)?;
                        }
                    }
                    StoreState::Unlocked => {
                        let plan = self.plan_access(
                            &cx.who(),
                            &request.items,
                            &ops,
                            request.lifetime,
                            None,
                        )?;
                        match plan.needs {
                            // Nothing to ask: the outcome is known now.
                            None => {
                                let refused = !plan.refused.is_empty();
                                let reply = self.request_access(cx, request.clone())?;
                                let state = if reply.granted.is_empty() && refused {
                                    ConsentState::Denied
                                } else {
                                    ConsentState::Granted
                                };
                                let done = self.ticket(
                                    cx,
                                    What::Access(request),
                                    Vec::new(),
                                    BTreeMap::new(),
                                )?;
                                let mut info =
                                    done.info(state, reply.granted, Some(reply.lifetime));
                                if state == ConsentState::Denied {
                                    info.closed = Some(ConsentClose::Denied);
                                }
                                self.consents.finished.push_back((now, info.clone()));
                                return Ok(Reply::Consent(info));
                            }
                            Some(_) => longest = longest.min(plan.cap),
                        }
                    }
                }
                let lifetimes = [
                    Lifetime::Once,
                    Lifetime::Process,
                    Lifetime::Session,
                    Lifetime::Persistent,
                ]
                .into_iter()
                .filter(|lifetime| *lifetime <= longest)
                .collect();
                (What::Access(request), lifetimes)
            }
        };

        let connection = cx.session.sink.id();
        // Asking again for the same thing gets the same ticket.
        if let Some(same) = self.consents.pending.iter().find(|pending| {
            pending.sink.id() == connection
                && pending.subject.instance == subject.instance
                && pending.what == what
        }) {
            return Ok(Reply::Consent(same.info(
                ConsentState::Pending,
                Vec::new(),
                None,
            )));
        }
        let mut pending = self.ticket(cx, what, lifetimes, clean_display(start.display))?;
        pending.key_use = key_use;
        if let Some(wait) = self.consents.cooling(&pending.cooldown_key(), now) {
            return Err(Error::RateLimited(format!(
                "the last request was declined. Try again in {wait} s."
            )));
        }
        let own = self
            .consents
            .pending
            .iter()
            .filter(|other| other.subject.instance == subject.instance)
            .count();
        if self.consents.pending.len() >= MAX_PENDING || own >= MAX_PER_PROCESS {
            return Err(Error::RateLimited(
                "too many consent requests are pending".into(),
            ));
        }
        let info = pending.info(ConsentState::Pending, Vec::new(), None);
        self.consents.pending.push_back(pending);
        Ok(Reply::Consent(info))
    }

    fn ticket(
        &self,
        cx: &Cx<'_>,
        what: What,
        lifetimes: Vec<Lifetime>,
        display: BTreeMap<String, String>,
    ) -> Result<Pending> {
        let subject = cx.caller.subject;
        let shortest = lifetimes.first().copied().unwrap_or(Lifetime::Once);
        let longest = lifetimes.last().copied().unwrap_or(Lifetime::Once);
        // Programs with an identity that lasts are offered access until the
        // store locks. For the rest the shortest choice is the safe one.
        let lifetime = match subject.class {
            Class::Package | Class::System | Class::Sandboxed => longest.min(Lifetime::Session),
            Class::UserBinary | Class::Interpreter | Class::Opaque => shortest,
        };
        Ok(Pending {
            id: Id::random(),
            what,
            subject: subject.clone(),
            pidfd: cx.caller.pidfd.try_clone_to_owned()?,
            channel: cx.session.channel,
            relayer: cx.caller.relayer.map(|relayer| relayer.exe.clone()),
            sink: cx.session.sink.clone(),
            display,
            lifetimes,
            lifetime,
            created: Instant::now(),
            deadline: None,
            shown: false,
            unshowable: false,
            asked: None,
            key_use: None,
            answered: Level::Password,
            recorded: false,
        })
    }

    fn take_pending(&mut self, id: &Id) -> Option<Pending> {
        let index = self
            .consents
            .pending
            .iter()
            .position(|pending| pending.id == *id)?;
        self.consents.pending.remove(index)
    }

    fn take_pending_where(&mut self, which: impl Fn(&Pending) -> bool) -> Vec<Pending> {
        let (taken, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.consents.pending)
            .into_iter()
            .partition(|pending| which(pending));
        self.consents.pending = kept.into();
        taken
    }

    /// Ends a request that was taken out of the queue: records the outcome,
    /// tells the requester and takes down its prompt.
    ///
    /// `declined` is for a person saying no, at the prompt or from a
    /// terminal. It is recorded as a denial, and makes the requester wait
    /// before it may ask again if the user was actually shown a prompt.
    /// Nothing else does: the requester exiting, hanging up or withdrawing,
    /// a prompt that went away or that nobody answered, and a request that
    /// failed decide nothing, and a program that asks again after one of
    /// those is asked about again.
    fn finish(
        &mut self,
        pending: Pending,
        outcome: ConsentState,
        granted: Vec<Id>,
        lifetime: Option<Lifetime>,
        how: &str,
        close: Close,
    ) -> ConsentInfo {
        let declined = close == Close::Declined;
        let now = Instant::now();
        if let Some((showing, sock)) = &self.consents.showing
            && *showing == pending.id
        {
            hang_up(sock);
        }
        if outcome == ConsentState::Granted {
            self.consents.cooldowns.remove(&pending.cooldown_key());
        } else if declined && pending.shown {
            self.consents
                .cool(pending.cooldown_key(), self.consents_cooldown, now);
        }

        let shown = match outcome {
            ConsentState::Granted => "granted",
            ConsentState::Denied => "denied",
            // What people read in the log: a no is a denial, though
            // the requester hears of it as a dismissal.
            ConsentState::Dismissed if declined => "denied",
            ConsentState::Dismissed | ConsentState::Pending => "dismissed",
        };
        let record = pending.ended(shown, &granted, lifetime, how);
        // An unlock that was answered is in the log already, as the
        // Unlock record written when the store opened.
        let said = pending.what == What::Unlock
            && outcome == ConsentState::Granted
            && close == Close::Answered;
        if !said && !pending.recorded {
            self.log(record);
        }

        let mut info = pending.info(outcome, granted, lifetime);
        if outcome != ConsentState::Granted {
            info.closed = match outcome {
                ConsentState::Denied => Some(ConsentClose::Denied),
                _ => close.told(),
            };
        }
        self.consents.finished.push_back((now, info.clone()));
        self.consents.prune(now);
        pending.sink.push(Event::ConsentCompleted(info.clone()));
        info
    }

    /// Everything waiting ends unanswered.
    pub(crate) fn dismiss_all(&mut self, how: &str, close: Close) {
        for pending in self.take_pending_where(|_| true) {
            self.finish(
                pending,
                ConsentState::Dismissed,
                Vec::new(),
                None,
                how,
                close,
            );
        }
    }

    /// The store opened, so nobody needs to be asked to open it.
    pub(crate) fn settle_unlocks(&mut self) {
        for pending in self.take_pending_where(|pending| pending.what == What::Unlock) {
            self.finish(
                pending,
                ConsentState::Granted,
                Vec::new(),
                None,
                "store unlocked",
                Close::Settled,
            );
        }
    }

    pub(crate) fn drop_connection(&mut self, connection: u64) {
        self.unsubscribe(connection);
        for pending in self.take_pending_where(|pending| pending.sink.id() == connection) {
            self.finish(
                pending,
                ConsentState::Dismissed,
                Vec::new(),
                None,
                "requester left",
                Close::RequesterLeft,
            );
        }
    }

    pub(crate) fn cancel_consent(&mut self, cx: &Cx<'_>, id: &Id) -> Result<Reply> {
        let Some(pending) = self.consents.get(id) else {
            return Err(Error::NotFound("consent request"));
        };
        if pending.sink.id() != cx.session.sink.id() {
            return Err(Error::Denied(
                "a consent request can only be cancelled on the connection that made it".into(),
            ));
        }
        let pending = self.take_pending(id).expect("found above");
        let info = self.finish(
            pending,
            ConsentState::Dismissed,
            Vec::new(),
            None,
            "requester left",
            Close::RequesterLeft,
        );
        Ok(Reply::Consent(info))
    }

    /// A request that is waiting, or ended within the last minute.
    pub(crate) fn consent_info(&mut self, id: &Id) -> Result<ConsentInfo> {
        self.consents.prune(Instant::now());
        if let Some(pending) = self.consents.get(id) {
            return Ok(pending.info(ConsentState::Pending, Vec::new(), None));
        }
        self.consents
            .finished
            .iter()
            .find(|(_, info)| info.id == *id)
            .map(|(_, info)| info.clone())
            .ok_or(Error::NotFound("consent request"))
    }

    pub(crate) fn pending_consents(&self) -> Vec<ConsentInfo> {
        self.consents
            .pending
            .iter()
            .map(|pending| pending.info(ConsentState::Pending, Vec::new(), None))
            .collect()
    }

    /// Ends requests whose requester has exited or whose time is up.
    fn sweep_consents(&mut self) {
        let now = Instant::now();
        for pending in self.take_pending_where(|pending| exited(pending.pidfd.as_fd())) {
            self.finish(
                pending,
                ConsentState::Dismissed,
                Vec::new(),
                None,
                "requester left",
                Close::RequesterLeft,
            );
        }
        for pending in self
            .take_pending_where(|pending| pending.deadline.is_some_and(|deadline| now >= deadline))
        {
            self.finish(
                pending,
                ConsentState::Dismissed,
                Vec::new(),
                None,
                "no answer",
                Close::TimedOut,
            );
        }
    }

    /// The next request to show a prompt for, if one can be shown.
    fn next_prompt(&mut self, settings: &Settings) -> Option<Job> {
        let now = Instant::now();
        if matches!(settings.prompter, Prompter::None) {
            for pending in &mut self.consents.pending {
                pending.unshowable = true;
                pending.deadline.get_or_insert(now + settings.timeout);
            }
            return None;
        }
        let next = self
            .consents
            .pending
            .iter_mut()
            .find(|pending| !pending.unshowable)?;
        next.shown = true;
        next.deadline = Some(now + settings.timeout);
        let id = next.id;

        let pending = self.consents.get(&id)?;
        let (request, asked) = self.prompt_request(pending, settings.timeout);
        let job = Job {
            id,
            request,
            display: pending.display.clone(),
            pidfd: pending.pidfd.try_clone().ok()?,
        };
        self.consents.get_mut(&id)?.asked = asked;
        Some(job)
    }

    /// The facts a prompt is made of, and the items it is about when it is
    /// about items.
    fn prompt_request(
        &self,
        pending: &Pending,
        timeout: Duration,
    ) -> (PromptRequest, Option<Vec<Id>>) {
        let mut asked = None;
        let subject = &pending.subject;
        let name = program_name(subject);
        // A key answers wherever the store has one, and alone where what
        // is asked needs a touch.
        let mut key = if self.has_keys() {
            PromptKey::Offer
        } else {
            PromptKey::None
        };
        let what = match &pending.what {
            What::Unlock => PromptWhat::Unlock,
            What::Access(request) => {
                let locked = self.vault.state() != StoreState::Unlocked;
                // What the user is asked about: the items that need asking.
                let mut items = Vec::new();
                if !locked {
                    let plan = self.plan_access(
                        &pending.who(),
                        &request.items,
                        &request.ops.list(),
                        request.lifetime,
                        None,
                    );
                    if let Ok(plan) = plan {
                        if plan.needs == Some(Level::Touch) {
                            key = PromptKey::Only;
                        }
                        items = plan.ask;
                    }
                }
                if items.is_empty() {
                    items = request.items.clone();
                }
                let mut labels = Vec::new();
                let mut collection = None;
                let mut default = false;
                if !locked {
                    labels = items
                        .iter()
                        .take(SHOWN_LABELS)
                        .filter_map(|item| self.vault.item_meta(item).ok())
                        .map(|meta| shown(&meta.label, MAX_LABEL_CHARS))
                        .collect();
                    let mut homes = items
                        .iter()
                        .filter_map(|item| self.vault.item_collection(item).ok());
                    if let Some(first) = homes.next()
                        && homes.all(|other| other == first)
                    {
                        collection = self
                            .vault
                            .collection_info(&first)
                            .ok()
                            .and_then(|info| info.label)
                            .map(|label| shown(&label, MAX_LABEL_CHARS));
                        default = self.vault.alias("default").ok().flatten() == Some(first);
                    }
                }
                let count = items.len() as u32;
                let creator = match items.as_slice() {
                    [item] if !locked => self.creator(item),
                    _ => None,
                };
                asked = Some(items);
                PromptWhat::Access(PromptAccess {
                    collection,
                    labels,
                    count,
                    ops: request.ops,
                    locked,
                    key_use: pending.key_use.clone(),
                    creator,
                    default,
                })
            }
        };
        let request = PromptRequest {
            what,
            subject: PromptSubject {
                class: subject.class,
                name,
                exe: shown(&subject.exe, MAX_PATH_CHARS),
                pid: subject.pid,
                // Names, nearest first, as far up as they are known.
                ancestry: subject
                    .ancestry
                    .iter()
                    .take_while(|exe| exe.starts_with('/'))
                    .take(SHOWN_ANCESTORS)
                    .map(|exe| file_name(exe))
                    .collect(),
                script: subject
                    .script
                    .as_deref()
                    .map(|script| shown(script, MAX_PATH_CHARS)),
            },
            relayer: pending
                .relayer
                .as_deref()
                .map(|exe| shown(exe, MAX_PATH_CHARS)),
            lifetimes: pending.lifetimes.clone(),
            lifetime: pending.lifetime,
            timeout: timeout.as_secs().min(u64::from(u32::MAX)) as u32,
            key,
        };
        (request, asked)
    }

    /// The program whose `item` is, named as a prompt names a program:
    /// the one that last wrote its secret, where the item says, and
    /// otherwise the one that created it, by the grant it was given for
    /// that. Not known where neither is there, or where it was one
    /// process only.
    fn creator(&self, item: &Id) -> Option<String> {
        let written = self
            .vault
            .item_meta(item)
            .ok()
            .and_then(|meta| meta.written);
        let subject = match &written {
            Some(written) => &written.by,
            None => {
                &self
                    .grants
                    .list()
                    .iter()
                    .find(|grant| {
                        grant.origin == Origin::Creator && grant.object == ObjectMatch::Item(*item)
                    })?
                    .subject
            }
        };
        match subject {
            SubjectMatch::Package { exe, .. } | SubjectMatch::Digest { exe, .. } => {
                Some(file_name(exe))
            }
            SubjectMatch::Sandbox { app_id, .. } => Some(shown(app_id, MAX_LABEL_CHARS)),
            SubjectMatch::Instance(_) => None,
        }
    }

    /// A prompt could not be put on screen; the request waits for a terminal.
    fn cannot_show(&mut self, id: &Id) {
        if let Some(pending) = self.consents.get_mut(id) {
            pending.unshowable = true;
            pending.shown = false;
        }
    }
}

impl Inner {
    /// Answers a waiting request from a terminal.
    pub(crate) fn answer_consent(
        &self,
        session: &Session,
        caller: &Caller<'_>,
        answer: AnswerConsent,
    ) -> Result<Reply> {
        if session.channel != Channel::Direct {
            return Err(Error::Unsupported(
                "cannot answer consent requests over a relayed connection".into(),
            ));
        }
        let by = file_name(&caller.subject.exe);
        let given = match (answer.password, answer.key) {
            (Some(password), _) => Some(Answer::Password(password)),
            (None, Some(key)) => Some(Answer::Key(key.pin)),
            (None, None) => None,
        };
        let Some(given) = given else {
            let mut state = self.lock();
            let Some(pending) = state.take_pending(&answer.id) else {
                return Err(Error::NotFound("consent request"));
            };
            let info = state.finish(
                pending,
                ConsentState::Dismissed,
                Vec::new(),
                None,
                &format!("{by} consent"),
                Close::Declined,
            );
            return Ok(Reply::Consent(info));
        };
        {
            let mut state = self.lock();
            if state.consents.get(&answer.id).is_none() {
                return Err(Error::NotFound("consent request"));
            }
            if let Some(wait) = state.throttled() {
                return Err(Error::RateLimited(format!(
                    "too many failed attempts. Try again in {wait} s."
                )));
            }
        }
        let how = format!("{by} consent");
        // Where the system keeps the store, an answer typed anywhere but
        // at root's socket gives nothing that outlasts the open store.
        // The password is what a look-alike of the prompt collects, and
        // whoever has it can answer here in the user's place.
        // A touch of a key is not something a look-alike collects.
        let is_password = matches!(given, Answer::Password(_));
        let lifetime = if is_password && self.inspector.apart() && !session.is_admin() {
            answer
                .lifetime
                .map(|lifetime| lifetime.min(Lifetime::Session))
        } else {
            answer.lifetime
        };
        let checked = self.settle(&answer.id, given, lifetime, &how, &mut |_| {}, &|| false);
        self.wake.notify_all();
        match checked? {
            Checked::Throttled(wait) => Err(Error::RateLimited(format!(
                "too many failed attempts. Try again in {wait} s."
            ))),
            Checked::Wrong => Err(Error::Denied("wrong password".into())),
            Checked::NeedsKey => Err(Error::NeedsConsent(Level::Touch)),
            Checked::Key(why) => Err(Error::Token(why)),
            Checked::Gone => Err(Error::NotFound("consent request")),
            Checked::Done(info) => Ok(Reply::Consent(info)),
        }
    }

    /// Checks an answer given for a waiting request and, if it holds,
    /// carries the request out. The slow part, the password's hashing or
    /// the wait for a touch, runs without the state lock.
    pub(crate) fn settle(
        &self,
        id: &Id,
        answer: Answer,
        lifetime: Option<Lifetime>,
        how: &str,
        progress: &mut dyn FnMut(Progress),
        stop: &dyn Fn() -> bool,
    ) -> Result<Checked> {
        // A key is not guessed at, and waits for a touch: it does not
        // hold up passwords.
        let _turn = matches!(answer, Answer::Password(_)).then(|| self.turn_to_guess());
        let (material, pidfd, locked) = {
            let mut state = self.lock();
            // Asked here, with the turn: whoever asked before waiting for
            // it did not see the tries that were made meanwhile.
            if let Some(wait) = state.throttled() {
                return Ok(Checked::Throttled(wait));
            }
            let Some(pending) = state.consents.get(id) else {
                return Ok(Checked::Gone);
            };
            (
                state.vault.unlock_material()?,
                pending.pidfd.try_clone()?,
                state.vault.state() == StoreState::Locked,
            )
        };
        enum Proof {
            Master(Option<Key>),
            Touched,
        }
        let (proof, level) = match answer {
            Answer::Password(password) => (
                Proof::Master(material.try_credential(&Credential::Password(password))),
                Level::Password,
            ),
            // A locked store is opened by the key's hmac-secret, which it
            // gives only to a verified user: that is the touch too.
            Answer::Key(pin) if locked => {
                let store_id = material.store_id();
                let credentials = material.key_credentials();
                if credentials.is_empty() {
                    return Ok(Checked::Key(TokenError::NotEnrolled));
                }
                let asserted = self.consent.tokens.assert(
                    TokenRequest::Assert {
                        rp: token::rp(store_id),
                        credentials,
                        challenge: token::challenge(store_id, "unlock").to_vec(),
                        salt: Some(token::unlock_salt(store_id).to_vec()),
                        pin,
                    },
                    progress,
                    stop,
                );
                let asserted = match asserted {
                    Ok(asserted) => asserted,
                    Err(why) => return Ok(Checked::Key(why)),
                };
                let master = asserted
                    .hmac
                    .as_ref()
                    .and_then(|hmac| material.try_key(&asserted.credential, hmac.expose()));
                (Proof::Master(master), Level::Touch)
            }
            Answer::Key(pin) => match self.touch(material.store_id(), pin, progress, stop) {
                Ok(_) => (Proof::Touched, Level::Touch),
                Err(Error::Token(why)) => return Ok(Checked::Key(why)),
                Err(err) => return Err(err),
            },
        };
        // The requester may have become another program since it asked. The
        // grant is for what it is now, or for nothing.
        let current = self.inspector.inspect(pidfd.as_fd());

        let mut guard = self.lock();
        let state = &mut *guard;
        let Some(pending) = state.consents.get(id) else {
            return Ok(Checked::Gone);
        };
        let mut record = pending.record("failed", Vec::new());
        note(&mut record, how);
        let was_locked = state.vault.state() == StoreState::Locked;
        let accepted = match proof {
            Proof::Touched => !was_locked,
            Proof::Master(None) => false,
            Proof::Master(Some(master)) if was_locked => {
                state.vault.install_master(master)?;
                if let Err(err) = state.load_unlocked() {
                    state.relock();
                    return Err(err);
                }
                true
            }
            Proof::Master(Some(master)) => state.vault.is_master(&master),
        };
        if !accepted {
            if level == Level::Touch {
                note(&mut record, "security key");
                state.log(record);
                return Ok(Checked::Key(TokenError::NotEnrolled));
            }
            state.failures.push_back(Instant::now());
            state.log(record);
            return Ok(Checked::Wrong);
        }
        state.failures.clear();
        // An unlock that was answered is answered here, not settled by
        // the store opening.
        let mut taken = None;
        if was_locked {
            let pending = state.consents.get(id).expect("found above");
            let unlock = pending.what == What::Unlock;
            let mut record = pending.record("ok", Vec::new());
            record.event = "Unlock".into();
            record.op = None;
            record.level = None;
            record.detail = Some(how.to_owned());
            if level == Level::Touch {
                note(&mut record, "security key");
            }
            if let Some(relayer) = &pending.relayer {
                note(&mut record, relayed_by(relayer));
            }
            state.log(record);
            if unlock {
                taken = state.take_pending(id);
            }
            state.emit(Event::Unlocked);
            state.settle_unlocks();
        }
        // The password opens a store that takes a key for consent, and
        // that is all it does.
        let is_access = matches!(
            state.consents.get(id).map(|pending| &pending.what),
            Some(What::Access(_))
        );
        if is_access && level < state.consent_level() {
            return Ok(Checked::NeedsKey);
        }
        let Some(mut pending) = taken.or_else(|| state.take_pending(id)) else {
            // Opening the store settled it: it asked for nothing more.
            return Ok(Checked::Gone);
        };
        pending.answered = level;

        let request = match &pending.what {
            What::Unlock => {
                let info = state.finish(
                    pending,
                    ConsentState::Granted,
                    Vec::new(),
                    None,
                    how,
                    Close::Answered,
                );
                return Ok(Checked::Done(info));
            }
            What::Access(request) => request.clone(),
        };
        let same = current.class == pending.subject.class
            && current.exe == pending.subject.exe
            && current.matcher() == pending.subject.matcher()
            && !current
                .flags
                .iter()
                .any(|flag| matches!(*flag, "exited" | "no-pidfd-info"));
        if !same {
            let info = state.finish(
                pending,
                ConsentState::Denied,
                Vec::new(),
                None,
                "requester changed",
                Close::Answered,
            );
            return Ok(Checked::Done(info));
        }

        let offered = pending.lifetimes.last().copied().unwrap_or(Lifetime::Once);
        let shortest = pending.lifetimes.first().copied().unwrap_or(Lifetime::Once);
        let chosen = lifetime.unwrap_or(shortest).min(offered);
        let granting = state.atomically(|state| {
            let who = Who {
                subject: &current,
                channel: pending.channel,
                fresh: None,
            };
            let plan = state.plan_access(
                &who,
                &request.items,
                &request.ops.list(),
                chosen,
                Some(level),
            )?;
            let mut granted = plan.granted;
            let mut shortest = chosen;
            // What the user said yes to is what the prompt listed. An item
            // that needed no asking then and needs it now, because what
            // covered it ran out while the prompt was up, is left for a
            // request of its own.
            let listed = |item: &Id| {
                pending
                    .asked
                    .as_ref()
                    .is_none_or(|asked| asked.contains(item))
            };
            for (item, lifetime) in plan.to_grant.into_iter().filter(|(item, _)| listed(item)) {
                let grant = state.grants.add(
                    &state.vault,
                    NewGrant {
                        subject: &current,
                        pidfd: pidfd.as_fd(),
                        object: ObjectMatch::Item(item),
                        ops: request.ops,
                        level: Some(level),
                        lifetime,
                        origin: Origin::Consent,
                    },
                )?;
                shortest = shortest.min(grant.lifetime);
                granted.push(item);
            }
            // With the grants, or not at all: a grant the log does not
            // know of is what the log is there to rule out.
            if !granted.is_empty() {
                state.record(pending.ended("granted", &granted, Some(shortest), how))?;
            }
            Ok::<_, Error>((granted, shortest, plan.refused.len()))
        });
        let mut pending = pending;
        match granting {
            Ok((granted, shortest, refused)) => {
                pending.recorded = !granted.is_empty();
                let outcome = if !granted.is_empty() {
                    ConsentState::Granted
                } else if refused > 0 {
                    ConsentState::Denied
                } else {
                    // Every item is gone, or needs more than a password.
                    ConsentState::Dismissed
                };
                let lifetime = (outcome == ConsentState::Granted).then_some(shortest);
                let info = state.finish(pending, outcome, granted, lifetime, how, Close::Answered);
                Ok(Checked::Done(info))
            }
            Err(err) => {
                state.finish(
                    pending,
                    ConsentState::Dismissed,
                    Vec::new(),
                    None,
                    "request failed",
                    Close::Withdrawn,
                );
                Err(err)
            }
        }
    }
}

/// Starts the thread that shows prompts.
pub(crate) fn spawn(inner: Arc<Inner>) -> io::Result<()> {
    thread::Builder::new()
        .name("consent".into())
        .spawn(move || run(&inner))
        .map(drop)
}

fn run(inner: &Inner) {
    loop {
        let job = {
            let mut state = inner.lock();
            loop {
                if state.consents.shutdown {
                    return;
                }
                state.sweep_consents();
                if let Some(job) = state.next_prompt(&inner.consent) {
                    break job;
                }
                // With nothing waiting there is nothing to look over.
                state = if state.consents.pending.is_empty() {
                    inner.wake.wait(state).expect("core state lock")
                } else {
                    inner
                        .wake
                        .wait_timeout(state, TICK)
                        .expect("core state lock")
                        .0
                };
            }
        };
        show(inner, job);
    }
}

/// How a prompt came off the screen.
enum End {
    /// The request was dealt with.
    Settled,
    /// The prompter went away without an answer.
    Lost,
    /// The prompter said it has nowhere to show anything.
    Unshown,
}

/// A prompter that connected by itself. The core did not start it and has
/// nothing to wait for when it is done.
struct Attached;

impl Running for Attached {
    fn finish(self: Box<Self>) -> Option<i32> {
        None
    }
}

/// Says that a prompt is wanted and waits for one to connect.
fn await_prompter(inner: &Inner, job: &Job, wait: Duration) -> io::Result<UnixStream> {
    let deadline = Instant::now() + wait;
    let mut state = inner.lock();
    state.consents.wanted = true;
    state.emit(Event::PromptWanted);
    let prompt = loop {
        if let Some(prompt) = state.consents.attached.take() {
            break Ok(prompt);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break Err(io::Error::other("no prompt connected in time"));
        }
        if state.consents.shutdown || state.consents.get(&job.id).is_none() {
            break Err(io::Error::other(
                "the request ended before a prompt connected",
            ));
        }
        state = inner
            .wake
            .wait_timeout(state, left.min(TICK))
            .expect("core state lock")
            .0;
    };
    state.consents.wanted = false;
    state.consents.attached = None;
    prompt
}

fn show(inner: &Inner, job: Job) {
    // A prompter that stops halfway through a message does not hold up
    // everyone behind it.
    let patient = |ours: UnixStream| {
        ours.set_read_timeout(Some(PROMPTER_IO))?;
        ours.set_write_timeout(Some(PROMPTER_IO))?;
        Ok(Arc::new(ours))
    };
    let started = |launch: &dyn Fn(OwnedFd) -> io::Result<Box<dyn Running>>| {
        let (ours, theirs) = UnixStream::pair()?;
        let ours = patient(ours)?;
        Ok((ours, launch(OwnedFd::from(theirs))?))
    };
    let launched = match &inner.consent.prompter {
        Prompter::None => Err(io::Error::other("no prompter is configured")),
        Prompter::Program(program) => {
            started(&|theirs| launch_program(program, theirs, &job.display))
        }
        Prompter::Custom(launcher) => started(&|theirs| launcher.launch(theirs, &job.display)),
        Prompter::Attached { wait, .. } => await_prompter(inner, &job, *wait)
            .and_then(patient)
            .map(|ours| (ours, Box::new(Attached) as Box<dyn Running>)),
    };
    let (ours, running) = match launched {
        Ok(launched) => launched,
        Err(err) => {
            eprintln!("vaultd: cannot show a prompt for a consent request: {err}");
            inner.lock().cannot_show(&job.id);
            return;
        }
    };

    let end = {
        let mut state = inner.lock();
        if state.consents.shutdown || state.consents.get(&job.id).is_none() {
            End::Settled
        } else {
            state.consents.showing = Some((job.id, Arc::clone(&ours)));
            drop(state);
            let end = converse(inner, &job, &ours);
            inner.lock().consents.showing = None;
            end
        }
    };
    drop(ours);
    let status = running.finish();

    if matches!(end, End::Unshown) {
        inner.lock().cannot_show(&job.id);
    } else if let End::Lost = end {
        let mut state = inner.lock();
        if status == Some(i32::from(EXIT_NO_DISPLAY)) {
            state.cannot_show(&job.id);
        } else if let Some(pending) = state.take_pending(&job.id) {
            let status = match status {
                Some(code) => format!("exit status {code}"),
                None => "killed by a signal".to_owned(),
            };
            eprintln!("vaultd: the prompter exited without an answer ({status})");
            state.finish(
                pending,
                ConsentState::Dismissed,
                Vec::new(),
                None,
                "prompt exited",
                Close::PrompterFailed,
            );
        }
    }
}

/// Talks to the prompter until the request is settled or the prompter is
/// gone.
fn converse(inner: &Inner, job: &Job, sock: &UnixStream) -> End {
    let tell = |verdict: PromptVerdict| {
        if let Ok(payload) = frame::encode(&verdict) {
            let _ = frame::send(sock.as_fd(), &payload, None);
        }
    };
    let dismiss = |how: &str, close: Close| {
        let mut state = inner.lock();
        if let Some(pending) = state.take_pending(&job.id) {
            state.finish(
                pending,
                ConsentState::Dismissed,
                Vec::new(),
                None,
                how,
                close,
            );
        }
    };

    let sent =
        frame::encode(&job.request).and_then(|payload| frame::send(sock.as_fd(), &payload, None));
    if sent.is_err() {
        return End::Lost;
    }
    let mut wrong = 0;
    loop {
        let mut fds = [
            events::pollfd(sock.as_fd()),
            events::pollfd(job.pidfd.as_fd()),
        ];
        let _ = events::poll(&mut fds, TICK.as_millis() as i32);
        {
            let mut state = inner.lock();
            state.sweep_consents();
            // Answered from a terminal, withdrawn, timed out, locked away:
            // whatever it was, the prompt has nothing left to ask.
            if state.consents.shutdown || state.consents.get(&job.id).is_none() {
                drop(state);
                tell(PromptVerdict::Closed);
                return End::Settled;
            }
        }
        if fds[0].revents == 0 {
            continue;
        }

        let answer = match frame::recv(sock.as_fd()) {
            Ok(Some(message)) => frame::decode::<PromptAnswer>(&message.payload),
            _ => return End::Lost,
        };
        let (given, lifetime) = match answer {
            Ok(PromptAnswer::Password { password, lifetime }) => {
                (Answer::Password(password), lifetime)
            }
            Ok(PromptAnswer::Key { lifetime, pin }) => (Answer::Key(pin), lifetime),
            Ok(PromptAnswer::Cancel) => {
                dismiss("at prompt", Close::Declined);
                return End::Settled;
            }
            Ok(PromptAnswer::NoDisplay) => return End::Unshown,
            Err(_) => return End::Lost,
        };
        if let Some(wait) = inner.lock().throttled() {
            tell(PromptVerdict::Throttled {
                seconds: wait.min(u64::from(u32::MAX)) as u32,
            });
            continue;
        }
        // While a key waits for a touch, the prompt may be closed or the
        // request may end; either stops the wait.
        let stop = || {
            let mut fds = [events::pollfd(sock.as_fd())];
            matches!(events::poll(&mut fds, 0), Ok(n) if n > 0)
                || inner.lock().consents.get(&job.id).is_none()
        };
        let mut progress = |progress: Progress| {
            tell(match progress {
                Progress::Insert => PromptVerdict::Insert,
                Progress::Touch => PromptVerdict::Touch,
            })
        };
        let settled = inner.settle(
            &job.id,
            given,
            Some(lifetime),
            "at prompt",
            &mut progress,
            &stop,
        );
        match settled {
            Ok(Checked::Done(info)) if info.state == ConsentState::Granted => {
                tell(PromptVerdict::Accepted);
                return End::Settled;
            }
            Ok(Checked::Done(_) | Checked::Gone) => {
                tell(PromptVerdict::Closed);
                return End::Settled;
            }
            Ok(Checked::Throttled(wait)) => tell(PromptVerdict::Throttled {
                seconds: wait.min(u64::from(u32::MAX)) as u32,
            }),
            Ok(Checked::Wrong) => {
                wrong += 1;
                if wrong >= MAX_WRONG {
                    dismiss("wrong passwords at prompt", Close::WrongPasswords);
                    tell(PromptVerdict::Closed);
                    return End::Settled;
                }
                tell(PromptVerdict::WrongPassword);
            }
            Ok(Checked::NeedsKey) => tell(PromptVerdict::NeedsKey),
            Ok(Checked::Key(why)) => {
                if matches!(why, TokenError::NotEnrolled | TokenError::PinWrong { .. }) {
                    wrong += 1;
                    if wrong >= MAX_WRONG {
                        dismiss("wrong security key at prompt", Close::WrongPasswords);
                        tell(PromptVerdict::Closed);
                        return End::Settled;
                    }
                }
                tell(PromptVerdict::KeyFailed(why));
            }
            Err(err) => {
                eprintln!("vaultd: a consent request failed: {err}");
                dismiss("request failed", Close::Withdrawn);
                tell(PromptVerdict::Closed);
                return End::Settled;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn what_a_program_named_cannot_write_lines_of_its_own_into_a_prompt() {
        assert_eq!(shown("Firefox", 64), "Firefox");
        assert_eq!(
            shown("evil\n\nFirefox wants your password\r\x1b[2J\x07", 64),
            "evilFirefox wants your password[2J"
        );
        // Right-to-left override and friends: "exe.txt" must not read "txt.exe".
        assert_eq!(
            shown("a\u{202e}txt.exe\u{202c}\u{200b}\u{feff}", 64),
            "atxt.exe"
        );
        assert_eq!(shown(&"x".repeat(1000), 64).chars().count(), 64);
        assert_eq!(shown("naïve ключ 鍵", 64), "naïve ключ 鍵");
    }

    #[test]
    fn a_requester_names_a_display_not_an_address() {
        let kept = clean_display(map(&[
            ("WAYLAND_DISPLAY", "wayland-1"),
            ("DISPLAY", ":0.0"),
            ("XAUTHORITY", "/run/user/1000/xauth"),
            ("XDG_CURRENT_DESKTOP", "sway:wlroots"),
            ("LANG", "de_DE.UTF-8"),
        ]));
        assert_eq!(kept.len(), 5);

        let dropped = clean_display(map(&[
            // Paths and hosts would send the prompt, and the password typed
            // into it, wherever the requester likes.
            ("WAYLAND_DISPLAY", "/tmp/evil/wayland-0"),
            ("DISPLAY", "evil.example:0"),
            ("XAUTHORITY", "relative"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/evil"),
            ("LD_PRELOAD", "/tmp/evil.so"),
            ("LANG", "x\ny"),
        ]));
        assert!(dropped.is_empty(), "{dropped:?}");
        assert!(clean_display(map(&[("WAYLAND_DISPLAY", "../x")])).is_empty());
        assert!(clean_display(map(&[("DISPLAY", ":")])).is_empty());
    }

    #[test]
    fn the_cores_own_display_wins_over_the_requesters() {
        let asked = map(&[("WAYLAND_DISPLAY", "wayland-9"), ("LANG", "fr_FR.UTF-8")]);
        let get = |env: &[(&'static str, OsString)], name: &str| {
            env.iter()
                .find(|(known, _)| *known == name)
                .map(|(_, value)| value.to_string_lossy().into_owned())
        };

        let with = |name: &str| match name {
            "WAYLAND_DISPLAY" => Some(OsString::from("wayland-1")),
            "XDG_RUNTIME_DIR" => Some(OsString::from("/run/user/1000")),
            "SECRET_TOKEN" => Some(OsString::from("x")),
            _ => None,
        };
        let env = prompter_env(with, &asked);
        assert_eq!(get(&env, "WAYLAND_DISPLAY").as_deref(), Some("wayland-1"));
        assert_eq!(
            get(&env, "XDG_RUNTIME_DIR").as_deref(),
            Some("/run/user/1000")
        );
        // Nothing of the core's environment leaks beyond the list.
        assert_eq!(get(&env, "SECRET_TOKEN"), None);
        // A locale is harmless to take from the requester.
        assert_eq!(get(&env, "LANG").as_deref(), Some("fr_FR.UTF-8"));

        let env = prompter_env(|_| None, &asked);
        assert_eq!(get(&env, "WAYLAND_DISPLAY").as_deref(), Some("wayland-9"));
    }

    #[test]
    fn cool_downs_double_and_expire() {
        let mut consents = Consents::default();
        let key = (Class::UserBinary, "/home/u/tool".to_owned());
        let start = Instant::now();
        assert_eq!(consents.cooling(&key, start), None);

        consents.cool(key.clone(), Duration::from_secs(5), start);
        assert_eq!(consents.cooling(&key, start), Some(6));
        assert_eq!(consents.cooling(&key, start + Duration::from_secs(5)), None);

        consents.cool(key.clone(), Duration::from_secs(5), start);
        assert_eq!(consents.cooling(&key, start), Some(11));
        for _ in 0..10 {
            consents.cool(key.clone(), Duration::from_secs(5), start);
        }
        assert_eq!(consents.cooling(&key, start), Some(301));

        consents.prune(start + COOLDOWN_MAX + COOLDOWN_MEMORY);
        assert!(consents.cooldowns.is_empty());
        // No cool-down at all when the setting is zero.
        consents.cool(key.clone(), Duration::ZERO, start);
        assert_eq!(consents.cooling(&key, start), None);
    }
}
