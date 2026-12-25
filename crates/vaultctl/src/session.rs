//! A connection to the core that unlocks or authenticates when asked to.

use std::fs::File;
use std::io::{self, IsTerminal, Read};
use std::mem::ManuallyDrop;
use std::os::fd::{BorrowedFd, FromRawFd};
use std::path::Path;

use zeroize::Zeroize;

use vaultd_proto::token::TokenError;
use vaultd_proto::{
    Authenticate, AuthenticateKey, Call, Client, ClientError, Credential, ErrorBody, ErrorCode,
    HelloReply, KeyInfo, KeyPin, Level, Reply, Secret, StoreState, Unlock,
};

pub type Result<T> = std::result::Result<T, Failure>;

/// What the user is told when a command cannot be carried out.
#[derive(Debug)]
pub struct Failure {
    pub message: String,
    pub kind: FailureKind,
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FailureKind {
    Operation,
    Usage,
    Approval,
    Admin,
    Server(ErrorCode),
}

impl FailureKind {
    pub fn code(self) -> &'static str {
        match self {
            Self::Operation => "operation_failed",
            Self::Usage => "usage",
            Self::Approval => "auth_required",
            Self::Admin => "admin_required",
            Self::Server(code) => match code {
                ErrorCode::Locked => "locked",
                ErrorCode::NeedsConsent => "auth_required",
                ErrorCode::Denied => "denied",
                ErrorCode::NotFound => "not_found",
                ErrorCode::Exists => "exists",
                ErrorCode::Invalid => "invalid",
                ErrorCode::RateLimited => "rate_limited",
                ErrorCode::Unsupported => "unsupported",
                ErrorCode::Internal => "internal",
            },
        }
    }
}

impl Failure {
    pub fn message(msg: String) -> Self {
        Self::with_kind(msg, FailureKind::Operation)
    }

    pub fn new(msg: impl Into<String>) -> Self {
        Self::message(msg.into())
    }

    pub fn usage(msg: impl Into<String>) -> Self {
        Self::with_kind(msg.into(), FailureKind::Usage)
    }

    pub(super) fn approval() -> Self {
        Self::with_kind("Vault approval required.".into(), FailureKind::Approval)
    }

    fn with_kind(message: String, kind: FailureKind) -> Self {
        Self {
            message,
            kind,
            notes: Vec::new(),
        }
    }
}

impl From<ClientError> for Failure {
    fn from(err: ClientError) -> Self {
        if let ClientError::Io(io) = &err
            && matches!(
                io.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::UnexpectedEof
            )
        {
            return Failure::new("vaultd disconnected. Check the current state before retrying");
        }
        let kind = match &err {
            ClientError::Server(body) => FailureKind::Server(body.code),
            _ => FailureKind::Operation,
        };
        Self::with_kind(err.to_string(), kind)
    }
}

impl From<io::Error> for Failure {
    fn from(err: io::Error) -> Self {
        Self::new(err.to_string())
    }
}

pub struct Session {
    pub(crate) socket: std::path::PathBuf,
    client: Client,
    pub custom_target: bool,
    pub purpose: &'static str,
    unlocked_here: bool,
    pub hello: HelloReply,
    password_fd: Option<i32>,
    /// How many lines were read from the descriptor so far.
    lines_read: usize,
    /// Whether the password was already presented on this connection.
    elevated: bool,
    /// The password that was presented, for the commands that need it
    /// twice: a backup is encrypted under it unless told otherwise.
    presented: Option<Secret>,
}

fn copy(secret: &Secret) -> Secret {
    Secret::new(secret.expose().to_vec())
}

/// The longest line taken as a password. Room for it is set aside before
/// the first byte is read, so the line is never moved and left behind.
const LONGEST_LINE: usize = 4096;

/// Reads one line from a descriptor without consuming anything after it.
/// `fd` was open when this program started: [`Session::connect`] checks.
fn read_line(fd: i32) -> io::Result<Vec<u8>> {
    // SAFETY: an open descriptor that came with the process and belongs to
    // whoever started it; it is borrowed for the read and never closed
    // here.
    let mut file = ManuallyDrop::new(unsafe { File::from_raw_fd(fd) });
    let mut line = Vec::with_capacity(LONGEST_LINE);
    let mut byte = [0u8];
    while file.read(&mut byte)? == 1 && byte[0] != b'\n' {
        if line.len() == LONGEST_LINE {
            line.zeroize();
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the password line is too long",
            ));
        }
        line.push(byte[0]);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

/// Whether a read failed because this process has no terminal: started
/// by a service, a cron job or another program without one.
fn no_terminal(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENXIO | libc::ENOTTY | libc::ENODEV | libc::ENOENT)
    )
}

/// Ends the line a prompt was written on, on the terminal it was written
/// to, when no answer ended it.
fn end_prompt_line() {
    use std::io::Write;
    if let Ok(mut tty) = std::fs::OpenOptions::new().write(true).open("/dev/tty") {
        let _ = tty.write_all(b"\n");
    }
}

/// Why `what` could not be read from the terminal.
fn unreadable(what: &str, err: &io::Error) -> Failure {
    if err.kind() == io::ErrorKind::UnexpectedEof {
        Failure::message(format!("no {what} read (end of input)"))
    } else {
        Failure::message(format!(
            "cannot read the {what}: {}",
            crate::output::os_error(err)
        ))
    }
}

impl Session {
    pub fn connect(socket: &Path, password_fd: Option<i32>) -> Result<Session> {
        Self::probe(socket, password_fd)?.ok_or_else(|| {
            Failure::message(format!(
                "vaultd is not running at {}. Run `vaultctl doctor` for details.",
                socket.display()
            ))
        })
    }

    pub fn probe(socket: &Path, password_fd: Option<i32>) -> Result<Option<Self>> {
        // Before anything is opened here: a number that is not open now
        // would later be a descriptor of this program's own.
        if let Some(fd) = password_fd {
            // SAFETY: F_GETFD only reports whether the descriptor is open.
            if fd < 0 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                return Err(Failure::message(format!(
                    "file descriptor {fd} is not open"
                )));
            }
        }
        let (client, hello) = match Client::connect(socket, "vaultctl") {
            Ok(pair) => pair,
            Err(ClientError::Io(io))
                if matches!(io.raw_os_error(), Some(libc::ENOENT | libc::ECONNREFUSED)) =>
            {
                return Ok(None);
            }
            Err(ClientError::Io(io)) => {
                return Err(Failure::message(format!(
                    "cannot connect to vaultd at {}: {}. Run `vaultctl doctor` for details.",
                    socket.display(),
                    crate::output::os_error(&io)
                )));
            }
            Err(other) => return Err(other.into()),
        };
        Ok(Some(Session {
            socket: socket.to_owned(),
            client,
            custom_target: true,
            purpose: "approve this operation",
            unlocked_here: false,
            hello,
            password_fd,
            lines_read: 0,
            elevated: false,
            presented: None,
        }))
    }

    /// A password or code, from the next line of the configured descriptor
    /// or typed at the terminal.
    pub fn password(&mut self, prompt: &str) -> Result<Secret> {
        if let Some(fd) = self.password_fd {
            let line = read_line(fd).map_err(|err| {
                Failure::message(format!("cannot read file descriptor {fd}: {err}"))
            })?;
            self.lines_read += 1;
            if line.is_empty() {
                let what = prompt.to_lowercase();
                return Err(Failure::message(match self.lines_read {
                    1 => format!("file descriptor {fd} has no {what} on it"),
                    nth => format!(
                        "file descriptor {fd} has no {what} on it. Each prompt reads the \
                         next line, so put it on line {nth}."
                    ),
                }));
            }
            return Ok(Secret::new(line));
        }
        if crate::interaction::options().no_input {
            return Err(Failure::approval());
        }
        let what = prompt.to_lowercase();
        let typed = crate::interaction::password(&format!("{prompt}: ")).map_err(|err| {
            if no_terminal(&err) {
                return Failure::message(format!(
                    "no terminal to ask for the {what} on. Pass it with --password-fd."
                ));
            }
            // The prompt is on the terminal and the error goes on a line
            // of its own.
            end_prompt_line();
            unreadable(&what, &err)
        })?;
        Ok(Secret::new(typed.into_bytes()))
    }

    /// A new password. Asked twice on a terminal.
    pub fn new_password(&mut self, prompt: &str) -> Result<Secret> {
        loop {
            let first = self.password(prompt)?;
            if self.password_fd.is_none()
                && first.expose() != self.password("Confirm vault password")?.expose()
            {
                crate::interaction::prompt("Passwords differ. Try again.")?;
                continue;
            }
            if first.is_empty() {
                return Err(Failure::new("the password cannot be empty"));
            }
            return Ok(first);
        }
    }

    pub fn require_admin(&self, operation: &str, suggest: bool) -> Result<()> {
        if self.hello.mode == vaultd_proto::Mode::System && !self.hello.admin {
            let mut reason = Failure::with_kind(
                format!("{operation} requires administrator approval in system mode"),
                FailureKind::Admin,
            );
            if suggest
                && operation.starts_with("key ")
                && operation
                    .trim_end_matches(" --recovery")
                    .split(' ')
                    .skip(2)
                    .all(|arg| !arg.starts_with('-') && !arg.is_empty())
                && operation.trim_end_matches(" --recovery").split(' ').count() <= 3
                && operation
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" -_.".contains(&b))
            {
                reason.notes.push(format!(
                    "sudo vaultctl --owner {} {operation}",
                    crate::installation::uid()
                ));
            }
            return Err(reason);
        }
        Ok(())
    }

    pub fn supplied(&self) -> bool {
        self.password_fd.is_some()
    }

    pub fn opened_here(&self) -> bool {
        self.unlocked_here
    }

    pub fn revision(&mut self) -> Result<u64> {
        match self.call(Call::Revision)? {
            Reply::Revision(n) => Ok(n),
            other => Err(vaultd_proto::client::unexpected(&other).into()),
        }
    }

    /// A secret to store: all of standard input when it is piped, otherwise
    /// typed without echo.
    pub fn secret_to_store(&self) -> Result<Secret> {
        if io::stdin().is_terminal() {
            if crate::interaction::options().no_input {
                return Err(Failure::new("pipe the secret on standard input"));
            }
            let typed = crate::interaction::password("Secret: ").map_err(|err| {
                if no_terminal(&err) {
                    return Failure::new(
                        "no terminal to type the secret on. Pipe it in on standard input.",
                    );
                }
                end_prompt_line();
                unreadable("secret", &err)
            })?;
            return Ok(Secret::new(typed.into_bytes()));
        }
        // Room for the largest secret and one byte more, set aside at
        // once: a buffer that grew would leave the secret behind in what
        // it grew out of.
        let mut bytes = vec![0u8; vaultd_proto::MAX_SECRET.saturating_add(2)];
        let mut len = 0;
        let mut input = io::stdin().lock();
        while len < bytes.len() {
            match input.read(&mut bytes[len..])? {
                0 => break,
                more => len += more,
            }
        }
        if len == bytes.len() {
            bytes.zeroize();
            return Err(Failure::message("the secret is too large to store".into()));
        }
        bytes.truncate(len);
        if bytes.last() == Some(&b'\n') {
            bytes.pop();
        }
        Ok(Secret::new(bytes))
    }

    /// Keep a pending request alive when opening the store reveals a touch rule.
    pub fn answer_password(
        &mut self,
        answer: vaultd_proto::AnswerConsent,
    ) -> Result<Option<Reply>> {
        match self.client.call(Call::AnswerConsent(answer)) {
            Err(ClientError::Server(body))
                if body.code == ErrorCode::NeedsConsent && body.level == Some(Level::Touch) =>
            {
                Ok(None)
            }
            other => Ok(Some(other?)),
        }
    }

    /// One call, exactly as given.
    pub fn inventory(&mut self) -> Result<Vec<vaultd_proto::ItemRef>> {
        for _ in 0..3 {
            if let Some(items) = self.client.inventory()? {
                return Ok(items);
            }
        }
        Err(Failure::message(
            "The inventory changed during the scan. Retry when writes finish.".into(),
        ))
    }

    pub fn recovery_change(&mut self, call: Call) -> Result<Reply> {
        self.client.call(call).map_err(|error| match error {
            ClientError::Server(_) => error.into(),
            _ => Failure::new(
                "connection lost. Recovery change outcome unknown. Check the vault and \
                 rotate the code while another credential works",
            ),
        })
    }

    pub fn call(&mut self, call: Call) -> Result<Reply> {
        Ok(self.client.call(call)?)
    }

    /// The PAM helper runs under one deadline. Each retry requests a fresh
    /// assertion. Missing devices, PIN requests and server errors end the run.
    pub fn pam_key_auth(&mut self, verify_only: bool, polkit: bool) -> Result<()> {
        if polkit {
            self.call(Call::BeginPolkit)?;
        }
        let mut attempts = vaultd_proto::token::KeyAttempts::default();
        loop {
            let call = if verify_only {
                Call::KeyVerify
            } else {
                Call::KeyAuth
            };
            match self.client.call(call) {
                Ok(Reply::Done) => return Ok(()),
                Ok(other) => return Err(vaultd_proto::client::unexpected(&other).into()),
                Err(ClientError::Server(ErrorBody {
                    token: Some(ref why @ (TokenError::NoMatch | TokenError::NoTouch)),
                    ..
                })) if !attempts.fallback(why) => continue,
                Err(err) => return Err(err.into()),
            }
        }
    }

    /// Unlocks with a credential, which also presents it on this connection.
    pub fn unlock(&mut self, credential: Credential) -> Result<()> {
        self.call(Call::Unlock(Unlock { credential }))?;
        self.elevated = true;
        Ok(())
    }

    /// Presents the password, unlocking the store if it is locked. Asks at
    /// most once per run. Where the store takes a security key for consent,
    /// the password only unlocks it, and a touch is asked for after.
    pub fn elevate(&mut self) -> Result<()> {
        self.authenticate(false, None)
    }

    pub fn approve_with(&mut self, device: Option<&str>) -> Result<()> {
        self.authenticate(false, device)
    }

    fn authenticate(&mut self, require_password: bool, device: Option<&str>) -> Result<()> {
        if self.elevated && (!require_password || self.presented.is_some()) {
            return Ok(());
        }
        let status = match self.call(Call::Status)? {
            Reply::Status(status) => status,
            _ => return Err(Failure::new("vaultd sent an unexpected reply")),
        };
        if status.state == StoreState::Uninitialised {
            return Err(Failure::new("vault is not initialized. Run vaultctl init"));
        }
        if !require_password && status.state == StoreState::Unlocked && status.touch {
            self.verify_key(device)?;
            return Ok(());
        }
        let password = self.password(if status.state == StoreState::Locked {
            "Vault password to unlock"
        } else {
            "Vault password"
        })?;
        match self.client.call(Call::Authenticate(Authenticate {
            password: copy(&password),
        })) {
            Ok(_) => self.elevated = true,
            Err(ClientError::Server(body)) if body.code == ErrorCode::Locked => {
                self.unlock(Credential::Password(copy(&password)))?;
                self.unlocked_here = true;
                // The store was locked, so whether it takes a key was not
                // known until now.
                if let Reply::Status(status) = self.call(Call::Status)?
                    && status.touch
                {
                    self.verify_key(device)?;
                }
            }
            Err(ClientError::Server(body))
                if body.code == ErrorCode::NeedsConsent && body.level == Some(Level::Touch) =>
            {
                // Authenticate rejects a password without checking it when
                // consent requires a key. Unlock checks it even when open.
                if require_password {
                    self.unlock(Credential::Password(copy(&password)))?;
                }
                self.verify_key(device)?;
                if !require_password {
                    return Ok(());
                }
            }
            Err(err) => return Err(err.into()),
        }
        self.presented = Some(password);
        Ok(())
    }

    /// Runs a call that waits for a security key, asking for the key's PIN
    /// when it wants one.
    pub fn with_key<T>(
        &mut self,
        say: &str,
        mut make: impl FnMut(Option<Secret>) -> Call,
        mut take: impl FnMut(Reply) -> Option<T>,
    ) -> Result<T> {
        let mut pin: Option<Secret> = None;
        for attempt in 0..4 {
            if crate::interaction::options().no_input {
                return Err(Failure::approval());
            }
            if !self.supplied() || std::io::stderr().is_terminal() {
                crate::interaction::prompt(say)?;
            }
            match self.client.call(make(pin.as_ref().map(copy))) {
                Ok(reply) => {
                    return take(reply)
                        .ok_or_else(|| Failure::new("vaultd sent an unexpected reply"));
                }
                Err(ClientError::Server(ErrorBody {
                    token: Some(why), ..
                })) if matches!(
                    why,
                    TokenError::PinRequired | TokenError::PinWrong { .. } | TokenError::UvBlocked
                ) =>
                {
                    if pin.is_some() || !matches!(why, TokenError::PinRequired) {
                        if self.password_fd.is_some() {
                            return Err(Failure::message(why.to_string()));
                        }
                        crate::interaction::prompt(&why.to_string())?;
                    }
                    pin = Some(self.password("Security key PIN")?);
                }
                Err(ClientError::Server(ErrorBody {
                    token: Some(TokenError::NoMatch),
                    ..
                })) if attempt < 3 && self.password_fd.is_none() => {
                    let message = if say.contains("(Fingerprint)") {
                        "Fingerprint not recognized. Try again?"
                    } else {
                        "Verification failed. Try again?"
                    };
                    crate::interaction::confirm(message)?;
                }
                Err(err) => return Err(err.into()),
            }
        }
        Err(Failure::new("giving up on the security key"))
    }

    /// Proves presence with a touch of one of the store's keys.
    pub fn touch_key(&mut self) -> Result<KeyInfo> {
        self.verify_key(None)
    }

    pub fn verify_key(&mut self, device: Option<&str>) -> Result<KeyInfo> {
        let (selected, target) = crate::keys::approval_target(self, device)?;
        let device = selected.as_deref();
        let prompt = if target.starts_with("nod (") {
            format!("Approve in nod to {}.", self.purpose)
        } else {
            format!("Use {target} to {}.", self.purpose)
        };
        let key = self.with_key(
            &prompt,
            |pin| {
                let auth = AuthenticateKey { pin };
                match device {
                    Some(device) => Call::AuthenticateKeyOn {
                        device: device.into(),
                        auth,
                    },
                    None => Call::AuthenticateKey(auth),
                }
            },
            |reply| match reply {
                Reply::Key(key) => Some(key),
                _ => None,
            },
        )?;
        self.elevated = true;
        Ok(key)
    }

    /// Unlocks with a touch of one of the store's keys.
    pub fn unlock_key(&mut self, device: Option<&str>) -> Result<()> {
        let (selected, target) = crate::keys::approval_target(self, device)?;
        self.with_key(
            &format!("Use {target} to unlock the vault."),
            |pin| {
                Call::Unlock(Unlock {
                    credential: Credential::Key(KeyPin {
                        pin,
                        device: selected.clone(),
                    }),
                })
            },
            |reply| matches!(reply, Reply::Done).then_some(()),
        )?;
        self.elevated = true;
        Ok(())
    }

    /// Presents a password this program already has, such as the one a
    /// store was just created with, so that nothing asks for it again.
    pub fn present(&mut self, password: Secret) -> Result<()> {
        self.client.call(Call::Authenticate(Authenticate {
            password: copy(&password),
        }))?;
        self.elevated = true;
        self.presented = Some(password);
        Ok(())
    }

    /// The store password, asking for it if it was not presented yet.
    pub fn store_password(&mut self) -> Result<Secret> {
        self.authenticate(true, None)?;
        self.presented
            .as_ref()
            .map(copy)
            .ok_or_else(|| Failure::new("store password was not verified"))
    }

    /// A call that needs the password presented a moment ago, which
    /// [`Session::elevate`] did, and may take a file. A moment may have
    /// passed while the user did something else, so the password is
    /// presented again when the core asks for it.
    pub fn call_fresh(
        &mut self,
        make: impl Fn() -> Call,
        file: Option<BorrowedFd<'_>>,
    ) -> std::result::Result<Reply, ClientError> {
        match self.client.call_with_fd(make(), file) {
            Err(ClientError::Server(body))
                if body.code == ErrorCode::NeedsConsent && body.level == Some(Level::Touch) =>
            {
                self.touch_key().map_err(|failure| {
                    ClientError::Server(ErrorBody::new(ErrorCode::Denied, failure.message))
                })?;
                self.client.call_with_fd(make(), file)
            }
            Err(ClientError::Server(body)) if body.code == ErrorCode::NeedsConsent => {
                let Some(password) = self.presented.as_ref().map(copy) else {
                    return Err(ClientError::Server(body));
                };
                self.client
                    .call(Call::Authenticate(Authenticate { password }))?;
                self.client.call_with_fd(make(), file)
            }
            other => other,
        }
    }

    pub fn call_with_file(
        &mut self,
        make: impl Fn() -> Call,
        file: BorrowedFd<'_>,
    ) -> std::result::Result<Reply, ClientError> {
        self.call_fresh(make, Some(file))
    }

    /// Makes a call, asking for the password when the core says it is
    /// locked or wants consent, then tries once more.
    pub fn request(&mut self, make: impl Fn() -> Call) -> Result<Reply> {
        match self.client.call(make()) {
            Err(ClientError::Server(body))
                if !self.elevated
                    && (body.code == ErrorCode::Locked || body.code == ErrorCode::NeedsConsent) =>
            {
                self.elevate()?;
                Ok(self.client.call(make())?)
            }
            other => Ok(other?),
        }
    }
}
