//! One process, one invocation. Terminal input is independent of data streams.
use crate::session::{Failure, Result};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::OnceLock;
use zeroize::Zeroizing;

#[derive(Default)]
pub struct Options {
    pub json: bool,
    pub no_input: bool,
    pub recovery_fd: Option<i32>,
}

static OPTIONS: OnceLock<Options> = OnceLock::new();

pub fn options() -> &'static Options {
    OPTIONS.get_or_init(Options::default)
}

pub fn configure(options: Options, password: Option<i32>) -> Result<()> {
    if let Some(fd) = password {
        // SAFETY: F_GETFL only inspects an inherited descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 {
            return Err(Failure::usage(format!("file descriptor {fd} is not open")));
        }
        if flags & libc::O_ACCMODE == libc::O_WRONLY || flags & libc::O_PATH != 0 {
            return Err(Failure::usage("password descriptor must be readable"));
        }
    }
    if let Some(fd) = options.recovery_fd {
        if fd < 3 || Some(fd) == password {
            return Err(Failure::new(
                "use a separate recovery descriptor numbered 3 or higher",
            ));
        }
        // SAFETY: this inspects an existing descriptor without taking ownership.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || flags & libc::O_ACCMODE == libc::O_RDONLY || flags & libc::O_PATH != 0 {
            return Err(Failure::new(
                "recovery descriptor must already be open for writing",
            ));
        }
        let target = std::fs::metadata(format!("/proc/self/fd/{fd}"))?;
        use std::os::unix::fs::MetadataExt;
        for other in [Some(0), Some(1), Some(2), password].into_iter().flatten() {
            if std::fs::metadata(format!("/proc/self/fd/{other}"))
                .is_ok_and(|m| m.ino() == target.ino() && m.dev() == target.dev())
            {
                return Err(Failure::new(
                    "recovery destination overlaps an input or output stream",
                ));
            }
        }
    }
    OPTIONS
        .set(options)
        .map_err(|_| Failure::new("options already configured"))
}

pub fn terminal() -> io::Result<File> {
    if options().no_input {
        return Err(io::Error::other("interaction disabled by --no-input"));
    }
    OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| io::Error::other("a controlling terminal is required"))
}

/// rpassword prints its prompt before configuring the terminal. Turn echo
/// off first so a terminal replying immediately cannot echo a credential.
pub fn password(prompt: &str) -> io::Result<String> {
    let tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let guard = SilentInput::begin(tty)?;
    let result = rpassword::prompt_password(prompt);
    drop(guard);
    result
}

struct SilentInput {
    tty: File,
    original: libc::termios,
    mask: libc::sigset_t,
}

impl SilentInput {
    fn begin(tty: File) -> io::Result<Self> {
        // rpassword raises SIGINT on Ctrl-C. Defer that signal on this
        // thread until the pre-prompt settings have been restored.
        // SAFETY: the C functions initialize plain termios and sigset_t
        // structures. The owned terminal remains open through Drop.
        unsafe {
            let mut original = std::mem::zeroed::<libc::termios>();
            if libc::tcgetattr(tty.as_raw_fd(), &mut original) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut signals = std::mem::zeroed::<libc::sigset_t>();
            let mut mask = std::mem::zeroed::<libc::sigset_t>();
            libc::sigemptyset(&mut signals);
            libc::sigaddset(&mut signals, libc::SIGINT);
            let error = libc::pthread_sigmask(libc::SIG_BLOCK, &signals, &mut mask);
            if error != 0 {
                return Err(io::Error::from_raw_os_error(error));
            }
            let guard = Self {
                tty,
                original,
                mask,
            };
            let mut quiet = original;
            quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
            if libc::tcsetattr(guard.tty.as_raw_fd(), libc::TCSANOW, &quiet) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(guard)
        }
    }
}

impl Drop for SilentInput {
    fn drop(&mut self) {
        // SAFETY: both settings came from the same thread and open tty.
        unsafe {
            libc::tcsetattr(self.tty.as_raw_fd(), libc::TCSANOW, &self.original);
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.mask, std::ptr::null_mut());
        }
    }
}

pub fn prompt(text: &str) -> Result<()> {
    writeln!(terminal()?, "{text}")?;
    Ok(())
}

pub fn confirm(question: &str) -> Result<()> {
    if crate::output::confirm(question)? {
        Ok(())
    } else {
        Err(Failure::new("cancelled"))
    }
}

pub enum Recovery {
    Descriptor(File),
    Terminal(File),
}

impl Recovery {
    pub fn prepare(rotate: bool) -> Result<Self> {
        if let Some(fd) = options().recovery_fd {
            // SAFETY: fcntl returns a new descriptor owned by this scope.
            let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
            if dup < 0 {
                return Err(io::Error::last_os_error().into());
            }
            // SAFETY: dup succeeded and has not been wrapped elsewhere.
            return Ok(Self::Descriptor(unsafe { File::from_raw_fd(dup) }));
        }
        let tty = terminal().map_err(|_| {
            Failure::new(
                "use a terminal or supply --recovery-fd FD before creating a recovery code",
            )
        })?;
        if !alternate() {
            prompt("The recovery code may remain in terminal history.")?;
        }
        confirm(if rotate {
            "Replace the recovery code and display the new one here?"
        } else {
            "Show the recovery code on this terminal?"
        })?;
        Ok(Self::Terminal(tty))
    }

    pub fn deliver(self, code: String) -> Result<()> {
        let code = Zeroizing::new(code);
        let write = || -> io::Result<()> {
            match self {
                Self::Descriptor(mut file) => writeln!(file, "{}", *code),
                Self::Terminal(mut tty) => {
                    let alt = alternate();
                    if alt {
                        write!(tty, "\x1b[?1049h\x1b[2J\x1b[H")?;
                    }
                    let result = (|| -> io::Result<()> {
                        writeln!(
                            tty,
                            "Recovery code\n\n{}\n\nSave this code outside the vault.",
                            *code
                        )?;
                        write!(tty, "Press Enter when saved.")?;
                        tty.flush()?;
                        if BufReader::new(&tty).read_line(&mut String::new())? == 0 {
                            return Err(io::ErrorKind::UnexpectedEof.into());
                        }
                        Ok(())
                    })();
                    if alt {
                        write!(tty, "\x1b[?1049l")?;
                    }
                    result
                }
            }
        };
        write().map_err(|_| {
            Failure::new("the vault changed but recovery code delivery failed. Rotate it again with vaultctl recovery rotate")
        })
    }
}

fn alternate() -> bool {
    std::env::var("TERM").is_ok_and(|t| {
        [
            "xterm",
            "screen",
            "tmux",
            "rxvt",
            "foot",
            "alacritty",
            "wezterm",
        ]
        .iter()
        .any(|p| t.starts_with(p))
    })
}
