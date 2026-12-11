//! The consent prompt for vaultd.
//!
//! The core starts this program with one end of a socket pair, sends it a
//! description of what is being asked, and reads back the password the user
//! types. The prompter holds no keys and makes no decisions: it shows the
//! request, collects an answer, and exits.

mod app;
mod demo;
mod dialog;
mod field;
mod helper;
mod keys;
mod overlay;
mod polkit;
mod text;
mod theme;
mod view;
mod widgets;
mod window;
mod wrap;

use std::os::fd::{AsFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use eframe::egui::{self, ColorImage, TextureOptions};
use helper::Reach;
use vaultd_proto::frame;
use vaultd_proto::polkit::{EXIT_AUTHENTICATED, EXIT_DISMISSED, PolkitRequest};
use vaultd_proto::prompt::{EXIT_NO_DISPLAY, PromptAnswer, PromptRequest, PromptSubject};
use vaultd_proto::{Call, Class, Client, ClientError, ErrorCode};

use dialog::{Dialog, Ending, Prompt};
use overlay::Unavailable;
use view::View;
use widgets::Face;
use window::Window;

const USAGE: &str = "\
Usage: vault-prompt [OPTIONS] --fd N
       vault-prompt [OPTIONS] --attach SOCKET
       vault-prompt [OPTIONS] --demo KIND[:CLASS] [--creator NAME] [--script PATH]
                    [--collection LABEL] [--key offer|only] [LABEL...]
       vault-prompt [OPTIONS] --polkit --fd N
       vault-prompt [OPTIONS] --polkit --demo touch [COMMAND...]
       vault-prompt [OPTIONS] --polkit --demo password

Show one consent prompt for vaultd, or one polkit request for
vault-polkit-agent.

Options:
      --fd N               Read the request from file descriptor N, a socket
                           inherited from vaultd
      --attach SOCKET      Connect to vaultd at SOCKET and show the pending
                           request, if there is one. Used when vaultd cannot
                           reach the display itself (system mode)
      --window             Show a normal window instead of an overlay that
                           grabs the keyboard. Must come first. Setting
                           VAULT_PROMPT_WINDOW in vaultd's environment has the
                           same effect
      --demo KIND[:CLASS]  Show a sample request without vaultd. KIND is unlock,
                           access, key or locked. CLASS is package, system,
                           sandboxed, user-binary, interpreter or opaque.
                           LABEL names the items asked for. After KIND,
                           --creator NAME, --script PATH and --collection
                           LABEL set the program that created the items, the
                           script an interpreter runs and the collection the
                           items are in. --key offer|only lets a security key
                           answer too, or alone; --fingerprint makes it read
                           a finger instead of asking for a PIN. The password
                           is \"demo\", the key's PIN \"1234\"
      --polkit             Show a polkit request that vault-polkit-agent sends
                           on descriptor N, and run PAM through polkit's
                           helper. Exits 0 once the user is authenticated,
                           1 if they closed the prompt. With --demo, a
                           sample that a touch answers, after a finger that
                           does not match; with a command, pkexec asking to
                           run it, which one touch answers. Or a password,
                           which is \"demo\"
  -h, --help               Print help
  -V, --version            Print version
";

/// A mistake on the command line: what was wrong, and where the help is.
fn usage(message: impl std::fmt::Display) -> String {
    format!("{message}\nTry 'vault-prompt --help'.")
}

fn main() -> ExitCode {
    // A prompt that connects to the core by itself is closed off only
    // once the core has seen which program it is: a process that hides
    // its memory from its own user hides its executable from the core's
    // look as well. It holds nothing worth reading before that.
    //
    // The desktop is asked for light or dark first: once hardened, the
    // portal will not answer this process.
    let theme = theme::system_theme();
    if !std::env::args().any(|arg| arg == "--attach") {
        harden();
    }
    match run(theme) {
        Ok(code) => code,
        Err(message) => {
            eprintln!("vault-prompt: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(theme: Option<egui::Theme>) -> Result<ExitCode, String> {
    if std::env::args()
        .skip(1)
        .any(|arg| arg == "-h" || arg == "--help")
    {
        print!("{USAGE}");
        return Ok(ExitCode::SUCCESS);
    }
    let mut args = std::env::args().skip(1).peekable();
    let window = args.next_if(|arg| arg == "--window").is_some()
        || std::env::var_os("VAULT_PROMPT_WINDOW").is_some_and(|value| !value.is_empty());
    // A second handle on the connection of a prompt that connected by
    // itself: the core did not start it and does not see how it ends, so
    // "nowhere to show this" has to be said in words.
    let mut attached = None;
    let (sock, core) = match args.next().as_deref() {
        Some("--attach") => {
            let socket = args
                .next()
                .ok_or_else(|| usage("--attach requires a socket path"))?;
            let sock = attach(Path::new(&socket));
            harden();
            let Some(sock) = sock? else {
                // Another prompt was there first, or the request is gone.
                return Ok(ExitCode::SUCCESS);
            };
            attached = Some(sock.try_clone().map_err(|err| err.to_string())?);
            (sock, None)
        }
        Some("--fd") => (inherited(args.next())?, None),
        Some("--polkit") => return run_polkit(window, theme, args.collect()),
        Some("--demo") => {
            let spec = args
                .next()
                .ok_or_else(|| usage(format!("--demo requires a prompt kind ({})", demo::KINDS)))?;
            let (request, pretend) = demo::request(&spec, args.collect()).map_err(usage)?;
            let (sock, core) = demo::start(request, pretend).map_err(|e| e.to_string())?;
            (sock, Some(core))
        }
        Some("-V" | "--version") => {
            println!("vault-prompt {}", env!("CARGO_PKG_VERSION"));
            return Ok(ExitCode::SUCCESS);
        }
        Some(other) => return Err(usage(format!("unexpected argument {other:?}"))),
        None => return Err(usage("expected --fd, --attach, --demo or --polkit")),
    };

    let request: PromptRequest = match frame::recv(sock.as_fd()) {
        Ok(Some(frame)) => frame::decode(&frame.payload).map_err(|e| e.to_string())?,
        Ok(None) => return Err("vaultd closed the socket before sending a request".into()),
        Err(err) => return Err(format!("cannot read the request: {err}")),
    };

    // Everything that does not need a window happens first: fonts, the
    // requester's name and icon, and how tall the prompt will be.
    let fonts = theme::Fonts::find(theme);
    let known = app::lookup(&request.subject);
    // A sandboxed app goes by its app id, which is what its sandbox gives
    // and the caution names. The Name of its desktop entry only picks the
    // letter that stands in for a missing icon.
    let name = match request.subject.class {
        Class::Sandboxed => request.subject.name.clone(),
        _ => known
            .name
            .clone()
            .unwrap_or_else(|| text::fallback_name(&request.subject)),
    };
    let letter = letter_of(&request.subject, known.name.as_deref(), &name);
    let size = view::measure(&request, &fonts, &name);

    // Where the compositor lets it, the prompt is an overlay that keeps the
    // keyboard. Everywhere else, and when asked to, it is a window.
    let overlay = if window {
        Err(Unavailable::Absent)
    } else {
        overlay::open(size)
    };
    let overlay = match overlay {
        Ok(overlay) => overlay,
        Err(why) => {
            if let Unavailable::Failed(why) = why {
                eprintln!("vault-prompt: cannot show an overlay, using a window instead: {why}");
            }
            let code = show_window(request, fonts, known.icon, &name, letter, size, sock);
            // The window owned the socket; it is closed by now, which ends
            // a demo core.
            if let Some(core) = core {
                let _ = core.join();
            }
            if code == ExitCode::from(EXIT_NO_DISPLAY)
                && let Some(sock) = attached
                && let Ok(payload) = frame::encode(&PromptAnswer::NoDisplay)
            {
                let _ = frame::send(sock.as_fd(), &payload, None);
            }
            return Ok(code);
        }
    };
    let ctx = overlay.ctx().clone();
    fonts.install(&ctx);
    let face = face_of(&ctx, known.icon, request.subject.class, letter);
    let view = View::new(request, fonts.strong, name, face, true, size.x);
    let mut dialog = Dialog::new(view, sock, overlay.waker());
    let shown = overlay.run(&mut dialog);
    if shown.is_err() {
        // Nobody can answer a prompt that is not there.
        dialog.cancel();
    }
    let ending = dialog.ending();
    drop(dialog);
    if let Some(core) = core {
        let _ = core.join();
    }
    match (shown, ending) {
        (Err(err), _) => {
            eprintln!("vault-prompt: the prompt closed unexpectedly: {err}");
            Ok(ExitCode::from(EXIT_NO_DISPLAY))
        }
        (Ok(()), _) => Ok(ExitCode::SUCCESS),
    }
}

/// The socket the starting program passed as descriptor `number`.
fn inherited(number: Option<String>) -> Result<OwnedFd, String> {
    let fd: RawFd = number
        .and_then(|n| n.parse().ok())
        .filter(|fd| *fd > 2)
        .ok_or_else(|| usage("--fd requires a file descriptor number above 2"))?;
    // SAFETY: F_GETFD only reports whether the descriptor is open.
    if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err(format!("file descriptor {fd} is not open"));
    }
    // SAFETY: the program that started this one passed the descriptor for
    // it to own, and nothing else in this process uses it. It came through
    // exec open, and goes no further than this process.
    unsafe {
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Shows the prompt polkit asks through, for `vault-polkit-agent`, and says
/// by the exit status whether the user was let in.
/// `theme` is what the desktop said before the process was hardened: the
/// portal will not answer it after.
fn run_polkit(
    window: bool,
    theme: Option<egui::Theme>,
    args: Vec<String>,
) -> Result<ExitCode, String> {
    let mut args = args.into_iter();
    let (request, reach) = match args.next().as_deref() {
        Some("--fd") => {
            let sock = inherited(args.next())?;
            let request: PolkitRequest = match frame::recv(sock.as_fd()) {
                Ok(Some(frame)) => frame::decode(&frame.payload).map_err(|e| e.to_string())?,
                Ok(None) => {
                    return Err("the agent closed the socket before sending a request".into());
                }
                Err(err) => return Err(format!("cannot read the request: {err}")),
            };
            (request, Reach::system())
        }
        Some("--demo") => {
            let kind = args
                .next()
                .ok_or_else(|| usage("--polkit --demo requires touch or password"))?;
            let command: Vec<String> = args.by_ref().collect();
            if kind != "touch" && !command.is_empty() {
                return Err(usage("only --polkit --demo touch takes a command"));
            }
            demo::polkit(&kind, &command).map_err(usage)?
        }
        _ => return Err(usage("--polkit requires --fd N or --demo touch|password")),
    };

    let request = polkit::legible(request);
    let fonts = theme::Fonts::find(theme);
    // The program that asked, by the name and icon its desktop entry
    // gives, where it is a program the system installed. Any other could
    // be a file of the user's named after one that is, to be shown as it.
    let installed = request.program.as_ref().filter(|program| program.installed);
    let known = installed.map(|program| {
        let subject = PromptSubject {
            class: Class::Package,
            name: Path::new(&program.exe)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
            exe: program.exe.clone(),
            pid: program.pid,
            ancestry: Vec::new(),
            script: None,
        };
        let app = app::lookup(&subject);
        (app.name.unwrap_or(subject.name), app.icon)
    });
    let (name, icon) = match known {
        Some((name, icon)) => (Some(name), icon),
        None => (None, None),
    };
    let letter = name
        .as_deref()
        .and_then(|name| name.chars().find(|c| c.is_alphanumeric()))
        .unwrap_or('?');
    let size = polkit::measure(&request, &fonts, name.as_deref());

    let make = move |ctx: &egui::Context, round: bool, wake: Box<dyn Fn() + Send>| {
        fonts.install(ctx);
        let face = match icon {
            Some(icon) => Face::Icon(ctx.load_texture("requester", icon, TextureOptions::LINEAR)),
            None => Face::Letter(letter),
        };
        let view = polkit::PolkitView::new(request, fonts.strong, name, face, round, size.x);
        Box::new(polkit::PolkitDialog::new(view, reach, wake)) as Box<dyn Prompt>
    };
    let ending = show(window, text::polkit_window(), size, make)?;
    Ok(ExitCode::from(match ending {
        Some(Ending::Accepted) => EXIT_AUTHENTICATED,
        Some(_) => EXIT_DISMISSED,
        None => EXIT_NO_DISPLAY,
    }))
}

/// Shows a prompt as an overlay, or as a window where it cannot be one or
/// `window` says so, until it has ended. `None` where it could not be shown
/// at all.
fn show(
    window: bool,
    title: String,
    size: egui::Vec2,
    make: impl FnOnce(&egui::Context, bool, Box<dyn Fn() + Send>) -> Box<dyn Prompt> + 'static,
) -> Result<Option<Ending>, String> {
    let overlay = if window {
        Err(Unavailable::Absent)
    } else {
        overlay::open(size)
    };
    let overlay = match overlay {
        Ok(overlay) => overlay,
        Err(why) => {
            if let Unavailable::Failed(why) = why {
                eprintln!("vault-prompt: cannot show an overlay, using a window instead: {why}");
            }
            return Ok(open_window(title, size, make));
        }
    };
    let ctx = overlay.ctx().clone();
    let mut prompt = make(&ctx, true, Box::new(overlay.waker()));
    let shown = overlay.run(prompt.as_mut());
    if shown.is_err() {
        prompt.cancel();
    }
    match shown {
        Err(err) => {
            eprintln!("vault-prompt: the prompt closed unexpectedly: {err}");
            Ok(None)
        }
        Ok(()) => Ok(Some(prompt.ending())),
    }
}

/// Shows a prompt as a window of its own and returns how it ended, or
/// `None` where no window could be opened.
fn open_window(
    title: String,
    size: egui::Vec2,
    make: impl FnOnce(&egui::Context, bool, Box<dyn Fn() + Send>) -> Box<dyn Prompt> + 'static,
) -> Option<Ending> {
    // The prompt has no title bar or frame on any desktop: it draws its own
    // outline. Its corners are round where what is behind them can show
    // through, which a Wayland compositor always allows and an X server
    // only with a compositing manager that nothing here can count on.
    let round = std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var_os("WAYLAND_SOCKET").is_some();

    let ending = Arc::new(Mutex::new(Ending::None));
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title.clone())
            .with_decorations(false)
            .with_transparent(round)
            .with_app_id("vault-prompt")
            .with_inner_size(size)
            .with_resizable(false)
            .with_minimize_button(false)
            .with_maximize_button(false)
            .with_window_type(egui::X11WindowType::Dialog)
            .with_always_on_top(),
        centered: true,
        persist_window: false,
        // `Fonts::install` adds the same fallback the prompt was measured with.
        system_font_fallback: false,
        ..Default::default()
    };
    let shown = {
        let ending = Arc::clone(&ending);
        eframe::run_native(
            &text::app_title(),
            options,
            Box::new(move |cc| {
                let ctx = cc.egui_ctx.clone();
                let waker = ctx.clone();
                let prompt = make(&ctx, round, Box::new(move || waker.request_repaint()));
                Ok(Box::new(Window::new(prompt, ending)))
            }),
        )
    };

    let ending = *ending.lock().expect("ending lock");
    match (shown, ending) {
        (Err(err), Ending::None) => {
            let why = without_source(&err.to_string());
            eprintln!("vault-prompt: cannot show a window: {why}");
            None
        }
        (_, ending) => Some(ending),
    }
}

/// Connects to the core at `socket` as the prompt for the request that is
/// waiting for one. `None` if none is.
/// What the toolkit's error says, less where in the toolkit's source it
/// was raised (`os error at <file>:<line>: <what>`). A path on the machine
/// that built this program says nothing on the one that runs it.
fn without_source(message: &str) -> String {
    const MARK: &str = "os error at ";
    let Some(start) = message.find(MARK) else {
        return message.to_owned();
    };
    let rest = &message[start + MARK.len()..];
    let located = rest.find(": ").filter(|end| {
        rest[..*end]
            .rsplit(':')
            .next()
            .is_some_and(|line| !line.is_empty() && line.bytes().all(|b| b.is_ascii_digit()))
    });
    match located {
        Some(end) => format!("{}{}", &message[..start], &rest[end + 2..]),
        None => message.to_owned(),
    }
}

fn attach(socket: &Path) -> Result<Option<OwnedFd>, String> {
    let (mut client, _) = Client::connect(socket, "vault-prompt")
        .map_err(|err| format!("cannot connect to vaultd at {}: {err}", socket.display()))?;
    match client.call(Call::ShowConsent) {
        Ok(_) => Ok(Some(OwnedFd::from(client.into_socket()))),
        Err(ClientError::Server(body)) if body.code == ErrorCode::NotFound => Ok(None),
        Err(err) => Err(format!("vaultd rejected this prompt: {err}")),
    }
}

/// Shows the consent prompt as a window of its own and returns when it is
/// closed.
fn show_window(
    request: PromptRequest,
    fonts: theme::Fonts,
    icon: Option<ColorImage>,
    name: &str,
    letter: char,
    size: egui::Vec2,
    sock: OwnedFd,
) -> ExitCode {
    let title = text::window_title(&request);
    let name = name.to_owned();
    let make = move |ctx: &egui::Context, round: bool, wake: Box<dyn Fn() + Send>| {
        fonts.install(ctx);
        let face = face_of(ctx, icon, request.subject.class, letter);
        let view = View::new(request, fonts.strong, name, face, round, size.x);
        Box::new(Dialog::new(view, sock, wake)) as Box<dyn Prompt>
    };
    match open_window(title, size, make) {
        None => ExitCode::from(EXIT_NO_DISPLAY),
        Some(_) => ExitCode::SUCCESS,
    }
}

/// What stands for the requesting program at the top of the prompt.
fn face_of(ctx: &egui::Context, icon: Option<ColorImage>, class: Class, letter: char) -> Face {
    match (icon, class) {
        (Some(icon), _) => Face::Icon(ctx.load_texture("requester", icon, TextureOptions::LINEAR)),
        (None, Class::Interpreter) => Face::Unnamed(">_"),
        (None, Class::Opaque) => Face::Unnamed("?"),
        (None, _) => Face::Letter(letter),
    }
}

/// The letter on the tile that stands in for a missing icon. A sandboxed
/// app's is that of its desktop entry's Name where it has one, else that
/// of the last part of its reverse-DNS app id, the part that names the app.
fn letter_of(subject: &PromptSubject, entry: Option<&str>, name: &str) -> char {
    let first = |text: &str| text.chars().find(|c| c.is_alphanumeric());
    let found = match subject.class {
        Class::Sandboxed => entry
            .and_then(first)
            .or_else(|| subject.name.rsplit('.').next().and_then(first)),
        _ => None,
    };
    found.or_else(|| first(name)).unwrap_or('?')
}

/// Keeps the typed password out of core dumps and away from debuggers.
fn harden() {
    // SAFETY: two settings of this process: whether it can be dumped and
    // attached to, and how large a dump may be. Neither takes a pointer
    // beyond the limit struct, which lives on this stack.
    unsafe {
        let no: libc::c_ulong = 0;
        libc::prctl(libc::PR_SET_DUMPABLE, no, no, no, no);
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
    }
}

#[cfg(test)]
mod tests {
    use super::{Class, PromptSubject, letter_of, without_source};

    #[test]
    fn a_sandboxed_app_s_letter_is_that_of_its_entry_or_the_last_part_of_its_id() {
        let mut subject = PromptSubject {
            class: Class::Sandboxed,
            name: "app.ilo.browser".to_owned(),
            exe: "/app/bin/ilo".to_owned(),
            pid: 1,
            ancestry: Vec::new(),
            script: None,
        };
        assert_eq!(letter_of(&subject, Some("Ilo"), "app.ilo.browser"), 'I');
        assert_eq!(letter_of(&subject, None, "app.ilo.browser"), 'b');
        subject.name = "firefox".to_owned();
        assert_eq!(letter_of(&subject, None, "firefox"), 'f');
        subject.class = Class::Package;
        assert_eq!(letter_of(&subject, Some("Firefox"), "Firefox"), 'F');
        assert_eq!(letter_of(&subject, None, "--"), '?');
    }

    #[test]
    fn an_error_is_shown_without_the_source_file_it_came_from() {
        assert_eq!(
            without_source(
                "winit EventLoopError: os error at /home/builder/.cargo/registry/src/\
                 index.crates.io-1949cf8c6b5b557f/winit-0.30.13/src/platform_impl/linux/\
                 mod.rs:765: neither WAYLAND_DISPLAY nor WAYLAND_SOCKET nor DISPLAY is set."
            ),
            "winit EventLoopError: neither WAYLAND_DISPLAY nor WAYLAND_SOCKET nor DISPLAY is set."
        );
        // Anything else is left as it is.
        for plain in [
            "no EGL display",
            "os error at a place that is no file: nothing",
            "os error at ",
        ] {
            assert_eq!(without_source(plain), plain);
        }
    }
}
