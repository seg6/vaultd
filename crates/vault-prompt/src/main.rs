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
mod keys;
mod overlay;
mod text;
mod theme;
mod view;
mod widgets;
mod window;

use std::os::fd::{AsFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use eframe::egui::{self, ColorImage, TextureOptions};
use vaultd_proto::frame;
use vaultd_proto::prompt::{EXIT_NO_DISPLAY, PromptAnswer, PromptRequest};
use vaultd_proto::{Call, Class, Client, ClientError, ErrorCode};

use dialog::{Dialog, Ending};
use overlay::Unavailable;
use view::View;
use widgets::Face;
use window::Window;

const USAGE: &str = "\
Usage: vault-prompt [--window] --fd N
       vault-prompt [--window] --attach SOCKET
       vault-prompt [--window] --demo KIND[:CLASS] [LABEL...]

Shows one consent prompt for the vaultd core.

  --fd N       Socket inherited from the core.
  --attach SOCKET
               Connect to the core listening there and show the request
               that is waiting for a prompt, if one is. For a core that
               cannot reach the display (system mode); the session's front
               end starts the prompt this way.
  --window     Show an ordinary window even where the compositor would let
               the prompt be an overlay that keeps the keyboard. Setting
               VAULT_PROMPT_WINDOW in the core's environment does the same.
  --demo SPEC  Show a made-up request without a core. KIND is unlock or
               access; CLASS is package, system, sandboxed, user-binary,
               interpreter or opaque. The password is \"demo\".
  -h, --help
  -V, --version
";

fn main() -> ExitCode {
    // A prompt that connects to the core by itself is closed off only
    // once the core has seen which program it is: a process that hides
    // its memory from its own user hides its executable from the core's
    // look as well. It holds nothing worth reading before that.
    if !std::env::args().any(|arg| arg == "--attach") {
        harden();
    }
    match run() {
        Ok(code) => code,
        Err(message) => {
            eprintln!("vault-prompt: {message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let mut args = std::env::args().skip(1).peekable();
    let window = args.next_if(|arg| arg == "--window").is_some()
        || std::env::var_os("VAULT_PROMPT_WINDOW").is_some_and(|value| !value.is_empty());
    // A second handle on the connection of a prompt that connected by
    // itself: the core did not start it and does not see how it ends, so
    // "nowhere to show this" has to be said in words.
    let mut attached = None;
    let (sock, core) = match args.next().as_deref() {
        Some("--attach") => {
            let socket = args.next().ok_or("--attach needs the core's socket")?;
            let sock = attach(Path::new(&socket));
            harden();
            let Some(sock) = sock? else {
                // Another prompt was there first, or the request is gone.
                return Ok(ExitCode::SUCCESS);
            };
            attached = Some(sock.try_clone().map_err(|err| err.to_string())?);
            (sock, None)
        }
        Some("--fd") => {
            let fd: RawFd = args
                .next()
                .and_then(|n| n.parse().ok())
                .filter(|fd| *fd > 2)
                .ok_or("--fd needs a descriptor number above 2")?;
            // SAFETY: F_GETFD only reports whether the descriptor is open.
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
                return Err(format!("descriptor {fd} is not open"));
            }
            // SAFETY: the core passed this descriptor for the prompter to
            // own, and nothing else in this process uses it. It came
            // through exec open, and goes no further than this process.
            unsafe {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                (OwnedFd::from_raw_fd(fd), None)
            }
        }
        Some("--demo") => {
            let spec = args.next().ok_or("--demo needs a kind")?;
            let request = demo::request(&spec, args.collect())?;
            let (sock, core) = demo::start(request).map_err(|e| e.to_string())?;
            (sock, Some(core))
        }
        Some("-h" | "--help") => {
            print!("{USAGE}");
            return Ok(ExitCode::SUCCESS);
        }
        Some("-V" | "--version") => {
            println!("vault-prompt {}", env!("CARGO_PKG_VERSION"));
            return Ok(ExitCode::SUCCESS);
        }
        _ => return Err(format!("bad arguments\n{USAGE}")),
    };

    let request: PromptRequest = match frame::recv(sock.as_fd()) {
        Ok(Some(frame)) => frame::decode(&frame.payload).map_err(|e| e.to_string())?,
        Ok(None) => return Err("the core closed the socket before sending a request".into()),
        Err(err) => return Err(format!("cannot read the request: {err}")),
    };

    // Everything that does not need a window happens first: fonts, the
    // requester's name and icon, and how tall the prompt will be.
    let fonts = theme::Fonts::find();
    let known = app::lookup(&request.subject);
    let name = known
        .name
        .unwrap_or_else(|| text::fallback_name(&request.subject));
    let height = view::measure(&request, &fonts, &name);

    // Where the compositor lets it, the prompt is an overlay that keeps the
    // keyboard. Everywhere else, and when asked to, it is a window.
    let overlay = if window {
        Err(Unavailable::Absent)
    } else {
        overlay::open(height)
    };
    let overlay = match overlay {
        Ok(overlay) => overlay,
        Err(why) => {
            if let Unavailable::Failed(why) = why {
                eprintln!("vault-prompt: no overlay, showing a window: {why}");
            }
            let code = show_window(request, fonts, known.icon, &name, height, sock);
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
    let face = face_of(&ctx, known.icon, request.subject.class, &name);
    let view = View::new(request, fonts.strong, name, face, true);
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
            eprintln!("vault-prompt: the prompt went away: {err}");
            Ok(ExitCode::from(EXIT_NO_DISPLAY))
        }
        (Ok(()), _) => Ok(ExitCode::SUCCESS),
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
        .map_err(|err| format!("cannot reach the core at {}: {err}", socket.display()))?;
    match client.call(Call::ShowConsent) {
        Ok(_) => Ok(Some(OwnedFd::from(client.into_socket()))),
        Err(ClientError::Server(body)) if body.code == ErrorCode::NotFound => Ok(None),
        Err(err) => Err(format!("the core does not take this prompt: {err}")),
    }
}

/// Shows the prompt as a window of its own and returns when it is closed.
fn show_window(
    request: PromptRequest,
    fonts: theme::Fonts,
    icon: Option<ColorImage>,
    name: &str,
    height: f32,
    sock: OwnedFd,
) -> ExitCode {
    // The prompt has no title bar or frame on any desktop: it draws its own
    // outline. Its corners are round where what is behind them can show
    // through, which a Wayland compositor always allows and an X server
    // only with a compositing manager that nothing here can count on.
    let round = std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::env::var_os("WAYLAND_SOCKET").is_some();

    let ending = Arc::new(Mutex::new(Ending::None));
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(text::window_title(&request))
            .with_decorations(false)
            .with_transparent(round)
            .with_app_id("vault-prompt")
            .with_inner_size([theme::WIDTH, height])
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
        let name = name.to_owned();
        eframe::run_native(
            &text::app_title(),
            options,
            Box::new(move |cc| {
                let ctx = cc.egui_ctx.clone();
                fonts.install(&ctx);
                let face = face_of(&ctx, icon, request.subject.class, &name);
                let view = View::new(request, fonts.strong, name, face, round);
                let wake = move || ctx.request_repaint();
                Ok(Box::new(Window::new(Dialog::new(view, sock, wake), ending)))
            }),
        )
    };

    let ending = *ending.lock().expect("ending lock");
    match (shown, ending) {
        (Err(err), Ending::None) => {
            let why = without_source(&err.to_string());
            eprintln!("vault-prompt: cannot show a window: {why}");
            ExitCode::from(EXIT_NO_DISPLAY)
        }
        _ => ExitCode::SUCCESS,
    }
}

/// What stands for the requesting program at the top of the prompt.
fn face_of(ctx: &egui::Context, icon: Option<ColorImage>, class: Class, name: &str) -> Face {
    match (icon, class) {
        (Some(icon), _) => Face::Icon(ctx.load_texture("requester", icon, TextureOptions::LINEAR)),
        (None, Class::Interpreter) => Face::Unnamed(">_"),
        (None, Class::Opaque) => Face::Unnamed("?"),
        (None, _) => Face::Letter(name.chars().find(|c| c.is_alphanumeric()).unwrap_or('?')),
    }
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
    use super::without_source;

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
