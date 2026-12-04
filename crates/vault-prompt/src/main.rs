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
mod text;
mod theme;
mod view;
mod widgets;
mod window;

use std::os::fd::{AsFd, FromRawFd, OwnedFd, RawFd};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

use eframe::egui::{self, ColorImage, TextureOptions};
use vaultd_proto::Class;
use vaultd_proto::frame;
use vaultd_proto::prompt::{EXIT_NO_DISPLAY, PromptRequest};

use dialog::{Dialog, Ending};
use view::View;
use widgets::Face;
use window::Window;

const USAGE: &str = "\
Usage: vault-prompt --fd N
       vault-prompt --demo KIND[:CLASS] [LABEL...]

Shows one consent prompt for the vaultd core.

  --fd N       Socket inherited from the core.
  --demo SPEC  Show a made-up request without a core. KIND is unlock or
               access; CLASS is package, system, sandboxed, user-binary,
               interpreter or opaque. The password is \"demo\".
  -h, --help
  -V, --version
";

fn main() -> ExitCode {
    harden();
    match run() {
        Ok(code) => code,
        Err(message) => {
            eprintln!("vault-prompt: {message}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let mut args = std::env::args().skip(1);
    let (sock, core) = match args.next().as_deref() {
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

    let code = show_window(request, fonts, known.icon, &name, height, sock);
    // The window owned the socket; it is closed by now, which ends a demo
    // core.
    if let Some(core) = core {
        let _ = core.join();
    }
    Ok(code)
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
            eprintln!("vault-prompt: cannot show a window: {err}");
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
