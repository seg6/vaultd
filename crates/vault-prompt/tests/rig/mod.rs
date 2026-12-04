//! A headless sway for a test to show the prompt in.
//!
//! The tests need `sway` and `wtype`, and say so and pass without them. With
//! `VAULTD_REQUIRE_SWAY` set they fail instead, which is for machines that
//! are meant to have both.

#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;
use smithay_client_toolkit::reexports::client::globals::{GlobalListContents, registry_queue_init};
use smithay_client_toolkit::reexports::client::protocol::wl_pointer::ButtonState;
use smithay_client_toolkit::reexports::client::protocol::wl_registry;
use smithay_client_toolkit::reexports::client::{
    Connection, Dispatch, EventQueue, QueueHandle, delegate_noop,
};
use smithay_client_toolkit::reexports::protocols_wlr::virtual_pointer::v1::client::{
    zwlr_virtual_pointer_manager_v1::ZwlrVirtualPointerManagerV1,
    zwlr_virtual_pointer_v1::ZwlrVirtualPointerV1,
};

pub const PROMPT: &str = env!("CARGO_BIN_EXE_vault-prompt");
pub const PATIENCE: Duration = Duration::from_secs(15);
const SCREEN: (u32, u32) = (1280, 800);
/// The left button, as input devices number it.
const BTN_LEFT: u32 = 0x110;

pub fn on_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(program).is_file()))
}

/// Says why a test is not run, or fails where it has to run.
pub fn skip(why: &str) {
    assert!(std::env::var_os("VAULTD_REQUIRE_SWAY").is_none(), "{why}");
    eprintln!("{why}");
}

/// Waits until `done` says so, and gives up loudly.
pub fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        sleep(Duration::from_millis(50));
    }
}

/// A line of what a Wayland client says to its compositor and hears from
/// it, which the client writes down when `WAYLAND_DEBUG` is set. The
/// tests go by the prompt's own account of itself: a compositor has no
/// common way to say which overlays it shows.
fn spoken(line: &str) -> bool {
    line.starts_with('[')
}

/// What a prompt wrote down, by the process that wrote it.
fn trace(dir: &Path, pid: u32) -> String {
    fs::read_to_string(dir.join("traces").join(pid.to_string())).unwrap_or_default()
}

/// Whether a process is there and has not ended.
fn alive(pid: u32) -> bool {
    fs::read_to_string(format!("/proc/{pid}/stat"))
        .ok()
        .and_then(|stat| Some(stat.rsplit_once(") ")?.1.chars().next()? != 'Z'))
        .unwrap_or(false)
}

/// Where the overlay of a prompt is, once it is shown and has the
/// keyboard: left, top, width and height. Shown means that the compositor
/// has said a frame of it reached the screen. Before its first frame the
/// prompt has nothing a key or a click could land on, and what is typed
/// at it then is lost. A layer surface that asks for
/// no edge is put in the middle of the screen at the size it was told.
fn overlay_of(trace: &str) -> Option<[i64; 4]> {
    let mut asked = false;
    let mut size = None;
    let mut keyboard = false;
    // The callbacks asked for with a frame, and whether one of them came
    // back while the overlay had its size and the keyboard.
    let mut frames: Vec<&str> = Vec::new();
    let mut drawn = false;
    for line in trace.lines().filter(|line| spoken(line)) {
        if let Some((_, callback)) = line.split_once(".frame(new id ") {
            frames.push(callback.trim_end_matches(')'));
        } else if let Some((callback, _)) = line.split_once(".done(") {
            let callback = callback.rsplit(' ').next().unwrap_or_default();
            if let Some(known) = frames.iter().position(|frame| *frame == callback) {
                frames.swap_remove(known);
                drawn |= size.is_some() && keyboard;
            }
        }
        if line.contains("get_layer_surface(") {
            // The layer is a number: 3 is the one above everything.
            asked = line.contains(", 3, \"vault-prompt\")");
        } else if line.contains("zwlr_layer_surface_v1") && line.contains(".configure(") {
            let numbers: Vec<i64> = line
                .rsplit_once('(')?
                .1
                .trim_end_matches(')')
                .split(", ")
                .filter_map(|number| number.parse().ok())
                .collect();
            if let [_, width, height] = numbers[..] {
                size = Some((width, height));
            }
        } else if line.contains("wl_keyboard") && line.contains(".enter(") {
            keyboard = true;
        } else if line.contains("wl_keyboard") && line.contains(".leave(") {
            keyboard = false;
            drawn = false;
        }
    }
    let (width, height) = size.filter(|_| asked && keyboard && drawn)?;
    let (screen_width, screen_height) = (i64::from(SCREEN.0), i64::from(SCREEN.1));
    Some([
        (screen_width - width) / 2,
        (screen_height - height) / 2,
        width,
        height,
    ])
}

/// A prompt that was started, and what it said when it ended. It knows
/// the directory of the compositor it runs in, where what it and the
/// compositor wrote is kept.
pub struct Prompt(Child, PathBuf, PathBuf);

impl Prompt {
    pub fn running(&mut self) -> bool {
        self.0.try_wait().expect("wait for the prompt").is_none()
    }

    /// Waits for the prompt to end by itself and returns what the demo
    /// core printed: `accepted`, `cancelled` or `closed`.
    pub fn outcome(mut self) -> String {
        wait_for("the prompt to end", || !self.running());
        self.said()
    }

    /// What the prompt wrote to standard error, without its talk with
    /// the compositor.
    fn said(&self) -> String {
        trace(&self.2, self.0.id())
            .lines()
            .filter(|line| !spoken(line))
            .map(|line| format!("{line}\n"))
            .collect()
    }

    /// Waits for the prompt to be on screen. A prompt that never gets
    /// there is ended, and what it had to say about it goes with the
    /// failure: on a machine nobody sits at, that is all there is to go by.
    pub fn shown(mut self, what: &str, mut there: impl FnMut() -> bool) -> Prompt {
        let deadline = Instant::now() + PATIENCE;
        while !there() {
            if Instant::now() >= deadline {
                let _ = self.0.kill();
                let _ = self.0.wait();
                panic!(
                    "timed out waiting for {what}; the prompt said:\n{}\nand sway:\n{}\nand between them:\n{}",
                    self.said(),
                    fs::read_to_string(&self.1).unwrap_or_default(),
                    trace(&self.2, self.0.id())
                );
            }
            sleep(Duration::from_millis(50));
        }
        // Shown is not yet drawn and listening.
        sleep(Duration::from_millis(300));
        self
    }
}

impl Drop for Prompt {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A headless sway with a directory, a socket and a keyboard of its own.
pub struct Sway {
    pub dir: PathBuf,
    log: PathBuf,
    sway: Child,
    keyboard: Option<Child>,
}

impl Sway {
    /// Starts one, or says why not and returns nothing.
    pub fn start(name: &str) -> Option<Sway> {
        let missing: Vec<&str> = ["sway", "swaymsg", "wtype"]
            .into_iter()
            .filter(|program| !on_path(program))
            .collect();
        if !missing.is_empty() {
            skip(&format!(
                "not run: no {} on this machine",
                missing.join(", ")
            ));
            return None;
        }

        // Socket paths are short, so the directory is too.
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("sway-{name}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("make a runtime directory");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("make it private");
        let config = dir.join("config");
        let (width, height) = SCREEN;
        fs::write(
            &config,
            format!("output HEADLESS-1 resolution {width}x{height} scale 1\nxwayland disable\n"),
        )
        .expect("write sway's configuration");

        // The prompt is started through a script that has it write down
        // its talk with the compositor, in a file named by its process.
        fs::create_dir_all(dir.join("traces")).expect("a directory for traces");
        let wrapper = dir.join("prompt");
        fs::write(
            &wrapper,
            format!(
                "#!/bin/sh\nWAYLAND_DEBUG=1 exec '{PROMPT}' \"$@\" 2> '{}'/$$\n",
                dir.join("traces").display()
            ),
        )
        .expect("write the script that starts the prompt");
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o700)).expect("make it run");

        // What sway has to say outlives the directory, for a test that
        // fails where nobody can look.
        let log = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("sway-{name}.log"));
        let said = fs::File::create(&log).expect("a file for sway's log");
        let sway = Command::new("sway")
            .arg("--config")
            .arg(&config)
            .env("XDG_RUNTIME_DIR", &dir)
            .env("SWAYSOCK", dir.join("sway.sock"))
            .env("WLR_BACKENDS", "headless")
            .env("WLR_LIBINPUT_NO_DEVICES", "1")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("WAYLAND_SOCKET")
            .env_remove("DISPLAY")
            .env_remove("I3SOCK")
            .stdout(Stdio::null())
            .stderr(said)
            .spawn()
            .expect("start sway");
        let mut rig = Sway {
            dir,
            log,
            sway,
            keyboard: None,
        };
        wait_for("sway's sockets", || {
            assert!(
                rig.sway.try_wait().expect("wait for sway").is_none(),
                "sway did not stay up"
            );
            rig.dir.join("wayland-1").exists() && rig.dir.join("sway.sock").exists()
        });
        // A headless seat has no keyboard until a program brings one, and
        // `wtype` takes its own away again when it is done. This one stays
        // for the whole test, the way a real keyboard does.
        let keyboard = rig.command("wtype").args(["-s", "600000", ""]).spawn();
        rig.keyboard = Some(keyboard.expect("start a keyboard"));
        sleep(Duration::from_millis(300));
        Some(rig)
    }

    /// A command that runs inside this compositor and nowhere else.
    pub fn command(&self, program: impl AsRef<std::ffi::OsStr>) -> Command {
        let mut command = Command::new(program);
        command
            .env("XDG_RUNTIME_DIR", &self.dir)
            .env("WAYLAND_DISPLAY", "wayland-1")
            .env("SWAYSOCK", self.dir.join("sway.sock"))
            // The prompt asks the desktop for its colour scheme. There is
            // no desktop here, and the one outside is none of its business.
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent")
            .env_remove("WAYLAND_SOCKET")
            .env_remove("DISPLAY")
            .env_remove("AT_SPI_BUS_ADDRESS");
        command
    }

    /// The program that starts the prompt in this compositor: for a core
    /// that starts its prompts itself.
    pub fn prompter(&self) -> PathBuf {
        self.dir.join("prompt")
    }

    pub fn prompt(&self, args: &[&str]) -> Prompt {
        let child = self
            .command(self.prompter())
            .args(args)
            .stdout(Stdio::null())
            .spawn()
            .expect("start the prompt");
        Prompt(child, self.log.clone(), self.dir.clone())
    }

    pub fn ask(&self, kind: &str) -> Value {
        let output = self
            .command("swaymsg")
            .args(["--raw", "--type", kind])
            .output()
            .expect("ask sway");
        serde_json::from_slice(&output.stdout).unwrap_or(Value::Null)
    }

    /// Where the overlays of the prompts that run here are: left, top,
    /// width and height, by each prompt's own account.
    pub fn overlays(&self) -> Vec<[i64; 4]> {
        let Ok(traces) = fs::read_dir(self.dir.join("traces")) else {
            return Vec::new();
        };
        traces
            .flatten()
            .filter_map(|file| file.file_name().to_str()?.parse::<u32>().ok())
            .filter(|pid| alive(*pid))
            .filter_map(|pid| overlay_of(&trace(&self.dir, pid)))
            .collect()
    }

    /// How many windows the prompt has, and whether one has the focus.
    pub fn windows(&self) -> (usize, bool) {
        fn walk(node: &Value, found: &mut (usize, bool)) {
            if node["app_id"] == "vault-prompt" {
                found.0 += 1;
                found.1 |= node["focused"] == true;
            }
            for children in ["nodes", "floating_nodes"] {
                for child in node[children].as_array().into_iter().flatten() {
                    walk(child, found);
                }
            }
        }
        let mut found = (0, false);
        walk(&self.ask("get_tree"), &mut found);
        found
    }

    /// Starts a prompt that is an overlay and waits until it is shown.
    pub fn overlay(&self, args: &[&str]) -> Prompt {
        let before = self.overlays().len();
        self.prompt(args)
            .shown("an overlay", || self.overlays().len() > before)
    }

    /// Starts a prompt that is a window and waits until it has the focus.
    pub fn window(&self, args: &[&str]) -> Prompt {
        let before = self.windows().0;
        let mut with_window = vec!["--window"];
        with_window.extend(args);
        self.prompt(&with_window)
            .shown("a window", || self.windows().0 > before)
    }

    pub fn wtype(&self, args: &[&str]) {
        let status = self
            .command("wtype")
            // wtype decodes its arguments by the locale, and refuses
            // anything past ASCII in the C locale.
            .env("LC_ALL", "C.UTF-8")
            .args(args)
            .status()
            .expect("run wtype");
        assert!(status.success(), "wtype {args:?} failed");
        sleep(Duration::from_millis(100));
    }

    pub fn type_text(&self, text: &str) {
        self.wtype(&[text]);
    }

    pub fn press(&self, key: &str) {
        self.wtype(&["-k", key]);
    }

    /// Clicks the left button at a place on the screen.
    pub fn click(&self, x: i64, y: i64) {
        let socket = UnixStream::connect(self.dir.join("wayland-1")).expect("reach sway");
        let conn = Connection::from_socket(socket).expect("talk to sway");
        let (globals, mut queue): (_, EventQueue<Mouse>) =
            registry_queue_init(&conn).expect("sway's globals");
        let qh = queue.handle();
        let manager: ZwlrVirtualPointerManagerV1 =
            globals.bind(&qh, 1..=2, ()).expect("a virtual pointer");
        let pointer = manager.create_virtual_pointer(None, &qh, ());
        let (width, height) = SCREEN;
        let mut step = |act: &dyn Fn(&ZwlrVirtualPointerV1)| {
            act(&pointer);
            pointer.frame();
            queue.roundtrip(&mut Mouse).expect("sway's answer");
            sleep(Duration::from_millis(150));
        };
        step(&|pointer| pointer.motion_absolute(0, x as u32, y as u32, width, height));
        step(&|pointer| pointer.button(10, BTN_LEFT, ButtonState::Pressed));
        step(&|pointer| pointer.button(20, BTN_LEFT, ButtonState::Released));
        pointer.destroy();
        queue.roundtrip(&mut Mouse).expect("sway's answer");
    }
}

impl Drop for Sway {
    fn drop(&mut self) {
        for child in self.keyboard.iter_mut().chain([&mut self.sway]) {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The test's own Wayland client, which only moves a pointer.
struct Mouse;

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for Mouse {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

delegate_noop!(Mouse: ZwlrVirtualPointerManagerV1);
delegate_noop!(Mouse: ZwlrVirtualPointerV1);
