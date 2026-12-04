//! The prompt window and its conversation with the core.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{self, Ui, ViewportCommand};
use vaultd_proto::frame;
use vaultd_proto::prompt::{PromptAnswer, PromptVerdict};

use crate::view::{Action, State, View};

/// How the prompt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The window never got far enough to end any other way.
    None,
    Accepted,
    Cancelled,
    /// The core closed the request or went away.
    Closed,
}

/// The prompter's end of the socket pair.
struct Link {
    sock: Arc<OwnedFd>,
    /// `None` once the core has gone away.
    verdicts: Receiver<Option<PromptVerdict>>,
}

impl Link {
    fn start(sock: OwnedFd, ctx: egui::Context) -> Link {
        let sock = Arc::new(sock);
        let reader = Arc::clone(&sock);
        let (tx, verdicts) = mpsc::channel();
        thread::spawn(move || {
            loop {
                let verdict = match frame::recv(reader.as_fd()) {
                    Ok(Some(frame)) => frame::decode::<PromptVerdict>(&frame.payload).ok(),
                    _ => None,
                };
                let last = verdict.is_none();
                if tx.send(verdict).is_err() {
                    break;
                }
                ctx.request_repaint();
                if last {
                    break;
                }
            }
        });
        Link { sock, verdicts }
    }

    fn send(&self, answer: &PromptAnswer) -> io::Result<()> {
        let payload = frame::encode(answer)?;
        frame::send(self.sock.as_fd(), &payload, None)
    }
}

pub struct Dialog {
    view: View,
    link: Link,
    ending: Arc<Mutex<Ending>>,
}

impl Dialog {
    pub fn new(ctx: &egui::Context, view: View, sock: OwnedFd, ending: Arc<Mutex<Ending>>) -> Self {
        Dialog {
            view,
            link: Link::start(sock, ctx.clone()),
            ending,
        }
    }

    fn ended(&self) -> bool {
        *self.ending.lock().expect("ending lock") != Ending::None
    }

    fn finish(&mut self, ctx: &egui::Context, ending: Ending) {
        self.view.wipe();
        let mut slot = self.ending.lock().expect("ending lock");
        if *slot == Ending::None {
            *slot = ending;
        }
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }

    fn cancel(&mut self, ctx: &egui::Context) {
        // The core treats a closed socket as a cancel too, so a failed send
        // changes nothing.
        let _ = self.link.send(&PromptAnswer::Cancel);
        self.finish(ctx, Ending::Cancelled);
    }

    fn submit(&mut self, ctx: &egui::Context) {
        let answer = self.view.answer();
        match self.link.send(&answer) {
            Ok(()) => {
                self.view.state = State::Checking;
                self.view.wrong = false;
            }
            Err(_) => self.finish(ctx, Ending::Closed),
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        while let Ok(verdict) = self.link.verdicts.try_recv() {
            match verdict {
                Some(PromptVerdict::Accepted) => self.finish(ctx, Ending::Accepted),
                Some(PromptVerdict::WrongPassword) => {
                    self.view.state = State::Editing;
                    self.view.wrong = true;
                    self.view.focus_field = true;
                }
                Some(PromptVerdict::Throttled { seconds }) => {
                    let until = Instant::now() + Duration::from_secs(u64::from(seconds));
                    self.view.state = State::Throttled(until);
                    self.view.wrong = false;
                }
                Some(PromptVerdict::Closed) | None => self.finish(ctx, Ending::Closed),
            }
        }
        if let State::Throttled(until) = self.view.state
            && Instant::now() >= until
        {
            self.view.state = State::Editing;
            self.view.focus_field = true;
        }
    }
}

impl eframe::App for Dialog {
    /// Runs even while the window is hidden and the compositor sends it no
    /// frames: an answer from the core must not wait for the window to be
    /// looked at.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);
        let closing = ctx.input(|input| input.viewport().close_requested());
        if closing && !self.ended() {
            self.cancel(ctx);
        }
    }

    /// Nothing behind the rounded corners of a window that draws its own
    /// outline.
    fn clear_color(&self, visuals: &egui::Visuals) -> [f32; 4] {
        if self.view.bare() {
            [0.0; 4]
        } else {
            visuals.panel_fill.to_normalized_gamma_f32()
        }
    }

    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let (action, _) = self.view.show(ui);
        if self.ended() {
            return;
        }
        match action {
            Action::Cancel => self.cancel(ui.ctx()),
            Action::Submit => self.submit(ui.ctx()),
            Action::None => {}
        }
    }
}
