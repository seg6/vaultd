//! The prompt and its conversation with the core, whatever it is shown in.

use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::Ui;
use vaultd_proto::frame;
use vaultd_proto::prompt::{PromptAnswer, PromptVerdict};

use crate::view::{Action, KeyNote, State, View};
use vaultd_proto::token::TokenError;

/// How the prompt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// It has not ended, or never got far enough to end any other way.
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
    /// `wake` is called, from another thread, when the core has said
    /// something and [`Dialog::poll`] should run.
    fn start(sock: OwnedFd, wake: impl Fn() + Send + 'static) -> Link {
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
                wake();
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
    ending: Ending,
}

impl Dialog {
    pub fn new(view: View, sock: OwnedFd, wake: impl Fn() + Send + 'static) -> Self {
        Dialog {
            view,
            link: Link::start(sock, wake),
            ending: Ending::None,
        }
    }

    /// How the prompt ended, once it has. Whatever shows it closes then.
    pub fn ending(&self) -> Ending {
        self.ending
    }

    pub fn ended(&self) -> bool {
        self.ending != Ending::None
    }

    /// Whether what is behind the prompt's corners shows through.
    pub fn round(&self) -> bool {
        self.view.round()
    }

    fn finish(&mut self, ending: Ending) {
        self.view.wipe();
        if self.ending == Ending::None {
            self.ending = ending;
        }
    }

    pub fn cancel(&mut self) {
        if self.ended() {
            return;
        }
        // The core treats a closed socket as a cancel too, so a failed send
        // changes nothing.
        let _ = self.link.send(&PromptAnswer::Cancel);
        self.finish(Ending::Cancelled);
    }

    fn submit(&mut self) {
        let answer = self.view.answer();
        match self.link.send(&answer) {
            Ok(()) => {
                self.view.state = State::Checking;
                self.view.wrong = false;
                if self.view.key {
                    self.view.key_note = KeyNote::Ready;
                }
            }
            Err(_) => self.finish(Ending::Closed),
        }
    }

    /// Takes in what the core has said since the last call. It does not
    /// need the prompt to be drawn: an answer from the core must not wait
    /// for a window to be looked at.
    pub fn poll(&mut self) {
        while let Ok(verdict) = self.link.verdicts.try_recv() {
            match verdict {
                Some(PromptVerdict::Accepted) => self.finish(Ending::Accepted),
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
                Some(PromptVerdict::Insert) => self.view.key_note = KeyNote::Insert,
                Some(PromptVerdict::Touch) => self.view.key_note = KeyNote::Touch,
                Some(PromptVerdict::NeedsKey) => {
                    self.view.state = State::Editing;
                    self.view.key = true;
                    self.view.pin = false;
                    self.view.key_note = KeyNote::Needed;
                }
                Some(PromptVerdict::KeyFailed(why)) => {
                    self.view.state = State::Editing;
                    if matches!(
                        why,
                        TokenError::PinRequired
                            | TokenError::PinWrong { .. }
                            | TokenError::UvBlocked
                    ) {
                        self.view.pin = true;
                        self.view.focus_field = true;
                    }
                    self.view.key_note = KeyNote::Failed(why);
                }
                Some(PromptVerdict::Closed) | None => self.finish(Ending::Closed),
            }
        }
        if let State::Throttled(until) = self.view.state
            && Instant::now() >= until
        {
            self.view.state = State::Editing;
            self.view.focus_field = true;
        }
    }

    /// Draws the prompt and acts on what the user did.
    pub fn show(&mut self, ui: &mut Ui) {
        let (action, _) = self.view.show(ui);
        if self.ended() {
            return;
        }
        match action {
            Action::Cancel => self.cancel(),
            Action::Submit => self.submit(),
            Action::None => {}
        }
    }
}
