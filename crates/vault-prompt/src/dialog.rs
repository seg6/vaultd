//! The prompt and its conversation with the core, whatever it is shown in.

use std::io;
use std::net::Shutdown;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::Ui;
use vaultd_proto::frame;
use vaultd_proto::prompt::{PromptAnswer, PromptVerdict};

use crate::view::{Action, Flash, KeyNote, State, View};
use crate::widgets::DONE_FOR;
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

/// A prompt as whatever shows it sees it: the consent prompt, or the one
/// polkit asks through.
pub trait Prompt {
    /// How it ended, once it has.
    fn ending(&self) -> Ending;
    /// Whether it has ended and may close now.
    fn ended(&self) -> bool;
    /// Whether what is behind its corners shows through.
    fn round(&self) -> bool;
    fn cancel(&mut self);
    /// Takes in news that came while nothing was drawn.
    fn poll(&mut self);
    /// Draws it and acts on what the user did.
    fn show(&mut self, ui: &mut Ui);
}

/// The prompter's end of the socket pair.
struct Link {
    sock: Arc<UnixStream>,
    /// `None` once the core has gone away.
    verdicts: Receiver<Option<PromptVerdict>>,
}

impl Link {
    /// `wake` is called, from another thread, when the core has said
    /// something and [`Dialog::poll`] should run.
    fn start(sock: OwnedFd, wake: impl Fn() + Send + 'static) -> io::Result<Link> {
        let sock = Arc::new(UnixStream::from(sock));
        let reader = Arc::clone(&sock);
        let (tx, verdicts) = mpsc::channel();
        thread::Builder::new()
            .name("prompt-verdict".into())
            .spawn(move || {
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
            })?;
        Ok(Link { sock, verdicts })
    }

    fn send(&self, answer: &PromptAnswer) -> io::Result<()> {
        let payload = frame::encode(answer)?;
        frame::send(self.sock.as_fd(), &payload, None)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        // The verdict reader has its own reference and can be blocked in recv.
        let _ = self.sock.shutdown(Shutdown::Read);
    }
}

/// A wait for a touch that ends sooner than this ended by itself, not for
/// want of a touch: the key is not asked again without the user.
const SHORTEST_WAIT: Duration = Duration::from_secs(2);

pub struct Dialog {
    view: View,
    link: Link,
    ending: Ending,
    /// Answers sent that the core has not given its verdict on. A key's
    /// wait is cut short by the next answer, and the verdict on the wait
    /// it cut short says nothing about the one that runs now.
    outstanding: u32,
    /// When the key was last asked.
    asked: Instant,
    /// An accepted touch is shown before the prompt goes, until then.
    linger: Option<Instant>,
}

impl Dialog {
    pub fn new(view: View, sock: OwnedFd, wake: impl Fn() + Send + 'static) -> io::Result<Self> {
        Self::with_probe(view, sock, wake, vault_prompt::key_present)
    }

    fn with_probe(
        mut view: View,
        sock: OwnedFd,
        wake: impl Fn() + Send + 'static,
        present: impl FnOnce() -> bool,
    ) -> io::Result<Self> {
        view.start(present);
        let mut dialog = Dialog {
            view,
            link: Link::start(sock, wake)?,
            ending: Ending::None,
            outstanding: 0,
            asked: Instant::now(),
            linger: None,
        };
        // Where a key is the answer, it is asked as the prompt appears:
        // the touch is the Allow, as with a fingerprint reader on a laptop.
        if dialog.view.key {
            dialog.submit();
        }
        Ok(dialog)
    }

    /// How the prompt ended, once it has. Whatever shows it closes then.
    pub fn ending(&self) -> Ending {
        self.ending
    }

    pub fn ended(&self) -> bool {
        self.ending != Ending::None && self.linger.is_none_or(|until| Instant::now() >= until)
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
        // Also while an accepted touch is still on show: it is answered.
        if self.ending != Ending::None {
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
                self.outstanding += 1;
                self.view.state = State::Checking;
                self.view.wrong = false;
                if self.view.key {
                    self.asked = Instant::now();
                }
            }
            Err(_) => self.finish(Ending::Closed),
        }
    }

    /// The key gave nothing, for `why`. Asks it again where the user has
    /// nothing to do but touch, and stops where there is.
    fn key_failed(&mut self, why: TokenError) {
        if !self.view.key {
            // The user went over to the password while the key waited.
            return;
        }
        if why == TokenError::Choose {
            self.view.state = State::Editing;
            self.view.kind = Some(vaultd_proto::token::KeyKind::Multiple);
            self.view.key_note = KeyNote::Failed(why);
            return;
        }
        if self.view.optional_key() && self.view.attempts.fallback(&why) {
            self.view.choose(false);
            self.view.key_note = KeyNote::Failed(why);
            return;
        }
        match why {
            // Nobody touched it in time, or it was unplugged and not put
            // back: the prompt is still up, so the key is asked again.
            TokenError::NoTouch | TokenError::NoKey
                if self.view.optional_key() || self.asked.elapsed() >= SHORTEST_WAIT =>
            {
                if !matches!(self.view.key_note, KeyNote::Needed) {
                    self.view.key_note = KeyNote::Ready;
                }
                self.submit();
            }
            // Another finger, another key: what was said stays up while
            // the key waits for the next touch.
            TokenError::NoMatch | TokenError::NotEnrolled => {
                self.view.flash = Some((Flash::Wrong, Instant::now()));
                self.view.key_note = KeyNote::Failed(why);
                self.submit();
            }
            TokenError::PinRequired | TokenError::PinWrong { .. } | TokenError::UvBlocked => {
                self.view.state = State::Editing;
                self.view.pin = true;
                self.view.focus_field = true;
                self.view.key_note = KeyNote::Failed(why);
            }
            // Something the user has to see to before the key is asked
            // again, with Allow.
            why => {
                self.view.state = State::Editing;
                self.view.key_note = KeyNote::Failed(why);
            }
        }
    }

    /// Takes in what the core has said since the last call. It does not
    /// need the prompt to be drawn: an answer from the core must not wait
    /// for a window to be looked at.
    pub fn poll(&mut self) {
        while let Ok(verdict) = self.link.verdicts.try_recv() {
            // Every answer ends in one of these, or in the prompt closing.
            let last = matches!(
                verdict,
                Some(
                    PromptVerdict::WrongPassword
                        | PromptVerdict::Throttled { .. }
                        | PromptVerdict::NeedsKey
                        | PromptVerdict::KeyFailed(_)
                )
            );
            if last {
                self.outstanding = self.outstanding.saturating_sub(1);
                if self.outstanding > 0 {
                    // About an answer a later one has replaced.
                    continue;
                }
            }
            match verdict {
                Some(PromptVerdict::Accepted) => {
                    if self.view.waiting() {
                        // The fingerprint fills in and shows a check first.
                        self.view.flash = Some((Flash::Done, Instant::now()));
                        self.view.key_note = KeyNote::Ready;
                        self.linger = Some(Instant::now() + Duration::from_secs_f32(DONE_FOR));
                    }
                    self.finish(Ending::Accepted);
                }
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
                Some(PromptVerdict::Insert) => {
                    if self.view.key {
                        self.view.key_note = KeyNote::Insert;
                    }
                }
                Some(PromptVerdict::Choices(choices)) => {
                    if self.outstanding == 1 && self.view.key {
                        self.view.kind = choices.selected().map(|d| d.kind);
                        self.view.choices = choices;
                    }
                }
                Some(PromptVerdict::Using(kind)) => {
                    if self.outstanding == 1 && self.view.key {
                        self.view.kind = Some(kind);
                    }
                }
                Some(PromptVerdict::Touch) => {
                    // A note about the last touch stays while the key waits
                    // for the next.
                    if self.view.key && matches!(self.view.key_note, KeyNote::Insert) {
                        self.view.key_note = KeyNote::Touch;
                    }
                }
                Some(PromptVerdict::NeedsKey) => {
                    self.view.require_key();
                    self.view.key_note = KeyNote::Needed;
                    self.submit();
                }
                Some(PromptVerdict::KeyFailed(why)) => self.key_failed(why),
                Some(PromptVerdict::Closed) | None => self.finish(Ending::Closed),
            }
        }
        if let State::Throttled(until) = self.view.state
            && Instant::now() >= until
        {
            self.view.state = State::Editing;
            self.view.focus_field = true;
            if self.view.key && !self.view.pin && !self.ended() {
                self.submit();
            }
        }
    }

    /// Draws the prompt and acts on what the user did.
    pub fn show(&mut self, ui: &mut Ui) {
        let (action, _) = self.view.show(ui);
        if self.ending != Ending::None {
            return;
        }
        match action {
            Action::Cancel => self.cancel(),
            Action::Submit => self.submit(),
            Action::None => {}
        }
    }
}

impl Prompt for Dialog {
    fn ending(&self) -> Ending {
        Dialog::ending(self)
    }

    fn ended(&self) -> bool {
        Dialog::ended(self)
    }

    fn round(&self) -> bool {
        Dialog::round(self)
    }

    fn cancel(&mut self) {
        Dialog::cancel(self)
    }

    fn poll(&mut self) {
        Dialog::poll(self)
    }

    fn show(&mut self, ui: &mut Ui) {
        Dialog::show(self, ui)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use vaultd_proto::prompt::{PromptKey, PromptRequest, PromptSubject, PromptWhat};
    use vaultd_proto::{Class, Lifetime};

    use super::*;
    use crate::theme::{Strong, WIDTH};
    use crate::widgets::Face;

    #[test]
    fn closing_a_dialog_releases_a_reader_waiting_for_a_verdict() {
        let (ours, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let link = Link::start(ours.into(), || {}).unwrap();
        drop(link);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    /// A dialog that takes a key, and the core's end of its socket.
    fn dialog(key: PromptKey) -> (Dialog, UnixStream) {
        with_key(key, false)
    }

    fn with_key(key: PromptKey, present: bool) -> (Dialog, UnixStream) {
        let request = PromptRequest {
            what: PromptWhat::Unlock,
            subject: PromptSubject {
                class: Class::Package,
                name: "ssh".to_owned(),
                exe: "/usr/bin/ssh".to_owned(),
                pid: 7,
                ancestry: Vec::new(),
                script: None,
            },
            relayer: None,
            lifetimes: Vec::new(),
            lifetime: Lifetime::Once,
            timeout: 120,
            key,
        };
        let (ours, core) = UnixStream::pair().unwrap();
        let view = View::new(
            request,
            Strong::Plain,
            "ssh".to_owned(),
            Face::Letter('s'),
            false,
            WIDTH,
        );
        (
            Dialog::with_probe(view, ours.into(), || {}, || present).unwrap(),
            core,
        )
    }

    fn answer(core: &UnixStream) -> PromptAnswer {
        let frame = frame::recv(core.as_fd()).unwrap().unwrap();
        frame::decode(&frame.payload).unwrap()
    }

    fn tell(core: &UnixStream, verdict: PromptVerdict) {
        frame::send(core.as_fd(), &frame::encode(&verdict).unwrap(), None).unwrap();
    }

    /// Polls until `done` holds, which it must within a second.
    fn poll_until(dialog: &mut Dialog, done: impl Fn(&Dialog) -> bool) {
        let until = Instant::now() + Duration::from_secs(1);
        while !done(dialog) {
            assert!(Instant::now() < until, "the dialog did not get there");
            thread::sleep(Duration::from_millis(5));
            dialog.poll();
        }
    }

    #[test]
    fn required_key_starts_even_when_absent_but_optional_key_does_not() {
        let (dialog, core) = dialog(PromptKey::Only);
        assert!(matches!(answer(&core), PromptAnswer::Key { pin: None, .. }));
        assert!(dialog.view.waiting());

        // Where the password is first, nothing is sent until the user acts.
        let (_dialog, core) = super::tests::dialog(PromptKey::Offer);
        core.set_nonblocking(true).unwrap();
        assert!(frame::recv(core.as_fd()).is_err());
    }

    #[test]
    fn connected_key_gets_three_attempts_before_password() {
        let (mut dialog, core) = with_key(PromptKey::Offer, true);
        core.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        for why in [
            TokenError::NoMatch,
            TokenError::NoTouch,
            TokenError::NoMatch,
        ] {
            assert!(dialog.view.waiting() && !dialog.view.can_switch());
            assert!(matches!(answer(&core), PromptAnswer::Key { pin: None, .. }));
            let asked = dialog.asked;
            tell(&core, PromptVerdict::KeyFailed(why));
            poll_until(&mut dialog, |d| d.asked > asked || !d.view.key);
        }
        assert!(dialog.view.can_switch() && dialog.view.focus_field);
        assert!(matches!(
            dialog.view.answer(),
            PromptAnswer::Password { .. }
        ));
        assert_eq!(dialog.outstanding, 0);
    }

    #[test]
    fn pin_prompt_is_not_a_failure_and_a_missing_key_falls_back() {
        let (mut dialog, core) = with_key(PromptKey::Offer, true);
        answer(&core);
        tell(&core, PromptVerdict::KeyFailed(TokenError::PinRequired));
        poll_until(&mut dialog, |d| d.view.pin);
        for retries in [7, 6] {
            dialog.key_failed(TokenError::PinWrong { retries });
            assert!(dialog.view.pin && !dialog.view.can_switch());
        }
        dialog.key_failed(TokenError::PinWrong { retries: 5 });
        assert!(!dialog.view.key && !dialog.view.pin);
        dialog.view.choose(true);
        dialog.key_failed(TokenError::NoKey);
        assert!(!dialog.view.key);
    }

    #[test]
    fn required_touch_after_password_never_falls_back() {
        let (mut dialog, core) = with_key(PromptKey::Offer, false);
        assert!(!dialog.view.key && dialog.view.can_switch());
        dialog.submit();
        assert!(matches!(answer(&core), PromptAnswer::Password { .. }));
        tell(&core, PromptVerdict::NeedsKey);
        poll_until(&mut dialog, |d| d.view.waiting());
        for _ in 0..3 {
            assert!(matches!(answer(&core), PromptAnswer::Key { .. }));
            let asked = dialog.asked;
            tell(&core, PromptVerdict::KeyFailed(TokenError::NoMatch));
            poll_until(&mut dialog, |d| d.asked > asked);
        }
        assert!(dialog.view.waiting() && !dialog.view.can_switch());
    }

    #[test]
    fn a_wrong_finger_shakes_and_the_key_is_asked_again() {
        let (mut dialog, core) = dialog(PromptKey::Only);
        answer(&core);
        tell(&core, PromptVerdict::KeyFailed(TokenError::NoMatch));
        poll_until(&mut dialog, |dialog| dialog.view.flash.is_some());
        assert!(matches!(answer(&core), PromptAnswer::Key { .. }));
        assert!(dialog.view.waiting());
        assert!(matches!(
            dialog.view.key_note,
            KeyNote::Failed(TokenError::NoMatch)
        ));
    }

    #[test]
    fn the_verdict_on_a_wait_that_was_replaced_changes_nothing() {
        let (mut dialog, core) = dialog(PromptKey::Only);
        answer(&core);
        // The lifetime changed: the key is asked again, and the first wait
        // ends because of it.
        dialog.submit();
        answer(&core);
        tell(&core, PromptVerdict::KeyFailed(TokenError::NoTouch));
        tell(&core, PromptVerdict::KeyFailed(TokenError::PinRequired));
        poll_until(&mut dialog, |dialog| dialog.view.pin);
        // Only the second said anything: no third answer went out.
        core.set_nonblocking(true).unwrap();
        assert!(frame::recv(core.as_fd()).is_err());
        assert!(matches!(dialog.view.state, State::Editing));
    }

    #[test]
    fn an_accepted_touch_stays_on_show_before_the_prompt_closes() {
        let (mut dialog, core) = dialog(PromptKey::Only);
        answer(&core);
        tell(&core, PromptVerdict::Accepted);
        poll_until(&mut dialog, |dialog| dialog.ending == Ending::Accepted);
        assert!(!dialog.ended());
        // Closing the window meanwhile does not take the answer back.
        dialog.cancel();
        assert_eq!(dialog.ending, Ending::Accepted);
        thread::sleep(Duration::from_secs_f32(DONE_FOR));
        assert!(dialog.ended());
    }

    #[test]
    fn a_key_that_gives_up_at_once_is_not_asked_again_by_itself() {
        let (mut dialog, core) = dialog(PromptKey::Only);
        answer(&core);
        tell(&core, PromptVerdict::KeyFailed(TokenError::NoTouch));
        poll_until(&mut dialog, |dialog| {
            matches!(dialog.view.state, State::Editing)
        });
        core.set_nonblocking(true).unwrap();
        assert!(frame::recv(core.as_fd()).is_err());
    }
}
