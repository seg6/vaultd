//! Serialize prompt launches and exchange answers with the prompter.

use super::*;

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
                    inner.wait_for_change(state, TICK)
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
        state = inner.wait_for_change(state, left.min(TICK));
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
    let mut wrong_keys = 0;
    let mut key_required = job.request.key == PromptKey::Only;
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
            Ok(PromptAnswer::Key { .. }) if wrong_keys >= MAX_WRONG => {
                dismiss("wrong security key at prompt", Close::WrongPasswords);
                tell(PromptVerdict::Closed);
                return End::Settled;
            }
            Ok(PromptAnswer::Key {
                lifetime,
                pin,
                device,
            }) => (Answer::Key(pin, device), lifetime),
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
                Progress::Choices(choices) => PromptVerdict::Choices(choices),
                Progress::Using(kind) => PromptVerdict::Using(kind),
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
            Ok(Checked::NeedsKey) => {
                key_required = true;
                tell(PromptVerdict::NeedsKey);
            }
            Ok(Checked::Key(why)) => {
                if matches!(why, TokenError::NotEnrolled | TokenError::PinWrong { .. }) {
                    // Exhausting an optional key must leave room for the
                    // password without permitting a fourth key guess.
                    wrong_keys += 1;
                    if key_required && wrong_keys >= MAX_WRONG {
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
