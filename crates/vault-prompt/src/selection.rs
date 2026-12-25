//! A small worker for the live picker. It never sees the PIN or the result
//! of the verification. Dropping the picker retires its control connection.
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::time::{Duration, Instant};
use vaultd_proto::{Call, Channel, Client, Id, Reply, token::KeyChoices};

fn connect(socket: &std::path::Path, timeout: Duration) -> Option<Client> {
    let stream = UnixStream::connect(socket).ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    Some(
        Client::over(stream, "vault-key-picker", Channel::Direct)
            .ok()?
            .0,
    )
}

/// Register before hardening, while vaultd can identify the executable.
/// Keep this socket idle. Each PAM run uses a fresh, hardened connection.
pub struct PolkitPrompt {
    _registration: Client,
    nonce: Id,
    socket: PathBuf,
}

impl PolkitPrompt {
    pub fn prepare(socket: PathBuf) -> Option<Self> {
        let mut client = connect(&socket, Duration::from_millis(350))?;
        let nonce = Id::random();
        match client.call(Call::PreparePolkit(nonce)) {
            Ok(Reply::Done) => Some(Self {
                _registration: client,
                nonce,
                socket,
            }),
            _ => None,
        }
    }

    pub fn picker(&self, wake: impl Fn() + Send + 'static) -> Picker {
        Picker::worker(self.socket.clone(), Target::Polkit(self.nonce), wake)
    }
}

enum Target {
    Request(Id),
    Polkit(Id),
}

pub struct Picker {
    tx: SyncSender<String>,
    rx: Receiver<KeyChoices>,
}

impl Picker {
    pub fn start(socket: PathBuf, ticket: Id, wake: impl Fn() + Send + 'static) -> Self {
        Self::worker(socket, Target::Request(ticket), wake)
    }

    fn worker(socket: PathBuf, mut target: Target, wake: impl Fn() + Send + 'static) -> Self {
        let (tx, changes) = mpsc::sync_channel(1);
        let (updates, rx) = mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("key-picker".into())
            .spawn(move || {
                let Some(mut client) = connect(&socket, Duration::from_secs(2)) else {
                    return;
                };
                let started = Instant::now();
                let deadline = started + Duration::from_secs(90);
                // The PAM cue can precede BeginPolkit by a few milliseconds.
                // Retry promptly at first, then back off for a slow or absent key.
                let retry = || {
                    if started.elapsed() < Duration::from_millis(120) {
                        Duration::from_millis(8)
                    } else {
                        Duration::from_millis(100)
                    }
                };
                let mut device = None;
                let mut previous = KeyChoices::default();
                while Instant::now() < deadline {
                    if let Target::Polkit(nonce) = target {
                        match client.call(Call::PolkitTicket(nonce)) {
                            Ok(Reply::PolkitTicket(Some(id))) => target = Target::Request(id),
                            Ok(Reply::PolkitTicket(None)) => {}
                            _ => return,
                        }
                    }
                    let Target::Request(ticket) = target else {
                        if changes
                            .recv_timeout(retry())
                            .is_err_and(|e| e == mpsc::RecvTimeoutError::Disconnected)
                        {
                            return;
                        }
                        continue;
                    };
                    let ready = match client.call(Call::ControlKey {
                        ticket,
                        device: device.take(),
                    }) {
                        Ok(Reply::KeyChoices(choices)) if !choices.devices.is_empty() => {
                            if choices != previous {
                                previous = choices.clone();
                                if updates.send(choices).is_err() {
                                    return;
                                }
                                wake();
                            }
                            true
                        }
                        Err(vaultd_proto::ClientError::Io(_)) => return,
                        _ => false,
                    };
                    match changes.recv_timeout(if ready {
                        Duration::from_millis(450)
                    } else {
                        retry()
                    }) {
                        Ok(path) => device = Some(path),
                        Err(mpsc::RecvTimeoutError::Disconnected) => return,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
            });
        Self { tx, rx }
    }

    pub fn poll(&self, choices: &mut KeyChoices) {
        loop {
            match self.rx.try_recv() {
                Ok(update) => *choices = update,
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => {
                    *choices = KeyChoices::default();
                    return;
                }
            }
        }
    }

    pub fn switch(&self, choices: &KeyChoices) {
        if let Some(path) = &choices.selected {
            let _ = self.tx.try_send(path.clone());
        }
    }
}
