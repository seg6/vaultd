//! A worker owns one authenticated connection. No automatic replay. Dropping
//! the link retires its response channel and closes its socket, even during I/O.

use std::io;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use eframe::egui;
use vaultd_proto::{
    Access, AuditEntry, AuditTail, Call, Channel, Client, ClientError, CollectionInfo, ConsentInfo,
    DesktopCall, DesktopSettings, GrantInfo, Id, ItemMeta, ItemRef, LookupCall, LookupStatus,
    Reply, Secret, StatusReply, StoreState,
};

mod inventory;
mod lock;
pub(crate) use lock::Reason;

use inventory::InventoryCache;

/// A hint for choosing the first prompt. Only the daemon can establish
/// whether the device actually holds one of this vault's credentials.
pub fn key_present() -> bool {
    fn detect() -> io::Result<bool> {
        let mut devices = udev::Enumerator::new()?;
        devices.match_subsystem("hidraw")?;
        devices.match_property("ID_FIDO_TOKEN", "1")?;
        Ok(devices.scan_devices()?.next().is_some())
    }

    detect().unwrap_or(false)
}

/// Only items with visible metadata enter the desktop inventory.
#[derive(Clone)]
pub struct VisibleItem {
    pub id: Id,
    pub collection: Id,
    pub access: Access,
    pub revision: Option<u64>,
    pub meta: Box<ItemMeta>,
}

impl VisibleItem {
    fn from_wire(item: ItemRef) -> Option<Self> {
        Some(Self {
            id: item.id,
            collection: item.collection,
            access: item.access,
            revision: item.revision,
            meta: item.meta?,
        })
    }
}

#[derive(Clone)]
pub struct Inventory {
    pub collections: Vec<CollectionInfo>,
    pub items: Vec<VisibleItem>,
}

pub struct Snapshot {
    pub revision: u64,
    pub applications: std::collections::BTreeMap<
        vaultd_proto::application::Application,
        vaultd_proto::application::Associations,
    >,
    pub status: StatusReply,
    pub expires: Instant,
    pub recent_until: Instant,
    pub settings: DesktopSettings,
    pub inventory: Arc<Inventory>,
    pub lookups: LookupStatus,
    pub requests: Vec<ConsentInfo>,
    pub activity: Vec<AuditEntry>,
    pub grants: Vec<GrantInfo>,
}

pub enum State {
    Gate(StatusReply),
    Ready(Box<Snapshot>),
}

pub struct Request {
    pub id: u64,
    pub call: Option<Call>,
    pub refresh: bool,
}

/// Preserve the acknowledgement separately from the subsequent refresh.
/// A successful write followed by a failed refresh must never be resubmitted.
pub enum Receipt {
    Read,
    Done,
    Saved(Id),
    Preview(vaultd_proto::AccessPreview),
    Revealed(Secret),
    Rejected(String),
    KeyFailure(vaultd_proto::token::TokenError),
}

pub enum Notice {
    Changed,
    Failed(String),
    Answer {
        id: u64,
        receipt: Receipt,
        state: Result<State, ClientError>,
    },
}

#[derive(Default)]
enum Connection {
    #[default]
    Connecting,
    Connected(UnixStream),
    Cancelled,
}

#[derive(Default)]
struct Socket(Mutex<Connection>);

impl Socket {
    fn register(&self, stream: &UnixStream) -> io::Result<()> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| io::Error::other("connection state unavailable"))?;
        match *state {
            Connection::Connecting => {
                *state = Connection::Connected(stream.try_clone()?);
                Ok(())
            }
            Connection::Cancelled => Err(io::ErrorKind::Interrupted.into()),
            Connection::Connected(_) => Err(io::ErrorKind::AlreadyExists.into()),
        }
    }

    fn cancel(&self) {
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let previous = std::mem::replace(&mut *state, Connection::Cancelled);
        drop(state);
        if let Connection::Connected(stream) = previous {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

pub struct Backend {
    path: PathBuf,
    ctx: egui::Context,
    link: Option<Link>,
    monitor: lock::Monitor,
}

struct Link {
    tx: mpsc::SyncSender<Request>,
    rx: mpsc::Receiver<Notice>,
    socket: Arc<Socket>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.socket.cancel();
    }
}

impl Backend {
    pub fn new(path: PathBuf, ctx: egui::Context) -> Self {
        Self {
            path,
            ctx,
            link: None,
            monitor: lock::Monitor::default(),
        }
    }

    pub fn watch(&self) {
        self.monitor.start(&self.ctx);
    }

    pub fn configure(&self, settings: DesktopSettings) {
        self.monitor.configure(settings);
    }

    pub fn lock_event(&self) -> Option<Reason> {
        self.monitor.take()
    }

    #[cfg(test)]
    pub fn simulate_lock(&self, reason: Reason) {
        self.monitor.notify(reason, &self.ctx);
    }

    pub fn disconnect(&mut self) {
        self.link = None;
    }

    pub fn send(&mut self, req: Request) -> Result<(), String> {
        let link = match &self.link {
            Some(link) => link,
            None => self
                .link
                .insert(Link::start(self.path.clone(), self.ctx.clone())?),
        };
        self.monitor.attach(&link.socket);
        link.tx.try_send(req).map_err(|err| match err {
            mpsc::TrySendError::Full(_) => "Connection worker busy".into(),
            mpsc::TrySendError::Disconnected(_) => "Connection worker unavailable".into(),
        })
    }

    pub fn receive(&self) -> Option<Notice> {
        match self.link.as_ref()?.rx.try_recv() {
            Ok(msg) => Some(msg),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => {
                Some(Notice::Failed("Connection closed".into()))
            }
        }
    }
}

impl Link {
    fn start(path: PathBuf, ctx: egui::Context) -> Result<Self, String> {
        let (tx, requests) = mpsc::sync_channel(2);
        let (responses, rx) = mpsc::channel();
        let socket = Arc::new(Socket::default());
        let shared = Arc::clone(&socket);
        std::thread::Builder::new()
            .name("vault-desktop-io".into())
            .spawn(move || {
                let report = |notice| {
                    let alive = responses.send(notice).is_ok();
                    ctx.request_repaint();
                    alive
                };
                if let Err(e) = serve(&path, &shared, &requests, &report) {
                    report(Notice::Failed(e.to_string()));
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self { tx, rx, socket })
    }
}

fn unexpected() -> ClientError {
    ClientError::Protocol("Unexpected response. Check your vaultd version.".into())
}

fn serve(
    path: &Path,
    socket: &Socket,
    requests: &mpsc::Receiver<Request>,
    report: &impl Fn(Notice) -> bool,
) -> Result<(), ClientError> {
    let stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(Duration::from_secs(90)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    socket.register(&stream)?;
    let (mut client, _) = Client::over(stream, "vault-desktop", Channel::Direct)?;
    let mut inventory = InventoryCache::default();
    let mut subscribed = false;
    let mut dirty = false;
    loop {
        let req = match requests.recv_timeout(Duration::from_millis(100)) {
            Ok(req) => req,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if subscribed
                    && !dirty
                    && let Some(event) = client.next_event(Some(Duration::ZERO))?
                {
                    inventory.note(&event);
                    dirty = true;
                    if !report(Notice::Changed) {
                        return Ok(());
                    }
                }
                continue;
            }
        };
        let receipt = execute(&mut client, req.call)?;
        let state = sample(&mut client, &mut inventory, &mut subscribed, req.refresh);
        dirty = false;
        let done = state.is_err();
        if !report(Notice::Answer {
            id: req.id,
            receipt,
            state,
        }) || done
        {
            return Ok(());
        }
    }
}

fn execute(client: &mut Client, call: Option<Call>) -> Result<Receipt, ClientError> {
    let Some(mut call) = call else {
        return Ok(Receipt::Read);
    };
    if let Call::Lookup(LookupCall::Listen { exe }) = &mut call {
        let Some(resolved) = crate::model::resolve(exe) else {
            return Ok(Receipt::Rejected(
                "Choose an installed executable by name or absolute path.".into(),
            ));
        };
        *exe = resolved;
    }
    let reveal = matches!(call, Call::RevealPersonal(_));
    match client.call(call) {
        Ok(Reply::Preview(result)) => Ok(Receipt::Preview(result)),
        Ok(Reply::Item(item)) => Ok(Receipt::Saved(item.id)),
        Ok(Reply::Done | Reply::Key(_)) => Ok(Receipt::Done),
        Ok(Reply::Secret(reply)) if reveal => Ok(Receipt::Revealed(reply.secret)),
        Ok(_) => Err(unexpected()),
        Err(ClientError::Server(body)) => Ok(match body.token {
            Some(why) => Receipt::KeyFailure(why),
            None => Receipt::Rejected(body.msg),
        }),
        Err(err) => Err(err),
    }
}

fn sample(
    client: &mut Client,
    cache: &mut InventoryCache,
    subscribed: &mut bool,
    refresh: bool,
) -> Result<State, ClientError> {
    let before = Instant::now();
    let Reply::Status(status) = client.call(Call::Status)? else {
        return Err(unexpected());
    };
    let op = if status.state == StoreState::Unlocked && status.authenticated {
        DesktopCall::Open
    } else {
        DesktopCall::Status
    };
    let lease = match client.call(Call::Desktop(op)) {
        Ok(Reply::Desktop(lease)) => lease,
        Ok(_) => return Err(unexpected()),
        // The touch policy is sealed. A password can unlock the vault
        // before we learn that opening a desktop session requires a key.
        Err(ClientError::Server(err))
            if status.touch
                && err.code == vaultd_proto::ErrorCode::NeedsConsent
                && err.level == Some(vaultd_proto::Level::Touch) =>
        {
            None
        }
        Err(err) => return Err(err),
    };
    let Some(lease) = lease.filter(|s| s.remaining_ms > 0) else {
        *cache = InventoryCache::default();
        return Ok(State::Gate(status));
    };
    let settings = lease.settings;
    let expires = before + Duration::from_millis(lease.remaining_ms).min(settings.idle.duration());
    let recent_until = before + Duration::from_millis(lease.recent_ms.min(60_000));
    if !*subscribed {
        if !matches!(client.call(Call::Subscribe)?, Reply::Done) {
            return Err(unexpected());
        }
        *subscribed = true;
    }
    // Events interleaved with RPC replies are queued by the client. Bound the
    // drain so a busy writer cannot starve the next request.
    for _ in 0..256 {
        let Some(event) = client.next_event(Some(Duration::ZERO))? else {
            break;
        };
        cache.note(&event);
    }
    for _ in 0..3 {
        let Reply::Revision(revision) = client.call(Call::Revision)? else {
            return Err(unexpected());
        };
        let inventory = cache.snapshot(client, refresh, revision)?;
        let Reply::Lookups(lookups) = client.call(Call::Lookup(LookupCall::Status))? else {
            return Err(unexpected());
        };
        let Reply::Grants(grants) = client.call(Call::ListGrants)? else {
            return Err(unexpected());
        };
        let Reply::Consents(requests) = client.call(Call::ListConsents)? else {
            return Err(unexpected());
        };
        let Reply::Audit(mut activity) = client.call(Call::AuditTail(AuditTail { count: 80 }))?
        else {
            return Err(unexpected());
        };
        activity.sort_by_key(|e| std::cmp::Reverse(e.seq));
        if !matches!(client.call(Call::Revision)?,Reply::Revision(end) if end==revision) {
            continue;
        }
        let applications = vaultd_proto::application::applications(
            inventory
                .items
                .iter()
                .map(|it| (it.id, it.collection, it.meta.as_ref())),
            &grants,
            &lookups,
            false,
        );
        return Ok(State::Ready(Box::new(Snapshot {
            revision,
            applications,
            status,
            expires,
            recent_until,
            settings,
            inventory,
            lookups,
            grants,
            requests,
            activity,
        })));
    }
    Err(ClientError::Protocol("Vault changed during refresh".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn link() -> Link {
        let (tx, _) = mpsc::sync_channel(1);
        let (_, rx) = mpsc::channel();
        Link {
            tx,
            rx,
            socket: Arc::default(),
        }
    }

    #[test]
    fn dropping_before_registration_prevents_a_late_handshake() {
        let link = link();
        let worker = Arc::clone(&link.socket);
        drop(link);
        let (stream, _peer) = UnixStream::pair().unwrap();
        assert_eq!(
            worker.register(&stream).unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn dropping_after_registration_ends_io_even_with_a_worker_descriptor() {
        let link = link();
        let (stream, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        link.socket.register(&stream).unwrap();
        drop(link);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }
}
