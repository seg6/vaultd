//! A large store, and callers that take more than their share.
//!
//! The limits are there for a program that has gone wrong: one that leaks
//! connections, sends rubbish, or asks again and again. Such a program
//! runs into a limit of its own and everyone else is served as before.
//! They are not a defence against a user's own program that sets out to
//! stop the core: that program can spread itself over many processes, and
//! it can end the core outright, as docs/security.md says.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd::subject::pidfd_open;
use vaultd_proto::*;

/// As many connections as one process gets, and as many as a flooder
/// tries for. The first is the server's limit, which is not public: if
/// the two drift apart the flood test says so.
const OWN_SHARE: usize = 32;
const FLOOD: usize = 200;

struct Daemon {
    dir: PathBuf,
    socket: PathBuf,
}

impl Daemon {
    /// A store with password "pw" and the connection that created it.
    fn initialised(name: &str) -> (Daemon, Client) {
        let dir = std::env::temp_dir().join(format!("vaultd-load-{name}-{}", Id::random()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s");
        let core = Core::open(
            &dir.join("data"),
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: None,
                relayers: vec![std::env::current_exe().unwrap()],
                audit_keep: None,
                consent: Settings::default(),
            },
        )
        .unwrap();
        let listener = server::listen(&socket).unwrap();
        thread::spawn(move || server::serve(listener, Arc::new(core)));
        let daemon = Daemon { dir, socket };
        let mut owner = daemon.connect();
        owner
            .call(Call::Init(Init {
                password: Secret::from("pw"),
            }))
            .unwrap();
        (daemon, owner)
    }

    fn connect(&self) -> Client {
        Client::connect(&self.socket, "test").unwrap().0
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// Bulk setup can outlast the initial proof on a busy runner. Authenticate
// on the same connection just before exercising the protected inventory.
fn authenticate(client: &mut Client) {
    client
        .call(Call::Authenticate(Authenticate {
            password: Secret::from("pw"),
        }))
        .unwrap();
}

fn add(client: &mut Client, label: &str, attrs: &[(&str, &str)], secret: &str) -> Id {
    let attrs = attrs
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    match client
        .call(Call::CreateItem(CreateItem {
            collection: CollectionRef::Alias("default".into()),
            label: label.into(),
            attrs,
            secret: Secret::from(secret),
            content_type: "text/plain".into(),
            replace: false,
        }))
        .unwrap()
    {
        Reply::Item(item) => item.id,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn read(client: &mut Client, id: Id) -> String {
    match client.call(Call::GetSecret(ById { id })).unwrap() {
        Reply::Secret(reply) => String::from_utf8(reply.secret.expose().to_vec()).unwrap(),
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn search(client: &mut Client, name: &str, value: &str) -> Vec<ItemRef> {
    match client
        .call(Call::Search(Search {
            attrs: BTreeMap::from([(name.to_owned(), value.to_owned())]),
            collection: None,
        }))
        .unwrap()
    {
        Reply::Items(items) => items,
        other => panic!("unexpected reply: {other:?}"),
    }
}

fn code(result: Result<Reply, ClientError>) -> ErrorCode {
    match result {
        Err(ClientError::Server(body)) => body.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// Asks the core something that needs the store and no permission, and
/// says how long the answer took.
fn answered(client: &mut Client) -> Duration {
    let asked = Instant::now();
    assert!(matches!(
        client.call(Call::Status).unwrap(),
        Reply::Status(_)
    ));
    asked.elapsed()
}

/// What "at once" is allowed to mean on a busy machine running an
/// unoptimised build. A person would call all of these instant.
const AT_ONCE: Duration = Duration::from_secs(2);
const ALL_OF_IT: Duration = Duration::from_secs(20);

fn timed<T>(what: &str, limit: Duration, work: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = work();
    let took = start.elapsed();
    println!("{what}: {took:.1?}");
    assert!(took < limit, "{what} took {took:?}");
    result
}

#[test]
fn with_ten_thousand_items_the_store_still_answers_at_once() {
    const ITEMS: usize = 10_000;
    let (daemon, mut owner) = Daemon::initialised("large");

    let filling = Instant::now();
    let mut ids = Vec::with_capacity(ITEMS);
    for n in 0..ITEMS {
        let number = n.to_string();
        let kind = if n % 100 == 0 { "rare" } else { "common" };
        ids.push(add(
            &mut owner,
            &format!("Account {n}"),
            &[
                ("number", &number),
                ("kind", kind),
                ("service", "example.org"),
            ],
            &format!("secret number {n}"),
        ));
    }
    println!("storing {ITEMS} items: {:.1?}", filling.elapsed());

    // What a program does all day: look one item up and read it.
    let found = timed("finding one item by an attribute", AT_ONCE, || {
        search(&mut owner, "number", "7777")
    });
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, ids[7777]);
    assert_eq!(
        timed("reading it", AT_ONCE, || read(&mut owner, ids[7777])),
        "secret number 7777"
    );
    let rare = timed("finding a hundred", AT_ONCE, || {
        search(&mut owner, "kind", "rare")
    });
    assert_eq!(rare.len(), ITEMS / 100);
    assert!(
        timed("finding none", AT_ONCE, || search(
            &mut owner, "number", "-1"
        ))
        .is_empty()
    );

    let new = timed("storing one more", AT_ONCE, || {
        add(&mut owner, "One more", &[("number", "new")], "new")
    });
    timed("changing it", AT_ONCE, || {
        owner
            .call(Call::UpdateItem(UpdateItem {
                id: new,
                label: None,
                attrs: None,
                secret: Some(Secret::from("newer")),
                content_type: None,
            }))
            .unwrap()
    });
    assert_eq!(read(&mut owner, new), "newer");
    timed("deleting it", AT_ONCE, || {
        owner.call(Call::DeleteItem(ById { id: new })).unwrap()
    });

    // A stranger's view of the same store: every item is one it has no
    // permission for, and saying so for one of them is as quick.
    let mut other = daemon.connect();
    timed("a status for someone else", AT_ONCE, || {
        answered(&mut other)
    });

    // The things that walk the whole store.
    let everything = timed("finding every item", ALL_OF_IT, || {
        search(&mut owner, "service", "example.org")
    });
    assert_eq!(everything.len(), ITEMS);
    timed("locking", AT_ONCE, || owner.call(Call::Lock).unwrap());
    timed("unlocking", ALL_OF_IT, || {
        owner
            .call(Call::Unlock(Unlock {
                credential: Credential::Password(Secret::from("pw")),
            }))
            .unwrap()
    });
    let Reply::Check(check) = timed("checking the whole store", ALL_OF_IT, || {
        owner.call(Call::Check).unwrap()
    }) else {
        panic!("not a check");
    };
    assert!(check.problems.is_empty(), "{:?}", check.problems);
    assert_eq!(read(&mut owner, ids[ITEMS - 1]), "secret number 9999");
}

/// Items as large as items may be: every attribute a program is allowed,
/// each as long as it is allowed. A handful of them make a list longer
/// than any request, and a couple of hundred make one longer than the core
/// will send.
#[test]
fn a_list_too_long_to_send_is_a_refusal_and_the_connection_goes_on() {
    let (daemon, mut owner) = Daemon::initialised("long");
    let name = |n: usize| format!("{n:0>width$}", width = MAX_ATTR_NAME);
    let value = "v".repeat(MAX_ATTR_VALUE);
    let attrs: Vec<(String, &str)> = (0..MAX_ATTRS).map(|n| (name(n), value.as_str())).collect();
    let attrs: Vec<(&str, &str)> = attrs
        .iter()
        .map(|(name, value)| (name.as_str(), *value))
        .collect();
    let each = MAX_ATTRS * (MAX_ATTR_NAME + MAX_ATTR_VALUE);
    let few = MAX_FRAME / each + 2;
    let many = MAX_REPLY / each + 2;

    for n in 0..few {
        add(&mut owner, &format!("Fat {n}"), &attrs, "s");
    }
    // Longer than a request may be, and it arrives whole.
    let found = search(&mut owner, &name(0), &value);
    assert_eq!(found.len(), few);
    assert!(
        found
            .iter()
            .all(|item| item.meta.as_ref().unwrap().attrs.len() == MAX_ATTRS)
    );

    for n in few..many {
        add(&mut owner, &format!("Fat {n}"), &attrs, "s");
    }
    let refused = owner.call(Call::Search(Search {
        attrs: BTreeMap::from([(name(0), value.clone())]),
        collection: None,
    }));
    let Err(ClientError::Server(told)) = refused else {
        panic!("a list of {many} such items was sent");
    };
    assert_eq!(told.code, ErrorCode::Invalid);
    assert!(told.msg.contains("too long to send"), "{told:?}");
    authenticate(&mut owner);
    assert_eq!(owner.inventory().unwrap().unwrap().len(), many);
    // The same connection, and another program's, carry on.
    assert!(answered(&mut owner) < AT_ONCE);
    let one = add(&mut owner, "Thin", &[("service", "mail")], "hunter2");
    assert_eq!(search(&mut owner, "service", "mail").len(), 1);
    assert_eq!(read(&mut owner, one), "hunter2");
    assert!(answered(&mut daemon.connect()) < AT_ONCE);
}

/// A process that opens [`FLOOD`] connections to `socket`, keeps them
/// all, and then sleeps. Returns it with the number of its connections
/// that the core turned away.
fn flooder(socket: &std::path::Path) -> (Child, usize) {
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    let theirs = OwnedFd::from(theirs);
    let path = socket.as_os_str().as_bytes().to_vec();
    let mut command = Command::new("/usr/bin/sleep");
    command.arg("60").stdout(Stdio::null());
    // SAFETY: between fork and exec the child makes system calls only, on
    // memory that was set up before the fork.
    unsafe {
        command.pre_exec(move || {
            use std::os::fd::AsRawFd;
            let mut address: libc::sockaddr_un = std::mem::zeroed();
            address.sun_family = libc::AF_UNIX as libc::sa_family_t;
            for (to, from) in address.sun_path.iter_mut().zip(&path) {
                *to = *from as libc::c_char;
            }
            let mut socks = [-1; FLOOD];
            for sock in &mut socks {
                // Not close-on-exec: the connections are still open when
                // this process has become `sleep`.
                *sock = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
                let connected = libc::connect(
                    *sock,
                    (&raw const address).cast(),
                    std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
                );
                if *sock < 0 || connected != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            // Connections are taken in the order they were made, and the
            // last one is surely one too many: once it has been told so,
            // every one before it has been dealt with.
            let mut byte = 0u8;
            libc::read(socks[FLOOD - 1], (&raw mut byte).cast(), 1);
            let mut refused = 0u16;
            for sock in socks {
                let mut ready = libc::pollfd {
                    fd: sock,
                    events: libc::POLLIN,
                    revents: 0,
                };
                if libc::poll(&mut ready, 1, 0) == 1 {
                    refused += 1;
                }
            }
            let count = refused.to_le_bytes();
            libc::write(theirs.as_raw_fd(), count.as_ptr().cast(), count.len());
            libc::close(theirs.as_raw_fd());
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    let mut count = [0u8; 2];
    ours.read_exact(&mut count).unwrap();
    (child, usize::from(u16::from_le_bytes(count)))
}

#[test]
fn a_process_that_opens_connections_without_end_runs_out_of_its_own() {
    let (daemon, mut owner) = Daemon::initialised("connections");
    let id = add(&mut owner, "Mail", &[("service", "mail")], "hunter2");

    let (mut flood, refused) = flooder(&daemon.socket);
    assert_eq!(
        refused,
        FLOOD - OWN_SHARE,
        "of {FLOOD} connections, all but one process's share are refused"
    );

    // The flooder holds on to everything it got. Everyone else is served
    // as if it were not there: the connection that was open before, and
    // as many new ones as a process may have.
    assert!(answered(&mut owner) < AT_ONCE);
    assert_eq!(read(&mut owner, id), "hunter2");
    let mut more: Vec<Client> = (1..OWN_SHARE).map(|_| daemon.connect()).collect();
    for client in &mut more {
        assert!(answered(client) < AT_ONCE);
    }
    // This process has its share now, and is told so in words.
    let told = match Client::connect(&daemon.socket, "test") {
        Err(ClientError::Server(told)) => told,
        Err(other) => panic!("turned away without a word: {other}"),
        Ok(_) => panic!("one connection too many was taken"),
    };
    assert_eq!(told.code, ErrorCode::RateLimited);
    assert!(told.msg.contains("too many connections"), "{told:?}");
    // Giving one back makes room for one.
    more.pop();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut again = loop {
        match Client::connect(&daemon.socket, "test") {
            Ok((client, _)) => break client,
            Err(_) => assert!(Instant::now() < deadline, "a place was never given back"),
        }
        thread::sleep(Duration::from_millis(5));
    };
    assert!(answered(&mut again) < AT_ONCE);

    flood.kill().unwrap();
    flood.wait().unwrap();
}

#[test]
fn a_frame_too_long_or_never_finished_holds_up_nobody_else() {
    let (daemon, mut owner) = Daemon::initialised("frames");
    let id = add(&mut owner, "Mail", &[("service", "mail")], "hunter2");

    // Too long: refused on its first four bytes, before any of it is
    // read or any room is made for it.
    let mut long = UnixStream::connect(&daemon.socket).unwrap();
    long.write_all(&u32::MAX.to_le_bytes()).unwrap();
    long.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut rest = Vec::new();
    long.read_to_end(&mut rest)
        .expect("the connection was not ended");

    // As long as a frame may be, promised and then not sent: by as many
    // connections as one process gets, less the two this test needs.
    let stalled: Vec<UnixStream> = (0..OWN_SHARE - 2)
        .map(|_| {
            let mut sock = UnixStream::connect(&daemon.socket).unwrap();
            sock.write_all(&(MAX_FRAME as u32).to_le_bytes()).unwrap();
            sock.write_all(&[0u8; 512]).unwrap();
            sock
        })
        .collect();
    // Rubbish of an honest length, over and over, for as long as the
    // core will listen to it.
    let mut noisy = UnixStream::connect(&daemon.socket).unwrap();
    let rubbish = [0xffu8; 64];
    for _ in 0..1000 {
        if noisy
            .write_all(&(rubbish.len() as u32).to_le_bytes())
            .and_then(|()| noisy.write_all(&rubbish))
            .is_err()
        {
            break;
        }
    }

    for _ in 0..100 {
        assert!(answered(&mut owner) < AT_ONCE);
    }
    assert_eq!(read(&mut owner, id), "hunter2");
    drop(stalled);
}

#[test]
fn a_process_that_asks_and_asks_fills_only_its_own_part_of_the_queue() {
    let (daemon, mut owner) = Daemon::initialised("asking");
    let ids: Vec<Id> = (0..50)
        .map(|n| {
            add(
                &mut owner,
                &format!("Item {n}"),
                &[("n", &n.to_string())],
                "s",
            )
        })
        .collect();
    let Reply::Grants(grants) = owner.call(Call::ListGrants).unwrap() else {
        panic!("not grants");
    };
    for grant in grants {
        owner
            .call(Call::RevokeGrant(ById { id: grant.id }))
            .unwrap();
    }
    let ask = |id: Id| {
        Call::StartConsent(StartConsent {
            what: ConsentWhat::Access(RequestAccess {
                items: vec![id],
                ops: Ops::READ,
                lifetime: Lifetime::Persistent,
            }),
            display: BTreeMap::new(),
        })
    };

    // This process asks about every item at once.
    let mut pushy = daemon.connect();
    let mut waiting = 0;
    let mut refused = 0;
    for id in &ids {
        match pushy.call(ask(*id)) {
            Ok(Reply::Consent(info)) if info.state == ConsentState::Pending => waiting += 1,
            Err(ClientError::Server(body)) if body.code == ErrorCode::RateLimited => refused += 1,
            other => panic!("unexpected answer: {other:?}"),
        }
    }
    assert_eq!((waiting, refused), (4, 46));

    // Three other programs, asked for through the front end's channel,
    // each still get a question of their own in.
    let (mut relay, _) = Client::connect_on(&daemon.socket, "relay", Channel::Relayed).unwrap();
    let mut others = Vec::new();
    for (n, id) in ids.iter().enumerate().take(3) {
        let mut child = Command::new("/usr/bin/sleep")
            .arg("60")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let pidfd = match pidfd_open(child.id()) {
            Ok(pidfd) => pidfd,
            Err(err) => {
                let _ = child.kill();
                panic!("no pidfd: {err}");
            }
        };
        let answer = relay.call_with_fd(ask(*id), Some(pidfd.as_fd()));
        others.push((child, pidfd));
        match answer {
            Ok(Reply::Consent(info)) => assert_eq!(info.state, ConsentState::Pending),
            other => panic!("program {n} was not heard: {other:?}"),
        }
    }
    // And the one that asked too much is still refused, and still served
    // in everything else.
    assert_eq!(code(pushy.call(ask(ids[49]))), ErrorCode::RateLimited);
    assert!(answered(&mut pushy) < AT_ONCE);

    for (mut child, _) in others {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[test]
fn status_during_paged_inventory() {
    let (daemon, mut owner) = Daemon::initialised("review-inventory");
    for i in 0..4000 {
        add(
            &mut owner,
            &format!("Account {i}"),
            &[("server", "demo"), ("username", &i.to_string())],
            "sample",
        );
    }
    let mut observer = daemon.connect();
    let target = search(&mut owner, "username", "1")[0].id;
    let mut locker = daemon.connect();
    authenticate(&mut owner);
    println!("idle status {:?}", answered(&mut observer));
    let scan = thread::spawn(move || {
        let start = Instant::now();
        let items = owner.inventory().unwrap().unwrap();
        assert_eq!(items.len(), 4000);
        println!("scan {:?}", start.elapsed());
        owner
    });
    let mut max = Duration::ZERO;
    let mut max_read = Duration::ZERO;
    while !scan.is_finished() {
        thread::sleep(Duration::from_millis(20));
        max = max.max(answered(&mut observer));
        let start = Instant::now();
        assert_eq!(read(&mut observer, target), "sample");
        max_read = max_read.max(start.elapsed());
    }
    let mut owner = scan.join().unwrap();
    println!("max concurrent status {max:?}, read {max_read:?}");
    assert!(max < AT_ONCE && max_read < AT_ONCE);
    let (ready, began) = std::sync::mpsc::channel();
    let scan = thread::spawn(move || {
        let Reply::Inventory(first) = owner
            .call(Call::Inventory(InventoryQuery::default()))
            .unwrap()
        else {
            panic!()
        };
        ready.send(()).unwrap();
        let mut after = first.items.last().unwrap().id;
        loop {
            let call = Call::Inventory(InventoryQuery {
                after: Some(after),
                revision: Some(first.revision),
            });
            match owner.call(call) {
                Ok(Reply::Inventory(page)) if page.more => after = page.items.last().unwrap().id,
                Err(ClientError::Server(body)) if body.code == ErrorCode::Locked => return,
                other => panic!("lock failed to interrupt scan: {other:?}"),
            }
        }
    });
    began.recv().unwrap();
    timed("locking during paged inventory", AT_ONCE, || {
        locker.call(Call::Lock).unwrap()
    });
    scan.join().unwrap();
}

#[test]
fn a_page_cursor_cannot_cross_a_write_or_lock() {
    let (_daemon, mut owner) = Daemon::initialised("page-boundaries");
    let id = add(&mut owner, "First", &[("service", "example")], "one");
    let Reply::Inventory(first) = owner
        .call(Call::Inventory(InventoryQuery::default()))
        .unwrap()
    else {
        panic!()
    };
    let next = || {
        Call::Inventory(InventoryQuery {
            after: Some(id),
            revision: Some(first.revision),
        })
    };
    add(&mut owner, "Next", &[("service", "next")], "two");
    assert!(matches!(owner.call(next()), Ok(Reply::InventoryChanged)));
    owner.call(Call::Lock).unwrap();
    assert_eq!(code(owner.call(next())), ErrorCode::Locked);
}
