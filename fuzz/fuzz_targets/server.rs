//! Requests sent to a running core over its socket.
//!
//! The input is a list of payloads, each behind two bytes that say how
//! long it is. Every payload goes out as a frame of its own on a
//! connection that has said hello, from the process that created the
//! store and so owns what is in it. What comes back is read and dropped:
//! the finding is a core that panics, hangs or stops answering.
#![no_main]

use std::io::Read;
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use vaultd::consent::Settings;
use vaultd::core::{Config, Core};
use vaultd::crypto::KdfParams;
use vaultd::server;
use vaultd_proto::{Call, Channel, Client, Hello, Init, PROTOCOL_VERSION, Request, Secret, frame};

fn socket() -> &'static PathBuf {
    static SOCKET: OnceLock<PathBuf> = OnceLock::new();
    SOCKET.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("vaultd-fuzz-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("s");
        let core = Core::open(
            &dir.join("data"),
            Config {
                kdf: Some(KdfParams::TESTING),
                journal: None,
                relayers: Vec::new(),
                audit_keep: Some(Duration::from_secs(60)),
                consent: Settings::default(),
            },
        )
        .unwrap();
        let listener = server::listen(&socket).unwrap();
        std::thread::spawn(move || server::serve(listener, Arc::new(core)));
        let (mut owner, _) = Client::connect(&socket, "fuzz").unwrap();
        owner
            .call(Call::Init(Init {
                password: Secret::from("pw"),
            }))
            .unwrap();
        socket
    })
}

fuzz_target!(|data: &[u8]| {
    let mut sock = UnixStream::connect(socket()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let hello = frame::encode(&Request {
        id: 1,
        call: Call::Hello(Hello {
            version: PROTOCOL_VERSION,
            channel: Channel::Direct,
            client: "fuzz".into(),
        }),
    })
    .unwrap();
    if frame::send(sock.as_fd(), &hello, None).is_err() {
        return;
    }
    let mut rest = data;
    while let [a, b, tail @ ..] = rest {
        let len = usize::from(u16::from_le_bytes([*a, *b])).min(tail.len());
        let (payload, tail) = tail.split_at(len);
        rest = tail;
        if frame::send(sock.as_fd(), payload, None).is_err() {
            break;
        }
    }
    let _ = sock.shutdown(Shutdown::Write);
    let mut answers = Vec::new();
    if let Err(err) = sock.read_to_end(&mut answers) {
        assert!(
            !matches!(
                err.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "the core stopped answering"
        );
    }
});
