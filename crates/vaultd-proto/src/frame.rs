//! Length-prefixed CBOR frames over a unix stream socket, with optional
//! file-descriptor passing.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::{Zeroize, Zeroizing};

use crate::{MAX_FRAME, MAX_REPLY};

/// One received frame.
pub struct Frame {
    pub payload: Zeroizing<Vec<u8>>,
    /// Descriptor that arrived with the frame, if any; the first, when
    /// there were several.
    pub fd: Option<OwnedFd>,
    /// The process that wrote the frame, as a pidfd, on a socket that was
    /// asked to say with [`tell_senders`]. The kernel notes it for every
    /// write, so this is whoever sent these bytes and not whoever opened
    /// the connection or holds it now.
    pub sender: Option<OwnedFd>,
}

/// `SO_PASSPIDFD` and the control message it brings, Linux 6.5.
const SO_PASSPIDFD: libc::c_int = 76;
const SCM_PIDFD: libc::c_int = 0x04;

/// Asks for the sender of everything received on `sock` from now on. Set
/// on a listening socket, it holds for every connection accepted from it,
/// from the connection's first byte.
pub fn tell_senders(sock: BorrowedFd<'_>) -> io::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: a live socket and a pointer to an int of the size given.
    let set = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_PASSPIDFD,
            (&raw const on).cast(),
            mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if set != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether two pidfds, or two absences of one, are the same process.
fn same_process(a: Option<&OwnedFd>, b: Option<&OwnedFd>) -> bool {
    let inode = |fd: &OwnedFd| {
        // SAFETY: a zeroed stat is a valid one to have filled in.
        let mut stat: libc::stat = unsafe { mem::zeroed() };
        // SAFETY: a live descriptor and a struct that outlives the call.
        (unsafe { libc::fstat(fd.as_raw_fd(), &mut stat) } == 0)
            .then_some((stat.st_dev, stat.st_ino))
    };
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => inode(a).is_some_and(|a| Some(a) == inode(b)),
        _ => false,
    }
}

/// Room for the sender's pidfd and the control message of a few passed
/// descriptors, so that extras can be received and closed. Where even
/// that is not enough the frame is refused.
const CONTROL_WORDS: usize = 16;

/// Serialises `msg` to CBOR.
///
/// The buffer is wiped on drop, and on every reallocation while it grows.
pub fn encode<T: Serialize>(msg: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut out = encode_large(msg)?;
    if out.len() > MAX_FRAME {
        out.zeroize();
        return Err(invalid("message exceeds the frame limit"));
    }
    Ok(out)
}

/// Serialises to CBOR something that may be larger than a request: an
/// answer, or the contents of a backup, which does not travel as a frame
/// at all.
pub fn encode_large<T: Serialize>(msg: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    encode_bounded(msg, usize::MAX)
}

/// Stop serialization before the destination exceeds its own size limit.
pub fn encode_bounded<T: Serialize>(msg: &T, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut out = WipingWriter(Vec::with_capacity(512.min(limit)), limit);
    ciborium::into_writer(msg, &mut out).map_err(|e| invalid(e.to_string()))?;
    Ok(Zeroizing::new(mem::take(&mut out.0)))
}

/// Parses one CBOR value that must span the whole payload.
pub fn decode<T: DeserializeOwned>(payload: &[u8]) -> io::Result<T> {
    // ciborium copies short strings through this buffer, so it has to be
    // wiped as well.
    let mut scratch = Zeroizing::new(vec![0u8; 4096]);
    let mut reader = payload;
    let value = ciborium::de::from_reader_with_buffer(&mut reader, &mut scratch[..])
        .map_err(|e| invalid(e.to_string()))?;
    if !reader.is_empty() {
        return Err(invalid("trailing bytes after the message"));
    }
    Ok(value)
}

/// Sends one frame, attaching `pass` to its first byte.
///
/// Whether the other side takes a frame longer than [`MAX_FRAME`] is up
/// to how it receives: with [`recv`] it does not.
pub fn send(sock: BorrowedFd<'_>, payload: &[u8], pass: Option<BorrowedFd<'_>>) -> io::Result<()> {
    if payload.len() > MAX_REPLY {
        return Err(invalid("message exceeds the frame limit"));
    }
    let header = (payload.len() as u32).to_le_bytes();

    let mut iov = [
        libc::iovec {
            iov_base: header.as_ptr() as *mut libc::c_void,
            iov_len: header.len(),
        },
        libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        },
    ];
    let mut control = [0u64; CONTROL_WORDS];

    // SAFETY: msghdr is plain data; zero is a valid initial state.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = iov.len();

    if let Some(fd) = pass {
        let fd_len = mem::size_of::<RawFd>() as u32;
        // SAFETY: `control` is aligned for cmsghdr and larger than
        // CMSG_SPACE(sizeof(int)), so the header and its payload fit.
        unsafe {
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(fd_len) as usize;
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fd_len) as usize;
            ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), fd.as_raw_fd());
        }
    }

    let mut sent = loop {
        // SAFETY: `msg` points at live buffers for the duration of the call.
        let n = unsafe { libc::sendmsg(sock.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        if n >= 0 {
            break n as usize;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    };

    // The descriptor went out with the first byte; the rest is plain data.
    let total = header.len() + payload.len();
    while sent < total {
        let rest: &[u8] = if sent < header.len() {
            &header[sent..]
        } else {
            &payload[sent - header.len()..]
        };
        // SAFETY: `rest` is a live slice.
        let n = unsafe {
            libc::send(
                sock.as_raw_fd(),
                rest.as_ptr().cast(),
                rest.len(),
                libc::MSG_NOSIGNAL,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        sent += n as usize;
    }
    Ok(())
}

/// Receives one frame. Returns `None` when the peer closed the connection
/// between frames.
///
/// A frame is one process's: the kernel does not hand out bytes of two
/// senders in one read, every read here says whose bytes it got, and a
/// frame put together from more than one sender is refused. So nobody can
/// have part of a request written by a program it started for the purpose.
pub fn recv(sock: BorrowedFd<'_>) -> io::Result<Option<Frame>> {
    recv_within(sock, MAX_FRAME)
}

/// Receives one frame that may be as long as an answer of the core's,
/// [`MAX_REPLY`]. For clients, which have to trust the core in any case;
/// room for the whole frame is made on the word of its first four bytes.
pub fn recv_reply(sock: BorrowedFd<'_>) -> io::Result<Option<Frame>> {
    recv_within(sock, MAX_REPLY)
}

/// Receives one message of the SSH agent protocol: a length as SSH writes
/// numbers, most significant byte first, and that many bytes. The sender
/// is noted and held to as for [`recv`].
pub fn recv_agent(sock: BorrowedFd<'_>, limit: usize) -> io::Result<Option<Frame>> {
    recv_ordered(sock, limit, u32::from_be_bytes)
}

fn recv_within(sock: BorrowedFd<'_>, limit: usize) -> io::Result<Option<Frame>> {
    recv_ordered(sock, limit, u32::from_le_bytes)
}

fn recv_ordered(
    sock: BorrowedFd<'_>,
    limit: usize,
    length: fn([u8; 4]) -> u32,
) -> io::Result<Option<Frame>> {
    let mut header = [0u8; 4];
    let mut got = 0;
    let mut fd = None;
    let mut sender = None;
    // What a part of the frame brought with it, kept or checked.
    let mut take = |part: Part, first: bool| {
        // Keep the first descriptor; any further one is closed by dropping it.
        if fd.is_none() {
            fd = part.fd;
        }
        if first {
            sender = part.sender;
        } else if !same_process(sender.as_ref(), part.sender.as_ref()) {
            return Err(invalid("frame was written by more than one process"));
        }
        Ok(())
    };

    while got < header.len() {
        let part = recv_part(sock, &mut header[got..])?;
        let n = part.len;
        if n == 0 {
            if got == 0 {
                return Ok(None);
            }
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        take(part, got == 0)?;
        got += n;
    }

    let len = length(header) as usize;
    if len > limit {
        return Err(invalid("frame exceeds the limit"));
    }

    let mut payload = Zeroizing::new(vec![0u8; len]);
    let mut filled = 0;
    while filled < len {
        let part = recv_part(sock, &mut payload[filled..])?;
        if part.len == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        filled += part.len;
        take(part, false)?;
    }

    Ok(Some(Frame {
        payload,
        fd,
        sender,
    }))
}

/// What one read brought.
struct Part {
    len: usize,
    /// The first descriptor passed with these bytes.
    fd: Option<OwnedFd>,
    /// Who wrote these bytes, where the socket says.
    sender: Option<OwnedFd>,
}

/// Reads bytes, at most one passed descriptor and the sender. Extra
/// descriptors are closed.
fn recv_part(sock: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<Part> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut control = [0u64; CONTROL_WORDS];

    // SAFETY: msghdr is plain data; zero is a valid initial state.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = mem::size_of_val(&control);

    let n = loop {
        // SAFETY: `msg` points at live buffers for the duration of the call.
        let n = unsafe { libc::recvmsg(sock.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n >= 0 {
            break n as usize;
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    };

    let mut first = None;
    let mut sender = None;
    // SAFETY: the kernel filled `control` up to msg_controllen; the CMSG
    // macros only walk inside that range. Every descriptor found is owned by
    // this process and is wrapped exactly once.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            let of_socket = (*cmsg).cmsg_level == libc::SOL_SOCKET;
            let data = libc::CMSG_DATA(cmsg);
            let bytes = ((*cmsg).cmsg_len).saturating_sub(libc::CMSG_LEN(0) as usize);
            if of_socket && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                for i in 0..bytes / mem::size_of::<RawFd>() {
                    let raw = ptr::read_unaligned(data.cast::<RawFd>().add(i));
                    let owned = OwnedFd::from_raw_fd(raw);
                    if first.is_none() {
                        first = Some(owned);
                    }
                }
            } else if of_socket
                && (*cmsg).cmsg_type == SCM_PIDFD
                && bytes >= mem::size_of::<RawFd>()
            {
                // Written by the kernel alone: a sender cannot put one in.
                let raw = ptr::read_unaligned(data.cast::<RawFd>());
                if raw >= 0 {
                    sender = Some(OwnedFd::from_raw_fd(raw));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    // More came with the bytes than there was room for. What was cut off
    // is gone, and it is not known what it was.
    if msg.msg_flags & libc::MSG_CTRUNC != 0 {
        return Err(invalid("too many file descriptors in one frame"));
    }

    Ok(Part {
        len: n,
        fd: first,
        sender,
    })
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// A growable buffer that wipes its old allocation whenever it moves, and
/// what it still holds when serialising fails half way.
struct WipingWriter(Vec<u8>, usize);

impl Drop for WipingWriter {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl io::Write for WipingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.1 - self.0.len() {
            return Err(invalid("encoded data exceeds the size limit"));
        }
        let needed = self.0.len() + buf.len();
        if needed > self.0.capacity() {
            let mut grown =
                Vec::with_capacity(needed.max(self.0.capacity().saturating_mul(2)).min(self.1));
            grown.extend_from_slice(&self.0);
            self.0.zeroize();
            self.0 = grown;
        }
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{Read, Seek, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    use super::*;
    use crate::{Call, Credential, Request, Secret, Unlock};

    #[test]
    fn bounded_encoding_accepts_the_exact_limit() {
        let text = "x".repeat(4096);
        let full = encode_large(&text).unwrap();
        assert_eq!(encode_bounded(&text, full.len()).unwrap(), full);
        assert!(encode_bounded(&text, full.len() - 1).is_err());
    }

    #[test]
    fn frames_survive_a_socket() {
        let (a, b) = UnixStream::pair().unwrap();
        let request = Request {
            id: 7,
            call: Call::Unlock(Unlock {
                credential: Credential::Password(Secret::from("hunter2")),
            }),
        };
        send(a.as_fd(), &encode(&request).unwrap(), None).unwrap();
        send(a.as_fd(), &encode(&request).unwrap(), None).unwrap();

        for _ in 0..2 {
            let frame = recv(b.as_fd()).unwrap().unwrap();
            assert!(frame.fd.is_none());
            let back: Request = decode(&frame.payload).unwrap();
            assert_eq!(back.id, 7);
        }

        drop(a);
        assert!(recv(b.as_fd()).unwrap().is_none());
    }

    #[test]
    fn a_descriptor_rides_on_a_frame() {
        let (a, b) = UnixStream::pair().unwrap();

        let path = std::env::temp_dir().join(format!("vaultd-frame-{}", std::process::id()));
        let mut file = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        file.write_all(b"passed").unwrap();

        send(a.as_fd(), b"\x00", Some(file.as_fd())).unwrap();
        let frame = recv(b.as_fd()).unwrap().unwrap();
        let mut received = File::from(frame.fd.expect("descriptor"));
        received.rewind().unwrap();
        let mut text = String::new();
        received.read_to_string(&mut text).unwrap();
        assert_eq!(text, "passed");
    }

    #[test]
    fn oversized_and_trailing_input_is_refused() {
        let (a, b) = UnixStream::pair().unwrap();
        (&a).write_all(&(MAX_FRAME as u32 + 1).to_le_bytes())
            .unwrap();
        assert!(recv(b.as_fd()).is_err());

        let mut bytes = encode(&1u8).unwrap().to_vec();
        bytes.push(0);
        assert!(decode::<u8>(&bytes).is_err());
    }
}
