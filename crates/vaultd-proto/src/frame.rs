//! Length-prefixed CBOR frames over a unix stream socket, with optional
//! file-descriptor passing.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::{Zeroize, Zeroizing};

use crate::MAX_FRAME;

/// One received frame.
pub struct Frame {
    pub payload: Zeroizing<Vec<u8>>,
    /// Descriptor that arrived with the first byte of the frame, if any.
    pub fd: Option<OwnedFd>,
}

/// Room for the control message of a few descriptors, so that extras can be
/// received and closed instead of being silently truncated.
const CONTROL_WORDS: usize = 8;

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

/// Serialises to CBOR something that does not travel as a frame, such as
/// the contents of a backup, and so may be larger than one.
pub fn encode_large<T: Serialize>(msg: &T) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut out = WipingWriter(Vec::with_capacity(512));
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
pub fn send(sock: BorrowedFd<'_>, payload: &[u8], pass: Option<BorrowedFd<'_>>) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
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
pub fn recv(sock: BorrowedFd<'_>) -> io::Result<Option<Frame>> {
    let mut header = [0u8; 4];
    let mut got = 0;
    let mut fd = None;

    while got < header.len() {
        let (n, passed) = recv_with_fd(sock, &mut header[got..])?;
        // Keep the first descriptor; any further one is closed by dropping it.
        if fd.is_none() {
            fd = passed;
        }
        if n == 0 {
            if got == 0 {
                return Ok(None);
            }
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        got += n;
    }

    let len = u32::from_le_bytes(header) as usize;
    if len > MAX_FRAME {
        return Err(invalid("frame exceeds the limit"));
    }

    let mut payload = Zeroizing::new(vec![0u8; len]);
    let mut filled = 0;
    while filled < len {
        // SAFETY: the pointer and length describe the unfilled tail.
        let n = unsafe {
            libc::recv(
                sock.as_raw_fd(),
                payload[filled..].as_mut_ptr().cast(),
                len - filled,
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        filled += n as usize;
    }

    Ok(Some(Frame { payload, fd }))
}

/// Reads bytes and at most one passed descriptor. Extra descriptors are closed.
fn recv_with_fd(sock: BorrowedFd<'_>, buf: &mut [u8]) -> io::Result<(usize, Option<OwnedFd>)> {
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
    // SAFETY: the kernel filled `control` up to msg_controllen; the CMSG
    // macros only walk inside that range. Every descriptor found is owned by
    // this process and is wrapped exactly once.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let data = libc::CMSG_DATA(cmsg);
                let bytes = (*cmsg).cmsg_len - libc::CMSG_LEN(0) as usize;
                for i in 0..bytes / mem::size_of::<RawFd>() {
                    let raw = ptr::read_unaligned(data.cast::<RawFd>().add(i));
                    let owned = OwnedFd::from_raw_fd(raw);
                    if first.is_none() {
                        first = Some(owned);
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    Ok((n, first))
}

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// A growable buffer that wipes its old allocation whenever it moves, and
/// what it still holds when serialising fails half way.
struct WipingWriter(Vec<u8>);

impl Drop for WipingWriter {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl io::Write for WipingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let needed = self.0.len() + buf.len();
        if needed > self.0.capacity() {
            let mut grown = Vec::with_capacity(needed.max(self.0.capacity() * 2));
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
