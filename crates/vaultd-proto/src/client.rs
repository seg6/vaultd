//! A blocking client for the core protocol.

use std::io;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::frame;
use crate::{
    Call, Channel, ErrorBody, Hello, HelloReply, Outcome, PROTOCOL_VERSION, Reply, Request,
    Response,
};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("cannot reach the core: {0}")]
    Io(#[from] io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("{}", .0.msg)]
    Server(ErrorBody),
}

pub struct Client {
    sock: UnixStream,
    next_id: u64,
}

impl Client {
    /// Connects and introduces the client on the direct channel.
    pub fn connect(path: &Path, name: &str) -> Result<(Self, HelloReply), ClientError> {
        Client::connect_on(path, name, Channel::Direct)
    }

    /// Connects on a chosen channel. On [`Channel::Relayed`] each request
    /// made for another process carries that process's pidfd.
    pub fn connect_on(
        path: &Path,
        name: &str,
        channel: Channel,
    ) -> Result<(Self, HelloReply), ClientError> {
        let sock = UnixStream::connect(path)?;
        let mut client = Client { sock, next_id: 1 };
        let reply = client.call(Call::Hello(Hello {
            version: PROTOCOL_VERSION,
            channel,
            client: name.to_owned(),
        }))?;
        match reply {
            Reply::Hello(hello) => Ok((client, hello)),
            other => Err(unexpected(&other)),
        }
    }

    /// Sends one request and waits for its response.
    pub fn call(&mut self, call: Call) -> Result<Reply, ClientError> {
        self.call_with_fd(call, None)
    }

    /// Like [`Client::call`], attaching a descriptor to the request.
    pub fn call_with_fd(
        &mut self,
        call: Call,
        fd: Option<BorrowedFd<'_>>,
    ) -> Result<Reply, ClientError> {
        let id = self.next_id;
        self.next_id += 1;

        let payload = frame::encode(&Request { id, call })?;
        frame::send(self.sock.as_fd(), &payload, fd)?;

        let frame = frame::recv(self.sock.as_fd())?
            .ok_or_else(|| ClientError::Protocol("the core closed the connection".into()))?;
        let response: Response = frame::decode(&frame.payload)?;
        if response.id != id {
            return Err(ClientError::Protocol(format!(
                "response {} does not answer request {id}",
                response.id
            )));
        }
        match response.outcome {
            Outcome::Ok(reply) => Ok(reply),
            Outcome::Err(body) => Err(ClientError::Server(body)),
        }
    }
}

/// Error for a reply of the wrong kind.
pub fn unexpected(reply: &Reply) -> ClientError {
    ClientError::Protocol(format!("unexpected reply: {reply:?}"))
}
