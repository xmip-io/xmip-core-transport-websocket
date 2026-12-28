//! A caller's upgraded connection, kept open at a Receive Location between
//! its messages.
//!
//! The opening handshake is the connection's first turn
//! (`transport::serving::Turn::Nothing`); every frame after it is one turn
//! of its own, and the last frame of a message hands the message up as one
//! Stream carrying what the upgrade request said — its target and headers. A
//! ping is answered with its pong, and a close with a close, which ends the
//! connection. A connection that ends within a message is a failure: what
//! arrived of it is not a Stream.

use std::io::{BufRead, BufReader};
use std::net::{SocketAddr, TcpStream};

use net::http::Request;
use transport::deadline::Within;
use transport::error::{Result, classify, protocol_error};
use transport::serving::{Open, Turn};
use transport::{Acknowledgement, Arrived, Headers};

use crate::frame::{self, Reading, Received, Writer};
use crate::{AT_MOST_ONCE, handshake};

/// One caller's connection, upgraded on its first turn, each read within
/// its turn.
pub struct Caller {
    reader: BufReader<Within>,
    writer: TcpStream,
    peer: SocketAddr,
    /// The upgrade request, once it is answered.
    upgrade: Option<Request>,
    /// What has arrived of the message the caller is sending.
    reading: Reading,
}

/// Who calls, and the upgrade it was answered: the connection's halves
/// have nothing to show.
impl std::fmt::Debug for Caller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Caller")
            .field("peer", &self.peer)
            .field("upgrade", &self.upgrade)
            .finish_non_exhaustive()
    }
}

impl Caller {
    /// A caller's new connection, from `peer`, not yet upgraded.
    ///
    /// # Errors
    /// Where the connection could not be cloned for its reads.
    pub fn new(stream: Within, peer: SocketAddr) -> Result<Self> {
        let (reader, writer) = stream.split()?;
        Ok(Self {
            reader,
            writer,
            peer,
            upgrade: None,
            reading: Reading::of(Writer::Client),
        })
    }

    /// One turn: the upgrade, where the connection has not had it, or the
    /// next frame. A caller that closed between messages has hung up,
    /// not failed. Acceptance is at-most-once ([`AT_MOST_ONCE`]).
    ///
    /// # Errors
    /// Where the handshake was malformed, a frame could not be read or
    /// answered, or the caller closed within a message.
    pub fn turn(&mut self) -> Result<Turn<Arrived>> {
        let ended = self
            .reader
            .fill_buf()
            .map_err(|e| classify("reading the connection", &e))?
            .is_empty();
        if ended {
            return self.closed();
        }
        let Some(upgrade) = &self.upgrade else {
            self.upgrade = Some(handshake::accept(&mut self.reader, &mut self.writer)?);
            return Ok(Turn::Nothing);
        };
        let payload = match self.reading.read(&mut self.reader)? {
            Received::Data(payload) => payload,
            Received::Ping(payload) => {
                frame::control(&mut self.writer, frame::PONG, &payload)?;
                return Ok(Turn::Nothing);
            }
            Received::Part | Received::Pong => return Ok(Turn::Nothing),
            Received::Close => {
                // Answered, and the connection is let go: the caller is
                // the one to close it (RFC 6455 section 7.1.1).
                drop(frame::control(&mut self.writer, frame::CLOSE, &[]));
                return self.closed();
            }
        };
        // Who is calling is said on the upgrade request: the peer it came
        // from and its headers, HTTP's.
        let arrived = Arrived::whole(
            format!("ws://{}{}", self.peer, upgrade.target()),
            payload,
            Acknowledgement::at_most_once(AT_MOST_ONCE),
        )
        .with_headers(Headers::of("http").text(upgrade.headers.iter().cloned()))
        // The upgrade headers describe the handshake, never a later frame.
        .observing(transport::headers::PAYLOAD_TYPE, "application/octet-stream")
        .observing_peer(self.peer);
        Ok(Turn::Taken(arrived))
    }

    /// The caller closed: between its messages, or within one.
    fn closed(&self) -> Result<Turn<Arrived>> {
        if self.reading.unfinished() {
            return Err(protocol_error(
                "the caller closed before the last frame of its message",
            ));
        }
        Ok(Turn::Closed)
    }
}

impl Open for Caller {
    fn socket(&self) -> &TcpStream {
        &self.writer
    }

    /// A frame the last read took beside its own waits in the reader.
    fn waiting(&self) -> bool {
        !self.reader.buffer().is_empty()
    }
}
