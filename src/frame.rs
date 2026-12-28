//! WebSocket frames, written and read.
//!
//! RFC 6455 framing, the subset Xmip needs: a Message is written as a single
//! final binary frame, and a message is read however its sender framed it
//! ([`Reading`]). A client masks every frame and a server none, and a frame
//! that breaks that is refused. The control frames a peer may send between
//! data frames are told apart from data ([`Received`]): a ping is answered
//! with its pong and a close with a close ([`control`], RFC 6455 section
//! 5.5).

use std::io::{self, BufWriter, Read, Write};

use net::MAX_BODY;
use net::ceiling;
use transport::Outgoing;
use transport::error::{Result, classify, protocol_error};

/// FIN set, opcode 2 (binary).
const FIN_BINARY: u8 = 0x82;
/// FIN set, the bit every frame written here carries.
const FIN: u8 = 0x80;
/// The three bits no extension Xmip agrees to gives a meaning.
const RESERVED: u8 = 0x70;
/// The opcodes of the data frames (RFC 6455 section 5.6).
const CONTINUATION: u8 = 0x0;
const TEXT: u8 = 0x1;
const BINARY: u8 = 0x2;
/// The opcodes of the control frames (RFC 6455 section 5.5).
pub const CLOSE: u8 = 0x8;
pub const PING: u8 = 0x9;
pub const PONG: u8 = 0xA;
/// The most a control frame carries (RFC 6455 section 5.5).
const MAX_CONTROL: usize = 125;
const MASK_BIT: u8 = 0x80;

/// What one frame said.
#[derive(Debug, PartialEq, Eq)]
pub enum Received {
    /// A message whole, unmasked, its last frame just read.
    Data(Vec<u8>),
    /// A frame of a message whose last has not arrived.
    Part,
    /// A ping, and what its pong must carry back.
    Ping(Vec<u8>),
    /// A pong: nothing to do.
    Pong,
    /// The peer closes the connection.
    Close,
}
/// The 7-bit length field's two escape values: read a 16- or 64-bit length next.
const LEN_16: u8 = 126;
const LEN_64: u8 = 127;

/// Write `outgoing`'s body as one binary frame: its length first, as the
/// body's is known before its first byte, then the body as it is read —
/// masked as it passes where `masked` says, never whole in memory.
/// `masked` is true from a client, false from a server.
///
/// # Errors
///
/// Where the body could not be read, or the frame could not be written.
pub fn write(stream: &mut impl Write, outgoing: &Outgoing<'_>, masked: bool) -> Result<()> {
    let mut head = vec![FIN_BINARY];

    let flag = if masked { MASK_BIT } else { 0 };
    let len = outgoing.length();
    if let Ok(tiny) = u8::try_from(len)
        && tiny < LEN_16
    {
        head.push(flag | tiny);
    } else if let Ok(short) = u16::try_from(len) {
        head.push(flag | LEN_16);
        head.extend_from_slice(&short.to_be_bytes());
    } else {
        head.push(flag | LEN_64);
        head.extend_from_slice(&len.to_be_bytes());
    }

    let written = |e: &io::Error| classify("writing a websocket frame", e);
    let mut buffered = BufWriter::new(stream);
    if masked {
        // RFC 6455 section 5.3: a fresh key a frame, from a strong source of
        // entropy, so a script cannot choose the bytes a proxy sees.
        let key: [u8; 4] = codec::random::array();
        head.extend_from_slice(&key);
        buffered.write_all(&head).map_err(|e| written(&e))?;
        outgoing.write_to(&mut Masked {
            inner: &mut buffered,
            key,
            at: 0,
        })?;
    } else {
        buffered.write_all(&head).map_err(|e| written(&e))?;
        outgoing.write_to(&mut buffered)?;
    }
    buffered
        .flush()
        .map_err(|e| classify("flushing a websocket frame", &e))
}

/// A frame's payload masked as it is written (RFC 6455 section 5.3): each
/// byte exclusive-or the key's byte at its place in the payload.
struct Masked<'a, W: Write> {
    inner: &'a mut W,
    key: [u8; 4],
    at: usize,
}

impl<W: Write> Write for Masked<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut piece = [0u8; 1024];
        let taken = bytes.len().min(piece.len());
        let (masked, _) = piece.split_at_mut(taken);
        let key = self.key.iter().cycle().skip(self.at % 4);
        for ((out, byte), key) in masked.iter_mut().zip(bytes).zip(key) {
            *out = byte ^ key;
        }
        self.inner.write_all(masked)?;
        // Only its place in the key is read, which wrapping keeps: a
        // usize's range is a multiple of 4.
        self.at = self.at.wrapping_add(taken);
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Write a control frame with `opcode` and `payload`, unmasked, as a server
/// writes: the pong to a ping, the close that answers a close.
///
/// # Errors
///
/// Where the payload is over what a control frame carries, or the frame
/// could not be written.
pub fn control(stream: &mut impl Write, opcode: u8, payload: &[u8]) -> Result<()> {
    let length = u8::try_from(payload.len())
        .ok()
        .filter(|&length| usize::from(length) <= MAX_CONTROL)
        .ok_or_else(|| protocol_error("a control frame over 125 bytes"))?;
    let mut frame = vec![FIN | opcode, length];
    frame.extend_from_slice(payload);
    stream
        .write_all(&frame)
        .and_then(|()| stream.flush())
        .map_err(|e| classify("writing a websocket control frame", &e))
}

/// Who wrote the frames a reader takes, which decides whether they must be
/// masked (RFC 6455 section 5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Writer {
    /// A client, whose every frame is masked.
    Client,
    /// A server, whose frames never are.
    Server,
}

/// The frames of one peer's messages, put together: a message is its first
/// frame and the continuations after it up to the one with FIN set, control
/// frames allowed between them (RFC 6455 section 5.4).
#[derive(Debug)]
pub struct Reading {
    writer: Writer,
    /// What has arrived of the message under way.
    begun: Option<Vec<u8>>,
}

impl Reading {
    /// Nothing read yet of what `writer` sends.
    #[must_use]
    pub const fn of(writer: Writer) -> Self {
        Self {
            writer,
            begun: None,
        }
    }

    /// Whether a message has begun and its last frame has not arrived.
    #[must_use]
    pub const fn unfinished(&self) -> bool {
        self.begun.is_some()
    }

    /// Read one frame, unmasking its payload: what it completes or says.
    ///
    /// # Errors
    ///
    /// Where the frame could not be read, breaks RFC 6455's framing, or
    /// brings its message over [`MAX_BODY`].
    pub fn read(&mut self, reader: &mut impl Read) -> Result<Received> {
        let mut prefix = [0u8; 2];
        read_exact(reader, &mut prefix, "reading a frame header")?;
        let [first, second] = prefix;
        let last = first & FIN != 0;
        let opcode = first & 0x0f;
        self.lawful(first, second)?;

        let length = payload_length(reader, second & 0x7f)?;
        let held = self.begun.as_ref().map_or(0, Vec::len);
        if opcode < CLOSE {
            let whole = held.saturating_add(length);
            ceiling::within(whole, MAX_BODY, "Xmip reads in one message")?;
        }
        let mut key = [0u8; 4];
        if self.writer == Writer::Client {
            read_exact(reader, &mut key, "reading the mask key")?;
        }
        let mut payload = vec![0u8; length];
        read_exact(reader, &mut payload, "reading the frame payload")?;
        if self.writer == Writer::Client {
            for (byte, key) in payload.iter_mut().zip(key.iter().cycle()) {
                *byte ^= key;
            }
        }

        Ok(match opcode {
            CLOSE => Received::Close,
            PING => Received::Ping(payload),
            PONG => Received::Pong,
            _ => {
                let message = match self.begun.take() {
                    Some(mut begun) => {
                        begun.append(&mut payload);
                        begun
                    }
                    None => payload,
                };
                if last {
                    Received::Data(message)
                } else {
                    self.begun = Some(message);
                    Received::Part
                }
            }
        })
    }

    /// Whether a frame that begins with these two bytes may come next.
    ///
    /// # Errors
    ///
    /// Where it may not, saying which rule of RFC 6455 it breaks.
    fn lawful(&self, first: u8, second: u8) -> Result<()> {
        let opcode = first & 0x0f;
        let masked = second & MASK_BIT != 0;
        let broken = if first & RESERVED != 0 {
            "a frame with a reserved bit set, which no extension here agreed"
        } else if masked && self.writer == Writer::Server {
            "a server's frame that is masked"
        } else if !masked && self.writer == Writer::Client {
            "a client's frame that is not masked"
        } else {
            match opcode {
                CONTINUATION if self.begun.is_none() => "a continuation with no first frame",
                TEXT | BINARY if self.begun.is_some() => {
                    "a new message before the last frame of the one begun"
                }
                CLOSE | PING | PONG if first & FIN == 0 => "a control frame in fragments",
                CLOSE | PING | PONG if second & 0x7f >= LEN_16 => "a control frame over 125 bytes",
                CONTINUATION | TEXT | BINARY | CLOSE | PING | PONG => return Ok(()),
                _ => "a frame of an opcode RFC 6455 does not define",
            }
        };
        Err(protocol_error(broken))
    }
}

/// The declared payload length, reading the 16- or 64-bit extension where the
/// 7-bit field says to.
#[expect(
    clippy::map_err_ignore,
    reason = "a conversion that does not fit says only that, which this refusal says"
)]
fn payload_length(reader: &mut impl Read, seven: u8) -> Result<usize> {
    let length = match seven {
        LEN_16 => {
            let mut ext = [0u8; 2];
            read_exact(reader, &mut ext, "reading the extended length")?;
            usize::from(u16::from_be_bytes(ext))
        }
        LEN_64 => {
            let mut ext = [0u8; 8];
            read_exact(reader, &mut ext, "reading the extended length")?;
            let declared = u64::from_be_bytes(ext);
            usize::try_from(declared).map_err(|_| {
                protocol_error(format!(
                    "a frame of {declared} bytes, past what this machine holds"
                ))
            })?
        }
        other => usize::from(other),
    };

    ceiling::within(length, MAX_BODY, "Xmip reads in one frame")?;

    Ok(length)
}

fn read_exact(reader: &mut impl Read, buffer: &mut [u8], step: &str) -> Result<()> {
    reader.read_exact(buffer).map_err(|e| classify(step, &e))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The data frame `reader` holds next.
    fn data(reader: &mut impl Read, writer: Writer) -> Vec<u8> {
        match Reading::of(writer).read(reader).expect("reading") {
            Received::Data(payload) => payload,
            other => panic!("not data: {other:?}"),
        }
    }

    #[test]
    fn a_ping_a_pong_and_a_close_are_told_from_data() {
        let mut wire = Vec::new();
        control(&mut wire, PING, b"are you there").expect("ping");
        control(&mut wire, PONG, b"").expect("pong");
        control(&mut wire, CLOSE, b"").expect("close");
        let mut cursor = io::Cursor::new(wire);
        let mut server = Reading::of(Writer::Server);
        assert_eq!(
            server.read(&mut cursor).expect("ping"),
            Received::Ping(b"are you there".to_vec())
        );
        assert_eq!(server.read(&mut cursor).expect("pong"), Received::Pong);
        assert_eq!(server.read(&mut cursor).expect("close"), Received::Close);
        assert!(control(&mut Vec::new(), PING, &[0; 126]).is_err());
    }

    #[test]
    fn a_masked_frame_reads_back_as_it_was_written() {
        let mut wire = Vec::new();
        write(&mut wire, &Outgoing::held(b"ping over ws"), true).expect("writing");

        let mut cursor = io::Cursor::new(wire);
        assert_eq!(data(&mut cursor, Writer::Client), b"ping over ws");
    }

    #[test]
    fn an_unmasked_frame_reads_back_too() {
        let mut wire = Vec::new();
        write(&mut wire, &Outgoing::held(&[0x00, 0x01, 0xfe, 0xff]), false).expect("writing");

        let mut cursor = io::Cursor::new(wire);
        assert_eq!(data(&mut cursor, Writer::Server), [0x00, 0x01, 0xfe, 0xff]);
    }

    #[test]
    fn a_payload_at_the_two_byte_length_boundary_survives() {
        // 200 bytes forces the 126 extended-length path.
        let payload = vec![0x5au8; 200];
        let mut wire = Vec::new();
        write(&mut wire, &Outgoing::held(&payload), true).expect("writing");

        let mut cursor = io::Cursor::new(wire);
        assert_eq!(data(&mut cursor, Writer::Client), payload);
    }

    #[test]
    fn a_body_read_in_pieces_is_masked_across_them_and_reads_back() {
        // Past 64 KiB, the 127 path, and masked across many pieces.
        let payload: Vec<u8> = (0..70_000u32)
            .map(|n| u8::try_from(n % 251).unwrap_or_default())
            .collect();
        let outgoing = Outgoing::new(payload.len() as u64, || Ok(Box::new(&payload[..])));
        let mut wire = Vec::new();
        write(&mut wire, &outgoing, true).expect("writing");

        let mut cursor = io::Cursor::new(wire);
        assert_eq!(data(&mut cursor, Writer::Client), payload);
    }

    /// One frame as a client writes it, its mask all zeros: the payload
    /// reads as itself.
    fn client(first: u8, payload: &[u8]) -> Vec<u8> {
        let length = u8::try_from(payload.len()).expect("a short payload");
        let mut frame = vec![first, MASK_BIT | length, 0, 0, 0, 0];
        frame.extend_from_slice(payload);
        frame
    }

    #[test]
    fn a_message_in_three_fragments_with_a_ping_between_is_one_message() {
        let wire = [
            client(TEXT, b"<or"),
            client(CONTINUATION, b"der"),
            client(FIN | PING, b"hi"),
            client(FIN | CONTINUATION, b"/>"),
            client(FIN | BINARY, b"next"),
        ]
        .concat();
        let mut reader = &wire[..];
        let mut reading = Reading::of(Writer::Client);
        let mut next = || reading.read(&mut reader).expect("reading");
        assert_eq!(next(), Received::Part);
        assert_eq!(next(), Received::Part);
        assert_eq!(next(), Received::Ping(b"hi".to_vec()));
        assert_eq!(next(), Received::Data(b"<order/>".to_vec()));
        assert_eq!(next(), Received::Data(b"next".to_vec()));
    }

    /// What reading `wire` from `writer` is refused with.
    fn refused(writer: Writer, wire: &[u8]) -> String {
        let mut reading = Reading::of(writer);
        let mut reader = wire;
        loop {
            match reading.read(&mut reader) {
                Ok(Received::Part) => {}
                Ok(other) => panic!("taken: {other:?}"),
                Err(why) => return why.message,
            }
        }
    }

    #[test]
    fn frames_out_of_their_order_are_refused() {
        let alone = refused(Writer::Client, &client(FIN | CONTINUATION, b"tail"));
        assert!(alone.contains("no first frame"), "{alone}");
        let two = [client(TEXT, b"one"), client(FIN | TEXT, b"two")].concat();
        let two = refused(Writer::Client, &two);
        assert!(two.contains("before the last frame"), "{two}");
        let ping = refused(Writer::Client, &client(PING, b""));
        assert!(ping.contains("in fragments"), "{ping}");
        let long = refused(Writer::Client, &[FIN | PING, MASK_BIT | LEN_16]);
        assert!(long.contains("over 125"), "{long}");
        let reserved = refused(Writer::Client, &client(FIN | 0x40 | TEXT, b""));
        assert!(reserved.contains("reserved bit"), "{reserved}");
        let unknown = refused(Writer::Client, &client(FIN | 0x3, b""));
        assert!(unknown.contains("does not define"), "{unknown}");
    }

    #[test]
    fn a_frame_masked_against_its_writers_rule_is_refused() {
        let bare = refused(Writer::Client, &[FIN_BINARY, 1, b'x']);
        assert!(bare.contains("not masked"), "{bare}");
        let masked = refused(Writer::Server, &client(FIN_BINARY, b"x"));
        assert!(masked.contains("is masked"), "{masked}");
    }

    #[test]
    fn fragments_together_over_the_ceiling_are_refused_before_they_are_read() {
        let mut wire = client(BINARY, b"x");
        wire.extend_from_slice(&[FIN | CONTINUATION, MASK_BIT | LEN_64]);
        wire.extend_from_slice(&(MAX_BODY as u64).to_be_bytes());
        let over = refused(Writer::Client, &wire);
        assert!(over.contains("in one message"), "{over}");
    }
}
