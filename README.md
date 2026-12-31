# xmip-core-transport-websocket

WebSocket (RFC 6455) transport: one message is one Stream, on a
connection upgraded from HTTP/1.1 once and kept. A Receive Location listens for callers
and takes each message they send; a Send Location connects to its `ws://` URL
and sends each Message as one binary frame. A technology of
[xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

A Receive Location binds its listener as its transport is opened
(`Configured::listening`) and keeps its callers' connections beside it
(`transport::serving::Serving`, `src/caller.rs`): the upgrade is a caller's
first turn and every frame after it one receive's turn, from whichever
caller sends first. A message its client sends in fragments (RFC 6455 section
5.4) is put together before it is a Stream, at most 64 MiB of it
(`net::MAX_BODY`). Refused, and the connection with it: a client's frame that
is not masked, a continuation with no first frame, a new message before the
last frame of the one begun, a control frame in fragments or over 125 bytes, a
reserved bit or opcode, and a connection closed within a message.

A Send Location keeps the upgraded connection to each target, its address
and path, in the capability's `transport::Pool`. Its address is the whole
`ws://host:port/path` URL, read as a `net::Endpoint`.

The opening handshake is written and read by `net::http` in
[xmip-core-library-net](https://github.com/xmip-io/xmip-core-library-net),
its accept key computed by codec's SHA-1 and base64. A ping between frames, those of one message included, is
answered with its pong, and a close with a close, which ends the connection
(RFC 6455 section 5.5).

## Acknowledgement

Acceptance is at-most-once here. The sender writes its frame and goes on, and
nothing is said back on the connection, so it is never told how the receive
cycle ended and a crash before the Stream is durable loses it. Each message
arrives whole. A send writes its frame's length first, the Message's being
known before its first byte, then the Message masked as it is read from the
Ledger, a piece at a time, never whole in memory (`Sending::Streamed`).

## Security

- **The wire.** In the clear both ways: `wss://` is refused on either side,
  this crate speaking no TLS (Transport Layer Security). A receive hands the
  identity gates the caller's address and its upgrade request's headers. A
  WebSocket Receive Location takes its callers by their address where its
  `accept` names the mechanism `ip` with `transport = "claimed"`: a claim,
  never proven, which names no Party.
- **What it presents.** Nothing; naming a `secret` refuses the Location as
  the node starts.
- **Not spoken yet.** `wss://`, WebSocket over TLS, as a client and as a
  server (open problem 278).

## The declaration

`src/declaration.rs` declares the one setting and the scheme `ws`, which
`Configured` reads; the crate builds with its `declaration` feature alone,
as the capability's guide says:
[The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `timeout` | both | optional | the wait for a connection, opened or accepted, and on a silent peer |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
