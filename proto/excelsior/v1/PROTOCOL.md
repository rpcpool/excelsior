# The excelsior protocol, v1

Excelsior streams Solana chain events from a validator to clients over TCP, plain or
inside TLS. A client connects, says what it wants, then reads events. It may change its
filter's rules and address lists at any time on the same connection.

This document is everything a client needs. The message definitions are in
[`session.proto`](session.proto) and [`events.proto`](events.proto), package
`excelsior.v1`; generate code for them with any protobuf library.

## The whole exchange

```
client                                                       server
  │  connect (TCP)                                              │
  │ ── "EXC1" ────────────────────────────────────────────────► │  preamble, 4 bytes
  │ ── hello frame { protocol_version, token, client_name } ──► │  first frame
  │ ── Join { subscription } ─────────────────────────────────► │  first data frame
  │ ◄── Joined { session_id, instance_id, server_version,     │  or a terminal frame, then close
  │              protocol_version, delta_max_accounts,        │
  │              delta_min_data_len }                         │
  │ ◄── Event ─────────────────────────────────────────────────  │
  │ ◄── Event ─────────────────────────────────────────────────  │  your stream
  │ ── UpdateFilter { request_id, change } ───────────────────► │  whenever you want
  │ ◄── FilterUpdated { request_id } ───────────────────────── │  or a terminal frame
  │ ◄── Event ─────────────────────────────────────────────────  │
  │ ◄── terminal frame { code, message } ───────────────────── │  then close
```

A client opens with a **hello frame**, which isn't a protobuf message: it is a kind of
frame, with the protocol version, the token and the client's name (see
[The hello frame](#the-hello-frame)). Then it sends two kinds of message: one `Join`,
then any number of `UpdateFilter`. It reads `Event` frames. Every other server message is
informational, and a client that doesn't care about it can ignore it. The session ends
with a **terminal frame**, which isn't a message either: it is a kind of frame, with an
error code (see [Errors](#errors)).

## On the wire

### TLS

A server may listen on two ports: a plain one and a TLS one, which the operator names
(the defaults are 10000 and 10443). On the TLS port, connect with **TLS 1.3**, then run
the whole protocol below, from the preamble on, inside the TLS session. Nothing else
changes.

- **Send the server's name** (SNI) in your hello, the name you connected by: a server
  serving several names presents the certificate for yours. Without a name (you
  connected by IP address), or with a name it doesn't serve, it presents its default
  certificate, which you then check as usual.
- **Check the certificate** against the name you connected by, as any TLS client does.
- **You may send the preamble, the hello frame and your `Join` right behind your
  `Finished`**, without waiting for anything: the server reads them once the handshake
  is over. Most TLS libraries do this when you write before the handshake ends.
- **Offer `TLS_AES_128_GCM_SHA256`, and X25519 or P-256:** the server takes this one
  cipher suite and these two key-exchange groups, and uses the first of the two that
  your hello lists. Every TLS 1.3 library offers them by default. A client without the
  suite, or without both groups, fails the handshake.
- **No session tickets, no resumption, no early data, no client certificate:** every
  connection runs a full handshake. TLS 1.2 is refused.
- **Close cleanly:** the server ends its stream with a `close_notify` alert after the
  terminal frame, so your TLS library reads a clean end. Send yours to shut down your
  sending side; it is a half-close, as `shutdown(SHUT_WR)` is on plain TCP. The server
  skips a `user_canceled` alert and an empty record, up to 32 of them in a row; the
  33rd ends the session with a reset, as rustls, BoringSSL and OpenSSL do. A FIN in
  the middle of a record, any other alert, a record that doesn't decrypt, or a
  post-handshake message other than a `KeyUpdate` ends the session with a reset,
  without a terminal frame.
- **Keys are updated** (TLS 1.3's `KeyUpdate`): the server updates its sending key on
  long sessions, which your TLS library follows on its own. You may update yours, with
  or without asking for the server's (`update_requested`), up to 4 times at once and
  then once every 15 seconds; more ends the session with `PROTOCOL_ERROR`. A key update
  that fails on the server's side resets the connection, with no terminal frame. **Not
  before `Joined`:** a key update while the server still reads your `Join` resets the
  connection unanswered. Send nothing after your `Join` until `Joined` (see
  [The `Join`](#the-join)).
- **A failed handshake is a reset,** never a terminal frame: whatever went wrong before
  the TLS session existed can't be told inside it. Speaking the plain protocol to the
  TLS port is reset as soon as the preamble arrives.

### The preamble

Right after connecting, before its first frame, the client sends 4 bytes:

```
0x45 0x58 0x43 0x31        ASCII "EXC1"
```

It names the framing: the frame header below and the hello frame's layout. It changes
only if they do; the protocol's version is in the hello frame. The server closes the
connection at once, without a reply, if the first 4 bytes are anything else. That way a
client speaking another protocol fails immediately instead of having its bytes read as a
frame.

The server sends no preamble. Its first bytes are a frame.

### Frames

After the preamble, everything in both directions is a sequence of frames: an 8-byte
header, then the payload.

```
 0                8                                           8 + len
┌────────────────┬──────────────────────────────────────────────┐
│ header         │ payload, exactly len bytes                   │
└────────────────┴──────────────────────────────────────────────┘
```

**The header is four fields, the integers little-endian:** their least significant byte
comes first on the wire.

```
 0                4            6          7          8
┌────────────────┬────────────┬──────────┬──────────┐
│ len            │ flags      │ kind     │ reserved │
│ u32 LE         │ u16 LE     │ u8       │ u8: 0    │
└────────────────┴────────────┴──────────┴──────────┘

len  = the payload's size in bytes on the wire, not counting the header
zle  = flags & 1
keys = (flags >> 1) & 1
lz4  = (flags >> 2) & 1
```

For example, a data frame holding a 300-byte message has the header
`2C 01 00 00  00 00  00  00`; the same frame with KEYS and LZ4 set has
`2C 01 00 00  06 00  00  00`.

- **The kind says what the payload is:**

  | Kind | Payload | Sent by |
  |---|---|---|
  | 0, data | One protobuf message: `ClientMessage` from the client, `ServerMessage` from the server. Which message is given by the `oneof` inside it. | both |
  | 1, terminal | The end of the session: an error code and a message, in a fixed binary layout (see [Errors](#errors)). The server closes the connection after it. | the server |
  | 2, hello | The client's protocol version, token and name, in a fixed binary layout (see [The hello frame](#the-hello-frame)). Exactly once, right after the preamble. | the client |
  | 3, delta release | Delta entries your session frees, in a fixed binary layout (see [The delta release frame](#the-delta-release-frame)). | the server |
  | 4, account delta | A large account's write: fixed fields, the bytes of the plain `ServerMessage` up to the account's data, then its data, whole or as a patch of the data a delta entry holds (see [The account delta frame](#the-account-delta-frame)). It expands to exactly the payload a data frame would have held. | the server |
  | 5, key table | Keys that later KEYS frames name by index, in a fixed binary layout (see [The key table frame](#the-key-table-frame)). | the server |
  | 6, account entry | A vote account's write: fixed fields, then the plain payload or a patch of the last write of that entry you were sent (see [Account entries](#account-entries)). It expands to exactly the payload a data frame would have held. | the server |

  Any other kind is a protocol error: close the connection. A client sends one hello
  frame, then only data frames; the server closes the connection on anything else,
  a delta release frame included. A future version may add kinds (for example, a
  compressed frame).
- **ZLE = 1: the payload is ZLE-compressed** (see [ZLE frames](#zle-frames)). Only a data
  frame, an account delta frame or an account entry frame from the server sets it, today
  on accounts (by default every one; a server may compress only accounts past a size it
  is configured with, and vote accounts), on an account delta frame that carries the
  whole data (never on a patch), and on an account entry frame with the whole payload, and only when the compressed payload
  is shorter than plain. Any of these frames may come plain, ZLE clear: read the bit on
  every frame. Decompress the payload, and you have exactly the payload a frame
  of the same kind without ZLE would have held. A client never sets it.
- **KEYS = 1: the payload's repeated 32-byte fields go as references** (see
  [KEYS frames](#keys-frames)). Only a data frame from the server sets it, today on
  transactions and deshred transactions, and never with ZLE. Expand the payload, and you
  have exactly the payload of the same data frame without KEYS. A client never sets it.
- **LZ4 = 1: the message's last bytes are LZ4-compressed** (see [LZ4 frames](#lz4-frames)).
  Only a data frame from the server sets it, on a transaction that carries its log
  messages, and only when that makes the frame shorter. It may come with KEYS, never with
  ZLE. Expand the payload, and you have exactly the payload of the same data frame without
  LZ4. The server alone decides: you can't ask for it or refuse it, and a client never
  sets it.
- **Bits 3 to 15 of `flags`, and the reserved byte, must be 0.** A frame with one of them
  set, with ZLE on any frame but a server data, account delta or account entry frame,
  with KEYS or LZ4 on any frame but a server data frame, or with ZLE and either KEYS or
  LZ4, is a protocol error: close the connection.
- **Handle the end of the session in your framing code,** not where you handle messages:
  a terminal frame needs no protobuf decoding, so your read loop can return it as an
  error (`Result<ServerMessage, Closed>`), and the code handling messages never sees it.
- TCP is a byte stream. A frame may arrive split across many reads, and one read may hold
  several frames. Read exactly 8 bytes, then exactly `len` bytes.
- A data frame's `len` may be 0: an empty message, with every field at its default.

**Size limits.** A larger frame closes the connection. `len` could hold more: these
limits are the protocol's, not the header's.

| Frame | Largest `len` |
|---|---|
| Any server data frame | 16 MiB; a ZLE one also decompresses, and a KEYS or LZ4 one expands, to at most 16 MiB |
| The account delta frame | 16 MiB, as a data frame; it expands to at most 16 MiB too: `prefix_len` plus `data_len`, with `data_len` at most 10 MiB |
| The terminal frame | 252 bytes: a 2-byte code and at most 250 bytes of message |
| The hello frame | 195 bytes: the 2-byte version, the 1-byte token length, at most 128 bytes of token and 64 bytes of client name |
| The delta release frame | 8,194 bytes: a 2-byte count and at most 4,096 entries of 2 bytes |
| The key table frame | 139,270 bytes: a 4-byte version, a 2-byte count, at most 4,096 entries of 34 bytes |
| The account entry frame | 16 MiB, as a data frame; it expands to `payload_len`, at most 16 KiB |
| Any client data frame (`Join`, `UpdateFilter`) | 256 KiB by default (operator-configurable); enough to carry a full list at the default address limit |

The largest server frames carry account data, which Solana caps at 10 MiB.

### ZLE frames

Account data is often mostly zeros: about half of a vote account, and much of a large
order book or tick array. The server leaves long runs of zeros out of such frames and
sets ZLE, when that makes the frame shorter: the payload is then ZLE-compressed
(zero-length encoding), the message's
length followed by the message in the [zle](https://crates.io/crates/zle) format (the
format of <https://github.com/riptl/zle>):

```
┌──────────────────┬──────────────────┬──────────────────┬─────┐
│ decompressed_len │ block 1          │ block 2          │ ... │
│ u32 LE           │                  │                  │     │
└──────────────────┴──────────────────┴──────────────────┴─────┘
└────────────────────────── len bytes ──────────────────────────┘

block:
┌────────┬───────────────┬───────────┬────────────┐
│ header │ [literal_ext] │ literal   │ [zero_ext] │
│ 1 byte │ LEB128        │ L bytes   │ LEB128     │
└────────┴───────────────┴───────────┴────────────┘

header      = min(L, 15) << 4 | min(Z, 15)
literal_ext = L - 15, present only if L >= 15
zero_ext    = Z - 15, present only if Z >= 15
```

- `L` is the literal's length and `Z` the number of zeros after it. An extension is
  LEB128: seven bits per byte, least significant first, the high bit set on every byte
  but the last. For example, the 5 bytes `01 00 00 00 02` are the blocks `13 01 10 02`:
  a 1-byte literal and 3 zeros, then a 1-byte literal and none.
- To decompress, allocate `decompressed_len` bytes; then for each block, copy the literal,
  then write `Z` zeros. Decode the result as the `ServerMessage` it is. In Rust,
  `zle::decompress(blocks, &mut out)` does this and checks every length.
- **The frame is malformed, and the connection must be closed,** if `decompressed_len`
  is over 16 MiB, if an extension or a literal runs past the payload, if an extension
  doesn't fit 64 bits, if a block would write past `decompressed_len`, or if the blocks
  end short of it.
- Don't rely on where the zeros were cut: today the server leaves out runs of at least
  two whole 8-byte words of zeros, aligned to the message's start
  (`zle::compress_aligned` with a minimum of 2), but that may change, and any blocks of
  the format must decompress.

For example, a message of 8 bytes of `07`, 24 zeros, then `09 09 09` (35 bytes) is
compressed as:

```
23 00 00 00                   decompressed_len 35
8F  07 × 8  09                an 8-byte literal, then 15 + 9 = 24 zeros
30  09 09 09                  a 3-byte literal, no zeros
```

### KEYS frames

A transaction lists the same 32-byte keys several times: each token balance's mint,
owner and program are almost always among its account keys. The server sends such a
repeat as a short reference to the same bytes written earlier in the same message, and
a key its traffic uses often as a reference to your session's key table (see
[The key table frame](#the-key-table-frame)), and sets KEYS. The payload is then the
message's length followed by blocks:

```
┌───────────┬──────────────────┬──────────────────┬─────┐
│ plain_len │ block 1          │ block 2          │ ... │
│ u32 LE    │                  │                  │     │
└───────────┴──────────────────┴──────────────────┴─────┘
└──────────────────────── len bytes ────────────────────┘

block:
┌─────────────┬─────────────────────┬───────────┐
│ literal_len │ literal             │ reference │
│ varint      │ literal_len bytes   │ varint    │
└─────────────┴─────────────────────┴───────────┘
```

- Each varint is LEB128 (protobuf's), at most 5 bytes and below 2³², and **need not be
  minimal**: a transaction sent without its logs may carry a `literal_len` longer than
  needed (`0x85 0x00` is 5). The last block ends at `plain_len` and has no reference.
- **A reference's low two bits say what it is:** 0, with the value 0, is no reference
  (the server splits a literal over 16,383 bytes this way); 1 is the 32 bytes at offset
  `reference >> 2` of the message, all written before this block's end; 2 is the key of
  entry `reference >> 2` of your session's key table. Any other value is malformed.
- To expand, allocate `plain_len` bytes; then for each block, copy the literal, then,
  until the message is full, the 32 bytes the reference names. Decode the result as the
  `ServerMessage` it is.
- **The frame is malformed, and the connection must be closed,** if `plain_len` is over
  16 MiB, if a varint is longer than 5 bytes or past 2³² − 1, if a varint or a literal
  runs past the payload, if a reference names bytes not all written yet, if a literal
  or a reference writes past `plain_len`, if bytes remain after `plain_len` is filled,
  if a reference names a table entry before any key table frame, past 4,095 or never
  set, or if a reference is of any kind but 0, 1 and 2.
- Don't rely on which fields the server sends as references: today, a 32-byte field
  that repeats one earlier in the message, up to 192 distinct ones per message, or one
  the table holds; that may change, and any blocks of the format must expand.

For example, a message of the 32 bytes `K`, then `0A 0B`, then `K` again (66 bytes) is
sent as:

```
42 00 00 00                   plain_len 66
22  K (32 bytes)  0A 0B       a 34-byte literal
01                            then the 32 bytes at offset 0: (0 << 2) | 1
```

### LZ4 frames

A transaction's log messages are text that repeats itself: program names, `invoke [1]`,
`success`, compute units consumed. They are the message's last bytes (see
[Events](#events)), so the server may send them LZ4-compressed and set LZ4. The payload is
then the message cut in two, its head, then its tail compressed:

```
┌──────────┬────────────────┬──────────┬───────────────────────┐
│ head_len │ head           │ tail_len │ tail_block            │
│ u32 LE   │ head_len bytes │ u32 LE   │ to the payload's end  │
└──────────┴────────────────┴──────────┴───────────────────────┘
└──────────────────────────── len bytes ────────────────────────┘
```

- **`head` is the message's first bytes:** plain, or, with KEYS set too, a
  [KEYS payload](#keys-frames) whose `plain_len` counts the head alone. Expand it first.
- **`tail_block` is one block of the
  [LZ4 block format](https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md)** (no
  LZ4 frame, no checksum, no dictionary) that decompresses to exactly `tail_len` bytes:
  the message's last bytes. `tail_len` then `tail_block` is
  [lz4_flex](https://crates.io/crates/lz4_flex)'s size-prepended form, but check
  `tail_len` before you allocate for it.
- **The plain message is the head followed by the tail.** The protobuf lengths in the head
  already count the tail: decode the joined bytes as the `ServerMessage` they are.
- **The frame is malformed, and the connection must be closed,** if it is shorter than 8
  bytes, if `head_len` runs past the payload or leaves fewer than 4 bytes after the head,
  if the head is a malformed KEYS payload, if the expanded head and `tail_len` together are
  over 16 MiB, or if the block is malformed or decompresses to anything but exactly
  `tail_len` bytes.
- Don't rely on where the server cuts the message, or on which messages it compresses:
  any cut whose head and tail join into the message must expand.

For example, a message of the 3 bytes `0A 0B 0C`, then 20 bytes of `61` (23 bytes), cut
after its third byte, is sent as:

```
03 00 00 00                   head_len 3
0A 0B 0C                      the head
14 00 00 00                   tail_len 20
19 61 01 00                   a 1-byte literal, then 9 + 4 = 13 bytes copied from 1 back
60 61 61 61 61 61 61          a 6-byte literal, and no copy: the block's end
```

### The key table frame

The server keeps a table of up to 4,096 keys that its transactions use most, and changes
a few of its entries every few slots. Your session holds its own copy, set by key table
frames (kind 5), and a KEYS frame names an entry of it with a reference whose low bits
are 2. You receive the whole table before the first frame that may name an entry, and
each change before the first frame encoded with it. The payload:

```
┌─────────┬─────────────┬─────────┬─────────┬─────┐
│ version │ entry_count │ entry 1 │ entry 2 │ ... │
│ u32 LE  │ u16 LE      │         │         │     │
└─────────┴─────────────┴─────────┴─────────┴─────┘

entry:
┌──────────────┬───────────┐
│ index u16 LE │ key (32)  │
└──────────────┴───────────┘
```

- **Set each entry's key, and keep the others.** Before the first key table frame your
  session holds no table.
- **`version` numbers the table's changes.** The first frame your session receives may
  carry any version; each later one carries the last one plus 1 (wrapping past 2³² − 1).
- **The frame is malformed, and the connection must be closed,** if it is shorter than 6
  bytes, if its length isn't `6 + 34 × entry_count`, if `entry_count` is over 4,096, if an
  index is over 4,095 or appears twice, or if its version isn't the last one plus 1.
- It never has a flag set, and comes only after `Joined`.
- A malformed frame may leave your table half changed: that doesn't matter, since the
  connection closes.

### Data patches

A data patch carries an account's data as the bytes that changed from an earlier version
of it, the **base**, which the client already holds. It is the tail of an
[account delta frame](#the-account-delta-frame) with bit 0 of its flags set, whose base is
the data its delta entry holds, and the body of an [account entry
frame](#the-account-entry-frame) with bit 0 set, whose base is the payload its entry
holds. It is a sequence of groups, each a run of the base kept, then a literal:

```
patch = group*

group:
┌──────────────┬──────────────┬─────────────────────┐
│ keep_len     │ literal_len  │ literal             │
│ varint       │ varint       │ literal_len bytes   │
└──────────────┴──────────────┴─────────────────────┘
```

- **To rebuild `data_len` bytes** (the length the frame gives), start at offset 0. For
  each group, copy `keep_len` bytes of the base from the same offset, then the literal,
  which takes the place of the base's bytes at those offsets. After the last group, copy
  the base's bytes from where you are up to `data_len`. An empty patch is the base cut
  to `data_len`.
- **A longer version** carries its new tail as a literal; **a shorter one** simply ends
  sooner.
- Each varint is protobuf's (LEB128: seven bits per byte, least significant first, the
  high bit set on every byte but the last), at most 5 bytes, and **not necessarily
  minimal**: the server pads `literal_len` to 4 bytes (`0x83 0x80 0x80 0x00` is 3).
- **The patch is malformed** if a varint is longer than 5 bytes or past 2³² − 1, if a
  varint or a literal runs past the patch, if a group writes past `data_len`, or if a
  run kept, or the rest after the last group, reads past the base's end.
- Don't rely on where the runs are cut: today the server compares 16-byte chunks aligned
  to the data's start, so a literal is whole chunks but for the data's last bytes, and
  may hold unchanged bytes; that may change.

For example, against a base of 48 bytes, a version of 52 bytes whose byte 17 changed to
`AA` and that grew by 4 bytes of `BB` is the patch:

```
10  90 80 80 00  <16 bytes: the base's 16..32, byte 17 now AA>    keep 16, then a 16-byte literal
10  84 80 80 00  BB BB BB BB                                      keep 16 (32..48), then the tail
```

### A reference read loop

```rust
use std::io::Read;

const MAX_SERVER_FRAME: usize = 16 << 20;

fn read_loop(socket: &mut impl Read) -> Result<(), Error> {
    let mut buf = Vec::new();
    let mut deltas = Deltas::default(); // the session's delta entries: 4,096 at most
    let mut table = KeyTable::default(); // the session's key table: 4,096 keys
    let mut entries = Entries::default(); // the session's account entries: 4,096 at most
    loop {
        let mut header = [0u8; 8];
        socket.read_exact(&mut header)?;
        let len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]) as usize;
        let flags = u16::from_le_bytes([header[4], header[5]]);
        let (kind, reserved) = (header[6], header[7]);
        // Bits 3 to 15 of the flags, and the reserved byte.
        if flags & !0x0007 != 0 || reserved != 0 {
            return Err(Error::ReservedBits);
        }
        let zle = flags & 0x0001 != 0;
        let keys = flags & 0x0002 != 0;
        let lz4 = flags & 0x0004 != 0;
        if len > MAX_SERVER_FRAME {
            return Err(Error::FrameTooLarge(len));
        }
        buf.resize(len, 0);
        socket.read_exact(&mut buf)?;
        match (kind, zle, keys, lz4) {
            (0, false, false, false) => {}                       // data: one ServerMessage
            (0, true, false, false) => buf = decompress(&buf)?,  // data, ZLE-compressed
            (0, false, true, false) => buf = expand_keys(&buf, &table)?, // data, with references
            (0, false, keys, true) => buf = expand_lz4(&buf, keys.then_some(&table))?, // data, LZ4 tail
            (1, false, false, false) => return Err(Error::Closed(Terminal::parse(&buf)?)), // the end
            (3, false, false, false) => {                        // delta release
                deltas.release(&buf)?;
                continue;
            }
            (4, false, false, false) => buf = deltas.expand(&buf)?, // account delta
            (4, true, false, false) => buf = deltas.expand(&decompress(&buf)?)?, // account delta, ZLE
            (5, false, false, false) => {                        // key table
                table.apply(&buf)?;
                continue;
            }
            (6, false, false, false) => buf = entries.expand(&buf)?, // account entry
            (6, true, false, false) => buf = entries.expand(&decompress(&buf)?)?, // entry, ZLE
            (kind, ..) => return Err(Error::BadFrame(kind)),
        }
        // Every kind 0, 4 or 6 frame is now the plain payload: one ServerMessage.
        let message = ServerMessage::decode(buf.as_slice())?;
        match message.kind {
            Some(server_message::Kind::Event(event)) => handle_event(event),
            _ => {} // informational: Joined, FilterUpdated, …
        }
    }
}

/// Decompresses a ZLE payload into the plain message, with the `zle` crate.
fn decompress(payload: &[u8]) -> Result<Vec<u8>, Error> {
    let (len, blocks) = payload.split_first_chunk::<4>().ok_or(Error::BadZle)?;
    let decompressed_len = u32::from_le_bytes(*len) as usize;
    if decompressed_len > MAX_SERVER_FRAME {
        return Err(Error::BadZle);
    }
    let mut out = vec![0; decompressed_len];
    // An error for blocks cut short or writing past `out`; fewer bytes for blocks that
    // end short of `decompressed_len`, since they don't store it.
    match zle::decompress(blocks, &mut out) {
        Ok(written) if written == decompressed_len => Ok(out),
        _ => Err(Error::BadZle),
    }
}

/// Expands a KEYS payload into the plain message, its table references from `table`.
fn expand_keys(payload: &[u8], table: &KeyTable) -> Result<Vec<u8>, Error> {
    let (len, mut blocks) = payload.split_first_chunk::<4>().ok_or(Error::BadKeys)?;
    let plain_len = u32::from_le_bytes(*len) as usize;
    if plain_len > MAX_SERVER_FRAME {
        return Err(Error::BadKeys);
    }
    let mut out = Vec::with_capacity(plain_len);
    while out.len() < plain_len {
        let literal_len = varint(&mut blocks)? as usize;
        if literal_len > plain_len - out.len() || literal_len > blocks.len() {
            return Err(Error::BadKeys);
        }
        out.extend_from_slice(&blocks[..literal_len]);
        blocks = &blocks[literal_len..];
        if out.len() == plain_len {
            break; // the last block: no reference
        }
        match varint(&mut blocks)? {
            0 => {}
            reference if reference & 3 == 1 => {
                let offset = (reference >> 2) as usize;
                if offset + 32 > out.len() || out.len() + 32 > plain_len {
                    return Err(Error::BadKeys);
                }
                out.extend_from_within(offset..offset + 32);
            }
            reference if reference & 3 == 2 => {
                let key = table.key(reference >> 2).ok_or(Error::BadKeys)?;
                if out.len() + 32 > plain_len {
                    return Err(Error::BadKeys);
                }
                out.extend_from_slice(key);
            }
            _ => return Err(Error::BadKeys),
        }
    }
    if blocks.is_empty() { Ok(out) } else { Err(Error::BadKeys) }
}

/// Expands an LZ4 payload into the plain message: the head, with references from `table`
/// when KEYS is set too, then the tail decompressed with the `lz4_flex` crate.
fn expand_lz4(payload: &[u8], table: Option<&KeyTable>) -> Result<Vec<u8>, Error> {
    let (head_len, rest) = payload.split_first_chunk::<4>().ok_or(Error::BadLz4)?;
    let head_len = u32::from_le_bytes(*head_len) as usize;
    let (head, rest) = rest.split_at_checked(head_len).ok_or(Error::BadLz4)?;
    let (tail_len, block) = rest.split_first_chunk::<4>().ok_or(Error::BadLz4)?;
    let tail_len = u32::from_le_bytes(*tail_len) as usize;
    let mut out = match table {
        Some(table) => expand_keys(head, table)?,
        None => head.to_vec(),
    };
    // The expanded head is at most 16 MiB: `expand_keys` checked its `plain_len`.
    let tail_start = out.len();
    if tail_len > MAX_SERVER_FRAME - tail_start {
        return Err(Error::BadLz4);
    }
    out.resize(tail_start + tail_len, 0);
    // An error for a malformed block or one writing past `out`; fewer bytes for a block
    // that ends short of `tail_len`.
    match lz4_flex::block::decompress_into(block, &mut out[tail_start..]) {
        Ok(written) if written == tail_len => Ok(out),
        _ => Err(Error::BadLz4),
    }
}

/// Reads a LEB128 varint of at most 5 bytes, below 2³².
fn varint(input: &mut &[u8]) -> Result<u32, Error> {
    let mut value = 0u64;
    for (index, &byte) in input.iter().enumerate().take(5) {
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            *input = &input[index + 1..];
            return u32::try_from(value).map_err(|_| Error::BadKeys);
        }
    }
    Err(Error::BadKeys)
}

/// A session's key table: each entry's key once set, and the last version.
#[derive(Default)]
struct KeyTable {
    keys: Vec<Option<[u8; 32]>>,
    version: Option<u32>,
}

impl KeyTable {
    /// Applies a key table frame's payload.
    fn apply(&mut self, payload: &[u8]) -> Result<(), Error> {
        let (head, entries) = payload.split_first_chunk::<6>().ok_or(Error::BadKeyTable)?;
        let version = u32::from_le_bytes(head[..4].try_into().unwrap());
        let count = u16::from_le_bytes([head[4], head[5]]) as usize;
        if count > 4096 || entries.len() != count * 34 {
            return Err(Error::BadKeyTable);
        }
        if self.version.is_some_and(|last| version != last.wrapping_add(1)) {
            return Err(Error::BadKeyTable);
        }
        let mut seen = [false; 4096];
        self.keys.resize(4096, None);
        for entry in entries.chunks_exact(34) {
            let index = u16::from_le_bytes([entry[0], entry[1]]) as usize;
            if index >= 4096 || std::mem::replace(&mut seen[index], true) {
                return Err(Error::BadKeyTable);
            }
            self.keys[index] = Some(entry[2..].try_into().unwrap());
        }
        self.version = Some(version);
        Ok(())
    }

    /// The key of entry `index`, if set.
    fn key(&self, index: u32) -> Option<&[u8; 32]> {
        self.keys.get(index as usize)?.as_ref()
    }
}

/// The terminal frame's payload: a little-endian code, then the message.
struct Terminal {
    code: u16,
    message: String,
}

impl Terminal {
    fn parse(payload: &[u8]) -> Result<Self, Error> {
        let (code, message) = payload.split_first_chunk::<2>().ok_or(Error::BadTerminal)?;
        Ok(Terminal {
            code: u16::from_le_bytes(*code),
            message: String::from_utf8_lossy(message).into_owned(),
        })
    }
}
```

`Deltas` and `Entries` are yours to write: [the account delta
frame](#the-account-delta-frame) says what `Deltas::expand` does, [the delta release
frame](#the-delta-release-frame) what `Deltas::release` does, and [the account entry
frame](#the-account-entry-frame) what `Entries::expand` does.

And writing a frame:

```rust
fn write_frame(socket: &mut impl Write, message: &ClientMessage) -> io::Result<()> {
    let body = message.encode_to_vec(); // well under 2^32 bytes
    let mut header = [0u8; 8]; // no flag, kind 0 (a data frame), the reserved byte 0
    header[..4].copy_from_slice(&(body.len() as u32).to_le_bytes());
    socket.write_all(&header)?;
    socket.write_all(&body)
}
```

## Joining

Right after the preamble, send a hello frame, then a `Join`. All three must arrive within
**5 seconds** of connecting (operator-configurable); otherwise the server refuses the
connection with `JOIN_TIMEOUT`. Send them together: the server doesn't answer the hello,
so waiting for a reply only costs you the timeout.

**Two limits decide when you are accepted.** The server holds a limited number of
connections that haven't joined yet, each in a place of its own, and a limit on its
connections in all, joined or not. It looks at the places first:

- **A free place, or one it takes from a connection that has sent nothing (below):** it
  accepts you, then applies its accept limits (connections in all, and per address);
  past one, it resets you (see [A reset with no frame](#a-reset-with-no-frame)).
- **Every place held by a connection that has sent part of its opening:** it accepts
  nobody. Your connection waits in the kernel's queue, neither read nor reset, until a
  place frees, even past the limit on connections in all; your join timeout starts only
  when it is accepted.

**`JOIN_TIMEOUT` can come early.** When a new connection arrives and every place is
taken, the oldest connection that has sent nothing at all is refused with
`JOIN_TIMEOUT` at once, its detail saying a newer connection needed its place. That
happens under a flood of connections that never join. A connection that has sent any of
its opening keeps its place until its own deadline. Reconnect, with backoff, as for any
`JOIN_TIMEOUT`.

**Set `TCP_NODELAY`,** on TLS especially: without it, your `Join` waits behind your
unacknowledged `Finished` for the server's delayed acknowledgement, about 40 ms, since
the server sends nothing after its handshake.

### The hello frame

A frame of kind 2 (see [Frames](#frames)), not a protobuf message. Its payload is fixed
binary, the same whatever the message encoding:

```
 0                    2               3                    3 + token_len            len
┌────────────────────┬───────────────┬────────────────────┬──────────────────────────┐
│ protocol_version   │ token_len     │ token: UTF-8,      │ client_name: UTF-8, the  │
│ (u16 LE)           │ (u8)          │ token_len bytes    │ rest of the payload      │
└────────────────────┴───────────────┴────────────────────┴──────────────────────────┘
```

| Field | Meaning |
|---|---|
| `protocol_version` | `1`. |
| `token` | The auth token you were issued, at most 128 bytes; send it on every connection. A server that authenticates checks it for the server name you connected to, refusing a missing or unknown token with `UNAUTHENTICATED`. A server that doesn't authenticate accepts any token, even an empty one. |
| `client_name` | Free text naming your software, at most 64 bytes, for the server's logs. |

For example, version 1 with the token `abc` and the name `bot` is the frame
`09 00 00 00  00 00  02  00  01 00 03 61 62 63 62 6F 74`: the header (9 bytes of payload,
no flag, kind 2), then the payload.

The server checks the hello before it reads any of your `Join`, and refuses it with a
terminal frame: a wrong version with `UNSUPPORTED_VERSION`, at once; a token it doesn't
accept with `UNAUTHENTICATED`; and one it can't check now (its authentication service
failed or didn't answer in time) with `AUTH_UNAVAILABLE`. Checking a token can take the
server a moment, always within the join timeout. A `Join` you sent right behind the
hello waits for that check: it is read only once the token is accepted.

### The `Join`

The first data frame, right after the hello frame:

| Field | Meaning |
|---|---|
| `subscription` | Your rules, the unfiltered kinds you want and your address lists (see [Filters](#filters)). The kinds you receive follow from it, at least one, and **can't change** on this connection; open another connection for other kinds. The rules and lists can change later. |

**Send each message field once.** Protobuf lets an encoder split a message field into
several occurrences, which a reader merges; the server doesn't merge them, and refuses
the message with `INVALID_FILTER` instead. This covers `ClientMessage.join` and
`.update_filter`, `Join.subscription`, `UpdateFilter.change`, and every message field of
a rule: a condition's `Addresses`, a rule's data shape, a `RuleChange`'s rule.
Every common protobuf library writes each once, so this only concerns hand-built
messages. (Two *different* members of a `oneof` aren't a
repetition: the last one wins, as protobuf says.)

The server answers with exactly one of:

- **`Joined { session_id, instance_id, server_version, protocol_version,
  delta_max_accounts, delta_min_data_len }`.** You're
  in. Every frame after it is part of your stream, which starts once the server has
  added you to its index, shortly after `Joined` (a few steps inside the server:
  microseconds, up to a few milliseconds). An event the validator produced in between
  isn't sent, as no event from before you joined is: don't count on an event produced
  right after your `Joined` reaching you.
  - `session_id` is this session's id: a UUIDv7 (RFC 9562), 16 raw bytes. Print it in
    its usual form, `0190e7a4-5b2c-7d3e-9f01-23456789abcd`, and **quote it when asking for
    support**: the server's logs name the session by it. It is unique across servers and
    restarts, and its first 48 bits are when the server accepted the connection, in Unix
    milliseconds.
  - `server_version` names the server's software, as an HTTP `User-Agent` names a
    product: `excelsior-geyser-plugin/0.1.0 (agave/4.4.0)`. For your logs; don't parse
    it.
  - `protocol_version` is the wire protocol version the server speaks on this
    connection: the one your hello asked for, `1`. **Check it, and close the connection
    if it isn't yours.** A server older than the field sends none, which reads as `0`.
    The Rust client does this, and fails the join with
    `ProtocolError::VersionMismatch`.
  - `delta_max_accounts` is how many large accounts the server keeps for
    [account deltas](#account-deltas), at most 4,096; `0` means deltas are off.
    `delta_min_data_len` is the size an account's data must pass, in bytes, before its
    writes can come as account delta frames. Vote accounts never do: they come as
    [account entries](#account-entries). Both are for your logs and for sizing the memory
    your delta entries take; you need neither to read the stream.
- **A terminal frame** with one of codes 1–7, 13 or 14–17, 10 for a malformed hello (or,
  on the TLS port, bytes behind your `Join`), or 11 (`SHUTDOWN`) when the server is
  shutting down or restarting its stream, saying why the join was refused, then the end
  of the connection (see [Errors](#errors)).

**Send nothing after your `Join` until you have read `Joined`.** On the TLS port, bytes
behind your `Join` in its TLS record are refused with `PROTOCOL_ERROR` (10), without
`Joined`. Bytes the server doesn't read before `Joined` (on plain TCP, or in a later TLS
record) are read after it, as frames of your session: don't count on it. A server
shutting down, or restarting its stream, as it accepts you answers `SHUTDOWN` (11)
without `Joined`, its message quoting your connection's UUID as any refusal does. Read
any terminal frame as the end, whether `Joined` came or not.

## Events

Every `Event` carries one payload.

**Order.** The server puts every event it receives from the validator in one total
order, and you receive the events your filter matches in that order. It respects
causality inside the validator: for example, a transaction's account writes come before
the transaction, and every account write of a block comes before its block meta.
A transaction's closed token accounts come before the transaction too.

**The kinds:**

| Kind (`Subscription` field) | Payload | Filtered by |
|---|---|---|
| `account` | `Account`: an account written while a block was processed; a large account's write may arrive in an account delta frame (see [Account deltas](#account-deltas)). `ClosedTokenAccount`: a token account a transaction closed (see [Closed accounts](#closed-accounts)) | account rules; `send_all_closed_account` |
| `transaction` | `Transaction`: an executed transaction and its result | transaction rules |
| `deshred_transaction` | `DeshredTransaction`, before execution | deshred transaction rules |
| `entry` | `Entry` | not filtered |
| `block_meta` | `BlockMeta`, when a block is frozen | not filtered |
| `block_footer` | `BlockFooter` (Alpenglow) | not filtered |
| `program` | `program` (an `Account`) or `ProgramBuffer`: a write to an account the upgradeable BPF loader owns | program rules |

Every session also receives the bank events and slot statuses, whatever its filter: see
[Bank events and slot statuses](#bank-events-and-slot-statuses).

**Encodings:**

- Public keys, hashes and block ids are raw 32-byte `bytes`; signatures are 64 bytes; BLS
  signatures are 96 bytes (compressed).
- Block hashes in `BlockMeta`, and the addresses in rewards and token balances, are raw
  32-byte `bytes` too; a token balance's `amount` is a `uint64` in the mint's smallest
  unit, with its `decimals`.
- `Transaction` and `DeshredTransaction` carry the transaction structured: its
  `signatures` and its `Message` (version, header, static account keys, recent blockhash,
  instructions, address table lookups), not Solana's wire format. A V1 message also
  carries its `config`, its lifetime specifier is in `recent_blockhash`, and it has no
  address table lookups. Addresses loaded from lookup tables are beside the message, in
  `loaded_addresses`; an instruction's account indexes count the static keys, then the
  loaded writable addresses, then the loaded read-only ones.
- `DeshredTransaction.shred_index_start` and `shred_index_end_exclusive` bound the
  completed data set the transaction was assembled from, end excluded, as the validator
  reports them.
- `TransactionStatusMeta.log_messages` is absent unless your `Subscription` set
  `fetch_log` (see [Filters](#filters)), and when the validator recorded no logs. The logs
  are the message's last bytes, so the server sends a transaction without them as a
  copy of the one with them, cut short: the lengths of `ServerMessage.event`,
  `Event.transaction` and `Transaction.meta` may then be **varints longer than needed**
  (`0x85 0x00` for 5). Every protobuf library reads them; a reader of your own must too.
  The server may send the logs LZ4-compressed (see [LZ4 frames](#lz4-frames)); your
  frame reader expands them before you decode the message.
- `TransactionStatusMeta.err` says why the transaction failed, and is absent when it
  succeeded. Its `kind` names the validator's error, and only the fields that kind
  carries are set: the instruction's index, why the instruction failed
  (`instruction_error`) and, for a program's own error, its `custom_code`; or the
  account's index. A kind your client predates reads as its number; a kind the server
  predates comes as `UNSPECIFIED`.

### Bank events and slot statuses

Every session receives these events, whatever its kinds and rules. No `Subscription`
field asks for them, and no filter removes them.

| Payload | Means |
|---|---|
| `BankStarted` | the bank's first event follows |
| `SlotStatus` `PROCESSED` | the bank is frozen, and every event of it was sent |
| `SlotStatus` `FINALIZED` | the bank is final |
| `BankDiscarded` | the bank will never be finalized, and nothing more of it follows |

- **Key everything on `bank_id`.** One slot can have several banks: forks, and a block
  the validator replays again. Each event of a bank carries its `slot` and `bank_id`.
- **You receive whole banks only.** Your stream starts at a bank boundary: you receive
  nothing of a bank already under way when you joined, and your first event with a
  `bank_id` is the next bank's `BankStarted`.
- **For every bank you receive:**
  - `BankStarted` comes before every other event of the bank.
  - `PROCESSED` comes after every event of the bank: every account write, transaction
    and entry your filter matches, its `BlockMeta` and its `BlockFooter`.
  - `FINALIZED` comes after the bank's `PROCESSED`, once. There is no order across
    banks: a bank's `FINALIZED` can come before that of an older bank.
  - `BankDiscarded` is final. It can come at any point after `BankStarted`, before
    `PROCESSED` too, and nothing of the bank follows it: no data, no `PROCESSED`, no
    `FINALIZED`.
- **Every bank ends in exactly one of three ways:**
  1. `PROCESSED`, then `FINALIZED`;
  2. `PROCESSED`, then `BankDiscarded`: the bank is complete, on a fork that lost;
  3. `BankDiscarded` alone: the bank never completed, or not before its fork lost.

  A session the server ends (see [Errors](#errors)) ends its banks with it: a new
  session starts at the next bank.
- **`PROCESSED` is stronger than a validator's processed status.** A validator reports a
  bank processed once it is frozen, which can be before the bank's last entries and
  transactions are sent. Here it comes after them, so it arrives a little later.
- **`PROCESSED` and `FINALIZED` always carry the bank's `parent` slot.**
- **A skipped slot has no event.** Every slot between a `FINALIZED`'s `parent` and its
  `slot` has no block on the finalized chain.
- **Events with no `bank_id` are not cut at a bank boundary.** You receive every
  `DeshredTransaction` your filter matches, from your join on.
- **One exception: an event too large to send.** An event whose frame is larger than
  the largest frame the server is configured for is dropped, and the server counts it.
  Its bank still starts and still ends. By default the server sends frames up to
  12 MiB, more than the largest account (10 MiB).

### Programs

Every account the upgradeable BPF loader (`BPFLoaderUpgradeab1e11111111111111111111111`)
owns is sent as a `PROGRAM` event, never as an `ACCOUNT` event. A program lives in two
accounts: the **program** account, at the program id, and its **program data** account,
which holds the code. A deploy first uploads the code into a third, a **buffer**, about
1 KB per transaction, then copies it into the program data in one transaction.

| What was written | Payload | When |
|---|---|---|
| The program account (36 bytes: the program data's address) | `program`, whole | the first deploy only |
| The program data (a 45-byte header, then the code) | `program`, whole | every deploy and upgrade, with the new code, once; `ExtendProgram`, with the **old** code zero-extended and the header's slot set to the current slot; `SetAuthority`; a close, which leaves 4 bytes and 0 lamports |
| A buffer | `ProgramBuffer`: the account's fields, `authority`, `data_len`, **no code** | its creation, each upload, a change of its authority, and its end: emptied by the deploy (37 bytes, 0 lamports) or closed (4 bytes, 0 lamports) |

- **The finished code arrives once, whole,** as the program data's `program` event, in
  the transaction that deploys or upgrades it. Group a deploy's events by `bank_id` and
  `txn_signature`.
- **A buffer's code is never sent** in a `PROGRAM` event: re-sending the whole buffer after
  each 1 KB upload would cost about 108 GB for a 10 MiB program. Each upload's bytes are
  in its transaction (the loader's `Write` instruction, an inner one for an upload made
  through another program); read the finished buffer over RPC if you need it whole.
- **Loaders v1 and v2** (`BPFLoader1111…`, `BPFLoader2111…`) can't redeploy their
  programs, so their accounts are never written: they stay `ACCOUNT` events in principle,
  and you'll never see one.
- **There is no backfill:** you never see the code of a program that hasn't changed
  since you joined. Load it over RPC.

**Ordering inside a block.** There are no commitment levels; you get events as the
validator produces them, and follow commitment through `SlotStatus`. Within one block
(one `bank_id`), use `write_version` to order writes to one account and
`Transaction.index` to order transactions; arrival order isn't guaranteed to match
either. A slot can see several banks (forks, Alpenglow restarts), so key block state on
`bank_id`, not `slot`.

### Closed accounts

A transaction closes an account when it leaves the account with 0 lamports. The validator then deletes the account. You can see a close in two ways.

- **Every close is an `Account` write with 0 lamports.** It usually has no data and the System program as its owner. Your account rules see it as written: a rule on its address matches it, but a rule on its old owner or its data doesn't, because they are gone.
- **A token account's close is also a `ClosedTokenAccount`.** It carries the token program that owned the account (`program_id`), its `mint`, its `token_owner`, and its `amount` and `decimals` before the close. It also carries the closing transaction's `txn_signature` and `transaction_index`.
- **The server builds a `ClosedTokenAccount` from the closing transaction's token balances.** So it comes before that transaction in the stream, in no set order with the account's `Account` write. Only a transaction that succeeded closes an account. You get no `ClosedTokenAccount` for a token account created and closed in one transaction, or for one whose mint was closed earlier: the validator lists neither in the token balances. You still get the `Account` write.
- **Your account rules match a `ClosedTokenAccount` as the account was before the close.** `address_is_*` and `owner_is_*` test its address and its token program. A `token_account` rule tests its program, address, mint and token owner. A close carries no delegate and no close authority, so no condition on them holds, `none_of` included: a rule with such a condition never matches a close. A `token_mint` rule or a discriminated rule never matches a close.
- **A rule that matches both gives you both.** An `any` rule, or an `address_is_one_of` that names the account, gets the `Account` write and the `ClosedTokenAccount`.

**`send_all_closed_account`** sends you every `Account` write that leaves 0 lamports, whatever your account rules.

- It subscribes the `account` kind, so a `Join` that sets only this flag is accepted. It is fixed at the `Join`.
- It adds no `ClosedTokenAccount`: those still go by your account rules.
- The close of a program, a program data account or a buffer is a `PROGRAM` event (see [Programs](#programs)), so this flag doesn't send it.
- Some accounts are written with 0 lamports without having been open. The incinerator (`1nc1nerator11111111111111111111111111111111`) is written with 0 lamports at the end of every block.
- Every close on the cluster is many events. A client that can't keep up is disconnected as `SLOW_CONSUMER` (see [Filters](#filters)).

## Account deltas

A few large accounts make most of the bytes of the account stream, and change only a few
hundred bytes per write. The server may send a large account's writes to you as
**deltas**: the bytes that changed since the last write of that account you were sent.
You don't ask for them, and can't refuse them. Each frame expands to exactly the payload
a data frame would have held: one `ServerMessage` with the `Account` event, so your
application sees the whole account, as always.

The server names each account it sends this way by a **delta entry**, a number below
4,096, and never announces it. Your client keeps, per entry, the account's data and its
**generation**:

- a **full copy** (an account delta frame with the whole data) fills the entry, or
  replaces what it holds, at any time and at any generation;
- a **patch** (an account delta frame with a [data patch](#data-patches)) rebuilds the
  next data from the data the entry holds, and needs the entry to hold the generation
  just before the frame's;
- a **release** (a delta release frame) empties entries.

An entry's generation goes up by 1 with each write, and from 4,294,967,295 to 1: it is
never 0. The server releases an entry you hold when your rules stop matching the
account's writes, when it needs the entry for another account, or when the account's
data grows past the room the server can give it. The next write of the account you
receive then comes as a full copy, or as a plain data frame when the server no longer
tracks the account. Only the data is kept: the prefix comes again with every write.

### The account delta frame

Its payload is fixed binary, little-endian, then bytes of the plain message. ZLE may
wrap a full copy's whole payload, never a patch's: decompress first.

| Offset | Field | Meaning |
|---|---|---|
| 0 | `flags` (`u8`) | bit 0: the tail is a patch of the entry's data; clear, the tail is the data. Every other bit is 0. |
| 1 | reserved (`u8`) | 0 |
| 2 | `entry` (`u16`) | the delta entry, below 4,096 |
| 4 | `generation` (`u32`) | this write's; a patch applies to the entry at `generation − 1`, and to 4,294,967,295 for 1; never 0 |
| 8 | `data_len` (`u32`) | the account data's length, at most 10 MiB (10,485,760 bytes) |
| 12 | `prefix_len` (`u32`) | the length of `prefix` |
| 16 | `data_crc` (`u32`) | CRC-32 (IEEE, as zlib's) of the account's data |
| 20 | `prefix` | the plain `ServerMessage`'s bytes up to the account's data: everything but the data's own bytes |
| 20 + `prefix_len` | `tail` | the data, `data_len` bytes, or a patch in the format of [Data patches](#data-patches) |

To expand it:

1. **Rebuild the data.** For a full copy, it is `tail`. For a patch, check that the entry
   holds generation `generation − 1`, then apply `tail` to the entry's data, into a new
   buffer of `data_len` bytes.
2. **Check the CRC-32** of the data against `data_crc`.
3. **The plain payload is `prefix` followed by the data:** exactly the payload a data
   frame would have held. The account's data is the message's last field, so the prefix
   holds every other field, and the data's field key and length.
4. **Keep the data in the entry, with `generation`,** replacing what it held. You may
   write a patch's literals into the entry's data in place, but only after step 2: a
   copy that fails the check must never be kept.
5. **Hand your application the `Account`:** the deltas are a property of the stream, not
   events of their own.

**The frame is malformed, and the connection must be closed,** if:

- its payload is shorter than 20 bytes;
- a flag other than bit 0 is set, or the reserved byte isn't 0;
- `entry` is 4,096 or more, `generation` is 0, or `data_len` is over 10 MiB;
- `prefix_len` runs past the payload, or `prefix_len` plus `data_len` is over 16 MiB;
- it carries the whole data and the tail isn't exactly `data_len` bytes;
- it is a patch and the entry holds nothing, or holds a generation other than
  `generation − 1`;
- the patch is malformed, or doesn't rebuild `data_len` bytes;
- the CRC-32 of the data isn't `data_crc`.

The server never sends one of these: they would be a bug, on one side or the other.

### The delta release frame

Frame kind 3 tells you to free delta entries. Its payload is fixed binary, little-endian,
not a protobuf message. It never has a flag set, and it comes only after
`Joined`.

```
 0             2
┌─────────────┬──────────────────────────────────┐
│ entry_count │ entry_count × entry (u16 LE)     │
│ (u16 LE)    │                                  │
└─────────────┴──────────────────────────────────┘
```

- **Free the data of each entry it names,** and empty the entry. An entry that holds
  nothing is skipped. A release of no entry is valid, and frees nothing.
- The next account delta frame for a released entry is a full copy, which fills it
  again: the server sends the release before the full copy that reuses the entry.
- Your application never needs to see this frame; it describes how to read the stream,
  not an event.
- **Memory bound.** You hold at most the entries the server holds for you, and never
  more bytes of data than the server's own table holds: by default 256 MiB. Keep each
  entry's data in memory of its length, so data that shrinks frees what it no longer
  needs.
- **The frame is malformed, and the connection must be closed,** if it is shorter than 2
  bytes, if `entry_count` is over 4,096, if its length isn't `2 + 2 × entry_count`, or if
  an entry is 4,096 or more or appears twice.

## Account entries

Vote accounts are written once a slot each, about 3,300 writes a second, and each write
changes a few bytes of about 3,900. The server sends each vote account's writes as
**account entry frames** (kind 6): the first one whole, the next ones as a patch of the
last write of that entry you were sent. You don't ask for them, and can't refuse them.

The server names each account by an **entry**, a number below 4,096, and never
announces it: a frame with the whole payload fills or replaces the entry, and a patch
needs the entry to hold the write before it. Each frame expands to exactly the payload a
data frame would have held: one `ServerMessage` with the `Account` event.

### The account entry frame

Its payload is fixed binary, little-endian. ZLE may wrap it: decompress first.

| Offset | Field | Meaning |
|---|---|---|
| 0 | `flags` (`u8`) | bit 0: the body is a patch of the entry's payload; clear, the body is the payload |
| 1 | reserved (`u8`) | 0 |
| 2 | `entry` (`u16`) | below 4,096 |
| 4 | `generation` (`u32`) | this write's; a patch applies to the entry at `generation − 1`, and to 4,294,967,295 for 1; never 0 |
| 8 | `payload_len` (`u32`) | the plain payload's length, at most 16,384 bytes (16 KiB) |
| 12 | `payload_crc` (`u32`) | CRC-32 (IEEE, as zlib's) of the plain payload |
| 16 | body | `payload_len` bytes, or a patch in the format of [Data patches](#data-patches) |

To expand it:

1. For the payload, take the body. For a patch, apply it to the payload the entry holds,
   into a new buffer of `payload_len` bytes: never in place.
2. Check the CRC-32 of the result against `payload_crc`.
3. Keep the result in the entry, with `generation`, and use it as a data frame's payload.

An entry is never freed during a session, so a client holds at most 4,096 payloads of at
most 16 KiB: 64 MiB, whatever the server sends. With the server's defaults (2,048 entries
of up to 4 KiB) it is about 8 MiB.

**The frame is malformed, and the connection must be closed,** if:

- its payload is shorter than 16 bytes;
- a flag other than bit 0 is set, or the reserved byte isn't 0;
- `entry` is 4,096 or more, `generation` is 0, or `payload_len` is over 16 KiB;
- it carries the whole payload and the body isn't exactly `payload_len` bytes;
- it is a patch and the entry holds nothing, or holds a generation other than
  `generation − 1`;
- the patch is malformed, or doesn't rebuild `payload_len` bytes;
- the CRC-32 of the result isn't `payload_crc`.

The server never sends one of these: they would be a bug, on one side or the other.

## Filters

Your `Join` carries a `Subscription`: each filtered kind's **rules**, the unfiltered kinds
you want, and the **address lists** your rules refer to.

```
filter(kind) = rule₁ OR rule₂ OR …          no rules: nothing of that kind
rule         = condition₁ AND condition₂ …  `any`: every event of that kind
condition    = field is one of [a, b, …]    some value of the field is listed ([]: false)
             | field is none of [a, b, …]   no value of the field is listed  ([]: true)
```

- **You receive the kinds you give rules** (`account`, `transaction`,
  `deshred_transaction`, `program`), **plus the unfiltered kinds you set** (`entry`,
  `block_meta`, `block_footer`), **plus the bank events and slot statuses**, which every
  session receives. `send_all_closed_account` also subscribes `account`. The kinds never
  change on this connection; a kind whose rules an update all removes receives nothing
  until a rule is added. A `Join` with no rules, no unfiltered kind and no
  `send_all_closed_account` is refused with `NO_KINDS`.
- **Transactions come without their log messages unless you set `fetch_log`.** It is
  fixed at the `Join`, like the kinds; set without transaction rules, it has no effect.
- **`send_all_closed_account` sends every account write that leaves 0 lamports,** whatever
  your account rules. It is fixed at the `Join`. See [Closed accounts](#closed-accounts).
- **A rule needs at least one condition, or `any`,** never both. A rule with neither is
  refused, so a forgotten condition never turns into a firehose.
- **`rule_id` is yours:** unique in the session, across kinds, from 1. An update names a
  rule by it.
- **A condition's addresses are written in place** (`Addresses.addresses`) **or are an
  address list's** (`Addresses.address_list_id`), never both. Every address is 32 bytes.
- **A field may have several values:** `writes_one_of([X])` holds if any address the
  transaction may write is X. Two conditions on one field are allowed: `writes_one_of([X])`
  and `writes_one_of([Y])` hold for a transaction that writes both.

| Rule | Its conditions test |
|---|---|
| `AccountRule.all_of` | `address_is_*`: the account's address; `owner_is_*`: its owner |
| `AccountRule.discriminated_account` | accounts whose data starts with `discriminator` (1 to 8 bytes), owned by one of `owners`, at one of `addresses`, or both; each `FieldCondition` reads the 32 bytes at `offset` as a pubkey |
| `AccountRule.token_account`, `.token_mint` | SPL Token and Token-2022 accounts or mints, of `program` (both by default), and their fields: mint, token owner, delegate, close authority; mint authority, freeze authority. `owner_is_*` beside them is refused: `program` names the owner |
| `TransactionRule` (also deshred) | `touches_*`: every address of the transaction; `writes_*`: those it may write; `reads_*`: those it only reads. Static keys and addresses loaded from lookup tables, writability the message's own |
| `ProgramRule` | the program event's account address |

**Address lists.** An `AddressList { address_list_id, addresses }` names a set of
addresses once; any number of conditions, in any rule of any kind, refer to it by its id
(unique in the session, from 1). An update then changes it address by address, and every
condition that refers to it changes at the same point in your stream. A list lives as long
as a rule refers to it: a `Join` with a list no rule refers to is refused.

**Your limits,** each refused with its own code (see [Errors](#errors)), with the
operator's defaults:

| Limit | Default | Code |
|---|---|---|
| Addresses, counted once per condition that lists them: a list's addresses once per condition that refers to it | 4,000 | `TOO_MANY_KEYS` |
| Rules of one kind | 16 | `TOO_MANY_RULES` |
| Conditions of one rule: a discriminated rule's anchor and discriminator take two, a token rule's program one | 8 | `TOO_MANY_CONDITIONS` |
| Discriminators: once per owner a discriminated rule names, once per rule anchored by addresses | 16 | `TOO_MANY_DISCRIMINATORS` |
| Field offsets of one discriminator | 7 | `TOO_MANY_OFFSETS` |

- **To follow a program, give a `ProgramRule` its program id and its program data
  address.** The program data address is derived from the program id (Solana's
  `find_program_address` with the program id as the only seed, under the upgradeable
  loader); the Rust client's `program_addresses` returns both. The program id alone
  sees only the first deploy: every upgrade, extension, authority change and close
  writes only the program data. A buffer has its own address, unknown until it is
  created: to watch every buffer, use `any`.
- **Account rules never select program events.** An `owner_is_one_of` naming the loader
  matches nothing, since its accounts are all `PROGRAM` events.
- **A filter that matches too much is a stream you must keep up with.** An `any` rule,
  or a very popular address such as the Token program, can select more events than your
  client reads: you are then disconnected as `SLOW_CONSUMER`, since the server never
  skips events for you. The whole stream is several Gbit/s, in bursts. Narrow your
  rules instead.

Example: the transactions that write to a market account, minus votes:

```
Subscription {
  transaction: [ TransactionRule { rule_id: 1, all_of: [
    writes_one_of: [<market address>],
    reads_none_of: [Vote111111111111111111111111111111111111111] ] } ]
}
```

### Changing the filter

Send `UpdateFilter { request_id, change }` at any time after `Joined`. Its
`FilterChange` is applied as a whole, in this order, then checked on its result:

1. **`address_list_deltas`** add addresses to and remove addresses from existing lists.
   Adding one the list has, or removing one it doesn't, does nothing.
2. **`add_address_lists`** creates lists, so a rule of the same change may refer to them.
3. **`changes`**, in order: `put_*` adds a rule, or replaces the one with its id, which
   must be of the same kind; `remove` removes one, and a `rule_id` that names no rule
   does nothing, so removing a rule twice is harmless.
4. A list no rule refers to any more is dropped, and its id names no list.

A rule changes whole; a list changes address by address. An update must fit one frame
(256 KiB by default): add a long list over several updates.

`request_id` is yours to choose; the server echoes it. The server answers each update,
in the order you sent them, with exactly one of:

- **`FilterUpdated { request_id }`.** Every event you receive after it is matched with
  your new rules and lists, until the next `FilterUpdated`.
- **The end of your session.** An update the server can't apply ends it, with a terminal
  frame saying why: `INVALID_FILTER` (the message is malformed, an address isn't 32
  bytes, or the change can't do what it asks: a put under a rule of another kind, a
  condition or a delta naming no list, a new list whose id names a list, a new list no
  rule refers to, or what a `Join` refuses), a limit's code (the result would pass it),
  or `TOO_MANY_UPDATES` (more than 10 updates in any one second, by default, or more
  waiting unapplied than the server holds for you; see [Errors](#errors)). Updates you
  sent before it that weren't answered yet are answered by the same terminal frame.
  Reconnect with the rules you want in your `Join`.

Updates sent close together may be applied together; you still get one `FilterUpdated`
per request.

## Events that don't arrive

**Your stream has no gaps.** You receive every event your filter matches, in order, or
the server ends your session with a terminal frame saying why (see [Errors](#errors)):
it never skips events and carries on. The one exception is an event too large to send
(see [Bank events and slot statuses](#bank-events-and-slot-statuses)). After a
reconnect, your stream starts after the new `Joined` (see [Reconnecting](#reconnecting)).

## Errors

The server reports a problem in one of three ways:

| How | The connection | When |
|---|---|---|
| A **terminal frame** | ends | The server refuses your hello or your `Join`, or ends your session, an `UpdateFilter` it can't apply included. It carries a code and a message. |
| A **reset**, with no frame | ends | The server can't or won't answer: you don't speak the protocol, its accept limits refused you, or you stopped reading. |

### The terminal frame

It is the last frame of a connection: a frame of kind 1 (see [Frames](#frames)), not a
protobuf message. Its payload is fixed binary, the same whatever the message encoding,
so you read it without a protobuf decoder:

```
 0               2                                           len
┌───────────────┬─────────────────────────────────────────────┐
│ code (u16 LE) │ message: UTF-8, the rest of the payload     │
└───────────────┴─────────────────────────────────────────────┘
```

The message, at most 250 bytes, is a detail for your logs. A refused join's message
starts with the connection's UUID, as `0190e7a4-…: <reason>`: you never got a `Joined`,
so quote that one when asking for support. Handle the frame in your
framing code and return it as an error (see [A reference read loop](#a-reference-read-loop)):
the code that handles messages never needs to look for it.

**Codes 1–7, 13 and 14–17 refuse your join:** you never got `Joined`. So does code 11
(`SHUTDOWN`, below) when it comes before `Joined`: the server is shutting down, or
restarting its stream (its message then says "join again").

| Code | Name | When | What to do |
|---|---|---|---|
| 1 | `UNSUPPORTED_VERSION` | Your hello's `protocol_version` isn't 1. | Upgrade your client. |
| 2 | `UNAUTHENTICATED` | Your hello's token is missing or unknown, for the server name you connected to. | Check your token; reconnecting with the same one is refused again. |
| 3 | `NO_KINDS` | Your `Join` gives no rule, sets no unfiltered kind and doesn't set `send_all_closed_account`. | Ask for at least one kind. |
| 4 | `INVALID_FILTER` | Your `Join` is malformed, an address isn't 32 bytes, a message field appears twice, or a rule or list can't do what it asks (see [Filters](#filters)). An `UpdateFilter` sent in place of the `Join` gets it too. Also ends a session, for such an `UpdateFilter` (see [Changing the filter](#changing-the-filter)), or one without a `change`. | Fix your `Join` or your update. |
| 5 | `TOO_MANY_KEYS` | Your rules list more addresses than your limit (4,000 by default, counted once per condition that lists them), or your `Join` is longer than the client frame limit (256 KiB by default). Also ends a session, for an `UpdateFilter` whose result would exceed the limit: a delta's duplicates, and removals of addresses a list doesn't have, don't count. | List fewer addresses; add the rest with `UpdateFilter` if the limit allows. |
| 6 | `SERVER_FULL` | The server has no room for another subscriber. | Retry later, with backoff. |
| 7 | `JOIN_TIMEOUT` | You connected but didn't send the preamble, the hello frame and a whole `Join` within 5 seconds (operator-configurable), or, earlier, the server needed your place for a newer connection while yours wasn't whole yet (see [Joining](#joining)). | Send all three right after connecting; the server never speaks first. Reconnect with backoff. Check your link if your `Join` is large. |
| 13 | `AUTH_UNAVAILABLE` | The server couldn't check your token now: its authentication service failed or didn't answer in time. Your join is refused, though your token may be fine. | Reconnect, with backoff. |
| 14 | `TOO_MANY_RULES` | A kind has more rules than you may give it (16 by default). Also ends a session, for an `UpdateFilter` whose result would. | Merge rules: a condition holds any number of addresses. |
| 15 | `TOO_MANY_CONDITIONS` | A rule has more conditions than a rule holds (8 by default, its data shape counting). Also ends a session, for such an `UpdateFilter`. | Split the rule, or merge conditions on one field. |
| 16 | `TOO_MANY_DISCRIMINATORS` | Your rules name more discriminators than you may (16 by default). Also ends a session, for such an `UpdateFilter`. | Give fewer discriminated rules, or fewer owners each. |
| 17 | `TOO_MANY_OFFSETS` | Your rules test more field offsets of one discriminator than you may (7 by default). Also ends a session, for such an `UpdateFilter`. | Test fewer fields of that layout. |

**Codes 8 and 10–12 end your session,** and so do 4, 5 and 14–17, for an `UpdateFilter`; code 10 also
refuses a malformed hello, or bytes behind a `Join` on the TLS port, and code 11 also
refuses a join before `Joined`.

| Code | Name | When | What to do |
|---|---|---|---|
| 8 | `SLOW_CONSUMER` | You read too slowly: the backlog the server holds for your connection passed its limit, or was the largest when the server ran short of memory. | Read faster (see [Closing](#closing)), then reconnect. |
| 10 | `PROTOCOL_ERROR` | You sent a frame you may not send (a message other than `UpdateFilter` after `Joined`, a frame of a kind other than data, or one over the size limit), or bytes behind your `Join` before `Joined` on the TLS port; or your hello frame is malformed or longer than 195 bytes, or its token is longer than 128 bytes. A data frame that doesn't decode after `Joined` is a malformed `UpdateFilter`: `INVALID_FILTER`. | Fix your client. |
| 11 | `SHUTDOWN` | The server is going away: it is shutting down, it is restarting its stream, or it ended your session on its own side. Before `Joined`, it refuses your join for one of the first two reasons. | Reconnect, with backoff. |
| 12 | `TOO_MANY_UPDATES` | You sent more `UpdateFilter`s within one second than you may (10 by default), counted over any second, as the server read them; or more of them wait unapplied than the server holds for you: eight seconds' worth at that rate (80 by default), fewer if its rings are configured smaller. Within your rate, the second happens only when the server falls that far behind applying them. | Merge your changes into fewer updates, then reconnect. |

Codes 0 and 9 are never sent. New codes may be added: treat a code you don't know as a reason to
reconnect, with backoff. Whatever the code, a new connection starts a new session, after
its own `Joined` (see [Reconnecting](#reconnecting)).

**After a terminal frame, read to the end of the stream (over TLS, the server's
`close_notify`), then close gracefully, not by a reset**: the session is over, so the
advice to leave by a reset (see [Closing](#closing)) doesn't apply. A close with bytes
unread, or a reset right after the end of the stream, can leave your acknowledgement of
the frame unsent, and the server then counts your session as one that never got its
frame. Sending your own `close_notify` first also carries that acknowledgement.

**You get the terminal frame as long as you keep reading.** After a slow read, it comes
after everything already sent to you, then the end of the stream. The server waits as
long as you make progress, up to a limit (30 seconds by default, operator-configurable):
a client that can't read its backlog within it is reset instead. The larger your
receive buffer, the more backlog there is to read.

**If you stop reading, the server gives up on you without a word.** Once your receive
window has stayed closed for about 5 seconds (operator-configurable), the server's
kernel drops the connection, and drops it silently: no terminal frame, and no reset
either, since the kernel sends none when it gives up this way. Your side still looks
connected. You find out when you read again (what was already in your buffer, then a
reset), or through your own TCP keepalive (see [Liveness](#liveness)), whose next probe
the server answers with a reset.

### A reset with no frame

Sometimes the connection is reset (`ECONNRESET`) without any frame:

- **Your first 4 bytes aren't the preamble `EXC1`, your first frame isn't a hello
  frame, or the frame after it isn't a data frame:** you don't speak this protocol, or
  this framing of it. Nothing after them is read.
- **On the TLS port, your TLS handshake failed, or didn't finish within the join
  timeout,** or you spoke the plain protocol to it (see [TLS](#tls)).
- **On the TLS port, after the handshake, your TLS broke the session:** a record that
  doesn't decrypt, a FIN in the middle of a record, an alert other than `close_notify`
  or `user_canceled`, more than 32 records in a row carrying no data (empty, or
  `user_canceled`), a handshake message other than `KeyUpdate`, or a `KeyUpdate`
  before your `Join` is whole (see [TLS](#tls)).
- **You shut down your sending side (or sent your `close_notify`) before your `Join` was
  whole:** a half-close is a way to keep a session, never to open one.
- **The server's accept limits refused you:** too many connections from your address
  (20 per 10 seconds by default), or too many in total; or the server is out of file
  descriptors. Nothing is read. The limits apply once the server has a place for a
  connection that hasn't joined; while it has none, you wait to be accepted instead
  (see [Joining](#joining)). Reconnect with backoff.
- **The server is shutting down, and hadn't accepted you yet:** your connect is
  refused, or a connection the server's kernel had already completed is reset. Nothing
  is read. Reconnect with backoff, to another server or once it is back.
- **You stopped reading while the server was ending your session:** it waited for room
  for the terminal frame until its close timeout (about 5 seconds without progress),
  then reset the connection. A slow reader that hadn't read its whole backlog within
  the close limit (30 seconds by default) is reset too. If you
  stopped for longer than about 5 seconds, the connection was dropped silently instead
  (see [Errors](#errors)): the reset comes when you read again, or with keepalive.
- **Your connection broke:** a reset or timeout on the network, or data left
  unacknowledged for about 5 seconds. There is no one left to tell.
- **On the server's own host, you read slowly:** loopback's large segments keep a slow
  reader's window shut long enough for the server's kernel to give up, though you keep
  reading. Set `TCP_MAXSEG` to 1448 before connecting, or read faster.

## Closing

The server ends a session with a terminal frame saying why (codes 4, 5 and 8–12, see
[Errors](#errors)), then the end of the stream, and closes the connection. You get the
frame as long as you keep reading; a client that stopped reading is dropped, and finds
out when it reads again or through keepalive.

**Shutting down your sending side doesn't end your subscription.** If you call
`shutdown(SHUT_WR)` (half-close) after `Joined`, the server keeps sending you your stream
on the same connection; you just can't update your filter any more. To leave, close the
connection, preferably by resetting it (`SO_LINGER` of 0 before the close): the server
frees your place at once. After a graceful close, a session whose filter is quiet keeps
its place until the server finds you gone, a minute or more, since your side's
orphaned socket still answers the server's keepalive until the kernel drops it.

**Reading fast enough is your responsibility.** The server holds a bounded backlog for
you while you fall behind: the kernel's send buffer for your connection (16 MiB by
default), then up to 256 MiB of events waiting their turn (by default, counted in the
server's memory rather than in bytes on the wire). The operator sets both for every
client. Events in your backlog reach you late, in order, and none is skipped. You are
disconnected if:

- your backlog passes its limit, because you read more slowly than your events arrive
  for longer than it can absorb;
- the server runs short of memory for backlogs, and yours is the largest; or
- your connection stops acknowledging data for about 5 seconds, because your process or
  host stopped reading.

To ride out bursts:

- **Read on a dedicated thread** that does nothing but read frames, and move processing
  elsewhere.
- **Use a large receive buffer:** `SO_RCVBUF` of 8 MiB or more (on Linux, also raise
  `net.ipv4.tcp_rmem`'s maximum). TCP moves data into your kernel while it has room, so
  your receive buffer adds to the backlog the server holds.
- **Expect large frames** if you subscribe to large accounts: one account write can be
  10 MiB.

## Reconnecting

- **There is no replay, and there never will be.** A connection can't resume where
  another stopped. A new connection starts with the events shortly after its `Joined`
  (see [Joining](#joining)), and the events in between are gone for you.
- **A new `instance_id` means a restarted server.** If `Joined.instance_id` differs from
  the one you had, the server restarted since your last session.
- **Back off.** The server accepts a limited number of connections per IP address
  (20 per 10 seconds by default) and resets the rest without reading them. Reconnect
  with exponential backoff and jitter.

## Liveness

There is no ping message. The server runs TCP keepalive on every connection, and you
should too (`SO_KEEPALIVE`), to notice a dead peer while no data flows: a crashed server,
a lost route, or a server that dropped you while you weren't reading. Keepalive probes
only an idle connection: while bytes you sent (an `UpdateFilter`, a TLS key update) wait
for an acknowledgement, the kernel retransmits instead, and Linux gives up only after
about 16 minutes. Bound that too, with `TCP_USER_TIMEOUT` on Linux (the same 45 seconds
as keepalive's 30 + 3 × 5); the server reads what you send at once, so only a dead or
stuck one keeps its window shut that long. Put a deadline on
your connect (the TLS handshake included) and on the `Join` too: a server that accepts
and never answers would otherwise leave you waiting for good. Every session
receives the slot statuses, a few each 200 ms slot: a steady sign of life, whatever your
filter.

## Compatibility

Within v1, fields are only ever added: never renumbered, retyped or reused.

- **Ignore fields you don't know.** Protobuf libraries do this by default.
- **Ignore `oneof` variants you don't know**, in `ServerMessage` and `Event`. A newer
  server may send a message or event kind your client predates.
- Anything incompatible is v2: package `excelsior.v2`, and `protocol_version = 2` in the
  hello frame. The preamble stays `EXC1`, so a v1 server refuses a v2 client with
  `UNSUPPORTED_VERSION` rather than a reset; it changes only if the frame header or the
  hello frame's layout does.
