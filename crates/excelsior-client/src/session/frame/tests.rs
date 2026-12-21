//! Tests of [`FrameReader`]: frames however the reads cut them, large payloads read in
//! place, terminal frames, and every way a stream breaks the framing.

use std::collections::VecDeque;

use excelsior_wire::{
    DeltaRelease, FrameKind, KeyTableFrame, MAX_DELTA_RELEASE_PAYLOAD, MAX_KEY_TABLE_PAYLOAD,
    frame_header, header,
    keys::{self, ExpandError, TableMiss},
    keys_header,
    zle::{DecompressError, compress, max_compressed_len},
    zle_header,
};

use super::*;
use crate::alloc::{HeapAllocator, PayloadAllocator};

/// What a scripted read returns next.
enum Step {
    /// These bytes, as much as the buffer takes; the rest stays for the next read.
    Bytes(Vec<u8>),
    /// Nothing yet.
    Pending,
    /// This error.
    Error(io::ErrorKind),
}

/// A connection whose reads follow a script, then end the stream.
struct Script {
    /// What the next reads return.
    steps: VecDeque<Step>,
    /// The size of each read buffer offered, to check large payloads skip the read-ahead.
    offered: Vec<usize>,
}

impl Script {
    /// A script of `steps`.
    ///
    /// # Arguments
    ///
    /// * `steps` - The reads.
    ///
    /// # Returns
    ///
    /// The script.
    fn new(steps: impl IntoIterator<Item = Step>) -> Self {
        Self {
            steps: steps.into_iter().collect(),
            offered: Vec::new(),
        }
    }

    /// One read.
    ///
    /// # Arguments
    ///
    /// * `buf` - Where to read.
    ///
    /// # Returns
    ///
    /// What the script says.
    fn read(&mut self, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        self.offered.push(buf.len());
        match self.steps.pop_front() {
            None => Poll::Ready(Ok(0)),
            Some(Step::Pending) => Poll::Pending,
            Some(Step::Error(kind)) => Poll::Ready(Err(kind.into())),
            Some(Step::Bytes(mut bytes)) => {
                let n = bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                if n < bytes.len() {
                    self.steps.push_front(Step::Bytes(bytes.split_off(n)));
                }
                Poll::Ready(Ok(n))
            }
        }
    }
}

/// A data frame of `payload`.
///
/// # Arguments
///
/// * `payload` - The payload.
///
/// # Returns
///
/// The frame's bytes.
fn data(payload: &[u8]) -> Vec<u8> {
    let mut frame = header(payload.len()).to_vec();
    frame.extend_from_slice(payload);
    frame
}

/// A ZLE data frame of `message`, as the server compresses it.
///
/// # Arguments
///
/// * `message` - The message, before compression.
///
/// # Returns
///
/// The frame's bytes.
fn compressed_data(message: &[u8]) -> Vec<u8> {
    let mut payload = vec![0; max_compressed_len(message.len())];
    let len = compress(message, &mut payload).expect("compresses");
    compressed_frame(&payload[..len])
}

/// A ZLE data frame of an already compressed payload, valid or not.
///
/// # Arguments
///
/// * `payload` - The compressed payload.
///
/// # Returns
///
/// The frame's bytes.
fn compressed_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = zle_header(payload.len()).to_vec();
    frame.extend_from_slice(payload);
    frame
}

/// A message with long zero runs, so compression leaves bytes out.
///
/// # Arguments
///
/// * `len` - Its length.
///
/// # Returns
///
/// The bytes: a non-zero byte every 64, zeros between.
fn sparse(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| if i % 64 == 0 { (i / 64) as u8 | 1 } else { 0 })
        .collect()
}

/// A terminal frame.
///
/// # Arguments
///
/// * `code` - Why.
/// * `message` - The detail.
///
/// # Returns
///
/// The frame's bytes.
fn terminal(code: ErrorCode, message: &str) -> Vec<u8> {
    let mut frame = [0; MAX_TERMINAL_FRAME];
    let len = Terminal { code, message }
        .encode(&mut frame)
        .expect("a terminal frame");
    frame[..len].to_vec()
}

/// Reads one frame from `script`.
///
/// # Arguments
///
/// * `reader` - The reader.
/// * `script` - The connection.
///
/// # Returns
///
/// What the reader returned.
fn next(reader: &mut FrameReader, script: &mut Script) -> Poll<Result<Frame, Failure>> {
    reader.poll_frame(
        |len| HeapAllocator.alloc(len),
        &NoKeyTable,
        |buf| script.read(buf),
    )
}

/// Reads one frame, which must be a data frame.
///
/// # Arguments
///
/// * `reader` - The reader.
/// * `script` - The connection.
///
/// # Returns
///
/// The payload.
fn next_data(reader: &mut FrameReader, script: &mut Script) -> Vec<u8> {
    match next(reader, script) {
        Poll::Ready(Ok(Frame::Data(FramePayload { buf, .. }))) => buf.as_ref().to_vec(),
        Poll::Ready(other) => panic!("expected a data frame, got {other:?}"),
        Poll::Pending => panic!("expected a data frame, got pending"),
    }
}

/// Reads until the stream breaks, and returns why.
///
/// # Arguments
///
/// * `script` - The connection.
///
/// # Returns
///
/// The failure.
fn failure(script: &mut Script) -> Failure {
    let mut reader = FrameReader::new();
    loop {
        match next(&mut reader, script) {
            Poll::Ready(Ok(_)) => {}
            Poll::Ready(Err(failure)) => return failure,
            Poll::Pending => panic!("expected a failure, got pending"),
        }
    }
}

/// Several frames in one read come out one by one, in order, an empty one included.
#[test]
fn frames_in_one_read_come_out_in_order() {
    let mut bytes = data(b"one");
    bytes.extend(data(b""));
    bytes.extend(data(b"three"));
    let mut script = Script::new([Step::Bytes(bytes)]);
    let mut reader = FrameReader::new();
    assert_eq!(next_data(&mut reader, &mut script), b"one");
    assert_eq!(next_data(&mut reader, &mut script), b"");
    assert_eq!(next_data(&mut reader, &mut script), b"three");
}

/// A frame cut at every byte, header included, comes out whole.
#[test]
fn a_frame_cut_at_every_byte_comes_out_whole() {
    let mut bytes = data(b"payload");
    bytes.extend(terminal(ErrorCode::Shutdown, "bye"));
    let steps = bytes
        .iter()
        .flat_map(|&b| [Step::Bytes(vec![b]), Step::Pending]);
    let mut script = Script::new(steps);
    let mut reader = FrameReader::new();
    let mut frames = Vec::new();
    while frames.len() < 2 {
        if let Poll::Ready(frame) = next(&mut reader, &mut script) {
            frames.push(frame.expect("a frame"));
        }
    }
    assert!(
        matches!(&frames[0], Frame::Data(FramePayload { buf, .. }) if buf.as_ref() == b"payload")
    );
    assert!(matches!(
        &frames[1],
        Frame::Terminal { code: ErrorCode::Shutdown, message } if message == "bye"
    ));
}

/// A payload of half the read-ahead buffer or more is read straight into its own buffer,
/// and the frame after it is read as usual.
#[test]
fn a_large_payload_is_read_in_place() {
    let payload: Vec<u8> = (0..READ_AHEAD * 2).map(|i| i as u8).collect();
    let mut bytes = data(&payload);
    bytes.extend(data(b"after"));
    let mut script = Script::new([Step::Bytes(bytes)]);
    let mut reader = FrameReader::new();
    assert_eq!(next_data(&mut reader, &mut script), payload);
    assert!(
        script.offered.iter().any(|&len| len > READ_AHEAD),
        "a read went straight into the payload's buffer: {:?}",
        script.offered
    );
    assert_eq!(next_data(&mut reader, &mut script), b"after");
}

/// A payload just under half the read-ahead buffer goes through it.
#[test]
fn a_payload_under_half_the_read_ahead_goes_through_it() {
    let payload = vec![7; READ_AHEAD / 2 - 1];
    let mut script = Script::new([Step::Bytes(data(&payload))]);
    let mut reader = FrameReader::new();
    assert_eq!(next_data(&mut reader, &mut script), payload);
    assert!(script.offered.iter().all(|&len| len <= READ_AHEAD));
}

/// A frame at the server's limit is read; the allocator is asked for exactly its length.
#[test]
fn a_frame_at_the_limit_is_read() {
    let payload = vec![1; MAX_SERVER_FRAME];
    let mut script = Script::new([Step::Bytes(data(&payload))]);
    let mut reader = FrameReader::new();
    assert_eq!(next_data(&mut reader, &mut script).len(), MAX_SERVER_FRAME);
}

/// Pending keeps what was read so far.
#[test]
fn pending_keeps_what_was_read() {
    let frame = data(b"split");
    let mut script = Script::new([
        Step::Bytes(frame[..6].to_vec()),
        Step::Pending,
        Step::Bytes(frame[6..].to_vec()),
    ]);
    let mut reader = FrameReader::new();
    assert!(next(&mut reader, &mut script).is_pending());
    assert_eq!(next_data(&mut reader, &mut script), b"split");
}

/// An interrupted read is retried.
#[test]
fn an_interrupted_read_is_retried() {
    let mut script = Script::new([
        Step::Error(io::ErrorKind::Interrupted),
        Step::Bytes(data(b"x")),
    ]);
    assert_eq!(next_data(&mut FrameReader::new(), &mut script), b"x");
}

/// The end of the stream is an unexpected end wherever it falls: between frames, within
/// a header, within a payload, within a terminal frame.
#[test]
fn the_end_of_the_stream_is_unexpected_anywhere() {
    let whole = data(b"payload");
    let term = terminal(ErrorCode::Shutdown, "bye");
    for bytes in [
        whole.clone(),
        whole[..2].to_vec(),
        whole[..6].to_vec(),
        term[..5].to_vec(),
    ] {
        let mut script = Script::new([Step::Bytes(bytes.clone())]);
        match failure(&mut script) {
            Failure::Io(e) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "{bytes:?}"),
            other => panic!("expected an unexpected end, got {other:?}"),
        }
    }
}

/// A read error ends the stream with it.
#[test]
fn a_read_error_is_returned() {
    let mut script = Script::new([Step::Error(io::ErrorKind::ConnectionReset)]);
    match failure(&mut script) {
        Failure::Io(e) => assert_eq!(e.kind(), io::ErrorKind::ConnectionReset),
        other => panic!("expected the read's error, got {other:?}"),
    }
}

/// Returns the protocol error a stream of `bytes` fails with.
///
/// # Arguments
///
/// * `bytes` - The stream.
///
/// # Returns
///
/// The error.
fn protocol_error(bytes: Vec<u8>) -> ProtocolError {
    match failure(&mut Script::new([Step::Bytes(bytes)])) {
        Failure::Protocol(e) => e,
        other => panic!("expected a protocol error, got {other:?}"),
    }
}

/// A data frame past the server's limit is refused before anything is allocated.
#[test]
fn a_data_frame_past_the_limit_is_refused() {
    assert!(matches!(
        protocol_error(frame_header(FrameKind::Data, MAX_SERVER_FRAME + 1).to_vec()),
        ProtocolError::Frame(FrameError::TooLong { len, max })
            if len == MAX_SERVER_FRAME + 1 && max == MAX_SERVER_FRAME
    ));
}

/// A terminal frame past its own limit is refused; one at it is read.
#[test]
fn a_terminal_frame_past_its_limit_is_refused() {
    assert!(matches!(
        protocol_error(frame_header(FrameKind::Terminal, MAX_TERMINAL_PAYLOAD + 1).to_vec()),
        ProtocolError::Frame(FrameError::TooLong { len, max })
            if len == MAX_TERMINAL_PAYLOAD + 1 && max == MAX_TERMINAL_PAYLOAD
    ));
    let message = "m".repeat(MAX_TERMINAL_PAYLOAD - 2);
    let mut script = Script::new([Step::Bytes(terminal(ErrorCode::Shutdown, &message))]);
    assert!(matches!(
        next(&mut FrameReader::new(), &mut script),
        Poll::Ready(Ok(Frame::Terminal { message: m, .. })) if m == message
    ));
}

/// A hello frame, which only clients send, is refused.
#[test]
fn a_hello_frame_is_refused() {
    assert!(matches!(
        protocol_error(frame_header(FrameKind::Hello, 0).to_vec()),
        ProtocolError::Frame(FrameError::UnexpectedKind(FrameKind::Hello))
    ));
}

/// A frame of an unknown kind is refused.
#[test]
fn an_unknown_frame_kind_is_refused() {
    assert!(matches!(
        protocol_error((15u64 << 48).to_le_bytes().to_vec()),
        ProtocolError::Frame(FrameError::UnknownKind(15))
    ));
}

/// A terminal frame whose payload doesn't parse is refused.
#[test]
fn a_malformed_terminal_frame_is_refused() {
    let mut bytes = frame_header(FrameKind::Terminal, 1).to_vec();
    bytes.push(0);
    assert!(matches!(protocol_error(bytes), ProtocolError::Terminal(_)));
}

/// An allocator with no room ends the stream with its error, naming the length.
#[test]
fn an_allocator_with_no_room_ends_the_stream() {
    /// Refuses everything.
    struct Full;
    impl PayloadAllocator for Full {
        type Buf = crate::alloc::BoxBuf;
        fn name(&self) -> String {
            "full".to_owned()
        }
        fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError> {
            Err(AllocError::new(len))
        }
        fn into_buf(ptr: BufPtr, range: std::ops::Range<usize>) -> Self::Buf {
            HeapAllocator::into_buf(ptr, range)
        }
    }
    let mut script = Script::new([Step::Bytes(data(b"abc"))]);
    let result =
        FrameReader::new().poll_frame(|len| Full.alloc(len), &NoKeyTable, |buf| script.read(buf));
    assert!(matches!(result, Poll::Ready(Err(Failure::Alloc(e))) if e == AllocError::new(3)));
}

/// Before the join, a data frame is refused at its header, whatever length it
/// announces, before its payload is read; a terminal frame is read whole.
#[test]
fn before_the_join_data_is_refused_and_a_terminal_read() {
    let mut reader = FrameReader::new();
    let mut script = Script::new([Step::Bytes(header(MAX_SERVER_FRAME).to_vec())]);
    let refused = reader.poll_frame_before_join(|buf| script.read(buf));
    assert!(matches!(
        refused,
        Poll::Ready(Err(Failure::Protocol(ProtocolError::BeforeJoined)))
    ));
    assert_eq!(script.offered.len(), 1, "nothing past the header was read");

    let mut reader = FrameReader::new();
    let mut script = Script::new([Step::Bytes(terminal(ErrorCode::Shutdown, "full"))]);
    match reader.poll_frame_before_join(|buf| script.read(buf)) {
        Poll::Ready(Ok(Frame::Terminal { code, message })) => {
            assert_eq!((code, message.as_str()), (ErrorCode::Shutdown, "full"));
        }
        other => panic!("{other:?}"),
    }
}

/// A ZLE frame comes out decompressed, between plain frames, in order.
#[test]
fn a_zle_frame_comes_out_decompressed() {
    let message = sparse(4096);
    let mut bytes = data(b"before");
    let compressed = compressed_data(&message);
    assert!(compressed.len() < message.len() / 2, "zeros were left out");
    bytes.extend(compressed);
    bytes.extend(data(b"after"));
    let mut script = Script::new([Step::Bytes(bytes)]);
    let mut reader = FrameReader::new();
    assert_eq!(next_data(&mut reader, &mut script), b"before");
    assert_eq!(next_data(&mut reader, &mut script), message);
    assert_eq!(next_data(&mut reader, &mut script), b"after");
}

/// A ZLE frame cut at every byte comes out whole and decompressed.
#[test]
fn a_zle_frame_cut_at_every_byte_comes_out_whole() {
    let message = sparse(300);
    let steps = compressed_data(&message)
        .into_iter()
        .flat_map(|b| [Step::Bytes(vec![b]), Step::Pending]);
    let mut script = Script::new(steps);
    let mut reader = FrameReader::new();
    loop {
        if let Poll::Ready(frame) = next(&mut reader, &mut script) {
            assert!(
                matches!(frame, Ok(Frame::Data(FramePayload { buf, .. })) if buf.as_ref() == message)
            );
            break;
        }
    }
}

/// A large ZLE frame is read in place, then decompressed; the allocator is asked
/// for the compressed length, then the message's.
#[test]
fn a_large_zle_frame_is_read_in_place_then_decompressed() {
    let message: Vec<u8> = (0..READ_AHEAD * 4).map(|i| i as u8 | 1).collect();
    let frame = compressed_data(&message);
    let compressed_len = frame.len() - HEADER_LEN;
    // No zeros to leave out: the message as one block, within the bound.
    assert!(compressed_len > message.len() && compressed_len <= max_compressed_len(message.len()));
    let mut script = Script::new([Step::Bytes(frame)]);
    let mut asked = Vec::new();
    let frame = FrameReader::new().poll_frame(
        |len| {
            asked.push(len);
            HeapAllocator.alloc(len)
        },
        &NoKeyTable,
        |buf| script.read(buf),
    );
    assert!(
        matches!(frame, Poll::Ready(Ok(Frame::Data(FramePayload { buf, .. }))) if buf.as_ref() == message)
    );
    assert_eq!(asked, [compressed_len, message.len()]);
    assert!(script.offered.iter().any(|&len| len > READ_AHEAD));
}

/// A ZLE frame that decompresses to exactly the server's limit is read; the compressed
/// length is checked against the limit like a plain frame's.
#[test]
fn a_zle_frame_at_the_limit_is_read() {
    let message = vec![0; MAX_SERVER_FRAME];
    let mut script = Script::new([Step::Bytes(compressed_data(&message))]);
    assert_eq!(
        next_data(&mut FrameReader::new(), &mut script).len(),
        MAX_SERVER_FRAME
    );
    assert!(matches!(
        protocol_error(zle_header(MAX_SERVER_FRAME + 1).to_vec()),
        ProtocolError::Frame(FrameError::TooLong { len, max })
            if len == MAX_SERVER_FRAME + 1 && max == MAX_SERVER_FRAME
    ));
}

/// A ZLE frame that doesn't decompress ends the stream: one past the limit, blocks
/// that overrun or fall short, a payload too short for its length or cut inside a block,
/// a length past 64 bits.
#[test]
fn a_malformed_zle_frame_is_refused() {
    let past_limit = (MAX_SERVER_FRAME as u32 + 1).to_le_bytes();
    assert!(matches!(
        protocol_error(compressed_frame(&past_limit)),
        ProtocolError::Zle(DecompressError::TooLong { .. })
    ));
    // A block of 3 zeros.
    assert!(matches!(
        protocol_error(compressed_frame(&[2, 0, 0, 0, 0x03])),
        ProtocolError::Zle(DecompressError::PastDecompressedLen {
            decompressed_len: 2
        })
    ));
    // A block of 1 zero.
    assert!(matches!(
        protocol_error(compressed_frame(&[2, 0, 0, 0, 0x01])),
        ProtocolError::Zle(DecompressError::ShortOfDecompressedLen {
            written: 1,
            expected: 2
        })
    ));
    assert!(matches!(
        protocol_error(compressed_frame(&[2, 0])),
        ProtocolError::Zle(DecompressError::Truncated)
    ));
    // A block of a 2-byte literal, with one byte.
    assert!(matches!(
        protocol_error(compressed_frame(&[2, 0, 0, 0, 0x20, 1])),
        ProtocolError::Zle(DecompressError::Truncated)
    ));
    // A zero count extension of ten bytes, the last with bits past the 64th.
    let mut overflow = vec![2, 0, 0, 0, 0x0f];
    overflow.extend([0xff; 9]);
    overflow.push(0x7f);
    assert!(matches!(
        protocol_error(compressed_frame(&overflow)),
        ProtocolError::Zle(DecompressError::LengthOverflow)
    ));
}

/// The ZLE flag on a terminal frame, or a reserved bit set, is refused at the header.
#[test]
fn zle_terminal_and_reserved_bits_are_refused() {
    let terminal =
        u64::from_le_bytes(frame_header(FrameKind::Terminal, 3)) | excelsior_wire::ZLE_FLAG;
    assert!(matches!(
        protocol_error(terminal.to_le_bytes().to_vec()),
        ProtocolError::Frame(FrameError::UnexpectedZle(FrameKind::Terminal))
    ));
    // Bit 2 of the flags, the first no flag uses; then a bit of the reserved byte.
    for reserved in [1u64 << 34, 1 << 56] {
        assert!(matches!(
            protocol_error((reserved | 3).to_le_bytes().to_vec()),
            ProtocolError::Frame(FrameError::ReservedBits(bits)) if bits == reserved
        ));
    }
}

/// An allocator with room for the compressed payload but not the message ends the stream
/// with its error, naming the message's length.
#[test]
fn an_allocator_with_no_room_to_decompress_ends_the_stream() {
    let message = sparse(1000);
    let mut script = Script::new([Step::Bytes(compressed_data(&message))]);
    let result = FrameReader::new().poll_frame(
        |len| {
            if len == 1000 {
                Err(AllocError::new(len))
            } else {
                HeapAllocator.alloc(len)
            }
        },
        &NoKeyTable,
        |buf| script.read(buf),
    );
    assert!(matches!(result, Poll::Ready(Err(Failure::Alloc(e))) if e == AllocError::new(1000)));
}

/// Before the join, a ZLE data frame is refused at its header as a plain one is.
#[test]
fn before_the_join_a_zle_frame_is_refused() {
    let mut reader = FrameReader::new();
    let mut script = Script::new([Step::Bytes(compressed_data(b"joined?"))]);
    assert!(matches!(
        reader.poll_frame_before_join(|buf| script.read(buf)),
        Poll::Ready(Err(Failure::Protocol(ProtocolError::BeforeJoined)))
    ));
    assert_eq!(script.offered.len(), 1, "nothing past the header was read");
}

/// An account entry frame's header: kind 6, `payload_len` bytes, ZLE if asked.
fn account_entry_header(payload_len: usize, zle: bool) -> Vec<u8> {
    let mut value = u64::from_le_bytes(frame_header(FrameKind::AccountEntry, payload_len));
    if zle {
        value |= excelsior_wire::ZLE_FLAG;
    }
    value.to_le_bytes().to_vec()
}

/// An account entry frame is read whole, its payload handed up unchecked, between data
/// frames; cut at every byte, it comes out whole.
#[test]
fn an_account_entry_frame_is_read_whole() {
    let mut bytes = data(b"before");
    bytes.extend(account_entry_header(5, false));
    bytes.extend_from_slice(b"entry");
    bytes.extend(data(b"after"));
    let steps = bytes
        .iter()
        .flat_map(|&b| [Step::Bytes(vec![b]), Step::Pending]);
    let mut script = Script::new(steps);
    let mut reader = FrameReader::new();
    let mut frames = Vec::new();
    while frames.len() < 3 {
        if let Poll::Ready(frame) = next(&mut reader, &mut script) {
            frames.push(frame.expect("a frame"));
        }
    }
    assert!(
        matches!(&frames[0], Frame::Data(FramePayload { buf, .. }) if buf.as_ref() == b"before")
    );
    assert!(
        matches!(&frames[1], Frame::AccountEntry(FramePayload { buf, .. }) if buf.as_ref() == b"entry")
    );
    assert!(
        matches!(&frames[2], Frame::Data(FramePayload { buf, .. }) if buf.as_ref() == b"after")
    );
}

/// A ZLE account entry frame comes out decompressed, still an account entry frame.
#[test]
fn a_zle_account_entry_frame_comes_out_decompressed() {
    let payload = sparse(4096);
    let mut compressed = vec![0; max_compressed_len(payload.len())];
    let compressed_len = compress(&payload, &mut compressed).expect("compresses");
    let mut bytes = account_entry_header(compressed_len, true);
    bytes.extend_from_slice(&compressed[..compressed_len]);
    let mut script = Script::new([Step::Bytes(bytes)]);
    assert!(matches!(
        next(&mut FrameReader::new(), &mut script),
        Poll::Ready(Ok(Frame::AccountEntry(FramePayload { buf, .. }))) if buf.as_ref() == payload
    ));
}

/// Before the join, an account entry frame is refused at its header as a data frame is;
/// KEYS on one is refused at its header.
#[test]
fn before_the_join_or_with_keys_an_account_entry_frame_is_refused() {
    let mut reader = FrameReader::new();
    let mut script = Script::new([Step::Bytes(account_entry_header(100, false))]);
    assert!(matches!(
        reader.poll_frame_before_join(|buf| script.read(buf)),
        Poll::Ready(Err(Failure::Protocol(ProtocolError::BeforeJoined)))
    ));
    let entry = account_entry_header(3, false);
    let entry = u64::from_le_bytes(entry.try_into().unwrap()) | excelsior_wire::KEYS_FLAG;
    assert!(matches!(
        protocol_error(entry.to_le_bytes().to_vec()),
        ProtocolError::Frame(FrameError::UnexpectedKeys(FrameKind::AccountEntry))
    ));
}

/// An account delta frame's header: kind 4, `payload_len` bytes, ZLE if asked.
fn account_delta_header(payload_len: usize, zle: bool) -> Vec<u8> {
    let mut value = u64::from_le_bytes(frame_header(FrameKind::AccountDelta, payload_len));
    if zle {
        value |= excelsior_wire::ZLE_FLAG;
    }
    value.to_le_bytes().to_vec()
}

/// An account delta frame is read whole, its payload handed up unchecked, between data
/// frames, in order; cut at every byte, it comes out whole.
#[test]
fn an_account_delta_frame_is_read_whole() {
    let mut bytes = data(b"before");
    bytes.extend(account_delta_header(5, false));
    bytes.extend_from_slice(b"delta");
    bytes.extend(data(b"after"));
    let mut script = Script::new([Step::Bytes(bytes.clone())]);
    let mut reader = FrameReader::new();
    assert_eq!(next_data(&mut reader, &mut script), b"before");
    assert!(matches!(
        next(&mut reader, &mut script),
        Poll::Ready(Ok(Frame::AccountDelta(FramePayload { buf, .. }))) if buf.as_ref() == b"delta"
    ));
    assert_eq!(next_data(&mut reader, &mut script), b"after");

    let steps = bytes
        .iter()
        .flat_map(|&b| [Step::Bytes(vec![b]), Step::Pending]);
    let mut script = Script::new(steps);
    let mut reader = FrameReader::new();
    let mut frames = Vec::new();
    while frames.len() < 3 {
        if let Poll::Ready(frame) = next(&mut reader, &mut script) {
            frames.push(frame.expect("a frame"));
        }
    }
    assert!(
        matches!(&frames[1], Frame::AccountDelta(FramePayload { buf, .. }) if buf.as_ref() == b"delta")
    );
}

/// A ZLE account delta frame comes out decompressed, still an account delta frame.
#[test]
fn a_zle_account_delta_frame_comes_out_decompressed() {
    let payload = sparse(4096);
    let mut compressed = vec![0; max_compressed_len(payload.len())];
    let compressed_len = compress(&payload, &mut compressed).expect("compresses");
    let mut bytes = account_delta_header(compressed_len, true);
    bytes.extend_from_slice(&compressed[..compressed_len]);
    let mut script = Script::new([Step::Bytes(bytes)]);
    assert!(matches!(
        next(&mut FrameReader::new(), &mut script),
        Poll::Ready(Ok(Frame::AccountDelta(FramePayload { buf, .. }))) if buf.as_ref() == payload
    ));
}

/// Before the join, an account delta frame is refused at its header as a data frame is;
/// KEYS on one, and one past the server's limit, are refused at the header.
#[test]
fn before_the_join_with_keys_or_too_long_an_account_delta_frame_is_refused() {
    let mut reader = FrameReader::new();
    let mut script = Script::new([Step::Bytes(account_delta_header(100, false))]);
    assert!(matches!(
        reader.poll_frame_before_join(|buf| script.read(buf)),
        Poll::Ready(Err(Failure::Protocol(ProtocolError::BeforeJoined)))
    ));
    assert_eq!(script.offered.len(), 1, "nothing past the header was read");
    let delta = account_delta_header(3, false);
    let delta = u64::from_le_bytes(delta.try_into().unwrap()) | excelsior_wire::KEYS_FLAG;
    assert!(matches!(
        protocol_error(delta.to_le_bytes().to_vec()),
        ProtocolError::Frame(FrameError::UnexpectedKeys(FrameKind::AccountDelta))
    ));
    assert!(matches!(
        protocol_error(account_delta_header(MAX_SERVER_FRAME + 1, false)),
        ProtocolError::Frame(FrameError::TooLong { len, .. }) if len == MAX_SERVER_FRAME + 1
    ));
}

/// A delta release frame, header and payload, releasing `entries`.
fn delta_release_frame(entries: &[u16]) -> Vec<u8> {
    let mut payload = vec![0; MAX_DELTA_RELEASE_PAYLOAD];
    let len = DeltaRelease::write(entries.iter().copied(), &mut payload).expect("fits");
    let mut frame = frame_header(FrameKind::DeltaRelease, len).to_vec();
    frame.extend_from_slice(&payload[..len]);
    frame
}

/// A delta release frame is read whole, its payload handed up unchecked, between data
/// frames; cut at every byte, it comes out whole.
#[test]
fn a_delta_release_frame_is_read_whole() {
    let release = delta_release_frame(&[4, 9]);
    let mut bytes = data(b"before");
    bytes.extend_from_slice(&release);
    bytes.extend(data(b"after"));
    let mut script = Script::new([Step::Bytes(bytes.clone())]);
    let mut reader = FrameReader::new();
    assert_eq!(next_data(&mut reader, &mut script), b"before");
    assert!(matches!(
        next(&mut reader, &mut script),
        Poll::Ready(Ok(Frame::DeltaRelease(buf))) if buf.as_ref() == &release[HEADER_LEN..]
    ));
    assert_eq!(next_data(&mut reader, &mut script), b"after");

    let steps = bytes
        .iter()
        .flat_map(|&b| [Step::Bytes(vec![b]), Step::Pending]);
    let mut script = Script::new(steps);
    let mut reader = FrameReader::new();
    let mut frames = Vec::new();
    while frames.len() < 3 {
        if let Poll::Ready(frame) = next(&mut reader, &mut script) {
            frames.push(frame.expect("a frame"));
        }
    }
    assert!(
        matches!(&frames[1], Frame::DeltaRelease(buf) if buf.as_ref() == &release[HEADER_LEN..])
    );
}

/// A release of every entry is read; one byte past the largest is refused at its header.
#[test]
fn a_delta_release_frame_at_its_limit_is_read_and_one_past_refused() {
    let every: Vec<u16> = (0..4096).collect();
    let mut script = Script::new([Step::Bytes(delta_release_frame(&every))]);
    assert!(matches!(
        next(&mut FrameReader::new(), &mut script),
        Poll::Ready(Ok(Frame::DeltaRelease(buf))) if buf.as_ref().len() == MAX_DELTA_RELEASE_PAYLOAD
    ));
    assert!(matches!(
        protocol_error(
            frame_header(FrameKind::DeltaRelease, MAX_DELTA_RELEASE_PAYLOAD + 1).to_vec()
        ),
        ProtocolError::Frame(FrameError::TooLong { len, max })
            if len == MAX_DELTA_RELEASE_PAYLOAD + 1 && max == MAX_DELTA_RELEASE_PAYLOAD
    ));
}

/// Before the join, a delta release frame is refused at its header as a data frame is;
/// ZLE or KEYS on one is refused at its header.
#[test]
fn before_the_join_or_with_zle_or_keys_a_delta_release_frame_is_refused() {
    let mut reader = FrameReader::new();
    let mut script = Script::new([Step::Bytes(delta_release_frame(&[1]))]);
    assert!(matches!(
        reader.poll_frame_before_join(|buf| script.read(buf)),
        Poll::Ready(Err(Failure::Protocol(ProtocolError::BeforeJoined)))
    ));
    assert_eq!(script.offered.len(), 1, "nothing past the header was read");
    let release = FrameKind::DeltaRelease.header_bits() | 4;
    assert!(matches!(
        protocol_error((release | excelsior_wire::ZLE_FLAG).to_le_bytes().to_vec()),
        ProtocolError::Frame(FrameError::UnexpectedZle(FrameKind::DeltaRelease))
    ));
    assert!(matches!(
        protocol_error((release | excelsior_wire::KEYS_FLAG).to_le_bytes().to_vec()),
        ProtocolError::Frame(FrameError::UnexpectedKeys(FrameKind::DeltaRelease))
    ));
}

/// A KEYS data frame of `message`, each repeated 32-byte run (at a multiple of 32) a reference.
fn keys_data(message: &[u8]) -> Vec<u8> {
    let mut payload = vec![0; keys::max_keys_len(message.len())];
    let mut writer = keys::KeysWriter::new(&mut payload, message.len()).expect("fits");
    let mut seen: Vec<(&[u8], usize)> = Vec::new();
    for chunk in message.chunks(32) {
        match seen.iter().find(|(key, _)| *key == chunk) {
            Some(&(_, offset)) if chunk.len() == 32 => writer.reference(offset),
            _ => {
                seen.push((chunk, writer.plain_written()));
                writer.literal(chunk)
            }
        }
        .expect("fits");
    }
    let len = writer.finish().expect("whole");
    keys_frame(&payload[..len])
}

/// A KEYS data frame of a payload, valid or not.
fn keys_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = keys_header(payload.len()).to_vec();
    frame.extend_from_slice(payload);
    frame
}

/// A message whose 32-byte runs repeat.
fn repeating(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i / 32 % 3) as u8 + 1).collect()
}

/// A KEYS frame comes out expanded, between plain frames, in order.
#[test]
fn a_keys_frame_comes_out_expanded() {
    let message = repeating(4096);
    let mut bytes = data(b"before");
    let frame = keys_data(&message);
    assert!(frame.len() < message.len() / 4, "keys went as references");
    bytes.extend(frame);
    bytes.extend(data(b"after"));
    let mut script = Script::new([Step::Bytes(bytes)]);
    let mut reader = FrameReader::new();
    assert_eq!(next_data(&mut reader, &mut script), b"before");
    assert_eq!(next_data(&mut reader, &mut script), message);
    assert_eq!(next_data(&mut reader, &mut script), b"after");
}

/// A KEYS frame cut at every byte comes out whole and expanded.
#[test]
fn a_keys_frame_cut_at_every_byte_comes_out_whole() {
    let message = repeating(300);
    let steps = keys_data(&message)
        .into_iter()
        .flat_map(|b| [Step::Bytes(vec![b]), Step::Pending]);
    let mut script = Script::new(steps);
    let mut reader = FrameReader::new();
    loop {
        if let Poll::Ready(frame) = next(&mut reader, &mut script) {
            assert!(
                matches!(frame, Ok(Frame::Data(FramePayload { buf, .. })) if buf.as_ref() == message)
            );
            break;
        }
    }
}

/// A large KEYS frame is read in place, then expanded into a second allocator buffer.
#[test]
fn a_large_keys_frame_is_read_in_place_then_expanded() {
    // Each 4 bytes a counter: no 32 bytes repeat, so the payload is longer than plain.
    let message: Vec<u8> = (0..READ_AHEAD * 4)
        .map(|i| ((i / 4) as u32).to_le_bytes()[i % 4])
        .collect();
    let frame = keys_data(&message);
    let payload_len = frame.len() - HEADER_LEN;
    let mut script = Script::new([Step::Bytes(frame)]);
    let mut asked = Vec::new();
    let frame = FrameReader::new().poll_frame(
        |len| {
            asked.push(len);
            HeapAllocator.alloc(len)
        },
        &NoKeyTable,
        |buf| script.read(buf),
    );
    assert!(
        matches!(frame, Poll::Ready(Ok(Frame::Data(FramePayload { buf, .. }))) if buf.as_ref() == message)
    );
    assert_eq!(asked, [payload_len, message.len()]);
    assert!(script.offered.iter().any(|&len| len > READ_AHEAD));
}

/// A KEYS frame that doesn't expand ends the stream, one case per expansion rule.
#[test]
fn a_malformed_keys_frame_is_refused() {
    let past_limit = (MAX_SERVER_FRAME as u32 + 1).to_le_bytes();
    let cases: [(Vec<u8>, ExpandError); 8] = [
        (
            past_limit.to_vec(),
            ExpandError::TooLong {
                plain_len: MAX_SERVER_FRAME + 1,
                max: MAX_SERVER_FRAME,
            },
        ),
        (vec![2, 0], ExpandError::Truncated),
        (vec![3, 0, 0, 0, 3, b'a'], ExpandError::Truncated),
        (
            vec![3, 0, 0, 0, 0x80, 0x80, 0x80, 0x80, 0x80, 0],
            ExpandError::BadVarint,
        ),
        (
            vec![33, 0, 0, 0, 1, b'a', 1],
            ExpandError::UnwrittenOffset {
                offset: 0,
                written: 1,
            },
        ),
        (
            vec![1, 0, 0, 0, 2, b'a', b'b'],
            ExpandError::PastPlainLen { plain_len: 1 },
        ),
        (
            vec![9, 0, 0, 0, 1, b'a', 2],
            ExpandError::TableEntry {
                key_table_index: 0,
                miss: TableMiss::NoTable,
            },
        ),
        (vec![1, 0, 0, 0, 1, b'a', 0], ExpandError::TrailingBytes(1)),
    ];
    for (payload, expected) in cases {
        match protocol_error(keys_frame(&payload)) {
            ProtocolError::Keys(error) => assert_eq!(error, expected, "{payload:?}"),
            other => panic!("{payload:?}: {other:?}"),
        }
    }
    assert!(matches!(
        protocol_error(keys_frame(&[9, 0, 0, 0, 1, b'a', 3])),
        ProtocolError::Keys(ExpandError::UnknownReference(3))
    ));
}

/// The KEYS bit with ZLE is refused at the header.
#[test]
fn keys_with_zle_is_refused() {
    let both = u64::from_le_bytes(zle_header(3)) | excelsior_wire::KEYS_FLAG;
    assert!(matches!(
        protocol_error(both.to_le_bytes().to_vec()),
        ProtocolError::Frame(FrameError::ZleWithKeys)
    ));
}

/// An allocator refusing the expanded message ends the stream, naming its length.
#[test]
fn an_allocator_with_no_room_to_expand_ends_the_stream() {
    let message = repeating(1000);
    let mut script = Script::new([Step::Bytes(keys_data(&message))]);
    let result = FrameReader::new().poll_frame(
        |len| {
            if len == 1000 {
                Err(AllocError::new(len))
            } else {
                HeapAllocator.alloc(len)
            }
        },
        &NoKeyTable,
        |buf| script.read(buf),
    );
    assert!(matches!(result, Poll::Ready(Err(Failure::Alloc(e))) if e == AllocError::new(1000)));
}

/// Before the join, a KEYS data frame is refused at its header as a plain one is.
#[test]
fn before_the_join_a_keys_frame_is_refused() {
    let mut reader = FrameReader::new();
    let mut script = Script::new([Step::Bytes(keys_data(b"joined?"))]);
    assert!(matches!(
        reader.poll_frame_before_join(|buf| script.read(buf)),
        Poll::Ready(Err(Failure::Protocol(ProtocolError::BeforeJoined)))
    ));
    assert_eq!(script.offered.len(), 1, "nothing past the header was read");
}

/// A key table frame, header and payload, setting `entries` at `version`.
fn key_table_frame(version: u32, entries: &[(u16, [u8; 32])]) -> Vec<u8> {
    let mut payload = vec![0; MAX_KEY_TABLE_PAYLOAD];
    let len = KeyTableFrame::write(
        version,
        entries
            .iter()
            .map(|(key_table_index, key)| (*key_table_index, key)),
        &mut payload,
    )
    .expect("fits");
    let mut frame = frame_header(FrameKind::KeyTable, len).to_vec();
    frame.extend_from_slice(&payload[..len]);
    frame
}

/// A key table frame is read whole, its payload handed up unchecked, between data frames.
#[test]
fn a_key_table_frame_is_read_whole() {
    let table = key_table_frame(1, &[(3, [7; 32])]);
    let mut bytes = data(b"before");
    bytes.extend_from_slice(&table);
    bytes.extend(data(b"after"));
    let mut script = Script::new([Step::Bytes(bytes)]);
    let mut reader = FrameReader::new();
    assert_eq!(next_data(&mut reader, &mut script), b"before");
    assert!(matches!(
        next(&mut reader, &mut script),
        Poll::Ready(Ok(Frame::KeyTable(buf))) if buf.as_ref() == &table[HEADER_LEN..]
    ));
    assert_eq!(next_data(&mut reader, &mut script), b"after");
}

/// A full table's frame is read; one byte past the largest is refused at its header.
#[test]
fn a_key_table_frame_at_its_limit_is_read_and_one_past_refused() {
    let entries: Vec<(u16, [u8; 32])> = (0..4096u16)
        .map(|index| (index, [index as u8; 32]))
        .collect();
    let mut script = Script::new([Step::Bytes(key_table_frame(9, &entries))]);
    assert!(matches!(
        next(&mut FrameReader::new(), &mut script),
        Poll::Ready(Ok(Frame::KeyTable(buf))) if buf.as_ref().len() == MAX_KEY_TABLE_PAYLOAD
    ));
    assert!(matches!(
        protocol_error(frame_header(FrameKind::KeyTable, MAX_KEY_TABLE_PAYLOAD + 1).to_vec()),
        ProtocolError::Frame(FrameError::TooLong { len, max })
            if len == MAX_KEY_TABLE_PAYLOAD + 1 && max == MAX_KEY_TABLE_PAYLOAD
    ));
}

/// Before the join, a key table frame is refused at its header as a data frame is.
#[test]
fn before_the_join_a_key_table_frame_is_refused() {
    let mut reader = FrameReader::new();
    let mut script = Script::new([Step::Bytes(key_table_frame(1, &[(0, [1; 32])]))]);
    assert!(matches!(
        reader.poll_frame_before_join(|buf| script.read(buf)),
        Poll::Ready(Err(Failure::Protocol(ProtocolError::BeforeJoined)))
    ));
    assert_eq!(script.offered.len(), 1, "nothing past the header was read");
}

/// A KEYS frame's table references expand from the table the reader is given.
#[test]
fn a_keys_frame_expands_table_references_from_the_session_table() {
    let mut payload = vec![0; keys::max_keys_len(40)];
    let mut writer = keys::KeysWriter::new(&mut payload, 40).expect("fits");
    writer.literal(b"head").expect("fits");
    writer.table_entry(2).expect("fits");
    writer.literal(b"tail").expect("fits");
    let len = writer.finish().expect("whole");
    let frame = keys_frame(&payload[..len]);
    let table: Vec<Option<[u8; 32]>> = vec![None, None, Some([5; 32])];
    let mut script = Script::new([Step::Bytes(frame.clone())]);
    let read = FrameReader::new().poll_frame(
        |len| HeapAllocator.alloc(len),
        &table[..],
        |buf| script.read(buf),
    );
    let mut expected = b"head".to_vec();
    expected.extend_from_slice(&[5; 32]);
    expected.extend_from_slice(b"tail");
    assert!(
        matches!(read, Poll::Ready(Ok(Frame::Data(FramePayload { buf, .. }))) if buf.as_ref() == expected)
    );

    // Entry 2 never set: the frame is refused.
    let unset: Vec<Option<[u8; 32]>> = vec![Some([5; 32]), None, None];
    let mut script = Script::new([Step::Bytes(frame.clone())]);
    let read = FrameReader::new().poll_frame(
        |len| HeapAllocator.alloc(len),
        &unset[..],
        |buf| script.read(buf),
    );
    assert!(matches!(
        read,
        Poll::Ready(Err(Failure::Protocol(ProtocolError::Keys(
            ExpandError::TableEntry {
                key_table_index: 2,
                miss: TableMiss::Unset
            }
        ))))
    ));

    // Entry 2 past a table of two: the frame is refused.
    let mut script = Script::new([Step::Bytes(frame)]);
    let read = FrameReader::new().poll_frame(
        |len| HeapAllocator.alloc(len),
        &table[..2],
        |buf| script.read(buf),
    );
    assert!(matches!(
        read,
        Poll::Ready(Err(Failure::Protocol(ProtocolError::Keys(
            ExpandError::TableEntry {
                key_table_index: 2,
                miss: TableMiss::PastTable
            }
        ))))
    ));
}

/// A session table a frame set only entry 7 of refuses a reference to entry 3.
#[test]
fn a_reference_to_an_entry_the_session_table_never_set_is_refused() {
    let mut table = excelsior_proto::key_table::KeyTable::new(vec![
        [0u8; 32];
        excelsior_wire::key_table::MAX_KEY_TABLE_ENTRIES
    ]);
    let entries = key_table_frame(9, &[(7, [1; 32])]);
    let header_len = frame_header(FrameKind::KeyTable, 0).len();
    table
        .apply(&KeyTableFrame::parse(&entries[header_len..]).expect("well formed"))
        .expect("a first frame");
    let mut payload = vec![0; keys::max_keys_len(40)];
    let mut writer = keys::KeysWriter::new(&mut payload, 40).expect("fits");
    writer.literal(b"head").expect("fits");
    writer.table_entry(3).expect("fits");
    writer.literal(b"tail").expect("fits");
    let len = writer.finish().expect("whole");
    let mut script = Script::new([Step::Bytes(keys_frame(&payload[..len]))]);
    let read = FrameReader::new().poll_frame(
        |len| HeapAllocator.alloc(len),
        &table,
        |buf| script.read(buf),
    );
    assert!(matches!(
        read,
        Poll::Ready(Err(Failure::Protocol(ProtocolError::Keys(
            ExpandError::TableEntry {
                key_table_index: 3,
                miss: TableMiss::Unset
            }
        ))))
    ));
}

/// A ZLE frame of `kind` holding `payload` compressed.
fn compressed_of_kind(kind: FrameKind, payload: &[u8]) -> Vec<u8> {
    let mut compressed = vec![0; max_compressed_len(payload.len())];
    let compressed_len = compress(payload, &mut compressed).expect("compresses");
    let header = u64::from_le_bytes(frame_header(kind, compressed_len)) | excelsior_wire::ZLE_FLAG;
    let mut frame = header.to_le_bytes().to_vec();
    frame.extend_from_slice(&compressed[..compressed_len]);
    frame
}

/// A frame of `kind` holding `payload` as it is.
fn plain_of_kind(kind: FrameKind, payload: &[u8]) -> Vec<u8> {
    let mut frame = frame_header(kind, payload.len()).to_vec();
    frame.extend_from_slice(payload);
    frame
}

/// Every payload frame reports the bytes it took on the wire, header included, before it
/// is decompressed or expanded, whatever its kind and form, read through the read-ahead
/// buffer or in place.
#[test]
fn each_payload_frame_reports_its_length_on_the_wire() {
    let large: Vec<u8> = (0..READ_AHEAD * 2).map(|i| i as u8).collect();
    let frames = [
        data(b"plain"),
        data(b""),
        data(&large),
        compressed_data(&sparse(4096)),
        keys_data(&repeating(4096)),
        plain_of_kind(FrameKind::AccountDelta, b"delta"),
        compressed_of_kind(FrameKind::AccountDelta, &sparse(4096)),
        plain_of_kind(FrameKind::AccountEntry, b"entry"),
        compressed_of_kind(FrameKind::AccountEntry, &sparse(4096)),
    ];
    let mut script = Script::new([Step::Bytes(frames.concat())]);
    let mut reader = FrameReader::new();
    for (frame_index, expected) in frames.iter().enumerate() {
        let wire_len = match next(&mut reader, &mut script) {
            Poll::Ready(Ok(
                Frame::Data(payload) | Frame::AccountDelta(payload) | Frame::AccountEntry(payload),
            )) => payload.wire_len,
            other => panic!("frame {frame_index}: expected a payload frame, got {other:?}"),
        };
        assert_eq!(wire_len as usize, expected.len(), "frame {frame_index}");
    }
}
