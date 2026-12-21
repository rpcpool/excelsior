use super::*;

/// Bytes of the word the compressor compares with zero at a time.
const WORD: usize = 8;

/// Compresses a payload into a buffer of exactly [`max_compressed_len`].
///
/// # Arguments
///
/// * `payload` - The bytes.
///
/// # Returns
///
/// The compressed bytes.
fn compressed(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0xEE; max_compressed_len(payload.len())];
    let len = compress(payload, &mut out).expect("compresses");
    out.truncate(len);
    out
}

/// Decompresses a compressed payload into a fresh buffer.
///
/// # Arguments
///
/// * `bytes` - The compressed payload.
///
/// # Returns
///
/// The plain payload, or why it isn't one.
fn decompressed(bytes: &[u8]) -> Result<Vec<u8>, DecompressError> {
    let compressed = ZlePayload::parse(bytes)?;
    // Garbage, so a byte the decompressing skips shows.
    let mut dst = vec![0xAB; compressed.decompressed_len()];
    compressed.decompress_into(&mut dst)?;
    Ok(dst)
}

/// Asserts a payload round-trips and stays within its bound.
///
/// # Arguments
///
/// * `payload` - The bytes.
///
/// # Returns
///
/// The compressed length.
fn round_trip(payload: &[u8]) -> usize {
    let bytes = compressed(payload);
    assert!(bytes.len() <= max_compressed_len(payload.len()));
    assert_eq!(decompressed(&bytes).as_deref(), Ok(payload));
    bytes.len()
}

/// Returns the compressed length of a payload kept whole, as one literal block.
///
/// # Arguments
///
/// * `payload_len` - The payload's length, from 15 to 141 bytes: a header and a one-byte
///   length extension.
///
/// # Returns
///
/// `decompressed_len`, the block's header and extension, and the payload.
fn kept_whole(payload_len: usize) -> usize {
    assert!((15..15 + 127).contains(&payload_len));
    DECOMPRESSED_LEN_BYTES + 2 + payload_len
}

/// A deterministic payload of `len` bytes, with zero runs of every length and alignment
/// between non-zero bytes.
///
/// # Arguments
///
/// * `len` - Its length.
/// * `seed` - Picks the pattern.
///
/// # Returns
///
/// The bytes.
fn patterned(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let mut next = move || {
        // xorshift64: deterministic and good enough to vary the pattern.
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let mut payload = Vec::with_capacity(len);
    while payload.len() < len {
        let zeros = (next() % 70) as usize;
        let dense = (next() % 20) as usize;
        payload.extend(std::iter::repeat_n(0, zeros));
        payload.extend((0..dense).map(|_| (next() as u8) | 1));
    }
    payload.truncate(len);
    payload
}

/// The layout: `decompressed_len`, then zle's blocks, each a header (literal length high,
/// zero count low), its extensions and its literal.
#[test]
fn layout() {
    // | 1 1 1 1 1 0 0 0 | 0 0 0 0 0 0 0 0 | 0 0 0 0 0 0 0 0 | 0 2 2 2 2 2 2 2 |
    let payload = [&[1u8; 5][..], &[0; 20], &[2; 7]].concat();
    assert_eq!(
        compressed(&payload),
        [
            // decompressed_len 32
            32, 0, 0, 0, //
            // block 1: an 8-byte literal (the word with 3 zeros), then 15 + 1 = 16 zeros
            0x8f, 1, 1, 1, 1, 1, 0, 0, 0, 0x01, //
            // block 2: an 8-byte literal (the word with 1 zero), no zeros
            0x80, 0, 2, 2, 2, 2, 2, 2, 2,
        ]
    );
}

/// The example of `PROTOCOL.md`, "ZLE frames": 8 bytes of `07`, 24 zeros, `09 09 09`.
#[test]
fn protocol_example() {
    let payload = [&[7u8; 8][..], &[0; 24], &[9; 3]].concat();
    assert_eq!(
        compressed(&payload),
        [
            // decompressed_len 35
            0x23, 0, 0, 0, //
            // an 8-byte literal, then 15 + 9 = 24 zeros
            0x8f, 7, 7, 7, 7, 7, 7, 7, 7, 0x09, //
            // a 3-byte literal, no zeros
            0x30, 9, 9, 9,
        ]
    );
    assert_eq!(decompressed(&compressed(&payload)), Ok(payload));
}

/// [`MAX_OVERHEAD`] is what [`zle::compress_bound`] adds, plus `decompressed_len`.
#[test]
fn bound_is_zles() {
    for len in [0, 1, 15, 1000, MAX_SERVER_FRAME] {
        assert_eq!(
            max_compressed_len(len),
            DECOMPRESSED_LEN_BYTES + zle::compress_bound(len)
        );
    }
}

/// An empty payload compresses to its length alone, and decompresses back.
#[test]
fn empty_payload() {
    assert_eq!(compressed(&[]), [0, 0, 0, 0]);
    assert_eq!(decompressed(&[0, 0, 0, 0]), Ok(vec![]));
}

/// Which zeros are left out: whole aligned words in runs of at least two; one zero word,
/// a misaligned run, or zeros in the trailing partial word stay in a literal.
#[test]
fn which_zeros() {
    // Exactly `MIN_ZERO_WORDS`, aligned: dropped. A block of 8 literal bytes and 16
    // zeros (15 in the header, 1 in an extension), then one of 8 literal bytes.
    let payload = [&[1u8; 8][..], &[0; MIN_ZERO_WORDS * WORD], &[1; 8]].concat();
    assert_eq!(
        round_trip(&payload),
        DECOMPRESSED_LEN_BYTES + 1 + 8 + 1 + 1 + 8
    );
    // One zero word: kept.
    let payload = [&[1u8; 8][..], &[0; WORD], &[1; 8]].concat();
    assert_eq!(round_trip(&payload), kept_whole(24));
    // 16 zeros starting at byte 1: only one whole word is zero, so all are kept.
    let payload = [&[1u8][..], &[0; 16], &[1; 7]].concat();
    assert_eq!(round_trip(&payload), kept_whole(24));
    // Zeros in the partial word at the end: kept, however many.
    let payload = [&[1u8; 8][..], &[0; 2 * WORD - 1]].concat();
    assert_eq!(round_trip(&payload), kept_whole(23));
    // All zeros: one block with no literal.
    assert_eq!(compressed(&[0; 64]), [64, 0, 0, 0, 0x0f, 64 - 15]);
}

/// A run past 127 zeros takes a multi-byte extension, up to the longest payload.
#[test]
fn long_runs() {
    let payload = [&[1u8; 8][..], &vec![0; 1 << 20], &[2]].concat();
    let bytes = compressed(&payload);
    // A block of 8 literal bytes and 2²⁰ zeros (2²⁰ - 15 takes three LEB128 bytes),
    // then one of the last byte.
    assert_eq!(bytes.len(), DECOMPRESSED_LEN_BYTES + 1 + 8 + 3 + 1 + 1);
    assert_eq!(decompressed(&bytes).as_deref(), Ok(&payload[..]));
}

/// Compression many payloads of varied patterns round-trips, and stays within the bound.
#[test]
fn patterns_round_trip() {
    for seed in 1..200u64 {
        let len = (seed as usize * 37) % 3000;
        round_trip(&patterned(len, seed));
    }
}

/// The worst cases for the bound: no zeros at all, and dense words alternating with the
/// shortest runs left out, never pass [`max_compressed_len`].
#[test]
fn worst_case_overhead() {
    for len in [1, 14, 15, 16, 142, 143, 1 << 14, (1 << 14) + 15] {
        round_trip(&vec![7; len]);
    }
    let mut payload = Vec::new();
    for _ in 0..100 {
        payload.extend([0; MIN_ZERO_WORDS * WORD]);
        payload.extend([1; WORD]);
    }
    assert!(round_trip(&payload) < payload.len());
}

/// The output buffer exactly [`max_compressed_len`] is enough; one byte shorter is
/// refused, with nothing written.
#[test]
fn output_buffer_bounds() {
    let payload = [5u8; 100];
    let mut out = vec![0; max_compressed_len(100)];
    assert_eq!(
        compress(&payload, &mut out),
        Ok(DECOMPRESSED_LEN_BYTES + 2 + 100)
    );
    let mut out = vec![0xEE; max_compressed_len(100) - 1];
    assert_eq!(
        compress(&payload, &mut out),
        Err(CompressError::BufferTooShort {
            needed: max_compressed_len(100),
            got: max_compressed_len(100) - 1
        })
    );
    assert!(out.iter().all(|&byte| byte == 0xEE));
}

/// A payload of exactly [`MAX_SERVER_FRAME`] compresses and decompresses; one byte more
/// is refused.
#[test]
fn longest_payload() {
    let payload = vec![0u8; MAX_SERVER_FRAME];
    let bytes = compressed(&payload);
    assert_eq!(
        decompressed(&bytes).map(|plain| plain.len()),
        Ok(MAX_SERVER_FRAME)
    );
    drop((payload, bytes));
    let payload = vec![0u8; MAX_SERVER_FRAME + 1];
    let mut out = vec![0; max_compressed_len(MAX_SERVER_FRAME + 1)];
    assert_eq!(
        compress(&payload, &mut out),
        Err(CompressError::TooLong {
            len: MAX_SERVER_FRAME + 1,
            max: MAX_SERVER_FRAME
        })
    );
}

/// `decompressed_len` must be there whole, and at most [`MAX_SERVER_FRAME`], inclusive.
#[test]
fn decompressed_len_checks() {
    for cut in 0..DECOMPRESSED_LEN_BYTES {
        assert_eq!(
            ZlePayload::parse(&[0; DECOMPRESSED_LEN_BYTES][..cut]).map(|p| p.decompressed_len()),
            Err(DecompressError::Truncated)
        );
    }
    let at_max = (MAX_SERVER_FRAME as u32).to_le_bytes();
    assert_eq!(
        ZlePayload::parse(&at_max).map(|p| p.decompressed_len()),
        Ok(MAX_SERVER_FRAME)
    );
    let past = (MAX_SERVER_FRAME as u32 + 1).to_le_bytes();
    assert_eq!(
        ZlePayload::parse(&past).map(|p| p.decompressed_len()),
        Err(DecompressError::TooLong {
            len: MAX_SERVER_FRAME + 1,
            max: MAX_SERVER_FRAME
        })
    );
}

/// Blocks another compressor wrote decompress too: zle's own [`zle::compress`] leaves out
/// runs of 3 zeros anywhere.
#[test]
fn any_zle_blocks_decompress() {
    let payload = patterned(2000, 3);
    let mut bytes = vec![0; max_compressed_len(payload.len())];
    bytes[..DECOMPRESSED_LEN_BYTES].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    let written = zle::compress(&payload, &mut bytes[DECOMPRESSED_LEN_BYTES..]);
    bytes.truncate(DECOMPRESSED_LEN_BYTES + written);
    assert!(
        bytes.len() < compressed(&payload).len(),
        "more runs left out"
    );
    assert_eq!(decompressed(&bytes), Ok(payload));
}

/// Blocks that write past `decompressed_len`, by their zeros or by their literal, are
/// malformed, and so are blocks that end short of it; exactly filling it is fine.
#[test]
fn blocks_must_fill_exactly() {
    // A 2-byte literal, then 2 zeros.
    assert_eq!(
        decompressed(&[4, 0, 0, 0, 0x22, 1, 1]),
        Ok(vec![1, 1, 0, 0])
    );
    // 5 zeros.
    assert_eq!(
        decompressed(&[4, 0, 0, 0, 0x05]),
        Err(DecompressError::PastDecompressedLen {
            decompressed_len: 4
        })
    );
    // A 5-byte literal.
    assert_eq!(
        decompressed(&[4, 0, 0, 0, 0x50, 1, 1, 1, 1, 1]),
        Err(DecompressError::PastDecompressedLen {
            decompressed_len: 4
        })
    );
    // A 2-byte literal, then 1 zero.
    assert_eq!(
        decompressed(&[4, 0, 0, 0, 0x21, 1, 1]),
        Err(DecompressError::ShortOfDecompressedLen {
            written: 3,
            expected: 4
        })
    );
    assert_eq!(
        decompressed(&[4, 0, 0, 0]),
        Err(DecompressError::ShortOfDecompressedLen {
            written: 0,
            expected: 4
        })
    );
}

/// A literal or a length extension cut short is malformed, and so is an extension past
/// 64 bits.
#[test]
fn malformed_blocks() {
    // The header says a 2-byte literal, one byte follows.
    assert_eq!(
        decompressed(&[2, 0, 0, 0, 0x20, 1]),
        Err(DecompressError::Truncated)
    );
    // A literal extension announced, none follows.
    assert_eq!(
        decompressed(&[2, 0, 0, 0, 0xf0]),
        Err(DecompressError::Truncated)
    );
    // An extension whose continuation bit runs off the end.
    assert_eq!(
        decompressed(&[2, 0, 0, 0, 0x0f, 0x82]),
        Err(DecompressError::Truncated)
    );
    // Ten bytes whose last holds bits past the 64th.
    let mut overflow = vec![2, 0, 0, 0, 0x0f];
    overflow.extend([0xff; 9]);
    overflow.push(0x7f);
    assert_eq!(
        decompressed(&overflow),
        Err(DecompressError::LengthOverflow)
    );
}

/// A compressed payload cut at any byte is refused: cut inside a block it is truncated,
/// cut between two it falls short of `decompressed_len`.
#[test]
fn cut_at_every_byte() {
    let payload = patterned(500, 7);
    let bytes = compressed(&payload);
    for cut in 0..bytes.len() {
        assert!(
            decompressed(&bytes[..cut]).is_err(),
            "cut at {cut} of {} decompressed",
            bytes.len()
        );
    }
}

/// Changing any byte of a compressed payload never panics: it decompresses to something,
/// or is refused.
#[test]
fn mutate_every_byte() {
    let payload = patterned(300, 11);
    let bytes = compressed(&payload);
    for byte_index in 0..bytes.len() {
        for value in [0x00, 0x01, 0x0f, 0x7f, 0x80, 0xf0, 0xff] {
            let mut changed = bytes.clone();
            changed[byte_index] = value;
            let _ = decompressed(&changed);
        }
    }
}

/// The buffer given to decompress must be exactly the decompressed length.
#[test]
#[should_panic(expected = "the decompressed length")]
fn decompress_into_wrong_buffer_panics() {
    let bytes = compressed(&[1, 2, 3]);
    let compressed = ZlePayload::parse(&bytes).unwrap();
    compressed.decompress_into(&mut [0; 2]).unwrap();
}
