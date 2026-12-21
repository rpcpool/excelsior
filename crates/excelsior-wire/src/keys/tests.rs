use super::*;

/// A part of a plain message, as a writer gives it.
#[derive(Clone, Copy)]
enum Part<'a> {
    Literal(&'a [u8]),
    /// A reference to the 32 bytes at this plain offset.
    Reference(usize),
    /// A reference to this entry of [`table`].
    Table(u32),
}

/// The test table: entries 0 to 3 set to `key(0xA0 + key_table_index)`, 4 to 7 unset.
fn table() -> [Option<[u8; KEY_LEN]>; 8] {
    std::array::from_fn(|key_table_index| {
        (key_table_index < 4).then(|| key(0xA0 + key_table_index as u8))
    })
}

/// Writes `parts` of `plain_len` bytes into a buffer of exactly [`max_keys_len`].
fn written(plain_len: usize, parts: &[Part<'_>]) -> Vec<u8> {
    let mut out = vec![0xEE; max_keys_len(plain_len)];
    let mut writer = KeysWriter::new(&mut out, plain_len).unwrap();
    for part in parts {
        match *part {
            Part::Literal(bytes) => writer.literal(bytes).unwrap(),
            Part::Reference(offset) => writer.reference(offset).unwrap(),
            Part::Table(key_table_index) => writer.table_entry(key_table_index).unwrap(),
        }
    }
    let len = writer.finish().unwrap();
    out.truncate(len);
    out
}

/// Expands a payload into a fresh buffer of garbage.
fn expanded(payload: &[u8]) -> Result<Vec<u8>, ExpandError> {
    let payload = KeysPayload::parse(payload)?;
    let mut dst = vec![0xAB; payload.plain_len()];
    payload.expand_into(&mut dst, &table()[..])?;
    Ok(dst)
}

/// The plain message `parts` stand for.
fn plain_of(parts: &[Part<'_>]) -> Vec<u8> {
    let mut plain = Vec::new();
    for part in parts {
        match *part {
            Part::Literal(bytes) => plain.extend_from_slice(bytes),
            Part::Reference(offset) => {
                let key = plain[offset..offset + KEY_LEN].to_vec();
                plain.extend_from_slice(&key);
            }
            Part::Table(key_table_index) => {
                plain.extend_from_slice(&table()[key_table_index as usize].unwrap())
            }
        }
    }
    plain
}

/// Writes `parts`, checks the payload expands back within the bound, and returns it.
fn round_trip(parts: &[Part<'_>]) -> Vec<u8> {
    let plain = plain_of(parts);
    let payload = written(plain.len(), parts);
    assert!(payload.len() <= max_keys_len(plain.len()));
    assert_eq!(expanded(&payload).as_deref(), Ok(&plain[..]));
    payload
}

/// A 32-byte key, all of one byte.
fn key(byte: u8) -> [u8; KEY_LEN] {
    [byte; KEY_LEN]
}

/// `plain_len` as the payload starts with it.
fn plain_len_bytes(plain_len: u32) -> [u8; 4] {
    plain_len.to_le_bytes()
}

/// A payload from its `plain_len` and blocks, as raw bytes.
fn raw(plain_len: u32, blocks: &[u8]) -> Vec<u8> {
    let mut payload = plain_len_bytes(plain_len).to_vec();
    payload.extend_from_slice(blocks);
    payload
}

/// A deterministic xorshift generator.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// An empty message is `plain_len` alone.
#[test]
fn empty_payload() {
    let payload = written(0, &[]);
    assert_eq!(payload, plain_len_bytes(0));
    assert_eq!(expanded(&payload), Ok(Vec::new()));
}

/// With no reference, the payload is one block: a minimal `literal_len` and the bytes.
#[test]
fn no_reference() {
    let payload = round_trip(&[Part::Literal(b"hello")]);
    assert_eq!(payload, raw(5, b"\x05hello"));
    // 127 bytes take a one-byte length, 128 two.
    let short = round_trip(&[Part::Literal(&[7; 127])]);
    assert_eq!(short.len(), 4 + 1 + 127);
    assert_eq!(short[4], 127);
    let long = round_trip(&[Part::Literal(&[7; 128])]);
    assert_eq!(long.len(), 4 + 2 + 128);
    assert_eq!(long[4..6], [0x80, 0x01]);
}

/// A repeat costs a 2-byte reference, with no last block after a reference that ends it.
#[test]
fn one_reference() {
    let a = key(0xA1);
    let payload = round_trip(&[Part::Literal(&a), Part::Reference(0)]);
    let mut expected = raw(64, &[32]);
    expected.extend_from_slice(&a);
    // Offset 0, kind 1.
    expected.push(1);
    assert_eq!(payload, expected);
}

/// Several references back to back: each closes an empty block.
#[test]
fn references_back_to_back() {
    let a = key(1);
    let b = key(2);
    let parts = [
        Part::Literal(&a),
        Part::Literal(&b),
        Part::Reference(32),
        Part::Reference(0),
        Part::Reference(64),
        Part::Literal(b"tail"),
    ];
    let payload = round_trip(&parts);
    // `plain_len`; the 64 literal bytes, their length and a 2-byte reference (offset
    // 32); an empty block and a 1-byte one (offset 0); an empty block and a 2-byte one
    // (offset 64); then the tail's block.
    assert_eq!(
        payload.len(),
        4 + (1 + 64 + 2) + (1 + 1) + (1 + 2) + (1 + 4)
    );
}

/// A reference to offset 0 and one to the 32 bytes just written are both valid.
#[test]
fn references_to_the_start_and_to_the_last_bytes() {
    let a = key(9);
    round_trip(&[Part::Literal(&a), Part::Literal(b"x"), Part::Reference(0)]);
    round_trip(&[Part::Literal(b"xyz"), Part::Literal(&a), Part::Reference(3)]);
    // The last 32 bytes written may be a reference's own expansion.
    round_trip(&[Part::Literal(&a), Part::Reference(0), Part::Reference(32)]);
    // They may straddle a literal and a reference's expansion.
    round_trip(&[
        Part::Literal(&a),
        Part::Reference(0),
        Part::Literal(b"z"),
        Part::Reference(16),
    ]);
}

/// A literal is split past [`MAX_LITERAL`] bytes, and not at exactly [`MAX_LITERAL`].
#[test]
fn long_literals_split() {
    let exact = vec![3; MAX_LITERAL];
    let payload = round_trip(&[Part::Literal(&exact)]);
    assert_eq!(payload.len(), 4 + 2 + MAX_LITERAL);
    let one_more = vec![3; MAX_LITERAL + 1];
    let payload = round_trip(&[Part::Literal(&one_more)]);
    // The first block, its reference 0, then a block of one byte.
    assert_eq!(payload.len(), 4 + 2 + MAX_LITERAL + 1 + 1 + 1);
    assert_eq!(payload[4 + 2 + MAX_LITERAL], 0);
    // A full block followed by a reference carries it, not a 0.
    let a = key(4);
    let mut full = a.to_vec();
    full.resize(MAX_LITERAL, 5);
    round_trip(&[
        Part::Literal(&full),
        Part::Reference(0),
        Part::Literal(b"!"),
    ]);
    // Many small writes fill blocks as one long one does.
    let mut out = vec![0; max_keys_len(3 * MAX_LITERAL)];
    let mut writer = KeysWriter::new(&mut out, 3 * MAX_LITERAL).unwrap();
    for _ in 0..3 * MAX_LITERAL {
        writer.literal(&[6]).unwrap();
    }
    let len = writer.finish().unwrap();
    assert_eq!(len, 4 + 3 * (2 + MAX_LITERAL) + 2);
    assert_eq!(expanded(&out[..len]), Ok(vec![6; 3 * MAX_LITERAL]));
}

#[test]
fn seeded_messages_round_trip() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..200 {
        let mut plain: Vec<u8> = Vec::new();
        let mut parts: Vec<(bool, usize, usize)> = Vec::new();
        for _ in 0..rng.below(40) {
            if plain.len() >= KEY_LEN && rng.below(3) == 0 {
                let offset = rng.below(plain.len() - KEY_LEN + 1);
                parts.push((false, offset, 0));
                let key = plain[offset..offset + KEY_LEN].to_vec();
                plain.extend_from_slice(&key);
            } else {
                let len = match rng.below(4) {
                    0 => KEY_LEN,
                    1 => rng.below(200),
                    2 => rng.below(3 * MAX_LITERAL),
                    _ => rng.below(10),
                };
                let start = plain.len();
                plain.extend((0..len).map(|_| rng.next() as u8));
                parts.push((true, start, len));
            }
        }
        let parts: Vec<Part<'_>> = parts
            .iter()
            .map(|&(literal, at, len)| {
                if literal {
                    Part::Literal(&plain[at..at + len])
                } else {
                    Part::Reference(at)
                }
            })
            .collect();
        round_trip(&parts);
    }
}

/// [`max_keys_len`] holds a literal split as often as it can be; one byte less is refused.
#[test]
fn the_bound_holds_at_its_worst() {
    for plain_len in [
        0,
        1,
        127,
        128,
        MAX_LITERAL,
        MAX_LITERAL + 1,
        5 * MAX_LITERAL + 7,
    ] {
        let plain = vec![1; plain_len];
        let mut out = vec![0; max_keys_len(plain_len)];
        let mut writer = KeysWriter::new(&mut out, plain_len).unwrap();
        writer.literal(&plain).unwrap();
        writer.finish().unwrap();
    }
    let plain_len = 2 * MAX_LITERAL + 1;
    let mut short = vec![0; max_keys_len(plain_len) - 1];
    let mut writer = KeysWriter::new(&mut short, plain_len).unwrap();
    assert!(matches!(
        writer.literal(&vec![1; plain_len]),
        Err(KeysWriteError::BufferTooShort { .. })
    ));
    assert_eq!(
        KeysWriter::new(&mut [0; 5], 0).unwrap_err(),
        KeysWriteError::BufferTooShort { got: 5 }
    );
}

/// The writer refuses a plain length past [`MAX_SERVER_FRAME`], and accepts it exactly.
#[test]
fn writer_plain_len_limit() {
    let mut out = [0; 16];
    assert!(KeysWriter::new(&mut out, MAX_SERVER_FRAME).is_ok());
    assert_eq!(
        KeysWriter::new(&mut out, MAX_SERVER_FRAME + 1).unwrap_err(),
        KeysWriteError::TooLong {
            plain_len: MAX_SERVER_FRAME + 1,
            max: MAX_SERVER_FRAME
        }
    );
}

/// The writer refuses writes past `plain_len`, unwritten references and a short finish.
#[test]
fn writer_refuses_a_callers_mistakes() {
    let a = key(1);
    let mut out = vec![0; max_keys_len(64)];
    let mut writer = KeysWriter::new(&mut out, 64).unwrap();
    assert_eq!(
        writer.reference(0),
        Err(KeysWriteError::UnwrittenOffset {
            offset: 0,
            written: 0
        })
    );
    writer.literal(&a).unwrap();
    assert_eq!(
        writer.reference(1),
        Err(KeysWriteError::UnwrittenOffset {
            offset: 1,
            written: 32
        }),
        "one byte too far"
    );
    assert_eq!(
        writer.literal(&[0; 33]),
        Err(KeysWriteError::PastPlainLen { plain_len: 64 })
    );
    writer.literal(&[0; 1]).unwrap();
    assert_eq!(
        writer.reference(0),
        Err(KeysWriteError::PastPlainLen { plain_len: 64 })
    );
    assert_eq!(writer.plain_written(), 33);
    assert_eq!(
        writer.finish(),
        Err(KeysWriteError::ShortOfPlainLen {
            written: 33,
            plain_len: 64
        })
    );
}

/// `plain_len` past [`MAX_SERVER_FRAME`] is refused; exactly at it, accepted.
#[test]
fn plain_len_limit() {
    assert_eq!(
        KeysPayload::parse(&plain_len_bytes(MAX_SERVER_FRAME as u32 + 1)).unwrap_err(),
        ExpandError::TooLong {
            plain_len: MAX_SERVER_FRAME + 1,
            max: MAX_SERVER_FRAME
        }
    );
    let at_limit = plain_len_bytes(MAX_SERVER_FRAME as u32);
    assert_eq!(
        KeysPayload::parse(&at_limit).map(|payload| payload.plain_len()),
        Ok(MAX_SERVER_FRAME)
    );
}

/// A payload shorter than `plain_len` is cut short.
#[test]
fn no_plain_len() {
    for len in 0..4 {
        assert_eq!(
            KeysPayload::parse(&[0; 3][..len]).unwrap_err(),
            ExpandError::Truncated
        );
    }
}

/// `plain_len` one short and one long of what the blocks fill is refused.
#[test]
fn plain_len_one_off() {
    let a = key(7);
    let payload = round_trip(&[Part::Literal(&a), Part::Literal(b"yz"), Part::Reference(1)]);
    let plain_len = 66u32;
    let mut short = payload.clone();
    short[..4].copy_from_slice(&plain_len_bytes(plain_len - 1));
    assert_eq!(
        expanded(&short),
        Err(ExpandError::PastPlainLen {
            plain_len: plain_len as usize - 1
        })
    );
    let mut long = payload;
    long[..4].copy_from_slice(&plain_len_bytes(plain_len + 1));
    assert_eq!(expanded(&long), Err(ExpandError::Truncated));
}

/// A literal past `plain_len`, or past the payload, is refused.
#[test]
fn literals_past_their_bounds() {
    assert_eq!(
        expanded(&raw(2, b"\x03abc")),
        Err(ExpandError::PastPlainLen { plain_len: 2 })
    );
    assert_eq!(expanded(&raw(3, b"\x03ab")), Err(ExpandError::Truncated));
}

/// A reference that would write past `plain_len` is refused.
#[test]
fn reference_past_plain_len() {
    let mut blocks = vec![32];
    blocks.extend_from_slice(&key(1));
    blocks.push(1);
    assert_eq!(
        expanded(&raw(63, &blocks)),
        Err(ExpandError::PastPlainLen { plain_len: 63 })
    );
}

/// A reference to bytes not all written is refused, overlapping ones included.
#[test]
fn reference_to_unwritten_bytes() {
    let mut blocks = vec![32];
    blocks.extend_from_slice(&key(1));
    // Offset 1: its last byte isn't written.
    blocks.push((1 << 2) | 1);
    assert_eq!(
        expanded(&raw(64, &blocks)),
        Err(ExpandError::UnwrittenOffset {
            offset: 1,
            written: 32
        })
    );
    // Offset 0 before anything is written.
    assert_eq!(
        expanded(&raw(32, &[0, 1])),
        Err(ExpandError::UnwrittenOffset {
            offset: 0,
            written: 0
        })
    );
}

/// Table references expand to their entries' keys, beside literals and offsets, and a
/// repeat of an entry's key in the payload is an offset like any other.
#[test]
fn table_references() {
    let payload = round_trip(&[
        Part::Table(0),
        Part::Literal(b"x"),
        Part::Table(3),
        Part::Table(3),
        Part::Reference(0),
        Part::Literal(b"end"),
    ]);
    // Entry 3 is the reference `(3 << 2) | 2`, one byte; each costs its block's length too.
    assert!(payload.len() < 4 + 5 * 3 + 4);
    // Entry 4,095, the table's last, takes a two-byte varint.
    let mut out = vec![0; max_keys_len(KEY_LEN)];
    let mut writer = KeysWriter::new(&mut out, KEY_LEN).unwrap();
    writer.table_entry(4095).unwrap();
    let len = writer.finish().unwrap();
    // An empty literal, then `(4095 << 2) | 2` = 16,382 as LEB128.
    assert_eq!(&out[4..len], &[0, 0xFE, 0x7F]);
}

/// A table reference with no table, to an entry never set, or past the table is refused.
#[test]
fn table_misses() {
    let payload = written(KEY_LEN, &[Part::Table(2)]);
    let parsed = KeysPayload::parse(&payload).unwrap();
    let mut dst = [0; KEY_LEN];
    assert_eq!(
        parsed.expand_into(&mut dst, &NoKeyTable),
        Err(ExpandError::TableEntry {
            key_table_index: 2,
            miss: TableMiss::NoTable
        })
    );
    assert_eq!(
        expanded(&written(KEY_LEN, &[Part::Table(4)])),
        Err(ExpandError::TableEntry {
            key_table_index: 4,
            miss: TableMiss::Unset
        })
    );
    assert_eq!(
        expanded(&written(KEY_LEN, &[Part::Table(8)])),
        Err(ExpandError::TableEntry {
            key_table_index: 8,
            miss: TableMiss::PastTable
        })
    );
    // A table entry past the plain length.
    assert_eq!(
        expanded(&raw(10, &[1, b'a', 2])),
        Err(ExpandError::PastPlainLen { plain_len: 10 })
    );
}

/// The writer refuses an entry past the protocol's table, and one past the plain length.
#[test]
fn writer_refuses_table_entries_out_of_bounds() {
    let mut out = vec![0; max_keys_len(64)];
    let mut writer = KeysWriter::new(&mut out, 33).unwrap();
    assert_eq!(
        writer.table_entry(MAX_KEY_TABLE_ENTRIES as u32),
        Err(KeysWriteError::TableIndexPastTable(4096))
    );
    writer.literal(b"ab").unwrap();
    assert_eq!(
        writer.table_entry(0),
        Err(KeysWriteError::PastPlainLen { plain_len: 33 })
    );
}

/// Kind 3, and kind 0 with a value, are refused.
#[test]
fn unknown_references() {
    for (reference, error) in [
        (3, ExpandError::UnknownReference(3)),
        (4, ExpandError::UnknownReference(4)),
    ] {
        assert_eq!(expanded(&raw(10, &[1, b'a', reference])), Err(error));
    }
}

/// A varint of 6 bytes, or past 2³², is refused.
#[test]
fn bad_varints() {
    assert_eq!(
        expanded(&raw(10, &[0x80, 0x80, 0x80, 0x80, 0x80, 0x00])),
        Err(ExpandError::BadVarint)
    );
    assert_eq!(
        expanded(&raw(10, &[0xFF, 0xFF, 0xFF, 0xFF, 0x7F])),
        Err(ExpandError::BadVarint)
    );
    // A literal's length need not be minimal.
    assert_eq!(expanded(&raw(1, &[0x81, 0x00, b'a'])), Ok(b"a".to_vec()));
}

/// Bytes after the last block are refused.
#[test]
fn trailing_bytes() {
    assert_eq!(
        expanded(&raw(1, b"\x01a\x00")),
        Err(ExpandError::TrailingBytes(1))
    );
    assert_eq!(expanded(&raw(0, &[0])), Err(ExpandError::TrailingBytes(1)));
}

/// A payload cut or changed at any byte is refused or expands, never a panic.
#[test]
fn cut_and_changed_at_every_byte() {
    let a = key(0x11);
    let long = vec![0x22; MAX_LITERAL + 40];
    let payload = round_trip(&[
        Part::Literal(b"head"),
        Part::Literal(&a),
        Part::Reference(4),
        Part::Literal(&long),
        Part::Reference(4),
        Part::Reference(40),
        Part::Table(1),
        Part::Literal(b"end"),
    ]);
    for cut in 0..payload.len() {
        assert!(expanded(&payload[..cut]).is_err(), "cut at {cut}");
    }
    for at in 0..payload.len() {
        for change in [0x01, 0x80, 0xFF] {
            let mut changed = payload.clone();
            changed[at] ^= change;
            if let Ok(plain) = expanded(&changed) {
                assert_eq!(
                    plain.len(),
                    KeysPayload::parse(&changed).unwrap().plain_len()
                );
            }
        }
    }
}

/// [`KeysPayload::expand_into`] takes a buffer of exactly the plain length.
#[test]
#[should_panic(expected = "the plain length")]
fn expand_into_the_wrong_length_panics() {
    let payload = raw(1, b"\x01a");
    let parsed = KeysPayload::parse(&payload).unwrap();
    let _ = parsed.expand_into(&mut [0; 2], &NoKeyTable);
}

/// Per plain byte of `parts`, whether a reference or a table entry stands for it.
fn referenced_bytes(parts: &[Part<'_>]) -> Vec<bool> {
    let mut referenced = Vec::new();
    for part in parts {
        match *part {
            Part::Literal(bytes) => referenced.extend(std::iter::repeat_n(false, bytes.len())),
            Part::Reference(_) | Part::Table(_) => {
                referenced.extend(std::iter::repeat_n(true, KEY_LEN));
            }
        }
    }
    referenced
}

/// Messages that hold each kind of block end: a reference, a table entry, a block split
/// at [`MAX_LITERAL`] with reference 0, a literal over 128 bytes, and none.
fn prefix_messages() -> Vec<Vec<Part<'static>>> {
    const A: [u8; KEY_LEN] = [9; KEY_LEN];
    const LONG: [u8; 200] = [7; 200];
    static SPLIT: [u8; MAX_LITERAL + 40] = [5; MAX_LITERAL + 40];
    vec![
        vec![Part::Literal(b"abc")],
        vec![
            Part::Literal(&A),
            Part::Literal(b"xy"),
            Part::Reference(0),
            Part::Literal(b"z"),
        ],
        vec![Part::Literal(&A), Part::Reference(0), Part::Reference(32)],
        vec![
            Part::Literal(&LONG),
            Part::Table(1),
            Part::Literal(&LONG),
            Part::Table(2),
        ],
        vec![
            Part::Literal(&SPLIT),
            Part::Literal(&A),
            Part::Reference(MAX_LITERAL + 40),
        ],
        vec![Part::Literal(&SPLIT[..MAX_LITERAL]), Part::Literal(b"tail")],
    ]
}

/// Cut at every plain length, a prefix expands to the message's first bytes, or is
/// refused inside a reference; it is never longer than the payload.
#[test]
fn a_prefix_expands_to_the_first_plain_bytes_at_every_cut() {
    for parts in prefix_messages() {
        let plain = plain_of(&parts);
        let referenced = referenced_bytes(&parts);
        let payload = round_trip(&parts);
        let parsed = KeysPayload::parse(&payload).unwrap();
        for cut in 0..=plain.len() {
            // Inside a reference: plain byte `cut` is one of a reference's 32, not its
            // first.
            let inside = cut < plain.len() && referenced[cut] && !starts_a_reference(&parts, cut);
            match parsed.prefix(cut) {
                Err(PrefixError::InsideReference(at)) => {
                    assert!(
                        inside,
                        "refused a cut at {cut} that isn't inside a reference"
                    );
                    assert_eq!(at, cut);
                }
                Ok(prefix) => {
                    assert!(!inside, "cut at {cut}, inside a reference");
                    assert_eq!(prefix.plain_len(), cut);
                    assert!(prefix.len() <= payload.len());
                    let mut out = vec![0xEE; prefix.len()];
                    prefix.write(&mut out);
                    assert_eq!(expanded(&out).as_deref(), Ok(&plain[..cut]), "cut at {cut}");
                }
                Err(error) => panic!("cut at {cut}: {error}"),
            }
        }
    }
}

/// Whether a reference or a table entry of `parts` starts at plain offset `at`.
fn starts_a_reference(parts: &[Part<'_>], at: usize) -> bool {
    let mut plain_at = 0;
    for part in parts {
        match *part {
            Part::Literal(bytes) => plain_at += bytes.len(),
            Part::Reference(_) | Part::Table(_) => {
                if plain_at == at {
                    return true;
                }
                plain_at += KEY_LEN;
            }
        }
    }
    false
}

/// A cut past the plain length is refused; one at it keeps the whole message.
#[test]
fn a_prefix_past_the_plain_length_is_refused() {
    let payload = round_trip(&[Part::Literal(b"abc")]);
    let parsed = KeysPayload::parse(&payload).unwrap();
    assert_eq!(
        parsed.prefix(4).unwrap_err(),
        PrefixError::PastPlainLen {
            cut: 4,
            plain_len: 3
        }
    );
    let whole = parsed.prefix(3).unwrap();
    let mut out = vec![0; whole.len()];
    whole.write(&mut out);
    assert_eq!(out, payload);
}

/// A literal of 200 bytes cut to 100 keeps its 2-byte `literal_len`, padded.
#[test]
fn a_cut_literal_keeps_its_length_width() {
    let long = [7; 200];
    let payload = round_trip(&[Part::Literal(&long)]);
    let prefix = KeysPayload::parse(&payload).unwrap().prefix(100).unwrap();
    let mut out = vec![0; prefix.len()];
    prefix.write(&mut out);
    assert_eq!(out.len(), 4 + 2 + 100);
    assert_eq!(&out[4..6], &[100 | 0x80, 0]);
    assert_eq!(expanded(&out), Ok(vec![7; 100]));
}

/// A malformed payload has no prefix.
#[test]
fn a_malformed_payload_has_no_prefix() {
    // `literal_len` 5 with only 2 bytes after it.
    let payload = raw(5, b"\x05ab");
    let parsed = KeysPayload::parse(&payload).unwrap();
    assert_eq!(
        parsed.prefix(5).unwrap_err(),
        PrefixError::Malformed(ExpandError::Truncated)
    );
    // An unknown reference.
    let payload = raw(40, b"\x01a\x03");
    let parsed = KeysPayload::parse(&payload).unwrap();
    assert_eq!(
        parsed.prefix(40).unwrap_err(),
        PrefixError::Malformed(ExpandError::UnknownReference(3))
    );
}

/// [`KeysPrefix::write`] takes a buffer of exactly its length.
#[test]
#[should_panic(expected = "the prefix's length")]
fn a_prefix_written_into_the_wrong_length_panics() {
    let payload = round_trip(&[Part::Literal(b"abc")]);
    let prefix = KeysPayload::parse(&payload).unwrap().prefix(2).unwrap();
    prefix.write(&mut vec![0; prefix.len() + 1]);
}

/// Every literal byte reads as the plain byte, in any order; a referenced byte and a byte
/// past the plain length read as none; a byte patched expands patched.
#[test]
fn literal_bytes_read_and_patch_by_plain_offset() {
    for parts in prefix_messages() {
        let plain = plain_of(&parts);
        let referenced = referenced_bytes(&parts);
        let mut payload = round_trip(&parts);
        let mut literals = KeysLiterals::new(&mut payload).unwrap();
        let forward = 0..=plain.len();
        let backward = (0..=plain.len()).rev();
        for plain_offset in forward.chain(backward) {
            let byte = literals.byte_mut(plain_offset).map(|byte| *byte);
            if plain_offset == plain.len() || referenced[plain_offset] {
                assert_eq!(byte, None, "at {plain_offset}");
            } else {
                assert_eq!(byte, Some(plain[plain_offset]), "at {plain_offset}");
            }
        }
        let mut patched = plain.clone();
        for plain_offset in (0..plain.len()).step_by(7) {
            if let Some(byte) = literals.byte_mut(plain_offset) {
                *byte = 0x5A;
                patched[plain_offset] = 0x5A;
            }
        }
        // A reference to patched bytes expands to the patched bytes.
        assert_eq!(expanded(&payload).map(|got| got.len()), Ok(patched.len()));
        let got = expanded(&payload).unwrap();
        for (plain_offset, &is_referenced) in referenced.iter().enumerate() {
            if !is_referenced {
                assert_eq!(got[plain_offset], patched[plain_offset]);
            }
        }
    }
}

/// A malformed block's bytes, and those past it, read as none.
#[test]
fn literal_bytes_of_a_malformed_payload() {
    // A first block of 2 bytes, then a reference 3, unknown.
    let mut payload = raw(40, b"\x02ab\x03");
    let mut literals = KeysLiterals::new(&mut payload).unwrap();
    assert_eq!(literals.byte_mut(1).copied(), None);
    let mut short = vec![0; 3];
    assert_eq!(
        KeysLiterals::new(&mut short).err(),
        Some(ExpandError::Truncated)
    );
}

/// A padded varint reads back as its value, at every width it fits.
#[test]
fn padded_varints_read_back() {
    for value in [0, 1, 127, 128, 16_383, 16_384, (1 << 28) - 1] {
        for width in 1..=5 {
            if width < 5 && value >> (7 * width) != 0 {
                continue;
            }
            let mut out = vec![0; width];
            write_padded_varint(value, &mut out);
            let mut input = &out[..];
            assert_eq!(read_varint(&mut input), Ok(value), "{value} in {width}");
            assert!(input.is_empty());
        }
    }
}
