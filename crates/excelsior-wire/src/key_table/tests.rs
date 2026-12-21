use super::*;

/// A key of one byte repeated.
fn key(byte: u8) -> [u8; KEY_LEN] {
    [byte; KEY_LEN]
}

/// Writes `entries` at `version` into a buffer of exactly their length.
fn written(version: u32, entries: &[(u16, [u8; KEY_LEN])]) -> Vec<u8> {
    let mut out = vec![0xEE; key_table_len(entries.len())];
    let len = KeyTableFrame::write(
        version,
        entries
            .iter()
            .map(|(key_table_index, key)| (*key_table_index, key)),
        &mut out,
    )
    .unwrap();
    assert_eq!(len, out.len());
    out
}

/// A frame's version, and the entries it sets in order.
type Parsed = (u32, Vec<(u16, [u8; KEY_LEN])>);

/// What a parsed payload sets, in order.
fn entries_of(payload: &[u8]) -> Result<Parsed, KeyTableError> {
    let frame = KeyTableFrame::parse(payload)?;
    Ok((
        frame.version(),
        frame
            .entries()
            .map(|(key_table_index, key)| (key_table_index, *key))
            .collect(),
    ))
}

/// A frame of no entry is its version and a count of 0.
#[test]
fn empty() {
    let payload = written(7, &[]);
    assert_eq!(payload, [7, 0, 0, 0, 0, 0]);
    assert_eq!(entries_of(&payload), Ok((7, vec![])));
}

/// One entry: its `key_table_index`, then its key.
#[test]
fn one_entry() {
    let payload = written(1, &[(300, key(9))]);
    assert_eq!(payload.len(), 6 + 34);
    assert_eq!(&payload[4..8], &[1, 0, 0x2C, 0x01]);
    assert_eq!(entries_of(&payload), Ok((1, vec![(300, key(9))])));
}

/// A full table is 139,270 bytes, every entry once, the last 4,095.
#[test]
fn a_full_table() {
    let entries: Vec<_> = (0..MAX_KEY_TABLE_ENTRIES as u16)
        .rev()
        .map(|key_table_index| (key_table_index, key(key_table_index as u8)))
        .collect();
    let payload = written(u32::MAX, &entries);
    assert_eq!(payload.len(), 139_270);
    assert_eq!(payload.len(), MAX_KEY_TABLE_PAYLOAD);
    assert_eq!(entries_of(&payload), Ok((u32::MAX, entries)));
}

/// One entry past a full table is refused by the writer and the reader.
#[test]
fn one_past_a_full_table() {
    let entries: Vec<_> = (0..=MAX_KEY_TABLE_ENTRIES as u16)
        .map(|key_table_index| (key_table_index % 4096, key(1)))
        .collect();
    let mut out = vec![0; key_table_len(entries.len())];
    let too_many = KeyTableError::TooMany {
        count: 4097,
        max: 4096,
    };
    assert_eq!(
        KeyTableFrame::write(1, entries.iter().map(|(i, k)| (*i, k)), &mut out),
        Err(too_many)
    );
    let mut payload = vec![0; key_table_len(4097)];
    payload[4..6].copy_from_slice(&4097u16.to_le_bytes());
    assert_eq!(entries_of(&payload), Err(too_many));
}

/// An entry named twice in one frame is refused, by both sides.
#[test]
fn a_repeated_index() {
    let mut out = vec![0; key_table_len(3)];
    let entries = [(5, key(1)), (6, key(2)), (5, key(3))];
    assert_eq!(
        KeyTableFrame::write(1, entries.iter().map(|(i, k)| (*i, k)), &mut out),
        Err(KeyTableError::RepeatedIndex(5))
    );
    let mut payload = written(1, &[(5, key(1)), (6, key(2)), (7, key(3))]);
    // The third entry's `key_table_index` becomes 5.
    payload[6 + 2 * 34] = 5;
    assert_eq!(entries_of(&payload), Err(KeyTableError::RepeatedIndex(5)));
}

/// An entry past the table is refused, by both sides; 4,095 is the last one.
#[test]
fn an_index_past_the_table() {
    let mut out = vec![0; key_table_len(1)];
    let past = [(4096u16, key(1))];
    assert_eq!(
        KeyTableFrame::write(1, past.iter().map(|(i, k)| (*i, k)), &mut out),
        Err(KeyTableError::IndexPastTable(4096))
    );
    let mut payload = written(1, &[(4095, key(1))]);
    assert_eq!(entries_of(&payload), Ok((1, vec![(4095, key(1))])));
    payload[6..8].copy_from_slice(&4096u16.to_le_bytes());
    assert_eq!(
        entries_of(&payload),
        Err(KeyTableError::IndexPastTable(4096))
    );
}

/// A payload shorter or longer than its count says, or without its header, is refused.
#[test]
fn lengths() {
    let payload = written(1, &[(1, key(1)), (2, key(2))]);
    for cut in 0..6 {
        assert_eq!(
            entries_of(&payload[..cut]),
            Err(KeyTableError::Truncated(cut))
        );
    }
    let mut long = payload.clone();
    long.push(0);
    assert_eq!(
        entries_of(&long),
        Err(KeyTableError::LengthMismatch {
            expected: 74,
            got: 75
        })
    );
}

/// The writer refuses a buffer one byte short, and writes nothing.
#[test]
fn a_short_buffer() {
    let entries = [(1u16, key(1))];
    let mut out = vec![0xEE; 39];
    assert_eq!(
        KeyTableFrame::write(1, entries.iter().map(|(i, k)| (*i, k)), &mut out),
        Err(KeyTableError::BufferTooShort {
            needed: 40,
            got: 39
        })
    );
    assert!(out.iter().all(|&byte| byte == 0xEE));
}

/// A payload cut at any byte is refused; changed at any byte, it is refused or reads
/// as a frame of its length.
#[test]
fn cut_and_changed_at_every_byte() {
    let payload = written(3, &[(0, key(1)), (4095, key(2)), (17, key(3))]);
    for cut in 0..payload.len() {
        assert!(entries_of(&payload[..cut]).is_err(), "cut at {cut}");
    }
    for at in 0..payload.len() {
        for change in [0x01, 0x80, 0xFF] {
            let mut changed = payload.clone();
            changed[at] ^= change;
            if let Ok((_, entries)) = entries_of(&changed) {
                assert_eq!(key_table_len(entries.len()), changed.len());
                assert!(
                    entries
                        .iter()
                        .all(|&(key_table_index, _)| key_table_index < 4096)
                );
            }
        }
    }
}
