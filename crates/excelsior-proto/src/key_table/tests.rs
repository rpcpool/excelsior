use excelsior_wire::{key_table::key_table_len, keys::KeysPayload};

use super::*;

fn key(byte: u8) -> [u8; KEY_LEN] {
    [byte; KEY_LEN]
}

fn table() -> KeyTable<Vec<[u8; KEY_LEN]>> {
    KeyTable::new(vec![[0xEE; KEY_LEN]; MAX_KEY_TABLE_ENTRIES])
}

/// A key table payload of `version` setting `entries`.
fn frame(version: u32, entries: &[(u16, [u8; KEY_LEN])]) -> Vec<u8> {
    let mut out = vec![0; key_table_len(entries.len())];
    KeyTableFrame::write(version, entries.iter().map(|(i, k)| (*i, k)), &mut out).unwrap();
    out
}

fn apply(
    table: &mut KeyTable<Vec<[u8; KEY_LEN]>>,
    payload: &[u8],
) -> Result<(), KeyTableApplyError> {
    table.apply(&KeyTableFrame::parse(payload).unwrap())
}

/// Before any frame, every lookup is a table missing.
#[test]
fn no_table_before_the_first_frame() {
    let table = table();
    assert_eq!(table.version(), None);
    assert!(table.is_empty());
    assert_eq!(table.key(0), Err(TableMiss::NoTable));
}

/// The first frame may carry any version; its entries are found, the others unset, and
/// an entry past the table is refused.
#[test]
fn the_first_frame_sets_its_entries() {
    let mut table = table();
    apply(&mut table, &frame(41, &[(3, key(1)), (4095, key(2))])).unwrap();
    assert_eq!(table.version(), Some(41));
    assert_eq!(table.len(), 2);
    assert_eq!(table.key(3), Ok(&key(1)));
    assert_eq!(table.key(4095), Ok(&key(2)));
    assert_eq!(table.key(4), Err(TableMiss::Unset));
    assert_eq!(table.key(4096), Err(TableMiss::PastTable));
}

/// An empty first frame makes a table, every entry unset.
#[test]
fn an_empty_first_frame() {
    let mut table = table();
    apply(&mut table, &frame(1, &[])).unwrap();
    assert_eq!(table.key(0), Err(TableMiss::Unset));
}

/// An update replaces the entries it names and keeps the rest.
#[test]
fn an_update_replaces_and_keeps() {
    let mut table = table();
    apply(&mut table, &frame(1, &[(0, key(1)), (1, key(2))])).unwrap();
    apply(&mut table, &frame(2, &[(1, key(9)), (2, key(3))])).unwrap();
    assert_eq!(table.key(0), Ok(&key(1)));
    assert_eq!(table.key(1), Ok(&key(9)));
    assert_eq!(table.key(2), Ok(&key(3)));
    assert_eq!(table.version(), Some(2));
}

/// A version other than the next one is refused, nothing set; the version wraps.
#[test]
fn a_version_gap() {
    let mut table = table();
    apply(&mut table, &frame(u32::MAX - 1, &[])).unwrap();
    for got in [u32::MAX - 1, 1, 0] {
        assert_eq!(
            apply(&mut table, &frame(got, &[(5, key(1))])),
            Err(KeyTableApplyError::VersionGap {
                expected: u32::MAX,
                got
            })
        );
    }
    assert_eq!(table.key(5), Err(TableMiss::Unset));
    apply(&mut table, &frame(u32::MAX, &[])).unwrap();
    apply(&mut table, &frame(0, &[(5, key(1))])).unwrap();
    assert_eq!(table.key(5), Ok(&key(1)));
}

/// A full table: every entry set and found.
#[test]
fn a_full_table() {
    let entries: Vec<_> = (0..MAX_KEY_TABLE_ENTRIES as u16)
        .map(|key_table_index| (key_table_index, key(key_table_index as u8)))
        .collect();
    let mut table = table();
    apply(&mut table, &frame(1, &entries)).unwrap();
    assert_eq!(table.len(), MAX_KEY_TABLE_ENTRIES);
    for (key_table_index, key) in entries {
        assert_eq!(table.key(u32::from(key_table_index)), Ok(&key));
    }
}

/// A KEYS payload expands with the table: a table reference becomes its entry's key.
#[test]
fn a_keys_payload_expands_with_the_table() {
    let mut table = table();
    apply(&mut table, &frame(1, &[(7, key(0x42))])).unwrap();
    let mut out = vec![0; excelsior_wire::keys::max_keys_len(33)];
    let mut writer = excelsior_wire::keys::KeysWriter::new(&mut out, 33).unwrap();
    writer.literal(b"a").unwrap();
    writer.table_entry(7).unwrap();
    let len = writer.finish().unwrap();
    let payload = KeysPayload::parse(&out[..len]).unwrap();
    let mut message = vec![0; payload.plain_len()];
    payload.expand_into(&mut message, &table).unwrap();
    assert_eq!(message[0], b'a');
    assert_eq!(message[1..], key(0x42));
}

/// A table over storage of another length can't be built.
#[test]
#[should_panic(expected = "every entry")]
fn storage_of_another_length_panics() {
    let _ = KeyTable::new(vec![[0u8; KEY_LEN]; MAX_KEY_TABLE_ENTRIES - 1]);
}
