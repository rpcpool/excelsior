use excelsior_proto::key_table::KeyTable;
use excelsior_wire::{
    KeyTableFrame, MAX_KEY_TABLE_ENTRIES,
    keys::{KeyLookup, TableMiss},
};

use super::*;

/// A key table frame of `version` setting `entries`.
fn frame(version: u32, entries: &[(u16, [u8; KEY_LEN])]) -> Vec<u8> {
    let mut out = vec![0; 6 + entries.len() * 34];
    let len = KeyTableFrame::write(
        version,
        entries
            .iter()
            .map(|(key_table_index, key)| (*key_table_index, key)),
        &mut out,
    )
    .unwrap();
    out.truncate(len);
    out
}

#[test]
fn each_connection_slot_has_its_own_keys() {
    let memory = KeyTableMemory::new(2).unwrap();
    let mut first = KeyTable::new(memory.take(0));
    let mut second = KeyTable::new(memory.take(1));
    first
        .apply(&KeyTableFrame::parse(&frame(1, &[(0, [1; 32])])).unwrap())
        .unwrap();
    second
        .apply(&KeyTableFrame::parse(&frame(1, &[(0, [2; 32]), (4095, [3; 32])])).unwrap())
        .unwrap();
    assert_eq!(first.key(0), Ok(&[1; 32]));
    assert_eq!(second.key(0), Ok(&[2; 32]));
    assert_eq!(second.key(4095), Ok(&[3; 32]));
    assert_eq!(first.key(4095), Err(TableMiss::Unset));
}

#[test]
fn a_session_after_another_sees_none_of_its_keys() {
    let memory = KeyTableMemory::new(1).unwrap();
    let mut first = KeyTable::new(memory.take(0));
    first
        .apply(&KeyTableFrame::parse(&frame(1, &[(7, [9; 32])])).unwrap())
        .unwrap();
    drop(first);
    let next = KeyTable::new(memory.take(0));
    assert_eq!(next.key(7), Err(TableMiss::NoTable));
    assert_eq!(next.len(), 0);
}

#[test]
fn keys_are_a_whole_table() {
    let memory = KeyTableMemory::new(1).unwrap();
    assert_eq!(memory.take(0).as_ref().len(), MAX_KEY_TABLE_ENTRIES);
}

#[test]
#[should_panic(expected = "lent already")]
fn a_connection_slot_lent_twice_panics() {
    let memory = KeyTableMemory::new(1).unwrap();
    let _first = memory.take(0);
    let _second = memory.take(0);
}

#[test]
#[should_panic]
fn a_connection_slot_past_the_memory_panics() {
    let memory = KeyTableMemory::new(1).unwrap();
    let _keys = memory.take(1);
}

#[test]
fn no_connection_slot_maps_nothing() {
    let memory = KeyTableMemory::new(0).unwrap();
    assert!(memory.0.mapping.is_none());
}

#[test]
fn an_overflowing_size_is_refused() {
    let error = KeyTableMemory::new(usize::MAX).err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn keys_outlive_the_memory_handle() {
    let memory = KeyTableMemory::new(1).unwrap();
    let mut table = KeyTable::new(memory.take(0));
    drop(memory);
    table
        .apply(&KeyTableFrame::parse(&frame(5, &[(1, [4; 32])])).unwrap())
        .unwrap();
    assert_eq!(table.key(1), Ok(&[4; 32]));
}
