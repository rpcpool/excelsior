use excelsior_wire::delta::{
    entry::{AccountEntryHeader, next_generation},
    patch::{Diff, Patcher},
};

use super::*;

/// Blocks from the heap, counted.
#[derive(Debug, Default)]
struct VecSource {
    /// Blocks taken.
    taken: usize,
    /// Blocks given back.
    given_back: usize,
}

impl BlockSource for VecSource {
    type Block = Vec<u8>;

    fn take(&mut self, len: usize) -> Vec<u8> {
        self.taken += 1;
        // Garbage, so a byte read before it was written shows.
        vec![0xAB; len]
    }

    fn give_back(&mut self, _block: Vec<u8>) {
        self.given_back += 1;
    }
}

/// A full copy of `payload` into `entry` at `generation`.
fn full(entry: u16, generation: u32, payload: &[u8]) -> Vec<u8> {
    frame(false, entry, generation, payload, payload)
}

/// A patch from `base` to `payload` for `entry` at `generation`.
fn patch(entry: u16, generation: u32, base: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0; payload.len() + 64];
    let limit = out.len();
    let Diff::Patch { patch_len } = Patcher::new(&mut out, limit)
        .expect("a patcher")
        .diff(base, payload)
        .expect("diffs")
    else {
        panic!("a patch within its limit");
    };
    out.truncate(patch_len);
    frame(true, entry, generation, payload, &out)
}

/// A frame's payload: its fixed fields for `payload`, then `body`.
fn frame(is_patch: bool, entry: u16, generation: u32, payload: &[u8], body: &[u8]) -> Vec<u8> {
    let mut bytes = AccountEntryHeader {
        patch: is_patch,
        entry,
        generation,
        payload_len: payload.len() as u32,
        payload_crc: payload_crc(payload),
    }
    .write()
    .expect("writes")
    .to_vec();
    bytes.extend_from_slice(body);
    bytes
}

/// Applies a frame's payload, returning the plain payload rebuilt.
fn apply(entries: &mut Entries<VecSource>, bytes: &[u8]) -> Result<Vec<u8>, EntryError> {
    let frame = AccountEntry::parse(bytes)?;
    let rebuilt = entries.prepare(&frame)?;
    let mut out = vec![0x55; rebuilt.payload_len()];
    rebuilt.write(&mut out)?;
    Ok(out)
}

/// A vote-shaped payload: `len` bytes, a few changed by `seed`.
fn payload(len: usize, seed: u8) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..len).map(|at| (at % 251) as u8).collect();
    for at in [3, 202, 1839].into_iter().filter(|&at| at < len) {
        bytes[at] = seed;
    }
    bytes
}

#[test]
fn a_full_copy_fills_an_entry_and_patches_follow() {
    let mut entries = Entries::new(VecSource::default());
    let first = payload(3870, 1);
    assert_eq!(apply(&mut entries, &full(9, 1, &first)), Ok(first.clone()));
    assert_eq!(entries.entry(9), Some((1, &first[..])));
    assert_eq!(entries.held(), 1);
    let mut base = first;
    for generation in 2..20 {
        let next = payload(3870, generation as u8);
        let rebuilt = apply(&mut entries, &patch(9, generation, &base, &next));
        assert_eq!(rebuilt, Ok(next.clone()));
        assert_eq!(entries.entry(9), Some((generation, &next[..])));
        base = next;
    }
    assert_eq!(entries.source().taken, 1, "one block, reused");
}

#[test]
fn a_full_copy_replaces_an_entry_at_any_generation() {
    let mut entries = Entries::new(VecSource::default());
    apply(&mut entries, &full(0, 5, &payload(100, 1))).expect("applies");
    let other = payload(80, 2);
    assert_eq!(apply(&mut entries, &full(0, 77, &other)), Ok(other.clone()));
    assert_eq!(entries.entry(0), Some((77, &other[..])));
    assert_eq!(entries.held(), 1);
    assert_eq!(entries.source().taken, 1, "a shorter copy keeps its block");
}

#[test]
fn a_longer_payload_replaces_the_block() {
    let mut entries = Entries::new(VecSource::default());
    let short = payload(100, 1);
    apply(&mut entries, &full(4, 1, &short)).expect("applies");
    // A patch growing the payload, then a longer full copy.
    let grown = payload(160, 2);
    assert_eq!(
        apply(&mut entries, &patch(4, 2, &short, &grown)),
        Ok(grown.clone())
    );
    assert_eq!(entries.source().given_back, 1);
    let longer = payload(4000, 3);
    assert_eq!(
        apply(&mut entries, &full(4, 3, &longer)),
        Ok(longer.clone())
    );
    assert_eq!(entries.source().taken, 3);
    assert_eq!(entries.source().given_back, 2);
    // Shrinking again keeps the longest block.
    let shrunk = payload(50, 4);
    assert_eq!(
        apply(&mut entries, &patch(4, 4, &longer, &shrunk)),
        Ok(shrunk.clone())
    );
    assert_eq!(entries.entry(4), Some((4, &shrunk[..])));
    assert_eq!(entries.source().taken, 3);
}

#[test]
fn the_first_and_last_entries_are_held() {
    let mut entries = Entries::new(VecSource::default());
    let last = (MAX_ENTRIES - 1) as u16;
    apply(&mut entries, &full(0, 1, b"first")).expect("applies");
    apply(&mut entries, &full(last, 1, b"last")).expect("applies");
    assert_eq!(entries.entry(0), Some((1, &b"first"[..])));
    assert_eq!(entries.entry(last), Some((1, &b"last"[..])));
    assert_eq!(entries.entry(MAX_ENTRIES as u16), None);
}

#[test]
fn an_empty_payload_is_held() {
    let mut entries = Entries::new(VecSource::default());
    assert_eq!(apply(&mut entries, &full(1, 1, b"")), Ok(vec![]));
    assert_eq!(entries.entry(1), Some((1, &b""[..])));
    let next = b"grown".to_vec();
    assert_eq!(apply(&mut entries, &patch(1, 2, b"", &next)), Ok(next));
}

#[test]
fn generations_wrap_from_max_to_one() {
    let mut entries = Entries::new(VecSource::default());
    let base = payload(64, 1);
    apply(&mut entries, &full(2, u32::MAX, &base)).expect("applies");
    let next = payload(64, 2);
    assert_eq!(next_generation(u32::MAX), 1);
    assert_eq!(
        apply(&mut entries, &patch(2, 1, &base, &next)),
        Ok(next.clone())
    );
    assert_eq!(entries.entry(2), Some((1, &next[..])));
}

#[test]
fn a_malformed_frame_is_refused() {
    let mut entries = Entries::new(VecSource::default());
    assert_eq!(
        apply(&mut entries, &[0; 3]),
        Err(EntryError::Frame(AccountEntryError::Truncated(3)))
    );
}

#[test]
fn a_patch_for_an_empty_entry_is_refused() {
    let mut entries = Entries::new(VecSource::default());
    let next = payload(64, 2);
    assert_eq!(
        apply(&mut entries, &patch(3, 2, &payload(64, 1), &next)),
        Err(EntryError::Empty(3))
    );
    assert_eq!(entries.entry(3), None);
    assert_eq!(entries.source().taken, 0);
}

/// Every mismatch below leaves the entry holding generation 5 of `base`.
fn held_at_five() -> (Entries<VecSource>, Vec<u8>) {
    let mut entries = Entries::new(VecSource::default());
    let base = payload(256, 1);
    apply(&mut entries, &full(6, 5, &base)).expect("applies");
    (entries, base)
}

#[test]
fn a_skipped_generation_is_refused() {
    let (mut entries, base) = held_at_five();
    let next = payload(256, 2);
    assert_eq!(
        apply(&mut entries, &patch(6, 7, &base, &next)),
        Err(EntryError::Generation {
            entry: 6,
            generation: 7,
            held: 5
        })
    );
    assert_eq!(entries.entry(6), Some((5, &base[..])));
}

#[test]
fn a_repeated_or_older_generation_is_refused() {
    for generation in [5, 4, 1, u32::MAX] {
        let (mut entries, base) = held_at_five();
        let next = payload(256, 2);
        assert!(matches!(
            apply(&mut entries, &patch(6, generation, &base, &next)),
            Err(EntryError::Generation { held: 5, .. })
        ));
        assert_eq!(entries.entry(6), Some((5, &base[..])));
    }
}

#[test]
fn a_patch_from_another_tiles_stream_is_refused() {
    // Another stream sent this entry other bytes at generation 5: its next patch follows
    // the generation, keeps the byte where the two differ, and so rebuilds other bytes.
    let (mut entries, held) = held_at_five();
    let mut foreign = held.clone();
    foreign[100] ^= 0xEE;
    let mut next = foreign.clone();
    next[3] ^= 0x11;
    assert!(matches!(
        apply(&mut entries, &patch(6, 6, &foreign, &next)),
        Err(EntryError::Crc { entry: 6, .. })
    ));
    assert_eq!(entries.entry(6), Some((5, &held[..])));
}

#[test]
fn a_wrong_crc_on_a_full_copy_is_refused() {
    let (mut entries, base) = held_at_five();
    let mut bytes = full(6, 6, &payload(256, 3));
    // The CRC field, at offset 12: flipped.
    bytes[12] ^= 1;
    assert!(matches!(
        apply(&mut entries, &bytes),
        Err(EntryError::Crc { entry: 6, .. })
    ));
    assert_eq!(entries.entry(6), Some((5, &base[..])));
}

#[test]
fn a_wrong_crc_on_a_patch_is_refused() {
    let (mut entries, base) = held_at_five();
    let mut bytes = patch(6, 6, &base, &payload(256, 3));
    bytes[12] ^= 1;
    assert!(matches!(
        apply(&mut entries, &bytes),
        Err(EntryError::Crc { entry: 6, .. })
    ));
    assert_eq!(entries.entry(6), Some((5, &base[..])));
}

#[test]
fn an_entry_corrupted_in_place_is_caught_by_the_crc() {
    let (mut entries, base) = held_at_five();
    let EntryState::Held { block, .. } = &mut entries.states[6] else {
        panic!("held");
    };
    // A byte the next patch keeps, changed behind the client's back.
    block[100] ^= 0xFF;
    let next = payload(256, 2);
    assert!(matches!(
        apply(&mut entries, &patch(6, 6, &base, &next)),
        Err(EntryError::Crc { entry: 6, .. })
    ));
}

#[test]
fn a_malformed_patch_is_refused() {
    let (mut entries, base) = held_at_five();
    let next = payload(256, 2);
    // A run kept past the base's 256 bytes, for a longer payload.
    let longer = payload(300, 2);
    let bytes = frame(true, 6, 6, &longer, &[0x80, 0x80, 0x80, 0x80, 0x01]);
    assert!(matches!(
        apply(&mut entries, &bytes),
        Err(EntryError::Patch(_))
    ));
    // Cut inside its literal.
    let mut cut = patch(6, 6, &base, &next);
    cut.truncate(cut.len() - 1);
    assert!(matches!(
        apply(&mut entries, &cut),
        Err(EntryError::Patch(_)) | Err(EntryError::Crc { .. })
    ));
    assert_eq!(entries.entry(6), Some((5, &base[..])));
}

#[test]
fn release_gives_every_block_back() {
    let mut entries = Entries::new(VecSource::default());
    for entry in 0..10 {
        apply(&mut entries, &full(entry, 1, &payload(64, 1))).expect("applies");
    }
    entries.release();
    assert_eq!(entries.source().given_back, 10);
    assert_eq!(entries.held(), 0);
    assert_eq!(entries.entry(0), None);
}

#[test]
fn every_entry_reused_for_new_accounts_stays_within_the_bound() {
    // A session whose entries are all filled, then each refilled by a full copy of
    // another account of the same size: blocks never grow past one per entry.
    let mut entries = Entries::new(VecSource::default());
    for round in 0..3u32 {
        for entry in 0..MAX_ENTRIES as u16 {
            apply(
                &mut entries,
                &full(entry, round + 1, &payload(64, round as u8)),
            )
            .expect("applies");
        }
    }
    assert_eq!(entries.held(), MAX_ENTRIES);
    assert_eq!(entries.source().taken, MAX_ENTRIES);
    assert_eq!(entries.source().given_back, 0);
}
