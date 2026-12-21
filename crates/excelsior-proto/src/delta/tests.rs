use std::{cell::Cell, rc::Rc};

use excelsior_wire::delta::{
    entry::next_generation,
    frame::{AccountDeltaHeader, DELTA_FIXED_LEN, MAX_DELTA_DATA_LEN},
    patch::{Diff, Patcher},
    release::delta_release_len,
};

use super::*;

/// Blocks taken and given back, shared so a dropped table's can still be read.
#[derive(Debug, Default)]
struct Counts {
    taken: Cell<usize>,
    given_back: Cell<usize>,
    /// Bytes in blocks out.
    out_bytes: Cell<usize>,
}

/// Blocks from the heap, counted.
#[derive(Debug, Default, Clone)]
struct VecSource(Rc<Counts>);

impl BlockSource for VecSource {
    type Block = Vec<u8>;

    fn take(&mut self, len: usize) -> Vec<u8> {
        self.0.taken.set(self.0.taken.get() + 1);
        self.0.out_bytes.set(self.0.out_bytes.get() + len);
        // Garbage, so a byte read before it was written shows.
        vec![0xAB; len]
    }

    fn give_back(&mut self, block: Vec<u8>) {
        self.0.given_back.set(self.0.given_back.get() + 1);
        self.0.out_bytes.set(self.0.out_bytes.get() - block.len());
    }
}

/// A table over a fresh source, and that source's counts.
fn table() -> (DeltaEntries<VecSource>, Rc<Counts>) {
    let source = VecSource::default();
    let counts = Rc::clone(&source.0);
    (DeltaEntries::new(source), counts)
}

/// The prefix every frame here carries.
const PREFIX: &[u8] = b"\x0a\x20the plain message's bytes before the data";

/// A full copy of `data` into `entry` at `generation`.
fn full(entry: u16, generation: u32, data: &[u8]) -> Vec<u8> {
    frame(header(entry, generation, data), data)
}

/// A patch from `base` to `data` for `entry` at `generation`.
fn patch(entry: u16, generation: u32, base: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0; data.len() + 64];
    let limit = out.len();
    let Diff::Patch { patch_len } = Patcher::new(&mut out, limit)
        .expect("a patcher")
        .diff(base, data)
        .expect("diffs")
    else {
        panic!("a patch within its limit");
    };
    out.truncate(patch_len);
    frame(patch_header(entry, generation, data), &out)
}

/// A full copy's fixed fields for `data` in `entry` at `generation`, after [`PREFIX`].
fn header(entry: u16, generation: u32, data: &[u8]) -> AccountDeltaHeader {
    AccountDeltaHeader {
        patch: false,
        entry,
        generation,
        data_len: data.len() as u32,
        prefix_len: PREFIX.len() as u32,
        data_crc: data_crc(data),
    }
}

/// A patch's fixed fields for `data` in `entry` at `generation`, after [`PREFIX`].
fn patch_header(entry: u16, generation: u32, data: &[u8]) -> AccountDeltaHeader {
    AccountDeltaHeader {
        patch: true,
        ..header(entry, generation, data)
    }
}

/// A frame's payload: `header`'s fixed fields, [`PREFIX`], then `tail`.
fn frame(header: AccountDeltaHeader, tail: &[u8]) -> Vec<u8> {
    let mut bytes = header.write().expect("writes").to_vec();
    bytes.extend_from_slice(PREFIX);
    bytes.extend_from_slice(tail);
    bytes
}

/// The plain payload a frame of `data` expands to.
fn plain(data: &[u8]) -> Vec<u8> {
    [PREFIX, data].concat()
}

/// Applies a frame's payload, returning the plain payload rebuilt.
fn apply(entries: &mut DeltaEntries<VecSource>, bytes: &[u8]) -> Result<Vec<u8>, DeltaError> {
    let frame = AccountDelta::parse(bytes)?;
    let rebuilt = entries.prepare(&frame)?;
    let mut out = vec![0x55; rebuilt.payload_len()];
    rebuilt.write(&mut out)?;
    Ok(out)
}

/// Releases `released` from `entries`, returning how many it emptied.
fn release(entries: &mut DeltaEntries<VecSource>, released: &[u16]) -> usize {
    let mut bytes = vec![0; delta_release_len(released.len())];
    DeltaRelease::write(released.iter().copied(), &mut bytes).expect("writes");
    entries.release(&DeltaRelease::parse(&bytes).expect("parses"))
}

/// Account data of `data_len` bytes, a few changed by `seed`.
fn data(data_len: usize, seed: u8) -> Vec<u8> {
    let mut bytes: Vec<u8> = (0..data_len).map(|at| (at % 251) as u8).collect();
    for at in [3, 202, 1839, 5000].into_iter().filter(|&at| at < data_len) {
        bytes[at] = seed;
    }
    bytes
}

#[test]
fn a_full_copy_fills_an_entry_and_patches_follow() {
    let (mut entries, counts) = table();
    let first = data(8000, 1);
    assert_eq!(apply(&mut entries, &full(9, 1, &first)), Ok(plain(&first)));
    assert_eq!(entries.entry(9), Some((1, &first[..])));
    assert_eq!((entries.held(), entries.held_bytes()), (1, 8000));
    let mut base = first;
    for generation in 2..20 {
        let next = data(8000, generation as u8);
        let rebuilt = apply(&mut entries, &patch(9, generation, &base, &next));
        assert_eq!(rebuilt, Ok(plain(&next)));
        assert_eq!(entries.entry(9), Some((generation, &next[..])));
        base = next;
    }
    assert_eq!(counts.taken.get(), 1, "one block, reused");
    assert_eq!(entries.held_bytes(), 8000);
}

#[test]
fn a_full_copy_replaces_an_entry_at_any_generation() {
    let (mut entries, counts) = table();
    apply(&mut entries, &full(0, 5, &data(100, 1))).expect("applies");
    for generation in [77, 5, 1, u32::MAX] {
        let other = data(80, generation as u8);
        assert_eq!(
            apply(&mut entries, &full(0, generation, &other)),
            Ok(plain(&other))
        );
        assert_eq!(entries.entry(0), Some((generation, &other[..])));
    }
    assert_eq!((entries.held(), entries.held_bytes()), (1, 80));
    // The 100-byte block, then one of 80 bytes, kept by every copy of that length.
    assert_eq!((counts.taken.get(), counts.given_back.get()), (2, 1));
    assert_eq!(counts.out_bytes.get(), 80);
}

#[test]
fn a_growing_and_shrinking_entry() {
    let (mut entries, counts) = table();
    // Each step, at generations 1 to 6: the frame, the data it rebuilds, and the blocks
    // taken and given back after it. A change of length takes a block of the new length; the same length
    // keeps the block.
    let short = data(100, 1);
    let grown = data(160, 2);
    let longer = data(6000, 3);
    let shrunk = data(50, 4);
    let regrown = data(5000, 5);
    let same = data(5000, 6);
    let steps = [
        (full(4, 1, &short), &short, (1, 0)),
        (patch(4, 2, &short, &grown), &grown, (2, 1)),
        (full(4, 3, &longer), &longer, (3, 2)),
        (patch(4, 4, &longer, &shrunk), &shrunk, (4, 3)),
        (patch(4, 5, &shrunk, &regrown), &regrown, (5, 4)),
        (patch(4, 6, &regrown, &same), &same, (5, 4)),
    ];
    for (generation, (bytes, rebuilt, blocks)) in (1..).zip(steps) {
        assert_eq!(apply(&mut entries, &bytes), Ok(plain(rebuilt)));
        assert_eq!(entries.entry(4), Some((generation, &rebuilt[..])));
        assert_eq!((counts.taken.get(), counts.given_back.get()), blocks);
        // The entry's block is exactly its data, never the longest it held.
        assert_eq!(entries.held_bytes(), rebuilt.len());
        assert_eq!(counts.out_bytes.get(), rebuilt.len());
    }
}

#[test]
fn the_first_and_last_entries_are_held() {
    let (mut entries, _) = table();
    let last = (MAX_ENTRIES - 1) as u16;
    apply(&mut entries, &full(0, 1, b"first")).expect("applies");
    apply(&mut entries, &full(last, 1, b"last")).expect("applies");
    assert_eq!(entries.entry(0), Some((1, &b"first"[..])));
    assert_eq!(entries.entry(last), Some((1, &b"last"[..])));
    assert_eq!(entries.entry(MAX_ENTRIES as u16), None);
    assert_eq!(entries.held(), 2);
}

#[test]
fn empty_data_is_held_and_grows() {
    let (mut entries, _) = table();
    assert_eq!(apply(&mut entries, &full(1, 1, b"")), Ok(plain(b"")));
    assert_eq!(entries.entry(1), Some((1, &b""[..])));
    let next = b"grown".to_vec();
    assert_eq!(
        apply(&mut entries, &patch(1, 2, b"", &next)),
        Ok(plain(&next))
    );
    assert_eq!(entries.entry(1), Some((2, &next[..])));
}

#[test]
fn an_empty_prefix_is_copied_as_nothing() {
    let (mut entries, _) = table();
    let whole = data(64, 1);
    let mut bytes = AccountDeltaHeader {
        patch: false,
        entry: 3,
        generation: 1,
        data_len: 64,
        prefix_len: 0,
        data_crc: data_crc(&whole),
    }
    .write()
    .expect("writes")
    .to_vec();
    bytes.extend_from_slice(&whole);
    assert_eq!(apply(&mut entries, &bytes), Ok(whole));
}

#[test]
fn generations_wrap_from_max_to_one() {
    let (mut entries, _) = table();
    let base = data(64, 1);
    apply(&mut entries, &full(2, u32::MAX, &base)).expect("applies");
    let next = data(64, 2);
    assert_eq!(next_generation(u32::MAX), 1);
    assert_eq!(
        apply(&mut entries, &patch(2, 1, &base, &next)),
        Ok(plain(&next))
    );
    assert_eq!(entries.entry(2), Some((1, &next[..])));
    // Generation 0 never comes: past 1, the patch goes on at 2.
    let after = data(64, 3);
    assert_eq!(
        apply(&mut entries, &patch(2, 2, &next, &after)),
        Ok(plain(&after))
    );
}

#[test]
fn a_malformed_frame_is_refused() {
    let (mut entries, counts) = table();
    assert_eq!(
        apply(&mut entries, &[0; 3]),
        Err(DeltaError::Frame(AccountDeltaError::Truncated(3)))
    );
    let mut past_entry = full(0, 1, b"x");
    past_entry[2..4].copy_from_slice(&(MAX_ENTRIES as u16).to_le_bytes());
    assert_eq!(
        apply(&mut entries, &past_entry),
        Err(DeltaError::Frame(AccountDeltaError::EntryIndex(
            MAX_ENTRIES as u16
        )))
    );
    let past = MAX_DELTA_DATA_LEN as u32 + 1;
    let mut past_data = patch(0, 2, b"x", b"y");
    past_data[8..12].copy_from_slice(&past.to_le_bytes());
    assert_eq!(
        apply(&mut entries, &past_data),
        Err(DeltaError::Frame(AccountDeltaError::DataTooLong(past)))
    );
    assert_eq!(counts.taken.get(), 0);
}

#[test]
fn a_patch_for_an_empty_entry_is_refused() {
    let (mut entries, counts) = table();
    let next = data(64, 2);
    assert_eq!(
        apply(&mut entries, &patch(3, 2, &data(64, 1), &next)),
        Err(DeltaError::NotHeld(3))
    );
    assert_eq!(entries.entry(3), None);
    assert_eq!(counts.taken.get(), 0);
}

/// Every mismatch below leaves entry 6 holding generation 5 of `base`.
fn held_at_five() -> (DeltaEntries<VecSource>, Rc<Counts>, Vec<u8>) {
    let (mut entries, counts) = table();
    let base = data(4100, 1);
    apply(&mut entries, &full(6, 5, &base)).expect("applies");
    (entries, counts, base)
}

/// Asserts entry 6 still holds generation 5 of `base`, in its one block.
fn still_at_five(entries: &DeltaEntries<VecSource>, counts: &Counts, base: &[u8]) {
    assert_eq!(entries.entry(6), Some((5, base)));
    assert_eq!((entries.held(), entries.held_bytes()), (1, base.len()));
    assert_eq!((counts.taken.get(), counts.given_back.get()), (1, 0));
}

#[test]
fn a_skipped_generation_is_refused() {
    let (mut entries, counts, base) = held_at_five();
    assert_eq!(
        apply(&mut entries, &patch(6, 7, &base, &data(4100, 2))),
        Err(DeltaError::Generation {
            entry: 6,
            generation: 7,
            held: 5
        })
    );
    still_at_five(&entries, &counts, &base);
}

#[test]
fn a_repeated_or_older_generation_is_refused() {
    for generation in [5, 4, 1, u32::MAX] {
        let (mut entries, counts, base) = held_at_five();
        assert!(matches!(
            apply(&mut entries, &patch(6, generation, &base, &data(4100, 2))),
            Err(DeltaError::Generation { held: 5, .. })
        ));
        still_at_five(&entries, &counts, &base);
    }
}

#[test]
fn a_patch_against_other_bytes_is_caught_by_the_crc() {
    // A patch of other bytes at generation 5 follows the generation, keeps the byte
    // where the two differ, and so rebuilds other bytes.
    let (mut entries, counts, held) = held_at_five();
    let mut foreign = held.clone();
    foreign[100] ^= 0xEE;
    let mut next = foreign.clone();
    next[3] ^= 0x11;
    assert!(matches!(
        apply(&mut entries, &patch(6, 6, &foreign, &next)),
        Err(DeltaError::Crc { entry: 6, .. })
    ));
    still_at_five(&entries, &counts, &held);
}

#[test]
fn a_wrong_crc_on_a_full_copy_is_refused() {
    let (mut entries, counts, base) = held_at_five();
    let mut bytes = full(6, 6, &data(4100, 3));
    // The CRC field, at offset 16: flipped.
    bytes[16] ^= 1;
    assert!(matches!(
        apply(&mut entries, &bytes),
        Err(DeltaError::Crc { entry: 6, .. })
    ));
    still_at_five(&entries, &counts, &base);
    // A longer copy, which would need a new block: none is taken.
    let mut bytes = full(6, 6, &data(9000, 3));
    bytes[16] ^= 1;
    assert!(matches!(
        apply(&mut entries, &bytes),
        Err(DeltaError::Crc { entry: 6, .. })
    ));
    still_at_five(&entries, &counts, &base);
}

#[test]
fn a_wrong_crc_on_a_full_copy_leaves_an_empty_entry_empty() {
    let (mut entries, counts) = table();
    let mut bytes = full(8, 1, &data(100, 1));
    bytes[16] ^= 0x80;
    assert!(matches!(
        apply(&mut entries, &bytes),
        Err(DeltaError::Crc { entry: 8, .. })
    ));
    assert_eq!(entries.entry(8), None);
    assert_eq!((entries.held(), counts.taken.get()), (0, 0));
}

#[test]
fn a_wrong_crc_on_a_patch_is_refused() {
    for next_len in [4100, 4000, 9000] {
        let (mut entries, counts, base) = held_at_five();
        let mut bytes = patch(6, 6, &base, &data(next_len, 3));
        bytes[16] ^= 1;
        assert!(matches!(
            apply(&mut entries, &bytes),
            Err(DeltaError::Crc { entry: 6, .. })
        ));
        still_at_five(&entries, &counts, &base);
    }
}

#[test]
fn an_entry_corrupted_in_place_is_caught_by_the_crc() {
    let (mut entries, _, base) = held_at_five();
    let DeltaEntryState::Held(held) = &mut entries.states[6] else {
        panic!("held");
    };
    // A byte the next patch keeps, changed behind the client's back.
    held.block[100] ^= 0xFF;
    assert!(matches!(
        apply(&mut entries, &patch(6, 6, &base, &data(4100, 2))),
        Err(DeltaError::Crc { entry: 6, .. })
    ));
}

#[test]
fn a_malformed_patch_is_refused() {
    let (mut entries, counts, base) = held_at_five();
    // A run of 5,000 bytes kept (varint `88 27`), past the base's 4,100, then an empty
    // literal, for longer data.
    let longer = data(9000, 2);
    let bytes = frame(patch_header(6, 6, &longer), &[0x88, 0x27, 0x00]);
    assert!(matches!(
        apply(&mut entries, &bytes),
        Err(DeltaError::Patch(PatchError::PastBaseEnd { .. }))
    ));
    still_at_five(&entries, &counts, &base);
    // Cut inside its literal.
    let mut cut = patch(6, 6, &base, &data(4100, 2));
    cut.truncate(cut.len() - 1);
    assert!(matches!(
        apply(&mut entries, &cut),
        Err(DeltaError::Patch(_))
    ));
    still_at_five(&entries, &counts, &base);
    // A varint past 5 bytes.
    let bytes = frame(patch_header(6, 6, &base), &[0x80; 6]);
    assert_eq!(
        apply(&mut entries, &bytes),
        Err(DeltaError::Patch(PatchError::BadVarint))
    );
    still_at_five(&entries, &counts, &base);
}

/// Asserts `bytes` applied to `held` (from [`held_at_five`]) rebuilds `next`, then restarts
/// `held`, or is refused as a malformed patch or a wrong CRC with the entry unchanged.
fn applied_or_refused(
    held: &mut (DeltaEntries<VecSource>, Rc<Counts>, Vec<u8>),
    bytes: &[u8],
    next: &[u8],
) {
    match apply(&mut held.0, bytes) {
        Ok(rebuilt) => {
            assert_eq!(rebuilt, plain(next));
            *held = held_at_five();
        }
        Err(DeltaError::Patch(_) | DeltaError::Crc { entry: 6, .. }) => {
            still_at_five(&held.0, &held.1, &held.2);
        }
        Err(other) => panic!("{other:?}"),
    }
}

#[test]
fn a_patch_cut_or_changed_at_every_byte_rebuilds_or_is_refused() {
    // A patch to data of the same length (applied in place), shorter and longer (a new
    // block).
    for next_len in [4100, 4000, 4600] {
        let mut table = held_at_five();
        let next = data(next_len, 2);
        let whole = patch(6, 6, &table.2, &next);
        let tail_at = DELTA_FIXED_LEN + PREFIX.len();
        for cut in tail_at..whole.len() {
            applied_or_refused(&mut table, &whole[..cut], &next);
        }
        for at in tail_at..whole.len() {
            for value in [0, 1, 0x7F, 0x80, 0xFF] {
                let mut changed = whole.clone();
                changed[at] = value;
                applied_or_refused(&mut table, &changed, &next);
            }
        }
        assert_eq!(apply(&mut table.0, &whole), Ok(plain(&next)));
    }
}

#[test]
fn a_release_frees_its_entries_and_a_patch_to_one_is_refused() {
    let (mut entries, counts) = table();
    let kept = data(4100, 1);
    for entry in [1, 2, 3] {
        apply(&mut entries, &full(entry, 1, &kept)).expect("applies");
    }
    assert_eq!(release(&mut entries, &[3, 1]), 2);
    assert_eq!(entries.entry(1), None);
    assert_eq!(entries.entry(3), None);
    assert_eq!(entries.entry(2), Some((1, &kept[..])));
    assert_eq!((entries.held(), entries.held_bytes()), (1, 4100));
    assert_eq!(counts.given_back.get(), 2);
    assert_eq!(
        apply(&mut entries, &patch(1, 2, &kept, &data(4100, 2))),
        Err(DeltaError::NotHeld(1))
    );
    // A full copy refills it, at any generation.
    let refill = data(5000, 7);
    assert_eq!(
        apply(&mut entries, &full(1, 9, &refill)),
        Ok(plain(&refill))
    );
    assert_eq!(entries.entry(1), Some((9, &refill[..])));
    let next = data(5000, 8);
    assert_eq!(
        apply(&mut entries, &patch(1, 10, &refill, &next)),
        Ok(plain(&next))
    );
}

#[test]
fn a_release_skips_an_entry_not_held() {
    let (mut entries, counts) = table();
    apply(&mut entries, &full(5, 1, b"held")).expect("applies");
    assert_eq!(release(&mut entries, &[4, 5, 4095]), 1);
    assert_eq!(release(&mut entries, &[5]), 0, "released already");
    assert_eq!(entries.held(), 0);
    assert_eq!(counts.given_back.get(), 1);
}

#[test]
fn a_release_of_no_entry_changes_nothing() {
    let (mut entries, counts) = table();
    apply(&mut entries, &full(5, 1, b"held")).expect("applies");
    assert_eq!(release(&mut entries, &[]), 0);
    assert_eq!(entries.entry(5), Some((1, &b"held"[..])));
    assert_eq!(counts.given_back.get(), 0);
}

#[test]
fn a_release_of_every_entry_empties_the_table() {
    let (mut entries, counts) = table();
    for entry in (0..MAX_ENTRIES as u16).step_by(7) {
        apply(&mut entries, &full(entry, 1, &data(64, 1))).expect("applies");
    }
    let every: Vec<u16> = (0..MAX_ENTRIES as u16).collect();
    let held = entries.held();
    assert_eq!(release(&mut entries, &every), held);
    assert_eq!((entries.held(), entries.held_bytes()), (0, 0));
    assert_eq!(counts.given_back.get(), counts.taken.get());
}

#[test]
fn clear_gives_every_block_back() {
    let (mut entries, counts) = table();
    for entry in 0..10 {
        apply(&mut entries, &full(entry, 1, &data(64, 1))).expect("applies");
    }
    entries.clear();
    assert_eq!(counts.given_back.get(), 10);
    assert_eq!((entries.held(), entries.held_bytes()), (0, 0));
    assert_eq!(entries.entry(0), None);
    entries.clear();
    assert_eq!(counts.given_back.get(), 10, "nothing left to give back");
}

#[test]
fn dropping_the_table_gives_every_block_back() {
    let (mut entries, counts) = table();
    for entry in [0, 100, 4095] {
        apply(&mut entries, &full(entry, 1, &data(5000, 1))).expect("applies");
    }
    drop(entries);
    assert_eq!((counts.taken.get(), counts.given_back.get()), (3, 3));
    assert_eq!(counts.out_bytes.get(), 0);
}

#[test]
#[should_panic(expected = "a buffer of the payload's length")]
fn a_buffer_of_another_length_panics() {
    let (mut entries, _) = table();
    let bytes = full(0, 1, b"data");
    let frame = AccountDelta::parse(&bytes).expect("parses");
    let rebuilt = entries.prepare(&frame).expect("prepares");
    let mut out = vec![0; rebuilt.payload_len() - 1];
    let _ = rebuilt.write(&mut out);
}

#[test]
fn every_entry_refilled_stays_within_one_block_each() {
    // Every entry filled, then each refilled by a full copy of the same size: blocks
    // never grow past one per entry.
    let (mut entries, counts) = table();
    for round in 0..3u32 {
        for entry in 0..MAX_ENTRIES as u16 {
            apply(
                &mut entries,
                &full(entry, round + 1, &data(64, round as u8)),
            )
            .expect("applies");
        }
    }
    assert_eq!(entries.held(), MAX_ENTRIES);
    assert_eq!(counts.taken.get(), MAX_ENTRIES);
    assert_eq!(counts.given_back.get(), 0);
}

#[test]
fn debug_shows_counts_never_data() {
    let (mut entries, _) = table();
    apply(&mut entries, &full(0, 1, b"secret-ish bytes")).expect("applies");
    let shown = format!("{entries:?}");
    assert!(shown.contains("held: 1"), "{shown}");
    assert!(!shown.contains("secret"), "{shown}");
}
