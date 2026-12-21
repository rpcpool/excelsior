use super::*;

/// Writes a release of `entries` into a buffer of exactly its length.
fn written(entries: &[u16]) -> Vec<u8> {
    let mut out = vec![0xEE; delta_release_len(entries.len())];
    let len = DeltaRelease::write(entries.iter().copied(), &mut out).expect("writes");
    assert_eq!(len, out.len());
    out
}

/// A payload of `count`, then `entries`, written by hand.
fn raw(count: u16, entries: &[u16]) -> Vec<u8> {
    let mut bytes = count.to_le_bytes().to_vec();
    for entry in entries {
        bytes.extend_from_slice(&entry.to_le_bytes());
    }
    bytes
}

#[test]
fn a_release_reads_back_in_order() {
    let bytes = written(&[9, 0, 4095, 17]);
    let release = DeltaRelease::parse(&bytes).expect("parses");
    assert_eq!(release.len(), 4);
    assert!(!release.is_empty());
    assert_eq!(release.entries().len(), 4);
    assert_eq!(release.entries().collect::<Vec<_>>(), [9, 0, 4095, 17]);
}

#[test]
fn the_layout_is_the_documented_one() {
    assert_eq!(written(&[0x0102, 0x0A03]), [2, 0, 0x02, 0x01, 0x03, 0x0A]);
}

#[test]
fn a_release_of_no_entry_is_valid_and_frees_nothing() {
    let bytes = written(&[]);
    assert_eq!(bytes, [0, 0]);
    let release = DeltaRelease::parse(&bytes).expect("parses");
    assert!(release.is_empty());
    assert_eq!(release.entries().next(), None);
}

#[test]
fn a_release_of_every_entry_is_taken() {
    let every: Vec<u16> = (0..MAX_ENTRIES as u16).rev().collect();
    let bytes = written(&every);
    assert_eq!(bytes.len(), MAX_DELTA_RELEASE_PAYLOAD);
    assert_eq!(MAX_DELTA_RELEASE_PAYLOAD, 8194);
    let release = DeltaRelease::parse(&bytes).expect("parses");
    assert_eq!(release.len(), MAX_ENTRIES);
    assert!(release.entries().eq(every.iter().copied()));
}

#[test]
fn a_count_past_the_table_is_refused() {
    let past = MAX_ENTRIES as u16 + 1;
    let every_and_one: Vec<u16> = (0..past).collect();
    let mut out = vec![0; delta_release_len(every_and_one.len())];
    assert_eq!(
        DeltaRelease::write(every_and_one.iter().copied(), &mut out),
        Err(DeltaReleaseError::TooMany {
            count: MAX_ENTRIES + 1
        })
    );
    for count in [past, u16::MAX] {
        assert_eq!(
            DeltaRelease::parse(&raw(count, &every_and_one)),
            Err(DeltaReleaseError::TooMany {
                count: usize::from(count)
            })
        );
    }
}

#[test]
fn the_last_entry_is_taken_and_one_past_refused() {
    let last = MAX_ENTRIES as u16 - 1;
    assert_eq!(
        DeltaRelease::parse(&raw(1, &[last]))
            .expect("parses")
            .entries()
            .collect::<Vec<_>>(),
        [last]
    );
    for past in [MAX_ENTRIES as u16, u16::MAX] {
        let mut out = [0; 8];
        assert_eq!(
            DeltaRelease::write([3, past].into_iter(), &mut out),
            Err(DeltaReleaseError::EntryIndex(past))
        );
        assert_eq!(out, [0; 8], "nothing written");
        assert_eq!(
            DeltaRelease::parse(&raw(2, &[3, past])),
            Err(DeltaReleaseError::EntryIndex(past))
        );
    }
}

#[test]
fn an_entry_named_twice_is_refused() {
    let mut out = [0; 8];
    assert_eq!(
        DeltaRelease::write([5, 6, 5].into_iter(), &mut out),
        Err(DeltaReleaseError::RepeatedEntry(5))
    );
    assert_eq!(
        DeltaRelease::parse(&raw(3, &[5, 6, 5])),
        Err(DeltaReleaseError::RepeatedEntry(5))
    );
    // Entries 63 and 64 are in two words of the bitmap: both taken.
    assert!(DeltaRelease::parse(&raw(2, &[63, 64])).is_ok());
}

#[test]
fn a_payload_of_another_length_than_its_count_is_refused() {
    for (count, entries) in [(2, &[1u16][..]), (1, &[1, 2][..]), (0, &[1][..])] {
        let bytes = raw(count, entries);
        assert_eq!(
            DeltaRelease::parse(&bytes),
            Err(DeltaReleaseError::LengthMismatch {
                expected: delta_release_len(usize::from(count)),
                got: bytes.len(),
            })
        );
    }
    // An odd byte past the last entry.
    let mut bytes = raw(1, &[1]);
    bytes.push(0);
    assert!(matches!(
        DeltaRelease::parse(&bytes),
        Err(DeltaReleaseError::LengthMismatch {
            expected: 4,
            got: 5
        })
    ));
}

#[test]
fn a_release_cut_at_every_byte_is_refused() {
    let bytes = written(&[1, 2, 3]);
    for cut in 0..bytes.len() {
        let expected = if cut < COUNT_LEN {
            DeltaReleaseError::Truncated(cut)
        } else {
            DeltaReleaseError::LengthMismatch {
                expected: bytes.len(),
                got: cut,
            }
        };
        assert_eq!(
            DeltaRelease::parse(&bytes[..cut]),
            Err(expected),
            "cut at {cut}"
        );
    }
}

#[test]
fn every_byte_changed_parses_or_is_refused_without_panic() {
    let bytes = written(&[1, 2, 4094]);
    for at in 0..bytes.len() {
        for value in [0u8, 1, 0x0F, 0x10, 0x7F, 0xFF] {
            let mut changed = bytes.clone();
            changed[at] = value;
            if let Ok(release) = DeltaRelease::parse(&changed) {
                // Whatever parses keeps every documented bound.
                assert_eq!(delta_release_len(release.len()), changed.len());
                let entries: Vec<u16> = release.entries().collect();
                assert!(
                    entries
                        .iter()
                        .all(|&entry| usize::from(entry) < MAX_ENTRIES)
                );
                let mut distinct = entries.clone();
                distinct.sort_unstable();
                distinct.dedup();
                assert_eq!(distinct.len(), entries.len());
            }
        }
    }
}

#[test]
fn a_short_buffer_is_refused_with_nothing_written() {
    let mut out = [0xEE; 5];
    assert_eq!(
        DeltaRelease::write([1, 2].into_iter(), &mut out),
        Err(DeltaReleaseError::BufferTooShort { needed: 6, got: 5 })
    );
    assert_eq!(out, [0xEE; 5]);
    // A longer buffer keeps its bytes past the payload.
    let mut out = [0xEE; 8];
    assert_eq!(DeltaRelease::write([1, 2].into_iter(), &mut out), Ok(6));
    assert_eq!(out, [2, 0, 1, 0, 2, 0, 0xEE, 0xEE]);
}
