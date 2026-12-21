use super::*;

/// A header for entry 7 at generation 3, with these lengths.
fn header(patch: bool, data_len: u32, prefix_len: u32) -> AccountDeltaHeader {
    AccountDeltaHeader {
        patch,
        entry: 7,
        generation: 3,
        data_len,
        prefix_len,
        data_crc: 0xDEAD_BEEF,
    }
}

/// A payload: `header`'s bytes, then `prefix`, then `tail`.
fn payload(header: &AccountDeltaHeader, prefix: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut bytes = header.write().expect("writes").to_vec();
    bytes.extend_from_slice(prefix);
    bytes.extend_from_slice(tail);
    bytes
}

/// A full copy of 10 bytes of data behind a 6-byte prefix.
fn full_copy() -> Vec<u8> {
    payload(&header(false, 10, 6), b"prefix", &[0xAB; 10])
}

#[test]
fn a_full_copy_reads_back() {
    let bytes = full_copy();
    let delta = AccountDelta::parse(&bytes).expect("parses");
    assert_eq!(delta.entry(), 7);
    assert_eq!(delta.generation(), 3);
    assert_eq!(delta.data_len(), 10);
    assert_eq!(delta.data_crc(), 0xDEAD_BEEF);
    assert_eq!(delta.prefix(), b"prefix");
    assert_eq!(delta.tail(), DeltaTail::Data(&[0xAB; 10]));
    assert_eq!(delta.payload_len(), 16);
}

#[test]
fn a_patch_reads_back_with_a_tail_of_any_length() {
    for tail in [&b""[..], b"x", b"a patch longer than the data it rebuilds"] {
        let bytes = payload(&header(true, 5, 3), b"pre", tail);
        let delta = AccountDelta::parse(&bytes).expect("parses");
        assert_eq!(delta.tail(), DeltaTail::Patch(tail));
        assert_eq!(delta.prefix(), b"pre");
        assert_eq!(delta.data_len(), 5);
        assert_eq!(delta.payload_len(), 8);
    }
}

#[test]
fn an_empty_prefix_and_empty_data_read_back() {
    let bytes = payload(&header(false, 0, 0), b"", b"");
    let delta = AccountDelta::parse(&bytes).expect("parses");
    assert_eq!(delta.prefix(), b"");
    assert_eq!(delta.tail(), DeltaTail::Data(b""));
    assert_eq!(delta.payload_len(), 0);
}

#[test]
fn the_layout_is_the_documented_one() {
    let bytes = AccountDeltaHeader {
        patch: true,
        entry: 0x0102,
        generation: 0x0304_0506,
        data_len: 0x0007_0809,
        prefix_len: 0x0A0B,
        data_crc: 0x0C0D_0E0F,
    }
    .write()
    .expect("writes");
    assert_eq!(
        bytes,
        [
            1, 0, 0x02, 0x01, 0x06, 0x05, 0x04, 0x03, 0x09, 0x08, 0x07, 0, 0x0B, 0x0A, 0, 0, 0x0F,
            0x0E, 0x0D, 0x0C
        ]
    );
    assert_eq!(full_copy()[0], 0, "a full copy's flags are clear");
}

#[test]
fn under_the_fixed_fields_is_truncated() {
    let bytes = payload(&header(false, 0, 0), b"", b"");
    for cut in 0..DELTA_FIXED_LEN {
        assert_eq!(
            AccountDelta::parse(&bytes[..cut]),
            Err(AccountDeltaError::Truncated(cut))
        );
    }
    assert!(AccountDelta::parse(&bytes).is_ok());
}

#[test]
fn an_unknown_flag_is_refused() {
    for patch in [false, true] {
        for bit in 1..8 {
            let mut bytes = full_copy();
            bytes[0] = u8::from(patch) | 1 << bit;
            assert_eq!(
                AccountDelta::parse(&bytes),
                Err(AccountDeltaError::UnknownFlags(bytes[0]))
            );
        }
    }
}

#[test]
fn the_reserved_byte_set_is_refused() {
    for value in [1, 0x40, 0xFF] {
        let mut bytes = full_copy();
        bytes[RESERVED_AT] = value;
        assert_eq!(
            AccountDelta::parse(&bytes),
            Err(AccountDeltaError::Reserved(value))
        );
    }
}

#[test]
fn the_last_entry_is_taken_and_one_past_refused() {
    let last = AccountDeltaHeader {
        entry: (MAX_ENTRIES - 1) as u16,
        ..header(false, 0, 0)
    };
    let bytes = payload(&last, b"", b"");
    assert_eq!(
        usize::from(AccountDelta::parse(&bytes).expect("parses").entry()),
        MAX_ENTRIES - 1
    );
    for past in [MAX_ENTRIES as u16, u16::MAX] {
        assert_eq!(
            AccountDeltaHeader {
                entry: past,
                ..last
            }
            .write(),
            Err(AccountDeltaError::EntryIndex(past))
        );
        let mut bytes = payload(&last, b"", b"");
        bytes[ENTRY_AT..GENERATION_AT].copy_from_slice(&past.to_le_bytes());
        assert_eq!(
            AccountDelta::parse(&bytes),
            Err(AccountDeltaError::EntryIndex(past))
        );
    }
}

#[test]
fn generation_zero_is_refused_and_the_largest_taken() {
    let zero = AccountDeltaHeader {
        generation: 0,
        ..header(false, 0, 0)
    };
    assert_eq!(zero.write(), Err(AccountDeltaError::ZeroGeneration));
    let mut bytes = payload(&header(false, 0, 0), b"", b"");
    bytes[GENERATION_AT..DATA_LEN_AT].fill(0);
    assert_eq!(
        AccountDelta::parse(&bytes),
        Err(AccountDeltaError::ZeroGeneration)
    );
    let largest = AccountDeltaHeader {
        generation: u32::MAX,
        ..header(false, 0, 0)
    };
    let bytes = payload(&largest, b"", b"");
    assert_eq!(
        AccountDelta::parse(&bytes).expect("parses").generation(),
        u32::MAX
    );
}

#[test]
fn data_up_to_max_delta_data_len_is_taken_and_one_past_refused() {
    let max = MAX_DELTA_DATA_LEN as u32;
    let bytes = payload(&header(true, max, 0), b"", b"");
    assert_eq!(
        AccountDelta::parse(&bytes).expect("parses").data_len(),
        MAX_DELTA_DATA_LEN
    );
    let past = max + 1;
    assert_eq!(
        header(true, past, 0).write(),
        Err(AccountDeltaError::DataTooLong(past))
    );
    let mut bytes = payload(&header(true, 0, 0), b"", b"");
    for data_len in [past, u32::MAX] {
        bytes[DATA_LEN_AT..PREFIX_LEN_AT].copy_from_slice(&data_len.to_le_bytes());
        assert_eq!(
            AccountDelta::parse(&bytes),
            Err(AccountDeltaError::DataTooLong(data_len))
        );
    }
}

#[test]
fn a_full_copy_of_max_delta_data_len_parses() {
    let data = vec![0x5A; MAX_DELTA_DATA_LEN];
    let bytes = payload(&header(false, MAX_DELTA_DATA_LEN as u32, 2), b"pp", &data);
    let delta = AccountDelta::parse(&bytes).expect("parses");
    assert_eq!(delta.tail(), DeltaTail::Data(&data[..]));
    assert_eq!(delta.payload_len(), MAX_DELTA_DATA_LEN + 2);
}

#[test]
fn a_prefix_up_to_the_payload_is_taken_and_one_past_refused() {
    // A patch: whatever follows the prefix is its tail, so a prefix that takes every
    // byte left leaves an empty patch.
    let bytes = payload(&header(true, 4, 9), b"the whole", b"");
    let delta = AccountDelta::parse(&bytes).expect("parses");
    assert_eq!(delta.prefix(), b"the whole");
    assert_eq!(delta.tail(), DeltaTail::Patch(b""));
    let mut bytes = bytes;
    bytes[PREFIX_LEN_AT..DATA_CRC_AT].copy_from_slice(&10u32.to_le_bytes());
    assert_eq!(
        AccountDelta::parse(&bytes),
        Err(AccountDeltaError::PrefixPastPayload {
            prefix_len: 10,
            available: 9
        })
    );
    bytes[PREFIX_LEN_AT..DATA_CRC_AT].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        AccountDelta::parse(&bytes),
        Err(AccountDeltaError::PrefixPastPayload {
            prefix_len: u32::MAX,
            available: 9
        })
    );
}

#[test]
fn the_expanded_payload_up_to_max_server_frame_is_taken_and_one_past_refused() {
    let data_len = MAX_DELTA_DATA_LEN as u32;
    let prefix_len = (MAX_SERVER_FRAME - MAX_DELTA_DATA_LEN) as u32;
    let prefix = vec![1; prefix_len as usize];
    let at_limit = payload(&header(true, data_len, prefix_len), &prefix, b"");
    assert_eq!(
        AccountDelta::parse(&at_limit)
            .expect("parses")
            .payload_len(),
        MAX_SERVER_FRAME
    );
    let past = header(true, data_len, prefix_len + 1);
    assert_eq!(
        past.write(),
        Err(AccountDeltaError::PayloadTooLong {
            payload_len: MAX_SERVER_FRAME + 1,
            max: MAX_SERVER_FRAME
        })
    );
    let mut bytes = at_limit;
    bytes.push(1);
    bytes[PREFIX_LEN_AT..DATA_CRC_AT].copy_from_slice(&(prefix_len + 1).to_le_bytes());
    assert_eq!(
        AccountDelta::parse(&bytes),
        Err(AccountDeltaError::PayloadTooLong {
            payload_len: MAX_SERVER_FRAME + 1,
            max: MAX_SERVER_FRAME
        })
    );
}

#[test]
fn a_full_copy_of_another_length_is_refused() {
    for tail_len in [0, 9, 11, 100] {
        let bytes = payload(&header(false, 10, 6), b"prefix", &vec![1; tail_len]);
        assert_eq!(
            AccountDelta::parse(&bytes),
            Err(AccountDeltaError::DataLen {
                data_len: 10,
                tail_len,
            })
        );
    }
}

#[test]
fn a_full_copy_cut_at_every_byte_is_refused() {
    let bytes = full_copy();
    for cut in 0..bytes.len() {
        assert!(AccountDelta::parse(&bytes[..cut]).is_err(), "cut at {cut}");
    }
}

#[test]
fn a_patch_cut_at_every_byte_is_refused_or_keeps_its_bounds() {
    let bytes = payload(&header(true, 10, 6), b"prefix", b"patch");
    for cut in 0..bytes.len() {
        match AccountDelta::parse(&bytes[..cut]) {
            // Cut inside the tail: the patch is shorter, which only applying it shows.
            Ok(delta) => {
                assert!(cut >= DELTA_FIXED_LEN + 6, "cut at {cut}");
                assert_eq!(delta.tail(), DeltaTail::Patch(&b"patch"[..cut - 26]));
            }
            Err(_) => assert!(cut < DELTA_FIXED_LEN + 6, "cut at {cut}"),
        }
    }
}

#[test]
fn every_byte_changed_parses_or_is_refused_without_panic() {
    for patch in [false, true] {
        let bytes = payload(&header(patch, 10, 6), b"prefix", &[9; 10]);
        for at in 0..bytes.len() {
            for value in [0u8, 1, 0x7F, 0x80, 0xFF] {
                let mut changed = bytes.clone();
                changed[at] = value;
                if let Ok(delta) = AccountDelta::parse(&changed) {
                    // Whatever parses keeps every documented bound.
                    assert!(usize::from(delta.entry()) < MAX_ENTRIES);
                    assert_ne!(delta.generation(), 0);
                    assert!(delta.data_len() <= MAX_DELTA_DATA_LEN);
                    assert!(delta.payload_len() <= MAX_SERVER_FRAME);
                    assert_eq!(
                        DELTA_FIXED_LEN + delta.prefix().len() + tail_len(delta.tail()),
                        changed.len()
                    );
                    if let DeltaTail::Data(data) = delta.tail() {
                        assert_eq!(data.len(), delta.data_len());
                    }
                }
            }
        }
    }
}

/// The tail's length, whatever its form.
fn tail_len(tail: DeltaTail<'_>) -> usize {
    match tail {
        DeltaTail::Patch(bytes) | DeltaTail::Data(bytes) => bytes.len(),
    }
}

#[test]
fn the_crc_is_crc32_ieee() {
    // The CRC-32 check value of "123456789" (IEEE 802.3), as kind 6's.
    assert_eq!(data_crc(b"123456789"), 0xCBF4_3926);
    assert_eq!(data_crc(b""), 0);
    assert_eq!(
        data_crc(b"123456789"),
        super::super::entry::payload_crc(b"123456789")
    );
}
