use super::*;

/// A header of entry 7, generation 3, for `payload`.
fn header(patch: bool, payload_len: u32) -> AccountEntryHeader {
    AccountEntryHeader {
        patch,
        entry: 7,
        generation: 3,
        payload_len,
        payload_crc: 0xDEAD_BEEF,
    }
}

/// A frame's payload: `header`'s bytes, then `body`.
fn frame(header: &AccountEntryHeader, body: &[u8]) -> Vec<u8> {
    let mut bytes = header.write().expect("writes").to_vec();
    bytes.extend_from_slice(body);
    bytes
}

#[test]
fn a_full_copy_reads_back() {
    let payload = b"the plain payload";
    let bytes = frame(&header(false, payload.len() as u32), payload);
    let entry = AccountEntry::parse(&bytes).expect("parses");
    assert_eq!(entry.entry(), 7);
    assert_eq!(entry.generation(), 3);
    assert_eq!(entry.payload_len(), payload.len());
    assert_eq!(entry.payload_crc(), 0xDEAD_BEEF);
    assert_eq!(entry.body(), EntryBody::Full(payload));
}

#[test]
fn a_patch_reads_back_with_a_body_of_any_length() {
    for body in [
        &b""[..],
        b"x",
        b"a much longer patch than the payload it rebuilds",
    ] {
        let bytes = frame(&header(true, 5), body);
        let entry = AccountEntry::parse(&bytes).expect("parses");
        assert_eq!(entry.body(), EntryBody::Patch(body));
        assert_eq!(entry.payload_len(), 5);
    }
}

#[test]
fn the_layout_is_the_documented_one() {
    let bytes = AccountEntryHeader {
        patch: true,
        entry: 0x0102,
        generation: 0x0304_0506,
        payload_len: 0x0708,
        payload_crc: 0x090A_0B0C,
    }
    .write()
    .expect("writes");
    assert_eq!(
        bytes,
        [
            1, 0, 0x02, 0x01, 0x06, 0x05, 0x04, 0x03, 0x08, 0x07, 0, 0, 0x0C, 0x0B, 0x0A, 0x09
        ]
    );
}

#[test]
fn under_the_fixed_fields_is_truncated() {
    let bytes = frame(&header(false, 0), b"");
    for cut in 0..ENTRY_FRAME_HEADER_LEN {
        assert_eq!(
            AccountEntry::parse(&bytes[..cut]),
            Err(AccountEntryError::Truncated(cut))
        );
    }
    assert!(AccountEntry::parse(&bytes).is_ok());
}

#[test]
fn an_unknown_flag_is_refused() {
    for bit in 1..8 {
        let mut bytes = frame(&header(false, 0), b"");
        bytes[0] |= 1 << bit;
        assert_eq!(
            AccountEntry::parse(&bytes),
            Err(AccountEntryError::UnknownFlags(bytes[0]))
        );
    }
}

#[test]
fn the_reserved_byte_set_is_refused() {
    let mut bytes = frame(&header(false, 0), b"");
    bytes[RESERVED_AT] = 0x40;
    assert_eq!(
        AccountEntry::parse(&bytes),
        Err(AccountEntryError::Reserved(0x40))
    );
}

#[test]
fn the_last_entry_is_taken_and_one_past_refused() {
    let mut last = header(false, 0);
    last.entry = (MAX_ENTRIES - 1) as u16;
    let bytes = frame(&last, b"");
    let entry = AccountEntry::parse(&bytes).expect("parses");
    assert_eq!(usize::from(entry.entry()), MAX_ENTRIES - 1);

    let past = AccountEntryHeader {
        entry: MAX_ENTRIES as u16,
        ..last
    };
    assert_eq!(
        past.write(),
        Err(AccountEntryError::EntryIndex(MAX_ENTRIES as u16))
    );
    let mut bytes = frame(&last, b"");
    bytes[ENTRY_AT..GENERATION_AT].copy_from_slice(&(MAX_ENTRIES as u16).to_le_bytes());
    assert_eq!(
        AccountEntry::parse(&bytes),
        Err(AccountEntryError::EntryIndex(MAX_ENTRIES as u16))
    );
}

#[test]
fn generation_zero_is_refused() {
    let zero = AccountEntryHeader {
        generation: 0,
        ..header(false, 0)
    };
    assert_eq!(zero.write(), Err(AccountEntryError::ZeroGeneration));
    let mut bytes = frame(&header(false, 0), b"");
    bytes[GENERATION_AT..PAYLOAD_LEN_AT].fill(0);
    assert_eq!(
        AccountEntry::parse(&bytes),
        Err(AccountEntryError::ZeroGeneration)
    );
}

#[test]
fn payload_lengths_up_to_max_entry_payload_are_taken() {
    for payload_len in [0, MAX_ENTRY_PAYLOAD as u32] {
        let bytes = frame(&header(true, payload_len), b"");
        assert_eq!(
            AccountEntry::parse(&bytes).expect("parses").payload_len(),
            payload_len as usize
        );
    }
    let past = MAX_ENTRY_PAYLOAD as u32 + 1;
    assert_eq!(
        header(true, past).write(),
        Err(AccountEntryError::PayloadTooLong(past))
    );
    let mut bytes = frame(&header(true, 0), b"");
    bytes[PAYLOAD_LEN_AT..PAYLOAD_CRC_AT].copy_from_slice(&past.to_le_bytes());
    assert_eq!(
        AccountEntry::parse(&bytes),
        Err(AccountEntryError::PayloadTooLong(past))
    );
}

#[test]
fn a_full_copy_exactly_at_max_entry_payload_parses_and_one_byte_longer_is_refused() {
    let payload = vec![0xAB; MAX_ENTRY_PAYLOAD];
    let bytes = frame(&header(false, MAX_ENTRY_PAYLOAD as u32), &payload);
    let entry = AccountEntry::parse(&bytes).expect("parses");
    assert_eq!(entry.body(), EntryBody::Full(&payload[..]));
    let past = MAX_ENTRY_PAYLOAD as u32 + 1;
    let mut bytes = frame(&header(false, MAX_ENTRY_PAYLOAD as u32), &payload);
    bytes.push(0xAB);
    bytes[PAYLOAD_LEN_AT..PAYLOAD_CRC_AT].copy_from_slice(&past.to_le_bytes());
    assert_eq!(
        AccountEntry::parse(&bytes),
        Err(AccountEntryError::PayloadTooLong(past))
    );
}

#[test]
fn a_full_copy_of_another_length_is_refused() {
    for body_len in [0, 4, 6, 100] {
        let bytes = frame(&header(false, 5), &vec![1; body_len]);
        assert_eq!(
            AccountEntry::parse(&bytes),
            Err(AccountEntryError::FullLen {
                payload_len: 5,
                body_len,
            })
        );
    }
}

#[test]
fn a_full_copy_cut_at_every_byte_is_refused() {
    let payload = [9u8; 40];
    let bytes = frame(&header(false, payload.len() as u32), &payload);
    for cut in 0..bytes.len() {
        assert!(AccountEntry::parse(&bytes[..cut]).is_err(), "cut at {cut}");
    }
}

#[test]
fn every_byte_changed_parses_or_is_refused_without_panic() {
    let payload = [9u8; 40];
    for patch in [false, true] {
        let bytes = frame(&header(patch, payload.len() as u32), &payload);
        for at in 0..bytes.len() {
            for value in [0u8, 1, 0x7F, 0xFF] {
                let mut changed = bytes.clone();
                changed[at] = value;
                if let Ok(entry) = AccountEntry::parse(&changed) {
                    // Whatever parses keeps every documented bound.
                    assert!(usize::from(entry.entry()) < MAX_ENTRIES);
                    assert_ne!(entry.generation(), 0);
                    assert!(entry.payload_len() <= MAX_ENTRY_PAYLOAD);
                    if let EntryBody::Full(body) = entry.body() {
                        assert_eq!(body.len(), entry.payload_len());
                    }
                }
            }
        }
    }
}

#[test]
fn generations_wrap_past_zero() {
    assert_eq!(next_generation(1), 2);
    assert_eq!(next_generation(u32::MAX - 1), u32::MAX);
    assert_eq!(next_generation(u32::MAX), 1);
    assert_eq!(previous_generation(2), 1);
    assert_eq!(previous_generation(1), u32::MAX);
    for generation in [1, 2, 1000, u32::MAX - 1, u32::MAX] {
        assert_eq!(previous_generation(next_generation(generation)), generation);
    }
}

#[test]
fn the_crc_is_crc32_ieee() {
    // The CRC-32 check value of "123456789" (IEEE 802.3).
    assert_eq!(payload_crc(b"123456789"), 0xCBF4_3926);
    assert_eq!(payload_crc(b""), 0);
}
