use super::*;

/// The header whose bytes, read as a little-endian `u64`, are `value`.
fn raw(value: u64) -> [u8; HEADER_LEN] {
    value.to_le_bytes()
}

/// The [`FrameHeader`] [`parse_header`] reads from a plain header of `kind` and `len`.
fn plain(kind: FrameKind, len: usize) -> FrameHeader {
    FrameHeader {
        kind,
        zle: false,
        keys: false,
        len,
    }
}

const KINDS: [FrameKind; 7] = [
    FrameKind::Data,
    FrameKind::Terminal,
    FrameKind::Hello,
    FrameKind::DeltaRelease,
    FrameKind::AccountDelta,
    FrameKind::KeyTable,
    FrameKind::AccountEntry,
];

/// The header is `len` (`u32` LE), `flags` (`u16` LE), `kind` (`u8`) and a zero byte, as
/// PROTOCOL.md's examples spell it.
#[test]
fn the_header_is_four_fields_on_the_wire() {
    assert_eq!(HEADER_LEN, 8);
    assert_eq!(header(300), [0x2C, 0x01, 0, 0, 0, 0, 0, 0]);
    assert_eq!(
        frame_header(FrameKind::AccountEntry, 0x0403_0201),
        [1, 2, 3, 4, 0, 0, 6, 0]
    );
    assert_eq!(zle_header(300), [0x2C, 0x01, 0, 0, 0x01, 0, 0, 0]);
    assert_eq!(keys_header(300), [0x2C, 0x01, 0, 0, 0x02, 0, 0, 0]);
    for (byte, kind) in KINDS.into_iter().enumerate() {
        assert_eq!(usize::from(kind.byte()), byte);
        assert_eq!(usize::from(frame_header(kind, 10)[6]), byte);
        assert_eq!(
            u64::from_le_bytes(frame_header(kind, 10)),
            kind.header_bits() | 10
        );
    }
    assert_eq!(ZLE_FLAG, 1 << 32);
    assert_eq!(KEYS_FLAG, 1 << 33);
}

/// A header round-trips its kind and length, and refuses unknown kinds and lengths past
/// the limit.
#[test]
fn headers() {
    assert_eq!(
        parse_header(header(1234), 2000),
        Ok(plain(FrameKind::Data, 1234))
    );
    assert_eq!(parse_header(header(0), 0), Ok(plain(FrameKind::Data, 0)));
    for kind in KINDS {
        assert_eq!(
            parse_header(frame_header(kind, 10), 2000),
            Ok(plain(kind, 10))
        );
    }
    assert_eq!(
        parse_header(header(2001), 2000),
        Err(FrameError::TooLong {
            len: 2001,
            max: 2000
        })
    );
    for kind in 7..=255u8 {
        assert_eq!(
            parse_header(raw(u64::from(kind) << 48 | 10), 2000),
            Err(FrameError::UnknownKind(kind))
        );
    }
    assert_eq!(
        parse_header(raw(12 << 20), MAX_SERVER_FRAME),
        Ok(plain(FrameKind::Data, 12 << 20))
    );
}

/// A ZLE data frame round-trips its flag and length; its header is a plain one with
/// [`ZLE_FLAG`] set.
#[test]
fn zle_headers() {
    assert_eq!(
        parse_header(zle_header(520_004), MAX_SERVER_FRAME),
        Ok(FrameHeader {
            kind: FrameKind::Data,
            zle: true,
            keys: false,
            len: 520_004
        })
    );
    assert_eq!(
        u64::from_le_bytes(zle_header(77)),
        u64::from_le_bytes(header(77)) | ZLE_FLAG
    );
    // A 1.6 MB order book, plain then compressed.
    assert_eq!(header(1_622_180), [0xA4, 0xC0, 0x18, 0x00, 0, 0, 0, 0]);
    assert_eq!(zle_header(520_004), [0x44, 0xEF, 0x07, 0x00, 0x01, 0, 0, 0]);
    // The compressed length is checked against the limit like any other.
    assert_eq!(
        parse_header(zle_header(2001), 2000),
        Err(FrameError::TooLong {
            len: 2001,
            max: 2000
        })
    );
}

/// An account delta and an account entry frame may be ZLE-compressed, as a data frame
/// may.
#[test]
fn zle_on_an_account_delta_and_an_account_entry() {
    for kind in [FrameKind::AccountDelta, FrameKind::AccountEntry] {
        let value = kind.header_bits() | ZLE_FLAG | 10;
        assert_eq!(
            parse_header(raw(value), 2000),
            Ok(FrameHeader {
                kind,
                zle: true,
                keys: false,
                len: 10
            })
        );
        assert_eq!(
            parse_kind_header(raw(value), kind, 2000),
            Err(FrameError::UnexpectedZle(kind)),
            "a kind's header must be plain"
        );
    }
}

/// The ZLE flag is refused on a terminal, a hello, a delta release or a key table frame.
#[test]
fn zle_only_on_data() {
    for kind in [
        FrameKind::Terminal,
        FrameKind::Hello,
        FrameKind::DeltaRelease,
        FrameKind::KeyTable,
    ] {
        assert_eq!(
            parse_header(raw(kind.header_bits() | ZLE_FLAG | 10), 2000),
            Err(FrameError::UnexpectedZle(kind))
        );
    }
}

/// Every flag but ZLE and KEYS (bits 2 to 15 of the flags), and every bit of the reserved
/// byte, is refused whatever the kind.
#[test]
fn each_reserved_bit_is_refused() {
    let reserved_bits = (34..48).chain(56..64);
    for bit in reserved_bits {
        for kind in KINDS {
            assert_eq!(
                parse_header(raw(kind.header_bits() | 1 << bit | 10), 2000),
                Err(FrameError::ReservedBits(1 << bit)),
                "bit {bit} on {kind:?}"
            );
        }
    }
    // Every reserved bit at once is reported whole.
    let all = !(u64::from(u32::MAX) | ZLE_FLAG | KEYS_FLAG | 0xFF << 48);
    assert_eq!(
        parse_header(raw(all | 10), 2000),
        Err(FrameError::ReservedBits(all))
    );
}

/// A reserved bit is reported after an unknown kind, and before the flags and the length.
#[test]
fn reserved_bits_come_after_the_kind_and_before_the_rest() {
    let reserved = 1 << 34;
    assert_eq!(
        parse_header(raw(7 << 48 | reserved), 2000),
        Err(FrameError::UnknownKind(7))
    );
    assert_eq!(
        parse_header(
            raw(FrameKind::Terminal.header_bits() | reserved | ZLE_FLAG | KEYS_FLAG | 2001),
            2000
        ),
        Err(FrameError::ReservedBits(reserved))
    );
}

/// A client frame after the hello must be a plain data frame: a frame of another kind is
/// refused, as is a ZLE or a KEYS one, and any error of the header itself.
#[test]
fn data_headers() {
    assert_eq!(parse_data_header(header(10), 20), Ok(10));
    for kind in KINDS.into_iter().filter(|&kind| kind != FrameKind::Data) {
        assert_eq!(
            parse_data_header(frame_header(kind, 10), 20),
            Err(FrameError::UnexpectedKind(kind))
        );
    }
    assert_eq!(
        parse_data_header(zle_header(10), 20),
        Err(FrameError::UnexpectedZle(FrameKind::Data))
    );
    assert_eq!(
        parse_data_header(raw(7 << 48), 20),
        Err(FrameError::UnknownKind(7))
    );
    assert_eq!(
        parse_data_header(raw(1 << 56), 20),
        Err(FrameError::ReservedBits(1 << 56))
    );
    assert_eq!(
        parse_data_header(keys_header(10), 20),
        Err(FrameError::UnexpectedKeys(FrameKind::Data))
    );
    assert_eq!(
        parse_data_header(header(21), 20),
        Err(FrameError::TooLong { len: 21, max: 20 })
    );
}

/// A header of the expected kind gives its length; another kind is refused.
#[test]
fn kind_headers() {
    assert_eq!(
        parse_kind_header(frame_header(FrameKind::Hello, 7), FrameKind::Hello, 20),
        Ok(7)
    );
    assert_eq!(
        parse_kind_header(header(7), FrameKind::Hello, 20),
        Err(FrameError::UnexpectedKind(FrameKind::Data))
    );
    assert_eq!(
        parse_kind_header(zle_header(7), FrameKind::Hello, 20),
        Err(FrameError::UnexpectedKind(FrameKind::Data)),
        "the wrong kind is reported before the flag"
    );
    assert_eq!(
        parse_kind_header(frame_header(FrameKind::Hello, 21), FrameKind::Hello, 20),
        Err(FrameError::TooLong { len: 21, max: 20 })
    );
}

/// A length exactly at the limit is accepted, and the longest 32-bit length round-trips,
/// plain, compressed and with key references.
#[test]
fn limits_are_inclusive() {
    assert_eq!(
        parse_header(header(2000), 2000),
        Ok(plain(FrameKind::Data, 2000))
    );
    assert_eq!(parse_data_header(header(2000), 2000), Ok(2000));
    assert_eq!(MAX_FRAME_LEN, u32::MAX as usize);
    assert_eq!(
        parse_header(frame_header(FrameKind::Hello, MAX_FRAME_LEN), MAX_FRAME_LEN),
        Ok(plain(FrameKind::Hello, MAX_FRAME_LEN))
    );
    assert_eq!(
        frame_header(FrameKind::Hello, MAX_FRAME_LEN),
        [0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 2, 0],
        "the longest length leaves the flags and the kind alone"
    );
    assert_eq!(
        parse_header(zle_header(MAX_FRAME_LEN), MAX_FRAME_LEN),
        Ok(FrameHeader {
            kind: FrameKind::Data,
            zle: true,
            keys: false,
            len: MAX_FRAME_LEN
        })
    );
    assert_eq!(
        parse_header(keys_header(MAX_FRAME_LEN), MAX_FRAME_LEN).map(|header| header.len),
        Ok(MAX_FRAME_LEN)
    );
    assert_eq!(
        parse_header(header(MAX_FRAME_LEN), MAX_FRAME_LEN - 1),
        Err(FrameError::TooLong {
            len: MAX_FRAME_LEN,
            max: MAX_FRAME_LEN - 1
        })
    );
}

/// A length past 32 bits can't be framed.
#[test]
#[cfg(target_pointer_width = "64")]
#[should_panic(expected = "past 32 bits")]
fn header_too_long_panics() {
    let _ = header(MAX_FRAME_LEN + 1);
}

/// A compressed length past 32 bits can't be framed either.
#[test]
#[cfg(target_pointer_width = "64")]
#[should_panic(expected = "past 32 bits")]
fn zle_header_too_long_panics() {
    let _ = zle_header(MAX_FRAME_LEN + 1);
}

/// A KEYS length past 32 bits can't be framed.
#[test]
#[cfg(target_pointer_width = "64")]
#[should_panic(expected = "past 32 bits")]
fn keys_header_too_long_panics() {
    let _ = keys_header(MAX_FRAME_LEN + 1);
}

/// A KEYS data frame round-trips [`KEYS_FLAG`] and its length, checked against the limit.
#[test]
fn keys_headers() {
    assert_eq!(
        parse_header(keys_header(4_321), MAX_SERVER_FRAME),
        Ok(FrameHeader {
            kind: FrameKind::Data,
            zle: false,
            keys: true,
            len: 4_321
        })
    );
    assert_eq!(
        u64::from_le_bytes(keys_header(77)),
        u64::from_le_bytes(header(77)) | KEYS_FLAG
    );
    assert_eq!(
        parse_header(keys_header(2001), 2000),
        Err(FrameError::TooLong {
            len: 2001,
            max: 2000
        })
    );
}

/// The KEYS flag is refused on every kind but data, an account delta's and an account
/// entry's included.
#[test]
fn keys_only_on_data() {
    for kind in KINDS.into_iter().filter(|&kind| kind != FrameKind::Data) {
        assert_eq!(
            parse_header(raw(kind.header_bits() | KEYS_FLAG | 10), 2000),
            Err(FrameError::UnexpectedKeys(kind))
        );
    }
    assert_eq!(
        parse_kind_header(keys_header(7), FrameKind::Data, 20),
        Err(FrameError::UnexpectedKeys(FrameKind::Data)),
        "a kind's header must be plain"
    );
}

/// ZLE with KEYS is refused on any frame, and KEYS on an account delta or an account
/// entry even with ZLE.
#[test]
fn keys_never_with_zle() {
    assert_eq!(
        parse_header(raw(ZLE_FLAG | KEYS_FLAG | 10), 2000),
        Err(FrameError::ZleWithKeys)
    );
    for kind in [FrameKind::AccountDelta, FrameKind::AccountEntry] {
        assert_eq!(
            parse_header(raw(kind.header_bits() | ZLE_FLAG | KEYS_FLAG | 10), 2000),
            Err(FrameError::UnexpectedKeys(kind))
        );
    }
}
