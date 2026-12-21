use super::*;

#[test]
fn varint_len_matches_the_encoding_at_every_boundary() {
    for value in [
        0,
        1,
        0x7f,
        0x80,
        0x3fff,
        0x4000,
        u64::from(u32::MAX),
        u64::MAX,
    ] {
        let mut out = [0; 10];
        assert_eq!(varint_len(value), encode_varint(value, &mut out), "{value}");
    }
}

#[test]
fn a_padded_varint_reads_back() {
    for value in [0, 3, 0x7f, 0x80, (1 << 28) - 1] {
        let bytes = padded_varint(value);
        let mut input = &bytes[..];
        assert_eq!(read_varint(&mut input), Ok(value as usize));
        assert!(input.is_empty());
    }
}

#[test]
fn a_varint_of_five_bytes_is_read_and_of_six_refused() {
    let five = [0x80, 0x80, 0x80, 0x80, 0x00];
    assert_eq!(read_varint(&mut &five[..]), Ok(0));
    let six = [0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
    assert_eq!(read_varint(&mut &six[..]), Err(VarintError::Bad));
}

#[test]
fn a_varint_past_u32_is_refused() {
    // 2³²: the fifth byte's bit 4.
    let past = [0x80, 0x80, 0x80, 0x80, 0x10];
    assert_eq!(read_varint(&mut &past[..]), Err(VarintError::Bad));
    let max = [0xff, 0xff, 0xff, 0xff, 0x0f];
    assert_eq!(read_varint(&mut &max[..]), Ok(u32::MAX as usize));
}

#[test]
fn a_varint_cut_short_is_truncated() {
    assert_eq!(read_varint(&mut &[][..]), Err(VarintError::Truncated));
    assert_eq!(
        read_varint(&mut &[0x80, 0x80][..]),
        Err(VarintError::Truncated)
    );
}

#[test]
fn a_closed_group_holds_its_literal_len() {
    let mut out = [0; 16];
    let mut writer = GroupWriter::new(&mut out, 1);
    writer.open_group(5);
    writer.copy_literal(&[7, 7]);
    writer.close_group();
    // Closing again with no group open changes nothing.
    writer.close_group();
    let len = writer.len();
    assert_eq!(&out[..len], &[0, 5, 0x82, 0x80, 0x80, 0x00, 7, 7]);
}
