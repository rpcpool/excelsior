use super::*;

/// Writes the patch of `data` against `base`, with a limit it can't reach.
///
/// # Arguments
///
/// * `base` - The earlier version.
/// * `data` - The new version.
///
/// # Returns
///
/// The patch.
fn patch_of(base: &[u8], data: &[u8]) -> Vec<u8> {
    // A patch is never longer than the data plus one group's lengths per chunk.
    let max = data.len() * 2 + 64;
    let mut out = vec![0xEE; max];
    let Diff::Patch { patch_len } = Patcher::new(&mut out, max)
        .expect("room")
        .diff(base, data)
        .expect("writes")
    else {
        panic!("the limit can't be reached");
    };
    out.truncate(patch_len);
    out
}

/// Applies a patch into a fresh buffer of `data_len` bytes.
///
/// # Arguments
///
/// * `patch` - The patch's bytes.
/// * `base` - The base.
/// * `data_len` - The rebuilt data's length.
///
/// # Returns
///
/// The rebuilt data, or why it couldn't be.
fn applied(patch: &[u8], base: &[u8], data_len: usize) -> Result<Vec<u8>, PatchError> {
    // Garbage, so a byte the patch skips shows.
    let mut first = vec![0xAB; data_len];
    Patch::new(patch).apply(base, &mut first, None)?;
    Ok(first)
}

/// Asserts `data` survives a patch against `base`.
///
/// # Arguments
///
/// * `base` - The earlier version.
/// * `data` - The new version.
///
/// # Returns
///
/// The patch.
fn round_trip(base: &[u8], data: &[u8]) -> Vec<u8> {
    let patch = patch_of(base, data);
    assert_eq!(
        applied(&patch, base, data.len()).as_deref(),
        Ok(data),
        "base {} bytes, data {} bytes",
        base.len(),
        data.len()
    );
    patch
}

/// A deterministic run of bytes, none of them zero.
///
/// # Arguments
///
/// * `len` - Its length.
/// * `seed` - Picks the bytes.
///
/// # Returns
///
/// The bytes.
fn bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            // xorshift64: deterministic and good enough to vary the bytes.
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state as u8) | 1
        })
        .collect()
}

/// Appends a varint padded to `width` bytes.
///
/// # Arguments
///
/// * `out` - Where it goes.
/// * `value` - The value.
/// * `width` - Its bytes, at least the minimal length.
fn push_varint(out: &mut Vec<u8>, mut value: u64, width: usize) {
    for byte_index in 0..width {
        let last = byte_index + 1 == width;
        out.push((value as u8 & 0x7f) | if last { 0 } else { 0x80 });
        value >>= 7;
    }
    assert_eq!(value, 0, "the value fits the width");
}

/// Appends a group with minimal varints.
///
/// # Arguments
///
/// * `out` - Where it goes.
/// * `keep_len` - Bytes of the base copied first.
/// * `literal` - The literal after them.
fn push_group(out: &mut Vec<u8>, keep_len: usize, literal: &[u8]) {
    let mut varint = [0; 10];
    let len = crate::group::encode_varint(keep_len as u64, &mut varint);
    out.extend_from_slice(&varint[..len]);
    let len = crate::group::encode_varint(literal.len() as u64, &mut varint);
    out.extend_from_slice(&varint[..len]);
    out.extend_from_slice(literal);
}

#[test]
fn round_trips_every_length_up_to_three_chunks_and_every_changed_run() {
    for data_len in 0..=3 * CHUNK {
        let base = bytes(data_len, 1);
        // Nothing changed.
        assert!(round_trip(&base, &base).is_empty());
        for run_start in 0..data_len {
            for run_len in 1..=(data_len - run_start).min(CHUNK + 1) {
                let mut data = base.clone();
                for byte in &mut data[run_start..run_start + run_len] {
                    *byte = !*byte;
                }
                round_trip(&base, &data);
            }
        }
    }
}

#[test]
fn a_change_is_sent_in_whole_aligned_chunks() {
    let base = bytes(64, 2);
    let mut data = base.clone();
    // One byte changed in the second chunk.
    data[17] ^= 0xFF;
    let patch = round_trip(&base, &data);
    // keep 16, a padded literal_len of 16, the chunk; the rest from the base.
    let mut expected = vec![16, 0x90, 0x80, 0x80, 0x00];
    expected.extend_from_slice(&data[16..32]);
    assert_eq!(patch, expected);
}

#[test]
fn a_run_crossing_a_chunk_boundary_takes_both_chunks_in_one_literal() {
    let base = bytes(64, 3);
    let mut data = base.clone();
    data[15] ^= 0xFF;
    data[16] ^= 0xFF;
    let patch = round_trip(&base, &data);
    let mut expected = vec![0, 0xA0, 0x80, 0x80, 0x00];
    expected.extend_from_slice(&data[..32]);
    assert_eq!(patch, expected);
}

#[test]
fn grown_data_carries_its_new_tail_as_a_literal() {
    let base = bytes(40, 4);
    let mut data = base.clone();
    data.extend_from_slice(&bytes(30, 5));
    let patch = round_trip(&base, &data);
    // The chunks 0 and 1 kept; chunk 2 holds 8 base bytes and 8 new ones, so the
    // literal is everything from offset 32.
    let mut expected = vec![32, 0xA6, 0x80, 0x80, 0x00];
    expected.extend_from_slice(&data[32..]);
    assert_eq!(patch, expected);
}

#[test]
fn shrunk_data_with_nothing_changed_is_an_empty_patch() {
    let base = bytes(100, 6);
    // On and off the chunk grid.
    for data_len in [0, 1, 16, 50, 99] {
        let patch = round_trip(&base, &base[..data_len]);
        assert!(patch.is_empty(), "{data_len}");
    }
}

#[test]
fn data_from_an_empty_base_is_all_literal() {
    let data = bytes(37, 7);
    let patch = round_trip(&[], &data);
    let mut expected = vec![0, 0xA5, 0x80, 0x80, 0x00];
    expected.extend_from_slice(&data);
    assert_eq!(patch, expected);
}

#[test]
fn data_all_changed_is_one_literal() {
    let base = bytes(4 * COPY_BLOCK + 5, 8);
    let data: Vec<u8> = base.iter().map(|byte| !byte).collect();
    let patch = round_trip(&base, &data);
    assert_eq!(patch.len(), 1 + LITERAL_LEN_WIDTH + data.len());
}

#[test]
fn changes_on_both_sides_of_a_copy_block_round_trip() {
    let base = bytes(3 * COPY_BLOCK, 9);
    let mut data = base.clone();
    for at in [COPY_BLOCK - 1, COPY_BLOCK, 2 * COPY_BLOCK + 17] {
        data[at] ^= 0xFF;
    }
    round_trip(&base, &data);
}

#[test]
fn diff_and_copy_writes_the_same_patch_as_diff_and_a_whole_copy() {
    let base = bytes(2 * COPY_BLOCK + 9, 10);
    let mut data = base.clone();
    data[100] ^= 1;
    data[COPY_BLOCK + 3] ^= 1;
    let expected = patch_of(&base, &data);
    let max = data.len();
    let mut out = vec![0; max];
    let mut copy = vec![0; data.len()];
    let diff = Patcher::new(&mut out, max)
        .expect("room")
        .diff_and_copy(&base, &data, &mut copy)
        .expect("writes");
    assert_eq!(
        diff,
        Diff::Patch {
            patch_len: expected.len()
        }
    );
    assert_eq!(&out[..expected.len()], expected.as_slice());
    assert_eq!(copy, data);
}

#[test]
fn a_patch_exactly_at_its_limit_is_written_and_one_byte_over_is_not() {
    let base = bytes(64, 11);
    let mut data = base.clone();
    data[0] ^= 1;
    // One group: keep 0, a padded length, one chunk.
    let patch_len = 1 + LITERAL_LEN_WIDTH + CHUNK;
    let mut out = vec![0; patch_len];
    let diff = Patcher::new(&mut out, patch_len)
        .expect("room")
        .diff(&base, &data);
    assert_eq!(diff, Ok(Diff::Patch { patch_len }));
    let diff = Patcher::new(&mut out, patch_len - 1)
        .expect("room")
        .diff(&base, &data);
    assert_eq!(diff, Ok(Diff::PastLimit));
}

#[test]
fn a_patch_past_its_limit_still_completes_the_copy() {
    let base = bytes(3 * COPY_BLOCK + 3, 12);
    let data: Vec<u8> = base.iter().map(|byte| !byte).collect();
    let mut out = vec![0; 100];
    let mut copy = vec![0; data.len()];
    let diff = Patcher::new(&mut out, 100)
        .expect("room")
        .diff_and_copy(&base, &data, &mut copy);
    assert_eq!(diff, Ok(Diff::PastLimit));
    assert_eq!(copy, data);
}

#[test]
fn a_limit_of_zero_takes_only_an_unchanged_copy() {
    let base = bytes(50, 13);
    let diff = Patcher::new(&mut [], 0).expect("room").diff(&base, &base);
    assert_eq!(diff, Ok(Diff::Patch { patch_len: 0 }));
    let mut data = base.clone();
    data[49] ^= 1;
    let diff = Patcher::new(&mut [], 0).expect("room").diff(&base, &data);
    assert_eq!(diff, Ok(Diff::PastLimit));
}

#[test]
fn an_output_shorter_than_the_limit_is_refused() {
    let mut out = [0; 9];
    assert_eq!(
        Patcher::new(&mut out, 10).map(|_| ()),
        Err(PatchWriteError::BufferTooShort { needed: 10, got: 9 })
    );
}

#[test]
fn a_copy_of_another_length_is_refused_and_nothing_written() {
    let data = bytes(20, 14);
    let mut out = [0xEE; 64];
    for copy_len in [19, 21] {
        let mut copy = vec![0xCD; copy_len];
        let diff = Patcher::new(&mut out, 64)
            .expect("room")
            .diff_and_copy(&[], &data, &mut copy);
        assert_eq!(
            diff,
            Err(PatchWriteError::CopyLen {
                expected: 20,
                got: copy_len
            })
        );
        assert!(copy.iter().all(|&byte| byte == 0xCD));
    }
    assert!(out.iter().all(|&byte| byte == 0xEE));
}

#[test]
fn data_exactly_at_the_limit_is_patched_and_one_byte_over_refused() {
    let data = vec![1; MAX_DATA_LEN + 1];
    let diff = Patcher::new(&mut [], 0)
        .expect("room")
        .diff(&data, &data[..MAX_DATA_LEN]);
    assert_eq!(diff, Ok(Diff::Patch { patch_len: 0 }));
    let diff = Patcher::new(&mut [], 0).expect("room").diff(&data, &data);
    assert_eq!(
        diff,
        Err(PatchWriteError::TooLong {
            len: MAX_DATA_LEN + 1,
            max: MAX_DATA_LEN
        })
    );
}

#[test]
fn apply_with_two_destinations_writes_the_same_bytes_in_both() {
    let base = bytes(200, 15);
    let mut data = base.clone();
    data[3] ^= 1;
    data[150] ^= 1;
    data.extend_from_slice(&[9; 20]);
    let patch = patch_of(&base, &data);
    let mut first = vec![0xAB; data.len()];
    let mut second = vec![0xCD; data.len()];
    Patch::new(&patch)
        .apply(&base, &mut first, Some(&mut second))
        .expect("applies");
    assert_eq!(first, data);
    assert_eq!(second, data);
}

#[test]
#[should_panic(expected = "two destinations of one length")]
fn apply_with_destinations_of_two_lengths_panics() {
    let mut first = [0; 4];
    let mut second = [0; 5];
    let _ = Patch::new(&[]).apply(&[0; 4], &mut first, Some(&mut second));
}

#[test]
fn an_empty_patch_rebuilds_the_base_up_to_data_len() {
    let base = bytes(30, 16);
    assert_eq!(applied(&[], &base, 30).as_deref(), Ok(&base[..]));
    assert_eq!(applied(&[], &base, 7).as_deref(), Ok(&base[..7]));
    assert_eq!(applied(&[], &[], 0).as_deref(), Ok(&[][..]));
}

#[test]
fn a_run_kept_past_the_base_end_is_refused() {
    let base = bytes(10, 17);
    let mut patch = Vec::new();
    push_group(&mut patch, 11, &[]);
    assert_eq!(
        applied(&patch, &base, 20),
        Err(PatchError::PastBaseEnd { base_len: 10 })
    );
    // Exactly the base's length is kept.
    let mut patch = Vec::new();
    push_group(&mut patch, 10, &[1; 10]);
    let mut expected = base.clone();
    expected.extend_from_slice(&[1; 10]);
    assert_eq!(applied(&patch, &base, 20), Ok(expected));
}

#[test]
fn a_rest_past_the_base_end_is_refused() {
    let base = bytes(10, 18);
    let mut patch = Vec::new();
    push_group(&mut patch, 2, &[1, 1]);
    // The rest, 4..11, runs one byte past the base.
    assert_eq!(
        applied(&patch, &base, 11),
        Err(PatchError::PastBaseEnd { base_len: 10 })
    );
    assert_eq!(
        applied(&[], &base, 11),
        Err(PatchError::PastBaseEnd { base_len: 10 })
    );
}

#[test]
fn a_run_kept_past_data_len_is_refused() {
    let base = bytes(30, 19);
    let mut patch = Vec::new();
    push_group(&mut patch, 21, &[]);
    assert_eq!(
        applied(&patch, &base, 20),
        Err(PatchError::PastDataLen { data_len: 20 })
    );
}

#[test]
fn a_literal_past_data_len_is_refused_and_exactly_at_it_applied() {
    let base = bytes(30, 20);
    let mut patch = Vec::new();
    push_group(&mut patch, 15, &[1; 6]);
    assert_eq!(
        applied(&patch, &base, 20),
        Err(PatchError::PastDataLen { data_len: 20 })
    );
    let mut patch = Vec::new();
    push_group(&mut patch, 15, &[1; 5]);
    let mut expected = base[..15].to_vec();
    expected.extend_from_slice(&[1; 5]);
    assert_eq!(applied(&patch, &base, 20), Ok(expected));
}

#[test]
fn a_literal_len_padded_to_five_bytes_is_read_and_to_six_refused() {
    let base = bytes(8, 21);
    let mut patch = vec![0];
    push_varint(&mut patch, 3, 5);
    patch.extend_from_slice(&[7, 7, 7]);
    let mut expected = vec![7, 7, 7];
    expected.extend_from_slice(&base[3..]);
    assert_eq!(applied(&patch, &base, 8), Ok(expected));
    let mut patch = vec![0];
    push_varint(&mut patch, 3, 6);
    patch.extend_from_slice(&[7, 7, 7]);
    assert_eq!(applied(&patch, &base, 8), Err(PatchError::BadVarint));
}

#[test]
fn a_varint_past_u32_is_refused() {
    let patch = [0x80, 0x80, 0x80, 0x80, 0x10, 0];
    assert_eq!(applied(&patch, &[], 0), Err(PatchError::BadVarint));
}

#[test]
fn a_patch_cut_at_every_byte_is_refused_or_rebuilds_other_data() {
    let base = bytes(300, 22);
    let mut data = base.clone();
    for at in [5, 70, 71, 200, 299] {
        data[at] ^= 0x55;
    }
    let patch = patch_of(&base, &data);
    for cut in 0..patch.len() {
        let mut first = vec![0xAB; data.len()];
        match Patch::new(&patch[..cut]).apply(&base, &mut first, None) {
            // A cut between two groups is a shorter patch, rebuilding fewer changes.
            Ok(()) => assert_ne!(first, data, "cut at {cut}"),
            Err(PatchError::Truncated) => {
                assert!(first.iter().all(|&byte| byte == 0xAB), "cut at {cut}")
            }
            Err(other) => panic!("cut at {cut}: {other}"),
        }
    }
}

#[test]
fn a_patch_changed_at_every_byte_never_panics_nor_writes_on_an_error() {
    let base = bytes(300, 23);
    let mut data = base.clone();
    for at in [5, 70, 200] {
        data[at] ^= 0x55;
    }
    data.extend_from_slice(&[3; 9]);
    let patch = patch_of(&base, &data);
    for at in 0..patch.len() {
        for flip in [0x01, 0x80, 0xFF] {
            let mut mutated = patch.clone();
            mutated[at] ^= flip;
            let mut first = vec![0xAB; data.len()];
            let mut second = vec![0xCD; data.len()];
            let result = Patch::new(&mutated).apply(&base, &mut first, Some(&mut second));
            match result {
                Ok(()) => assert_eq!(first, second, "byte {at} ^ {flip:#x}"),
                Err(_) => {
                    assert!(first.iter().all(|&byte| byte == 0xAB));
                    assert!(second.iter().all(|&byte| byte == 0xCD));
                }
            }
        }
    }
}

#[test]
fn the_protocol_example_is_what_the_writer_writes() {
    // PROTOCOL.md, "Data patches": byte 17 changed, and 4 bytes of BB appended.
    let base = bytes(48, 24);
    let mut data = base.clone();
    data[17] = 0xAA;
    data.extend_from_slice(&[0xBB; 4]);
    let patch = round_trip(&base, &data);
    let mut expected = vec![0x10, 0x90, 0x80, 0x80, 0x00];
    expected.extend_from_slice(&data[16..32]);
    expected.extend_from_slice(&[0x10, 0x84, 0x80, 0x80, 0x00, 0xBB, 0xBB, 0xBB, 0xBB]);
    assert_eq!(patch, expected);
}

/// A seeded xorshift64 source of test choices.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

/// Diffs `data` against `base` with the limit `max`, once in one piece and once in pieces
/// of `unit_len` bytes, and asserts both write the same.
fn assert_same_in_pieces(base: &[u8], data: &[u8], unit_len: usize, max: usize) -> Diff {
    let mut whole_out = vec![0xEE; max];
    let whole = Patcher::new(&mut whole_out, max)
        .expect("room")
        .diff(base, data)
        .expect("writes");
    let mut pieces_out = vec![0xEE; max];
    let pieces = Patcher::new(&mut pieces_out, max)
        .expect("room")
        .diff_pieces(base.chunks(unit_len), data)
        .expect("writes");
    let context = format!(
        "base {} bytes, data {} bytes, unit {unit_len}, limit {max}",
        base.len(),
        data.len()
    );
    assert_eq!(pieces, whole, "{context}");
    if let Diff::Patch { patch_len } = whole {
        assert_eq!(pieces_out[..patch_len], whole_out[..patch_len], "{context}");
    }
    whole
}

/// The limit a patch of `data` can't reach.
fn no_limit(data: &[u8]) -> usize {
    data.len() * 2 + 64
}

/// `base` with the bytes from `at` to `at + run_len` flipped, cut or grown to `data_len`.
fn changed(base: &[u8], at: usize, run_len: usize, data_len: usize) -> Vec<u8> {
    let mut data = base.to_vec();
    data.resize(data_len, 0x5A);
    for byte in data.iter_mut().skip(at).take(run_len) {
        *byte = !*byte;
    }
    data
}

#[test]
fn a_diff_over_pieces_writes_the_diff_over_one_piece_at_every_unit_boundary() {
    for unit_len in [32, 64] {
        // Five whole units and a partial last one.
        let base = bytes(5 * unit_len + 7, 30);
        for boundary in (unit_len..=5 * unit_len).step_by(unit_len) {
            for at in boundary - CHUNK - 1..boundary + CHUNK + 1 {
                for run_len in [1, 2, CHUNK + 1] {
                    for data_len in [
                        base.len(),
                        base.len() + 3 * unit_len + 5,
                        boundary + 5,
                        boundary,
                        boundary - 1,
                    ] {
                        let data = changed(&base, at, run_len, data_len);
                        assert_same_in_pieces(&base, &data, unit_len, no_limit(&data));
                    }
                }
            }
        }
    }
}

#[test]
fn a_diff_over_4096_byte_units_writes_the_diff_over_one_piece() {
    let base = bytes(3 * 4096 + 100, 31);
    for at in [0, 4095, 4096, 8190, 3 * 4096 + 99] {
        for data_len in [base.len(), base.len() + 5000, 8192, 4097, 100] {
            let data = changed(&base, at, 3, data_len);
            assert_same_in_pieces(&base, &data, 4096, no_limit(&data));
        }
    }
}

#[test]
fn the_limit_hit_inside_a_later_piece_gives_what_one_piece_gives() {
    let base = bytes(6 * 64, 32);
    let mut data = base.clone();
    // A change in every piece, and a grown tail.
    for at in [3, 70, 140, 200, 260, 383] {
        data[at] ^= 0xFF;
    }
    data.extend_from_slice(&bytes(40, 33));
    let Diff::Patch { patch_len } = assert_same_in_pieces(&base, &data, 64, no_limit(&data)) else {
        panic!("the limit can't be reached");
    };
    for max in 0..=patch_len {
        let diff = assert_same_in_pieces(&base, &data, 64, max);
        assert_eq!(diff == Diff::PastLimit, max < patch_len, "limit {max}");
    }
}

#[test]
fn seeded_bases_and_data_diff_the_same_in_pieces() {
    let mut rng = Rng(34);
    for round in 0..2_000 {
        let unit_len = [CHUNK, 32, 64, 4096][rng.below(4)];
        let base_len = rng.below(if unit_len == 4096 { 13_000 } else { 600 });
        let base = bytes(base_len, round);
        let mut data = base.clone();
        data.resize(rng.below(base_len + 200), 0);
        for _ in 0..rng.below(6) {
            if !data.is_empty() {
                let at = rng.below(data.len());
                data[at] ^= 1 + rng.below(255) as u8;
            }
        }
        let max = if rng.below(4) == 0 {
            rng.below(data.len() + 8)
        } else {
            no_limit(&data)
        };
        assert_same_in_pieces(&base, &data, unit_len, max);
    }
}

#[test]
fn empty_pieces_anywhere_and_no_piece_at_all_are_read_as_nothing() {
    let base = bytes(150, 35);
    let data = changed(&base, 60, 10, 170);
    let expected = patch_of(&base, &data);
    let max = no_limit(&data);
    let mut out = vec![0; max];
    let pieces: [&[u8]; 5] = [&[], &base[..64], &[], &base[64..], &[]];
    let diff = Patcher::new(&mut out, max)
        .expect("room")
        .diff_pieces(pieces, &data);
    assert_eq!(
        diff,
        Ok(Diff::Patch {
            patch_len: expected.len()
        })
    );
    assert_eq!(out[..expected.len()], expected[..]);
    let diff = Patcher::new(&mut out, max)
        .expect("room")
        .diff_pieces(std::iter::empty(), &data);
    assert_eq!(
        diff,
        Ok(Diff::Patch {
            patch_len: patch_of(&[], &data).len()
        })
    );
}

#[test]
fn a_piece_followed_by_another_and_not_whole_chunks_is_refused() {
    let base = bytes(100, 36);
    let data = changed(&base, 90, 1, 100);
    let max = no_limit(&data);
    let mut out = vec![0; max];
    for first_len in [1, CHUNK - 1, CHUNK + 1, 2 * CHUNK - 1, 2 * CHUNK + 1] {
        let diff = Patcher::new(&mut out, max)
            .expect("room")
            .diff_pieces([&base[..first_len], &base[first_len..]], &data);
        assert_eq!(
            diff,
            Err(PatchWriteError::PieceLen {
                piece_start: 0,
                piece_len: first_len
            })
        );
    }
    // The second piece of three, 18 bytes from offset 32.
    let diff = Patcher::new(&mut out, max)
        .expect("room")
        .diff_pieces([&base[..32], &base[32..50], &base[50..]], &data);
    assert_eq!(
        diff,
        Err(PatchWriteError::PieceLen {
            piece_start: 32,
            piece_len: 18
        })
    );
    // An empty piece between them doesn't make the first one the last.
    let pieces: [&[u8]; 3] = [&base[..20], &[], &base[20..]];
    let diff = Patcher::new(&mut out, max)
        .expect("room")
        .diff_pieces(pieces, &data);
    assert_eq!(
        diff,
        Err(PatchWriteError::PieceLen {
            piece_start: 0,
            piece_len: 20
        })
    );
    // Whole chunks, and a last piece of any length.
    for first_len in [CHUNK, 2 * CHUNK, 96] {
        let diff = Patcher::new(&mut out, max)
            .expect("room")
            .diff_pieces([&base[..first_len], &base[first_len..]], &data);
        assert_eq!(
            diff,
            Ok(Diff::Patch {
                patch_len: patch_of(&base, &data).len()
            })
        );
    }
}

#[test]
fn a_piece_past_the_data_is_never_read() {
    let base = bytes(100, 37);
    let data = changed(&base, 5, 1, 40);
    let max = no_limit(&data);
    let mut out = vec![0; max];
    // The second piece isn't whole chunks, but the data ends inside the first.
    let diff = Patcher::new(&mut out, max)
        .expect("room")
        .diff_pieces([&base[..64], &base[64..70], &base[70..]], &data);
    assert_eq!(
        diff,
        Ok(Diff::Patch {
            patch_len: patch_of(&base, &data).len()
        })
    );
}

/// Yields its pieces, then `None`, then its pieces again, without end: an iterator that isn't fused.
struct Unfused<'b> {
    pieces: &'b [&'b [u8]],
    next_piece: usize,
}

impl<'b> Iterator for Unfused<'b> {
    type Item = &'b [u8];

    fn next(&mut self) -> Option<&'b [u8]> {
        let piece = self.pieces.get(self.next_piece).copied();
        self.next_piece = (self.next_piece + 1) % (self.pieces.len() + 1);
        piece
    }
}

#[test]
fn pieces_after_the_iterator_first_ends_are_never_read() {
    let base = bytes(96, 38);
    // The base over and over, past a copy block: pieces read again past the base's end
    // would match it and turn literals into kept runs.
    let mut data: Vec<u8> = base.iter().copied().cycle().take(2 * COPY_BLOCK).collect();
    data[40] ^= 0xFF;
    let max = no_limit(&data);
    let mut out = vec![0; max];
    let pieces: [&[u8]; 2] = [&base[..64], &base[64..]];
    let unfused = Unfused {
        pieces: &pieces,
        next_piece: 0,
    };
    let diff = Patcher::new(&mut out, max)
        .expect("room")
        .diff_pieces(unfused, &data);
    let expected = patch_of(&base, &data);
    assert_eq!(
        diff,
        Ok(Diff::Patch {
            patch_len: expected.len()
        })
    );
    assert_eq!(out[..expected.len()], expected[..]);
}

#[test]
fn a_diff_over_pieces_refuses_data_past_the_limit() {
    let data = vec![1; MAX_DATA_LEN + 1];
    let diff = Patcher::new(&mut [], 0)
        .expect("room")
        .diff_pieces(data.chunks(4096), &data);
    assert_eq!(
        diff,
        Err(PatchWriteError::TooLong {
            len: MAX_DATA_LEN + 1,
            max: MAX_DATA_LEN
        })
    );
}

/// `base` in a buffer of `buffer_len` bytes, garbage past it.
fn buffer_holding(base: &[u8], buffer_len: usize) -> Vec<u8> {
    let mut buffer = base.to_vec();
    buffer.resize(buffer_len, 0xC3);
    buffer
}

/// Applies `patch` in place over `base`, into a buffer of exactly the longer length and one
/// with room past it, and asserts each gives what [`Patch::apply`] gives, or is left as it was.
fn assert_in_place_as_apply(patch: &[u8], base: &[u8], data_len: usize) -> Result<(), PatchError> {
    let expected = applied(patch, base, data_len);
    let exact_len = base.len().max(data_len);
    // The room past both lengths no patch may write.
    for buffer_len in [exact_len, exact_len + 9] {
        let before = buffer_holding(base, buffer_len);
        let mut buffer = before.clone();
        let result = Patch::new(patch).apply_in_place(&mut buffer, base.len(), data_len);
        let context = format!(
            "base {} bytes, data {data_len} bytes, buffer {buffer_len} bytes",
            base.len()
        );
        match &expected {
            Ok(data) => {
                assert_eq!(result, Ok(()), "{context}");
                assert_eq!(buffer[..data_len], data[..], "{context}");
                assert_eq!(buffer[data_len..], before[data_len..], "{context}");
            }
            Err(error) => {
                assert_eq!(result, Err(*error), "{context}");
                assert_eq!(buffer, before, "{context}");
            }
        }
    }
    expected.map(drop)
}

#[test]
fn apply_in_place_equals_apply_for_a_longer_a_shorter_an_equal_and_an_empty_base() {
    let base = bytes(300, 40);
    for data_len in [0, 1, 50, 299, 300, 301, 480] {
        for at in [0, 17, 150, 290] {
            let data = changed(&base, at, 20, data_len);
            for base_len in [0, 1, 100, 300] {
                let base = &base[..base_len];
                let patch = patch_of(base, &data);
                assert_in_place_as_apply(&patch, base, data_len).expect("applies");
            }
        }
    }
}

#[test]
fn apply_in_place_equals_apply_for_seeded_patches() {
    let mut rng = Rng(41);
    for round in 0..3_000 {
        let base = bytes(rng.below(200), round);
        let data_len = rng.below(260);
        // Groups of any lengths, most of them malformed for this base or data.
        let mut patch = Vec::new();
        for _ in 0..rng.below(4) {
            push_group(&mut patch, rng.below(80), &bytes(rng.below(60), round + 1));
        }
        if rng.below(4) == 0 && !patch.is_empty() {
            patch.truncate(rng.below(patch.len()));
        }
        let _ = assert_in_place_as_apply(&patch, &base, data_len);
    }
}

/// A group's `keep_len` and literal.
type KeepAndLiteral = (usize, &'static [u8]);

#[test]
fn every_malformed_patch_error_leaves_the_buffer_unchanged() {
    let base = bytes(40, 42);
    // Each patch starts with a group that fits, so a write before the check would show.
    let cases: [(&[KeepAndLiteral], usize, PatchError); 5] = [
        (
            &[(0, &[9; 4]), (37, &[])],
            60,
            PatchError::PastBaseEnd { base_len: 40 },
        ),
        (
            &[(0, &[9; 4])],
            41,
            PatchError::PastBaseEnd { base_len: 40 },
        ),
        (
            &[(0, &[9; 4]), (30, &[])],
            30,
            PatchError::PastDataLen { data_len: 30 },
        ),
        (
            &[(0, &[9; 4]), (2, &[9; 25])],
            30,
            PatchError::PastDataLen { data_len: 30 },
        ),
        (
            &[(0, &[9; 4]), (2, &[9; 4])],
            9,
            PatchError::PastDataLen { data_len: 9 },
        ),
    ];
    for (groups, data_len, error) in cases {
        let mut patch = Vec::new();
        for (keep_len, literal) in groups {
            push_group(&mut patch, *keep_len, literal);
        }
        assert_eq!(
            assert_in_place_as_apply(&patch, &base, data_len),
            Err(error)
        );
    }
    let mut patch = Vec::new();
    push_group(&mut patch, 0, &[9; 4]);
    let mut truncated = patch.clone();
    truncated.extend_from_slice(&[2, 4, 9]);
    assert_eq!(
        assert_in_place_as_apply(&truncated, &base, 40),
        Err(PatchError::Truncated)
    );
    let mut bad_varint = patch.clone();
    bad_varint.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x80, 0]);
    assert_eq!(
        assert_in_place_as_apply(&bad_varint, &base, 40),
        Err(PatchError::BadVarint)
    );
}

#[test]
fn apply_in_place_of_a_patch_changed_at_every_byte_is_apply_or_changes_nothing() {
    let base = bytes(300, 43);
    let data = changed(&changed(&base, 70, 3, 320), 200, 40, 320);
    let patch = patch_of(&base, &data);
    for at in 0..patch.len() {
        for flip in [0x01, 0x80, 0xFF] {
            let mut mutated = patch.clone();
            mutated[at] ^= flip;
            let _ = assert_in_place_as_apply(&mutated, &base, data.len());
        }
    }
}

#[test]
fn apply_in_place_of_a_patch_cut_at_every_byte_changes_nothing() {
    let base = bytes(200, 46);
    // Two changes, then a group for the grown tail.
    let data = changed(&changed(&base, 10, 5, 230), 150, 2, 230);
    let patch = patch_of(&base, &data);
    assert_eq!(
        Patch::new(&patch)
            .groups(base.len(), data.len())
            .expect("well formed")
            .count(),
        3
    );
    let mut refused = 0;
    for cut in 0..patch.len() {
        refused += usize::from(assert_in_place_as_apply(&patch[..cut], &base, data.len()).is_err());
    }
    // Every cut leaves out the grown tail's literal: it is cut short, or copies past the base.
    assert_eq!(refused, patch.len());
}

#[test]
#[should_panic(expected = "a buffer of 9 bytes holds a base of 8 and data of 10")]
fn apply_in_place_into_a_buffer_shorter_than_the_data_panics() {
    let _ = Patch::new(&[]).apply_in_place(&mut [0; 9], 8, 10);
}

#[test]
#[should_panic(expected = "a buffer of 9 bytes holds a base of 10 and data of 8")]
fn apply_in_place_over_a_base_longer_than_the_buffer_panics() {
    let _ = Patch::new(&[]).apply_in_place(&mut [0; 9], 10, 8);
}

#[test]
fn the_groups_of_the_protocol_example_place_each_literal() {
    let base = bytes(48, 24);
    let mut data = base.clone();
    data[17] = 0xAA;
    data.extend_from_slice(&[0xBB; 4]);
    let patch = patch_of(&base, &data);
    let groups: Vec<_> = Patch::new(&patch)
        .groups(base.len(), data.len())
        .expect("well formed")
        .collect();
    assert_eq!(
        groups,
        [
            PatchGroup {
                keep_len: 16,
                data_offset: 16,
                literal: &data[16..32]
            },
            PatchGroup {
                keep_len: 16,
                data_offset: 48,
                literal: &[0xBB; 4]
            }
        ]
    );
    assert_eq!(Patch::new(&[]).groups(10, 5).expect("empty").count(), 0);
}

#[test]
fn the_groups_rebuild_the_data() {
    let mut rng = Rng(44);
    for round in 0..500 {
        let base = bytes(rng.below(300), round);
        let mut data = base.clone();
        data.resize(rng.below(400), 0x77);
        for _ in 0..rng.below(8) {
            if !data.is_empty() {
                let at = rng.below(data.len());
                data[at] ^= 0x10;
            }
        }
        let patch = patch_of(&base, &data);
        // Garbage, so a byte the groups and their kept runs don't cover shows.
        let mut rebuilt = vec![0xAB; data.len()];
        let mut written = 0;
        for group in Patch::new(&patch)
            .groups(base.len(), data.len())
            .expect("well formed")
        {
            assert_eq!(group.data_offset - group.keep_len, written);
            rebuilt[written..group.data_offset].copy_from_slice(&base[written..group.data_offset]);
            written = group.data_offset + group.literal.len();
            rebuilt[group.data_offset..written].copy_from_slice(group.literal);
        }
        if written < data.len() {
            rebuilt[written..].copy_from_slice(&base[written..data.len()]);
        }
        assert_eq!(rebuilt, data, "round {round}");
    }
}

#[test]
fn the_groups_refuse_what_apply_refuses() {
    let base = bytes(200, 45);
    let data = changed(&changed(&base, 10, 5, 230), 150, 2, 230);
    let patch = patch_of(&base, &data);
    for at in 0..patch.len() {
        for flip in [0x01, 0x80, 0xFF] {
            let mut mutated = patch.clone();
            mutated[at] ^= flip;
            let groups = Patch::new(&mutated).groups(base.len(), data.len());
            let applied = applied(&mutated, &base, data.len());
            assert_eq!(groups.err(), applied.err(), "byte {at} ^ {flip:#x}");
        }
    }
    for cut in 0..patch.len() {
        let groups = Patch::new(&patch[..cut]).groups(base.len(), data.len());
        let applied = applied(&patch[..cut], &base, data.len());
        assert_eq!(groups.err(), applied.err(), "cut at {cut}");
    }
}
