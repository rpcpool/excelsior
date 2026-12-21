//! The record layer: headers, sealing into a buffer and opening in place, nonces,
//! padding, and every record it refuses, on aws-lc-rs's AEADs.

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Algorithm, CHACHA20_POLY1305};

use super::*;
use crate::tls::{
    NONCE_LEN,
    test_key::{AwsLcKey, Refusing},
};

/// Every AEAD a TLS 1.3 key may use here.
const AEADS: [&Algorithm; 3] = [&AES_128_GCM, &AES_256_GCM, &CHACHA20_POLY1305];

/// The made-up key of `algorithm`: `seed` in every byte.
///
/// # Arguments
///
/// * `algorithm` - The AEAD.
/// * `seed` - The key's bytes.
///
/// # Returns
///
/// The key.
fn key(algorithm: &'static Algorithm, seed: u8) -> AwsLcKey {
    AwsLcKey::new(algorithm, &vec![seed; algorithm.key_len()])
}

/// The IV of every test key.
const IV: [u8; NONCE_LEN] = [0x11; NONCE_LEN];

/// A sealer and an opener of the same key, both at sequence number `sequence`.
///
/// # Arguments
///
/// * `algorithm` - The AEAD.
/// * `sequence` - The first record's sequence number.
///
/// # Returns
///
/// The pair.
fn pair(algorithm: &'static Algorithm, sequence: u64) -> (Sealer<AwsLcKey>, Opener<AwsLcKey>) {
    (
        Sealer::new(key(algorithm, 7), &IV, sequence),
        Opener::new(key(algorithm, 7), &IV, sequence),
    )
}

/// Seals one record into a buffer of exactly its size.
///
/// # Arguments
///
/// * `sealer` - The sending key.
/// * `content_type` - The record's type.
/// * `content` - Its content.
///
/// # Returns
///
/// The record.
fn seal(sealer: &mut Sealer<AwsLcKey>, content_type: ContentType, content: &[u8]) -> Vec<u8> {
    let mut out = vec![0; sealed_len(content.len())];
    assert_eq!(
        sealer.seal_into(content_type, content, &mut out),
        Ok(out.len())
    );
    out
}

/// Seals `inner` as it is (content, type, padding: whatever the test makes of it), as a
/// peer that pads, or misbehaves, would.
///
/// # Arguments
///
/// * `key` - The sending key.
/// * `nonces` - Its nonces, which move on.
/// * `inner` - The plaintext under the AEAD.
///
/// # Returns
///
/// The record.
fn seal_raw(key: &AwsLcKey, nonces: &mut NonceSequence, inner: &[u8]) -> Vec<u8> {
    let [high, low] = ((inner.len() + TAG_LEN) as u16).to_be_bytes();
    let header = [OUTER_TYPE, 3, 3, high, low];
    let mut record = header.to_vec();
    record.extend_from_slice(inner);
    let tag = key
        .seal_in_place(&nonces.next().unwrap(), &header, &mut record[HEADER_LEN..])
        .unwrap();
    record.extend_from_slice(&tag);
    record
}

/// A misbehaving peer's key and nonces, and the opener of the same key, at sequence 0,
/// AES-128-GCM.
///
/// # Returns
///
/// The peer's key, its nonces, and the opener.
fn raw_peer() -> (AwsLcKey, NonceSequence, Opener<AwsLcKey>) {
    (
        key(&AES_128_GCM, 7),
        NonceSequence::new(&IV, 0),
        Opener::new(key(&AES_128_GCM, 7), &IV, 0),
    )
}

/// Opens `record` and returns its type and content.
///
/// # Arguments
///
/// * `opener` - The receiving key.
/// * `record` - The record.
///
/// # Returns
///
/// The type and the content.
///
/// # Errors
///
/// The opener's.
fn open(
    opener: &mut Opener<AwsLcKey>,
    mut record: Vec<u8>,
) -> Result<(ContentType, Vec<u8>), RecordError> {
    let opened = opener.open(&mut record)?;
    Ok((opened.content_type, record[opened.content].to_vec()))
}

#[test]
fn the_sizes_are_tls_1_3s() {
    assert_eq!(RECORD_OVERHEAD, 22);
    assert_eq!(MAX_RECORD, 16_645);
    assert_eq!(sealed_len(0), 22);
    // The largest record `seal_into` makes, well within what `record_len` takes.
    assert_eq!(sealed_len(MAX_CONTENT), 16_406);
}

#[test]
fn a_record_round_trips_under_each_aead() {
    for algorithm in AEADS {
        let (mut sealer, mut opener) = pair(algorithm, 0);
        for (content_type, content) in [
            (ContentType::ApplicationData, b"frame bytes".as_slice()),
            (ContentType::Alert, &[1, 0]),
            (ContentType::Handshake, &[24, 0, 0, 1, 0]),
            (ContentType::ApplicationData, b""),
        ] {
            let record = seal(&mut sealer, content_type, content);
            // Header, content, type, tag: nothing more, no padding.
            assert_eq!(record.len(), HEADER_LEN + content.len() + 1 + TAG_LEN);
            assert_eq!(&record[..3], &[23, 3, 3]);
            assert_eq!(
                record_len(&record),
                Ok(Some(RecordLen {
                    total: record.len()
                }))
            );
            assert_eq!(
                open(&mut opener, record).unwrap(),
                (content_type, content.to_vec())
            );
        }
        assert_eq!(sealer.sequence(), 4);
    }
}

#[test]
fn a_record_fills_a_buffer_of_exactly_its_size() {
    let (mut sealer, mut opener) = pair(&AES_128_GCM, 0);
    let mut out = vec![0; sealed_len(5)];
    assert_eq!(
        sealer.seal_into(ContentType::ApplicationData, b"exact", &mut out),
        Ok(out.len())
    );
    assert_eq!(
        open(&mut opener, out).unwrap(),
        (ContentType::ApplicationData, b"exact".to_vec())
    );
}

#[test]
fn a_buffer_one_byte_short_is_refused_untouched_and_spends_no_sequence_number() {
    let (mut sealer, mut opener) = pair(&AES_128_GCM, 0);
    let mut out = vec![0xee; sealed_len(5) - 1];
    assert_eq!(
        sealer.seal_into(ContentType::ApplicationData, b"exact", &mut out),
        Err(RecordError::OutTooSmall(sealed_len(5)))
    );
    assert!(out.iter().all(|&byte| byte == 0xee), "untouched");
    assert_eq!(sealer.sequence(), 0);
    // An empty buffer too.
    assert_eq!(
        sealer.seal_into(ContentType::ApplicationData, b"", &mut []),
        Err(RecordError::OutTooSmall(RECORD_OVERHEAD))
    );
    // The next record still opens at sequence number 0.
    let record = seal(&mut sealer, ContentType::ApplicationData, b"next");
    assert_eq!(open(&mut opener, record).unwrap().1, b"next");
}

#[test]
fn bytes_past_the_record_are_left_as_they_are() {
    let (mut sealer, mut opener) = pair(&AES_128_GCM, 0);
    let mut out = vec![0xee; 100];
    let written = sealer
        .seal_into(ContentType::ApplicationData, b"one", &mut out)
        .unwrap();
    assert_eq!(written, sealed_len(3));
    assert!(out[written..].iter().all(|&byte| byte == 0xee));
    // A second record sealed right behind the first.
    let second = sealer
        .seal_into(ContentType::ApplicationData, b"two", &mut out[written..])
        .unwrap();
    let (first, rest) = out.split_at(written);
    assert_eq!(open(&mut opener, first.to_vec()).unwrap().1, b"one");
    assert_eq!(
        open(&mut opener, rest[..second].to_vec()).unwrap().1,
        b"two"
    );
}

#[test]
fn content_up_to_a_record_seals_and_one_byte_past_is_refused() {
    for algorithm in AEADS {
        let (mut sealer, mut opener) = pair(algorithm, 0);
        let content = vec![9; MAX_CONTENT];
        let record = seal(&mut sealer, ContentType::ApplicationData, &content);
        assert_eq!(record.len(), sealed_len(MAX_CONTENT));
        assert_eq!(open(&mut opener, record).unwrap().1, content);

        let mut out = vec![0xee; sealed_len(MAX_CONTENT + 1)];
        assert_eq!(
            sealer.seal_into(
                ContentType::ApplicationData,
                &vec![9; MAX_CONTENT + 1],
                &mut out
            ),
            Err(RecordError::ContentTooLong(MAX_CONTENT + 1))
        );
        assert!(out.iter().all(|&byte| byte == 0xee), "untouched");
        assert_eq!(sealer.sequence(), 1, "no sequence number spent");
    }
}

#[test]
fn each_record_has_its_own_nonce() {
    let (mut sealer, mut opener) = pair(&AES_128_GCM, 5);
    let first = seal(&mut sealer, ContentType::ApplicationData, b"same");
    let second = seal(&mut sealer, ContentType::ApplicationData, b"same");
    assert_ne!(first, second, "the same content under one nonce");
    // Out of order: the second doesn't open as the first.
    assert_eq!(open(&mut opener, second), Err(RecordError::Decrypt));
}

#[test]
fn a_record_opens_only_at_its_sequence_number() {
    let (mut sealer, _) = pair(&AES_128_GCM, 3);
    let record = seal(&mut sealer, ContentType::ApplicationData, b"x");
    let mut early = Opener::new(key(&AES_128_GCM, 7), &IV, 2);
    assert_eq!(open(&mut early, record.clone()), Err(RecordError::Decrypt));
    let mut late = Opener::new(key(&AES_128_GCM, 7), &IV, 4);
    assert_eq!(open(&mut late, record.clone()), Err(RecordError::Decrypt));
    let mut on_time = Opener::new(key(&AES_128_GCM, 7), &IV, 3);
    assert_eq!(open(&mut on_time, record).unwrap().1, b"x");
}

#[test]
fn another_key_or_iv_or_aead_opens_nothing() {
    let (mut sealer, _) = pair(&AES_256_GCM, 0);
    let record = seal(&mut sealer, ContentType::ApplicationData, b"x");
    let mut other_key = Opener::new(key(&AES_256_GCM, 8), &IV, 0);
    assert_eq!(
        open(&mut other_key, record.clone()),
        Err(RecordError::Decrypt)
    );
    let mut other_iv = Opener::new(key(&AES_256_GCM, 7), &[0x12; NONCE_LEN], 0);
    assert_eq!(
        open(&mut other_iv, record.clone()),
        Err(RecordError::Decrypt)
    );
    // The same 32 key bytes under another AEAD.
    let mut chacha = Opener::new(key(&CHACHA20_POLY1305, 7), &IV, 0);
    assert_eq!(open(&mut chacha, record), Err(RecordError::Decrypt));
}

#[test]
fn a_change_to_any_byte_is_refused() {
    for algorithm in AEADS {
        let (mut sealer, _) = pair(algorithm, 0);
        let record = seal(&mut sealer, ContentType::ApplicationData, b"frame");
        for at in 0..record.len() {
            let mut changed = record.clone();
            changed[at] ^= 0x01;
            let mut opener = Opener::new(key(algorithm, 7), &IV, 0);
            let expected = match at {
                // The outer type, 23, becomes 22.
                0 => RecordError::OuterType(22),
                // The length: the header announces another record than the bytes.
                3 | 4 => RecordError::NotOneRecord(record.len()),
                // The version, which the AEAD authenticates as the header; the
                // ciphertext; the tag.
                _ => RecordError::Decrypt,
            };
            assert_eq!(open(&mut opener, changed), Err(expected), "byte {at}");
        }
    }
}

#[test]
fn a_record_cut_at_any_byte_is_refused_and_spends_no_sequence_number() {
    let (mut sealer, mut opener) = pair(&AES_128_GCM, 0);
    let record = seal(&mut sealer, ContentType::ApplicationData, b"frame");
    for cut in 0..record.len() {
        let mut part = record[..cut].to_vec();
        assert_eq!(
            opener.open(&mut part),
            Err(RecordError::NotOneRecord(cut)),
            "{cut} bytes"
        );
    }
    // A byte behind the record.
    let mut longer = record.clone();
    longer.push(0);
    assert_eq!(
        opener.open(&mut longer),
        Err(RecordError::NotOneRecord(record.len() + 1))
    );
    assert_eq!(open(&mut opener, record).unwrap().1, b"frame");
}

#[test]
fn a_record_with_a_header_no_record_has_is_refused_before_decrypting() {
    let (mut sealer, mut opener) = pair(&AES_128_GCM, 0);
    // A handshake record in the clear.
    let mut record = vec![22, 3, 3, 0, 17];
    record.resize(HEADER_LEN + 17, 0);
    assert_eq!(opener.open(&mut record), Err(RecordError::OuterType(22)));
    // Ciphertext past TLS's limit, with all its bytes there.
    let [high, low] = ((MAX_CIPHERTEXT + 1) as u16).to_be_bytes();
    let mut record = vec![23, 3, 3, high, low];
    record.resize(HEADER_LEN + MAX_CIPHERTEXT + 1, 0);
    assert_eq!(
        opener.open(&mut record),
        Err(RecordError::TooLong(MAX_CIPHERTEXT + 1))
    );
    // A tag and no type.
    let mut record = vec![23, 3, 3, 0, TAG_LEN as u8];
    record.resize(HEADER_LEN + TAG_LEN, 0);
    assert_eq!(
        opener.open(&mut record),
        Err(RecordError::TooShort(TAG_LEN))
    );
    // No sequence number spent: the first record sealed still opens.
    let record = seal(&mut sealer, ContentType::ApplicationData, b"first");
    assert_eq!(open(&mut opener, record).unwrap().1, b"first");
}

#[test]
fn padding_is_stripped() {
    let (key, mut nonces, mut opener) = raw_peer();
    // Content, its type, then zeros (RFC 8446, §5.4); the content may end in zeros too.
    let record = seal_raw(&key, &mut nonces, &[b'a', 0, b'b', 0, 0, 23, 0, 0, 0, 0]);
    assert_eq!(
        open(&mut opener, record).unwrap(),
        (ContentType::ApplicationData, vec![b'a', 0, b'b', 0, 0])
    );
    // A record of padding behind an empty content.
    let record = seal_raw(&key, &mut nonces, &[21, 0, 0]);
    assert_eq!(
        open(&mut opener, record).unwrap(),
        (ContentType::Alert, vec![])
    );
}

#[test]
fn a_record_of_padding_alone_is_refused() {
    for padding in [1, 9, MAX_CONTENT + 1] {
        let (key, mut nonces, mut opener) = raw_peer();
        let record = seal_raw(&key, &mut nonces, &vec![0; padding]);
        assert_eq!(
            open(&mut opener, record),
            Err(RecordError::NoContentType),
            "{padding} bytes"
        );
    }
}

#[test]
fn content_up_to_a_record_is_opened_and_one_past_refused() {
    let (key, mut nonces, mut opener) = raw_peer();
    let mut inner = vec![1; MAX_CONTENT];
    inner.push(23);
    let (_, content) = open(&mut opener, seal_raw(&key, &mut nonces, &inner)).unwrap();
    assert_eq!(content.len(), MAX_CONTENT);

    let mut inner = vec![1; MAX_CONTENT + 1];
    inner.push(23);
    assert_eq!(
        open(&mut opener, seal_raw(&key, &mut nonces, &inner)),
        // Content one byte past its limit, and its type: past the record's too.
        Err(RecordError::PlaintextTooLong(MAX_CONTENT + 2))
    );
}

#[test]
fn padding_fills_a_record_up_to_its_limit_and_one_byte_past_is_refused() {
    let (key, mut nonces, mut opener) = raw_peer();
    // 100 bytes of content, its type, and padding: 2^14 + 1 bytes in all, the limit.
    let mut inner = vec![1; 100];
    inner.push(23);
    inner.resize(MAX_CONTENT + 1, 0);
    let (_, content) = open(&mut opener, seal_raw(&key, &mut nonces, &inner)).unwrap();
    assert_eq!(content.len(), 100);
    // One byte of padding more, still within the ciphertext's limit (RFC 8446, §5.4).
    inner.push(0);
    assert_eq!(
        open(&mut opener, seal_raw(&key, &mut nonces, &inner)),
        Err(RecordError::PlaintextTooLong(MAX_CONTENT + 2))
    );
    // Padding up to the ciphertext's limit: 2^14 + 256 bytes, tag included.
    inner.resize(MAX_CIPHERTEXT - TAG_LEN, 0);
    assert_eq!(
        open(&mut opener, seal_raw(&key, &mut nonces, &inner)),
        Err(RecordError::PlaintextTooLong(MAX_CIPHERTEXT - TAG_LEN))
    );
}

#[test]
fn content_types_tls_1_3_never_sends_encrypted_are_refused() {
    let (key, mut nonces, mut opener) = raw_peer();
    // change_cipher_spec, heartbeat, and one never assigned.
    for content_type in [20, 24, 99, 255] {
        let record = seal_raw(&key, &mut nonces, &[1, content_type]);
        assert_eq!(
            open(&mut opener, record),
            Err(RecordError::ContentType(content_type))
        );
    }
}

#[test]
fn a_header_is_read_once_whole() {
    let record = seal(
        &mut pair(&AES_128_GCM, 0).0,
        ContentType::ApplicationData,
        b"abc",
    );
    for cut in 0..HEADER_LEN {
        assert_eq!(record_len(&record[..cut]), Ok(None), "{cut} bytes");
    }
    assert_eq!(
        record_len(&record[..HEADER_LEN]),
        Ok(Some(RecordLen {
            total: record.len()
        }))
    );
}

#[test]
fn a_header_of_another_type_is_refused() {
    // Handshake, change_cipher_spec and alert records in the clear.
    for outer in [22, 20, 21, 0, 255] {
        assert_eq!(
            record_len(&[outer, 3, 3, 0, 32]),
            Err(RecordError::OuterType(outer))
        );
    }
}

#[test]
fn the_header_version_is_ignored() {
    assert_eq!(
        record_len(&[23, 3, 1, 0, 32]),
        Ok(Some(RecordLen {
            total: HEADER_LEN + 32
        }))
    );
}

#[test]
fn a_ciphertext_length_is_bounded_both_ways() {
    let len = |ciphertext_len: usize| {
        let [high, low] = (ciphertext_len as u16).to_be_bytes();
        record_len(&[23, 3, 3, high, low])
    };
    assert_eq!(
        len(MAX_CIPHERTEXT),
        Ok(Some(RecordLen { total: MAX_RECORD }))
    );
    assert_eq!(
        len(MAX_CIPHERTEXT + 1),
        Err(RecordError::TooLong(MAX_CIPHERTEXT + 1))
    );
    assert_eq!(len(usize::from(u16::MAX)), Err(RecordError::TooLong(65535)));
    // A tag and a type at least.
    assert!(matches!(len(TAG_LEN + 1), Ok(Some(_))));
    assert_eq!(len(TAG_LEN), Err(RecordError::TooShort(TAG_LEN)));
    assert_eq!(len(0), Err(RecordError::TooShort(0)));
}

#[test]
fn a_key_seals_no_record_past_its_last_sequence_number() {
    let mut sealer = Sealer::new(key(&AES_128_GCM, 7), &IV, u64::MAX - 1);
    let record = seal(&mut sealer, ContentType::ApplicationData, b"last");
    let mut opener = Opener::new(key(&AES_128_GCM, 7), &IV, u64::MAX - 1);
    assert_eq!(open(&mut opener, record).unwrap().1, b"last");

    let mut out = vec![0xee; 64];
    assert_eq!(
        sealer.seal_into(ContentType::ApplicationData, b"one more", &mut out),
        Err(RecordError::SequenceExhausted)
    );
    assert!(out.iter().all(|&byte| byte == 0xee), "untouched");
    // The opener is exhausted too, and says so before decrypting.
    let mut record = vec![23, 3, 3, 0, 17];
    record.resize(HEADER_LEN + 17, 0);
    assert_eq!(
        opener.open(&mut record),
        Err(RecordError::SequenceExhausted)
    );
}

#[test]
fn an_aead_that_refuses_to_seal_leaves_no_plaintext_behind() {
    let mut sealer = Sealer::new(Refusing, &IV, 0);
    let mut out = vec![0xee; 64];
    assert_eq!(
        sealer.seal_into(ContentType::ApplicationData, b"secret", &mut out),
        Err(RecordError::Seal)
    );
    let record = sealed_len(6);
    assert!(out[..record].iter().all(|&byte| byte == 0), "wiped");
    assert!(out[record..].iter().all(|&byte| byte == 0xee), "untouched");
    // The nonce was handed to the AEAD: it is never used again.
    assert_eq!(sealer.sequence(), 1);
}

#[test]
fn an_aead_that_refuses_to_open_is_a_record_that_doesnt_decrypt() {
    let mut record = seal(
        &mut pair(&AES_128_GCM, 0).0,
        ContentType::ApplicationData,
        b"x",
    );
    let mut opener = Opener::new(Refusing, &IV, 0);
    assert_eq!(opener.open(&mut record), Err(RecordError::Decrypt));
}

#[test]
fn a_record_that_doesnt_decrypt_spends_its_sequence_number() {
    let (mut sealer, mut opener) = pair(&AES_128_GCM, 0);
    let mut changed = seal(&mut sealer, ContentType::ApplicationData, b"first");
    *changed.last_mut().unwrap() ^= 1;
    let second = seal(&mut sealer, ContentType::ApplicationData, b"second");
    assert_eq!(open(&mut opener, changed), Err(RecordError::Decrypt));
    assert_eq!(open(&mut opener, second).unwrap().1, b"second");
}
