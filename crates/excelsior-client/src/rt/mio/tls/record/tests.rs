//! aws-lc's keys under the record layer: every cipher the client implements, keys from
//! rustls's secrets, and records appended to the session's buffer. The record layer's own
//! rules are `crate::tls`'s tests; sessions with a real TLS peer are in
//! `session`'s.

use rustls::crypto::cipher::{AeadKey, Iv};

use super::*;

/// The IV of the tests' keys made from bytes.
const IV: [u8; NONCE_LEN] = [0x11; NONCE_LEN];

/// The made-up secrets of `cipher`: a key of `seed`, an IV of `seed + 1`.
///
/// # Arguments
///
/// * `cipher` - 0 for AES-256-GCM, 1 for ChaCha20-Poly1305: the ciphers whose 32-byte
///   keys rustls lets a test make.
/// * `seed` - The key's bytes.
///
/// # Returns
///
/// The secrets.
fn secrets(cipher: u8, seed: u8) -> ConnectionTrafficSecrets {
    let key = AeadKey::from([seed; 32]);
    let iv = Iv::from([seed.wrapping_add(1); NONCE_LEN]);
    match cipher {
        0 => ConnectionTrafficSecrets::Aes256Gcm { key, iv },
        _ => ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv },
    }
}

/// A sealer and an opener of the same key from rustls's secrets, both at sequence number
/// `seq`.
///
/// # Arguments
///
/// * `cipher` - As [`secrets`].
/// * `seq` - The first record's sequence number.
///
/// # Returns
///
/// The pair.
fn pair(cipher: u8, seq: u64) -> (Sealer, Opener) {
    (
        Sealer::new(seq, secrets(cipher, 7)).unwrap(),
        Opener::new(seq, secrets(cipher, 7)).unwrap(),
    )
}

/// A sealer and an opener of an AES-128-GCM key made from bytes: rustls makes only
/// 32-byte keys outside a handshake.
///
/// # Returns
///
/// The pair, at sequence number 0.
fn aes_128_pair() -> (Sealer, Opener) {
    let key = || AwsLcKey::new(&AES_128_GCM, &[7; 16]).unwrap();
    (
        Sealer(crate::tls::Sealer::new(key(), &IV, 0)),
        Opener(crate::tls::Opener::new(key(), &IV, 0)),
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
fn open(opener: &mut Opener, mut record: Vec<u8>) -> Result<(ContentType, Vec<u8>), RecordError> {
    let total = record_len(&record)?.unwrap().total;
    assert_eq!(total, record.len());
    let opened = opener.open(&mut record)?;
    Ok((opened.content_type, record[opened.content].to_vec()))
}

#[test]
fn a_record_round_trips_under_each_cipher() {
    for (mut sealer, mut opener) in [aes_128_pair(), pair(0, 0), pair(1, 0)] {
        for (content_type, content) in [
            (ContentType::ApplicationData, b"frame bytes".as_slice()),
            (ContentType::Alert, &[1, 0]),
            (ContentType::Handshake, &[24, 0, 0, 1, 0]),
            (ContentType::ApplicationData, b""),
        ] {
            let mut out = Vec::new();
            sealer.seal(content_type, content, &mut out).unwrap();
            // Header, content, type, tag: nothing more, no padding.
            assert_eq!(out.len(), HEADER_LEN + content.len() + 1 + TAG_LEN);
            assert_eq!(&out[..3], &[23, 3, 3]);
            assert_eq!(
                open(&mut opener, out).unwrap(),
                (content_type, content.to_vec())
            );
        }
        assert_eq!(sealer.seq(), 4);
    }
}

#[test]
fn a_key_of_the_wrong_length_is_refused() {
    assert!(AwsLcKey::new(&AES_128_GCM, &[7; 16]).is_ok());
    for (algorithm, len) in [
        (&AES_128_GCM, 15),
        (&AES_128_GCM, 32),
        (&AES_256_GCM, 16),
        (&CHACHA20_POLY1305, 31),
    ] {
        assert_eq!(
            AwsLcKey::new(algorithm, &vec![7; len]).err(),
            Some(UnsupportedCipher),
            "{len} bytes"
        );
    }
}

#[test]
fn records_are_appended_behind_what_waits() {
    let (mut sealer, mut opener) = pair(0, 0);
    let mut out = b"unsent".to_vec();
    sealer
        .seal(ContentType::ApplicationData, b"one", &mut out)
        .unwrap();
    sealer
        .seal(ContentType::ApplicationData, b"two", &mut out)
        .unwrap();
    assert_eq!(&out[..6], b"unsent");
    let first = record_len(&out[6..]).unwrap().unwrap().total;
    let (one, two) = out[6..].split_at(first);
    assert_eq!(open(&mut opener, one.to_vec()).unwrap().1, b"one");
    assert_eq!(open(&mut opener, two.to_vec()).unwrap().1, b"two");
}

#[test]
fn a_full_record_of_content_seals_and_opens() {
    for (mut sealer, mut opener) in [aes_128_pair(), pair(0, 0), pair(1, 0)] {
        let content = vec![9; MAX_CONTENT];
        let mut out = Vec::new();
        sealer
            .seal(ContentType::ApplicationData, &content, &mut out)
            .unwrap();
        assert_eq!(out.len(), HEADER_LEN + MAX_CONTENT + 1 + TAG_LEN);
        assert_eq!(open(&mut opener, out).unwrap().1, content);
    }
}

#[test]
#[should_panic(expected = "cut by the caller")]
fn content_past_a_record_is_refused() {
    let (mut sealer, _) = pair(0, 0);
    let _ = sealer.seal(
        ContentType::ApplicationData,
        &vec![0; MAX_CONTENT + 1],
        &mut Vec::new(),
    );
}

#[test]
fn a_record_opens_only_at_its_sequence_number() {
    let (mut sealer, _) = pair(0, 3);
    let mut out = Vec::new();
    sealer
        .seal(ContentType::ApplicationData, b"x", &mut out)
        .unwrap();
    let mut early = Opener::new(2, secrets(0, 7)).unwrap();
    assert_eq!(open(&mut early, out.clone()), Err(RecordError::Decrypt));
    let mut late = Opener::new(4, secrets(0, 7)).unwrap();
    assert_eq!(open(&mut late, out), Err(RecordError::Decrypt));
}

#[test]
fn another_key_opens_nothing() {
    let (mut sealer, _) = pair(0, 0);
    let mut out = Vec::new();
    sealer
        .seal(ContentType::ApplicationData, b"x", &mut out)
        .unwrap();
    let mut other = Opener::new(0, secrets(0, 8)).unwrap();
    assert_eq!(open(&mut other, out.clone()), Err(RecordError::Decrypt));
    // Nor the same key under another cipher.
    let mut chacha = Opener::new(0, secrets(1, 7)).unwrap();
    assert_eq!(open(&mut chacha, out), Err(RecordError::Decrypt));
}

#[test]
fn a_change_to_any_byte_past_the_length_is_refused() {
    let ciphers: [fn() -> (Sealer, Opener); 3] = [aes_128_pair, || pair(0, 0), || pair(1, 0)];
    for make in ciphers {
        let mut record = Vec::new();
        make()
            .0
            .seal(ContentType::ApplicationData, b"frame", &mut record)
            .unwrap();
        // The version, which aws-lc authenticates as the header, the ciphertext and the
        // tag; `record_len` checks the outer type and the length first.
        for at in (1..3).chain(HEADER_LEN..record.len()) {
            let mut changed = record.clone();
            changed[at] ^= 0x01;
            let (_, mut opener) = make();
            assert_eq!(
                open(&mut opener, changed),
                Err(RecordError::Decrypt),
                "byte {at}"
            );
        }
    }
}

#[test]
fn a_key_seals_no_record_past_its_last_sequence_number() {
    let mut sealer = Sealer::new(u64::MAX - 1, secrets(0, 7)).unwrap();
    let mut out = Vec::new();
    sealer
        .seal(ContentType::ApplicationData, b"last", &mut out)
        .unwrap();
    let sealed = out.len();
    assert_eq!(
        sealer.seal(ContentType::ApplicationData, b"one more", &mut out),
        Err(RecordError::SequenceExhausted)
    );
    assert_eq!(out.len(), sealed, "nothing appended");
    let mut opener = Opener::new(u64::MAX, secrets(0, 7)).unwrap();
    let mut record = vec![23, 3, 3, 0, 17];
    record.extend_from_slice(&[0; 17]);
    assert_eq!(
        opener.open(&mut record),
        Err(RecordError::SequenceExhausted)
    );
}
