//! Nonces, and their wiping.

use zeroize::{Zeroize, ZeroizeOnDrop};

use super::*;

/// Compiles only for a type wiped when dropped.
fn wipes_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn the_nonce_is_the_iv_xored_with_the_sequence_number() {
    let iv = [0x11; NONCE_LEN];
    let mut nonces = NonceSequence::new(&iv, 0x0102_0304_0506_0708);
    let nonce = nonces.next().unwrap();
    let mut expected = iv;
    // The IV's first 4 bytes are left as they are; the last 8 take the sequence number.
    for (byte, sequence_byte) in expected[4..].iter_mut().zip([1, 2, 3, 4, 5, 6, 7, 8]) {
        *byte ^= sequence_byte;
    }
    assert_eq!(*nonce, expected);
    assert_eq!(nonces.sequence(), 0x0102_0304_0506_0709);
}

#[test]
fn the_first_nonce_is_the_iv() {
    let iv = [0x5a; NONCE_LEN];
    let mut nonces = NonceSequence::new(&iv, 0);
    assert_eq!(*nonces.next().unwrap(), iv);
    assert_eq!(nonces.sequence(), 1);
}

#[test]
fn the_last_sequence_number_is_used_once_and_then_none() {
    let mut nonces = NonceSequence::new(&[0; NONCE_LEN], u64::MAX - 1);
    let last = nonces.next().unwrap();
    assert_eq!(last[4..], (u64::MAX - 1).to_be_bytes());
    assert_eq!(nonces.next(), Err(RecordError::SequenceExhausted));
    // It stays exhausted.
    assert_eq!(nonces.next(), Err(RecordError::SequenceExhausted));
    assert_eq!(nonces.sequence(), u64::MAX);
}

#[test]
fn nonces_are_wiped() {
    wipes_on_drop::<NonceSequence>();
    let mut nonces = NonceSequence::new(&[0x77; NONCE_LEN], 9);
    nonces.zeroize();
    assert_eq!(nonces.iv, [0; NONCE_LEN]);
    assert_eq!(nonces.sequence, 0);
}
