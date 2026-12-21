//! The AEAD behind the records ([`RecordKey`]), and the nonce each record gets.

use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::tls::record::{HEADER_LEN, RecordError};

/// The bytes of a record's nonce, and of a key's IV, for every TLS 1.3 cipher
/// (RFC 8446, §5.3).
pub const NONCE_LEN: usize = 12;

/// The bytes of a record's AEAD tag, for every TLS 1.3 cipher this crate serves:
/// AES-GCM and ChaCha20-Poly1305.
pub const TAG_LEN: usize = 16;

/// The AEAD library refused to seal or to open.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("the AEAD refused the record")]
pub struct AeadError;

/// One direction's AEAD key, expanded by the caller's library: what seals and opens the
/// records' bytes, in place.
///
/// A [`Sealer`](crate::tls::Sealer) or [`Opener`](crate::tls::Opener) owns one and hands it each
/// record's nonce and header; the key holds no nonce, no sequence number and no record
/// framing of its own.
///
/// # Examples
///
/// ```ignore
/// struct Aes128GcmKey(aws_lc_rs::aead::LessSafeKey);
///
/// impl RecordKey for Aes128GcmKey {
///     fn seal_in_place(&self, nonce: &[u8; NONCE_LEN], aad: &[u8; HEADER_LEN], plaintext: &mut [u8])
///         -> Result<[u8; TAG_LEN], AeadError> { /* aws-lc-rs's seal_in_place_separate_tag */ }
///     fn open_in_place(&self, nonce: &[u8; NONCE_LEN], aad: &[u8; HEADER_LEN], ciphertext_and_tag: &mut [u8])
///         -> Result<(), AeadError> { /* aws-lc-rs's open_in_place */ }
/// }
///
/// let mut sealer = Sealer::new(Aes128GcmKey::new(&key), &iv, sequence);
/// ```
pub trait RecordKey {
    /// Encrypts `plaintext` in place, and authenticates it with `aad`.
    ///
    /// # Arguments
    ///
    /// * `nonce` - The record's nonce, never used before with this key.
    /// * `aad` - The additional data: the record's header.
    /// * `plaintext` - The record's content and type; its ciphertext once sealed.
    ///
    /// # Returns
    ///
    /// The tag, [`TAG_LEN`] bytes.
    ///
    /// # Errors
    ///
    /// [`AeadError`] if the library refuses: `plaintext` is past what the cipher takes.
    fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8; HEADER_LEN],
        plaintext: &mut [u8],
    ) -> Result<[u8; TAG_LEN], AeadError>;

    /// Checks the tag at the end of `ciphertext_and_tag` and decrypts the ciphertext
    /// before it, in place.
    ///
    /// # Arguments
    ///
    /// * `nonce` - The record's nonce.
    /// * `aad` - The additional data: the record's header.
    /// * `ciphertext_and_tag` - The ciphertext, then its [`TAG_LEN`]-byte tag. Once
    ///   opened, its first `ciphertext_and_tag.len() - TAG_LEN` bytes are the plaintext.
    ///
    /// # Returns
    ///
    /// `Ok(())` once decrypted.
    ///
    /// # Errors
    ///
    /// [`AeadError`] if the tag doesn't match: the bytes, the header, the nonce or the
    /// key differ from what sealed them. The bytes are then garbage.
    fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8; HEADER_LEN],
        ciphertext_and_tag: &mut [u8],
    ) -> Result<(), AeadError>;
}

/// The nonces of one key's records: its IV, and the next record's sequence number.
///
/// # Examples
///
/// ```ignore
/// let mut nonces = NonceSequence::new(&iv, sequence);
/// let nonce = nonces.next()?;
/// key.seal_in_place(&nonce, &header, plaintext)?;
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct NonceSequence {
    /// The IV the nonces are made from.
    iv: [u8; NONCE_LEN],
    /// The next record's sequence number.
    sequence: u64,
}

impl NonceSequence {
    /// Starts a key's nonces.
    ///
    /// # Arguments
    ///
    /// * `iv` - The key's IV; the caller wipes its own copy.
    /// * `sequence` - The next record's sequence number.
    ///
    /// # Returns
    ///
    /// The nonces.
    pub(crate) fn new(iv: &[u8; NONCE_LEN], sequence: u64) -> Self {
        Self { iv: *iv, sequence }
    }

    /// Returns the next record's sequence number.
    ///
    /// # Returns
    ///
    /// How many records the key has sealed or opened, counting from its first sequence
    /// number.
    pub(crate) fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Takes the next record's nonce: the IV with its last 8 bytes XORed with the
    /// sequence number (RFC 8446, §5.3), which moves on.
    ///
    /// # Returns
    ///
    /// The nonce, wiped when dropped.
    ///
    /// # Errors
    ///
    /// [`RecordError::SequenceExhausted`] at sequence number 2^64 − 1, which can't move
    /// on: TLS's sequence numbers never wrap (RFC 8446, §5.3).
    pub(crate) fn next(&mut self) -> Result<Zeroizing<[u8; NONCE_LEN]>, RecordError> {
        let sequence = self.sequence;
        self.sequence = sequence
            .checked_add(1)
            .ok_or(RecordError::SequenceExhausted)?;
        let mut nonce = Zeroizing::new(self.iv);
        // The sequence number is 8 bytes, big-endian, under the IV's last 8.
        for (byte, sequence_byte) in nonce[NONCE_LEN - 8..]
            .iter_mut()
            .zip(sequence.to_be_bytes())
        {
            *byte ^= sequence_byte;
        }
        Ok(nonce)
    }
}

#[cfg(test)]
mod tests;
