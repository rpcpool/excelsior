//! [`RecordKey`]s for the tests: [`AwsLcKey`] on aws-lc-rs's AEADs, and [`Refusing`], which
//! refuses everything.

use aws_lc_rs::aead::{Aad, Algorithm, LessSafeKey, Nonce, UnboundKey};

use crate::tls::{AeadError, HEADER_LEN, NONCE_LEN, RecordKey, TAG_LEN};

/// A key on one of aws-lc-rs's AEADs: AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305.
///
/// # Examples
///
/// ```ignore
/// let sealer = Sealer::new(AwsLcKey::new(&AES_128_GCM, &[7; 16]), &[8; NONCE_LEN], 0);
/// ```
pub(crate) struct AwsLcKey(LessSafeKey);

impl AwsLcKey {
    /// Expands a key.
    ///
    /// # Arguments
    ///
    /// * `algorithm` - aws-lc-rs's AEAD.
    /// * `key` - Its bytes, as long as the AEAD's key.
    ///
    /// # Returns
    ///
    /// The key.
    ///
    /// # Panics
    ///
    /// If `key` isn't the AEAD's length: a test's mistake.
    pub(crate) fn new(algorithm: &'static Algorithm, key: &[u8]) -> Self {
        Self(LessSafeKey::new(
            UnboundKey::new(algorithm, key).expect("a key of the AEAD's length"),
        ))
    }
}

impl RecordKey for AwsLcKey {
    /// Seals with aws-lc-rs's `seal_in_place_separate_tag`.
    ///
    /// # Arguments
    ///
    /// * `nonce` - The record's nonce.
    /// * `aad` - The record's header.
    /// * `plaintext` - Encrypted in place.
    ///
    /// # Returns
    ///
    /// The tag.
    ///
    /// # Errors
    ///
    /// [`AeadError`] if aws-lc-rs refuses.
    fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8; HEADER_LEN],
        plaintext: &mut [u8],
    ) -> Result<[u8; TAG_LEN], AeadError> {
        let tag = self
            .0
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                plaintext,
            )
            .map_err(|_| AeadError)?;
        tag.as_ref().try_into().map_err(|_| AeadError)
    }

    /// Opens with aws-lc-rs's `open_in_place`.
    ///
    /// # Arguments
    ///
    /// * `nonce` - The record's nonce.
    /// * `aad` - The record's header.
    /// * `ciphertext_and_tag` - Decrypted in place.
    ///
    /// # Returns
    ///
    /// `Ok(())` once decrypted.
    ///
    /// # Errors
    ///
    /// [`AeadError`] if the tag doesn't match.
    fn open_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8; HEADER_LEN],
        ciphertext_and_tag: &mut [u8],
    ) -> Result<(), AeadError> {
        self.0
            .open_in_place(
                Nonce::assume_unique_for_key(*nonce),
                Aad::from(aad),
                ciphertext_and_tag,
            )
            .map(|_| ())
            .map_err(|_| AeadError)
    }
}

/// A key whose AEAD refuses every record: what a library's failure looks like.
pub(crate) struct Refusing;

impl RecordKey for Refusing {
    /// Refuses.
    ///
    /// # Arguments
    ///
    /// * `_nonce` - Unused.
    /// * `_aad` - Unused.
    /// * `plaintext` - Scribbled on, as a library failing halfway might.
    ///
    /// # Returns
    ///
    /// Never a tag.
    ///
    /// # Errors
    ///
    /// Always [`AeadError`].
    fn seal_in_place(
        &self,
        _nonce: &[u8; NONCE_LEN],
        _aad: &[u8; HEADER_LEN],
        plaintext: &mut [u8],
    ) -> Result<[u8; TAG_LEN], AeadError> {
        plaintext.fill(0xa5);
        Err(AeadError)
    }

    /// Refuses.
    ///
    /// # Arguments
    ///
    /// * `_nonce` - Unused.
    /// * `_aad` - Unused.
    /// * `_ciphertext_and_tag` - Unused.
    ///
    /// # Returns
    ///
    /// Never `Ok`.
    ///
    /// # Errors
    ///
    /// Always [`AeadError`].
    fn open_in_place(
        &self,
        _nonce: &[u8; NONCE_LEN],
        _aad: &[u8; HEADER_LEN],
        _ciphertext_and_tag: &mut [u8],
    ) -> Result<(), AeadError> {
        Err(AeadError)
    }
}
