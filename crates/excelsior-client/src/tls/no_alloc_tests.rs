//! Sealing and opening allocate nothing, counted by the library tests' allocator
//! ([`crate::test_alloc`]).

use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};

use crate::{
    test_alloc::allocations,
    tls::{
        AeadError, Alert, ContentType, HEADER_LEN, KeyUpdate, MAX_CONTENT, NONCE_LEN, Opener,
        RecordKey, Sealer, TAG_LEN, record_len, sealed_len,
    },
};

/// AES-128-GCM on aws-lc-rs, the generic layer's key here. Its context is on AWS-LC's heap,
/// built before counting starts; AWS-LC's calls past it go to C's `malloc`, which this
/// test doesn't see.
///
/// # Examples
///
/// ```ignore
/// let sealer = Sealer::new(Aes128Gcm::new(&[7; 16]), &[8; NONCE_LEN], 0);
/// ```
struct Aes128Gcm(LessSafeKey);

impl Aes128Gcm {
    /// Expands a key.
    ///
    /// # Arguments
    ///
    /// * `key` - Its 16 bytes.
    ///
    /// # Returns
    ///
    /// The key.
    fn new(key: &[u8; 16]) -> Self {
        Self(LessSafeKey::new(
            UnboundKey::new(&AES_128_GCM, key).unwrap(),
        ))
    }
}

impl RecordKey for Aes128Gcm {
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

#[test]
fn sealing_and_opening_allocate_nothing() {
    let mut sealer = Sealer::new(Aes128Gcm::new(&[7; 16]), &[8; NONCE_LEN], 0);
    let mut opener = Opener::new(Aes128Gcm::new(&[7; 16]), &[8; NONCE_LEN], 0);
    let content = vec![9; MAX_CONTENT];
    let mut buffer = vec![0; sealed_len(MAX_CONTENT)];
    let ((), made) = allocations(|| {
        for content_len in [0, 1, 100, MAX_CONTENT] {
            let written = sealer
                .seal_into(
                    ContentType::ApplicationData,
                    &content[..content_len],
                    &mut buffer,
                )
                .unwrap();
            let total = record_len(&buffer).unwrap().unwrap().total;
            assert_eq!(total, written);
            let opened = opener.open(&mut buffer[..total]).unwrap();
            assert_eq!(opened.content.len(), content_len);
        }
    });
    assert_eq!(made, 0);
}

#[test]
fn a_key_update_and_an_alert_allocate_nothing() {
    let mut sealer = Sealer::new(Aes128Gcm::new(&[7; 16]), &[8; NONCE_LEN], 0);
    let mut opener = Opener::new(Aes128Gcm::new(&[7; 16]), &[8; NONCE_LEN], 0);
    let mut buffer = [0; 64];
    let ((), made) = allocations(|| {
        let message = KeyUpdate::Requested.message();
        let written = sealer
            .seal_into(ContentType::Handshake, &message, &mut buffer)
            .unwrap();
        let opened = opener.open(&mut buffer[..written]).unwrap();
        assert_eq!(buffer[opened.content], message);
        // A malformed alert's error carries no allocation either.
        assert!(Alert::parse(&[1]).is_err());
    });
    assert_eq!(made, 0);
}
