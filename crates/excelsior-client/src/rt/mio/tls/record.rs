//! TLS 1.3's records once the handshake is over, on aws-lc-rs: each direction's key from
//! the secrets rustls derived, sealed into the session's outgoing buffer and opened in
//! place. The record layer itself is [`crate::tls`]'s.
//!
//! AES-GCM is aws-lc's, which picks its code at runtime: VAES with AVX-512 where the CPU
//! has both (Ice Lake and later, Zen 4 and later), AES-NI with AVX otherwise. Nothing at
//! compile time chooses it, but building aws-lc small (`opt-level` `"s"` or `"z"`,
//! `AWS_LC_SYS_SMALL`) or without assembly (`AWS_LC_SYS_NO_ASM`) leaves the AVX-512 code
//! out.
//!
//! Sans-IO: nothing here reads or writes a socket.

use crate::tls::{AeadError, NONCE_LEN, RecordKey, TAG_LEN, sealed_len};
pub(super) use crate::tls::{
    ContentType, HEADER_LEN, MAX_CONTENT, MAX_RECORD, Opened, RecordError, record_len,
};
use aws_lc_rs::aead::{
    AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use rustls::ConnectionTrafficSecrets;
use thiserror::Error;
use zeroize::Zeroizing;

/// The handshake agreed on a cipher this record layer doesn't implement.
#[derive(Debug, Error, PartialEq, Eq)]
#[error("a TLS cipher the client's record layer doesn't implement")]
pub(super) struct UnsupportedCipher;

/// One direction's AEAD key, aws-lc's: AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305.
///
/// aws-lc keeps its expanded copy (`EVP_AEAD_CTX`) on the heap, unlocked; it isn't known
/// to wipe it when freed.
///
/// # Examples
///
/// ```ignore
/// let key = AwsLcKey::new(&AES_128_GCM, key_bytes)?;
/// let sealer = crate::tls::Sealer::new(key, &iv, sequence);
/// ```
pub(super) struct AwsLcKey(LessSafeKey);

impl AwsLcKey {
    /// Expands a key.
    ///
    /// # Arguments
    ///
    /// * `algorithm` - The AEAD.
    /// * `key` - Its bytes, as long as the AEAD's key; the caller wipes its own copy.
    ///   aws-lc's expanded copy isn't known to be wiped when freed.
    ///
    /// # Returns
    ///
    /// The key.
    ///
    /// # Errors
    ///
    /// [`UnsupportedCipher`] if aws-lc refuses the key: not the AEAD's length.
    pub(super) fn new(
        algorithm: &'static Algorithm,
        key: &[u8],
    ) -> Result<Self, UnsupportedCipher> {
        // aws-lc's expanded key isn't known to be wiped when freed (secret-material).
        let key = UnboundKey::new(algorithm, key).map_err(|_| UnsupportedCipher)?;
        Ok(Self(LessSafeKey::new(key)))
    }
}

impl RecordKey for AwsLcKey {
    /// Seals with aws-lc's `seal_in_place_separate_tag`.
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
    /// [`AeadError`] if aws-lc refuses: only past the cipher's limit (64 GiB for
    /// AES-GCM), far above a record.
    fn seal_in_place(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8; HEADER_LEN],
        plaintext: &mut [u8],
    ) -> Result<[u8; TAG_LEN], AeadError> {
        // aws-lc's `Nonce` is an unwiped copy of the nonce, left on the stack.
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

    /// Opens with aws-lc's `open_in_place`.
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
        // aws-lc's `Nonce` is an unwiped copy of the nonce, left on the stack.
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

/// Expands the key rustls derived for one direction, and copies its IV.
///
/// # Arguments
///
/// * `secrets` - The key and IV; rustls wipes its copy of the key when it drops.
///
/// # Returns
///
/// The key, and the IV, wiped when dropped.
///
/// # Errors
///
/// [`UnsupportedCipher`] for a cipher other than TLS 1.3's three.
fn expand(
    secrets: &ConnectionTrafficSecrets,
) -> Result<(AwsLcKey, Zeroizing<[u8; NONCE_LEN]>), UnsupportedCipher> {
    let (algorithm, key, iv): (&'static Algorithm, _, _) = match secrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv } => (&AES_128_GCM, key, iv),
        ConnectionTrafficSecrets::Aes256Gcm { key, iv } => (&AES_256_GCM, key, iv),
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => (&CHACHA20_POLY1305, key, iv),
        _ => return Err(UnsupportedCipher),
    };
    let key = AwsLcKey::new(algorithm, key.as_ref())?;
    // TLS 1.3's three ciphers all take a 12-byte IV, and rustls's `Iv` is that long.
    if iv.as_ref().len() != NONCE_LEN {
        return Err(UnsupportedCipher);
    }
    let mut iv_bytes = Zeroizing::new([0; NONCE_LEN]);
    iv_bytes.copy_from_slice(iv.as_ref());
    Ok((key, iv_bytes))
}

/// The receiving direction: opens the server's records, in place.
///
/// # Examples
///
/// ```ignore
/// let mut opener = Opener::new(rx_seq, rx_secrets)?;
/// let opened = opener.open(&mut incoming[..record.total])?;
/// let content = &incoming[opened.content.clone()];
/// ```
pub(super) struct Opener(crate::tls::Opener<AwsLcKey>);

impl Opener {
    /// Builds the receiving key.
    ///
    /// # Arguments
    ///
    /// * `seq` - The next record's sequence number.
    /// * `secrets` - The key and IV.
    ///
    /// # Returns
    ///
    /// The opener.
    ///
    /// # Errors
    ///
    /// [`UnsupportedCipher`].
    pub(super) fn new(
        seq: u64,
        secrets: ConnectionTrafficSecrets,
    ) -> Result<Self, UnsupportedCipher> {
        let (key, iv) = expand(&secrets)?;
        Ok(Self(crate::tls::Opener::new(key, &iv, seq)))
    }

    /// Decrypts one whole record in place, and finds its type behind the padding.
    ///
    /// # Arguments
    ///
    /// * `record` - The record, exactly: [`record_len`]'s total bytes.
    ///
    /// # Returns
    ///
    /// Its type and where its content is in `record`.
    ///
    /// # Errors
    ///
    /// As [`crate::tls::Opener::open`]. The bytes are then garbage: the session
    /// is over.
    pub(super) fn open(&mut self, record: &mut [u8]) -> Result<Opened, RecordError> {
        self.0.open(record)
    }
}

/// The sending direction: seals the client's records.
///
/// # Examples
///
/// ```ignore
/// let mut sealer = Sealer::new(tx_seq, tx_secrets)?;
/// sealer.seal(ContentType::ApplicationData, b"frame", &mut outgoing)?;
/// ```
pub(super) struct Sealer(crate::tls::Sealer<AwsLcKey>);

impl Sealer {
    /// Builds the sending key.
    ///
    /// # Arguments
    ///
    /// * `seq` - The next record's sequence number.
    /// * `secrets` - The key and IV.
    ///
    /// # Returns
    ///
    /// The sealer.
    ///
    /// # Errors
    ///
    /// [`UnsupportedCipher`].
    pub(super) fn new(
        seq: u64,
        secrets: ConnectionTrafficSecrets,
    ) -> Result<Self, UnsupportedCipher> {
        let (key, iv) = expand(&secrets)?;
        Ok(Self(crate::tls::Sealer::new(key, &iv, seq)))
    }

    /// Returns how many records the key has sealed, counting from its first sequence
    /// number: what its confidentiality limit counts.
    ///
    /// # Returns
    ///
    /// The next record's sequence number.
    pub(super) fn seq(&self) -> u64 {
        self.0.sequence()
    }

    /// Appends one record holding `content` to `out`: its header, then `content` and its
    /// type, sealed in place, then the tag. No padding.
    ///
    /// # Arguments
    ///
    /// * `content_type` - The record's real type.
    /// * `content` - At most [`MAX_CONTENT`] bytes.
    /// * `out` - Where the record goes.
    ///
    /// # Returns
    ///
    /// `Ok(())` once appended.
    ///
    /// # Errors
    ///
    /// [`RecordError::SequenceExhausted`], or [`RecordError::Seal`] if aws-lc refuses,
    /// with nothing appended.
    ///
    /// # Panics
    ///
    /// If `content` is longer than [`MAX_CONTENT`]: the caller cuts what it sends.
    pub(super) fn seal(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), RecordError> {
        assert!(
            content.len() <= MAX_CONTENT,
            "a record's content is cut by the caller"
        );
        let start = out.len();
        out.resize(start + sealed_len(content.len()), 0);
        match self.0.seal_into(content_type, content, &mut out[start..]) {
            Ok(_) => Ok(()),
            Err(err) => {
                out.truncate(start);
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests;
