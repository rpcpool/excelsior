//! Records: their header ([`record_len`]), sealing ([`Sealer`]) and opening
//! ([`Opener`]).

use std::ops::Range;

use thiserror::Error;
use zeroize::Zeroize;

use crate::tls::key::{NONCE_LEN, NonceSequence, RecordKey, TAG_LEN};

/// The bytes of a record's header.
pub const HEADER_LEN: usize = 5;

/// The most content one record carries: 2^14 bytes (RFC 8446, §5.1).
pub const MAX_CONTENT: usize = 1 << 14;

/// The most ciphertext one record carries, tag included: 2^14 + 256 bytes
/// (RFC 8446, §5.2).
pub const MAX_CIPHERTEXT: usize = MAX_CONTENT + 256;

/// The largest record, header included: 16,645 bytes.
pub const MAX_RECORD: usize = HEADER_LEN + MAX_CIPHERTEXT;

/// What [`Sealer::seal_into`] adds to the content: the header, the content type and the
/// tag, 22 bytes.
pub const RECORD_OVERHEAD: usize = HEADER_LEN + 1 + TAG_LEN;

/// The outer type of every TLS 1.3 record after the handshake: `application_data`.
const OUTER_TYPE: u8 = 23;

/// The version every TLS 1.3 record's header carries: TLS 1.2's (RFC 8446, §5.1).
const LEGACY_VERSION: [u8; 2] = [3, 3];

/// A record's real type, carried inside its ciphertext (RFC 8446, §5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentType {
    /// An alert: `close_notify`, or the reason the session failed.
    Alert = 21,
    /// Handshake messages after the handshake: `KeyUpdate`, `NewSessionTicket`.
    Handshake = 22,
    /// The application's bytes.
    ApplicationData = 23,
}

/// Why a record wasn't sealed or opened.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum RecordError {
    /// The header's type isn't `application_data`: after the handshake, every record
    /// is encrypted under it.
    #[error("a record of type {0} after the handshake")]
    OuterType(u8),
    /// The ciphertext is longer than TLS allows (`record_overflow`).
    #[error("a record of {0} bytes of ciphertext, past TLS's 16,640")]
    TooLong(usize),
    /// The ciphertext can't hold a tag and a type.
    #[error("a record of {0} bytes of ciphertext, too short to be one")]
    TooShort(usize),
    /// The bytes handed to [`Opener::open`] aren't exactly the one record their header
    /// announces: cut short, or with bytes behind it.
    #[error("{0} bytes that aren't exactly one record")]
    NotOneRecord(usize),
    /// The record doesn't decrypt under the key (`bad_record_mac`): it was changed, or
    /// the two sides' keys differ.
    #[error("a record that doesn't decrypt")]
    Decrypt,
    /// The decrypted record is all padding: it has no type.
    #[error("a record without a content type")]
    NoContentType,
    /// The decrypted record, content, type and padding together, is longer than TLS
    /// allows: 2^14 + 1 bytes (RFC 8446, §5.4, `record_overflow`).
    #[error("a record of {0} bytes of plaintext, past TLS's 16,385")]
    PlaintextTooLong(usize),
    /// The content type isn't one TLS 1.3 sends after the handshake.
    #[error("a record of content type {0}")]
    ContentType(u8),
    /// The content handed to [`Sealer::seal_into`] is past one record's 2^14 bytes.
    #[error("{0} bytes of content, past a record's 16,384")]
    ContentTooLong(usize),
    /// The buffer handed to [`Sealer::seal_into`] can't hold the record.
    #[error("a buffer too small for a record of {0} bytes")]
    OutTooSmall(usize),
    /// The AEAD library refused to seal.
    #[error("the AEAD refused to seal a record")]
    Seal,
    /// The key sealed or opened its last record: 2^64 − 1 of them.
    #[error("a TLS key's sequence numbers are exhausted")]
    SequenceExhausted,
}

/// A record whose header is whole: what [`record_len`] reads from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordLen {
    /// The record's bytes, header included.
    pub total: usize,
}

/// Reads the header of the record at the start of `bytes`, if all 5 bytes are there.
///
/// # Arguments
///
/// * `bytes` - Received bytes, starting at a record.
///
/// # Returns
///
/// The record's length, header included; [`None`] while the header is incomplete.
///
/// # Errors
///
/// [`RecordError::OuterType`], [`RecordError::TooLong`] or [`RecordError::TooShort`]:
/// no record of TLS 1.3 after the handshake starts so.
pub fn record_len(bytes: &[u8]) -> Result<Option<RecordLen>, RecordError> {
    let Some(&[outer, _, _, high, low]) = bytes.first_chunk::<HEADER_LEN>() else {
        return Ok(None);
    };
    if outer != OUTER_TYPE {
        return Err(RecordError::OuterType(outer));
    }
    // The version is TLS 1.2's, and "MUST be ignored for all purposes" (RFC 8446, §5.1).
    let ciphertext_len = usize::from(u16::from_be_bytes([high, low]));
    if ciphertext_len > MAX_CIPHERTEXT {
        return Err(RecordError::TooLong(ciphertext_len));
    }
    // A tag and the content type at least.
    if ciphertext_len < TAG_LEN + 1 {
        return Err(RecordError::TooShort(ciphertext_len));
    }
    Ok(Some(RecordLen {
        total: HEADER_LEN + ciphertext_len,
    }))
}

/// Returns the bytes of the record [`Sealer::seal_into`] makes of `content_len` bytes of
/// content.
///
/// # Arguments
///
/// * `content_len` - The content's bytes, at most [`MAX_CONTENT`].
///
/// # Returns
///
/// `content_len` + [`RECORD_OVERHEAD`].
pub const fn sealed_len(content_len: usize) -> usize {
    content_len + RECORD_OVERHEAD
}

/// The sending direction: seals records into memory the caller provides.
///
/// Holds the key, its IV (wiped when dropped) and the next record's sequence number. It
/// has no [`Clone`] and no [`Debug`](std::fmt::Debug).
///
/// # Examples
///
/// ```ignore
/// let mut sealer = Sealer::new(key, &iv, sequence);
/// let written = sealer.seal_into(ContentType::ApplicationData, frame, &mut staging)?;
/// socket.write_all(&staging[..written])?;
/// ```
pub struct Sealer<K> {
    /// The AEAD key.
    key: K,
    /// The nonces of the key's records.
    nonces: NonceSequence,
}

impl<K: RecordKey> Sealer<K> {
    /// Builds the sending direction of a key.
    ///
    /// # Arguments
    ///
    /// * `key` - The AEAD key.
    /// * `iv` - Its IV; the sealer keeps a copy, and the caller wipes its own.
    /// * `sequence` - The next record's sequence number.
    ///
    /// # Returns
    ///
    /// The sealer.
    pub fn new(key: K, iv: &[u8; NONCE_LEN], sequence: u64) -> Self {
        Self {
            key,
            nonces: NonceSequence::new(iv, sequence),
        }
    }

    /// Returns the next record's sequence number: how many records the key has sealed,
    /// counting from its first. A cipher's confidentiality limit counts these.
    ///
    /// # Returns
    ///
    /// The sequence number.
    pub fn sequence(&self) -> u64 {
        self.nonces.sequence()
    }

    /// Seals one record holding `content` at the start of `out`: its header, then
    /// `content` and its type, encrypted, then the tag. No padding, and no allocation.
    ///
    /// # Arguments
    ///
    /// * `content_type` - The record's real type.
    /// * `content` - At most [`MAX_CONTENT`] bytes.
    /// * `out` - Where the record goes: at least [`sealed_len`]`(content.len())` bytes.
    ///   Bytes past the record are left as they are.
    ///
    /// # Returns
    ///
    /// The record's bytes, [`sealed_len`]`(content.len())`.
    ///
    /// # Errors
    ///
    /// - [`RecordError::ContentTooLong`] past [`MAX_CONTENT`], and
    ///   [`RecordError::OutTooSmall`] if `out` can't hold the record: `out` is
    ///   untouched and no sequence number is used.
    /// - [`RecordError::SequenceExhausted`] once the key sealed its last record: `out`
    ///   is untouched.
    /// - [`RecordError::Seal`] if the AEAD refuses: the record's bytes in `out` are
    ///   wiped, and its sequence number is spent.
    pub fn seal_into(
        &mut self,
        content_type: ContentType,
        content: &[u8],
        out: &mut [u8],
    ) -> Result<usize, RecordError> {
        let record = Self::record_of(content.len(), out)?;
        let nonce = self.nonces.next()?;
        record[HEADER_LEN..HEADER_LEN + content.len()].copy_from_slice(content);
        self.seal_record(&nonce, content_type, record, content.len())
    }

    /// Checks a record of `content_len` bytes of content fits `out`.
    ///
    /// # Arguments
    ///
    /// * `content_len` - The content's bytes.
    /// * `out` - Where the record goes.
    ///
    /// # Returns
    ///
    /// The record's bytes within `out`.
    ///
    /// # Errors
    ///
    /// [`RecordError::ContentTooLong`] past [`MAX_CONTENT`], [`RecordError::OutTooSmall`]
    /// if `out` can't hold the record.
    fn record_of(content_len: usize, out: &mut [u8]) -> Result<&mut [u8], RecordError> {
        if content_len > MAX_CONTENT {
            return Err(RecordError::ContentTooLong(content_len));
        }
        let record_bytes = sealed_len(content_len);
        out.get_mut(..record_bytes)
            .ok_or(RecordError::OutTooSmall(record_bytes))
    }

    /// Seals a record whose content is in place: writes its header, its type behind the
    /// content, encrypts both, and writes the tag.
    ///
    /// # Arguments
    ///
    /// * `nonce` - The record's nonce, taken from the key's sequence.
    /// * `content_type` - The record's real type.
    /// * `record` - Exactly the record's bytes, its content at [`HEADER_LEN`].
    /// * `content_len` - The content's bytes, at most [`MAX_CONTENT`].
    ///
    /// # Returns
    ///
    /// The record's bytes.
    ///
    /// # Errors
    ///
    /// [`RecordError::Seal`] if the AEAD refuses: the record's bytes are wiped.
    fn seal_record(
        &self,
        nonce: &[u8; NONCE_LEN],
        content_type: ContentType,
        record: &mut [u8],
        content_len: usize,
    ) -> Result<usize, RecordError> {
        // The content, its type and the tag: at most 2^14 + 17, which fits the u16.
        let [high, low] = ((content_len + 1 + TAG_LEN) as u16).to_be_bytes();
        let header = [OUTER_TYPE, LEGACY_VERSION[0], LEGACY_VERSION[1], high, low];
        let (header_out, body) = record.split_at_mut(HEADER_LEN);
        header_out.copy_from_slice(&header);
        let (plaintext, tag_out) = body.split_at_mut(content_len + 1);
        plaintext[content_len] = content_type as u8;
        match self.key.seal_in_place(nonce, &header, plaintext) {
            Ok(tag) => {
                tag_out.copy_from_slice(&tag);
                Ok(record.len())
            }
            Err(_) => {
                // The content may be the caller's secret, and nothing sealed it.
                record.zeroize();
                Err(RecordError::Seal)
            }
        }
    }
}

/// The receiving direction: opens records in place.
///
/// Holds the key, its IV (wiped when dropped) and the next record's sequence number. It
/// has no [`Clone`] and no [`Debug`](std::fmt::Debug).
///
/// # Examples
///
/// ```ignore
/// let mut opener = Opener::new(key, &iv, sequence);
/// if let Some(announced) = record_len(&incoming)? && incoming.len() >= announced.total {
///     let opened = opener.open(&mut incoming[..announced.total])?;
///     handle(opened.content_type, &incoming[opened.content]);
/// }
/// ```
pub struct Opener<K> {
    /// The AEAD key.
    key: K,
    /// The nonces of the key's records.
    nonces: NonceSequence,
}

/// A record [`Opener::open`] decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// Its real type.
    pub content_type: ContentType,
    /// Where its content is, within the record's bytes.
    pub content: Range<usize>,
}

impl<K: RecordKey> Opener<K> {
    /// Builds the receiving direction of a key.
    ///
    /// # Arguments
    ///
    /// * `key` - The AEAD key.
    /// * `iv` - Its IV; the opener keeps a copy, and the caller wipes its own.
    /// * `sequence` - The next record's sequence number.
    ///
    /// # Returns
    ///
    /// The opener.
    pub fn new(key: K, iv: &[u8; NONCE_LEN], sequence: u64) -> Self {
        Self {
            key,
            nonces: NonceSequence::new(iv, sequence),
        }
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
    /// - [`RecordError::OuterType`], [`RecordError::TooLong`],
    ///   [`RecordError::TooShort`] or [`RecordError::NotOneRecord`] for a header that
    ///   doesn't announce exactly `record`: nothing is decrypted, and no sequence number
    ///   is used.
    /// - [`RecordError::SequenceExhausted`] once the key opened its last record.
    /// - [`RecordError::Decrypt`], [`RecordError::PlaintextTooLong`],
    ///   [`RecordError::NoContentType`] or [`RecordError::ContentType`]. The bytes are
    ///   then garbage: the session is over.
    pub fn open(&mut self, record: &mut [u8]) -> Result<Opened, RecordError> {
        let record_bytes = record.len();
        match record_len(record)? {
            Some(announced) if announced.total == record_bytes => {}
            _ => return Err(RecordError::NotOneRecord(record_bytes)),
        }
        let (header, ciphertext_and_tag) = record
            .split_first_chunk_mut::<HEADER_LEN>()
            .ok_or(RecordError::NotOneRecord(record_bytes))?;
        let nonce = self.nonces.next()?;
        self.key
            .open_in_place(&nonce, header, ciphertext_and_tag)
            .map_err(|_| RecordError::Decrypt)?;
        // `record_len` checked the ciphertext holds a tag and a byte more.
        let plaintext = &ciphertext_and_tag[..ciphertext_and_tag.len() - TAG_LEN];
        // Padding never makes a record longer than its content could (RFC 8446, §5.4):
        // the content, its type and the zeros fit 2^14 + 1 bytes together.
        if plaintext.len() > MAX_CONTENT + 1 {
            return Err(RecordError::PlaintextTooLong(plaintext.len()));
        }
        // The content, then its type, then zeros (RFC 8446, §5.2).
        let type_at = plaintext
            .iter()
            .rposition(|&byte| byte != 0)
            .ok_or(RecordError::NoContentType)?;
        let content_type = match plaintext[type_at] {
            21 => ContentType::Alert,
            22 => ContentType::Handshake,
            23 => ContentType::ApplicationData,
            other => return Err(RecordError::ContentType(other)),
        };
        Ok(Opened {
            content_type,
            content: HEADER_LEN..HEADER_LEN + type_at,
        })
    }
}

#[cfg(test)]
mod tests;
