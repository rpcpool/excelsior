//! What a record carries after the handshake besides the application's bytes: alerts
//! ([`Alert`]) and key updates ([`KeyUpdate`]).

use thiserror::Error;

/// The handshake message type of `KeyUpdate` (RFC 8446, §4).
const KEY_UPDATE_TYPE: u8 = 24;

/// The bytes of a `KeyUpdate` message: its type, its 3-byte length, and
/// `update_requested`.
pub const KEY_UPDATE_MESSAGE_LEN: usize = 5;

/// The alert level `warning` (RFC 8446, §6).
const WARNING: u8 = 1;

/// The alert level `fatal` (RFC 8446, §6).
const FATAL: u8 = 2;

/// The alert description `close_notify` (RFC 8446, §6.1).
const CLOSE_NOTIFY: u8 = 0;

/// The alert description `user_canceled` (RFC 8446, §6.1).
const USER_CANCELED: u8 = 90;

/// The content of a `close_notify` alert, to seal as a [`ContentType::Alert`] record:
/// level `warning`, then its description.
///
/// [`ContentType::Alert`]: crate::tls::ContentType::Alert
pub const CLOSE_NOTIFY_ALERT: [u8; 2] = [WARNING, CLOSE_NOTIFY];

/// Why a record's content isn't the message it should be.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MessageError {
    /// An alert that isn't 2 bytes.
    #[error("a TLS alert of {0} bytes, not 2")]
    AlertLen(usize),
}

/// A `KeyUpdate` message (RFC 8446, §4.6.3): the sender's next record is under its next
/// key, and it may ask the peer to update its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyUpdate {
    /// `update_not_requested`: the peer keeps its key.
    NotRequested = 0,
    /// `update_requested`: the peer answers with a `KeyUpdate` of its own.
    Requested = 1,
}

impl KeyUpdate {
    /// Returns the message's bytes, to seal as a [`ContentType::Handshake`] record of its
    /// own.
    ///
    /// [`ContentType::Handshake`]: crate::tls::ContentType::Handshake
    ///
    /// # Returns
    ///
    /// Its type (24), its length (1, in 3 bytes), then `update_requested`.
    pub const fn message(self) -> [u8; KEY_UPDATE_MESSAGE_LEN] {
        [KEY_UPDATE_TYPE, 0, 0, 1, self as u8]
    }
}

/// An alert's level (RFC 8446, §6). TLS 1.3 decides by the description: a level is
/// only reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertLevel {
    /// `warning` (1).
    Warning,
    /// `fatal` (2).
    Fatal,
    /// Any other value.
    Unknown(u8),
}

/// What an alert says (RFC 8446, §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertDescription {
    /// `close_notify` (0): the sender sends nothing more.
    CloseNotify,
    /// `user_canceled` (90): a warning, followed by a `close_notify`.
    UserCanceled,
    /// Any other description: an error that ends the session (RFC 8446, §6.2).
    Other(u8),
}

/// An alert record's content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alert {
    /// Its level.
    pub level: AlertLevel,
    /// What it says.
    pub description: AlertDescription,
}

impl Alert {
    /// Reads an alert record's content.
    ///
    /// # Arguments
    ///
    /// * `content` - The content of a [`ContentType::Alert`] record.
    ///
    /// [`ContentType::Alert`]: crate::tls::ContentType::Alert
    ///
    /// # Returns
    ///
    /// The alert.
    ///
    /// # Errors
    ///
    /// [`MessageError::AlertLen`] unless `content` is 2 bytes: several alerts in one
    /// record, or one cut, are refused.
    pub fn parse(content: &[u8]) -> Result<Self, MessageError> {
        let &[level, description] = content else {
            return Err(MessageError::AlertLen(content.len()));
        };
        let level = match level {
            WARNING => AlertLevel::Warning,
            FATAL => AlertLevel::Fatal,
            other => AlertLevel::Unknown(other),
        };
        let description = match description {
            CLOSE_NOTIFY => AlertDescription::CloseNotify,
            USER_CANCELED => AlertDescription::UserCanceled,
            other => AlertDescription::Other(other),
        };
        Ok(Self { level, description })
    }
}

#[cfg(test)]
mod tests;
