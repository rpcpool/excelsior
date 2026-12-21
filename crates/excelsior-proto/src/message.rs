//! The messages a client sends: one `Join`, then any number of `UpdateFilter`s.
//!
//! They borrow what the session built and a [`ClientMessageEncoder`] reads.
//!
//! [`ClientMessageEncoder`]: crate::ClientMessageEncoder

use crate::rules::{FilterChangeRequest, Subscription};

/// A message a client sends, in one data frame.
///
/// # Examples
///
/// ```ignore
/// // What a custom encoder receives:
/// fn encode(&mut self, message: &ClientMessage<'_>, out: &mut Vec<u8>) {
///     match message {
///         ClientMessage::Join(subscription) => write_join(out, subscription),
///         ClientMessage::UpdateFilter(change) => {
///             write_request_id(out, change.request_id.get());
///             write_change(out, change);
///         }
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientMessage<'a> {
    /// Opens the session with its rules and lists; sent once, first. The kinds it
    /// subscribes to are fixed for the session's life.
    Join(&'a Subscription),
    /// Changes the rules and lists, as a whole; the server echoes its request id once the
    /// change takes effect.
    UpdateFilter(&'a FilterChangeRequest),
}
