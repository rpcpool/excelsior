//! What account deltas put on the wire, whatever the codec: the [`patch`] of an
//! account's data against an earlier version of it, the account delta [`frame`] that
//! carries one write against the data the session's delta entry holds, the delta
//! [`release`] frame that frees delta entries, and the account [`entry`] frame that
//! carries one write against the last one sent for its entry.
//!
//! It knows bytes and lengths only: which version is the base, and where a client keeps
//! it, are the frames' (see `PROTOCOL.md`, "Account deltas" and "Account entries").

pub mod entry;
pub mod frame;
pub mod patch;
pub mod release;
