//! Account entries on the client's side, without IO: what a client does with an account
//! entry frame (`PROTOCOL.md`, "Account entries").
//!
//! [`Entries`] holds one session's table of [`MAX_ENTRIES`] entries, each empty or holding
//! the last payload the session was sent for it, with its generation, in a block taken
//! from a [`BlockSource`]. A full copy fills or replaces an entry; a patch rebuilds the
//! next payload from the one held. An entry is never emptied during a session: its block
//! is reused, or replaced by a longer one.
//!
//! Applying a frame takes two steps, so the caller can size the application's buffer
//! between them: [`Entries::prepare`] checks the parsed frame against the entry, and
//! [`Rebuilt::write`] rebuilds the plain payload into the application's buffer, checks
//! its CRC, and only then keeps it in the entry.

use std::fmt;

use excelsior_wire::delta::{
    entry::{
        AccountEntry, AccountEntryError, EntryBody, MAX_ENTRIES, payload_crc, previous_generation,
    },
    patch::{Patch, PatchError},
};
use thiserror::Error;

use crate::blocks::BlockSource;

/// An account entry frame the session can't apply: it ends the session. The server never
/// sends one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EntryError {
    /// The frame is malformed.
    #[error("malformed account entry frame: {0}")]
    Frame(#[from] AccountEntryError),
    /// A patch for an entry that holds nothing.
    #[error("a patch for entry {0}, which holds nothing")]
    Empty(u16),
    /// A patch whose base generation isn't the one the entry holds.
    #[error("a patch of entry {entry} at generation {generation}, the entry holds {held}")]
    Generation {
        /// The entry.
        entry: u16,
        /// The frame's generation.
        generation: u32,
        /// The generation the entry holds.
        held: u32,
    },
    /// The patch doesn't rebuild the payload from the entry's.
    #[error("malformed patch: {0}")]
    Patch(#[from] PatchError),
    /// The rebuilt payload's CRC-32 isn't the frame's.
    #[error("entry {entry} rebuilt with CRC {got:#010x}, the frame says {expected:#010x}")]
    Crc {
        /// The entry.
        entry: u16,
        /// The frame's `payload_crc`.
        expected: u32,
        /// The rebuilt payload's.
        got: u32,
    },
}

/// What an entry holds.
enum EntryState<B> {
    /// Nothing yet this session.
    Empty,
    /// A payload, kept in the first `payload_len` bytes of `block`.
    Held {
        /// Its generation.
        generation: u32,
        /// Its length.
        payload_len: usize,
        /// At least `payload_len` bytes.
        block: B,
    },
}

/// One session's account entries.
///
/// # Examples
///
/// ```ignore
/// let mut entries = Entries::new(pool);
/// // An account entry frame:
/// let frame = AccountEntry::parse(payload)?;
/// let rebuilt = entries.prepare(&frame)?;
/// let mut out = allocator.alloc(rebuilt.payload_len())?;
/// rebuilt.write(&mut out)?; // a plain data frame's payload
/// forward(out);
/// // The session's end:
/// entries.release();
/// ```
pub struct Entries<S: BlockSource> {
    /// Where blocks come from.
    source: S,
    /// [`MAX_ENTRIES`] entries, by entry index.
    states: Box<[EntryState<S::Block>]>,
    /// Entries holding a payload.
    held: usize,
}

impl<S: BlockSource> Entries<S> {
    /// Builds a session's table taking blocks from `source`, every entry empty: its
    /// [`MAX_ENTRIES`] headers are allocated here, once.
    pub fn new(source: S) -> Self {
        Self {
            source,
            states: (0..MAX_ENTRIES).map(|_| EntryState::Empty).collect(),
            held: 0,
        }
    }

    /// Returns the source of blocks.
    pub fn source(&self) -> &S {
        &self.source
    }

    /// Returns how many entries hold a payload.
    pub fn held(&self) -> usize {
        self.held
    }

    /// Checks a parsed frame against its entry. Changes nothing.
    ///
    /// # Errors
    ///
    /// For a patch: [`EntryError::Empty`] for an entry holding nothing, then
    /// [`EntryError::Generation`] unless the entry holds the frame's previous generation.
    /// A malformed patch and a wrong CRC are found by [`Rebuilt::write`].
    pub fn prepare<'e, 'f>(
        &'e mut self,
        frame: &AccountEntry<'f>,
    ) -> Result<Rebuilt<'e, 'f, S>, EntryError> {
        let entry = frame.entry();
        if let EntryBody::Patch(_) = frame.body() {
            // Below `MAX_ENTRIES`: `AccountEntry::parse` checked it.
            match &self.states[usize::from(entry)] {
                EntryState::Empty => return Err(EntryError::Empty(entry)),
                EntryState::Held { generation, .. }
                    if *generation != previous_generation(frame.generation()) =>
                {
                    return Err(EntryError::Generation {
                        entry,
                        generation: frame.generation(),
                        held: *generation,
                    });
                }
                EntryState::Held { .. } => {}
            }
        }
        Ok(Rebuilt {
            entries: self,
            frame: *frame,
        })
    }

    /// Gives every block back and empties every entry, at the session's end.
    pub fn release(&mut self) {
        for state in self.states.iter_mut() {
            if let EntryState::Held { block, .. } = std::mem::replace(state, EntryState::Empty) {
                self.source.give_back(block);
            }
        }
        self.held = 0;
    }

    /// Returns the generation and payload entry `entry` holds, if any: for tests, which
    /// compare it with the server's.
    pub fn entry(&self, entry: u16) -> Option<(u32, &[u8])> {
        match self.states.get(usize::from(entry))? {
            EntryState::Empty => None,
            EntryState::Held {
                generation,
                payload_len,
                block,
            } => Some((*generation, &block.as_ref()[..*payload_len])),
        }
    }
}

impl<S: BlockSource> fmt::Debug for Entries<S> {
    /// Shows how many entries are held, never their payloads.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entries")
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

/// A frame checked against its entry: the plain payload it rebuilds, ready to be written
/// into the application's buffer and kept.
///
/// # Examples
///
/// ```ignore
/// let rebuilt = entries.prepare(&frame)?;
/// let mut out = vec![0; rebuilt.payload_len()];
/// rebuilt.write(&mut out)?;
/// ```
pub struct Rebuilt<'e, 'f, S: BlockSource> {
    /// The session's entries.
    entries: &'e mut Entries<S>,
    /// The frame.
    frame: AccountEntry<'f>,
}

impl<S: BlockSource> fmt::Debug for Rebuilt<'_, '_, S> {
    /// Shows the entry and the lengths, never the payload.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rebuilt")
            .field("entry", &self.frame.entry())
            .field("generation", &self.frame.generation())
            .field("payload_len", &self.frame.payload_len())
            .finish_non_exhaustive()
    }
}

impl<S: BlockSource> Rebuilt<'_, '_, S> {
    /// Returns the length of the plain payload [`Rebuilt::write`] writes.
    pub fn payload_len(&self) -> usize {
        self.frame.payload_len()
    }

    /// Writes the plain payload into `out` (the body, or the patch applied to the entry's
    /// payload, never in place), checks its CRC-32, then keeps it in the entry at the
    /// frame's generation, in a longer block if the entry's is too short.
    ///
    /// # Errors
    ///
    /// [`EntryError::Patch`] if the patch doesn't rebuild `payload_len` bytes from the
    /// entry's payload, or [`EntryError::Crc`]; the entry is as it was.
    ///
    /// # Panics
    ///
    /// Panics if `out` isn't [`Rebuilt::payload_len`] bytes.
    pub fn write(self, out: &mut [u8]) -> Result<(), EntryError> {
        assert_eq!(
            out.len(),
            self.payload_len(),
            "a buffer of the payload's length"
        );
        let Self { entries, frame } = self;
        let entry = frame.entry();
        let state = &mut entries.states[usize::from(entry)];
        match (frame.body(), &*state) {
            (EntryBody::Full(payload), _) => out.copy_from_slice(payload),
            (
                EntryBody::Patch(patch),
                EntryState::Held {
                    payload_len, block, ..
                },
            ) => Patch::new(patch).apply(&block.as_ref()[..*payload_len], out, None)?,
            // `Entries::prepare` refuses a patch for an empty entry.
            (EntryBody::Patch(_), EntryState::Empty) => unreachable!("a patch for an empty entry"),
        }
        let got = payload_crc(out);
        if got != frame.payload_crc() {
            return Err(EntryError::Crc {
                entry,
                expected: frame.payload_crc(),
                got,
            });
        }
        let payload_len = out.len();
        let mut block = match std::mem::replace(state, EntryState::Empty) {
            EntryState::Held { block, .. } if block.as_ref().len() >= payload_len => block,
            EntryState::Held { block, .. } => {
                entries.source.give_back(block);
                entries.source.take(payload_len)
            }
            EntryState::Empty => {
                entries.held += 1;
                entries.source.take(payload_len)
            }
        };
        block.as_mut()[..payload_len].copy_from_slice(out);
        *state = EntryState::Held {
            generation: frame.generation(),
            payload_len,
            block,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests;
