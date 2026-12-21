//! Account deltas on the client's side, without IO: what a client does with an account
//! delta frame and a delta release frame (`PROTOCOL.md`, "Account deltas").
//!
//! [`DeltaEntries`] holds one session's table of [`MAX_ENTRIES`] delta entries, each
//! empty or holding an account's data at a generation, in a block taken from a
//! [`BlockSource`]. A full copy fills or replaces an entry at any time; a patch rebuilds
//! the next data from the data held; a release empties entries and gives their blocks
//! back. It reads no message: an account delta frame expands to the payload of a plain
//! data frame, its prefix copied and its data rebuilt.
//!
//! Applying a frame takes two steps, so the caller can size the application's buffer
//! between them: [`DeltaEntries::prepare`] checks the parsed frame against its entry, and
//! [`Rebuilt::write`] writes the plain payload into the application's buffer, checks the
//! data's CRC, and only then changes the entry.

use std::fmt;

use excelsior_wire::delta::{
    entry::{MAX_ENTRIES, previous_generation},
    frame::{AccountDelta, AccountDeltaError, DeltaTail, data_crc},
    patch::{Patch, PatchError},
    release::DeltaRelease,
};
use thiserror::Error;

use crate::blocks::BlockSource;

/// An account delta frame the session can't apply: it ends the session. The server never
/// sends one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum DeltaError {
    /// The frame is malformed: among others, an entry past the table or data past
    /// 10 MiB.
    #[error("malformed account delta frame: {0}")]
    Frame(#[from] AccountDeltaError),
    /// A patch for an entry that holds nothing.
    #[error("a patch for delta entry {0}, which holds nothing")]
    NotHeld(u16),
    /// A patch whose base generation isn't the one the entry holds.
    #[error("a patch of delta entry {entry} at generation {generation}, the entry holds {held}")]
    Generation {
        /// The delta entry.
        entry: u16,
        /// The frame's generation.
        generation: u32,
        /// The generation the entry holds.
        held: u32,
    },
    /// The patch doesn't rebuild the data from the entry's.
    #[error("malformed patch: {0}")]
    Patch(#[from] PatchError),
    /// The rebuilt data's CRC-32 isn't the frame's.
    #[error("delta entry {entry} rebuilt with CRC {got:#010x}, the frame says {expected:#010x}")]
    Crc {
        /// The delta entry.
        entry: u16,
        /// The frame's `data_crc`.
        expected: u32,
        /// The rebuilt data's.
        got: u32,
    },
}

/// Account data a delta entry holds, in a block of exactly its length: an entry never
/// keeps more bytes than its data, so the session holds what the server's table holds.
struct HeldData<B> {
    /// The generation of the write it holds.
    generation: u32,
    /// The data.
    block: B,
}

/// What a delta entry holds.
enum DeltaEntryState<B> {
    /// Nothing: never filled this session, or released.
    Empty,
    /// An account's data.
    Held(HeldData<B>),
}

/// One session's delta entries. Every block goes back to the source when the table is
/// cleared or dropped.
///
/// # Examples
///
/// ```ignore
/// let mut entries = DeltaEntries::new(pool);
/// // An account delta frame:
/// let frame = AccountDelta::parse(payload)?;
/// let rebuilt = entries.prepare(&frame)?;
/// let mut out = allocator.alloc(rebuilt.payload_len())?;
/// rebuilt.write(&mut out)?; // a plain data frame's payload
/// forward(out);
/// // A delta release frame:
/// entries.release(&DeltaRelease::parse(payload)?);
/// ```
pub struct DeltaEntries<S: BlockSource> {
    /// Where blocks come from.
    source: S,
    /// [`MAX_ENTRIES`] entries, by entry index.
    states: Box<[DeltaEntryState<S::Block>]>,
    /// Entries holding data.
    held: usize,
    /// Bytes of data the held entries hold, their `data_len`s summed.
    held_bytes: usize,
}

impl<S: BlockSource> DeltaEntries<S> {
    /// Builds a session's table taking blocks from `source`, every entry empty: its
    /// [`MAX_ENTRIES`] states are allocated here, once.
    pub fn new(source: S) -> Self {
        Self {
            source,
            states: (0..MAX_ENTRIES).map(|_| DeltaEntryState::Empty).collect(),
            held: 0,
            held_bytes: 0,
        }
    }

    pub fn source(&self) -> &S {
        &self.source
    }

    /// Returns how many entries hold data.
    pub fn held(&self) -> usize {
        self.held
    }

    /// Returns the bytes of data the entries hold, summed: the bytes of their blocks too,
    /// each exactly its data's length, and at most what the server's table holds for
    /// this session.
    pub fn held_bytes(&self) -> usize {
        self.held_bytes
    }

    /// Checks a parsed frame against its entry. Changes nothing.
    ///
    /// # Errors
    ///
    /// For a patch: [`DeltaError::NotHeld`] for an entry holding nothing, then
    /// [`DeltaError::Generation`] unless the entry holds the frame's previous
    /// generation. A full copy is never refused here. A malformed patch and a wrong CRC
    /// are found by [`Rebuilt::write`].
    pub fn prepare<'e, 'f>(
        &'e mut self,
        frame: &AccountDelta<'f>,
    ) -> Result<Rebuilt<'e, 'f, S>, DeltaError> {
        let entry = frame.entry();
        if let DeltaTail::Patch(_) = frame.tail() {
            // Below `MAX_ENTRIES`: `AccountDelta::parse` checked it.
            match &self.states[usize::from(entry)] {
                DeltaEntryState::Empty => return Err(DeltaError::NotHeld(entry)),
                DeltaEntryState::Held(held)
                    if held.generation != previous_generation(frame.generation()) =>
                {
                    return Err(DeltaError::Generation {
                        entry,
                        generation: frame.generation(),
                        held: held.generation,
                    });
                }
                DeltaEntryState::Held(_) => {}
            }
        }
        Ok(Rebuilt {
            entries: self,
            frame: *frame,
        })
    }

    /// Empties each entry `release` names and gives its block back, skipping an entry
    /// that holds nothing; returns how many it emptied. A release of no entry changes
    /// nothing.
    pub fn release(&mut self, release: &DeltaRelease<'_>) -> usize {
        // Each below `MAX_ENTRIES`: `DeltaRelease::parse` checked it.
        release
            .entries()
            .filter(|&entry| self.empty(usize::from(entry)))
            .count()
    }

    /// Gives every block back and empties every entry, at the session's end; dropping
    /// the table does it too.
    pub fn clear(&mut self) {
        for entry_index in 0..self.states.len() {
            self.empty(entry_index);
        }
    }

    /// Returns the generation and data entry `entry` holds, if any: for tests, which
    /// compare it with the server's.
    pub fn entry(&self, entry: u16) -> Option<(u32, &[u8])> {
        match self.states.get(usize::from(entry))? {
            DeltaEntryState::Empty => None,
            DeltaEntryState::Held(held) => Some((held.generation, held.block.as_ref())),
        }
    }

    /// Empties the entry at `entry_index` and gives its block back; `false` if it held
    /// nothing.
    fn empty(&mut self, entry_index: usize) -> bool {
        match std::mem::replace(&mut self.states[entry_index], DeltaEntryState::Empty) {
            DeltaEntryState::Empty => false,
            DeltaEntryState::Held(held) => {
                self.held -= 1;
                self.held_bytes -= held.block.as_ref().len();
                self.source.give_back(held.block);
                true
            }
        }
    }
}

impl<S: BlockSource> Drop for DeltaEntries<S> {
    /// Gives every block back to the source.
    fn drop(&mut self) {
        self.clear();
    }
}

impl<S: BlockSource> fmt::Debug for DeltaEntries<S> {
    /// Shows how many entries are held and their bytes, never their data.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeltaEntries")
            .field("held", &self.held)
            .field("held_bytes", &self.held_bytes)
            .finish_non_exhaustive()
    }
}

/// A frame checked against its entry: the plain payload it expands to, ready to be
/// written into the application's buffer.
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
    entries: &'e mut DeltaEntries<S>,
    /// The frame.
    frame: AccountDelta<'f>,
}

impl<S: BlockSource> fmt::Debug for Rebuilt<'_, '_, S> {
    /// Shows the entry and the lengths, never the data.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rebuilt")
            .field("entry", &self.frame.entry())
            .field("generation", &self.frame.generation())
            .field("payload_len", &self.frame.payload_len())
            .finish_non_exhaustive()
    }
}

impl<S: BlockSource> Rebuilt<'_, '_, S> {
    /// Returns the length of the plain payload [`Rebuilt::write`] writes: the prefix,
    /// then the data.
    pub fn payload_len(&self) -> usize {
        self.frame.payload_len()
    }

    /// Writes the plain payload into `out`: the prefix, then the data (the full copy, or
    /// the patch applied to the entry's data). Checks the data's CRC-32, then keeps the
    /// data in the entry at the frame's generation: in place when its length is the
    /// entry's (a patch's literals, or a full copy whole), else in a block of the new
    /// length, taken from the source, the old one given back.
    ///
    /// # Errors
    ///
    /// [`DeltaError::Patch`] if the patch doesn't rebuild `data_len` bytes from the
    /// entry's data, or [`DeltaError::Crc`]; the entry is as it was.
    ///
    /// # Panics
    ///
    /// Panics if `out` isn't [`Rebuilt::payload_len`] bytes.
    pub fn write(self, out: &mut [u8]) -> Result<(), DeltaError> {
        assert_eq!(
            out.len(),
            self.payload_len(),
            "a buffer of the payload's length"
        );
        let Self { entries, frame } = self;
        let entry = frame.entry();
        let (prefix, data) = out.split_at_mut(frame.prefix().len());
        prefix.copy_from_slice(frame.prefix());
        let state = &mut entries.states[usize::from(entry)];
        match (frame.tail(), &*state) {
            (DeltaTail::Data(whole), _) => data.copy_from_slice(whole),
            (DeltaTail::Patch(patch), DeltaEntryState::Held(held)) => {
                Patch::new(patch).apply(held.block.as_ref(), data, None)?;
            }
            // `DeltaEntries::prepare` refuses a patch for an empty entry.
            (DeltaTail::Patch(_), DeltaEntryState::Empty) => {
                unreachable!("a patch for an empty entry")
            }
        }
        // Checked before the entry changes: a wrong copy is never kept.
        let got = data_crc(data);
        if got != frame.data_crc() {
            return Err(DeltaError::Crc {
                entry,
                expected: frame.data_crc(),
                got,
            });
        }
        let data_len = data.len();
        let block = match (
            std::mem::replace(state, DeltaEntryState::Empty),
            frame.tail(),
        ) {
            (DeltaEntryState::Held(mut held), DeltaTail::Patch(patch))
                if held.block.as_ref().len() == data_len =>
            {
                entries.held_bytes -= data_len;
                // `Patch::apply` above read this patch whole against the same lengths,
                // so it is well formed: only its literals are written.
                Patch::new(patch)
                    .apply_in_place(held.block.as_mut(), data_len, data_len)
                    .expect("a patch `Patch::apply` took");
                held.block
            }
            (DeltaEntryState::Held(mut held), DeltaTail::Data(_))
                if held.block.as_ref().len() == data_len =>
            {
                entries.held_bytes -= data_len;
                held.block.as_mut().copy_from_slice(data);
                held.block
            }
            // The data grew or shrank: a block of its new length, filled from the data
            // rebuilt, so a shrunk entry keeps no longer block.
            (DeltaEntryState::Held(held), _) => {
                entries.held_bytes -= held.block.as_ref().len();
                entries.source.give_back(held.block);
                fresh_block(&mut entries.source, data)
            }
            (DeltaEntryState::Empty, _) => {
                entries.held += 1;
                fresh_block(&mut entries.source, data)
            }
        };
        entries.held_bytes += data_len;
        *state = DeltaEntryState::Held(HeldData {
            generation: frame.generation(),
            block,
        });
        Ok(())
    }
}

/// Takes a block of exactly `data`'s length from `source`, and copies `data` into it.
fn fresh_block<S: BlockSource>(source: &mut S, data: &[u8]) -> S::Block {
    let mut block = source.take(data.len());
    block.as_mut().copy_from_slice(data);
    block
}

#[cfg(test)]
mod tests;
