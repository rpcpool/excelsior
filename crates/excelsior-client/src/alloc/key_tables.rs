//! The IO thread's key table memory (`PROTOCOL.md`, "The key table frame"): one table's
//! keys per connection slot, so a session's table never allocates.
//!
//! One mapping per IO thread, [`KEY_TABLE_BYTES`] per connection slot, mapped when the
//! runtime starts; a page is backed when the first key on it is set.

use std::{cell::RefCell, io, ptr::NonNull, rc::Rc};

use excelsior_proto::key_table::KEY_TABLE_BYTES;
use excelsior_wire::{MAX_KEY_TABLE_ENTRIES, keys::KEY_LEN};

use super::pool::Mapping;

/// One IO thread's key table memory: [`KEY_TABLE_BYTES`] for each connection slot.
///
/// # Examples
///
/// ```ignore
/// let memory = KeyTableMemory::new(max_connections)?;
/// let table = KeyTable::new(memory.take(connection_slot)); // one per session
/// ```
pub(crate) struct KeyTableMemory(Rc<Shared>);

/// What the memory and every [`SessionKeys`] over it share.
struct Shared {
    /// The keys; [`None`] for no connection slot.
    mapping: Option<Mapping>,
    /// Whether each connection slot's keys are lent to a session.
    taken: RefCell<Box<[bool]>>,
}

impl KeyTableMemory {
    /// Maps the keys of `max_connections` sessions.
    ///
    /// # Errors
    ///
    /// The error from `mmap(2)`, or [`io::ErrorKind::InvalidInput`] if the size overflows.
    pub(crate) fn new(max_connections: usize) -> io::Result<Self> {
        let len = max_connections
            .checked_mul(KEY_TABLE_BYTES)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "key table memory overflows")
            })?;
        let mapping = if len == 0 {
            None
        } else {
            Some(Mapping::new(len)?)
        };
        Ok(Self(Rc::new(Shared {
            mapping,
            taken: RefCell::new(vec![false; max_connections].into_boxed_slice()),
        })))
    }

    /// Lends connection slot `connection_slot`'s keys to its session, until dropped.
    ///
    /// # Panics
    ///
    /// If `connection_slot` is past the memory, or its keys are lent already: one
    /// session holds a connection slot at a time.
    pub(crate) fn take(&self, connection_slot: usize) -> SessionKeys {
        let mut taken = self.0.taken.borrow_mut();
        assert!(
            !std::mem::replace(&mut taken[connection_slot], true),
            "connection slot {connection_slot}'s key table is lent already"
        );
        let Some(mapping) = self.0.mapping.as_ref() else {
            unreachable!("a connection slot exists, so the mapping does");
        };
        // SAFETY: `connection_slot` is below `max_connections` (`taken`'s index checked
        // it), so its keys lie within the mapping.
        let start = unsafe { mapping.start().add(connection_slot * KEY_TABLE_BYTES) };
        SessionKeys {
            shared: Rc::clone(&self.0),
            connection_slot,
            start: start.cast(),
        }
    }
}

/// One session's keys in the IO thread's [`KeyTableMemory`]: lent back when dropped.
///
/// Holds whatever the last session left; the session's table reads only the entries its
/// frames set.
///
/// # Examples
///
/// ```ignore
/// let mut table = KeyTable::new(memory.take(connection_slot));
/// table.apply(&frame)?;
/// ```
pub(crate) struct SessionKeys {
    /// Keeps the mapping alive.
    shared: Rc<Shared>,
    /// Whose keys these are.
    connection_slot: usize,
    /// The first key.
    start: NonNull<[u8; KEY_LEN]>,
}

impl AsRef<[[u8; KEY_LEN]]> for SessionKeys {
    fn as_ref(&self) -> &[[u8; KEY_LEN]] {
        // SAFETY: the keys lie within the mapping, which `shared` keeps alive; `take`
        // lends a connection slot's keys once, so nothing else reads or writes them.
        unsafe { std::slice::from_raw_parts(self.start.as_ptr(), MAX_KEY_TABLE_ENTRIES) }
    }
}

impl AsMut<[[u8; KEY_LEN]]> for SessionKeys {
    fn as_mut(&mut self) -> &mut [[u8; KEY_LEN]] {
        // SAFETY: as in `as_ref`, and `&mut self` makes this the only reference.
        unsafe { std::slice::from_raw_parts_mut(self.start.as_ptr(), MAX_KEY_TABLE_ENTRIES) }
    }
}

impl Drop for SessionKeys {
    /// Lends the keys back, for the connection slot's next session.
    fn drop(&mut self) {
        self.shared.taken.borrow_mut()[self.connection_slot] = false;
    }
}

#[cfg(test)]
mod tests;
