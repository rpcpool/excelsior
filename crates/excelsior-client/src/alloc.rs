//! The memory each received payload is read into: a [`PayloadAllocator`], chosen per
//! connection with [`Connection::join_with`](crate::Connection::join_with), and
//! [`HeapAllocator`] by default.
//!
//! Two are built in:
//!
//! - [`HeapAllocator`], the default: one zeroed box per payload.
//! - [`PoolAllocator`]: buffers allocated once, in size classes, shared by every
//!   connection given a clone of it, falling back to the heap when the classes are full.
//!   Its [`PoolBuf`]s can be split, so the views' `*_owned` getters work.
//!
//! An allocator has two halves:
//!
//! - **The runtime's:** [`PayloadAllocator::alloc`] hands out a [`BufPtr`], raw bytes the
//!   runtime fills with one payload. The runtime knows nothing else of the allocator.
//! - **The receiver's:** [`PayloadAllocator::into_buf`] turns a filled [`BufPtr`] into the
//!   allocator's own [`PayloadAllocator::Buf`], which the events read in place.
//!
//! Whichever of the two is dropped gives the bytes back: a [`BufPtr`] through the
//! release function it was built with, a `Buf` through its own `Drop`.
//!
//! A `Buf` that implements [`SharedBytes`] enables the views' `*_owned` getters, which
//! keep parts of an event after it is dropped; [`HeapAllocator`]'s [`BoxBuf`] doesn't.
//!
//! [`SharedBytes`]: protoview::SharedBytes

use std::{fmt, mem::ManuallyDrop, ops::Range, ptr::NonNull};

pub use bytesize::ByteSize;

pub use self::delta::DEFAULT_DELTA_POOL_SIZE;
pub use self::pool::{
    ClassStats, DEFAULT_POOL_NAME, PoolAllocator, PoolBuf, PoolConfig, PoolError, PoolStats,
    SizeClass,
};
pub use crate::error::AllocError;

pub(crate) mod delta;
pub(crate) mod key_tables;
mod pool;

/// The attribute naming the allocator an instrument is about: its
/// [`PayloadAllocator::name`].
pub const ALLOCATOR_NAME: &str = "exc1.client.allocator.name";

/// How a [`BufPtr`] gives its bytes back: the allocator's own function, in a `static` so
/// its address names the allocator.
///
/// # Examples
///
/// ```ignore
/// static SLOTS: BufVTable = BufVTable {
///     release: |_ptr, _len, id| {
///         // SAFETY: `id` is a slot this pool handed out, given back once.
///         unsafe { POOL.free(id) }
///     },
/// };
/// ```
#[derive(Debug)]
pub struct BufVTable {
    /// Gives back the bytes `ptr..ptr + len` the allocator handed out as `id`.
    ///
    /// Called at most once per buffer, from any thread.
    pub release: unsafe fn(ptr: NonNull<u8>, len: usize, id: usize),
}

/// The runtime's half of a payload's buffer: raw bytes an allocator handed out, which the
/// runtime fills with one payload.
///
/// It owns the bytes: dropped, it gives them back through its [`BufVTable`]. A receiver
/// turns it into the allocator's own buffer with [`PayloadAllocator::into_buf`], which
/// takes its parts back first with [`BufPtr::into_raw_parts`].
///
/// # Examples
///
/// ```ignore
/// // On the heap, safely:
/// let ptr = BufPtr::from_box(vec![0; len].into_boxed_slice());
///
/// // In a pool's slot:
/// // SAFETY: the slot is `len` bytes, this pool's alone until `SLOTS.release` gives it back.
/// let ptr = unsafe { BufPtr::from_raw_parts(slot.bytes(), len, slot.id(), &SLOTS) };
/// ```
pub struct BufPtr {
    /// The bytes' first.
    ptr: NonNull<u8>,
    /// How many.
    len: usize,
    /// The allocator's handle on them: a slot index, a pointer, what it likes.
    id: usize,
    /// How to give them back.
    vtable: &'static BufVTable,
}

// SAFETY: `from_raw_parts`'s contract makes the bytes this value's alone, and its
// release function callable from any thread.
unsafe impl Send for BufPtr {}

/// [`BufPtr::from_box`]'s release: frees the box.
static BOX: BufVTable = BufVTable {
    release: release_box,
};

/// Frees a box [`BufPtr::from_box`] gave up.
///
/// # Arguments
///
/// * `ptr` - The box's bytes.
/// * `len` - Its length.
/// * `_id` - Unused.
///
/// # Safety
///
/// `ptr` and `len` are a box's, given up by [`BufPtr::from_box`], freed once.
unsafe fn release_box(ptr: NonNull<u8>, len: usize, _id: usize) {
    // SAFETY: the caller's contract: this is the box `from_box` gave up.
    drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr.as_ptr(), len)) });
}

impl BufPtr {
    /// Wraps bytes an allocator manages itself, without allocating.
    ///
    /// # Arguments
    ///
    /// * `ptr` - The bytes' first.
    /// * `len` - How many.
    /// * `id` - The allocator's handle on them, handed back to `vtable.release` and by
    ///   [`BufPtr::into_raw_parts`].
    /// * `vtable` - How to give them back.
    ///
    /// # Returns
    ///
    /// The [`BufPtr`], owning the bytes.
    ///
    /// # Safety
    ///
    /// * `ptr` is valid for reads and writes of `len` bytes, and nothing else reads or
    ///   writes them until they are given back: by `vtable.release`, or by whoever took
    ///   them with [`BufPtr::into_raw_parts`].
    /// * `vtable.release` may be called once, from any thread, with `ptr`, `len` and `id`.
    pub unsafe fn from_raw_parts(
        ptr: NonNull<u8>,
        len: usize,
        id: usize,
        vtable: &'static BufVTable,
    ) -> Self {
        Self {
            ptr,
            len,
            id,
            vtable,
        }
    }

    /// Takes a box's bytes, to free them as a box: how [`HeapAllocator`] hands them out.
    ///
    /// # Arguments
    ///
    /// * `bytes` - The box.
    ///
    /// # Returns
    ///
    /// The [`BufPtr`] over all of it.
    pub fn from_box(bytes: Box<[u8]>) -> Self {
        let len = bytes.len();
        let ptr = NonNull::from(Box::leak(bytes)).cast::<u8>();
        // SAFETY: the box is given up, its bytes this value's alone, and `release_box`
        // frees exactly it, from any thread.
        unsafe { Self::from_raw_parts(ptr, len, 0, &BOX) }
    }

    /// Gives back the box [`BufPtr::from_box`] took.
    ///
    /// # Returns
    ///
    /// The box.
    ///
    /// # Errors
    ///
    /// Returns `self` unchanged if it wasn't made by [`BufPtr::from_box`].
    pub fn into_box(self) -> Result<Box<[u8]>, Self> {
        if !std::ptr::eq(self.vtable, &BOX) {
            return Err(self);
        }
        let (ptr, len, _) = self.into_raw_parts();
        // SAFETY: made by `from_box`: these are a box's bytes, given up and not freed,
        // since `into_raw_parts` skipped the release.
        Ok(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr.as_ptr(), len)) })
    }

    /// Takes the parts back without giving the bytes back: whoever takes them owns the
    /// bytes from here on.
    ///
    /// # Returns
    ///
    /// The bytes' first, their length, and the allocator's handle on them.
    pub fn into_raw_parts(self) -> (NonNull<u8>, usize, usize) {
        let this = ManuallyDrop::new(self);
        (this.ptr, this.len, this.id)
    }

    /// Returns the bytes' length.
    ///
    /// # Returns
    ///
    /// The length.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns whether there's no byte.
    ///
    /// # Returns
    ///
    /// `true` for an empty buffer.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl AsRef<[u8]> for BufPtr {
    /// Borrows the bytes.
    ///
    /// # Returns
    ///
    /// The bytes.
    fn as_ref(&self) -> &[u8] {
        // SAFETY: `from_raw_parts`'s contract: `len` valid bytes, this value's alone.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl AsMut<[u8]> for BufPtr {
    /// Borrows the bytes, to fill them.
    ///
    /// # Returns
    ///
    /// The bytes, writable.
    fn as_mut(&mut self) -> &mut [u8] {
        // SAFETY: as for `as_ref`, and `&mut self` makes this borrow the only one.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for BufPtr {
    /// Gives the bytes back.
    fn drop(&mut self) {
        // SAFETY: `from_raw_parts`'s contract; this is the one release, since
        // `into_raw_parts` skips the drop.
        unsafe { (self.vtable.release)(self.ptr, self.len, self.id) }
    }
}

impl fmt::Debug for BufPtr {
    /// Prints the length and the handle, not the bytes.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BufPtr")
            .field("len", &self.len)
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Hands out the buffer each received data frame's payload is read into: the runtime
/// calls [`alloc`](PayloadAllocator::alloc), the receiver
/// [`into_buf`](PayloadAllocator::into_buf).
///
/// The allocator lives with the runtime, which reads the connection, and its buffers
/// reach the receiver, which may be on another thread: both are [`Send`].
///
/// ```compile_fail,E0277
/// use std::{ops::Range, rc::Rc};
/// use excelsior_client::alloc::{AllocError, BufPtr, PayloadAllocator};
///
/// struct RcAllocator;
///
/// impl PayloadAllocator for RcAllocator {
///     type Buf = Rc<[u8]>; // not `Send`: refused
///     fn name(&self) -> String {
///         "rc".to_owned()
///     }
///     fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError> {
///         Ok(BufPtr::from_box(vec![0; len].into_boxed_slice()))
///     }
///     fn into_buf(ptr: BufPtr, range: Range<usize>) -> Rc<[u8]> {
///         Rc::from(&ptr.as_ref()[range])
///     }
/// }
/// ```
///
/// # Examples
///
/// ```ignore
/// /// Hands out slots of a pool allocated up front.
/// struct MyPool { /* the slots, and which are free */ }
///
/// impl PayloadAllocator for MyPool {
///     type Buf = Slot; // gives its slot back in `Drop`; `SharedBytes` for `*_owned`
///
///     fn name(&self) -> String {
///         "my_pool".to_owned()
///     }
///
///     fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError> {
///         let slot = self.claim(len).ok_or(AllocError::new(len))?;
///         // SAFETY: the slot is `len` bytes, the pool's alone until released.
///         Ok(unsafe { BufPtr::from_raw_parts(slot.bytes(), len, slot.id(), &SLOTS) })
///     }
///
///     fn into_buf(ptr: BufPtr, range: Range<usize>) -> Slot {
///         let (_, _, id) = ptr.into_raw_parts();
///         Slot::new(id, range)
///     }
/// }
///
/// let (sender, receiver) = connection.join_with(MyPool::new(), kinds, filter).await?;
/// ```
pub trait PayloadAllocator: Send + 'static {
    /// The receiver's half: a filled buffer, read-only, which the events read in place.
    /// Dropped, it gives the bytes back.
    type Buf: AsRef<[u8]> + Send + 'static;

    /// Returns the allocator's name: the [`ALLOCATOR_NAME`] attribute of the metrics
    /// about it, such as [`PoolAllocator::register_metrics`]'s.
    ///
    /// Two allocators whose metrics go to one meter need names of their own: with the
    /// same name, their values report as one series.
    ///
    /// # Returns
    ///
    /// The name.
    fn name(&self) -> String;

    /// Returns a buffer for a payload of `len` bytes: the runtime's half.
    ///
    /// # Arguments
    ///
    /// * `len` - The payload's length, already checked against the frame limit.
    ///
    /// # Returns
    ///
    /// A [`BufPtr`] of exactly `len` bytes.
    ///
    /// # Errors
    ///
    /// [`AllocError`] if there isn't room for `len` bytes. The session that needed the
    /// buffer ends with it, since a message can't be skipped.
    fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError>;

    /// Turns a filled buffer this allocator handed out into its own, keeping only `range`
    /// of it: the message's bytes, without the envelope around them. The receiver's half.
    ///
    /// # Arguments
    ///
    /// * `ptr` - A buffer [`PayloadAllocator::alloc`] returned, filled.
    /// * `range` - The bytes to keep, within it.
    ///
    /// # Returns
    ///
    /// The allocator's buffer over `range`.
    ///
    /// # Panics
    ///
    /// May panic if `range` is past the buffer's end; the client never passes one.
    fn into_buf(ptr: BufPtr, range: Range<usize>) -> Self::Buf;
}

/// The default [`PayloadAllocator`]: one `Box<[u8]>` per payload.
///
/// Its events cross threads, but can't be split: the views' `*_owned` getters need a
/// buffer that shares, and a box doesn't. Their borrowing getters all work.
///
/// ```compile_fail,E0599
/// fn owned(event: &excelsior_client::Event<excelsior_client::alloc::BoxBuf>) {
///     let _ = event.payload_owned();
/// }
/// ```
///
/// # Examples
///
/// ```ignore
/// // The default: `join` uses it.
/// let (sender, mut receiver) = connection.join(kinds, filter).await?;
/// let mut messages = Vec::with_capacity(64);
/// receiver.recv_into_extend(&mut messages, 64).await?;
/// for message in messages.drain(..) {
///     if let Message::Event(event) = message
///         && let Some(Payload::Account(account)) = event.payload()
///     {
///         index(account.pubkey(), account.data());
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct HeapAllocator;

/// A [`HeapAllocator`] buffer, filled: one box, of which it shows a part. Dropped, it
/// frees the box.
///
/// # Examples
///
/// ```ignore
/// let mut ptr = HeapAllocator.alloc(4)?;
/// ptr.as_mut().copy_from_slice(b"data");
/// let buf = HeapAllocator::into_buf(ptr, 1..3);
/// assert_eq!(buf.as_ref(), b"at");
/// ```
#[derive(Debug)]
pub struct BoxBuf {
    /// The whole allocation.
    bytes: Box<[u8]>,
    /// The part this buffer shows.
    range: Range<usize>,
}

impl PayloadAllocator for HeapAllocator {
    type Buf = BoxBuf;

    /// Returns `heap`.
    ///
    /// # Returns
    ///
    /// The name.
    fn name(&self) -> String {
        "heap".to_owned()
    }

    /// Allocates `len` zeroed bytes in one box.
    ///
    /// # Arguments
    ///
    /// * `len` - The payload's length.
    ///
    /// # Returns
    ///
    /// A buffer of exactly `len` bytes.
    ///
    /// # Errors
    ///
    /// [`AllocError`] if the heap can't reserve `len` bytes.
    fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError> {
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len)
            .map_err(|_| AllocError::new(len))?;
        bytes.resize(len, 0);
        Ok(BufPtr::from_box(bytes.into_boxed_slice()))
    }

    /// Keeps the box, showing `range` of it.
    ///
    /// # Arguments
    ///
    /// * `ptr` - A buffer this allocator handed out, filled.
    /// * `range` - The bytes to keep.
    ///
    /// # Returns
    ///
    /// The [`BoxBuf`] over `range`.
    ///
    /// # Panics
    ///
    /// Panics if `range` is past the buffer's end, or `ptr` isn't one of this allocator's.
    fn into_buf(ptr: BufPtr, range: Range<usize>) -> BoxBuf {
        let bytes = ptr
            .into_box()
            .unwrap_or_else(|_| panic!("a HeapAllocator buffer is a box"));
        // Checked once here, so `as_ref` can't panic.
        let _ = &bytes[range.clone()];
        BoxBuf { bytes, range }
    }
}

impl AsRef<[u8]> for BoxBuf {
    /// Borrows the bytes.
    ///
    /// # Returns
    ///
    /// The part of the box this buffer shows.
    fn as_ref(&self) -> &[u8] {
        &self.bytes[self.range.clone()]
    }
}

#[cfg(test)]
mod tests;
