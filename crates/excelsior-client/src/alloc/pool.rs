//! [`PoolAllocator`]: a [`PayloadAllocator`] whose buffers are allocated once, up front,
//! in size classes, and handed out again and again without touching the heap.
//!
//! - **Size classes.** Each class is one memory mapping of `buffer_count` buffers of
//!   `buffer_size` bytes, made when the pool is created and never zeroed again. Unless
//!   its [`PoolConfig::touch`] is off, every page is touched then too, so no receive
//!   waits on a page's first fault. A payload
//!   takes a buffer of the smallest class it fits; if that class has none free, the next
//!   larger class's; if none has one, a buffer on the heap, counted
//!   ([`PoolAllocator::heap_fallbacks`]).
//! - **Claiming,** on the IO thread: one `fetch_or` on a clear bit of the class's bitmap.
//! - **Freeing,** from any thread: the buffer's last reference clears its bit.
//! - **Sharing.** A [`PoolBuf`] is reference counted, one count per buffer beside the
//!   bitmap, so it implements [`SharedBytes`]: the views' `*_owned` getters keep parts of
//!   an event after the event is dropped, without copying.
//! - **One pool, many connections.** A [`PoolAllocator`] is a handle: each clone, given to
//!   one connection's [`join_with`](crate::Connection::join_with), takes buffers from the
//!   same classes. The memory is unmapped once the last handle and the last buffer are
//!   gone.
//!
//! This module shares no code with the rest of the crate but the allocator interface
//! ([`BufPtr`], [`BufVTable`], [`PayloadAllocator`]): its atomics, its padding and its
//! heap fallback are its own.

use std::{fmt, io, ops::Range, ptr, ptr::NonNull, sync::Arc};

#[cfg(client_loom)]
use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};
use protoview::SharedBytes;
#[cfg(not(client_loom))]
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};
use thiserror::Error;

use bytesize::ByteSize;
use opentelemetry::{KeyValue, metrics::Meter};

use super::{ALLOCATOR_NAME, AllocError, BufPtr, BufVTable, PayloadAllocator};

/// A pool's name unless its [`PoolConfig`] gives another: see
/// [`PoolConfig::with_name`].
pub const DEFAULT_POOL_NAME: &str = "undefined";

/// The attribute naming a size class, by its buffers' bytes.
const BUFFER_SIZE: &str = "exc1.client.pool.buffer.size";

/// [`PoolConfig::default`]'s classes: every power of two from 512 B to 16 MiB, the class
/// the largest frame a server sends (about 12 MiB) rounds up to; about 2.2 GiB, all of it
/// touched when the pool is created unless [`PoolConfig::touch`] is off.
///
/// The classes up to 32 KiB hold about 500,000 events of the mix a firehose server
/// measured (`exc1_match_event_size_bytes`, 2.6 million events), in proportion: 53% of
/// events up to 512 B, 7% to 1 KiB, 10% to 2 KiB, 21% to 4 KiB, 4% each to 8 and
/// 16 KiB, 0.3% to 32 KiB. Each class from 64 KiB up takes 100 MiB, or at least 10
/// buffers, but 2 MiB takes 200 MiB: 0.18% of events are 1 to 2 MiB, a cluster of large
/// accounts.
const DEFAULT_CLASSES: [SizeClass; 16] = [
    SizeClass::new(ByteSize::b(512), 266_240),
    SizeClass::new(ByteSize::kib(1), 33_792),
    SizeClass::new(ByteSize::kib(2), 51_200),
    SizeClass::new(ByteSize::kib(4), 105_472),
    SizeClass::new(ByteSize::kib(8), 18_432),
    SizeClass::new(ByteSize::kib(16), 20_480),
    SizeClass::new(ByteSize::kib(32), 1_600),
    SizeClass::new(ByteSize::kib(64), 1_600),
    SizeClass::new(ByteSize::kib(128), 800),
    SizeClass::new(ByteSize::kib(256), 400),
    SizeClass::new(ByteSize::kib(512), 200),
    SizeClass::new(ByteSize::mib(1), 100),
    SizeClass::new(ByteSize::mib(2), 100),
    SizeClass::new(ByteSize::mib(4), 25),
    SizeClass::new(ByteSize::mib(8), 12),
    SizeClass::new(ByteSize::mib(16), 10),
];

/// One size class of a pool: how large its buffers are, and how many it has.
///
/// # Examples
///
/// ```ignore
/// let config = PoolConfig::new([
///     SizeClass::new(ByteSize::kib(4), 4096),
///     SizeClass::new(ByteSize::mib(1), 16),
/// ]);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SizeClass {
    /// Each buffer's bytes: the largest payload it holds. [`PoolAllocator::new`] rounds it
    /// up to the next power of two.
    pub buffer_size: ByteSize,
    /// How many buffers the class has.
    pub buffer_count: usize,
}

impl SizeClass {
    /// Describes a class of `buffer_count` buffers of `buffer_size` bytes.
    ///
    /// # Arguments
    ///
    /// * `buffer_size` - Each buffer's bytes.
    /// * `buffer_count` - How many buffers.
    ///
    /// # Returns
    ///
    /// The [`SizeClass`].
    pub const fn new(buffer_size: ByteSize, buffer_count: usize) -> Self {
        Self {
            buffer_size,
            buffer_count,
        }
    }
}

/// A pool's size classes, smallest first, its name, and whether its memory is touched
/// up front.
///
/// # Examples
///
/// ```ignore
/// // The default classes, 512 B to 16 MiB, every page touched:
/// let pool = PoolAllocator::new(PoolConfig::default())?;
/// // Or classes of its own, a name for its metrics, and pages left until first used:
/// let pool = PoolAllocator::new(
///     PoolConfig::new([
///         SizeClass::new(ByteSize::kib(1), 8192),
///         SizeClass::new(ByteSize::kib(64), 256),
///     ])
///     .with_name("accounts")
///     .with_touch(false),
/// )?;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolConfig {
    /// The classes, each larger than the one before.
    pub classes: Vec<SizeClass>,
    /// The pool's [`PayloadAllocator::name`], [`DEFAULT_POOL_NAME`] unless given.
    pub name: String,
    /// Whether [`PoolAllocator::new`] touches every page of every class, so the system
    /// backs them with memory there and then, rather than on each page's first payload:
    /// `true` unless given. A touched pool takes all of its classes' bytes of memory
    /// from the start, about 2.2 GiB for [`PoolConfig::default`].
    /// [`PoolAllocator::lock`] then keeps those pages resident, which touching doesn't.
    pub touch: bool,
}

impl PoolConfig {
    /// Describes a pool of the given classes, named [`DEFAULT_POOL_NAME`].
    ///
    /// # Arguments
    ///
    /// * `classes` - The classes, smallest first; [`PoolAllocator::new`] checks them.
    ///
    /// # Returns
    ///
    /// The [`PoolConfig`].
    pub fn new(classes: impl IntoIterator<Item = SizeClass>) -> Self {
        Self {
            classes: classes.into_iter().collect(),
            name: DEFAULT_POOL_NAME.to_owned(),
            touch: true,
        }
    }

    /// Names the pool: the [`ALLOCATOR_NAME`](super::ALLOCATOR_NAME) of its metrics.
    ///
    /// # Arguments
    ///
    /// * `name` - The name; give each pool registered with one meter its own.
    ///
    /// # Returns
    ///
    /// The [`PoolConfig`], named.
    pub fn with_name(self, name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            ..self
        }
    }

    /// Sets whether [`PoolAllocator::new`] touches every page up front: see
    /// [`PoolConfig::touch`].
    ///
    /// # Arguments
    ///
    /// * `touch` - `false` to leave each page until its first payload.
    ///
    /// # Returns
    ///
    /// The [`PoolConfig`].
    pub fn with_touch(self, touch: bool) -> Self {
        Self { touch, ..self }
    }
}

impl Default for PoolConfig {
    /// The default classes: every power of two from 512 B to 16 MiB, about 2.2 GiB of
    /// address space, the small ones in proportion to a measured event mix, with at
    /// least 10 buffers in every class.
    ///
    /// # Returns
    ///
    /// The [`PoolConfig`].
    fn default() -> Self {
        Self::new(DEFAULT_CLASSES)
    }
}

/// Why [`PoolAllocator::new`] refused a [`PoolConfig`], or couldn't map its memory.
#[derive(Debug, Error)]
pub enum PoolError {
    /// The pool has no size class.
    #[error("a pool needs at least one size class")]
    NoClass,
    /// A class's buffers have no bytes.
    #[error("size class {class_index} has buffers of 0 bytes")]
    ZeroSize {
        /// The class's place in the configuration.
        class_index: usize,
    },
    /// A class has no buffer.
    #[error("size class {class_index} has no buffer")]
    ZeroCount {
        /// The class's place in the configuration.
        class_index: usize,
    },
    /// A class's buffers aren't larger than the class's before it.
    #[error(
        "size class {class_index}'s buffers ({buffer_size}, rounded up to a power of two) aren't larger than the class's before it"
    )]
    Unordered {
        /// The class's place in the configuration.
        class_index: usize,
        /// Its buffers' size, rounded up to a power of two.
        buffer_size: ByteSize,
    },
    /// A class's memory is past what can be addressed, or it has more than `u32::MAX`
    /// buffers.
    #[error("size class {class_index} is too large: {buffer_count} buffers of {buffer_size}")]
    TooLarge {
        /// The class's place in the configuration.
        class_index: usize,
        /// Its buffers' bytes.
        buffer_size: ByteSize,
        /// Its buffers.
        buffer_count: usize,
    },
    /// The system refused a class's memory.
    #[error("mapping size class {class_index}'s memory failed: {source}")]
    Map {
        /// The class's place in the configuration.
        class_index: usize,
        /// The error from `mmap(2)`.
        #[source]
        source: io::Error,
    },
    /// The system couldn't back a class's memory when it was touched: not enough memory.
    #[error("touching size class {class_index}'s memory failed: {source}")]
    Touch {
        /// The class's place in the configuration.
        class_index: usize,
        /// The error from `madvise(2)`.
        #[source]
        source: io::Error,
    },
}

/// A [`PayloadAllocator`] of buffers allocated up front, in size classes, falling back to
/// the heap when every class that fits is in use. Its buffers are [`PoolBuf`]s, which the
/// views' `*_owned` getters can split.
///
/// A handle: clones share the pool, so one pool serves many connections. Payloads are
/// claimed on the IO thread and freed from whichever thread drops their last reference;
/// neither takes a lock.
///
/// # Examples
///
/// ```ignore
/// let pool = PoolAllocator::new(PoolConfig::default())?;
/// pool.lock()?; // optional: keep every buffer resident too, never swapped out
/// let (_sender, mut receiver) = connection.join_with(pool.clone(), kinds, filter).await?;
/// let mut messages = Vec::with_capacity(64);
/// receiver.recv_into_extend(&mut messages, 64).await?;
/// for message in messages.drain(..) {
///     if let Message::Event(event) = message
///         && let Some(PayloadOwned::Account(account)) = event.payload_owned()
///     {
///         keep(account); // holds its buffer; the event can go
///     }
/// }
/// log::info!("{} payloads didn't fit the pool", pool.heap_fallbacks());
/// ```
pub struct PoolAllocator {
    /// The classes, shared with every handle and every buffer handed out.
    shared: Arc<PoolShared>,
    /// Per class, the bitmap word this handle claimed from last: the next claim starts
    /// there. The handle's own, so no claim writes a shared hint.
    claim_hints: Box<[usize]>,
}

/// What a pool's handles and its buffers share.
struct PoolShared {
    /// The classes, smallest first.
    classes: Box<[Class]>,
    /// Payloads that took a heap buffer because no class had one.
    heap_fallbacks: AtomicU64,
    /// The pool's name, for its metrics.
    name: String,
}

/// One size class: its memory, which buffers are claimed, and how many references each
/// has.
struct Class {
    /// Each buffer's bytes.
    buffer_size: usize,
    /// The buffers, one after the other.
    memory: Mapping,
    /// One bit per buffer, set while it's claimed: buffer `w * 64 + b` is word `w`'s bit
    /// `b`. Bits past the last buffer are set for good.
    claimed: Box<[Padded<AtomicU64>]>,
    /// Each buffer's references while it's claimed: the [`BufPtr`] or its [`PoolBuf`]s.
    references: Box<[AtomicU32]>,
}

/// A value on a cache-line pair of its own, so a word the IO thread claims from and a
/// word a receiver frees into don't share a line with their neighbors.
#[repr(align(128))]
struct Padded<T>(T);

/// One anonymous memory mapping, unmapped when dropped.
pub(crate) struct Mapping {
    /// Its first byte.
    start: NonNull<u8>,
    /// Its bytes.
    len: usize,
}

// SAFETY: the mapping is plain memory; who reads or writes which bytes is decided by the
// bitmaps and the buffers, which are `Send` and `Sync` on their own terms.
unsafe impl Send for Mapping {}
// SAFETY: as above.
unsafe impl Sync for Mapping {}

impl Mapping {
    /// Maps `len` bytes, readable and writable, zeroed by the system when first touched.
    ///
    /// # Arguments
    ///
    /// * `len` - The bytes; more than zero.
    ///
    /// # Returns
    ///
    /// The [`Mapping`].
    ///
    /// # Errors
    ///
    /// The error from `mmap(2)`.
    pub(crate) fn new(len: usize) -> io::Result<Self> {
        // SAFETY: an anonymous private mapping at an address of the system's choosing
        // touches no existing memory.
        let start = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
                -1,
                0,
            )
        };
        if start == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            // `mmap` never returns null for a mapping at an address it chose.
            start: NonNull::new(start.cast())
                .ok_or_else(|| io::Error::other("mmap returned a null mapping"))?,
            len,
        })
    }

    /// Returns the mapping's first byte.
    ///
    /// # Returns
    ///
    /// Its address, valid for its length while the mapping lives.
    pub(crate) fn start(&self) -> NonNull<u8> {
        self.start
    }

    /// Faults every page in, writable, so the system backs it with memory now rather than
    /// on its first write.
    ///
    /// # Returns
    ///
    /// `Ok(())` once every page is backed.
    ///
    /// # Errors
    ///
    /// The error from `madvise(2)`: `ENOMEM` when the system can't back them all.
    #[cfg(target_os = "linux")]
    pub(crate) fn touch(&self) -> io::Result<()> {
        // SAFETY: the range is this mapping's, alive while `self` is; populating changes
        // no byte.
        let ret = unsafe {
            libc::madvise(
                self.start.as_ptr().cast(),
                self.len,
                libc::MADV_POPULATE_WRITE,
            )
        };
        if ret == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        // `MADV_POPULATE_WRITE` is Linux 5.14's; an older kernel refuses it as EINVAL
        // (the range itself, a whole mapping, is valid): write to each page instead.
        if error.raw_os_error() != Some(libc::EINVAL) {
            return Err(error);
        }
        self.touch_page_by_page()
    }

    /// Faults every page in, writable, so the system backs it with memory now rather than
    /// on its first write: by writing to each page, since `MADV_POPULATE_WRITE` is
    /// Linux's only.
    ///
    /// # Returns
    ///
    /// `Ok(())` once every page is backed.
    ///
    /// # Errors
    ///
    /// The error from `sysconf(3)` reading the page size.
    #[cfg(not(target_os = "linux"))]
    pub(crate) fn touch(&self) -> io::Result<()> {
        self.touch_page_by_page()
    }

    /// Faults every page in by writing a zero to it: [`Mapping::touch`] on a kernel
    /// without `MADV_POPULATE_WRITE`.
    ///
    /// Only for a mapping nothing reads or writes yet: a pool's, before it is handed out.
    ///
    /// # Returns
    ///
    /// `Ok(())` once every page was written.
    ///
    /// # Errors
    ///
    /// The error from `sysconf(3)` reading the page size.
    fn touch_page_by_page(&self) -> io::Result<()> {
        // SAFETY: `sysconf` reads a constant of the system.
        let page_size = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) })
            .ok()
            .filter(|&page_size| page_size > 0)
            .ok_or_else(io::Error::last_os_error)?;
        for offset in (0..self.len).step_by(page_size) {
            // SAFETY: `offset` is within the mapping, readable and writable; the pool
            // isn't handed out yet, so nothing else reads it, and a page is still all
            // zeros, so writing a zero changes nothing.
            unsafe { self.start.as_ptr().add(offset).write_volatile(0) };
        }
        Ok(())
    }

    /// Faults every page in and keeps it resident.
    ///
    /// # Returns
    ///
    /// `Ok(())` once locked.
    ///
    /// # Errors
    ///
    /// The error from `mlock(2)`: past `RLIMIT_MEMLOCK`, for one.
    fn lock(&self) -> io::Result<()> {
        // SAFETY: the range is this mapping's, alive while `self` is.
        if unsafe { libc::mlock(self.start.as_ptr().cast(), self.len) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

impl Drop for Mapping {
    /// Unmaps the memory.
    fn drop(&mut self) {
        // SAFETY: the range is this mapping's, and nothing uses it any more: every buffer
        // holds the pool alive, and the pool is being dropped.
        unsafe { libc::munmap(self.start.as_ptr().cast(), self.len) };
    }
}

impl Class {
    /// Returns how many of the class's buffers are claimed.
    ///
    /// # Returns
    ///
    /// The count, as recent as each word's load.
    fn in_use(&self) -> usize {
        let claimed_bits: usize = self
            .claimed
            .iter()
            // Relaxed: a level for metrics, ordered with nothing else.
            .map(|word| word.0.load(Ordering::Relaxed).count_ones() as usize)
            .sum();
        // The last word's bits past the last buffer are set for good (see `new`).
        claimed_bits - (self.claimed.len() * 64 - self.references.len())
    }

    /// Maps a class's memory, every buffer free, and touches it if asked.
    ///
    /// # Arguments
    ///
    /// * `buffer_size` - Each buffer's bytes, a power of two.
    /// * `buffer_count` - How many buffers.
    /// * `class_index` - Its place in the configuration, for errors.
    /// * `touch` - Whether to fault every page in now.
    ///
    /// # Returns
    ///
    /// The [`Class`].
    ///
    /// # Errors
    ///
    /// [`PoolError::TooLarge`] past what can be addressed, [`PoolError::Map`], or
    /// [`PoolError::Touch`].
    fn new(
        buffer_size: usize,
        buffer_count: usize,
        class_index: usize,
        touch: bool,
    ) -> Result<Self, PoolError> {
        let too_large = PoolError::TooLarge {
            class_index,
            buffer_size: ByteSize::b(buffer_size as u64),
            buffer_count,
        };
        // Buffer indexes are `u32`s in a `PoolBuf`; a mapping past `isize::MAX` bytes
        // can't be offset into.
        if u32::try_from(buffer_count).is_err() {
            return Err(too_large);
        }
        let Some(len) = buffer_size
            .checked_mul(buffer_count)
            .filter(|&len| isize::try_from(len).is_ok())
        else {
            return Err(too_large);
        };
        let memory = Mapping::new(len).map_err(|source| PoolError::Map {
            class_index,
            source,
        })?;
        if touch {
            memory.touch().map_err(|source| PoolError::Touch {
                class_index,
                source,
            })?;
        }
        let word_count = buffer_count.div_ceil(64);
        let claimed = (0..word_count)
            .map(|word_index| {
                // The last word's bits past the last buffer are set, so never claimed.
                let buffers_in_word = (buffer_count - word_index * 64).min(64);
                let past_the_end = if buffers_in_word == 64 {
                    0
                } else {
                    u64::MAX << buffers_in_word
                };
                Padded(AtomicU64::new(past_the_end))
            })
            .collect();
        let references = (0..buffer_count).map(|_| AtomicU32::new(0)).collect();
        Ok(Self {
            buffer_size,
            memory,
            claimed,
            references,
        })
    }

    /// Claims a free buffer, starting at the word `claim_hint` names.
    ///
    /// # Arguments
    ///
    /// * `claim_hint` - The word to start at; set to the word the buffer came from.
    ///
    /// # Returns
    ///
    /// The buffer's index in the class, or `None` if every buffer is claimed.
    fn claim(&self, claim_hint: &mut usize) -> Option<usize> {
        let word_count = self.claimed.len();
        for step in 0..word_count {
            // From the hint to the end, then from the start: every word once.
            let word_index = (*claim_hint + step) % word_count;
            let word = &self.claimed[word_index].0;
            // Relaxed: only picks a bit to try; the `fetch_or` below decides.
            let mut claimed_bits = word.load(Ordering::Relaxed);
            // All 64 set: every buffer of this word is claimed, try the next.
            while claimed_bits != u64::MAX {
                // The lowest clear bit: the word's first free buffer.
                let bit = (!claimed_bits).trailing_zeros();
                // Acquire: pairs with the `Release` of the free that cleared the bit, so
                // the last holder's reads of the buffer are over before it's written again.
                let previous = word.fetch_or(1 << bit, Ordering::Acquire);
                if previous & 1 << bit == 0 {
                    *claim_hint = word_index;
                    return Some(word_index * 64 + bit as usize);
                }
                // Another handle, on another IO thread, took it first: try the word's next.
                claimed_bits = previous | 1 << bit;
            }
        }
        None
    }

    /// Returns a buffer's first byte.
    ///
    /// # Arguments
    ///
    /// * `buffer_index` - The buffer's index in the class.
    ///
    /// # Returns
    ///
    /// Its first byte.
    fn buffer_start(&self, buffer_index: usize) -> NonNull<u8> {
        // SAFETY: `buffer_index` is below the class's count, so the offset is within the
        // mapping, whose length fits an `isize` (checked in `new`).
        unsafe { self.memory.start.add(buffer_index * self.buffer_size) }
    }
}

impl PoolShared {
    /// Finds the class and the buffer a pointer into the pool belongs to.
    ///
    /// # Arguments
    ///
    /// * `start` - A buffer's first byte.
    ///
    /// # Returns
    ///
    /// The class's index and the buffer's index in it, or `None` if `start` isn't in
    /// the pool.
    fn locate(&self, start: NonNull<u8>) -> Option<(usize, usize)> {
        self.classes
            .iter()
            .enumerate()
            .find_map(|(class_index, class)| {
                let offset =
                    (start.as_ptr() as usize).checked_sub(class.memory.start.as_ptr() as usize)?;
                (offset < class.memory.len).then(|| (class_index, offset / class.buffer_size))
            })
    }
}

/// Drops one reference to a pool buffer; the last one frees the buffer and gives back the
/// buffer's share of the pool.
///
/// # Arguments
///
/// * `shared` - The pool, from the share the buffer took when it was handed out.
/// * `class_index` - The buffer's class.
/// * `buffer_index` - The buffer's index in it.
///
/// # Safety
///
/// The caller holds one reference to the buffer, given up here, and the buffer holds one
/// share of `shared`, taken with [`Arc::into_raw`].
unsafe fn release(shared: *const PoolShared, class_index: usize, buffer_index: usize) {
    // SAFETY: the caller's share keeps the pool alive until it's given back below.
    let pool = unsafe { &*shared };
    let class = &pool.classes[class_index];
    // Release: this holder's reads of the buffer happen before the free.
    if class.references[buffer_index].fetch_sub(1, Ordering::Release) != 1 {
        return;
    }
    // Acquire: pairs with the other holders' `Release` decrements, so every read of the
    // buffer is over before its bit is cleared.
    fence(Ordering::Acquire);
    // Release: pairs with the next claim's `Acquire`.
    class.claimed[buffer_index / 64]
        .0
        .fetch_and(!(1 << (buffer_index % 64)), Ordering::Release);
    // SAFETY: the share the buffer took when it was handed out, given back once: this was
    // its last reference. It goes after the bit, which is in the pool's memory.
    drop(unsafe { Arc::from_raw(shared) });
}

/// Releases a pool buffer handed out as a [`BufPtr`] and dropped before
/// [`PayloadAllocator::into_buf`] took it.
static POOL: BufVTable = BufVTable {
    release: release_pool_buffer,
};

/// [`POOL`]'s release.
///
/// # Arguments
///
/// * `start` - The buffer's first byte.
/// * `_len` - The payload's length; the class knows its buffer's.
/// * `id` - The buffer's share of the pool, from [`Arc::into_raw`].
///
/// # Safety
///
/// `start` and `id` are a [`BufPtr`]'s that [`PoolAllocator::alloc`] built, released once.
unsafe fn release_pool_buffer(start: NonNull<u8>, _len: usize, id: usize) {
    let shared = id as *const PoolShared;
    // SAFETY: the caller's contract: `id` is the buffer's share of the pool, alive.
    let Some((class_index, buffer_index)) = unsafe { &*shared }.locate(start) else {
        unreachable!("a pool's buffer lies in its pool");
    };
    // SAFETY: the `BufPtr` holds the buffer's one reference, and its share of the pool.
    unsafe { release(shared, class_index, buffer_index) };
}

/// Releases a heap buffer [`PoolAllocator::alloc`] fell back to, dropped before
/// [`PayloadAllocator::into_buf`] took it.
static HEAP: BufVTable = BufVTable {
    release: release_heap_buffer,
};

/// [`HEAP`]'s release: frees the box.
///
/// # Arguments
///
/// * `start` - The box's first byte.
/// * `len` - Its length.
/// * `_id` - Unused.
///
/// # Safety
///
/// `start` and `len` are a box's, leaked by [`heap_buffer`], freed once.
unsafe fn release_heap_buffer(start: NonNull<u8>, len: usize, _id: usize) {
    // SAFETY: the caller's contract.
    drop(unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(start.as_ptr(), len)) });
}

/// Allocates a heap buffer for a payload no class had room for.
///
/// # Arguments
///
/// * `len` - The payload's length.
///
/// # Returns
///
/// A [`BufPtr`] of `len` zeroed bytes, released through [`HEAP`].
///
/// # Errors
///
/// [`AllocError`] if the heap can't reserve `len` bytes.
fn heap_buffer(len: usize) -> Result<BufPtr, AllocError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| AllocError::new(len))?;
    bytes.resize(len, 0);
    let bytes = Box::leak(bytes.into_boxed_slice());
    // SAFETY: the box is leaked, this buffer's alone; `HEAP` frees it once, from any
    // thread.
    Ok(unsafe { BufPtr::from_raw_parts(NonNull::from(bytes).cast(), len, 0, &HEAP) })
}

impl PoolAllocator {
    /// Maps every class's memory, and touches every page of it unless the configuration
    /// says not to ([`PoolConfig::touch`]).
    ///
    /// # Arguments
    ///
    /// * `config` - The classes, and whether to touch them.
    ///
    /// # Returns
    ///
    /// The pool's first handle.
    ///
    /// # Errors
    ///
    /// The [`PoolError`] of the first class that is invalid, or that the system can't
    /// map or back with memory.
    pub fn new(config: PoolConfig) -> Result<Self, PoolError> {
        if config.classes.is_empty() {
            return Err(PoolError::NoClass);
        }
        let mut classes: Vec<Class> = Vec::with_capacity(config.classes.len());
        for (class_index, &size_class) in config.classes.iter().enumerate() {
            // Checked before rounding: zero would round up to one.
            if size_class.buffer_size.as_u64() == 0 {
                return Err(PoolError::ZeroSize { class_index });
            }
            if size_class.buffer_count == 0 {
                return Err(PoolError::ZeroCount { class_index });
            }
            // Rounded up, and in this platform's `usize`: offsets into a class are `usize`s.
            let Some(buffer_size) = size_class
                .buffer_size
                .as_u64()
                .checked_next_power_of_two()
                .and_then(|rounded| usize::try_from(rounded).ok())
            else {
                return Err(PoolError::TooLarge {
                    class_index,
                    buffer_size: size_class.buffer_size,
                    buffer_count: size_class.buffer_count,
                });
            };
            // Compared once rounded: 3,000 and 4,000 bytes are both 4 KiB classes.
            if classes
                .last()
                .is_some_and(|previous| buffer_size <= previous.buffer_size)
            {
                return Err(PoolError::Unordered {
                    class_index,
                    buffer_size: ByteSize::b(buffer_size as u64),
                });
            }
            classes.push(Class::new(
                buffer_size,
                size_class.buffer_count,
                class_index,
                config.touch,
            )?);
        }
        let claim_hints = vec![0; classes.len()].into_boxed_slice();
        Ok(Self {
            shared: Arc::new(PoolShared {
                classes: classes.into_boxed_slice(),
                heap_fallbacks: AtomicU64::new(0),
                name: config.name,
            }),
            claim_hints,
        })
    }

    /// Faults every buffer of the pool in and keeps it resident, so no receive ever
    /// waits on a page fault or a page swapped out.
    ///
    /// Locked memory counts against `RLIMIT_MEMLOCK` (`ulimit -l`). Locked, a pool takes
    /// all of its classes' bytes of RAM: about 2.2 GiB for [`PoolConfig::default`].
    ///
    /// # Returns
    ///
    /// `Ok(())` once every class is locked.
    ///
    /// # Errors
    ///
    /// The error from `mlock(2)`, as for a pool past `RLIMIT_MEMLOCK`. The classes locked
    /// before it stay locked.
    pub fn lock(&self) -> io::Result<()> {
        self.shared
            .classes
            .iter()
            .try_for_each(|class| class.memory.lock())
    }

    /// Returns how many payloads took a heap buffer because no class they fit had one
    /// free: a pool too small for the traffic.
    ///
    /// # Returns
    ///
    /// The count, since the pool was created, for every handle.
    pub fn heap_fallbacks(&self) -> u64 {
        self.shared.heap_fallbacks.load(Ordering::Relaxed)
    }

    /// Reads the pool's counts at once, without OpenTelemetry.
    ///
    /// # Returns
    ///
    /// The [`PoolStats`]: each value recent, not all from one instant.
    pub fn stats(&self) -> PoolStats {
        PoolStats {
            name: self.shared.name.clone(),
            heap_fallbacks: self.heap_fallbacks(),
            classes: self
                .shared
                .classes
                .iter()
                .map(|class| ClassStats {
                    buffer_size: ByteSize::b(class.buffer_size as u64),
                    buffers_in_use: class.in_use(),
                    buffer_count: class.references.len(),
                })
                .collect(),
        }
    }

    /// Registers the pool's instruments with `meter`: each observes the pool whenever
    /// the meter's SDK collects, from its bitmaps and counts, so the pool's buffers cost
    /// nothing more to claim or free.
    ///
    /// | Instrument | Kind, unit | Attributes | What |
    /// |---|---|---|---|
    /// | `exc1.client.pool.heap_fallbacks` | counter, `{payload}` | | payloads no class had a buffer for |
    /// | `exc1.client.pool.buffer.usage` | gauge, `{buffer}` | `exc1.client.pool.buffer.size` | buffers in use, per class |
    /// | `exc1.client.pool.buffer.limit` | gauge, `{buffer}` | `exc1.client.pool.buffer.size` | buffers, per class |
    ///
    /// Every instrument also carries [`ALLOCATOR_NAME`](super::ALLOCATOR_NAME), the
    /// pool's name: two pools registered with one meter need names of their own
    /// ([`PoolConfig::with_name`]). Register once per meter: registering twice reports
    /// every value twice.
    ///
    /// # Arguments
    ///
    /// * `meter` - The application's meter.
    pub fn register_metrics(&self, meter: &Meter) {
        let pool = KeyValue::new(ALLOCATOR_NAME, self.shared.name.clone());
        let per_class: Vec<[KeyValue; 2]> = self
            .shared
            .classes
            .iter()
            .map(|class| {
                [
                    pool.clone(),
                    KeyValue::new(BUFFER_SIZE, class.buffer_size as i64),
                ]
            })
            .collect();

        let (shared, labels) = (Arc::clone(&self.shared), [pool]);
        meter
            .u64_observable_counter("exc1.client.pool.heap_fallbacks")
            .with_unit("{payload}")
            .with_description("Payloads no class of the pool had a buffer for")
            .with_callback(move |observer| {
                observer.observe(shared.heap_fallbacks.load(Ordering::Relaxed), &labels);
            })
            .build();

        let (shared, class_labels) = (Arc::clone(&self.shared), per_class.clone());
        meter
            .u64_observable_gauge("exc1.client.pool.buffer.usage")
            .with_unit("{buffer}")
            .with_description("Buffers of the pool in use, per class")
            .with_callback(move |observer| {
                for (class, labels) in shared.classes.iter().zip(&class_labels) {
                    observer.observe(class.in_use() as u64, labels);
                }
            })
            .build();

        let (shared, class_labels) = (Arc::clone(&self.shared), per_class);
        meter
            .u64_observable_gauge("exc1.client.pool.buffer.limit")
            .with_unit("{buffer}")
            .with_description("Buffers of the pool, per class")
            .with_callback(move |observer| {
                for (class, labels) in shared.classes.iter().zip(&class_labels) {
                    observer.observe(class.references.len() as u64, labels);
                }
            })
            .build();
    }
}

/// What a pool has counted, read at once: [`PoolAllocator::stats`].
///
/// # Examples
///
/// ```ignore
/// let stats = pool.stats();
/// for class in &stats.classes {
///     println!("{}: {}/{} in use", class.buffer_size, class.buffers_in_use, class.buffer_count);
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolStats {
    /// The pool's name, as its metrics report it.
    pub name: String,
    /// Payloads no class had a buffer for.
    pub heap_fallbacks: u64,
    /// Each class, smallest first.
    pub classes: Vec<ClassStats>,
}

/// One size class's buffers, read at once: in [`PoolStats::classes`].
///
/// # Examples
///
/// ```ignore
/// let full = pool.stats().classes.iter().any(|class| class.buffers_in_use == class.buffer_count);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClassStats {
    /// Each buffer's bytes.
    pub buffer_size: ByteSize,
    /// Buffers in use: handed out, and not yet freed.
    pub buffers_in_use: usize,
    /// The class's buffers.
    pub buffer_count: usize,
}

impl Clone for PoolAllocator {
    /// Takes another handle on the pool, for another connection.
    ///
    /// # Returns
    ///
    /// The handle, claiming from the same classes.
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
            claim_hints: vec![0; self.claim_hints.len()].into_boxed_slice(),
        }
    }
}

impl fmt::Debug for PoolAllocator {
    /// Prints the classes and the fallbacks.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let classes: Vec<SizeClass> = self
            .shared
            .classes
            .iter()
            .map(|class| {
                SizeClass::new(
                    ByteSize::b(class.buffer_size as u64),
                    class.references.len(),
                )
            })
            .collect();
        f.debug_struct("PoolAllocator")
            .field("name", &self.shared.name)
            .field("classes", &classes)
            .field("heap_fallbacks", &self.heap_fallbacks())
            .finish()
    }
}

impl PayloadAllocator for PoolAllocator {
    type Buf = PoolBuf;

    /// Returns the name its [`PoolConfig`] gave it.
    ///
    /// # Returns
    ///
    /// The name.
    fn name(&self) -> String {
        self.shared.name.clone()
    }

    /// Claims a buffer of the smallest class `len` fits that has one free, or falls back
    /// to the heap.
    ///
    /// # Arguments
    ///
    /// * `len` - The payload's length.
    ///
    /// # Returns
    ///
    /// A buffer of exactly `len` bytes. A pool buffer holds what its last payload left;
    /// the runtime writes every byte before anyone reads it.
    ///
    /// # Errors
    ///
    /// [`AllocError`] only if the pool had no buffer and the heap can't reserve `len`
    /// bytes.
    fn alloc(&mut self, len: usize) -> Result<BufPtr, AllocError> {
        let classes = &self.shared.classes;
        // The classes are sorted by size: the first that fits, then every larger one.
        let first_fitting = classes.partition_point(|class| class.buffer_size < len);
        for class_index in first_fitting..classes.len() {
            let class = &classes[class_index];
            let Some(buffer_index) = class.claim(&mut self.claim_hints[class_index]) else {
                continue;
            };
            // Relaxed: the claim's `Acquire` ordered this after the last free, and the
            // buffer reaches whoever counts next through the receiver's ring.
            class.references[buffer_index].store(1, Ordering::Relaxed);
            // The buffer's share of the pool, given back by its last reference.
            let id = Arc::into_raw(Arc::clone(&self.shared)) as usize;
            // SAFETY: the buffer is claimed, this `BufPtr`'s alone until `POOL` gives it
            // back, from any thread, once; `len` fits it, as its class was chosen by size.
            return Ok(unsafe {
                BufPtr::from_raw_parts(class.buffer_start(buffer_index), len, id, &POOL)
            });
        }
        self.shared.heap_fallbacks.fetch_add(1, Ordering::Relaxed);
        heap_buffer(len)
    }

    /// Keeps `range` of a filled buffer, as a [`PoolBuf`].
    ///
    /// # Arguments
    ///
    /// * `ptr` - A buffer a [`PoolAllocator`] handed out, filled.
    /// * `range` - The bytes to keep.
    ///
    /// # Returns
    ///
    /// The [`PoolBuf`] over `range`, holding the buffer's one reference.
    ///
    /// # Panics
    ///
    /// Panics if `range` is past the buffer's end, or `ptr` isn't a [`PoolAllocator`]'s.
    fn into_buf(ptr: BufPtr, range: Range<usize>) -> PoolBuf {
        assert!(
            range.start <= range.end && range.end <= ptr.len(),
            "range {range:?} is past a buffer of {} bytes",
            ptr.len()
        );
        let from_pool = ptr::eq(ptr.vtable, &POOL);
        assert!(
            from_pool || ptr::eq(ptr.vtable, &HEAP),
            "a PoolAllocator's into_buf takes only a PoolAllocator's buffers"
        );
        let (start, len, id) = ptr.into_raw_parts();
        // SAFETY: `range` is within the buffer's `len` bytes, checked above.
        let kept = unsafe { start.add(range.start) };
        let owner = if from_pool {
            let shared = id as *const PoolShared;
            // SAFETY: `id` is the buffer's share of the pool, alive: the reference moves to
            // the `PoolBuf`.
            let Some((class_index, buffer_index)) = unsafe { &*shared }.locate(start) else {
                unreachable!("a pool's buffer lies in its pool");
            };
            Owner::Pool {
                // `id` came from `Arc::into_raw`, never null.
                shared: NonNull::new(shared.cast_mut()).expect("a pool's share isn't null"),
                class_index: class_index as u32,
                buffer_index: buffer_index as u32,
            }
        } else {
            // SAFETY: a `HEAP` buffer is a box `heap_buffer` leaked, taken back once.
            let bytes =
                unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(start.as_ptr(), len)) };
            // Moving the box into the `Arc` moves its pointer, not its bytes: `kept`
            // still points into them.
            Owner::Heap(Arc::new(bytes))
        };
        PoolBuf {
            start: kept,
            len: range.len(),
            owner,
        }
    }
}

/// A [`PoolAllocator`] buffer, filled: a part of a pool buffer, or of a heap buffer the
/// pool fell back to, holding one reference to it. Dropped, the last reference frees the
/// buffer.
///
/// It implements [`SharedBytes`], so the views' `*_owned` getters can keep parts of an
/// event, each a [`PoolBuf`] of its own.
///
/// # Examples
///
/// ```ignore
/// let mut pool = PoolAllocator::new(PoolConfig::default())?;
/// let mut ptr = pool.alloc(4)?;
/// ptr.as_mut().copy_from_slice(b"data");
/// let buf = PoolAllocator::into_buf(ptr, 0..4);
/// let part = buf.subslice(1..3); // a second reference to the same buffer
/// drop(buf);
/// assert_eq!(part.as_ref(), b"at"); // the buffer is freed when `part` is dropped
/// ```
pub struct PoolBuf {
    /// The first byte shown.
    start: NonNull<u8>,
    /// The bytes shown.
    len: usize,
    /// What holds the bytes.
    owner: Owner,
}

/// What holds a [`PoolBuf`]'s bytes.
enum Owner {
    /// A pool buffer: one of its references, counted in its class.
    Pool {
        /// The pool, kept alive by the buffer's share until its last reference.
        shared: NonNull<PoolShared>,
        /// The buffer's class.
        class_index: u32,
        /// The buffer's index in its class.
        buffer_index: u32,
    },
    /// A heap buffer the pool fell back to, freed with its last `Arc`.
    Heap(Arc<Box<[u8]>>),
}

// SAFETY: the bytes are read-only once filled, the references are atomic, and the last
// reference frees the buffer from whichever thread drops it.
unsafe impl Send for PoolBuf {}
// SAFETY: as above: a shared `PoolBuf` only reads, or adds a reference atomically.
unsafe impl Sync for PoolBuf {}

impl PoolBuf {
    /// Takes another reference to the same buffer.
    ///
    /// # Returns
    ///
    /// The owner, with one more reference.
    fn share_owner(&self) -> Owner {
        match &self.owner {
            Owner::Pool {
                shared,
                class_index,
                buffer_index,
            } => {
                // SAFETY: this buffer's reference keeps the pool alive.
                let pool = unsafe { shared.as_ref() };
                // Relaxed: a new reference made from a live one, as `Arc::clone` does; the
                // decrements order the frees.
                let previous = pool.classes[*class_index as usize].references
                    [*buffer_index as usize]
                    .fetch_add(1, Ordering::Relaxed);
                // As `Arc` does: so many references can only be leaked ones, and wrapping
                // would free a buffer still in use.
                if previous > u32::MAX / 2 {
                    std::process::abort();
                }
                Owner::Pool {
                    shared: *shared,
                    class_index: *class_index,
                    buffer_index: *buffer_index,
                }
            }
            Owner::Heap(bytes) => Owner::Heap(Arc::clone(bytes)),
        }
    }
}

impl AsRef<[u8]> for PoolBuf {
    /// Borrows the bytes.
    ///
    /// # Returns
    ///
    /// The part of the buffer this [`PoolBuf`] shows.
    fn as_ref(&self) -> &[u8] {
        // SAFETY: `start..start + len` lies within a buffer filled before it was handed
        // over, which this reference keeps claimed, and which nobody writes until freed.
        unsafe { std::slice::from_raw_parts(self.start.as_ptr(), self.len) }
    }
}

impl SharedBytes for PoolBuf {
    /// Takes another reference to the same buffer, showing `range` of this one's bytes.
    ///
    /// # Arguments
    ///
    /// * `range` - The bytes to keep, relative to this [`PoolBuf`]'s.
    ///
    /// # Returns
    ///
    /// The [`PoolBuf`] over them.
    ///
    /// # Panics
    ///
    /// Panics if `range` is past this [`PoolBuf`]'s end.
    fn subslice(&self, range: Range<usize>) -> Self {
        assert!(
            range.start <= range.end && range.end <= self.len,
            "range {range:?} is past a buffer of {} bytes",
            self.len
        );
        Self {
            // SAFETY: within this buffer's bytes, checked above.
            start: unsafe { self.start.add(range.start) },
            len: range.len(),
            owner: self.share_owner(),
        }
    }
}

impl Clone for PoolBuf {
    /// Takes another reference to the same bytes.
    ///
    /// # Returns
    ///
    /// The [`PoolBuf`], showing the same bytes.
    fn clone(&self) -> Self {
        Self {
            start: self.start,
            len: self.len,
            owner: self.share_owner(),
        }
    }
}

impl Drop for PoolBuf {
    /// Drops this reference; the last frees the buffer.
    fn drop(&mut self) {
        if let Owner::Pool {
            shared,
            class_index,
            buffer_index,
        } = self.owner
        {
            // SAFETY: this `PoolBuf` holds one reference, given up here; the buffer holds
            // its share of the pool until its last reference.
            unsafe { release(shared.as_ptr(), class_index as usize, buffer_index as usize) };
        }
    }
}

impl fmt::Debug for PoolBuf {
    /// Prints the length and where the bytes live, not the bytes.
    ///
    /// # Arguments
    ///
    /// * `f` - The formatter.
    ///
    /// # Returns
    ///
    /// The formatter's result.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let in_pool = matches!(self.owner, Owner::Pool { .. });
        f.debug_struct("PoolBuf")
            .field("len", &self.len)
            .field("in_pool", &in_pool)
            .finish()
    }
}

#[cfg(all(test, not(client_loom)))]
mod tests;

#[cfg(all(test, client_loom))]
mod loom_tests;
