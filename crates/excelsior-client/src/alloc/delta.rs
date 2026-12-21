//! The IO thread's delta pool: the memory its sessions keep their account entries and
//! delta entries in (`PROTOCOL.md`, "Account entries" and "Account deltas").
//!
//! One region per IO thread, mapped and touched when the runtime starts, counted in
//! [`UNIT`]s of 4 KiB. An entry takes one block of its data: first fit over a
//! sorted list of free gaps, a freed block merged with the gaps it touches.
//! Only the IO thread takes and frees blocks, so the pool takes no lock and no atomic
//! but its metrics'. When no gap is big enough, the block comes from the heap, counted
//! by reason: the session goes on. A size of 0 maps nothing: every block is the heap's.

use std::{cell::RefCell, io, ptr::NonNull, rc::Rc, sync::Arc};

use excelsior_proto::blocks::BlockSource;

use super::pool::Mapping;
use crate::metrics::{OwnedCounter, OwnedGauge};

/// The pool's unit: a block is a whole number of them. A page, so a vote account's
/// entry of about 3.9 KB takes one, and a session's 2,048 entries 8 MiB.
pub(crate) const UNIT: usize = 4 << 10;

/// The default pool size, 125 MiB: the account entries of about 15 sessions at the
/// server's default settings, 8 MiB each. Delta entries come on top: a session holds up to
/// the server's delta table, 256 MiB by default, so sessions that receive many large
/// accounts fill it sooner and put the rest on the heap.
pub const DEFAULT_DELTA_POOL_SIZE: usize = 125 << 20;

/// The free gaps the list holds before it grows: past what a few sessions' entries
/// leave.
const GAPS: usize = 256;

/// A run of units: a free gap, or where a block lies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Extent {
    /// Its first unit.
    offset_units: u32,
    /// Its units.
    units: u32,
}

impl Extent {
    /// Returns the unit just past it.
    ///
    /// # Returns
    ///
    /// `offset_units + units`.
    fn end(self) -> u32 {
        self.offset_units + self.units
    }
}

/// The delta pool's counts, shared with the metrics: written by the IO thread alone.
#[derive(Debug, Default)]
pub(crate) struct DeltaPoolCounters {
    /// Blocks on the heap: the pool had less free than the block.
    pub(crate) heap_no_room: OwnedCounter,
    /// Blocks on the heap: enough free, in gaps too small.
    pub(crate) heap_fragmented: OwnedCounter,
    /// Bytes in blocks in the pool.
    pub(crate) pool_bytes: OwnedGauge,
    /// Bytes in blocks on the heap.
    pub(crate) heap_bytes: OwnedGauge,
    /// The pool's size.
    pub(crate) limit: OwnedGauge,
}

/// One entry's block, an account entry's or a delta entry's: in the pool, or on the heap.
///
/// Not [`Clone`]: it goes back once, through the pool it came from.
#[derive(Debug)]
pub struct DeltaBlock {
    /// Where its bytes are.
    memory: BlockMemory,
    /// Its length.
    len: usize,
}

/// Where a block's bytes are.
#[derive(Debug)]
enum BlockMemory {
    /// In the pool's region.
    Pool {
        /// Its first byte.
        start: NonNull<u8>,
        /// Where it lies, in units.
        extent: Extent,
    },
    /// On the heap: the pool had no gap for it.
    Heap(Box<[u8]>),
}

impl AsRef<[u8]> for DeltaBlock {
    /// Borrows the block's bytes.
    ///
    /// # Returns
    ///
    /// Its `len` bytes.
    fn as_ref(&self) -> &[u8] {
        match &self.memory {
            // SAFETY: the extent lies in the pool's mapping, which outlives every block
            // (the pool frees a block only when it is given back, and the sessions'
            // sources hold the pool); only this block's owner reaches these bytes.
            BlockMemory::Pool { start, .. } => unsafe {
                std::slice::from_raw_parts(start.as_ptr(), self.len)
            },
            BlockMemory::Heap(bytes) => &bytes[..self.len],
        }
    }
}

impl AsMut<[u8]> for DeltaBlock {
    /// Borrows the block's bytes for writing.
    ///
    /// # Returns
    ///
    /// Its `len` bytes.
    fn as_mut(&mut self) -> &mut [u8] {
        match &mut self.memory {
            // SAFETY: as in `as_ref`, and `&mut self` makes the borrow exclusive.
            BlockMemory::Pool { start, .. } => unsafe {
                std::slice::from_raw_parts_mut(start.as_ptr(), self.len)
            },
            BlockMemory::Heap(bytes) => &mut bytes[..self.len],
        }
    }
}

/// One IO thread's delta pool.
///
/// # Examples
///
/// ```ignore
/// let pool = DeltaPool::new(125 << 20, counters)?.shared();
/// let mut entries = Entries::new(SessionBlocks::new(&pool)); // one per session
/// ```
pub(crate) struct DeltaPool {
    /// The region; [`None`] for a size of 0.
    mapping: Option<Mapping>,
    /// The region's units.
    total_units: u32,
    /// The free gaps, sorted by offset, never touching.
    free: Vec<Extent>,
    /// The units in blocks.
    used_units: u32,
    /// Bytes in blocks on the heap.
    heap_bytes: usize,
    /// The counts, shared with the metrics.
    counters: Arc<DeltaPoolCounters>,
}

impl DeltaPool {
    /// Maps and touches a pool: every page is backed now, not at an entry's first copy.
    ///
    /// # Arguments
    ///
    /// * `size` - Its size in bytes, rounded down to whole units; 0 maps nothing.
    /// * `counters` - Its counts, shared with the metrics.
    ///
    /// # Returns
    ///
    /// The [`DeltaPool`].
    ///
    /// # Errors
    ///
    /// The error mapping or touching the region, or [`io::ErrorKind::InvalidInput`] past
    /// what a `u32` counts in units.
    pub(crate) fn new(size: usize, counters: Arc<DeltaPoolCounters>) -> io::Result<Self> {
        let total_units = u32::try_from(size / UNIT).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "delta pool size past 256 TiB")
        })?;
        let mapping = if total_units == 0 {
            None
        } else {
            let mapping = Mapping::new(total_units as usize * UNIT)?;
            mapping.touch()?;
            Some(mapping)
        };
        let mut free = Vec::with_capacity(GAPS);
        if total_units > 0 {
            free.push(Extent {
                offset_units: 0,
                units: total_units,
            });
        }
        counters.limit.set((total_units as usize * UNIT) as u64);
        Ok(Self {
            mapping,
            total_units,
            free,
            used_units: 0,
            heap_bytes: 0,
            counters,
        })
    }

    /// Shares the pool among the IO thread's sessions.
    ///
    /// # Returns
    ///
    /// The pool, behind a shared cell: only the IO thread holds it.
    pub(crate) fn shared(self) -> Rc<RefCell<Self>> {
        Rc::new(RefCell::new(self))
    }

    /// Takes a block: the first gap big enough, or the heap.
    ///
    /// # Arguments
    ///
    /// * `len` - Its length.
    ///
    /// # Returns
    ///
    /// The [`DeltaBlock`].
    pub(crate) fn take(&mut self, len: usize) -> DeltaBlock {
        let units = len.div_ceil(UNIT).max(1);
        let gap = u32::try_from(units).ok().and_then(|units| {
            self.free
                .iter()
                .position(|gap| gap.units >= units)
                .map(|at| (at, units))
        });
        if let (Some((gap_index, units)), Some(mapping)) = (gap, &self.mapping) {
            let gap = &mut self.free[gap_index];
            let extent = Extent {
                offset_units: gap.offset_units,
                units,
            };
            gap.offset_units += units;
            gap.units -= units;
            if gap.units == 0 {
                self.free.remove(gap_index);
            }
            self.used_units += units;
            self.counters
                .pool_bytes
                .set(self.used_units as u64 * UNIT as u64);
            // SAFETY: the extent lies within the mapping: the gaps only ever cover it.
            let start = unsafe { mapping.start().add(extent.offset_units as usize * UNIT) };
            return DeltaBlock {
                memory: BlockMemory::Pool { start, extent },
                len,
            };
        }
        let free_units = self.total_units - self.used_units;
        if (free_units as usize) < units {
            self.counters.heap_no_room.add(1);
        } else {
            self.counters.heap_fragmented.add(1);
        }
        self.heap_bytes += len;
        self.counters.heap_bytes.set(self.heap_bytes as u64);
        DeltaBlock {
            memory: BlockMemory::Heap(vec![0; len].into_boxed_slice()),
            len,
        }
    }

    /// Gives a block back: to the pool, merged with the gaps it touches, or to the heap.
    ///
    /// # Arguments
    ///
    /// * `block` - A block this pool gave.
    pub(crate) fn give_back(&mut self, block: DeltaBlock) {
        let extent = match block.memory {
            BlockMemory::Heap(_) => {
                self.heap_bytes -= block.len;
                self.counters.heap_bytes.set(self.heap_bytes as u64);
                return;
            }
            BlockMemory::Pool { extent, .. } => extent,
        };
        let next_index = self
            .free
            .partition_point(|gap| gap.offset_units < extent.offset_units);
        let touches_previous = next_index
            .checked_sub(1)
            .is_some_and(|previous| self.free[previous].end() == extent.offset_units);
        let touches_next = self
            .free
            .get(next_index)
            .is_some_and(|next| next.offset_units == extent.end());
        match (touches_previous, touches_next) {
            (true, true) => {
                let next = self.free.remove(next_index);
                self.free[next_index - 1].units += extent.units + next.units;
            }
            (true, false) => self.free[next_index - 1].units += extent.units,
            (false, true) => {
                let next = &mut self.free[next_index];
                next.offset_units = extent.offset_units;
                next.units += extent.units;
            }
            (false, false) => self.free.insert(next_index, extent),
        }
        self.used_units -= extent.units;
        self.counters
            .pool_bytes
            .set(self.used_units as u64 * UNIT as u64);
    }
}

/// One session's source of blocks: the IO thread's pool.
///
/// # Examples
///
/// ```ignore
/// let mut entries = Entries::new(SessionBlocks::new(&pool));
/// entries.prepare(&frame)?.write(&mut out)?; // a full copy takes a block per entry
/// entries.release();                         // gives them all back
///
/// let mut deltas = DeltaEntries::new(SessionBlocks::new(&pool));
/// deltas.prepare(&delta)?.write(&mut out)?;  // a delta entry holds one block
/// deltas.release(&release);                  // gives the released entries' blocks back
/// ```
pub(crate) struct SessionBlocks {
    /// The pool.
    pool: Rc<RefCell<DeltaPool>>,
}

impl SessionBlocks {
    /// A source drawing from the IO thread's pool.
    ///
    /// # Arguments
    ///
    /// * `pool` - The pool.
    ///
    /// # Returns
    ///
    /// The [`SessionBlocks`].
    pub(crate) fn new(pool: &Rc<RefCell<DeltaPool>>) -> Self {
        Self {
            pool: Rc::clone(pool),
        }
    }
}

impl BlockSource for SessionBlocks {
    type Block = DeltaBlock;

    fn take(&mut self, len: usize) -> DeltaBlock {
        self.pool.borrow_mut().take(len)
    }

    fn give_back(&mut self, block: DeltaBlock) {
        self.pool.borrow_mut().give_back(block);
    }
}

#[cfg(all(test, not(client_loom)))]
mod tests;
