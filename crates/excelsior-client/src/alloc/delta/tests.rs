use super::*;

/// A pool of `units` units.
///
/// # Arguments
///
/// * `units` - Its size in units.
///
/// # Returns
///
/// The pool and its counters.
fn pool(units: usize) -> (DeltaPool, Arc<DeltaPoolCounters>) {
    let counters = Arc::new(DeltaPoolCounters::default());
    let pool = DeltaPool::new(units * UNIT, Arc::clone(&counters)).expect("a pool");
    (pool, counters)
}

/// Whether a block is in the pool.
///
/// # Arguments
///
/// * `block` - The block.
///
/// # Returns
///
/// `true` for the pool, `false` for the heap.
fn pooled(block: &DeltaBlock) -> bool {
    matches!(block.memory, BlockMemory::Pool { .. })
}

#[test]
fn a_block_exactly_filling_the_pool_then_the_next_on_the_heap_as_no_room() {
    let (mut pool, counters) = pool(10);
    assert_eq!(counters.limit.get(), 10 * UNIT as u64);
    let full = pool.take(10 * UNIT);
    assert!(pooled(&full));
    assert_eq!(counters.pool_bytes.get(), 10 * UNIT as u64);
    let next = pool.take(1);
    assert!(!pooled(&next));
    assert_eq!(counters.heap_no_room.get(), 1);
    assert_eq!(counters.heap_bytes.get(), 1);
    pool.give_back(next);
    assert_eq!(counters.heap_bytes.get(), 0);
    pool.give_back(full);
    assert_eq!(counters.pool_bytes.get(), 0);
}

#[test]
fn a_refusal_with_enough_free_in_total_is_fragmented() {
    let (mut pool, counters) = pool(30);
    let a = pool.take(10 * UNIT);
    let b = pool.take(10 * UNIT);
    let c = pool.take(10 * UNIT);
    pool.give_back(a);
    pool.give_back(c);
    let wide = pool.take(15 * UNIT);
    assert!(!pooled(&wide));
    assert_eq!(counters.heap_fragmented.get(), 1);
    assert_eq!(counters.heap_no_room.get(), 0);
    pool.give_back(wide);
    pool.give_back(b);
    assert_eq!(
        pool.free,
        [Extent {
            offset_units: 0,
            units: 30
        }]
    );
}

#[test]
fn a_freed_block_is_reused_and_merged_with_the_gaps_around_it() {
    let (mut pool, _) = pool(30);
    let a = pool.take(10 * UNIT);
    let b = pool.take(10 * UNIT);
    let c = pool.take(10 * UNIT);
    pool.give_back(a);
    pool.give_back(c);
    assert_eq!(pool.free.len(), 2);
    pool.give_back(b);
    assert_eq!(
        pool.free,
        [Extent {
            offset_units: 0,
            units: 30
        }]
    );
    let again = pool.take(UNIT + 1);
    assert!(matches!(
        again.memory,
        BlockMemory::Pool {
            extent: Extent {
                offset_units: 0,
                units: 2
            },
            ..
        }
    ));
    pool.give_back(again);
}

#[test]
fn a_heap_block_freed_lets_the_next_block_back_into_the_pool() {
    let (mut pool, counters) = pool(4);
    let first = pool.take(4 * UNIT);
    let spilled = pool.take(UNIT);
    assert!(!pooled(&spilled));
    pool.give_back(spilled);
    pool.give_back(first);
    let back = pool.take(UNIT);
    assert!(pooled(&back));
    assert_eq!(counters.heap_bytes.get(), 0);
    pool.give_back(back);
}

#[test]
fn a_size_of_zero_puts_every_block_on_the_heap() {
    let (mut pool, counters) = pool(0);
    assert_eq!(counters.limit.get(), 0);
    let block = pool.take(UNIT);
    assert!(!pooled(&block));
    assert_eq!(counters.heap_no_room.get(), 1);
    pool.give_back(block);
}

#[test]
fn blocks_are_their_length_and_writable() {
    let (mut pool, _) = pool(4);
    let mut block = pool.take(1000);
    assert_eq!(block.as_ref().len(), 1000);
    block.as_mut().fill(7);
    assert!(block.as_ref().iter().all(|&byte| byte == 7));
    let mut heap = pool.take(10 * UNIT);
    heap.as_mut()[0] = 1;
    assert_eq!(heap.as_ref().len(), 10 * UNIT);
    pool.give_back(block);
    pool.give_back(heap);
}

#[test]
fn two_sessions_share_the_pool() {
    let (pool, counters) = pool(4);
    let pool = pool.shared();
    let mut first = SessionBlocks::new(&pool);
    let mut second = SessionBlocks::new(&pool);
    let a = first.take(2 * UNIT);
    let b = second.take(2 * UNIT);
    assert_eq!(counters.pool_bytes.get(), 4 * UNIT as u64);
    let c = second.take(UNIT);
    assert!(!pooled(&c));
    first.give_back(a);
    assert_eq!(counters.pool_bytes.get(), 2 * UNIT as u64);
    second.give_back(b);
    second.give_back(c);
}
