//! Tests of [`PoolAllocator`]: which class a payload takes, falling through and back to
//! the heap, references and frees, the configuration it refuses, and frees racing claims.

use std::{collections::HashSet, thread};

use super::*;

/// A pool of the given classes, `(buffer_size, buffer_count)` each.
///
/// # Arguments
///
/// * `classes` - The classes.
///
/// # Returns
///
/// The pool.
fn pool(classes: &[(usize, usize)]) -> PoolAllocator {
    PoolAllocator::new(PoolConfig::new(
        classes
            .iter()
            .map(|&(size, count)| SizeClass::new(ByteSize::b(size as u64), count)),
    ))
    .expect("a valid pool")
}

/// Where a pool buffer lies: its class and its index there, or `None` on the heap.
///
/// # Arguments
///
/// * `pool` - The pool.
/// * `ptr` - The buffer.
///
/// # Returns
///
/// The class's and the buffer's indexes.
fn place(pool: &PoolAllocator, ptr: &BufPtr) -> Option<(usize, usize)> {
    pool.shared.locate(NonNull::from(ptr.as_ref()).cast())
}

/// A filled pool buffer, as the receiver gets it.
///
/// # Arguments
///
/// * `pool` - The pool.
/// * `bytes` - What the buffer holds.
///
/// # Returns
///
/// The [`PoolBuf`] over every byte.
fn filled(pool: &mut PoolAllocator, bytes: &[u8]) -> PoolBuf {
    let mut ptr = pool.alloc(bytes.len()).expect("a buffer");
    ptr.as_mut().copy_from_slice(bytes);
    PoolAllocator::into_buf(ptr, 0..bytes.len())
}

/// The default classes are valid, smallest first, every power of two from 512 B to
/// 16 MiB, the largest frame a server sends, as sized: the classes up to 32 KiB in
/// proportion to the measured event mix, 100 MiB for each class from 64 KiB up but
/// 200 MiB for 2 MiB, and at least 10 buffers in every class.
#[test]
fn the_default_config_is_valid() {
    let config = PoolConfig::default();
    let class_bytes = |class: &SizeClass| class.buffer_size.as_u64() * class.buffer_count as u64;
    let mib = |count: u64| ByteSize::mib(count).as_u64();
    let sizes: Vec<ByteSize> = config.classes.iter().map(|c| c.buffer_size).collect();
    let expected: Vec<ByteSize> = (9..=24).map(|shift| ByteSize::b(1 << shift)).collect();
    assert_eq!(sizes, expected, "512 B to 16 MiB, every power of two");

    // The small classes, as buffers: about 500,000 events of the mix, in proportion.
    let small: Vec<usize> = config.classes[..7].iter().map(|c| c.buffer_count).collect();
    assert_eq!(
        small,
        [266_240, 33_792, 51_200, 105_472, 18_432, 20_480, 1_600]
    );
    let events: usize = small.iter().sum();
    assert!((490_000..=510_000).contains(&events), "{events}");
    // Each class's share of them, in thousandths, within 3 of the share of events
    // measured in its bucket of `exc1_match_event_size_bytes`.
    let measured = [533, 67, 104, 211, 37, 41, 3];
    for ((&count, &share), size) in small.iter().zip(&measured).zip(&sizes) {
        let thousandths = count * 1_000 / events;
        assert!(
            thousandths.abs_diff(share) <= 3,
            "{size}: {thousandths}‰, measured {share}‰"
        );
    }

    for class in &config.classes[7..] {
        let bytes = class_bytes(class);
        let size = class.buffer_size;
        assert!(class.buffer_count >= 10, "{size}: at least 10 buffers");
        let budget = if size == ByteSize::mib(2) {
            mib(200)
        } else {
            mib(100)
        };
        if class.buffer_count > 10 {
            // The budget, rounded down to whole buffers.
            assert!(bytes <= budget && budget - bytes < size.as_u64(), "{size}");
        }
    }
    let total: u64 = config.classes.iter().map(class_bytes).sum();
    assert_eq!(total, mib(2_245), "about 2.2 GiB in all");
    assert!(config.touch, "touched by default");
    // Untouched: touched, the default pool takes 2.2 GiB of memory in a unit test.
    let pool = PoolAllocator::new(config.clone().with_touch(false)).expect("valid");
    let made: Vec<ByteSize> = pool.stats().classes.iter().map(|c| c.buffer_size).collect();
    assert_eq!(made, sizes, "already powers of two: kept as they are");
}

/// A size that isn't a power of two is rounded up to the next one: the class holds
/// payloads up to the rounded size, and reports it.
#[test]
fn a_size_rounds_up_to_the_next_power_of_two() {
    let mut pool = pool(&[(3000, 2), (5000, 2)]);
    let sizes: Vec<ByteSize> = pool.stats().classes.iter().map(|c| c.buffer_size).collect();
    assert_eq!(sizes, [ByteSize::kib(4), ByteSize::kib(8)]);
    let fits = pool.alloc(4096).expect("a buffer");
    assert_eq!(
        place(&pool, &fits).map(|p| p.0),
        Some(0),
        "4096 fits the 3000 class"
    );
    let next = pool.alloc(4097).expect("a buffer");
    assert_eq!(place(&pool, &next).map(|p| p.0), Some(1));
    let one =
        PoolAllocator::new(PoolConfig::new([SizeClass::new(ByteSize::b(1), 1)])).expect("valid");
    assert_eq!(
        one.stats().classes[0].buffer_size,
        ByteSize::b(1),
        "1 is a power of two"
    );
}

/// Two sizes that round up to the same power of two are refused as out of order, with
/// the rounded size.
#[test]
fn sizes_rounding_to_one_power_are_refused() {
    let config = PoolConfig::new([
        SizeClass::new(ByteSize::b(3000), 1),
        SizeClass::new(ByteSize::b(4000), 1),
    ]);
    assert!(matches!(
        PoolAllocator::new(config),
        Err(PoolError::Unordered {
            class_index: 1,
            buffer_size: ByteSize(4096),
        })
    ));
    // Rounded, a smaller size given after a larger one is out of order too.
    let config = PoolConfig::new([
        SizeClass::new(ByteSize::b(5000), 1),
        SizeClass::new(ByteSize::b(8192), 1),
    ]);
    assert!(matches!(
        PoolAllocator::new(config),
        Err(PoolError::Unordered {
            class_index: 1,
            buffer_size: ByteSize(8192),
        })
    ));
}

/// A size past the largest power of two a `usize` holds is too large.
#[test]
fn a_size_past_the_largest_power_of_two_is_refused() {
    let config = PoolConfig::new([SizeClass::new(ByteSize::b((u64::MAX >> 1) + 2), 1)]);
    assert!(matches!(
        PoolAllocator::new(config),
        Err(PoolError::TooLarge { class_index: 0, .. })
    ));
}

/// A pool with no class is refused.
#[test]
fn a_pool_without_classes_is_refused() {
    assert!(matches!(
        PoolAllocator::new(PoolConfig::new([])),
        Err(PoolError::NoClass)
    ));
}

/// A class of empty buffers, or of no buffer, is refused, with its place.
#[test]
fn empty_classes_are_refused() {
    let config = PoolConfig::new([
        SizeClass::new(ByteSize::b(64), 1),
        SizeClass::new(ByteSize::b(0), 1),
    ]);
    assert!(matches!(
        PoolAllocator::new(config),
        Err(PoolError::ZeroSize { class_index: 1 })
    ));
    let config = PoolConfig::new([SizeClass::new(ByteSize::b(64), 0)]);
    assert!(matches!(
        PoolAllocator::new(config),
        Err(PoolError::ZeroCount { class_index: 0 })
    ));
}

/// Classes out of order, or two of one size, are refused.
#[test]
fn unordered_classes_are_refused() {
    for second in [64, 32] {
        let config = PoolConfig::new([
            SizeClass::new(ByteSize::b(64), 1),
            SizeClass::new(ByteSize::b(second as u64), 1),
        ]);
        assert!(matches!(
            PoolAllocator::new(config),
            Err(PoolError::Unordered {
                class_index: 1,
                buffer_size,
            }) if buffer_size.as_u64() == second as u64
        ));
    }
}

/// A class past what can be addressed, or with more buffers than a `u32` counts, is
/// refused before anything is mapped.
#[test]
fn classes_too_large_are_refused() {
    for (size, count) in [(usize::MAX, 2), (1 << 62, 4), (1, u32::MAX as usize + 1)] {
        let config = PoolConfig::new([SizeClass::new(ByteSize::b(size as u64), count)]);
        assert!(
            matches!(
                PoolAllocator::new(config),
                Err(PoolError::TooLarge { class_index: 0, .. })
            ),
            "{size} x {count}"
        );
    }
}

/// A payload takes the smallest class it fits: one of a class's exact size stays in it,
/// one byte more goes to the next, and an empty one takes the smallest.
#[test]
fn a_payload_takes_the_smallest_class_it_fits() {
    let mut pool = pool(&[(64, 4), (128, 4), (256, 4)]);
    for (len, class_index) in [
        (0, 0),
        (1, 0),
        (64, 0),
        (65, 1),
        (128, 1),
        (129, 2),
        (256, 2),
    ] {
        let ptr = pool.alloc(len).expect("a buffer");
        assert_eq!(ptr.len(), len, "a buffer of exactly the payload's length");
        assert_eq!(
            place(&pool, &ptr).map(|p| p.0),
            Some(class_index),
            "{len} bytes"
        );
    }
}

/// A full class's payload takes the next larger class's buffer, and once every class it
/// fits is full, a heap buffer, counted.
#[test]
fn a_full_class_falls_through_then_to_the_heap() {
    let mut pool = pool(&[(64, 1), (128, 1)]);
    let first = pool.alloc(10).expect("a buffer");
    let second = pool.alloc(10).expect("a buffer");
    assert_eq!(place(&pool, &first).map(|p| p.0), Some(0));
    assert_eq!(
        place(&pool, &second).map(|p| p.0),
        Some(1),
        "the next class"
    );
    assert_eq!(pool.heap_fallbacks(), 0);

    let third = pool.alloc(10).expect("a buffer");
    assert_eq!(place(&pool, &third), None, "on the heap");
    assert_eq!(third.len(), 10);
    assert_eq!(pool.heap_fallbacks(), 1);
}

/// A payload larger than every class takes a heap buffer, counted.
#[test]
fn a_payload_past_the_largest_class_takes_the_heap() {
    let mut pool = pool(&[(64, 4)]);
    let ptr = pool.alloc(65).expect("a buffer");
    assert_eq!(place(&pool, &ptr), None);
    assert_eq!(ptr.len(), 65);
    assert_eq!(pool.heap_fallbacks(), 1);
}

/// A heap fallback the heap can't reserve is the allocator's error.
#[test]
fn a_fallback_the_heap_refuses_is_an_alloc_error() {
    let mut pool = pool(&[(64, 1)]);
    let error = pool.alloc(usize::MAX).expect_err("no heap holds that");
    assert_eq!(error.requested(), usize::MAX);
}

/// Every buffer of a class is handed out once, none past its count, including a count
/// that isn't a multiple of 64: the bits past the last buffer are never claimed.
#[test]
fn every_buffer_is_handed_out_once_and_none_past_the_count() {
    for count in [1, 63, 64, 65, 130] {
        let mut pool = pool(&[(16, count)]);
        let held: Vec<BufPtr> = (0..count)
            .map(|_| pool.alloc(16).expect("a buffer"))
            .collect();
        let indexes: HashSet<usize> = held
            .iter()
            .map(|ptr| place(&pool, ptr).expect("in the pool").1)
            .collect();
        assert_eq!(indexes, (0..count).collect(), "{count} buffers");
        let extra = pool.alloc(16).expect("a buffer");
        assert_eq!(place(&pool, &extra), None, "the class is full at {count}");
    }
}

/// A buffer dropped unfilled, before the receiver took it, is free again.
#[test]
fn a_buffer_dropped_before_the_receiver_is_free_again() {
    let mut pool = pool(&[(64, 1)]);
    drop(pool.alloc(10).expect("a buffer"));
    let again = pool.alloc(10).expect("a buffer");
    assert!(place(&pool, &again).is_some(), "reused, not on the heap");
    assert_eq!(pool.heap_fallbacks(), 0);
}

/// A claim after a free finds the freed buffer even when the hint points past it.
#[test]
fn a_claim_wraps_around_to_a_freed_buffer() {
    let mut pool = pool(&[(16, 130)]);
    let mut held: Vec<BufPtr> = (0..130)
        .map(|_| pool.alloc(16).expect("a buffer"))
        .collect();
    // The hint is now the last word; free a buffer of the first.
    let first = held.remove(0);
    let freed = place(&pool, &first).expect("in the pool").1;
    assert!(freed < 64);
    drop(first);
    let again = pool.alloc(16).expect("a buffer");
    assert_eq!(place(&pool, &again).map(|p| p.1), Some(freed));
}

/// The receiver's buffer shows the range kept, and frees the buffer when dropped.
#[test]
fn into_buf_keeps_the_range_and_its_drop_frees() {
    let mut pool = pool(&[(64, 1)]);
    let mut ptr = pool.alloc(6).expect("a buffer");
    ptr.as_mut().copy_from_slice(b"header");
    let buf = PoolAllocator::into_buf(ptr, 2..5);
    assert_eq!(buf.as_ref(), b"ade");
    let held = pool.alloc(6).expect("a buffer");
    assert_eq!(place(&pool, &held), None, "still claimed by `buf`");
    drop((buf, held));
    let again = pool.alloc(6).expect("a buffer");
    assert!(place(&pool, &again).is_some(), "freed with the PoolBuf");
}

/// An empty range keeps nothing, at either end.
#[test]
fn into_buf_keeps_an_empty_range() {
    let mut pool = pool(&[(64, 2)]);
    for range in [0..0, 4..4] {
        let ptr = pool.alloc(4).expect("a buffer");
        assert!(PoolAllocator::into_buf(ptr, range).as_ref().is_empty());
    }
}

/// A range past the buffer's end panics, and the buffer still goes back.
#[test]
fn into_buf_refuses_a_range_past_the_end() {
    let mut pool = pool(&[(64, 1)]);
    let ptr = pool.alloc(4).expect("a buffer");
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PoolAllocator::into_buf(ptr, 2..5)
    }));
    assert!(panicked.is_err());
    let again = pool.alloc(4).expect("a buffer");
    assert!(
        place(&pool, &again).is_some(),
        "the refused buffer was freed"
    );
}

/// A buffer another allocator handed out is refused.
#[test]
fn into_buf_refuses_another_allocators_buffer() {
    let foreign = BufPtr::from_box(vec![0; 4].into_boxed_slice());
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PoolAllocator::into_buf(foreign, 0..4)
    }));
    assert!(panicked.is_err());
}

/// A part of a buffer holds it after the whole is dropped; the last part frees it.
#[test]
fn a_part_holds_the_buffer_until_it_goes() {
    let mut pool = pool(&[(64, 1)]);
    let buf = filled(&mut pool, b"account data");
    let part = buf.subslice(8..12);
    let copy = part.clone();
    drop(buf);
    assert_eq!(part.as_ref(), b"data");
    drop(part);
    assert_eq!(copy.as_ref(), b"data");
    let held = pool.alloc(4).expect("a buffer");
    assert_eq!(place(&pool, &held), None, "the copy still holds it");
    drop((copy, held));
    let again = pool.alloc(4).expect("a buffer");
    assert!(place(&pool, &again).is_some(), "freed with the last part");
}

/// `slice_ref` keeps a subslice read out of the buffer, and an empty or foreign one gives
/// an empty part, as `SharedBytes` asks.
#[test]
fn slice_ref_keeps_a_subslice_of_the_buffer() {
    let mut pool = pool(&[(64, 1)]);
    let buf = filled(&mut pool, b"pubkey owner");
    let owner = buf.slice_ref(&buf.as_ref()[7..]);
    assert_eq!(owner.as_ref(), b"owner");
    assert_eq!(
        owner.as_ref().as_ptr(),
        buf.as_ref()[7..].as_ptr(),
        "no copy"
    );
    assert!(buf.slice_ref(b"elsewhere").as_ref().is_empty());
    assert!(buf.slice_ref(&buf.as_ref()[3..3]).as_ref().is_empty());
}

/// A part past the end panics.
#[test]
fn subslice_refuses_a_range_past_the_end() {
    let mut pool = pool(&[(64, 1)]);
    let buf = filled(&mut pool, b"four");
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| buf.subslice(2..5)));
    assert!(panicked.is_err());
}

/// A heap fallback's buffer is shown, split and freed like a pool buffer's.
#[test]
fn a_heap_buffer_splits_like_a_pool_buffer() {
    let mut pool = pool(&[(4, 1)]);
    let buf = filled(&mut pool, b"larger than the class");
    assert_eq!(pool.heap_fallbacks(), 1);
    let part = buf.subslice(0..6);
    drop(buf);
    assert_eq!(part.as_ref(), b"larger");
    assert!(format!("{part:?}").contains("in_pool: false"));
}

/// A heap buffer dropped before the receiver took it is freed (Miri or a leak checker
/// would see it otherwise; here, it must not crash).
#[test]
fn a_heap_buffer_dropped_before_the_receiver_is_freed() {
    let mut pool = pool(&[(4, 1)]);
    drop(pool.alloc(100).expect("a buffer"));
    assert_eq!(pool.heap_fallbacks(), 1);
}

/// Clones of a handle share the classes: they never hand out one buffer twice, and they
/// share the fallback count.
#[test]
fn clones_share_the_pool() {
    let mut first = pool(&[(64, 2)]);
    let mut second = first.clone();
    let a = first.alloc(1).expect("a buffer");
    let b = second.alloc(1).expect("a buffer");
    assert_ne!(place(&first, &a), place(&first, &b));
    assert!(place(&first, &b).is_some());
    let c = second.alloc(1).expect("a buffer");
    assert_eq!(place(&first, &c), None);
    assert_eq!(first.heap_fallbacks(), 1);
}

/// The pool outlives its handles while a buffer is held, and its memory goes with the
/// buffer's last reference.
#[test]
fn the_pool_lives_until_its_last_buffer() {
    let mut pool = pool(&[(64, 1)]);
    let buf = filled(&mut pool, b"kept");
    let shared = Arc::downgrade(&pool.shared);
    drop(pool);
    assert!(shared.upgrade().is_some(), "the buffer holds the pool");
    assert_eq!(buf.as_ref(), b"kept");
    let part = buf.subslice(1..3);
    drop(buf);
    assert!(shared.upgrade().is_some(), "the part holds it");
    drop(part);
    assert!(shared.upgrade().is_none(), "gone with the last reference");
}

/// An unfilled `BufPtr` dropped after every handle holds the pool alive as well.
#[test]
fn an_unfilled_buffer_holds_the_pool() {
    let mut pool = pool(&[(64, 1)]);
    let ptr = pool.alloc(4).expect("a buffer");
    let shared = Arc::downgrade(&pool.shared);
    drop(pool);
    assert!(shared.upgrade().is_some());
    drop(ptr);
    assert!(shared.upgrade().is_none());
}

/// Locking a small pool faults it in and succeeds.
#[test]
fn a_small_pool_locks() {
    pool(&[(4096, 4), (8192, 2)])
        .lock()
        .expect("well under RLIMIT_MEMLOCK");
}

/// A pool past `RLIMIT_MEMLOCK` is refused the lock, with the system's error. The limit
/// is lowered for this process only while the lock is tried.
#[test]
fn a_lock_past_the_limit_fails() {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid `rlimit` to fill.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) },
        0
    );
    let pool = pool(&[(1 << 20, 4)]);
    let lowered = libc::rlimit {
        rlim_cur: 64 << 10,
        rlim_max: limit.rlim_max,
    };
    // SAFETY: a soft limit under the hard one, restored below.
    assert_eq!(
        unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &lowered) },
        0
    );
    let locked = pool.lock();
    // SAFETY: the limit read above.
    assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) }, 0);
    let error = locked.expect_err("4 MiB past a 64 KiB limit");
    assert!(
        matches!(error.raw_os_error(), Some(libc::ENOMEM) | Some(libc::EPERM)),
        "{error}"
    );
}

/// The handle and its buffers cross threads.
#[test]
fn the_pool_and_its_buffers_are_send_and_sync() {
    fn send<T: Send>() {}
    fn sync<T: Sync>() {}
    send::<PoolAllocator>();
    send::<PoolBuf>();
    sync::<PoolBuf>();
}

/// Buffers freed on many threads while the IO thread claims are never handed out twice:
/// each holder writes a mark and checks no one else changed it before it frees.
#[test]
fn frees_from_many_threads_never_hand_a_buffer_out_twice() {
    const BUFFERS: usize = 16;
    const ROUNDS: usize = 20_000;
    let mut pool = pool(&[(64, BUFFERS)]);
    let (to_holders, from_claimer) = std::sync::mpsc::sync_channel::<PoolBuf>(BUFFERS);
    let from_claimer = std::sync::Arc::new(std::sync::Mutex::new(from_claimer));
    let holders: Vec<_> = (0..4)
        .map(|_| {
            let from_claimer = std::sync::Arc::clone(&from_claimer);
            thread::spawn(move || {
                loop {
                    let Ok(buf) = from_claimer.lock().unwrap().recv() else {
                        return;
                    };
                    let mark = buf.as_ref()[..8].to_vec();
                    thread::yield_now();
                    assert_eq!(buf.as_ref()[..8], mark, "a buffer handed out twice");
                }
            })
        })
        .collect();
    let mut on_the_heap = 0;
    for round in 0..ROUNDS {
        let mut ptr = pool.alloc(8).expect("a buffer");
        if place(&pool, &ptr).is_none() {
            on_the_heap += 1;
        }
        ptr.as_mut().copy_from_slice(&(round as u64).to_le_bytes());
        to_holders
            .send(PoolAllocator::into_buf(ptr, 0..8))
            .expect("holders");
    }
    drop(to_holders);
    for holder in holders {
        holder.join().expect("no buffer handed out twice");
    }
    assert_eq!(pool.heap_fallbacks(), on_the_heap);
    // Every buffer came back: the whole class is claimable again.
    let held: Vec<BufPtr> = (0..BUFFERS)
        .map(|_| pool.alloc(8).expect("a buffer"))
        .collect();
    assert!(held.iter().all(|ptr| place(&pool, ptr).is_some()));
}

/// Two handles claiming on two threads never get one buffer, as two IO threads sharing a
/// pool would.
#[test]
fn two_claimers_never_share_a_buffer() {
    const BUFFERS: usize = 256;
    let first = pool(&[(16, BUFFERS)]);
    let claim_all = |mut handle: PoolAllocator| {
        thread::spawn(move || {
            let mut held = Vec::new();
            loop {
                let ptr = handle.alloc(16).expect("a buffer");
                match place(&handle, &ptr) {
                    Some((_, buffer_index)) => held.push((buffer_index, ptr)),
                    None => return held,
                }
            }
        })
    };
    let a = claim_all(first.clone());
    let b = claim_all(first.clone());
    // Both joined before any buffer is dropped: one dropped early would be free for the
    // other claimer, rightly, to take again.
    let (a, b) = (a.join().unwrap(), b.join().unwrap());
    let mut indexes: Vec<usize> = a.iter().chain(&b).map(|(i, _)| *i).collect();
    indexes.sort_unstable();
    assert_eq!(
        indexes,
        (0..BUFFERS).collect::<Vec<_>>(),
        "each buffer once"
    );
}

/// The stats count each class's buffers in use, without the bits past the last buffer,
/// and the fallbacks.
#[test]
fn the_stats_count_the_buffers_in_use() {
    let mut pool = pool(&[(64, 65), (128, 3)]);
    let stats = pool.stats();
    assert_eq!(
        stats.classes,
        [
            ClassStats {
                buffer_size: ByteSize::b(64),
                buffers_in_use: 0,
                buffer_count: 65,
            },
            ClassStats {
                buffer_size: ByteSize::b(128),
                buffers_in_use: 0,
                buffer_count: 3,
            },
        ]
    );
    let held: Vec<BufPtr> = (0..66).map(|_| pool.alloc(64).expect("a buffer")).collect();
    let stats = pool.stats();
    assert_eq!(stats.classes[0].buffers_in_use, 65, "the whole class");
    assert_eq!(stats.classes[1].buffers_in_use, 1, "one fell through");
    drop(held);
    let big = pool.alloc(1000).expect("a buffer");
    let stats = pool.stats();
    assert_eq!(
        stats
            .classes
            .iter()
            .map(|c| c.buffers_in_use)
            .sum::<usize>(),
        0
    );
    assert_eq!(stats.heap_fallbacks, 1);
    drop(big);
}

/// A buffer split into parts is in use until its last part goes.
#[test]
fn a_split_buffer_is_in_use_until_its_last_part() {
    let mut pool = pool(&[(64, 2)]);
    let buf = filled(&mut pool, b"split me");
    let part = buf.subslice(0..5);
    drop(buf);
    assert_eq!(pool.stats().classes[0].buffers_in_use, 1);
    drop(part);
    assert_eq!(pool.stats().classes[0].buffers_in_use, 0);
}

/// A pool is named [`DEFAULT_POOL_NAME`], `undefined`, unless its config names it, by
/// default too; a clone keeps its pool's name.
#[test]
fn a_pool_is_undefined_unless_named() {
    assert_eq!(PoolConfig::default().name, DEFAULT_POOL_NAME);
    let unnamed = pool(&[(64, 1)]);
    assert_eq!(unnamed.name(), "undefined");
    assert_eq!(unnamed.clone().name(), "undefined");
    assert_eq!(unnamed.stats().name, "undefined");
}

/// The name a config gives is the pool's, in its stats, its `Debug` and every clone, and
/// renaming leaves the classes alone.
#[test]
fn a_named_pool_keeps_its_name_in_every_clone() {
    let classes = [SizeClass::new(ByteSize::b(64), 1)];
    let config = PoolConfig::new(classes).with_name("accounts");
    assert_eq!(config.classes, classes, "the classes kept");
    let named = PoolAllocator::new(config).expect("a valid pool");
    assert_eq!(named.name(), "accounts");
    assert_eq!(named.clone().name(), "accounts");
    assert_eq!(named.stats().name, "accounts");
    assert!(format!("{named:?}").contains("\"accounts\""), "{named:?}");
}

/// Naming twice keeps the last name.
#[test]
fn the_last_name_given_wins() {
    let config = PoolConfig::default().with_name("first").with_name("second");
    assert_eq!(config.name, "second");
}

/// How many of a mapping's pages the system backs with memory, by `mincore(2)`.
///
/// # Arguments
///
/// * `mapping` - The mapping.
///
/// # Returns
///
/// The pages resident, and the mapping's pages.
fn resident_pages(mapping: &Mapping) -> (usize, usize) {
    // SAFETY: `sysconf` reads a constant of the system.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    let page_count = mapping.len.div_ceil(page_size);
    let mut residency = vec![0u8; page_count];
    // SAFETY: the range is the mapping's, page-aligned since `mmap` made it, and
    // `residency` has a byte per page.
    let ret = unsafe {
        libc::mincore(
            mapping.start.as_ptr().cast(),
            mapping.len,
            residency.as_mut_ptr(),
        )
    };
    assert_eq!(ret, 0, "{}", io::Error::last_os_error());
    // The low bit of each byte says the page is resident.
    let resident = residency.iter().filter(|&&byte| byte & 1 == 1).count();
    (resident, page_count)
}

/// A pool's classes' residency.
///
/// # Arguments
///
/// * `pool` - The pool.
///
/// # Returns
///
/// Each class's pages resident and its pages.
fn residency(pool: &PoolAllocator) -> Vec<(usize, usize)> {
    pool.shared
        .classes
        .iter()
        .map(|class| resident_pages(&class.memory))
        .collect()
}

/// A config touches by default, and `with_touch` changes that alone.
#[test]
fn touching_is_the_default() {
    let classes = [SizeClass::new(ByteSize::b(64), 1)];
    assert!(PoolConfig::new(classes).touch);
    assert!(PoolConfig::default().touch);
    let untouched = PoolConfig::new(classes)
        .with_name("quiet")
        .with_touch(false);
    assert!(!untouched.touch);
    assert_eq!(untouched.classes, classes);
    assert_eq!(untouched.name, "quiet");
    assert!(untouched.with_touch(true).touch);
}

/// A pool made with the default has every page of every class resident before any
/// payload, a class smaller than a page included.
#[test]
fn a_touched_pool_is_resident() {
    let pool = pool(&[(512, 3), (4096, 16), (65536, 4)]);
    for (class_index, (resident, pages)) in residency(&pool).into_iter().enumerate() {
        assert_eq!(resident, pages, "class {class_index}");
        assert!(pages > 0);
    }
}

/// A pool made without touching has none of its pages resident until used.
#[test]
fn an_untouched_pool_waits_for_first_use() {
    let config = PoolConfig::new([SizeClass::new(ByteSize::kib(64), 16)]).with_touch(false);
    let pool = PoolAllocator::new(config).expect("a valid pool");
    let (resident, pages) = residency(&pool)[0];
    assert_eq!(resident, 0, "of {pages}");
}

/// Touching page by page, as on a kernel older than Linux 5.14, makes every page
/// resident and leaves every byte zero.
#[test]
fn touching_page_by_page_backs_every_page() {
    // SAFETY: `sysconf` reads a constant of the system.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    // 16 pages and part of a 17th.
    let mapping = Mapping::new(16 * page_size + 100).expect("a mapping");
    assert_eq!(resident_pages(&mapping).0, 0);
    mapping.touch_page_by_page().expect("touched");
    assert_eq!(resident_pages(&mapping), (17, 17));
    // SAFETY: the mapping is readable, `len` bytes long, and nothing else uses it.
    let bytes = unsafe { std::slice::from_raw_parts(mapping.start.as_ptr(), mapping.len) };
    assert!(bytes.iter().all(|&byte| byte == 0));
}
