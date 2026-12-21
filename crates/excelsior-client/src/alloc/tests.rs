//! Tests of [`BufPtr`] (who gives its bytes back, and when) and of [`HeapAllocator`]
//! (the bytes it hands out, the range it keeps, what it refuses).

use std::sync::atomic::{AtomicUsize, Ordering};

use excelsior_prost::v1;
use prost::Message as _;

use super::*;

/// Releases [`counted`] buffers: counts each release by its handle, then frees the box.
static COUNTED: BufVTable = BufVTable {
    release: |ptr, len, id| {
        // SAFETY: `id` is the address of the leaked counter `counted` made.
        let counter = unsafe { &*(id as *const AtomicUsize) };
        counter.fetch_add(1, Ordering::Relaxed);
        // SAFETY: `ptr` and `len` are the box `counted` leaked, released once.
        drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr.as_ptr(), len)) });
    },
};

/// A buffer of `len` bytes whose releases are counted.
///
/// # Arguments
///
/// * `len` - Its length.
///
/// # Returns
///
/// The buffer, and its release count.
fn counted(len: usize) -> (BufPtr, &'static AtomicUsize) {
    let counter: &'static AtomicUsize = Box::leak(Box::new(AtomicUsize::new(0)));
    let bytes = Box::leak(vec![0u8; len].into_boxed_slice());
    let ptr = NonNull::from(bytes).cast::<u8>();
    // SAFETY: the bytes are leaked, this buffer's alone; `COUNTED` frees them once, from
    // any thread.
    let buf = unsafe { BufPtr::from_raw_parts(ptr, len, counter as *const _ as usize, &COUNTED) };
    (buf, counter)
}

/// A buffer dropped unconverted gives its bytes back, once.
#[test]
fn a_buffer_dropped_unconverted_is_released_once() {
    let (buf, releases) = counted(8);
    assert_eq!(buf.len(), 8);
    drop(buf);
    assert_eq!(releases.load(Ordering::Relaxed), 1);
}

/// Taking the parts back releases nothing: whoever took them owns the bytes.
#[test]
fn into_raw_parts_releases_nothing() {
    let (buf, releases) = counted(4);
    let (ptr, len, id) = buf.into_raw_parts();
    assert_eq!(len, 4);
    assert_eq!(id, releases as *const _ as usize);
    assert_eq!(releases.load(Ordering::Relaxed), 0);
    // Give them back as the allocator would.
    // SAFETY: the parts just taken, released once.
    unsafe { (COUNTED.release)(ptr, len, id) };
    assert_eq!(releases.load(Ordering::Relaxed), 1);
}

/// What's written through `as_mut` is what `as_ref` reads.
#[test]
fn writes_are_read_back() {
    let (mut buf, _) = counted(3);
    buf.as_mut().copy_from_slice(b"abc");
    assert_eq!(buf.as_ref(), b"abc");
}

/// A box goes in and comes back out whole, an empty one included.
#[test]
fn a_box_comes_back_out() {
    for bytes in [b"data".to_vec(), Vec::new()] {
        let buf = BufPtr::from_box(bytes.clone().into_boxed_slice());
        assert_eq!(buf.len(), bytes.len());
        assert_eq!(buf.is_empty(), bytes.is_empty());
        assert_eq!(&*buf.into_box().expect("a box"), &bytes[..]);
    }
}

/// A buffer another allocator made isn't taken for a box, and is left whole.
#[test]
fn into_box_refuses_another_allocators_buffer() {
    let (buf, releases) = counted(2);
    let buf = buf.into_box().expect_err("not a box");
    assert_eq!(releases.load(Ordering::Relaxed), 0);
    drop(buf);
    assert_eq!(releases.load(Ordering::Relaxed), 1);
}

/// A buffer crosses threads, and is released on the one it's dropped on.
#[test]
fn a_buffer_crosses_threads() {
    fn send<T: Send>() {}
    send::<BufPtr>();
    let (buf, releases) = counted(16);
    std::thread::spawn(move || drop(buf))
        .join()
        .expect("the dropping thread");
    assert_eq!(releases.load(Ordering::Relaxed), 1);
}

/// Fills a heap buffer of `len` bytes with `0, 1, 2, …` and keeps `range` of it.
///
/// # Arguments
///
/// * `len` - The buffer's length.
/// * `range` - What to keep.
///
/// # Returns
///
/// The kept buffer.
fn filled(len: usize, range: Range<usize>) -> BoxBuf {
    let mut buf = HeapAllocator.alloc(len).expect("room");
    assert_eq!(buf.len(), len, "exactly the length asked for");
    assert!(buf.as_ref().iter().all(|&b| b == 0), "zeroed");
    for (i, b) in buf.as_mut().iter_mut().enumerate() {
        *b = i as u8;
    }
    HeapAllocator::into_buf(buf, range)
}

/// `into_buf` keeps exactly its range: the whole buffer, a part in the middle, or
/// nothing.
#[test]
fn into_buf_keeps_exactly_its_range() {
    assert_eq!(filled(6, 0..6).as_ref(), [0, 1, 2, 3, 4, 5]);
    assert_eq!(filled(6, 2..5).as_ref(), [2, 3, 4]);
    assert!(filled(6, 3..3).as_ref().is_empty());
    assert!(filled(6, 6..6).as_ref().is_empty());
}

/// An empty payload gets an empty buffer.
#[test]
fn an_empty_payload_gets_an_empty_buffer() {
    assert!(filled(0, 0..0).as_ref().is_empty());
}

/// Keeping a range past the buffer's end panics.
#[test]
#[should_panic(expected = "range end index 5 out of range")]
fn into_buf_past_the_end_panics() {
    let _ = filled(4, 0..5);
}

/// A buffer another allocator made isn't one of the heap's: a bug, which panics.
#[test]
#[should_panic(expected = "a HeapAllocator buffer is a box")]
fn into_buf_of_another_allocators_buffer_panics() {
    let (buf, _) = counted(4);
    let _ = HeapAllocator::into_buf(buf, 0..4);
}

/// What the heap can't reserve is an error naming the length, not an abort.
#[test]
fn what_cannot_be_allocated_is_an_error() {
    for len in [usize::MAX, isize::MAX as usize + 1] {
        assert_eq!(HeapAllocator.alloc(len).err(), Some(AllocError::new(len)));
    }
}

/// An event read from a heap buffer crosses threads.
#[test]
fn events_cross_threads() {
    let account = v1::Event {
        payload: Some(v1::event::Payload::Account(v1::Account {
            data: b"far".to_vec(),
            pubkey: vec![1; 32],
            owner: vec![2; 32],
            ..v1::Account::default()
        })),
    }
    .encode_to_vec();
    let mut buf = HeapAllocator.alloc(account.len() + 2).expect("room");
    buf.as_mut()[2..].copy_from_slice(&account);
    let event =
        excelsior_protoview::Event::parse(HeapAllocator::into_buf(buf, 2..account.len() + 2))
            .expect("an event");
    let data = std::thread::spawn(move || match event.payload() {
        Some(excelsior_protoview::event::Payload::Account(account)) => account.data().to_vec(),
        other => panic!("expected an account, got {other:?}"),
    })
    .join()
    .expect("the event's thread");
    assert_eq!(data, b"far");
}

/// The allocator and its buffers are [`Send`] and [`Sync`].
#[test]
fn the_allocator_and_its_buffers_are_send_and_sync() {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<HeapAllocator>();
    send_sync::<BoxBuf>();
}

/// The error says how much was asked for.
#[test]
fn an_alloc_error_names_the_length() {
    let error = AllocError::new(4096);
    assert_eq!(error.requested(), 4096);
    assert_eq!(error.to_string(), "no room for a payload of 4096 bytes");
}

/// The heap allocator is named `heap`.
#[test]
fn the_heap_allocator_is_named_heap() {
    assert_eq!(HeapAllocator.name(), "heap");
}
