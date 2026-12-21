//! Loom models of [`Requests`]: no request is ever lost, and no entry slot is ever served from
//! a link a later push overwrote.

use loom::{sync::Arc, thread};

use super::*;

/// Two threads ask different bits of one entry slot while the IO thread drains: every bit is
/// served, by this drain or the next.
#[test]
fn bits_racing_a_drain_are_never_lost() {
    loom::model(|| {
        let requests = Arc::new(Requests::new(2));
        let threads: Vec<_> = [0b01, 0b10]
            .into_iter()
            .map(|bit| {
                let requests = Arc::clone(&requests);
                thread::spawn(move || {
                    requests.request(0, bit);
                })
            })
            .collect();
        let mut request_bits = 0;
        requests.drain(|entry_slot, served| {
            assert_eq!(entry_slot, 0);
            request_bits |= served;
        });
        for thread in threads {
            thread.join().expect("a requester");
        }
        requests.drain(|_, served| request_bits |= served);
        assert_eq!(request_bits, 0b11);
    });
}

/// Two entry slots pushed from two threads while the IO thread drains: each is served, once
/// per queueing, and the stack ends empty.
#[test]
fn slots_racing_a_drain_are_each_served() {
    loom::model(|| {
        let requests = Arc::new(Requests::new(2));
        let threads: Vec<_> = [0, 1]
            .into_iter()
            .map(|entry_slot| {
                let requests = Arc::clone(&requests);
                thread::spawn(move || {
                    requests.request(entry_slot, 1);
                })
            })
            .collect();
        let mut seen = [0; 2];
        requests.drain(|entry_slot, _| seen[entry_slot as usize] += 1);
        for thread in threads {
            thread.join().expect("a requester");
        }
        requests.drain(|entry_slot, _| seen[entry_slot as usize] += 1);
        assert_eq!(seen, [1, 1]);
        assert_eq!(requests.drain(|_, _| {}), 0);
    });
}
