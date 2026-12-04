//! Every byte a wiped value frees is zero when the allocator gets it back.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use glomar::zeroize::{Zeroize, Zeroizing};

struct Checking;

thread_local! {
    static ARMED: Cell<bool> = const { Cell::new(false) };
    static DIRTY: Cell<bool> = const { Cell::new(false) };
}

#[allow(unsafe_code, reason = "a global allocator that inspects what it frees")]
// SAFETY: forwards to `System`, only reading a block before freeing it.
unsafe impl GlobalAlloc for Checking {
    #[allow(unsafe_code, reason = "the trait's signature")]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        #[allow(unsafe_code, reason = "forwards the caller's contract")]
        // SAFETY: the caller's contract, passed on.
        let ptr = unsafe { System.alloc(layout) };
        ptr
    }

    #[allow(unsafe_code, reason = "the trait's signature")]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if ARMED.with(Cell::get) {
            #[allow(unsafe_code, reason = "reads the block about to be freed")]
            // SAFETY: `ptr` is a live block of `layout.size()` bytes until freed below.
            let block = unsafe { std::slice::from_raw_parts(ptr, layout.size()) };
            if block.iter().any(|&byte| byte != 0) {
                DIRTY.with(|dirty| dirty.set(true));
            }
        }
        #[allow(unsafe_code, reason = "forwards the caller's contract")]
        // SAFETY: the caller's contract, passed on.
        unsafe {
            System.dealloc(ptr, layout);
        }
    }
}

#[global_allocator]
static ALLOCATOR: Checking = Checking;

/// Drops `value`: were all the blocks it freed zero?
fn frees_only_zeros<T>(value: T) -> bool {
    DIRTY.with(|dirty| dirty.set(false));
    ARMED.with(|armed| armed.set(true));
    drop(value);
    ARMED.with(|armed| armed.set(false));
    !DIRTY.with(Cell::get)
}

fn random_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random::<u8>() | 1).collect()
}

#[test]
fn wiped_values_free_only_zeros() {
    let mut boxed = Box::new(Zeroizing::<[u8; 64]>::zeroed());
    boxed.copy_from_slice(&random_bytes(64));
    assert!(frees_only_zeros(boxed), "Box<Zeroizing<[u8; 64]>>");

    // Spare capacity that once held secret bytes, then was truncated off.
    let mut bytes = Zeroizing::new(Vec::with_capacity(256));
    bytes.extend_from_slice(&random_bytes(200));
    bytes.truncate(rand::random_range(0..200));
    assert!(frees_only_zeros(bytes), "Zeroizing<Vec<u8>>");

    // Wider elements: the spare capacity is zeroed as bytes, all of them.
    let mut words = Zeroizing::new(Vec::with_capacity(32));
    words.extend((0..24).map(|_| rand::random::<u64>() | 1));
    words.truncate(rand::random_range(0..24));
    assert!(frees_only_zeros(words), "Zeroizing<Vec<u64>>");

    let mut password = Zeroizing::new(String::with_capacity(64));
    password.extend(random_bytes(40).iter().map(|&byte| char::from(byte & 0x7f)));
    password.truncate(10);
    assert!(frees_only_zeros(password), "Zeroizing<String>");

    let nested = Zeroizing::new((0..8).map(|_| random_bytes(48)).collect::<Vec<_>>());
    assert!(frees_only_zeros(nested), "Zeroizing<Vec<Vec<u8>>>");

    let mut slot = Zeroizing::new(Some(random_bytes(32)));
    slot.zeroize();
    *slot = Some(random_bytes(32));
    assert!(frees_only_zeros(slot), "Zeroizing<Option<Vec<u8>>>");
}
