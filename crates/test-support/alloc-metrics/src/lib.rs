//! Allocation instrumentation for examples and fuzz tests only. The production
//! crates forbid unsafe code, including in their test and example targets.
#![deny(unsafe_code, unsafe_op_in_unsafe_fn)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

thread_local! {
    // Const, non-dropping TLS keeps the allocator path free of allocation.
    static LIVE_AND_PEAK: Cell<(usize, usize)> = const { Cell::new((0, 0)) };
}

/// Install exactly one of these as the global allocator of a test binary.
pub struct Meter<const TRACK_PEAK: bool> {
    enabled: AtomicBool,
    calls: AtomicU64,
    bytes: AtomicU64,
}

/// Count gross requests across threads. Reallocations count the entire new size.
pub type Totals = Meter<false>;
/// Track per-thread live bytes. Reallocations contribute only the change in size.
pub type ThreadPeak = Meter<true>;

impl<const TRACK_PEAK: bool> Default for Meter<TRACK_PEAK> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const TRACK_PEAK: bool> Meter<TRACK_PEAK> {
    pub const fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            calls: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
        }
    }

    #[inline]
    fn record(&self, old: usize, new: usize) {
        if TRACK_PEAK {
            // A different thread may have allocated the freed memory. Never
            // panic on counter underflow, overflow or thread teardown.
            let _ = LIVE_AND_PEAK.try_with(|state| {
                let (live, peak) = state.get();
                let next = if new >= old {
                    live.saturating_add(new - old)
                } else {
                    live.saturating_sub(old - new)
                };
                state.set((next, peak.max(next)));
            });
        } else if new != 0 && self.enabled.load(Relaxed) {
            self.calls.fetch_add(1, Relaxed);
            self.bytes.fetch_add(new as u64, Relaxed);
        }
    }
}

impl Totals {
    pub fn reset(&self) {
        self.calls.store(0, Relaxed);
        self.bytes.store(0, Relaxed);
    }

    pub fn enable(&self, enabled: bool) {
        self.enabled.store(enabled, Relaxed);
    }

    pub fn bytes(&self) -> u64 {
        self.bytes.load(Relaxed)
    }

    pub fn calls(&self) -> u64 {
        self.calls.load(Relaxed)
    }
}

impl ThreadPeak {
    pub fn peak_during<R>(&self, f: impl FnOnce() -> R) -> (R, usize) {
        let (base, previous) = LIVE_AND_PEAK.with(Cell::get);
        LIVE_AND_PEAK.with(|s| s.set((base, base)));
        let value = f();
        let (live, peak) = LIVE_AND_PEAK.with(Cell::get);
        LIVE_AND_PEAK.with(|s| s.set((live, previous.max(peak))));
        (value, peak.saturating_sub(base))
    }
}

// SAFETY: Every allocation operation delegates to the same System allocator.
// We pass the original layout, pointer and size through unchanged, never
// dereference the pointer, and keep the accounting non-allocating and infallible.
#[allow(unsafe_code)]
unsafe impl<const TRACK_PEAK: bool> GlobalAlloc for Meter<TRACK_PEAK> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !TRACK_PEAK || !ptr.is_null() {
            self.record(0, layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !TRACK_PEAK || !ptr.is_null() {
            self.record(0, layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if TRACK_PEAK {
            self.record(layout.size(), 0);
        }
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let next = unsafe { System.realloc(ptr, layout, size) };
        if !TRACK_PEAK || !next.is_null() {
            self.record(layout.size(), size);
        }
        next
    }
}
