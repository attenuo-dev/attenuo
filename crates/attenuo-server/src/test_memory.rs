//! What a piece of code takes in memory, for the tests of this crate: counted in the bytes its
//! own thread holds of the allocator, so that the tests which run beside it do not count.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    /// The bytes this thread asked for and has not given back. Below zero on a thread that gives
    /// back what others asked for.
    static HELD: Cell<i64> = const { Cell::new(0) };
    /// The most [`HELD`] was since [`measure`] began.
    static PEAK: Cell<i64> = const { Cell::new(0) };
}

/// The system allocator, with the count of each thread.
struct Counting;

fn add(bytes: i64) {
    // Not counted while the thread ends.
    let _ = HELD.try_with(|held| {
        held.set(held.get().wrapping_add(bytes));
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(held.get())));
    });
}

fn size(bytes: usize) -> i64 {
    i64::try_from(bytes).unwrap_or(i64::MAX)
}

// SAFETY: every call goes to `System` with the arguments it came with.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        add(size(layout.size()));
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        add(size(layout.size()));
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        add(size(new) - size(layout.size()));
        unsafe { System.realloc(ptr, layout, new) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        add(-size(layout.size()));
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// What `f` returned, the most bytes it held at one time, and the bytes it left behind, its
/// result included. What other threads do for it is not counted.
pub(crate) fn measure<R>(f: impl FnOnce() -> R) -> (R, u64, u64) {
    let before = HELD.with(Cell::get);
    PEAK.with(|peak| peak.set(before));
    let out = f();
    let since = |now: i64| u64::try_from(now - before).unwrap_or(0);
    (
        out,
        since(PEAK.with(Cell::get)),
        since(HELD.with(Cell::get)),
    )
}

#[cfg(test)]
mod tests {
    use super::measure;

    #[test]
    fn what_is_held_and_the_most_of_it_are_counted() {
        let (kept, peak, held) = measure(|| {
            drop(vec![0_u8; 3_000_000]);
            let mut kept = Vec::with_capacity(10);
            kept.extend_from_slice(&[1_u8; 1_000_000]);
            kept
        });
        assert_eq!(kept.len(), 1_000_000);
        assert!((3_000_000..3_100_000).contains(&peak), "{peak}");
        assert!((1_000_000..1_100_000).contains(&held), "{held}");
    }
}
