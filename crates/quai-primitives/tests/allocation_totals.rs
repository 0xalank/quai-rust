//! Check the same request accounting used by the offline profilers.
use quai_alloc_metrics::Totals;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: Totals = Totals::new();

#[test]
fn gross_bytes_count_reallocations_at_full_size_and_reset_between_cases() {
    ALLOCATOR.enable(true);
    let mut data = black_box(vec![0u8; 1024]);
    data.reserve_exact(3072);
    black_box(&data);
    ALLOCATOR.enable(false);
    assert!(ALLOCATOR.calls() >= 2);
    assert!(ALLOCATOR.bytes() >= 1024 + 4096);
    ALLOCATOR.reset();
    drop(black_box(vec![0u8; 512]));
    assert_eq!((ALLOCATOR.calls(), ALLOCATOR.bytes()), (0, 0));
}
