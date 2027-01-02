// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `virtual_memory.rs`.

use super::*;

#[test]
fn virtual_memory_reserve_commit_protect_decommit_release_lifecycle() {
    let mut tracker = VirtualMemoryTracker::new();
    let base = 0x1000_0000u64;
    assert_eq!(
        tracker.reserve(base, 0x4000, MemoryProtection::ReadWrite),
        Ok(())
    );
    assert_eq!(
        tracker.query(base).state,
        MemoryState::Reserve.to_win32_flags()
    );
    assert_eq!(tracker.query(base).region_size, 0x4000);

    let mid = base + 0x1000;
    assert_eq!(
        tracker.commit(mid, 0x1000, MemoryProtection::ReadWrite),
        Ok((mid, 0x1000))
    );
    assert_eq!(
        tracker.protect(mid, 0x1000, MemoryProtection::ReadOnly),
        Ok((mid, 0x1000, MemoryProtection::ReadWrite))
    );

    let info_head = tracker.query(base);
    assert_eq!(info_head.state, MemoryState::Reserve.to_win32_flags());
    assert_eq!(info_head.region_size, 0x1000);
    let info_mid = tracker.query(mid);
    assert_eq!(info_mid.state, MemoryState::Commit.to_win32_flags());
    assert_eq!(info_mid.protect, MemoryProtection::ReadOnly.to_win32_flags());
    assert_eq!(info_mid.region_size, 0x1000);
    let info_tail = tracker.query(base + 0x2000);
    assert_eq!(info_tail.state, MemoryState::Reserve.to_win32_flags());
    assert_eq!(info_tail.region_size, 0x2000);

    assert_eq!(tracker.decommit(mid, 0x1000), Ok((mid, 0x1000)));
    assert_eq!(
        tracker.query(base).state,
        MemoryState::Reserve.to_win32_flags()
    );
    assert_eq!(tracker.query(base).region_size, 0x4000);
    assert_eq!(tracker.release(base), Ok(0x4000));
    assert_eq!(
        tracker.query(base).state,
        MemoryState::Free.to_win32_flags()
    );
}

#[test]
fn virtual_memory_rejects_misaligned_release_overlap_and_unreserved_commit() {
    let mut tracker = VirtualMemoryTracker::new();
    assert_eq!(
        tracker.reserve(0x2000_0000, 0x4000, MemoryProtection::ReadWrite),
        Ok(())
    );
    assert_eq!(
        tracker.reserve(0x2000_2000, 0x2000, MemoryProtection::ReadWrite),
        Err(VirtualMemoryError::Overlap)
    );
    assert_eq!(
        tracker.release(0x2000_1000),
        Err(VirtualMemoryError::InvalidAddress)
    );
    assert_eq!(
        tracker.commit(0x3000_0000, 0x1000, MemoryProtection::ReadWrite),
        Err(VirtualMemoryError::NotReserved)
    );
    assert_eq!(
        tracker.reserve(0x2000_5001, 0x1000, MemoryProtection::ReadWrite),
        Err(VirtualMemoryError::InvalidRange)
    );
    assert_eq!(
        tracker.reserve(0x2001_0000, 0, MemoryProtection::ReadWrite),
        Err(VirtualMemoryError::InvalidRange)
    );
}

#[test]
fn virtual_memory_coalesces_adjacent_matching_regions_and_spills_inline() {
    let mut tracker = VirtualMemoryTracker::new();
    for idx in 0u64..40 {
        let addr = 0x4000_0000 + idx * 0x10000;
        assert_eq!(
            tracker.reserve(addr, 0x2000, MemoryProtection::ReadWrite),
            Ok(())
        );
        assert_eq!(
            tracker.commit(addr, 0x1000, MemoryProtection::ReadWrite),
            Ok((addr, 0x1000))
        );
        assert_eq!(
            tracker.commit(addr + 0x1000, 0x1000, MemoryProtection::ReadWrite),
            Ok((addr + 0x1000, 0x1000))
        );
        let info = tracker.query(addr);
        assert_eq!(info.state, MemoryState::Commit.to_win32_flags());
        assert_eq!(info.region_size, 0x2000);
    }
    assert_eq!(tracker.allocations_bases().len(), 40);
}

#[test]
fn virtual_memory_query_reports_non_zero_free_gap_and_interior_remaining_size() {
    let mut tracker = VirtualMemoryTracker::new();
    let base = 0x2000_0000u64;
    assert_eq!(
        tracker.reserve(base, 0x4000, MemoryProtection::ReadWrite),
        Ok(())
    );
    // Query interior address: BaseAddress = page_addr, RegionSize = remaining tail.
    let interior = tracker.query(base + 0x1234);
    assert_eq!(interior.base_address, base + 0x1000);
    assert_eq!(interior.allocation_base, base);
    assert_eq!(interior.region_size, 0x3000);

    // Query free gap before allocation: RegionSize must span cleanly up to `base`.
    let before = tracker.query(0x1000_0000);
    assert_eq!(before.state, MemoryState::Free.to_win32_flags());
    assert_eq!(before.base_address, 0x1000_0000);
    assert_eq!(before.region_size, base - 0x1000_0000);

    // Query free space after all allocations: RegionSize must be non-zero up to user-space limit.
    let after = tracker.query(base + 0x4000);
    assert_eq!(after.state, MemoryState::Free.to_win32_flags());
    assert!(after.region_size > 0);
}
