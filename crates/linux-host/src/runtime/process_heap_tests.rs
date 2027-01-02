// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `process_heap.rs`.

use super::*;

#[test]
fn process_heap_pool_alloc_size_free_reuse_and_rejects_double_free() {
    let mut pool = ProcessHeapPool::new();
    let Some(p1) = pool.alloc(24, true) else {
        panic!("expected slab alloc");
    };
    assert_eq!(p1.as_ptr().addr() % 16, 0);
    // SAFETY: `p1` baru dialokasikan dari `pool`.
    assert_eq!(unsafe { pool.size(p1.as_ptr()) }, Some(24));
    // SAFETY: `p1` valid sepanjang 24 byte dan `zero_init = true`.
    unsafe {
        assert_eq!(core::slice::from_raw_parts(p1.as_ptr(), 24), &[0u8; 24]);
        p1.as_ptr().write(0xA5);
    }

    // SAFETY: `p1` blok slab hidup milik `pool` (tetap terpetakan sesudah `free`).
    unsafe {
        assert!(pool.free(p1.as_ptr()));
        assert!(!pool.free(p1.as_ptr()), "double free must be rejected");
        assert_eq!(pool.size(p1.as_ptr()), None);
    }

    let Some(p2) = pool.alloc(32, true) else {
        panic!("expected reused slab alloc");
    };
    assert_eq!(p2, p1, "freelist should reuse freed slot in O(1)");
    // SAFETY: `zero_init = true` wajib membersihkan byte lama `0xA5`.
    unsafe {
        assert_eq!(p2.as_ptr().read(), 0);
        assert_eq!(pool.size(p2.as_ptr()), Some(32));
        assert!(pool.free(p2.as_ptr()));
    }
}

#[test]
fn process_heap_pool_realloc_in_place_grow_and_large_block_lifecycle() {
    let mut pool = ProcessHeapPool::new();
    let Some(p) = pool.alloc(20, false) else {
        panic!("alloc 20 failed");
    };
    // SAFETY: `p` valid sepanjang 20 byte.
    unsafe {
        core::ptr::write_bytes(p.as_ptr(), 0x5A, 20);
    }

    // SAFETY: `p` baru dialokasikan dari `pool`.
    let Some(p_same) = (unsafe { pool.realloc(p.as_ptr(), 30, true) }) else {
        panic!("in-place realloc failed");
    };
    assert_eq!(p_same, p);
    // SAFETY: `p_same` hidup dan valid sepanjang 30 byte.
    unsafe {
        assert_eq!(pool.size(p_same.as_ptr()), Some(30));
        let slice = core::slice::from_raw_parts(p_same.as_ptr(), 30);
        assert!(slice[..20].iter().all(|&b| b == 0x5A));
        assert!(slice[20..].iter().all(|&b| b == 0));
    }

    // SAFETY: `p_same` hidup dan dimiliki oleh `pool`.
    let Some(p_big) = (unsafe { pool.realloc(p_same.as_ptr(), 64 * 1024, true) }) else {
        panic!("large realloc failed");
    };
    // SAFETY: `p_big` hidup sepanjang 64 KiB; 20 byte awal wajib utuh dan byte 30..64K nol.
    unsafe {
        assert_eq!(pool.size(p_big.as_ptr()), Some(64 * 1024));
        assert_eq!(p_big.as_ptr().read(), 0x5A);
        assert_eq!(p_big.as_ptr().add(30).read(), 0);
        assert_eq!(p_big.as_ptr().add(64 * 1024 - 1).read(), 0);
        assert!(pool.free(p_big.as_ptr()));
    }
}

#[test]
fn process_heap_pool_256kb_slab_reuses_slots_and_detached_large_unmaps_cleanly() {
    let mut pool = ProcessHeapPool::new();
    assert!(ProcessHeapPool::is_slab_size(256 * 1024));
    assert!(!ProcessHeapPool::is_slab_size(512 * 1024));

    // Alokasi 64 KiB dan 256 KiB wajib masuk freelist slab (O(1) reuse tanpa munmap).
    let Some(p64a) = pool.alloc(65_536, false) else {
        panic!("64KiB slab alloc failed");
    };
    // SAFETY: `p64a` dimiliki oleh `pool`.
    let (ok, unmap) = unsafe { pool.free_detached(p64a.as_ptr()) };
    assert!(ok);
    assert!(unmap.is_none(), "64KiB slab must stay pooled without munmap");
    let Some(p64b) = pool.alloc(65_536, false) else {
        panic!("64KiB slab reuse failed");
    };
    assert_eq!(p64b, p64a, "64KiB slab slot must be reused");
    // SAFETY: `p64b` dimiliki oleh `pool`.
    assert!(unsafe { pool.free(p64b.as_ptr()) });

    // Alokasi besar 512 KiB melalui jalur detached (sys_mmap/sys_munmap di luar kunci).
    let Some((hdr, ptr)) = ProcessHeapPool::alloc_large_detached(512 * 1024) else {
        panic!("detached large alloc failed");
    };
    // SAFETY: `hdr` baru dibuat oleh `alloc_large_detached`.
    unsafe {
        pool.attach_large(hdr);
        assert_eq!(pool.size(ptr.as_ptr()), Some(512 * 1024));
        let (freed, pending_unmap) = pool.free_detached(ptr.as_ptr());
        assert!(freed);
        let Some((base, len)) = pending_unmap else {
            panic!("512KiB large free must return deferred munmap region");
        };
        assert!(len.get() >= 512 * 1024);
        let _ = sys_munmap(base, len);
    }
}

#[test]
fn process_heap_pool_range_index_tracks_many_slabs_and_large_blocks() {
    let mut pool = ProcessHeapPool::new();
    let mut large_ptrs = [core::ptr::null_mut::<u8>(); 16];
    for slot in &mut large_ptrs {
        let Some((hdr, p)) = ProcessHeapPool::alloc_large_detached(512 * 1024) else {
            panic!("large alloc failed");
        };
        // SAFETY: `hdr` baru dibuat oleh `alloc_large_detached`.
        unsafe { pool.attach_large(hdr) };
        *slot = p.as_ptr();
    }
    let Some(slab_ptr) = pool.alloc(64, false) else {
        panic!("slab alloc failed");
    };
    assert!(pool.owns_pointer(slab_ptr.as_ptr()));
    assert!(pool.contains_pointer(slab_ptr.as_ptr()));
    assert!(!pool.contains_pointer(slab_ptr.as_ptr().wrapping_sub(16)));
    for &lp in &large_ptrs {
        assert!(pool.owns_pointer(lp));
        assert!(pool.contains_pointer(lp));
        assert!(pool.contains_pointer(lp.wrapping_add(128 * 1024)));
        assert!(!pool.owns_pointer(lp.wrapping_add(16)));
        assert!(!pool.contains_pointer(lp.wrapping_sub(16)));
    }
    // Bebaskan separuh blok besar dan pastikan terhapus dari `large_ranges`.
    for &lp in &large_ptrs[..8] {
        // SAFETY: `lp` baru dialokasikan dari `pool`.
        assert!(unsafe { pool.free(lp) });
        assert!(!pool.owns_pointer(lp));
        assert!(!pool.contains_pointer(lp));
    }
    for &lp in &large_ptrs[8..] {
        assert!(pool.owns_pointer(lp));
        // SAFETY: `lp` masih hidup di `pool`.
        assert!(unsafe { pool.free(lp) });
    }
    // SAFETY: `slab_ptr` masih hidup di `pool`.
    assert!(unsafe { pool.free(slab_ptr.as_ptr()) });
}
