// Copyright (c) budicuy by dolphin developer 2026
//! Allocator heap global minimal berbasis `mmap` Linux dengan strict provenance.

use core::alloc::{GlobalAlloc, Layout};
use core::num::NonZeroUsize;
use core::ptr::NonNull;

use crate::platform::syscall::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, sys_mmap, sys_munmap};

const PAGE_SIZE: usize = 4096;
const MIN_ALIGNMENT: usize = 16;

#[repr(C)]
struct AllocationHeader {
    map_base: NonNull<u8>,
    map_len: NonZeroUsize,
}

const _: () = assert!(core::mem::size_of::<AllocationHeader>() == 16);

fn align_up_checked(value: usize, align: usize) -> Option<usize> {
    if !align.is_power_of_two() {
        return None;
    }
    let mask = align.checked_sub(1)?;
    value.checked_add(mask).map(|v| v & !mask)
}

/// MmapAllocator - Allocator `#![no_std]` berbasis `mmap` / `munmap` tanpa `libc`.
#[derive(Clone, Copy, Debug, Default)]
pub struct MmapAllocator;

impl MmapAllocator {
    /// new - Membuat instance `MmapAllocator` untuk digunakan sebagai `#[global_allocator]`.
    ///
    /// # Returns
    /// Instance `MmapAllocator` stateless.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn new() -> Self {
        Self
    }
}

// SAFETY: Setiap blok memori berasal dari pemetaan `mmap` independen yang menyimpan
// `AllocationHeader` (base + len asli) tepat sebelum pointer pengguna, sehingga
// `dealloc` selalu melepas provenance asli `map_base` tanpa aliasing atau UB.
unsafe impl GlobalAlloc for MmapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() == 0 {
            return core::ptr::without_provenance_mut(layout.align());
        }

        let header_size = core::mem::size_of::<AllocationHeader>();
        let align = layout.align().max(MIN_ALIGNMENT);
        let Some(required) = header_size
            .checked_add(align)
            .and_then(|v| v.checked_add(layout.size()))
            .and_then(|v| align_up_checked(v, PAGE_SIZE))
            .and_then(NonZeroUsize::new)
        else {
            return core::ptr::null_mut();
        };

        let Ok(map_base) = sys_mmap(
            None,
            required,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) else {
            return core::ptr::null_mut();
        };

        // SAFETY: `required` cukup besar untuk menampung `header_size + align + layout.size()`.
        let after_header = unsafe { map_base.byte_add(header_size) };
        let pad = after_header.as_ptr().align_offset(align);
        if pad == usize::MAX {
            let _ = sys_munmap(map_base, required);
            return core::ptr::null_mut();
        }
        // SAFETY: `pad < align`, sehingga rentang hingga `user_ptr + layout.size()` tetap dalam pemetaan.
        let user_ptr = unsafe { after_header.byte_add(pad) };
        // SAFETY: `user_ptr - header_size >= map_base`, selaras 8-byte untuk `AllocationHeader`.
        let header_ptr = unsafe { user_ptr.byte_sub(header_size).cast::<AllocationHeader>() };
        // SAFETY: `header_ptr` unik dan writable di dalam pemetaan baru.
        unsafe {
            header_ptr.as_ptr().write(AllocationHeader {
                map_base,
                map_len: required,
            });
        }

        user_ptr.as_ptr()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if layout.size() == 0 || ptr.is_null() {
            return;
        }
        let header_size = core::mem::size_of::<AllocationHeader>();
        // SAFETY: `ptr` berasal dari `alloc`, sehingga `AllocationHeader` berada tepat di `ptr - header_size`.
        let header = unsafe {
            ptr.byte_sub(header_size)
                .cast::<AllocationHeader>()
                .read()
        };
        let _ = sys_munmap(header.map_base, header.map_len);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if new_size == 0 {
            // SAFETY: Pemanggil menyerahkan kepemilikan `ptr` untuk dilepas.
            unsafe { self.dealloc(ptr, layout) };
            return core::ptr::without_provenance_mut(layout.align());
        }
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return core::ptr::null_mut();
        };
        // SAFETY: `new_layout` valid dan non-nol.
        let new_ptr = unsafe { self.alloc(new_layout) };
        if new_ptr.is_null() {
            return core::ptr::null_mut();
        }
        let copy_len = layout.size().min(new_size);
        if copy_len > 0 {
            // SAFETY: Kedua buffer tidak saling tumpang tindih dan berukuran minimal `copy_len`.
            unsafe {
                core::ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
            }
        }
        // SAFETY: Isi lama sudah disalin ke `new_ptr`.
        unsafe { self.dealloc(ptr, layout) };
        new_ptr
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmap_allocator_alloc_write_realloc_and_dealloc_preserves_data() {
        let allocator = MmapAllocator::new();
        let Ok(initial_layout) = Layout::from_size_align(64, 8) else {
            panic!("invalid initial layout");
        };
        // SAFETY: `initial_layout` valid dan non-nol.
        let ptr = unsafe { allocator.alloc(initial_layout) };
        assert!(!ptr.is_null());

        // SAFETY: `ptr` valid sepanjang 64 byte.
        unsafe {
            for index in 0..64usize {
                ptr.add(index).write(u8::try_from(index).unwrap_or(0));
            }
        }

        // SAFETY: `ptr` berasal dari `allocator` dengan `initial_layout`.
        let grown = unsafe { allocator.realloc(ptr, initial_layout, 8192) };
        assert!(!grown.is_null());
        // SAFETY: 64 byte awal wajib tetap utuh setelah `realloc`.
        unsafe {
            for index in 0..64usize {
                assert_eq!(grown.add(index).read(), u8::try_from(index).unwrap_or(0));
            }
        }

        let Ok(grown_layout) = Layout::from_size_align(8192, 8) else {
            panic!("invalid grown layout");
        };
        // SAFETY: `grown` berasal dari `allocator` dengan `grown_layout`.
        let shrunk = unsafe { allocator.realloc(grown, grown_layout, 32) };
        assert!(!shrunk.is_null());
        // SAFETY: 32 byte awal wajib tetap utuh setelah pengecilan.
        unsafe {
            for index in 0..32usize {
                assert_eq!(shrunk.add(index).read(), u8::try_from(index).unwrap_or(0));
            }
        }

        let Ok(shrunk_layout) = Layout::from_size_align(32, 8) else {
            panic!("invalid shrunk layout");
        };
        // SAFETY: `shrunk` valid untuk dilepas sekali.
        unsafe { allocator.dealloc(shrunk, shrunk_layout) };
    }

    #[test]
    fn mmap_allocator_high_alignment_returns_aligned_pointer() {
        let allocator = MmapAllocator::new();
        for align in [64usize, 4096usize] {
            let Ok(layout) = Layout::from_size_align(128, align) else {
                panic!("invalid layout for alignment {align}");
            };
            // SAFETY: `layout` valid dan non-nol.
            let ptr = unsafe { allocator.alloc(layout) };
            assert!(!ptr.is_null());
            assert_eq!(ptr.addr() % align, 0);
            // SAFETY: `ptr` valid untuk dilepas sekali.
            unsafe { allocator.dealloc(ptr, layout) };
        }
    }
}
