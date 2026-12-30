// Copyright (c) budicuy by dolphin developer 2026
//! Allocator heap proses Windows (`HeapAlloc`/`HeapFree`/`HeapReAlloc`/`HeapSize`) berbasis slab freelist `O(1)` bebas `alloc`.

use core::num::NonZeroUsize;
use core::ptr::NonNull;

use crate::platform::syscall::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, sys_mmap, sys_munmap};

const SLAB_HEADER_SIZE: usize = 16;
const LARGE_HEADER_SIZE: usize = 32;
const CHUNK_HEADER_SIZE: usize = 16;
const PAGE_SIZE: usize = 4096;
const SLAB_CHUNK_SIZE: usize = 256 * 1024;
const LARGE_SLAB_CHUNK_SIZE: usize = 2 * 1024 * 1024;
const MAGIC_MASK: u64 = !0xFFu64;
const LIVE_SLAB_MAGIC: u64 = 0x5736_3453_4C41_4200;
const LIVE_LARGE_MAGIC: u64 = 0x5736_344C_4152_47FF;
const FREED_MAGIC: u64 = 0x4652_4545_4845_4150;
const CLASS_COUNT: usize = 14;
const MAX_SLAB_PAYLOAD_SIZE: usize = 262_144;
const CLASS_PAYLOAD_SIZES: [usize; CLASS_COUNT] = [
    32, 64, 128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131_072, 262_144,
];

#[repr(C)]
#[derive(Clone, Copy)]
struct SlabHeader {
    magic_and_class: u64,
    requested_size: u64,
}

const _: () = assert!(core::mem::size_of::<SlabHeader>() == SLAB_HEADER_SIZE);

/// LargeHeader - Header blok alokasi besar (> 256 KiB) berbasis `mmap` terpisah.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LargeHeader {
    prev: *mut LargeHeader,
    next: *mut LargeHeader,
    magic_and_tag: u64,
    requested_size: u64,
}

const _: () = assert!(core::mem::size_of::<LargeHeader>() == LARGE_HEADER_SIZE);

#[repr(C)]
#[derive(Clone, Copy)]
struct ChunkHeader {
    next_chunk: *mut ChunkHeader,
    chunk_len: usize,
}

const _: () = assert!(core::mem::size_of::<ChunkHeader>() == CHUNK_HEADER_SIZE);

#[derive(Clone, Copy)]
struct ActiveSlab {
    chunk_base: NonNull<u8>,
    chunk_len: usize,
    bump_offset: usize,
    slot_stride: usize,
}

fn align_up_page(value: usize) -> Option<usize> {
    let mask = PAGE_SIZE - 1;
    value.checked_add(mask).map(|v| v & !mask)
}

/// ProcessHeapPool - Pool heap proses `#![no_std]` tanpa `alloc`/`libc` dengan freelist slab `O(1)`.
pub struct ProcessHeapPool {
    chunks_head: *mut ChunkHeader,
    active_slabs: [Option<ActiveSlab>; CLASS_COUNT],
    free_heads: [Option<NonNull<u8>>; CLASS_COUNT],
    large_head: *mut LargeHeader,
}

// SAFETY: Seluruh mutasi `ProcessHeapPool` dijaga `FutexLock<RuntimeState>`.
unsafe impl Send for ProcessHeapPool {}

impl Default for ProcessHeapPool {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessHeapPool {
    /// new - Membuat `ProcessHeapPool` kosong tanpa alokasi awal.
    ///
    /// # Returns
    /// Instance `ProcessHeapPool` siap melayani alokasi heap proses.
    ///
    /// # Context
    /// Bersifat `const` sehingga nol syscall hingga panggilan `alloc` pertama.
    pub const fn new() -> Self {
        Self {
            chunks_head: core::ptr::null_mut(),
            active_slabs: [None; CLASS_COUNT],
            free_heads: [None; CLASS_COUNT],
            large_head: core::ptr::null_mut(),
        }
    }

    /// is_slab_size - Mengembalikan `true` jika ukuran payload ditangani kelas slab tanpa `mmap` per blok.
    pub const fn is_slab_size(size: usize) -> bool {
        size <= MAX_SLAB_PAYLOAD_SIZE
    }

    fn class_for_size(size: usize) -> Option<usize> {
        CLASS_PAYLOAD_SIZES
            .iter()
            .position(|&payload| size <= payload)
    }

    const fn chunk_size_for_class(class_index: usize) -> usize {
        if class_index >= 10 {
            LARGE_SLAB_CHUNK_SIZE
        } else {
            SLAB_CHUNK_SIZE
        }
    }

    fn alloc_slab(&mut self, class_index: usize, requested_size: usize, zero_init: bool) -> Option<NonNull<u8>> {
        if let Some(slot_ptr) = self.free_heads[class_index] {
            // SAFETY: Slot bebas menyimpan pointer `next` di 8 byte pertama payload (selalu >= 32 byte).
            let next_raw = unsafe { slot_ptr.cast::<*mut u8>().as_ptr().read() };
            self.free_heads[class_index] = NonNull::new(next_raw);
            // SAFETY: `SlabHeader` berada tepat `SLAB_HEADER_SIZE` byte sebelum `slot_ptr`.
            unsafe {
                let header_ptr = slot_ptr.byte_sub(SLAB_HEADER_SIZE).cast::<SlabHeader>();
                header_ptr.as_ptr().write(SlabHeader {
                    magic_and_class: LIVE_SLAB_MAGIC | u64::try_from(class_index).ok()?,
                    requested_size: u64::try_from(requested_size).ok()?,
                });
                if zero_init {
                    core::ptr::write_bytes(slot_ptr.as_ptr(), 0, requested_size);
                }
            }
            return Some(slot_ptr);
        }

        let payload_cap = CLASS_PAYLOAD_SIZES[class_index];
        let slot_stride = SLAB_HEADER_SIZE.checked_add(payload_cap)?;
        let need_new_chunk = match self.active_slabs[class_index] {
            Some(active) => active
                .bump_offset
                .checked_add(slot_stride)
                .is_none_or(|end| end > active.chunk_len),
            None => true,
        };
        if need_new_chunk {
            let chunk_bytes = Self::chunk_size_for_class(class_index);
            let chunk_len = NonZeroUsize::new(chunk_bytes)?;
            let base = sys_mmap(
                None,
                chunk_len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                None,
                0,
            )
            .ok()?;
            // SAFETY: `base` unik, writable, dan berukuran `chunk_bytes` (>= `CHUNK_HEADER_SIZE`).
            unsafe {
                base.cast::<ChunkHeader>().as_ptr().write(ChunkHeader {
                    next_chunk: self.chunks_head,
                    chunk_len: chunk_bytes,
                });
            }
            self.chunks_head = base.cast::<ChunkHeader>().as_ptr();
            self.active_slabs[class_index] = Some(ActiveSlab {
                chunk_base: base,
                chunk_len: chunk_bytes,
                bump_offset: CHUNK_HEADER_SIZE,
                slot_stride,
            });
        }

        let active = self.active_slabs[class_index].as_mut()?;
        let offset = active.bump_offset;
        active.bump_offset = offset.checked_add(active.slot_stride)?;
        // SAFETY: `offset + slot_stride <= active.chunk_len` dijamin oleh pemeriksaan di atas;
        // memori baru dari `mmap(MAP_ANONYMOUS)` sudah nol dari kernel.
        unsafe {
            let header_ptr = active.chunk_base.byte_add(offset).cast::<SlabHeader>();
            header_ptr.as_ptr().write(SlabHeader {
                magic_and_class: LIVE_SLAB_MAGIC | u64::try_from(class_index).ok()?,
                requested_size: u64::try_from(requested_size).ok()?,
            });
            let _ = zero_init;
            Some(header_ptr.byte_add(SLAB_HEADER_SIZE).cast::<u8>())
        }
    }

    /// alloc_large_detached - Memetakan blok besar (> 256 KiB) lewat `sys_mmap` di luar kunci heap.
    ///
    /// # Parameters
    /// - `requested_size`: Ukuran payload dalam byte.
    ///
    /// # Returns
    /// `Some((header_ptr, payload_ptr))` siap ditautkan via `attach_large`.
    pub fn alloc_large_detached(requested_size: usize) -> Option<(*mut LargeHeader, NonNull<u8>)> {
        let alloc_size = requested_size.max(1);
        let map_len = NonZeroUsize::new(align_up_page(alloc_size.checked_add(LARGE_HEADER_SIZE)?)?)?;
        let base = sys_mmap(
            None,
            map_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        )
        .ok()?;
        let header_ptr = base.cast::<LargeHeader>().as_ptr();
        // SAFETY: `base` baru dipetakan, unik, writable, minimal 4096 byte.
        unsafe {
            header_ptr.write(LargeHeader {
                prev: core::ptr::null_mut(),
                next: core::ptr::null_mut(),
                magic_and_tag: LIVE_LARGE_MAGIC,
                requested_size: u64::try_from(alloc_size).ok()?,
            });
            Some((header_ptr, base.byte_add(LARGE_HEADER_SIZE)))
        }
    }

    /// attach_large - Menautkan `LargeHeader` hasil `alloc_large_detached` ke daftar blok besar pool.
    ///
    /// # Safety
    /// `header_ptr` wajib valid, unik, belum ditautkan, dan berasal dari `alloc_large_detached`.
    pub unsafe fn attach_large(&mut self, header_ptr: *mut LargeHeader) {
        // SAFETY: Pemanggil menjamin `header_ptr` valid dan eksklusif.
        unsafe {
            (*header_ptr).prev = core::ptr::null_mut();
            (*header_ptr).next = self.large_head;
            if !self.large_head.is_null() {
                (*self.large_head).prev = header_ptr;
            }
            self.large_head = header_ptr;
        }
    }

    fn alloc_large(&mut self, requested_size: usize) -> Option<NonNull<u8>> {
        let (header_ptr, payload) = Self::alloc_large_detached(requested_size)?;
        // SAFETY: `header_ptr` baru dialokasikan oleh `alloc_large_detached`.
        unsafe { self.attach_large(header_ptr) };
        Some(payload)
    }

    /// alloc - Mengalokasikan `requested_size` byte selaras 16 byte (`0` dinormalisasi ke `1`).
    ///
    /// # Parameters
    /// - `requested_size`: Ukuran payload yang diminta dalam byte.
    /// - `zero_init`: Jika `true`, seluruh byte payload dijamin nol.
    ///
    /// # Returns
    /// `Some(ptr)` selaras 16 byte, atau `None` bila `mmap` gagal / overflow.
    pub fn alloc(&mut self, requested_size: usize, zero_init: bool) -> Option<NonNull<u8>> {
        let alloc_size = requested_size.max(1);
        match Self::class_for_size(alloc_size) {
            Some(class_index) => self.alloc_slab(class_index, alloc_size, zero_init),
            None => self.alloc_large(alloc_size),
        }
    }

    /// owns_pointer - Memeriksa apakah `ptr` berada pada payload blok hidup milik pool ini.
    ///
    /// # Parameters
    /// - `ptr`: Pointer kandidat yang akan diperiksa tanpa dereference terhadap `ptr`.
    ///
    /// # Returns
    /// `true` jika alamat `ptr` berada dalam chunk slab atau alokasi besar yang masih terpetakan.
    ///
    /// # Context
    /// Mencegah `SIGSEGV` pada `HeapSize`/`GlobalSize` bila pemanggil meneruskan alamat tak dikenal.
    pub fn owns_pointer(&self, ptr: *const u8) -> bool {
        if ptr.is_null() {
            return false;
        }
        let target = ptr.addr();
        let mut chunk = self.chunks_head;
        while !chunk.is_null() {
            let start = chunk.addr();
            // SAFETY: `chunk` adalah node `ChunkHeader` valid yang dipetakan oleh pool ini.
            let (chunk_len, next) = unsafe { ((*chunk).chunk_len, (*chunk).next_chunk) };
            if let (Some(payload_start), Some(end)) = (
                start.checked_add(CHUNK_HEADER_SIZE + SLAB_HEADER_SIZE),
                start.checked_add(chunk_len),
            ) && target >= payload_start
                && target < end
            {
                return true;
            }
            chunk = next;
        }
        let mut large = self.large_head;
        while !large.is_null() {
            let payload = large.addr().checked_add(LARGE_HEADER_SIZE);
            if payload == Some(target) {
                return true;
            }
            // SAFETY: `large` adalah node `LargeHeader` valid yang masih hidup dalam linked list.
            large = unsafe { (*large).next };
        }
        false
    }

    /// size - Mengembalikan ukuran asli blok hidup dalam kompleksitas `O(1)`.
    ///
    /// # Parameters
    /// - `ptr`: Pointer payload yang berasal dari pool ini (atau null).
    ///
    /// # Returns
    /// `Some(size)` bila header valid dan blok masih hidup, `None` bila null / tidak valid / freed.
    /// # Safety
    /// Pemanggil wajib meneruskan `ptr` null atau pointer yang dikembalikan `alloc`/`realloc`
    /// pada instance pool ini (belum di-`munmap`).
    pub unsafe fn size(&self, ptr: *const u8) -> Option<usize> {
        if ptr.is_null() {
            return None;
        }
        // SAFETY: Pemanggil `HeapSize` wajib meneruskan pointer dari `HeapAlloc`/`HeapReAlloc`
        // (kontrak Win32); header 16 byte selalu berada tepat sebelum payload.
        let header = unsafe { ptr.byte_sub(SLAB_HEADER_SIZE).cast::<SlabHeader>().read() };
        let magic = header.magic_and_class & MAGIC_MASK;
        if magic == LIVE_SLAB_MAGIC || header.magic_and_class == LIVE_LARGE_MAGIC {
            usize::try_from(header.requested_size).ok()
        } else {
            None
        }
    }

    /// free_detached - Membebaskan blok hidup dan mengembalikan rentang `munmap` bila blok besar.
    ///
    /// # Safety
    /// Pemanggil wajib meneruskan `ptr` null atau pointer dari `alloc`/`realloc` pada pool ini
    /// dan memanggil `sys_munmap` pada rentang kembalian (bila `Some`) setelah melepas kunci pool.
    pub unsafe fn free_detached(&mut self, ptr: *mut u8) -> (bool, Option<(NonNull<u8>, NonZeroUsize)>) {
        if ptr.is_null() {
            return (true, None);
        }
        // SAFETY: Header 16 byte berada tepat sebelum pointer payload milik pool ini.
        let slab_hdr_ptr = unsafe { ptr.byte_sub(SLAB_HEADER_SIZE).cast::<SlabHeader>() };
        // SAFETY: Membaca header 16 byte untuk mengklasifikasikan blok slab vs besar.
        let hdr = unsafe { slab_hdr_ptr.read() };
        if (hdr.magic_and_class & MAGIC_MASK) == LIVE_SLAB_MAGIC {
            let class_index = usize::try_from(hdr.magic_and_class & 0xFF).unwrap_or(CLASS_COUNT);
            if class_index >= CLASS_COUNT {
                return (false, None);
            }
            let Some(slot_nn) = NonNull::new(ptr) else {
                return (false, None);
            };
            let prev_head = match self.free_heads[class_index] {
                Some(nn) => nn.as_ptr(),
                None => core::ptr::null_mut(),
            };
            // SAFETY: `slab_hdr_ptr` valid; `ptr` memiliki ruang minimal 32 byte untuk link freelist.
            unsafe {
                slab_hdr_ptr.write(SlabHeader {
                    magic_and_class: FREED_MAGIC,
                    requested_size: 0,
                });
                ptr.cast::<*mut u8>().write(prev_head);
            }
            self.free_heads[class_index] = Some(slot_nn);
            return (true, None);
        }
        if hdr.magic_and_class == LIVE_LARGE_MAGIC {
            let Ok(req_size) = usize::try_from(hdr.requested_size) else {
                return (false, None);
            };
            let Some(map_len) = req_size
                .checked_add(LARGE_HEADER_SIZE)
                .and_then(align_up_page)
                .and_then(NonZeroUsize::new)
            else {
                return (false, None);
            };
            // SAFETY: Blok besar selalu memiliki `LargeHeader` 32 byte tepat sebelum payload.
            unsafe {
                let large_ptr = ptr.byte_sub(LARGE_HEADER_SIZE).cast::<LargeHeader>();
                let prev = (*large_ptr).prev;
                let next = (*large_ptr).next;
                if !prev.is_null() {
                    (*prev).next = next;
                } else {
                    self.large_head = next;
                }
                if !next.is_null() {
                    (*next).prev = prev;
                }
                (*large_ptr).magic_and_tag = FREED_MAGIC;
                let pending = NonNull::new(large_ptr.cast::<u8>()).map(|b| (b, map_len));
                return (true, pending);
            }
        }
        (false, None)
    }

    /// free - Membebaskan blok hidup dalam kompleksitas `O(1)` dan menolak double-free.
    ///
    /// # Parameters
    /// - `ptr`: Pointer payload yang berasal dari `alloc`/`realloc` (atau null).
    ///
    /// # Returns
    /// `true` bila berhasil dibebaskan (atau null), `false` bila magic tidak valid / double-free.
    /// # Safety
    /// Pemanggil wajib meneruskan `ptr` null atau pointer dari `alloc`/`realloc` pada pool ini
    /// (blok besar tidak boleh diakses ulang setelah dibebaskan).
    pub unsafe fn free(&mut self, ptr: *mut u8) -> bool {
        // SAFETY: Diteruskan dengan kontrak yang sama; langsung me-`munmap` bila blok besar.
        let (ok, pending) = unsafe { self.free_detached(ptr) };
        if let Some((base_nn, map_len)) = pending {
            let _ = sys_munmap(base_nn, map_len);
        }
        ok
    }

    /// realloc - Mengubah ukuran blok hidup, memperbarui in-place bila masih satu kelas slab.
    ///
    /// # Parameters
    /// - `ptr`: Pointer payload hidup dari pool ini.
    /// - `new_size`: Ukuran baru yang diminta (`0` dinormalisasi ke `1`).
    /// - `zero_new`: Jika `true`, byte tambahan di atas ukuran lama diisi nol.
    ///
    /// # Returns
    /// `Some(new_ptr)` jika berhasil, atau `None` jika `ptr` tidak valid / alokasi gagal.
    /// # Safety
    /// Pemanggil wajib meneruskan `ptr` null atau pointer hidup dari `alloc`/`realloc` pada pool ini.
    pub unsafe fn realloc(&mut self, ptr: *mut u8, new_size: usize, zero_new: bool) -> Option<NonNull<u8>> {
        if ptr.is_null() {
            return None;
        }
        let target_size = new_size.max(1);
        // SAFETY: Header 16 byte berada tepat sebelum pointer payload milik pool ini.
        let hdr_ptr = unsafe { ptr.byte_sub(SLAB_HEADER_SIZE).cast::<SlabHeader>() };
        // SAFETY: Membaca header untuk menentukan ukuran lama dan kelas slab.
        let hdr = unsafe { hdr_ptr.read() };
        let old_size = usize::try_from(hdr.requested_size).ok()?;
        let is_slab = (hdr.magic_and_class & MAGIC_MASK) == LIVE_SLAB_MAGIC;
        if is_slab {
            let class_index = usize::try_from(hdr.magic_and_class & 0xFF).ok()?;
            if class_index < CLASS_COUNT && target_size <= CLASS_PAYLOAD_SIZES[class_index] {
                // SAFETY: `target_size` tetap dalam kapasitas slot saat ini.
                unsafe {
                    if zero_new && target_size > old_size {
                        core::ptr::write_bytes(ptr.add(old_size), 0, target_size - old_size);
                    }
                    hdr_ptr.write(SlabHeader {
                        magic_and_class: hdr.magic_and_class,
                        requested_size: u64::try_from(target_size).ok()?,
                    });
                }
                return NonNull::new(ptr);
            }
        } else if hdr.magic_and_class != LIVE_LARGE_MAGIC {
            return None;
        }

        let new_ptr = self.alloc(target_size, zero_new)?;
        let copy_len = old_size.min(target_size);
        // SAFETY: `ptr` dan `new_ptr` tidak saling tumpang tindih dan berukuran minimal `copy_len`.
        unsafe {
            core::ptr::copy_nonoverlapping(ptr, new_ptr.as_ptr(), copy_len);
        }
        // SAFETY: Konten lama sudah disalin ke `new_ptr` dan `ptr` dimiliki oleh pool ini.
        let _ = unsafe { self.free(ptr) };
        Some(new_ptr)
    }

    fn release_all(&mut self) {
        let mut large_cur = self.large_head;
        self.large_head = core::ptr::null_mut();
        while !large_cur.is_null() {
            // SAFETY: Setiap node dalam daftar `large_head` masih hidup dan belum di-`munmap`.
            unsafe {
                let next = (*large_cur).next;
                let req = usize::try_from((*large_cur).requested_size).unwrap_or(0);
                if let Some(len) = req
                    .checked_add(LARGE_HEADER_SIZE)
                    .and_then(align_up_page)
                    .and_then(NonZeroUsize::new)
                    && let Some(base_nn) = NonNull::new(large_cur.cast::<u8>())
                {
                    let _ = sys_munmap(base_nn, len);
                }
                large_cur = next;
            }
        }

        let mut chunk_cur = self.chunks_head;
        self.chunks_head = core::ptr::null_mut();
        while !chunk_cur.is_null() {
            // SAFETY: Setiap node dalam daftar `chunks_head` menyimpan panjang pemetaannya di `chunk_len`.
            unsafe {
                let next = (*chunk_cur).next_chunk;
                let chunk_bytes = (*chunk_cur).chunk_len;
                if let Some(len) = NonZeroUsize::new(chunk_bytes)
                    && let Some(base_nn) = NonNull::new(chunk_cur.cast::<u8>())
                {
                    let _ = sys_munmap(base_nn, len);
                }
                chunk_cur = next;
            }
        }
        self.active_slabs = [None; CLASS_COUNT];
        self.free_heads = [None; CLASS_COUNT];
    }
}

impl Drop for ProcessHeapPool {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(test)]
mod tests {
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
}
