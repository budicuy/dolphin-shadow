// Copyright (c) budicuy by dolphin developer 2026
//! Pengelola `PEB->Ldr` dinamis dengan `LDR_DATA_TABLE_ENTRY` penuh (`0x138` byte) di atas slab `mmap`.

extern crate alloc;

use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use smallvec::SmallVec;

use super::teb_peb::ListEntry64;
use crate::platform::syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, sys_mmap, sys_munmap,
};
use crate::runtime::process_manager::UnicodeStringLayout;

const LDR_CHUNK_SIZE: usize = 0x4000; // 16 KiB per slab chunk; node addresses never relocate.
const LDR_ENTRY_ALIGN: usize = 16;

/// LdrDataTableEntry64 - Layout Windows 10 x64 `LDR_DATA_TABLE_ENTRY` (`0x138` byte fixed-width).
#[repr(C)]
pub struct LdrDataTableEntry64 {
    /// Tautan `InLoadOrderModuleList` (`+0x00`).
    pub in_load_order_links: ListEntry64,
    /// Tautan `InMemoryOrderModuleList` (`+0x10`).
    pub in_memory_order_links: ListEntry64,
    /// Tautan `InInitializationOrderModuleList` (`+0x20`).
    pub in_initialization_order_links: ListEntry64,
    /// Alamat basis pemetaan modul (`+0x30`).
    pub dll_base: u64,
    /// VA titik masuk (`+0x38`).
    pub entry_point: u64,
    /// Ukuran citra memori dalam byte (`+0x40`).
    pub size_of_image: u32,
    /// Padding penyelarasan 4 byte (`+0x44`).
    pub padding0: u32,
    /// Path lengkap UTF-16LE (`+0x48`).
    pub full_dll_name: UnicodeStringLayout,
    /// Nama dasar UTF-16LE (`+0x58`).
    pub base_dll_name: UnicodeStringLayout,
    /// Bitflag status loader (`+0x68`).
    pub flags: u32,
    /// Jumlah referensi muat (`+0x6C`, `u16`).
    pub load_count: u16,
    /// Indeks slot TLS (`+0x6E`).
    pub tls_index: u16,
    /// Tautan tabel hash nama modul (`+0x70`).
    pub hash_links: ListEntry64,
    /// Timestamp header COFF (`+0x80`).
    pub time_date_stamp: u32,
    /// Padding penyelarasan hingga `BaseNameHashValue` (`+0x84..+0xF8`).
    pub reserved_mid: [u8; 0xF8 - 0x84],
    /// Nilai hash FNV-1a/lowercase basename (`+0xF8`).
    pub base_name_hash_value: u32,
    /// Padding akhir struktur (`+0xFC..+0x138`).
    pub reserved_tail: [u8; 0x138 - 0xFC],
}

const _: () = assert!(core::mem::size_of::<LdrDataTableEntry64>() == 0x138);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, in_load_order_links) == 0x00);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, in_memory_order_links) == 0x10);
const _: () =
    assert!(core::mem::offset_of!(LdrDataTableEntry64, in_initialization_order_links) == 0x20);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, dll_base) == 0x30);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, entry_point) == 0x38);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, size_of_image) == 0x40);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, full_dll_name) == 0x48);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, base_dll_name) == 0x58);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, flags) == 0x68);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, load_count) == 0x6C);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, tls_index) == 0x6E);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, hash_links) == 0x70);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, time_date_stamp) == 0x80);
const _: () = assert!(core::mem::offset_of!(LdrDataTableEntry64, base_name_hash_value) == 0xF8);

struct SlabChunk {
    base: NonNull<u8>,
    len: NonZeroUsize,
    used: usize,
}

impl Drop for SlabChunk {
    fn drop(&mut self) {
        let _ = sys_munmap(self.base, self.len);
    }
}

struct NodeMeta {
    dll_base: u64,
    node_addr: u64,
    in_init_order: bool,
}

/// LdrListManager - Alokator slab stabil dan pengelola 3 circular list pada `PEB_LDR_DATA`.
pub struct LdrListManager {
    ldr_addr: u64,
    chunks: Vec<SlabChunk>,
    nodes: SmallVec<[NodeMeta; 32]>,
}

// SAFETY: Alamat slab `mmap` dikelola secara eksklusif di balik `FutexLock` pada `ProcessPeb`.
unsafe impl Send for LdrListManager {}
// SAFETY: Mutasi `LdrListManager` disinkronkan oleh pemanggil melalui `FutexLock`.
unsafe impl Sync for LdrListManager {}

impl LdrListManager {
    /// new - Membuat pengelola daftar modul untuk struktur `PEB_LDR_DATA` pada `ldr_addr`.
    ///
    /// # Parameters
    /// - `ldr_addr`: Alamat virtual 64-bit `PEB_LDR_DATA`.
    pub fn new(ldr_addr: u64) -> Self {
        Self {
            ldr_addr,
            chunks: Vec::new(),
            nodes: SmallVec::new(),
        }
    }

    /// contains_base - Mengecek apakah modul dengan `dll_base` sudah tertaut di `PEB->Ldr`.
    /// collect_in_load_order_bases - Mengembalikan seluruh `DllBase` sesuai urutan `InLoadOrderModuleList`.
    pub fn collect_in_load_order_bases(&self) -> SmallVec<[u64; 64]> {
        let mut out = SmallVec::<[u64; 64]>::new();
        if self.ldr_addr == 0 {
            return out;
        }
        let head_addr = self.ldr_addr.wrapping_add(0x10);
        // SAFETY: `head_addr` berada pada `PEB_LDR_DATA` valid milik proses aktif.
        let mut cur = unsafe { read_list_entry(head_addr) }.flink;
        let mut guard = 0usize;
        while cur != 0 && cur != head_addr && guard < 1024 {
            let base_ptr = core::ptr::with_exposed_provenance::<u64>(
                usize::try_from(cur.wrapping_add(0x30)).unwrap_or(0),
            );
            // SAFETY: `cur` menunjuk node `LdrDataTableEntry64` di slab `mmap` aktif.
            let dll_base = unsafe { base_ptr.read_unaligned() };
            if dll_base != 0 && !out.contains(&dll_base) {
                out.push(dll_base);
            }
            // SAFETY: Membaca tautan maju `InLoadOrderLinks.Flink`.
            cur = unsafe { read_list_entry(cur) }.flink;
            guard += 1;
        }
        out
    }

    pub fn contains_base(&self, dll_base: u64) -> bool {
        self.nodes.iter().any(|n| n.dll_base == dll_base)
    }

    /// append_module - Menambahkan node `LDR_DATA_TABLE_ENTRY` baru ke ekor list `PEB->Ldr`.
    ///
    /// # Parameters
    /// - `base`: Alamat basis pemetaan modul (`DllBase`).
    /// - `entry_point`: Alamat VA entry point.
    /// - `size_of_image`: Ukuran citra memori modul.
    /// - `full_path_utf16`: Path lengkap UTF-16LE (tanpa NUL wajib).
    /// - `base_name_utf16`: Nama dasar UTF-16LE (tanpa NUL wajib).
    /// - `include_in_init_order`: `true` untuk DLL, `false` untuk executable utama.
    /// - `flags`: Bitflag `LDRP_*`.
    ///
    /// # Returns
    /// `Some(node_addr)` alamat node stabil yang tidak pernah berpindah, atau `None` bila gagal.
    pub fn append_module(
        &mut self,
        base: u64,
        entry_point: u64,
        size_of_image: u32,
        full_path_utf16: &[u16],
        base_name_utf16: &[u16],
        include_in_init_order: bool,
        flags: u32,
    ) -> Option<u64> {
        self.insert_module_inner(
            base,
            entry_point,
            size_of_image,
            full_path_utf16,
            base_name_utf16,
            include_in_init_order,
            flags,
            false,
        )
    }

    /// prepend_module - Menyisipkan node `LDR_DATA_TABLE_ENTRY` ke kepala `InLoadOrder`/`InMemoryOrder` (untuk `.exe` utama).
    pub fn prepend_module(
        &mut self,
        base: u64,
        entry_point: u64,
        size_of_image: u32,
        full_path_utf16: &[u16],
        base_name_utf16: &[u16],
        flags: u32,
    ) -> Option<u64> {
        self.insert_module_inner(
            base,
            entry_point,
            size_of_image,
            full_path_utf16,
            base_name_utf16,
            false,
            flags,
            true,
        )
    }

    fn insert_module_inner(
        &mut self,
        base: u64,
        entry_point: u64,
        size_of_image: u32,
        full_path_utf16: &[u16],
        base_name_utf16: &[u16],
        include_in_init_order: bool,
        flags: u32,
        prepend_load_mem: bool,
    ) -> Option<u64> {
        if self.ldr_addr == 0 || base == 0 {
            return None;
        }
        if let Some(existing) = self.nodes.iter().find(|n| n.dll_base == base) {
            return Some(existing.node_addr);
        }
        let full_bytes = (full_path_utf16.len().saturating_add(1)).saturating_mul(2);
        let base_bytes = (base_name_utf16.len().saturating_add(1)).saturating_mul(2);
        let entry_size = core::mem::size_of::<LdrDataTableEntry64>();
        let needed = entry_size
            .checked_add(full_bytes)?
            .checked_add(base_bytes)?
            .checked_add(LDR_ENTRY_ALIGN)?;
        let node_ptr = self.alloc_zeroed(needed)?;
        let node_addr = u64::try_from(node_ptr.as_ptr().addr()).ok()?;

        // SAFETY: `node_ptr` berada dalam slab `mmap` baru dengan panjang minimal `needed`.
        unsafe {
            let full_dst = node_ptr.as_ptr().add(entry_size).cast::<u16>();
            for (i, &w) in full_path_utf16.iter().enumerate() {
                full_dst.add(i).write_unaligned(w);
            }
            full_dst.add(full_path_utf16.len()).write_unaligned(0);

            let base_dst = node_ptr
                .as_ptr()
                .add(entry_size + full_bytes)
                .cast::<u16>();
            for (i, &w) in base_name_utf16.iter().enumerate() {
                base_dst.add(i).write_unaligned(w);
            }
            base_dst.add(base_name_utf16.len()).write_unaligned(0);

            let full_len_u16 = u16::try_from(full_path_utf16.len().saturating_mul(2)).unwrap_or(u16::MAX);
            let base_len_u16 = u16::try_from(base_name_utf16.len().saturating_mul(2)).unwrap_or(u16::MAX);

            let entry = node_ptr.cast::<LdrDataTableEntry64>().as_ptr();
            entry.write(LdrDataTableEntry64 {
                in_load_order_links: ListEntry64 {
                    flink: node_addr,
                    blink: node_addr,
                },
                in_memory_order_links: ListEntry64 {
                    flink: node_addr.wrapping_add(0x10),
                    blink: node_addr.wrapping_add(0x10),
                },
                in_initialization_order_links: ListEntry64 {
                    flink: node_addr.wrapping_add(0x20),
                    blink: node_addr.wrapping_add(0x20),
                },
                dll_base: base,
                entry_point,
                size_of_image,
                padding0: 0,
                full_dll_name: UnicodeStringLayout {
                    length: full_len_u16,
                    maximum_length: full_len_u16.saturating_add(2),
                    padding0: 0,
                    buffer: u64::try_from(full_dst.addr()).unwrap_or(0),
                },
                base_dll_name: UnicodeStringLayout {
                    length: base_len_u16,
                    maximum_length: base_len_u16.saturating_add(2),
                    padding0: 0,
                    buffer: u64::try_from(base_dst.addr()).unwrap_or(0),
                },
                flags,
                load_count: 1,
                tls_index: 0,
                hash_links: ListEntry64 {
                    flink: node_addr.wrapping_add(0x70),
                    blink: node_addr.wrapping_add(0x70),
                },
                time_date_stamp: 0,
                reserved_mid: [0; 0xF8 - 0x84],
                base_name_hash_value: compute_utf16_lower_hash(base_name_utf16),
                reserved_tail: [0; 0x138 - 0xFC],
            });

            if prepend_load_mem {
                list_insert_head(self.ldr_addr.wrapping_add(0x10), node_addr);
                list_insert_head(self.ldr_addr.wrapping_add(0x20), node_addr.wrapping_add(0x10));
            } else {
                list_insert_tail(self.ldr_addr.wrapping_add(0x10), node_addr);
                list_insert_tail(self.ldr_addr.wrapping_add(0x20), node_addr.wrapping_add(0x10));
            }
            if include_in_init_order {
                list_insert_tail(self.ldr_addr.wrapping_add(0x30), node_addr.wrapping_add(0x20));
            }
        }

        self.nodes.push(NodeMeta {
            dll_base: base,
            node_addr,
            in_init_order: include_in_init_order,
        });
        Some(node_addr)
    }

    /// unlink_module - Melepas tautan node modul dengan `dll_base` dari seluruh list `PEB->Ldr`.
    ///
    /// # Returns
    /// `true` jika node ditemukan dan dilepas.
    pub fn unlink_module(&mut self, base: u64) -> bool {
        let Some(pos) = self.nodes.iter().position(|n| n.dll_base == base) else {
            return false;
        };
        let meta = self.nodes.swap_remove(pos);
        // SAFETY: Node yang ditautkan selalu berasal dari slab `self.chunks` yang masih hidup.
        unsafe {
            list_unlink(meta.node_addr);
            list_unlink(meta.node_addr.wrapping_add(0x10));
            if meta.in_init_order {
                list_unlink(meta.node_addr.wrapping_add(0x20));
            }
        }
        true
    }

    fn alloc_zeroed(&mut self, size: usize) -> Option<NonNull<u8>> {
        let aligned_size = size.checked_add(LDR_ENTRY_ALIGN - 1)? & !(LDR_ENTRY_ALIGN - 1);
        for chunk in &mut self.chunks {
            let start = (chunk.used + (LDR_ENTRY_ALIGN - 1)) & !(LDR_ENTRY_ALIGN - 1);
            if let Some(end) = start.checked_add(aligned_size)
                && end <= chunk.len.get()
            {
                chunk.used = end;
                // SAFETY: `start < end <= chunk.len`.
                return NonNull::new(unsafe { chunk.base.as_ptr().add(start) });
            }
        }
        let map_size = LDR_CHUNK_SIZE.max(aligned_size);
        let page_rounded = (map_size + 0xFFF) & !0xFFF;
        let len = NonZeroUsize::new(page_rounded)?;
        let base = sys_mmap(
            None,
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        )
        .ok()?;
        self.chunks.push(SlabChunk {
            base,
            len,
            used: aligned_size,
        });
        Some(base)
    }
}

fn compute_utf16_lower_hash(words: &[u16]) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    for &w in words {
        let lowered = if (u16::from(b'A')..=u16::from(b'Z')).contains(&w) {
            w + 32
        } else {
            w
        };
        hash ^= u32::from(lowered);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

unsafe fn read_list_entry(addr: u64) -> ListEntry64 {
    let ptr = core::ptr::with_exposed_provenance::<ListEntry64>(usize::try_from(addr).unwrap_or(0));
    // SAFETY: Pemanggil menjamin `addr` menunjuk `ListEntry64` valid di `PEB_LDR_DATA` atau slab.
    unsafe { ptr.read_unaligned() }
}

unsafe fn write_list_entry(addr: u64, val: ListEntry64) {
    let ptr =
        core::ptr::with_exposed_provenance_mut::<ListEntry64>(usize::try_from(addr).unwrap_or(0));
    // SAFETY: Pemanggil menjamin `addr` menunjuk `ListEntry64` writable di `PEB_LDR_DATA` atau slab.
    unsafe { ptr.write_unaligned(val) };
}

unsafe fn list_insert_tail(head_addr: u64, entry_addr: u64) {
    // SAFETY: Seluruh alamat berasal dari `PEB_LDR_DATA` atau slab `mmap` aktif.
    unsafe {
        let mut head = read_list_entry(head_addr);
        let tail_addr = head.blink;
        write_list_entry(
            entry_addr,
            ListEntry64 {
                flink: head_addr,
                blink: tail_addr,
            },
        );
        if tail_addr == head_addr {
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            head.flink = entry_addr;
            head.blink = entry_addr;
            write_list_entry(head_addr, head);
        } else {
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            let mut tail = read_list_entry(tail_addr);
            tail.flink = entry_addr;
            write_list_entry(tail_addr, tail);
            head.blink = entry_addr;
            write_list_entry(head_addr, head);
        }
    }
}

unsafe fn list_insert_head(head_addr: u64, entry_addr: u64) {
    // SAFETY: Seluruh alamat berasal dari `PEB_LDR_DATA` atau slab `mmap` aktif.
    unsafe {
        let mut head = read_list_entry(head_addr);
        let first_addr = head.flink;
        write_list_entry(
            entry_addr,
            ListEntry64 {
                flink: first_addr,
                blink: head_addr,
            },
        );
        if first_addr == head_addr {
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            head.flink = entry_addr;
            head.blink = entry_addr;
            write_list_entry(head_addr, head);
        } else {
            core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
            let mut first = read_list_entry(first_addr);
            first.blink = entry_addr;
            write_list_entry(first_addr, first);
            head.flink = entry_addr;
            write_list_entry(head_addr, head);
        }
    }
}

unsafe fn list_unlink(entry_addr: u64) {
    // SAFETY: Seluruh alamat berasal dari `PEB_LDR_DATA` atau slab `mmap` aktif.
    // Menulis field `flink` dan `blink` secara terpisah agar kasus 1 elemen (`blink == flink == head`)
    // tidak saling menimpa dan meninggalkan head menunjuk ke node yang sudah dilepas.
    unsafe {
        let entry = read_list_entry(entry_addr);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        let prev_ptr = core::ptr::with_exposed_provenance_mut::<ListEntry64>(
            usize::try_from(entry.blink).unwrap_or(0),
        );
        core::ptr::addr_of_mut!((*prev_ptr).flink).write_unaligned(entry.flink);
        let next_ptr = core::ptr::with_exposed_provenance_mut::<ListEntry64>(
            usize::try_from(entry.flink).unwrap_or(0),
        );
        core::ptr::addr_of_mut!((*next_ptr).blink).write_unaligned(entry.blink);
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        // Biarkan `entry.flink` / `entry.blink` menunjuk ke tetangga asli agar walker
        // lockless yang terlanjur melangkah ke `entry_addr` tidak terjebak self-loop.
    }
}
