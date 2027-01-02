// Copyright (c) budicuy by dolphin developer 2026
//! Pelacak status region memori virtual bebas syscall (`MEM_RESERVE`/`MEM_COMMIT`/`VirtualProtect`/`VirtualQuery`).

use smallvec::SmallVec;

use crate::core::nt_types::{MemoryProtection, MemoryState};

/// Ukuran halaman memori virtual standar x86-64 (4 KiB).
pub const VIRTUAL_PAGE_SIZE: u64 = 0x1000;
/// Batas atas alamat ruang pengguna Win64 (`lpMaximumApplicationAddress` selaras halaman).
pub const WIN64_MAX_USER_ADDRESS: u64 = 0x0000_7FFF_FFFF_0000;
/// Jenis memori privat Win32 (`MEM_PRIVATE = 0x20000`).
pub const MEM_PRIVATE: u32 = 0x0002_0000;

/// MemoryBasicInformation - Layout ABI `MEMORY_BASIC_INFORMATION` Win64 (48 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryBasicInformation {
    /// Alamat basis region yang di-align halaman.
    pub base_address: u64,
    /// Alamat basis alokasi induk (`VirtualAlloc` awal).
    pub allocation_base: u64,
    /// Proteksi awal saat region di-reserve.
    pub allocation_protect: u32,
    /// Identifikator partisi memori (`0` di host).
    pub partition_id: u16,
    /// Padding penyelarasan 2-byte sebelum `region_size`.
    pub padding0: u16,
    /// Ukuran region kontigu dengan status dan proteksi yang sama.
    pub region_size: u64,
    /// Status halaman (`MEM_FREE`, `MEM_RESERVE`, `MEM_COMMIT`).
    pub state: u32,
    /// Proteksi aktif region (`PAGE_*`).
    pub protect: u32,
    /// Jenis memori (`MEM_PRIVATE` atau `0` saat `MEM_FREE`).
    pub memory_type: u32,
    /// Padding akhir agar ukuran tepat 48 byte.
    pub padding1: u32,
}

const _: () = assert!(core::mem::size_of::<MemoryBasicInformation>() == 48);
const _: () = assert!(core::mem::offset_of!(MemoryBasicInformation, region_size) == 0x18);
const _: () = assert!(core::mem::offset_of!(MemoryBasicInformation, state) == 0x20);
const _: () = assert!(core::mem::offset_of!(MemoryBasicInformation, protect) == 0x24);

/// VirtualMemoryError - Kesalahan validasi operasi pelacakan memori virtual.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtualMemoryError {
    /// Alamat tidak ditemukan atau bukan `allocation_base` yang valid.
    InvalidAddress,
    /// Ukuran nol, tidak selaras halaman, atau overflow rentang alamat.
    InvalidRange,
    /// Rentang baru tumpang tindih dengan alokasi lain yang masih aktif.
    Overlap,
    /// Halaman yang diminta belum di-reserve.
    NotReserved,
}

/// RegionEntry - Satu sub-region kontigu dengan status dan proteksi seragam.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionEntry {
    /// Alamat awal sub-region (selaras halaman).
    pub base: u64,
    /// Alamat basis alokasi induk.
    pub allocation_base: u64,
    /// Proteksi awal alokasi induk.
    pub allocation_protect: MemoryProtection,
    /// Ukuran sub-region dalam byte (kelipatan halaman, non-nol).
    pub size: u64,
    /// Status sub-region (`Reserve` atau `Commit`).
    pub state: MemoryState,
    /// Proteksi aktif sub-region.
    pub protect: MemoryProtection,
}

/// VirtualMemoryTracker - Pelacak region memori virtual berbasis `SmallVec<[RegionEntry; 32]>`.
#[derive(Clone, Debug, Default)]
pub struct VirtualMemoryTracker {
    regions: SmallVec<[RegionEntry; 32]>,
}

const PAGE_MASK: u64 = VIRTUAL_PAGE_SIZE - 1;

fn align_down(value: u64) -> u64 {
    crate::core::bytes::align_down_u64(value, VIRTUAL_PAGE_SIZE).unwrap_or(value)
}

fn align_up(value: u64) -> Result<u64, VirtualMemoryError> {
    if value == 0 {
        return Err(VirtualMemoryError::InvalidRange);
    }
    crate::core::bytes::align_up_u64(value, VIRTUAL_PAGE_SIZE)
        .ok_or(VirtualMemoryError::InvalidRange)
}

fn align_range(address: u64, size: u64) -> Result<(u64, u64), VirtualMemoryError> {
    if size == 0 {
        return Err(VirtualMemoryError::InvalidRange);
    }
    let start = align_down(address);
    let end_raw = address
        .checked_add(size)
        .ok_or(VirtualMemoryError::InvalidRange)?;
    let end = align_up(end_raw)?;
    let aligned_size = end
        .checked_sub(start)
        .ok_or(VirtualMemoryError::InvalidRange)?;
    if aligned_size == 0 {
        return Err(VirtualMemoryError::InvalidRange);
    }
    Ok((start, aligned_size))
}

impl VirtualMemoryTracker {
    /// new - Membuat pelacak memori virtual kosong.
    ///
    /// # Returns
    /// Instance `VirtualMemoryTracker` tanpa alokasi heap hingga >32 region.
    ///
    /// # Context
    /// Fungsi `no_std` murni dan Miri-safe.
    pub fn new() -> Self {
        Self {
            regions: SmallVec::new(),
        }
    }

    /// Indeks region pertama dengan `base + size > addr` (asumsi `self.regions` selalu terurut).
    fn first_ending_after(&self, addr: u64) -> usize {
        self.regions
            .partition_point(|r| r.base.saturating_add(r.size) <= addr)
    }

    fn coalesce_around(&mut self, lo: usize, hi: usize) {
        if self.regions.len() <= 1 {
            return;
        }
        let mut idx = lo.saturating_sub(1);
        let mut end = hi.saturating_add(1).min(self.regions.len());
        while idx + 1 < end {
            let prev = self.regions[idx];
            let curr = self.regions[idx + 1];
            let prev_end = prev.base.saturating_add(prev.size);
            if prev_end == curr.base
                && prev.allocation_base == curr.allocation_base
                && prev.allocation_protect == curr.allocation_protect
                && prev.state == curr.state
                && prev.protect == curr.protect
            {
                self.regions[idx].size = prev.size.saturating_add(curr.size);
                self.regions.remove(idx + 1);
                end -= 1;
            } else {
                idx += 1;
            }
        }
    }

    fn range_is_within_allocation(
        &self,
        start: u64,
        end: u64,
        require_committed: bool,
    ) -> Result<(u64, MemoryProtection), VirtualMemoryError> {
        let mut cursor = start;
        let mut allocation_base: Option<u64> = None;
        let mut first_protect: Option<MemoryProtection> = None;

        let begin_idx = self.first_ending_after(start);
        for region in &self.regions[begin_idx..] {
            if region.base > cursor {
                break;
            }
            let reg_end = region
                .base
                .checked_add(region.size)
                .ok_or(VirtualMemoryError::InvalidRange)?;
            if reg_end <= cursor {
                continue;
            }
            if require_committed && region.state != MemoryState::Commit {
                return Err(VirtualMemoryError::NotReserved);
            }
            match allocation_base {
                None => allocation_base = Some(region.allocation_base),
                Some(base) if base != region.allocation_base => {
                    return Err(VirtualMemoryError::NotReserved);
                }
                Some(_) => {}
            }
            if first_protect.is_none() {
                first_protect = Some(region.protect);
            }
            cursor = reg_end.min(end);
            if cursor == end {
                return match (allocation_base, first_protect) {
                    (Some(base), Some(prot)) => Ok((base, prot)),
                    _ => Err(VirtualMemoryError::NotReserved),
                };
            }
        }
        Err(VirtualMemoryError::NotReserved)
    }

    fn rewrite_subrange(
        &mut self,
        start: u64,
        end: u64,
        new_state: MemoryState,
        new_protect: MemoryProtection,
    ) {
        let lo = self.first_ending_after(start);
        let mut hi = lo;
        while hi < self.regions.len() && self.regions[hi].base < end {
            hi += 1;
        }
        if lo == hi {
            return;
        }
        let mut repl: SmallVec<[RegionEntry; 8]> = SmallVec::new();
        for &region in &self.regions[lo..hi] {
            let reg_end = region.base.saturating_add(region.size);
            if region.base < start {
                repl.push(RegionEntry {
                    size: start.saturating_sub(region.base),
                    ..region
                });
            }
            let mid_start = region.base.max(start);
            let mid_end = reg_end.min(end);
            if mid_end > mid_start {
                repl.push(RegionEntry {
                    base: mid_start,
                    size: mid_end.saturating_sub(mid_start),
                    state: new_state,
                    protect: new_protect,
                    ..region
                });
            }
            if reg_end > end {
                repl.push(RegionEntry {
                    base: end,
                    size: reg_end.saturating_sub(end),
                    ..region
                });
            }
        }
        let old_len = hi - lo;
        let repl_len = repl.len();
        if repl_len <= old_len {
            for (offset, entry) in repl.into_iter().enumerate() {
                self.regions[lo + offset] = entry;
            }
            if repl_len < old_len {
                self.regions.drain(lo + repl_len..hi);
            }
        } else {
            let mut it = repl.into_iter();
            for offset in 0..old_len {
                if let Some(entry) = it.next() {
                    self.regions[lo + offset] = entry;
                }
            }
            let extra = repl_len - old_len;
            let tail = self.regions.len();
            self.regions.resize(tail + extra, RegionEntry {
                base: 0,
                size: 0,
                state: MemoryState::Reserve,
                protect: MemoryProtection::NoAccess,
                allocation_base: 0,
                allocation_protect: MemoryProtection::NoAccess,
            });
            self.regions.copy_within(hi..tail, hi + extra);
            for (offset, entry) in it.enumerate() {
                self.regions[hi + offset] = entry;
            }
        }
        self.coalesce_around(lo, lo + repl_len);
    }

    /// reserve - Mendaftarkan alokasi baru dalam status `MemoryState::Reserve`.
    ///
    /// # Parameters
    /// - `base`: Alamat basis alokasi (selaras halaman).
    /// - `size`: Ukuran dalam byte (non-nol, selaras halaman).
    /// - `allocation_protect`: Proteksi awal alokasi.
    ///
    /// # Returns
    /// `Ok(())` bila rentang bebas dan berhasil dicatat.
    ///
    /// # Errors
    /// Mengembalikan `VirtualMemoryError::InvalidRange` atau `Overlap`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa syscall.
    pub fn reserve(
        &mut self,
        base: u64,
        size: u64,
        allocation_protect: MemoryProtection,
    ) -> Result<(), VirtualMemoryError> {
        if size == 0 || (base & PAGE_MASK) != 0 || (size & PAGE_MASK) != 0 {
            return Err(VirtualMemoryError::InvalidRange);
        }
        let end = base
            .checked_add(size)
            .ok_or(VirtualMemoryError::InvalidRange)?;
        let idx = self.regions.partition_point(|r| r.base < base);
        if idx > 0 {
            let prev = self.regions[idx - 1];
            if prev.base.saturating_add(prev.size) > base {
                return Err(VirtualMemoryError::Overlap);
            }
        }
        if idx < self.regions.len() && self.regions[idx].base < end {
            return Err(VirtualMemoryError::Overlap);
        }
        self.regions.insert(
            idx,
            RegionEntry {
                base,
                allocation_base: base,
                allocation_protect,
                size,
                state: MemoryState::Reserve,
                protect: MemoryProtection::NoAccess,
            },
        );
        self.coalesce_around(idx, idx + 1);
        Ok(())
    }

    /// preview_commit - Memvalidasi `commit` tanpa alokasi/mutasi sehingga bebas `clone()`.
    pub fn preview_commit(&self, address: u64, size: u64) -> Result<(u64, u64), VirtualMemoryError> {
        let (start, aligned_size) = align_range(address, size)?;
        let end = start
            .checked_add(aligned_size)
            .ok_or(VirtualMemoryError::InvalidRange)?;
        let _ = self.range_is_within_allocation(start, end, false)?;
        Ok((start, aligned_size))
    }

    /// commit - Mengubah sub-rentang di dalam alokasi menjadi `MemoryState::Commit`.
    ///
    /// # Parameters
    /// - `address`: Alamat awal commit (dibulatkan ke bawah ke batas halaman).
    /// - `size`: Ukuran commit dalam byte (non-nol, dibulatkan ke atas ke batas halaman).
    /// - `protect`: Proteksi halaman baru.
    ///
    /// # Returns
    /// `Ok((aligned_base, aligned_size))` rentang halaman yang di-commit.
    ///
    /// # Errors
    /// Mengembalikan `VirtualMemoryError::InvalidRange` atau `NotReserved`.
    ///
    /// # Context
    /// Memecah dan menggabungkan region bersebelahan bila status/proteksinya sama.
    pub fn commit(
        &mut self,
        address: u64,
        size: u64,
        protect: MemoryProtection,
    ) -> Result<(u64, u64), VirtualMemoryError> {
        let (start, aligned_size) = align_range(address, size)?;
        let end = start
            .checked_add(aligned_size)
            .ok_or(VirtualMemoryError::InvalidRange)?;
        let _ = self.range_is_within_allocation(start, end, false)?;
        self.rewrite_subrange(start, end, MemoryState::Commit, protect);
        Ok((start, aligned_size))
    }

    /// preview_decommit - Memvalidasi `decommit` tanpa alokasi/mutasi sehingga bebas `clone()`.
    pub fn preview_decommit(
        &self,
        address: u64,
        size: u64,
    ) -> Result<(u64, u64), VirtualMemoryError> {
        let (start, aligned_size) = align_range(address, size)?;
        let end = start
            .checked_add(aligned_size)
            .ok_or(VirtualMemoryError::InvalidRange)?;
        let _ = self.range_is_within_allocation(start, end, false)?;
        Ok((start, aligned_size))
    }

    /// decommit - Mengembalikan sub-rentang ter-commit ke status `MemoryState::Reserve`.
    ///
    /// # Parameters
    /// - `address`: Alamat awal decommit.
    /// - `size`: Ukuran decommit dalam byte.
    ///
    /// # Returns
    /// `Ok((aligned_base, aligned_size))` rentang halaman yang di-decommit.
    ///
    /// # Errors
    /// Mengembalikan `VirtualMemoryError::InvalidRange` atau `NotReserved`.
    ///
    /// # Context
    /// Mempertahankan alokasi induk tetap reserved sehingga dapat di-commit ulang.
    pub fn decommit(
        &mut self,
        address: u64,
        size: u64,
    ) -> Result<(u64, u64), VirtualMemoryError> {
        let (start, aligned_size) = align_range(address, size)?;
        let end = start
            .checked_add(aligned_size)
            .ok_or(VirtualMemoryError::InvalidRange)?;
        let _ = self.range_is_within_allocation(start, end, false)?;
        self.rewrite_subrange(start, end, MemoryState::Reserve, MemoryProtection::NoAccess);
        Ok((start, aligned_size))
    }

    /// preview_release - Memvalidasi `release` dan menghitung ukuran total tanpa `clone()`.
    pub fn preview_release(&self, allocation_base: u64) -> Result<u64, VirtualMemoryError> {
        let mut total = 0u64;
        let mut found = false;
        let idx = self.regions.partition_point(|r| r.base < allocation_base);
        for region in &self.regions[idx..] {
            if region.allocation_base != allocation_base {
                break;
            }
            found = true;
            total = total
                .checked_add(region.size)
                .ok_or(VirtualMemoryError::InvalidRange)?;
        }
        if !found {
            return Err(VirtualMemoryError::InvalidAddress);
        }
        Ok(total)
    }

    /// release - Menghapus seluruh region milik alokasi `allocation_base`.
    ///
    /// # Parameters
    /// - `allocation_base`: Alamat basis tepat milik alokasi induk.
    ///
    /// # Returns
    /// `Ok(total_size)` ukuran total alokasi untuk diteruskan ke `sys_munmap`.
    ///
    /// # Errors
    /// Mengembalikan `VirtualMemoryError::InvalidAddress` bila bukan basis alokasi aktif.
    ///
    /// # Context
    /// Menolak pelepasan di tengah-tengah alokasi sesuai kontrak Win32 `MEM_RELEASE`.
    pub fn release(&mut self, allocation_base: u64) -> Result<u64, VirtualMemoryError> {
        let lo = self.regions.partition_point(|r| r.base < allocation_base);
        let mut hi = lo;
        let mut total = 0u64;
        while hi < self.regions.len() && self.regions[hi].allocation_base == allocation_base {
            total = total
                .checked_add(self.regions[hi].size)
                .ok_or(VirtualMemoryError::InvalidRange)?;
            hi += 1;
        }
        if hi == lo {
            return Err(VirtualMemoryError::InvalidAddress);
        }
        self.regions.drain(lo..hi);
        Ok(total)
    }

    /// preview_protect - Memvalidasi `protect` tanpa alokasi/mutasi sehingga bebas `clone()`.
    pub fn preview_protect(
        &self,
        address: u64,
        size: u64,
    ) -> Result<(u64, u64, MemoryProtection), VirtualMemoryError> {
        let (start, aligned_size) = align_range(address, size)?;
        let end = start
            .checked_add(aligned_size)
            .ok_or(VirtualMemoryError::InvalidRange)?;
        let (_, old_protect) = self.range_is_within_allocation(start, end, true)?;
        Ok((start, aligned_size, old_protect))
    }

    /// protect - Mengubah proteksi halaman pada sub-rentang ter-commit dan mengembalikan proteksi lama.
    ///
    /// # Parameters
    /// - `address`: Alamat awal perubahan proteksi.
    /// - `size`: Ukuran rentang dalam byte.
    /// - `new_protect`: Proteksi baru.
    ///
    /// # Returns
    /// `Ok((aligned_base, aligned_size, old_protect))` dari halaman pertama.
    ///
    /// # Errors
    /// Mengembalikan `VirtualMemoryError::InvalidRange` atau `NotReserved`.
    ///
    /// # Context
    /// Seluruh halaman pada rentang wajib berada di dalam satu alokasi induk dan berstatus `Commit`.
    pub fn protect(
        &mut self,
        address: u64,
        size: u64,
        new_protect: MemoryProtection,
    ) -> Result<(u64, u64, MemoryProtection), VirtualMemoryError> {
        let (start, aligned_size) = align_range(address, size)?;
        let end = start
            .checked_add(aligned_size)
            .ok_or(VirtualMemoryError::InvalidRange)?;
        let (_, old_protect) = self.range_is_within_allocation(start, end, true)?;
        self.rewrite_subrange(start, end, MemoryState::Commit, new_protect);
        Ok((start, aligned_size, old_protect))
    }

    /// query - Mengembalikan `MemoryBasicInformation` untuk region yang memuat `address`.
    ///
    /// # Parameters
    /// - `address`: Alamat virtual yang diperiksa.
    ///
    /// # Returns
    /// Struct `MemoryBasicInformation` 48-byte sesuai ABI Windows x64.
    ///
    /// # Context
    /// Mengembalikan `MEM_FREE` jika alamat tidak berada pada alokasi aktif mana pun.
    pub fn query(&self, address: u64) -> MemoryBasicInformation {
        let page_addr = align_down(address);
        let idx = self.first_ending_after(page_addr);
        if let Some(region) = self.regions.get(idx) {
            let reg_end = region.base.saturating_add(region.size);
            if page_addr >= region.base && page_addr < reg_end {
                return MemoryBasicInformation {
                    base_address: page_addr,
                    allocation_base: region.allocation_base,
                    allocation_protect: region.allocation_protect.to_win32_flags(),
                    partition_id: 0,
                    padding0: 0,
                    region_size: reg_end.saturating_sub(page_addr),
                    state: region.state.to_win32_flags(),
                    protect: region.protect.to_win32_flags(),
                    memory_type: MEM_PRIVATE,
                    padding1: 0,
                };
            }
            let free_size = region.base.saturating_sub(page_addr);
            return MemoryBasicInformation {
                base_address: page_addr,
                allocation_base: 0,
                allocation_protect: 0,
                partition_id: 0,
                padding0: 0,
                region_size: free_size,
                state: MemoryState::Free.to_win32_flags(),
                protect: MemoryProtection::NoAccess.to_win32_flags(),
                memory_type: 0,
                padding1: 0,
            };
        }
        let free_size = WIN64_MAX_USER_ADDRESS.saturating_sub(page_addr);
        MemoryBasicInformation {
            base_address: page_addr,
            allocation_base: 0,
            allocation_protect: 0,
            partition_id: 0,
            padding0: 0,
            region_size: free_size,
            state: MemoryState::Free.to_win32_flags(),
            protect: MemoryProtection::NoAccess.to_win32_flags(),
            memory_type: 0,
            padding1: 0,
        }
    }

    /// allocations_bases - Mengembalikan daftar basis alokasi aktif unik untuk cleanup.
    ///
    /// # Returns
    /// `SmallVec<[(u64, u64); 16]>` berisi pasangan `(allocation_base, total_size)`.
    ///
    /// # Context
    /// Dipakai saat `SharedRuntimeState` di-drop agar seluruh mapping terlepas rapi.
    pub fn allocations_bases(&self) -> SmallVec<[(u64, u64); 16]> {
        let mut bases: SmallVec<[(u64, u64); 16]> = SmallVec::new();
        for region in &self.regions {
            if let Some((_, total)) = bases
                .iter_mut()
                .find(|(base, _)| *base == region.allocation_base)
            {
                *total = total.saturating_add(region.size);
            } else {
                bases.push((region.allocation_base, region.size));
            }
        }
        bases
    }
}

#[cfg(test)]
mod tests {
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
}
