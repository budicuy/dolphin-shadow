// Copyright (c) budicuy by dolphin developer 2026
//! Operasi slot TLS/FLS per-thread, static TLS template, dan penghancuran callback FLS.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, Ordering};
use windows_runtime::MAX_STATIC_TLS_SLOTS;

use crate::HostError;
use crate::platform::allocator::MmapAllocator;
use super::context::ThreadContext;
use core::num::NonZeroUsize;
use super::teb_peb::{
    FLS_SLOT_COUNT, FlsCallbackFn, StaticTlsBlock, TLS_EXPANSION_PAGE_SIZE,
    TLS_SLOT_COUNT, TLS_TOTAL_SLOT_COUNT, TlsExpansionBlock,
};
use crate::platform::syscall::{MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, sys_mmap};

impl ThreadContext {
    /// tls_alloc - Mengalokasikan satu indeks TLS kosong dari 64 slot yang tersedia.
    ///
    /// # Returns
    /// `Some(index)` pada rentang `0..64`, atau `None` jika seluruh slot sudah terpakai.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn tls_alloc(&mut self) -> Option<u32> {
        for index in 0..TLS_SLOT_COUNT {
            let bit = 1u64 << index;
            if (self.tls_allocated_mask & bit) == 0 {
                self.tls_allocated_mask |= bit;
                if let Some(slot) = self.teb_mut().tls_slots.get_mut(index) {
                    *slot = 0;
                }
                if let Some(ptr_slot) = self.tls_ptrs.get_mut(index) {
                    *ptr_slot = core::ptr::null_mut();
                }
                return u32::try_from(index).ok();
            }
        }
        None
    }

    /// tls_get_value - Membaca nilai slot TLS pada `index`.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS hasil `tls_alloc`.
    ///
    /// # Returns
    /// `Some(value)` bila indeks valid dan sedang teralokasi.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn tls_get_value(&self, index: u32) -> Option<u64> {
        let idx = usize::try_from(index).ok()?;
        if idx >= TLS_SLOT_COUNT || (self.tls_allocated_mask & (1u64 << idx)) == 0 {
            return None;
        }
        self.teb().tls_slots.get(idx).copied()
    }

    /// tls_set_value - Menyimpan nilai 64-bit ke dalam slot TLS `index`.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS hasil `tls_alloc`.
    /// - `value`: Nilai pointer atau integer 64-bit.
    ///
    /// # Returns
    /// `true` jika slot valid dan diperbarui, `false` selain itu.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn tls_set_value(&mut self, index: u32, value: u64) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        if idx >= TLS_SLOT_COUNT || (self.tls_allocated_mask & (1u64 << idx)) == 0 {
            return false;
        }
        if let Some(slot) = self.teb_mut().tls_slots.get_mut(idx) {
            *slot = value;
            true
        } else {
            false
        }
    }

    /// tls_get_ptr - Membaca pointer TLS pada `index` dengan menjaga strict provenance.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS hasil `tls_alloc`.
    ///
    /// # Returns
    /// `Some(*mut u8)` bila indeks valid dan sedang teralokasi.
    ///
    /// # Context
    /// Mempertahankan provenance pointer asli tanpa round-trip integer-ke-pointer.
    pub fn tls_get_ptr(&self, index: u32) -> Option<*mut u8> {
        let idx = usize::try_from(index).ok()?;
        if idx >= TLS_SLOT_COUNT || (self.tls_allocated_mask & (1u64 << idx)) == 0 {
            return None;
        }
        self.tls_ptrs.get(idx).copied()
    }

    /// tls_set_ptr - Menyimpan pointer TLS dengan provenance utuh serta menyinkronkan `TEB.tls_slots`.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS hasil `tls_alloc`.
    /// - `value`: Pointer `*mut u8` (boleh null atau sentinel tanpa provenance).
    ///
    /// # Returns
    /// `true` jika slot valid dan diperbarui, `false` selain itu.
    ///
    /// # Context
    /// Menyimpan `*mut u8` asli di `tls_ptrs` dan alamat numeriknya di `gs:[0x1480]`.
    pub fn tls_set_ptr(&mut self, index: u32, value: *mut u8) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        if idx >= TLS_SLOT_COUNT || (self.tls_allocated_mask & (1u64 << idx)) == 0 {
            return false;
        }
        let raw_addr = u64::try_from(value.addr()).unwrap_or(0);
        if let Some(slot) = self.teb_mut().tls_slots.get_mut(idx) {
            *slot = raw_addr;
        } else {
            return false;
        }
        if let Some(ptr_slot) = self.tls_ptrs.get_mut(idx) {
            *ptr_slot = value;
            true
        } else {
            false
        }
    }

    /// allocate_static_tls_block - Mematerialisasi blok `.tls` modul ke slot `gs:[0x58][slot]`.
    ///
    /// # Parameters
    /// - `slot`: Indeks slot Static TLS (`0..MAX_STATIC_TLS_SLOTS`).
    /// - `template`: Byte raw data template `.tls` dari modul.
    /// - `zero_fill`: Jumlah byte nol tambahan setelah `template`.
    ///
    /// # Returns
    /// Pointer `NonNull<u8>` blok Static TLS milik thread ini.
    ///
    /// # Errors
    /// Mengembalikan `HostError::IoError` bila slot penuh atau ukuran overflow.
    ///
    /// # Context
    /// Pointer blok disimpan ke tabel `static_tls_array_mapping` yang ditunjuk `gs:[0x58]`.
    pub fn allocate_static_tls_block(
        &mut self,
        slot: u32,
        template: &[u8],
        zero_fill: usize,
    ) -> Result<NonNull<u8>, HostError> {
        let index = usize::try_from(slot).map_err(|_| HostError::IoError("TLS slot overflow"))?;
        if index >= MAX_STATIC_TLS_SLOTS {
            return Err(HostError::IoError("static TLS slot capacity exhausted"));
        }
        let total = template
            .len()
            .checked_add(zero_fill)
            .ok_or(HostError::IoError("static TLS size overflow"))?
            .max(1);
        let layout = Layout::from_size_align(total, 16)
            .map_err(|_| HostError::IoError("invalid static TLS layout"))?;
        let allocator = MmapAllocator::new();
        // SAFETY: `layout` valid dan non-nol.
        let raw = unsafe { allocator.alloc(layout) };
        let ptr = NonNull::new(raw).ok_or(HostError::IoError("failed to allocate static TLS block"))?;

        // SAFETY: `ptr` valid dan writable sepanjang `total >= template.len() + zero_fill`.
        unsafe {
            core::ptr::write_bytes(ptr.as_ptr(), 0, total);
            if !template.is_empty() {
                core::ptr::copy_nonoverlapping(template.as_ptr(), ptr.as_ptr(), template.len());
            }
        }

        if let Some(old_block) = self.static_tls_blocks[index].replace(StaticTlsBlock {
            ptr,
            size: total,
        }) && let Ok(old_layout) = Layout::from_size_align(old_block.size, 16)
        {
            // SAFETY: Blok lama dimiliki eksklusif oleh slot ini dan dilepas tepat sekali.
            unsafe { allocator.dealloc(old_block.ptr.as_ptr(), old_layout) };
        }

        let ptr_addr = u64::try_from(ptr.as_ptr().addr())
            .map_err(|_| HostError::IoError("static TLS pointer exceeds 64-bit"))?;
        // SAFETY: `static_tls_array_mapping` memiliki `MAX_STATIC_TLS_SLOTS` elemen `u64`.
        unsafe {
            let table = self.static_tls_array_mapping.cast::<AtomicU64>().as_ptr();
            (*table.add(index)).store(ptr_addr, Ordering::Release);
        }

        Ok(ptr)
    }

    /// try_populate_static_tls_slot - Mengisi slot Static TLS kosong pada array `gs:[0x58]` thread lain.
    ///
    /// # Parameters
    /// - `tls_array_ptr`: Alamat tabel `gs:[0x58]` milik thread target.
    /// - `slot`: Indeks slot Static TLS (`0..MAX_STATIC_TLS_SLOTS`).
    /// - `template`: Byte raw data template `.tls` dari modul.
    /// - `zero_fill`: Jumlah byte nol tambahan setelah `template`.
    ///
    /// # Returns
    /// `Ok(Some((ptr, total)))` bila slot sebelumnya nol dan berhasil diisi lewat CAS,
    /// `Ok(None)` bila slot sudah terisi.
    ///
    /// # Errors
    /// Mengembalikan `HostError::IoError` bila slot di luar batas atau alokasi overflow.
    ///
    /// # Safety
    /// Pemanggil wajib menjamin `tls_array_ptr` tetap ter-map (`MAX_STATIC_TLS_SLOTS * 8` byte)
    /// selama fungsi ini berjalan (misalnya di bawah `ACTIVE_RUNTIME` lock).
    pub unsafe fn try_populate_static_tls_slot(
        tls_array_ptr: u64,
        slot: u32,
        template: &[u8],
        zero_fill: usize,
    ) -> Result<Option<(NonNull<u8>, usize)>, HostError> {
        if tls_array_ptr == 0 {
            return Ok(None);
        }
        let index = usize::try_from(slot).map_err(|_| HostError::IoError("TLS slot overflow"))?;
        if index >= MAX_STATIC_TLS_SLOTS {
            return Err(HostError::IoError("static TLS slot capacity exhausted"));
        }
        let arr_usize = usize::try_from(tls_array_ptr)
            .map_err(|_| HostError::IoError("TLS array pointer overflow"))?;
        let table = core::ptr::with_exposed_provenance::<AtomicU64>(arr_usize);
        // SAFETY: Pemanggil menjamin `tls_array_ptr` valid sepanjang `MAX_STATIC_TLS_SLOTS * 8` byte.
        let slot_ref = unsafe { &*table.add(index) };
        if slot_ref.load(Ordering::Acquire) != 0 {
            return Ok(None);
        }
        let total = template
            .len()
            .checked_add(zero_fill)
            .ok_or(HostError::IoError("static TLS size overflow"))?
            .max(1);
        let layout = Layout::from_size_align(total, 16)
            .map_err(|_| HostError::IoError("invalid static TLS layout"))?;
        let allocator = MmapAllocator::new();
        // SAFETY: `layout` valid dan non-nol.
        let raw = unsafe { allocator.alloc(layout) };
        let ptr =
            NonNull::new(raw).ok_or(HostError::IoError("failed to allocate static TLS block"))?;
        // SAFETY: `ptr` baru dialokasikan dan writable sepanjang `total >= template.len()`.
        unsafe {
            core::ptr::write_bytes(ptr.as_ptr(), 0, total);
            if !template.is_empty() {
                core::ptr::copy_nonoverlapping(template.as_ptr(), ptr.as_ptr(), template.len());
            }
        }
        let ptr_addr = u64::try_from(ptr.as_ptr().addr())
            .map_err(|_| HostError::IoError("static TLS pointer exceeds 64-bit"))?;
        if slot_ref
            .compare_exchange(0, ptr_addr, Ordering::Release, Ordering::Relaxed)
            .is_ok()
        {
            Ok(Some((ptr, total)))
        } else {
            // SAFETY: CAS gagal sehingga tidak ada thread lain yang melihat `ptr`.
            unsafe { allocator.dealloc(ptr.as_ptr(), layout) };
            Ok(None)
        }
    }

    /// fls_alloc - Mengalokasikan satu slot Fiber-Local Storage (FLS) dengan destructor opsional.
    ///
    /// # Parameters
    /// - `callback`: Fungsi `extern "win64" fn(*mut u8)` yang dipanggil saat `FlsFree` atau exit.
    ///
    /// # Returns
    /// `Some(index)` pada rentang `0..64`, atau `None` jika slot penuh.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn fls_alloc(&mut self, callback: FlsCallbackFn) -> Option<u32> {
        for (index, slot) in self.fls_slots.iter_mut().enumerate() {
            if !slot.allocated {
                slot.allocated = true;
                slot.value = core::ptr::null_mut();
                slot.callback = callback;
                return u32::try_from(index).ok();
            }
        }
        None
    }

    /// fls_get_value - Membaca nilai pointer FLS pada `index`.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS hasil `fls_alloc`.
    ///
    /// # Returns
    /// `Some(*mut u8)` bila slot valid dan teralokasi.
    ///
    /// # Context
    /// Menjaga strict provenance pointer asli.
    pub fn fls_get_value(&self, index: u32) -> Option<*mut u8> {
        let idx = usize::try_from(index).ok()?;
        let slot = self.fls_slots.get(idx)?;
        if !slot.allocated {
            return None;
        }
        Some(slot.value)
    }

    /// fls_set_value - Menyimpan nilai pointer FLS pada `index`.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS hasil `fls_alloc`.
    /// - `value`: Pointer nilai yang akan disimpan.
    ///
    /// # Returns
    /// `true` jika slot valid dan diperbarui.
    ///
    /// # Context
    /// Menjaga strict provenance pointer asli.
    pub fn fls_set_value(&mut self, index: u32, value: *mut u8) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        let Some(slot) = self.fls_slots.get_mut(idx) else {
            return false;
        };
        if !slot.allocated {
            return false;
        }
        slot.value = value;
        true
    }

    /// take_fls_entry - Mengosongkan slot FLS dan mengembalikan `(callback, value)` untuk dipanggil di luar borrow.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS yang akan dilepas.
    ///
    /// # Returns
    /// `Some((callback, value))` jika slot valid dan berhasil dibebaskan.
    ///
    /// # Context
    /// Memungkinkan pemanggil melepas borrow `&mut RuntimeState` sebelum memanggil callback Win64.
    pub fn take_fls_entry(&mut self, index: u32) -> Option<(FlsCallbackFn, *mut u8)> {
        let idx = usize::try_from(index).ok()?;
        let slot = self.fls_slots.get_mut(idx)?;
        if !slot.allocated {
            return None;
        }
        let cb = slot.callback.take();
        let val = slot.value;
        slot.value = core::ptr::null_mut();
        slot.allocated = false;
        Some((cb, val))
    }

    /// take_all_fls_destructors - Mengosongkan seluruh slot FLS aktif dan mengembalikan callback pending.
    ///
    /// # Returns
    /// Array callback dan jumlah elemen aktif yang siap dieksekusi di luar borrow.
    ///
    /// # Context
    /// Mencegah reentransi `&mut RuntimeState` saat destructor FLS memanggil API Win64.
    pub fn take_all_fls_destructors(&mut self) -> ([(FlsCallbackFn, *mut u8); FLS_SLOT_COUNT], usize) {
        let mut pending = [(None, core::ptr::null_mut()); FLS_SLOT_COUNT];
        let mut count = 0usize;
        for slot in &mut self.fls_slots {
            if slot.allocated {
                let cb = slot.callback.take();
                let val = slot.value;
                slot.value = core::ptr::null_mut();
                slot.allocated = false;
                if cb.is_some() && !val.is_null() {
                    pending[count] = (cb, val);
                    count = count.saturating_add(1);
                }
            }
        }
        (pending, count)
    }

    /// fls_free - Membebaskan slot FLS dan memanggil destructor jika terpasang serta nilai non-null.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS yang akan dilepas.
    ///
    /// # Returns
    /// `true` jika slot valid dan berhasil dibebaskan.
    ///
    /// # Context
    /// Destructor dipanggil di luar borrow `self.fls_slots` agar aman terhadap reentransi.
    pub fn fls_free(&mut self, index: u32) -> bool {
        let Some((callback, value)) = self.take_fls_entry(index) else {
            return false;
        };
        if let Some(func) = callback
            && !value.is_null()
        {
            func(value);
        }
        true
    }

    /// run_fls_destructors - Menjalankan seluruh destructor FLS aktif sebelum proses/thread berakhir.
    ///
    /// # Context
    /// Setiap slot dikosongkan sebelum callback dipanggil agar tidak pernah terpanggil dua kali.
    pub fn run_fls_destructors(&mut self) {
        let (pending, count) = self.take_all_fls_destructors();
        for (callback, value) in pending.into_iter().take(count) {
            if let Some(func) = callback {
                func(value);
            }
        }
    }

    fn ensure_tls_expansion(&mut self) -> Option<&mut TlsExpansionBlock> {
        if self.tls_expansion_mapping.is_none() {
            let exp_len = NonZeroUsize::new(TLS_EXPANSION_PAGE_SIZE)?;
            let mapping = sys_mmap(
                None,
                exp_len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                None,
                0,
            )
            .ok()?;
            let addr = u64::try_from(mapping.as_ptr().addr()).unwrap_or(0);
            self.teb_mut().tls_expansion_slots = addr;
            self.tls_expansion_mapping = Some(mapping.cast::<TlsExpansionBlock>());
        }
        let mut ptr = self.tls_expansion_mapping?;
        // SAFETY: `ptr` menunjuk mapping `mmap` unik 0x5000B terinisialisasi nol milik `&mut self`.
        Some(unsafe { ptr.as_mut() })
    }

    /// tls_get_ptr_slot_gen - Membaca slot TLS (`0..1088`) sambil mereset nilai basi bila generasi proses berubah.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS (`0..1088`).
    /// - `process_gen`: Counter generasi proses-wide untuk slot `index`.
    ///
    /// # Returns
    /// `Some(*mut u8)` bila `index < 1088` (otomatis `null` jika slot baru dialokasikan ulang).
    ///
    /// # Context
    /// Mencegah kebocoran pointer basi antar-thread setelah `TlsFree` diikuti `TlsAlloc`.
    pub fn tls_get_ptr_slot_gen(&mut self, index: u32, process_gen: u32) -> Option<*mut u8> {
        let idx = usize::try_from(index).ok()?;
        if idx < TLS_SLOT_COUNT {
            if self.tls_generations[idx] != process_gen {
                self.tls_generations[idx] = process_gen;
                self.tls_ptrs[idx] = core::ptr::null_mut();
                if let Some(slot) = self.teb_mut().tls_slots.get_mut(idx) {
                    *slot = 0;
                }
            }
            return self.tls_ptrs.get(idx).copied();
        }
        if idx >= TLS_TOTAL_SLOT_COUNT {
            return None;
        }
        let exp_idx = idx - TLS_SLOT_COUNT;
        let Some(mut exp_ptr) = self.tls_expansion_mapping else {
            return Some(core::ptr::null_mut());
        };
        // SAFETY: `exp_ptr` menunjuk `TlsExpansionBlock` milik unik `&mut self`.
        let block = unsafe { exp_ptr.as_mut() };
        if block.gens[exp_idx] != process_gen {
            block.gens[exp_idx] = process_gen;
            block.ptrs[exp_idx] = core::ptr::null_mut();
            block.raw_slots[exp_idx] = 0;
        }
        Some(block.ptrs[exp_idx])
    }

    /// tls_set_ptr_slot_gen - Menyimpan slot TLS (`0..1088`) dan menyinkronkan generasi proses-wide.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS (`0..1088`).
    /// - `value`: Pointer `*mut u8` dengan strict provenance.
    /// - `process_gen`: Counter generasi proses-wide untuk slot `index`.
    ///
    /// # Returns
    /// `true` jika `index < 1088` dan slot berhasil diperbarui.
    ///
    /// # Context
    /// Mencegah penulisan/pembacaan nilai basi setelah reuse slot oleh thread lain.
    pub fn tls_set_ptr_slot_gen(&mut self, index: u32, value: *mut u8, process_gen: u32) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        let raw_addr = u64::try_from(value.addr()).unwrap_or(0);
        if idx < TLS_SLOT_COUNT {
            self.tls_generations[idx] = process_gen;
            if let Some(slot) = self.teb_mut().tls_slots.get_mut(idx) {
                *slot = raw_addr;
            } else {
                return false;
            }
            if let Some(ptr_slot) = self.tls_ptrs.get_mut(idx) {
                *ptr_slot = value;
                return true;
            }
            return false;
        }
        if idx >= TLS_TOTAL_SLOT_COUNT {
            return false;
        }
        let Some(block) = self.ensure_tls_expansion() else {
            return false;
        };
        let exp_idx = idx - TLS_SLOT_COUNT;
        block.gens[exp_idx] = process_gen;
        block.raw_slots[exp_idx] = raw_addr;
        block.ptrs[exp_idx] = value;
        true
    }

    /// fls_get_value_gen - Membaca nilai FLS per-thread sambil memeriksa generasi proses-wide.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS (`0..64`).
    /// - `process_gen`: Counter generasi proses-wide untuk slot `index`.
    ///
    /// # Returns
    /// `Some(*mut u8)` bila `index < 64` (`null` jika slot baru dialokasikan ulang).
    ///
    /// # Context
    /// Memungkinkan slot FLS yang dialokasikan main thread dibaca aman oleh worker thread.
    pub fn fls_get_value_gen(&mut self, index: u32, process_gen: u32) -> Option<*mut u8> {
        let idx = usize::try_from(index).ok()?;
        if idx >= FLS_SLOT_COUNT {
            return None;
        }
        if self.fls_generations[idx] != process_gen {
            self.fls_generations[idx] = process_gen;
            self.fls_slots[idx].value = core::ptr::null_mut();
        }
        Some(self.fls_slots[idx].value)
    }

    /// fls_set_value_gen - Menyimpan nilai FLS per-thread dan menyinkronkan generasi proses-wide.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS (`0..64`).
    /// - `value`: Pointer nilai FLS.
    /// - `process_gen`: Counter generasi proses-wide untuk slot `index`.
    ///
    /// # Returns
    /// `true` jika `index < 64` dan nilai berhasil disimpan.
    ///
    /// # Context
    /// Memungkinkan slot FLS yang dialokasikan main thread diisi aman oleh worker thread.
    pub fn fls_set_value_gen(&mut self, index: u32, value: *mut u8, process_gen: u32) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        if idx >= FLS_SLOT_COUNT {
            return false;
        }
        self.fls_generations[idx] = process_gen;
        self.fls_slots[idx].value = value;
        true
    }

    /// take_fls_value_for_slot - Mengambil dan mengosongkan nilai FLS satu slot pada thread ini.
    ///
    /// # Parameters
    /// - `index`: Indeks FLS (`0..64`).
    /// - `process_gen`: Counter generasi slot saat ini sebelum di-free.
    ///
    /// # Returns
    /// Pointer nilai yang tersimpan bila cocok dengan generasi aktif, selain itu null.
    ///
    /// # Context
    /// Dipanggil oleh `FlsFree` untuk mengeksekusi destructor di luar lock.
    pub fn take_fls_value_for_slot(&mut self, index: u32, process_gen: u32) -> *mut u8 {
        let Ok(idx) = usize::try_from(index) else {
            return core::ptr::null_mut();
        };
        if idx >= FLS_SLOT_COUNT {
            return core::ptr::null_mut();
        }
        if self.fls_generations[idx] != process_gen {
            self.fls_generations[idx] = process_gen;
            self.fls_slots[idx].value = core::ptr::null_mut();
            return core::ptr::null_mut();
        }
        let val = self.fls_slots[idx].value;
        self.fls_slots[idx].value = core::ptr::null_mut();
        val
    }

    /// snapshot_fls_values - Mengambil salinan seluruh nilai FLS non-null milik thread ini untuk exit.
    ///
    /// # Returns
    /// Tuple `(values, generations)` ukuran `FLS_SLOT_COUNT`.
    ///
    /// # Context
    /// Seluruh slot lokal di-reset ke null agar destructor tidak pernah dipanggil ganda.
    pub fn snapshot_and_clear_fls_values(
        &mut self,
    ) -> ([*mut u8; FLS_SLOT_COUNT], [u32; FLS_SLOT_COUNT]) {
        let mut vals = [core::ptr::null_mut(); FLS_SLOT_COUNT];
        let gens = self.fls_generations;
        for (idx, slot) in self.fls_slots.iter_mut().enumerate() {
            vals[idx] = slot.value;
            slot.value = core::ptr::null_mut();
        }
        (vals, gens)
    }

    /// tls_free - Membebaskan slot TLS pada `index`.
    ///
    /// # Parameters
    /// - `index`: Indeks TLS yang akan dilepas.
    ///
    /// # Returns
    /// `true` jika slot valid dan berhasil dilepas, `false` selain itu.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn tls_free(&mut self, index: u32) -> bool {
        let Ok(idx) = usize::try_from(index) else {
            return false;
        };
        if idx >= TLS_SLOT_COUNT || (self.tls_allocated_mask & (1u64 << idx)) == 0 {
            return false;
        }
        self.tls_allocated_mask &= !(1u64 << idx);
        if let Some(slot) = self.teb_mut().tls_slots.get_mut(idx) {
            *slot = 0;
        }
        if let Some(ptr_slot) = self.tls_ptrs.get_mut(idx) {
            *ptr_slot = core::ptr::null_mut();
        }
        true
    }
}

pub(super) fn ring_push_bytes(out: &mut [u8], pos: &mut usize, src: &[u8]) {
    let avail = out.len().saturating_sub(*pos);
    let count = avail.min(src.len());
    if count > 0 {
        out[*pos..*pos + count].copy_from_slice(&src[..count]);
        *pos += count;
    }
}

pub(super) fn ring_push_hex_u64(out: &mut [u8], pos: &mut usize, mut value: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut digits = [0u8; 16];
    let mut len = 0usize;
    if value == 0 {
        digits[0] = b'0';
        len = 1;
    } else {
        while value != 0 && len < 16 {
            let nibble = usize::try_from(value & 0xF).unwrap_or(0);
            digits[len] = HEX[nibble];
            len += 1;
            value >>= 4;
        }
    }
    while len > 0 {
        len -= 1;
        ring_push_bytes(out, pos, &digits[len..len + 1]);
    }
}
