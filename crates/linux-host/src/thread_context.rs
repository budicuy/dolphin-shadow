// Copyright (c) budicuy by dolphin developer 2026
//! Thread Environment Block (TEB), Process Environment Block (PEB), `ARCH_SET_GS`, dan TLS 64-slot.

use core::num::NonZeroUsize;
use core::ptr::NonNull;

use crate::HostError;
use crate::syscall::{
    ARCH_SET_GS, MAP_ANONYMOUS, MAP_PRIVATE, PROT_READ, PROT_WRITE, sys_arch_prctl, sys_getpid,
    sys_gettid, sys_mmap, sys_munmap,
};

const TEB_PAGE_SIZE: usize = 0x2000;
const PEB_PAGE_SIZE: usize = 0x1000;
const TLS_SLOT_COUNT: usize = 64;

/// ProcessEnvironmentBlock - Layout minimal PEB Windows x64 fixed-width.
#[repr(C)]
pub struct ProcessEnvironmentBlock {
    /// Penanda status pewarisan alamat.
    pub inherited_address_space: u8,
    /// Penanda opsi image file execution.
    pub read_image_file_exec_options: u8,
    /// Penanda proses sedang di-debug.
    pub being_debugged: u8,
    /// Bitfield flag PEB.
    pub bit_field: u8,
    /// Padding penyelarasan 4-byte.
    pub padding0: u32,
    /// Handle mutant proses (tidak dipakai di M0).
    pub mutant: u64,
    /// Alamat basis image executable utama yang dipetakan.
    pub image_base_address: u64,
}

const _: () = assert!(core::mem::size_of::<ProcessEnvironmentBlock>() == 24);
const _: () = assert!(core::mem::offset_of!(ProcessEnvironmentBlock, image_base_address) == 0x10);

/// ThreadEnvironmentBlock - Layout minimal TEB Windows x64 dengan offset ABI terverifikasi.
#[repr(C)]
pub struct ThreadEnvironmentBlock {
    /// Daftar handler exception (`gs:[0x00]`).
    pub exception_list: u64,
    /// Batas atas stack thread (`gs:[0x08]`).
    pub stack_base: u64,
    /// Batas bawah stack thread (`gs:[0x10]`).
    pub stack_limit: u64,
    /// Padding blok NT_TIB hingga offset `0x30`.
    pub nt_tib_padding: [u64; 3],
    /// Self-pointer ke TEB itu sendiri (`gs:[0x30]`).
    pub self_pointer: u64,
    /// Pointer lingkungan privat (`gs:[0x38]`).
    pub environment_pointer: u64,
    /// UniqueProcessId (`gs:[0x40]`).
    pub process_id: u64,
    /// UniqueThreadId (`gs:[0x48]`).
    pub thread_id: u64,
    /// Handle RPC aktif (`gs:[0x50]`).
    pub active_rpc_handle: u64,
    /// Pointer array TLS statis (`gs:[0x58]`).
    pub thread_local_storage_pointer: u64,
    /// Pointer ke `ProcessEnvironmentBlock` (`gs:[0x60]`).
    pub process_environment_block: u64,
    /// Nilai last-error thread Win32 (`gs:[0x68]`).
    pub last_error_value: u32,
    /// Padding penyelarasan hingga offset slot TLS `0x1480`.
    pub reserved_before_tls: [u8; 0x1480 - 0x6C],
    /// 64 slot Thread-Local Storage dinamis (`gs:[0x1480]`).
    pub tls_slots: [u64; TLS_SLOT_COUNT],
}

const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, stack_base) == 0x08);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, stack_limit) == 0x10);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, self_pointer) == 0x30);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, process_id) == 0x40);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, thread_id) == 0x48);
const _: () =
    assert!(core::mem::offset_of!(ThreadEnvironmentBlock, process_environment_block) == 0x60);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, last_error_value) == 0x68);
const _: () = assert!(core::mem::offset_of!(ThreadEnvironmentBlock, tls_slots) == 0x1480);
const _: () = assert!(core::mem::size_of::<ThreadEnvironmentBlock>() == 0x1680);

/// ThreadContext - Kepemilikan memori `TEB`/`PEB`, status `GS`, dan bitmap TLS 64-slot.
pub struct ThreadContext {
    teb_mapping: NonNull<u8>,
    peb_mapping: NonNull<u8>,
    tls_allocated_mask: u64,
    tls_ptrs: [*mut u8; TLS_SLOT_COUNT],
    gs_installed: bool,
}

impl ThreadContext {
    /// allocate - Mengalokasikan dan menginisialisasi `TEB` dan `PEB` di memori `mmap`.
    ///
    /// # Parameters
    /// - `image_base_address`: Alamat basis image PE32+ yang sudah dipetakan.
    /// - `stack_base`: Batas atas stack thread saat masuk executable.
    /// - `stack_limit`: Batas bawah perkiraan stack thread.
    ///
    /// # Returns
    /// Instance `ThreadContext` siap dipasang ke register segmen `GS`.
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed` bila `mmap` gagal.
    ///
    /// # Context
    /// Memori `mmap` otomatis di-zero oleh kernel Linux dan dilepas saat `Drop`.
    pub fn allocate(
        image_base_address: u64,
        stack_base: u64,
        stack_limit: u64,
    ) -> Result<Self, HostError> {
        let Some(teb_len) = NonZeroUsize::new(TEB_PAGE_SIZE) else {
            return Err(HostError::IoError("invalid TEB mapping size"));
        };
        let Some(peb_len) = NonZeroUsize::new(PEB_PAGE_SIZE) else {
            return Err(HostError::IoError("invalid PEB mapping size"));
        };

        let teb_mapping = sys_mmap(
            None,
            teb_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        )
        .map_err(HostError::SyscallFailed)?;

        let peb_mapping = match sys_mmap(
            None,
            peb_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) {
            Ok(ptr) => ptr,
            Err(err) => {
                let _ = sys_munmap(teb_mapping, teb_len);
                return Err(HostError::SyscallFailed(err));
            }
        };

        let teb_addr = u64::try_from(teb_mapping.as_ptr().addr())
            .map_err(|_| HostError::IoError("TEB address exceeds 64-bit"))?;
        let peb_addr = u64::try_from(peb_mapping.as_ptr().addr())
            .map_err(|_| HostError::IoError("PEB address exceeds 64-bit"))?;

        // SAFETY: `peb_mapping` berukuran 4096 byte dan unik, cukup untuk `ProcessEnvironmentBlock`.
        unsafe {
            let peb_ptr = peb_mapping.cast::<ProcessEnvironmentBlock>().as_ptr();
            (*peb_ptr).image_base_address = image_base_address;
        }

        // SAFETY: `teb_mapping` berukuran 8192 byte dan unik, cukup untuk `ThreadEnvironmentBlock` (0x1680 byte).
        unsafe {
            let teb_ptr = teb_mapping.cast::<ThreadEnvironmentBlock>().as_ptr();
            (*teb_ptr).stack_base = stack_base;
            (*teb_ptr).stack_limit = stack_limit;
            (*teb_ptr).self_pointer = teb_addr;
            (*teb_ptr).process_id = u64::from(sys_getpid());
            (*teb_ptr).thread_id = u64::from(sys_gettid());
            (*teb_ptr).process_environment_block = peb_addr;
        }

        Ok(Self {
            teb_mapping,
            peb_mapping,
            tls_allocated_mask: 0,
            tls_ptrs: [core::ptr::null_mut(); TLS_SLOT_COUNT],
            gs_installed: false,
        })
    }

    /// install_gs - Memasang alamat `TEB` sebagai basis register segmen `GS` thread aktif.
    ///
    /// # Returns
    /// `Ok(())` bila `arch_prctl(ARCH_SET_GS)` berhasil.
    ///
    /// # Errors
    /// Mengembalikan `HostError::SyscallFailed` bila kernel menolak alamat.
    ///
    /// # Context
    /// Hanya boleh dipanggil ketika `self` tetap hidup selama kode PE64 berjalan.
    pub fn install_gs(&mut self) -> Result<(), HostError> {
        let teb_addr = u64::try_from(self.teb_mapping.as_ptr().addr())
            .map_err(|_| HostError::IoError("TEB address exceeds 64-bit"))?;
        sys_arch_prctl(ARCH_SET_GS, teb_addr).map_err(HostError::SyscallFailed)?;
        self.gs_installed = true;
        Ok(())
    }

    /// reset_gs - Mengembalikan basis register segmen `GS` ke `0` bila sebelumnya terpasang.
    ///
    /// # Context
    /// Mencegah `GS` menunjuk ke alamat `TEB` yang sudah di-`munmap`.
    pub fn reset_gs(&mut self) {
        if self.gs_installed {
            let _ = sys_arch_prctl(ARCH_SET_GS, 0);
            self.gs_installed = false;
        }
    }

    /// is_gs_installed - Mengembalikan apakah basis register `GS` saat ini menunjuk `TEB` ini.
    ///
    /// # Returns
    /// `true` jika `install_gs` sudah dipanggil dan belum di-reset.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn is_gs_installed(&self) -> bool {
        self.gs_installed
    }

    /// teb - Mengembalikan referensi immutable ke `ThreadEnvironmentBlock`.
    ///
    /// # Returns
    /// Referensi `&ThreadEnvironmentBlock`.
    ///
    /// # Context
    /// Aman karena `self` memiliki pemetaan `teb_mapping` secara eksklusif.
    pub fn teb(&self) -> &ThreadEnvironmentBlock {
        // SAFETY: `teb_mapping` terinisialisasi, aligned halaman, dan dimiliki eksklusif oleh `self`.
        unsafe { self.teb_mapping.cast::<ThreadEnvironmentBlock>().as_ref() }
    }

    /// teb_mut - Mengembalikan referensi mutable ke `ThreadEnvironmentBlock`.
    ///
    /// # Returns
    /// Referensi `&mut ThreadEnvironmentBlock`.
    ///
    /// # Context
    /// Aman karena `self` memiliki pemetaan `teb_mapping` secara eksklusif.
    pub fn teb_mut(&mut self) -> &mut ThreadEnvironmentBlock {
        // SAFETY: `teb_mapping` terinisialisasi, aligned halaman, dan dimiliki eksklusif oleh `self`.
        unsafe { self.teb_mapping.cast::<ThreadEnvironmentBlock>().as_mut() }
    }

    /// get_last_error - Membaca nilai `last_error_value` dari TEB aktif.
    ///
    /// # Returns
    /// Kode error Win32 32-bit.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn get_last_error(&self) -> u32 {
        self.teb().last_error_value
    }

    /// set_last_error - Menulis nilai `last_error_value` ke TEB aktif.
    ///
    /// # Parameters
    /// - `code`: Kode error Win32 32-bit.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn set_last_error(&mut self, code: u32) {
        self.teb_mut().last_error_value = code;
    }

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

impl Drop for ThreadContext {
    fn drop(&mut self) {
        self.reset_gs();
        if let Some(teb_len) = NonZeroUsize::new(TEB_PAGE_SIZE) {
            let _ = sys_munmap(self.teb_mapping, teb_len);
        }
        if let Some(peb_len) = NonZeroUsize::new(PEB_PAGE_SIZE) {
            let _ = sys_munmap(self.peb_mapping, peb_len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teb_field_offsets_match_windows_x64_abi() {
        let ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        let teb = ctx.teb();
        let expected_self = u64::try_from(core::ptr::from_ref(teb).addr()).unwrap_or(0);
        assert_eq!(teb.self_pointer, expected_self);
        assert_eq!(teb.stack_base, 0x7FFF_1000);
        assert_eq!(teb.stack_limit, 0x7FFF_0000);
        assert_ne!(teb.process_environment_block, 0);
        assert!(teb.process_id > 0);
        assert!(teb.thread_id > 0);
    }

    #[test]
    fn thread_context_tls_alloc_set_get_free_and_exhaustion() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        for expected in 0u32..64 {
            assert_eq!(ctx.tls_alloc(), Some(expected));
        }
        assert_eq!(ctx.tls_alloc(), None);

        assert!(ctx.tls_set_value(5, 0xCAFE_BABE));
        assert_eq!(ctx.tls_get_value(5), Some(0xCAFE_BABE));
        assert!(ctx.tls_free(5));
        assert_eq!(ctx.tls_get_value(5), None);
        assert!(!ctx.tls_free(5));
        assert_eq!(ctx.tls_alloc(), Some(5));
        assert_eq!(ctx.tls_get_value(5), Some(0));
    }

    #[test]
    fn thread_context_tls_preserves_pointer_provenance() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        let mut value: u64 = 0x1122_3344_5566_7788;
        let ptr = core::ptr::from_mut(&mut value).cast::<u8>();
        let index = match ctx.tls_alloc() {
            Some(idx) => idx,
            None => panic!("expected TLS slot"),
        };
        assert!(ctx.tls_set_ptr(index, ptr));
        let restored = ctx.tls_get_ptr(index);
        assert_eq!(restored, Some(ptr));
        if let Some(p) = restored {
            // SAFETY: `p` mempertahankan provenance asli dari `value` yang masih hidup di stack.
            let read_back = unsafe { p.cast::<u64>().read() };
            assert_eq!(read_back, 0x1122_3344_5566_7788);
        }
    }

    #[test]
    fn thread_context_install_and_reset_gs_updates_flag() {
        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(context) => context,
            Err(err) => panic!("expected TEB/PEB allocation: {err:?}"),
        };
        assert!(!ctx.is_gs_installed());
        assert_eq!(ctx.install_gs(), Ok(()));
        assert!(ctx.is_gs_installed());
        ctx.reset_gs();
        assert!(!ctx.is_gs_installed());
    }
}
