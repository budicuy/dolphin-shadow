// Copyright (c) budicuy by dolphin developer 2026
//! Manajemen Vectored Exception Handler (VEH) dan struktur exception Win64 untuk Wave 1C.

use smallvec::SmallVec;

/// Nilai kembalian VEH: lanjutkan eksekusi pada titik exception.
pub const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
/// Nilai kembalian VEH: lanjutkan pencarian handler berikutnya.
pub const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
/// Jumlah maksimum parameter `ExceptionInformation` pada `EXCEPTION_RECORD`.
pub const EXCEPTION_MAXIMUM_PARAMETERS: usize = 15;

/// ExceptionRecord - Struktur `EXCEPTION_RECORD` Win64 (152 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExceptionRecord {
    /// Kode exception Windows (mis. `0xE0001234` untuk software exception).
    pub exception_code: u32,
    /// Flag exception (`0` = continuable, `1` = non-continuable).
    pub exception_flags: u32,
    /// Pointer ke `EXCEPTION_RECORD` bersarang (`0` bila tidak ada).
    pub exception_record: u64,
    /// Alamat instruksi saat exception dibangkitkan.
    pub exception_address: u64,
    /// Jumlah argumen valid di `exception_information` (`0..=15`).
    pub number_parameters: u32,
    /// Padding alignment ABI x64.
    pub padding0: u32,
    /// Array argumen exception hingga 15 elemen 64-bit.
    pub exception_information: [u64; EXCEPTION_MAXIMUM_PARAMETERS],
}

const _: () = assert!(core::mem::size_of::<ExceptionRecord>() == 152);
const _: () = assert!(core::mem::offset_of!(ExceptionRecord, exception_address) == 16);
const _: () = assert!(core::mem::offset_of!(ExceptionRecord, exception_information) == 32);

/// ExceptionPointers - Pasangan pointer `EXCEPTION_POINTERS` Win64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExceptionPointers {
    /// Alamat `ExceptionRecord` yang sedang diproses.
    pub exception_record: u64,
    /// Alamat `X64ContextSubset` saat exception dibangkitkan.
    pub context_record: u64,
}

const _: () = assert!(core::mem::size_of::<ExceptionPointers>() == 16);

/// Signature callback Vectored Exception Handler ABI Microsoft x64.
pub type VectoredExceptionHandlerFn = extern "win64" fn(*mut ExceptionPointers) -> i32;

/// VectoredHandlerOrder - Posisi penyisipan handler pada rantai VEH.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VectoredHandlerOrder {
    /// Sisipkan di akhir daftar (`first == 0`).
    Append,
    /// Sisipkan di awal daftar (`first != 0`).
    Prepend,
}

impl VectoredHandlerOrder {
    /// from_win32_first - Mengonversi flag `ULONG First` Win32 ke enum deskriptif.
    ///
    /// # Parameters
    /// - `first`: Nilai integer `First` dari `AddVectoredExceptionHandler`.
    ///
    /// # Returns
    /// `Prepend` bila `first != 0`, atau `Append` bila `first == 0`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn from_win32_first(first: u32) -> Self {
        if first != 0 {
            Self::Prepend
        } else {
            Self::Append
        }
    }
}

/// VectoredHandlerTable - Daftar handler VEH aktif beserta handle unik non-nol.
pub struct VectoredHandlerTable {
    next_handle: u64,
    entries: SmallVec<[(u64, VectoredExceptionHandlerFn); 16]>,
}

impl Default for VectoredHandlerTable {
    fn default() -> Self {
        Self::new()
    }
}

impl VectoredHandlerTable {
    /// new - Membuat tabel VEH kosong.
    ///
    /// # Returns
    /// Instance `VectoredHandlerTable` baru.
    ///
    /// # Context
    /// Tidak melakukan alokasi heap hingga lebih dari 16 handler didaftarkan.
    pub fn new() -> Self {
        Self {
            next_handle: 1,
            entries: SmallVec::new(),
        }
    }

    /// add - Mendaftarkan handler VEH baru di awal atau akhir daftar.
    ///
    /// # Parameters
    /// - `order`: Posisi penyisipan (`Prepend` atau `Append`).
    /// - `handler`: Fungsi callback `VectoredExceptionHandlerFn`.
    ///
    /// # Returns
    /// Handle non-nol unik untuk digunakan saat `remove`.
    ///
    /// # Context
    /// Dipanggil di bawah `FutexLock<RuntimeState>`.
    pub fn add(&mut self, order: VectoredHandlerOrder, handler: VectoredExceptionHandlerFn) -> u64 {
        let mut handle = self.next_handle;
        if handle == 0 {
            handle = 1;
        }
        self.next_handle = handle.wrapping_add(1);
        if self.next_handle == 0 {
            self.next_handle = 1;
        }
        match order {
            VectoredHandlerOrder::Append => self.entries.push((handle, handler)),
            VectoredHandlerOrder::Prepend => self.entries.insert(0, (handle, handler)),
        }
        handle
    }

    /// remove - Menghapus handler VEH berdasarkan handle yang dikembalikan `add`.
    ///
    /// # Parameters
    /// - `handle`: Handle non-nol milik handler.
    ///
    /// # Returns
    /// `true` jika handler ditemukan dan dihapus, atau `false` jika tidak ditemukan.
    ///
    /// # Context
    /// Dipanggil di bawah `FutexLock<RuntimeState>`.
    pub fn remove(&mut self, handle: u64) -> bool {
        if handle == 0 {
            return false;
        }
        let Some(pos) = self.entries.iter().position(|&(id, _)| id == handle) else {
            return false;
        };
        let _ = self.entries.remove(pos);
        true
    }

    /// snapshot - Mengambil salinan berurutan seluruh handler aktif untuk dispatch lock-free.
    ///
    /// # Returns
    /// `SmallVec<[VectoredExceptionHandlerFn; 16]>` sesuai urutan prioritas pemanggilan.
    ///
    /// # Context
    /// Dipanggil di bawah `FutexLock<RuntimeState>` lalu dieksekusi setelah lock dilepas.
    pub fn snapshot(&self) -> SmallVec<[VectoredExceptionHandlerFn; 16]> {
        self.entries.iter().map(|&(_, handler)| handler).collect()
    }
}

/// dispatch_vectored_handlers - Memanggil snapshot VEH secara berurutan tanpa memegang lock.
///
/// # Parameters
/// - `handlers`: Snapshot fungsi VEH sesuai urutan prioritas.
/// - `pointers`: Pointer ke `ExceptionPointers` valid di stack pemanggil.
///
/// # Returns
/// `EXCEPTION_CONTINUE_EXECUTION` bila ada handler yang menanganinya, atau
/// `EXCEPTION_CONTINUE_SEARCH` jika seluruh handler meminta pencarian berlanjut.
///
/// # Context
/// Wajib dipanggil di luar `FutexLock<RuntimeState>` agar callback aman memanggil API Win64.
pub fn dispatch_vectored_handlers(
    handlers: &[VectoredExceptionHandlerFn],
    pointers: *mut ExceptionPointers,
) -> i32 {
    for &handler in handlers {
        if handler(pointers) == EXCEPTION_CONTINUE_EXECUTION {
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    EXCEPTION_CONTINUE_SEARCH
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    static CALL_LOG: [AtomicU32; 4] = [
        AtomicU32::new(0),
        AtomicU32::new(0),
        AtomicU32::new(0),
        AtomicU32::new(0),
    ];
    static CALL_LEN: AtomicU32 = AtomicU32::new(0);

    fn reset_log() {
        CALL_LEN.store(0, Ordering::SeqCst);
        for slot in &CALL_LOG {
            slot.store(0, Ordering::SeqCst);
        }
    }

    fn record_call(tag: u32) {
        let idx = CALL_LEN.fetch_add(1, Ordering::SeqCst);
        if let Ok(idx_usize) = usize::try_from(idx)
            && let Some(slot) = CALL_LOG.get(idx_usize)
        {
            slot.store(tag, Ordering::SeqCst);
        }
    }

    extern "win64" fn handler_a(_ptrs: *mut ExceptionPointers) -> i32 {
        record_call(1);
        EXCEPTION_CONTINUE_SEARCH
    }

    extern "win64" fn handler_b(_ptrs: *mut ExceptionPointers) -> i32 {
        record_call(2);
        EXCEPTION_CONTINUE_EXECUTION
    }

    extern "win64" fn handler_c(_ptrs: *mut ExceptionPointers) -> i32 {
        record_call(3);
        EXCEPTION_CONTINUE_SEARCH
    }

    #[test]
    fn seh_host_vectored_handler_order_prepend_append_and_remove_succeeds() {
        let mut table = VectoredHandlerTable::new();
        let ha = table.add(VectoredHandlerOrder::Append, handler_a);
        let hb = table.add(VectoredHandlerOrder::Prepend, handler_b);
        let hc = table.add(VectoredHandlerOrder::Append, handler_c);
        assert_ne!(ha, 0);
        assert_ne!(hb, 0);
        assert_ne!(hc, 0);

        let snap1 = table.snapshot();
        assert_eq!(snap1.len(), 3);
        assert_eq!((snap1[0] as *const ()).addr(), (handler_b as *const ()).addr());
        assert_eq!((snap1[1] as *const ()).addr(), (handler_a as *const ()).addr());
        assert_eq!((snap1[2] as *const ()).addr(), (handler_c as *const ()).addr());

        assert!(table.remove(hb));
        assert!(!table.remove(hb));
        let snap2 = table.snapshot();
        assert_eq!(snap2.len(), 2);
        assert_eq!((snap2[0] as *const ()).addr(), (handler_a as *const ()).addr());
        assert_eq!((snap2[1] as *const ()).addr(), (handler_c as *const ()).addr());
    }

    #[test]
    fn seh_host_dispatch_stops_at_continue_execution_and_runs_lock_free() {
        reset_log();
        let mut record = ExceptionRecord {
            exception_code: 0xE000_1234,
            exception_flags: 0,
            exception_record: 0,
            exception_address: 0,
            number_parameters: 0,
            padding0: 0,
            exception_information: [0; EXCEPTION_MAXIMUM_PARAMETERS],
        };
        let mut pointers = ExceptionPointers {
            exception_record: u64::try_from(core::ptr::from_mut(&mut record).addr()).unwrap_or(0),
            context_record: 0,
        };
        let handlers = [handler_a, handler_b, handler_c];
        let result = dispatch_vectored_handlers(&handlers, core::ptr::from_mut(&mut pointers));
        assert_eq!(result, EXCEPTION_CONTINUE_EXECUTION);
        assert_eq!(CALL_LEN.load(Ordering::SeqCst), 2);
        assert_eq!(CALL_LOG[0].load(Ordering::SeqCst), 1);
        assert_eq!(CALL_LOG[1].load(Ordering::SeqCst), 2);
        assert_eq!(CALL_LOG[2].load(Ordering::SeqCst), 0);
    }
}
