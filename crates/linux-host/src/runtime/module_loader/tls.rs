// Copyright (c) budicuy by dolphin developer 2026
//! Alokasi Static TLS, propagasi template ke thread aktif, dan eksekusi callback `DllMain`/TLS.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::ptr::NonNull;
use portable_executable::{PortableExecutable, RelativeVirtualAddress, TlsDirectory64, VirtualAddress};
use smallvec::SmallVec;
use windows_runtime::MAX_STATIC_TLS_SLOTS;
use windows_runtime::core::module_table::ModuleInitState;
use windows_runtime::core::nt_types::ModuleHandle;

use crate::HostError;
use crate::runtime::thread::ThreadContext;
use super::{DllCallReason, ModuleLoader, StaticTlsTemplate, signed_delta};

pub(super) struct StaticTlsSetup {
    pub(super) slot: u32,
    pub(super) callbacks: SmallVec<[VirtualAddress; 8]>,
    pub(super) template: Vec<u8>,
    pub(super) zero_fill: usize,
}

pub(super) fn setup_static_tls(
    executable: &PortableExecutable<'_>,
    tls_dir: &TlsDirectory64,
    actual_base: VirtualAddress,
    preferred_base: VirtualAddress,
    base: NonNull<u8>,
    image_size: usize,
    next_tls_slot: &mut u32,
    thread_context: &mut ThreadContext,
) -> Result<StaticTlsSetup, HostError> {
    let slot = *next_tls_slot;
    if usize::try_from(slot).unwrap_or(MAX_STATIC_TLS_SLOTS) >= MAX_STATIC_TLS_SLOTS {
        return Err(HostError::IoError("static TLS slots exhausted"));
    }
    *next_tls_slot = slot.saturating_add(1);

    let delta = signed_delta(actual_base, preferred_base);
    let raw_start_va = tls_dir.start_address_of_raw_data.as_u64();
    let raw_end_va = tls_dir.end_address_of_raw_data.as_u64();
    let raw_len = raw_end_va
        .checked_sub(raw_start_va)
        .ok_or(HostError::IoError("invalid TLS raw range"))?;
    let template_len =
        usize::try_from(raw_len).map_err(|_| HostError::IoError("TLS template overflow"))?;
    let zero_fill = usize::try_from(tls_dir.size_of_zero_fill)
        .map_err(|_| HostError::IoError("TLS zero fill overflow"))?;

    let mut template_buf = vec![0u8; template_len];
    if template_len > 0 {
        let rva_start = raw_start_va
            .checked_sub(preferred_base.as_u64())
            .ok_or(HostError::IoError("TLS start VA out of image"))?;
        let rva_off =
            usize::try_from(rva_start).map_err(|_| HostError::IoError("TLS start overflow"))?;
        let rva_end = rva_off
            .checked_add(template_len)
            .ok_or(HostError::IoError("TLS template overflow"))?;
        if rva_end > image_size {
            return Err(HostError::IoError("TLS template out of bounds"));
        }
        // Salin dari image terpetakan `base` (bukan `executable.raw_bytes()`) agar entri
        // base relocation (`IMAGE_REL_BASED_DIR64`) di dalam `.tls` ikut ter-relokasi ke `actual_base`.
        // SAFETY: `copy_and_relocate` memetakan `base` minimal `image_size` byte dan `rva_end <= image_size`.
        unsafe {
            let src = core::slice::from_raw_parts(base.byte_add(rva_off).as_ptr(), template_len);
            template_buf.copy_from_slice(src);
        }
    }

    let _ = thread_context.allocate_static_tls_block(slot, &template_buf, zero_fill)?;

    // Tulis indeks slot ke `*address_of_index` (gagal tegas bila melampaui batas image).
    if tls_dir.address_of_index.as_u64() != 0 {
        let index_rva = tls_dir
            .address_of_index
            .as_u64()
            .checked_sub(preferred_base.as_u64())
            .ok_or(HostError::IoError("TLS index VA out of image"))?;
        let index_off =
            usize::try_from(index_rva).map_err(|_| HostError::IoError("TLS index overflow"))?;
        if index_off.saturating_add(4) > image_size {
            return Err(HostError::IoError("TLS index slot out of bounds"));
        }
        // SAFETY: Slot indeks 4-byte berada dalam batas image writable.
        unsafe {
            core::ptr::copy_nonoverlapping(
                slot.to_le_bytes().as_ptr(),
                base.byte_add(index_off).as_ptr(),
                4,
            );
        }
    }

    let mut callbacks = SmallVec::new();
    if tls_dir.address_of_callbacks.as_u64() != 0 {
        let cb_rva_u64 = tls_dir
            .address_of_callbacks
            .as_u64()
            .checked_sub(preferred_base.as_u64())
            .ok_or(HostError::IoError("TLS callbacks VA out of image"))?;
        let cb_rva =
            u32::try_from(cb_rva_u64).map_err(|_| HostError::IoError("TLS callbacks overflow"))?;
        let mut cursor = executable
            .rva_to_file_offset(RelativeVirtualAddress::new(cb_rva))?
            .as_usize();
        let raw_bytes = executable.raw_bytes();
        while cursor.saturating_add(8) <= raw_bytes.len() {
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&raw_bytes[cursor..cursor + 8]);
            let cb_va = u64::from_le_bytes(raw);
            if cb_va == 0 {
                break;
            }
            callbacks.push(VirtualAddress::new(cb_va.wrapping_add_signed(delta)));
            cursor = cursor.saturating_add(8);
        }
    }

    Ok(StaticTlsSetup {
        slot,
        callbacks,
        template: template_buf,
        zero_fill,
    })
}

/// PendingModuleCallback - Aksi TLS callback / `DllMain` yang wajib dieksekusi di luar borrow `RuntimeState`.
#[derive(Clone, Debug)]
pub struct PendingModuleCallback {
    /// Handle modul target.
    pub handle: ModuleHandle,
    /// RVA entry point `DllMain`.
    pub entry_rva: RelativeVirtualAddress,
    /// Daftar callback TLS yang sudah direlokasi.
    pub tls_callbacks: SmallVec<[VirtualAddress; 8]>,
    /// Alasan pemanggilan (`ProcessAttach` / `ProcessDetach`).
    pub reason: DllCallReason,
    /// `true` bila `DllMain` harus dipanggil (bukan executable utama).
    pub invoke_dll_main: bool,
}

impl PendingModuleCallback {
    /// execute - Menjalankan TLS callback dan (bila `invoke_dll_main`) `DllMain`.
    ///
    /// # Context
    /// Aman dipanggil tanpa memegang borrow `&mut RuntimeState` sehingga bebas aliasing UB.
    pub fn execute(&self) {
        match self.reason {
            DllCallReason::ProcessAttach | DllCallReason::ThreadAttach => {
                invoke_tls_callbacks(self.handle, &self.tls_callbacks, self.reason);
                if self.invoke_dll_main {
                    let _ = invoke_dll_main(self.handle, self.entry_rva, self.reason);
                }
            }
            DllCallReason::ProcessDetach | DllCallReason::ThreadDetach => {
                if self.invoke_dll_main {
                    let _ = invoke_dll_main(self.handle, self.entry_rva, self.reason);
                }
                invoke_tls_callbacks(self.handle, &self.tls_callbacks, self.reason);
            }
        }
    }
}

/// execute_pending_callbacks - Menjalankan sekumpulan callback modul secara berurutan.
///
/// # Parameters
/// - `callbacks`: Irisan callback yang dikumpulkan sebelum borrow `RuntimeState` dilepas.
///
/// # Context
/// Dipanggil di luar `with_active_runtime` untuk mencegah reentransi `&mut RuntimeState`.
pub fn execute_pending_callbacks(callbacks: &[PendingModuleCallback]) {
    for item in callbacks {
        item.execute();
    }
}

fn invoke_tls_callbacks(handle: ModuleHandle, callbacks: &[VirtualAddress], reason: DllCallReason) {
    for callback in callbacks {
        let addr = usize::try_from(callback.as_u64()).unwrap_or(0);
        if addr == 0 {
            continue;
        }
        let ptr = core::ptr::with_exposed_provenance::<()>(addr);
        // SAFETY: Callback berasal dari `IMAGE_TLS_DIRECTORY64` modul yang sudah terpetakan `RX`.
        let func: extern "win64" fn(u64, u32, *mut u8) = unsafe { core::mem::transmute(ptr) };
        func(handle.0, reason as u32, core::ptr::null_mut());
    }
}

fn invoke_dll_main(handle: ModuleHandle, entry_rva: RelativeVirtualAddress, reason: DllCallReason) -> i32 {
    if entry_rva.as_u32() == 0 {
        return 1;
    }
    let addr_u64 = handle.0.saturating_add(u64::from(entry_rva.as_u32()));
    let addr = usize::try_from(addr_u64).unwrap_or(0);
    let ptr = core::ptr::with_exposed_provenance::<()>(addr);
    // SAFETY: Alamat entry point `DllMain` berada di dalam `.text` berizin `PROT_EXEC`.
    let func: extern "win64" fn(u64, u32, *mut u8) -> i32 = unsafe { core::mem::transmute(ptr) };
    func(handle.0, reason as u32, core::ptr::null_mut())
}


impl ModuleLoader {
    /// take_pending_tls_templates - Mengambil template Static TLS modul baru untuk propagasi lintas thread.
    ///
    /// # Returns
    /// Daftar `StaticTlsTemplate` yang belum disalin ke thread lain yang sudah berjalan.
    ///
    /// # Context
    /// Dipanggil tepat setelah `load_library_deferred` di bawah lock `RuntimeState`.
    pub fn take_pending_tls_templates(&mut self) -> SmallVec<[StaticTlsTemplate; 8]> {
        core::mem::take(&mut self.pending_tls_templates)
    }

    /// snapshot_tls_templates - Mengambil salinan seluruh template Static TLS modul aktif.
    ///
    /// # Returns
    /// `Vec<StaticTlsTemplate>` siap dimaterialisasi ke `ThreadContext` thread baru.
    ///
    /// # Context
    /// Dipanggil di dalam lock singkat `FutexLock<SharedRuntimeState>` sebelum `clone`.
    pub fn snapshot_tls_templates(&self) -> Vec<StaticTlsTemplate> {
        let mut templates = Vec::new();
        for img in &self.images {
            if let Some(slot) = img.tls_slot {
                templates.push(StaticTlsTemplate {
                    slot,
                    data: img.tls_template.clone(),
                    zero_fill: img.tls_zero_fill,
                });
            }
        }
        templates
    }

    /// take_thread_callbacks - Mengambil daftar callback `THREAD_ATTACH`/`THREAD_DETACH` modul aktif.
    ///
    /// # Parameters
    /// - `reason`: `DllCallReason::ThreadAttach` atau `DllCallReason::ThreadDetach`.
    ///
    /// # Returns
    /// `SmallVec<[PendingModuleCallback; 16]>` siap dijalankan di luar lock.
    ///
    /// # Context
    /// Modul `ThreadDetach` dikembalikan dalam urutan terbalik sesuai konvensi loader Windows.
    pub fn take_thread_callbacks(
        &self,
        reason: DllCallReason,
    ) -> SmallVec<[PendingModuleCallback; 16]> {
        let mut pending = SmallVec::new();
        let iter_order: SmallVec<[ModuleHandle; 16]> = match reason {
            DllCallReason::ThreadDetach => self.modules.detach_order_reversed().into_iter().collect(),
            _ => self.images.iter().map(|img| img.handle).collect(),
        };
        for handle in iter_order {
            if let Some(entry) = self.modules.find_by_handle(handle)
                && entry.state != ModuleInitState::Attached
            {
                continue;
            }
            if let Some(img) = self.images.iter().find(|img| img.handle == handle) {
                if !img.is_dll && img.tls_callbacks.is_empty() {
                    continue;
                }
                pending.push(PendingModuleCallback {
                    handle: img.handle,
                    entry_rva: img.entry_point_rva,
                    tls_callbacks: img.tls_callbacks.clone(),
                    reason,
                    invoke_dll_main: img.is_dll,
                });
            }
        }
        pending
    }

    /// take_detach_callbacks - Mengumpulkan seluruh callback `DLL_PROCESS_DETACH` LIFO.
    ///
    /// # Returns
    /// Daftar callback yang wajib dieksekusi di luar borrow `&mut RuntimeState`.
    ///
    /// # Context
    /// Menandai modul sebagai `Detached` sebelum dikembalikan sehingga tidak pernah terpanggil dua kali.
    pub fn take_detach_callbacks(&mut self) -> SmallVec<[PendingModuleCallback; 16]> {
        let mut pending = SmallVec::new();
        let order = self.modules.detach_order_reversed();
        for handle in order {
            let should_call = match self.modules.find_by_handle_mut(handle) {
                Some(entry) if entry.state == ModuleInitState::Attached => {
                    entry.state = ModuleInitState::Detached;
                    true
                }
                _ => false,
            };
            if should_call
                && let Some(image) = self.images.iter().find(|img| img.handle == handle)
            {
                pending.push(PendingModuleCallback {
                    handle,
                    entry_rva: image.entry_point_rva,
                    tls_callbacks: image.tls_callbacks.clone(),
                    reason: DllCallReason::ProcessDetach,
                    invoke_dll_main: image.is_dll,
                });
            }
        }
        pending
    }

    /// detach_all_modules - Menjalankan `DLL_PROCESS_DETACH` pada semua modul aktif secara LIFO.
    ///
    /// # Context
    /// Dipanggil di luar `ACTIVE_RUNTIME` atau pada unit test.
    pub fn detach_all_modules(&mut self) {
        let pending = self.take_detach_callbacks();
        execute_pending_callbacks(&pending);
    }

}
