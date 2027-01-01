// Copyright (c) budicuy by dolphin developer 2026
//! Siklus hidup `ModuleLoader`: pencarian DLL, load/unload, refcount, query memori, dan registrasi modul.

extern crate alloc;

use alloc::vec::Vec;
#[cfg(test)]
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use portable_executable::{RelativeVirtualAddress, VirtualAddress};
use smallvec::SmallVec;
#[cfg(test)]
use windows_runtime::core::module_table::ModuleOrigin;
use windows_runtime::core::module_table::{
    BuiltinModuleRegistry, ModuleInitState, ModuleTable, extract_module_basename,
    normalize_ascii_lower,
};
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::symbols::SymbolRegistry;

use crate::HostError;
use crate::platform::filesystem::HostFilesystem;
use crate::runtime::thread::ThreadContext;
use super::tls::{PendingModuleCallback, execute_pending_callbacks};
#[cfg(test)]
use super::LoadedImageData;
use super::{DllCallReason, ModuleLoader, ensure_dll_extension, read_file_bytes};

impl ModuleLoader {
    /// new - Membuat `ModuleLoader` baru terikat ke `HostFilesystem`.
    ///
    /// # Parameters
    /// - `filesystem`: Resolver prefix Linux case-insensitive.
    /// - `common_trap_handler`: Alamat `common_trap_stub` untuk simbol hilang.
    ///
    /// # Returns
    /// Instance `ModuleLoader` kosong siap diregistrasi modul builtin.
    ///
    /// # Context
    /// Tidak memuat DLL atau menyentuh disk hingga `load_library` dipanggil.
    pub fn new(filesystem: HostFilesystem, common_trap_handler: VirtualAddress) -> Self {
        Self {
            builtins: BuiltinModuleRegistry::new(),
            modules: ModuleTable::new(),
            images: SmallVec::new(),
            trap_tables: SmallVec::new(),
            next_trap_index: 0,
            filesystem,
            dll_directory: None,
            exe_directory: None,
            system32_override_dlls: SmallVec::new(),
            module_section_prots: Vec::new(),
            module_page_prots: Vec::new(),
            common_trap_handler,
            next_tls_slot: 0,
            pending_tls_templates: SmallVec::new(),
        }
    }

    /// set_dll_directory - Mengatur direktori pencarian DLL tambahan (`SetDllDirectoryW`).
    pub fn set_dll_directory(&mut self, windows_dir: Option<&str>) {
        self.dll_directory = windows_dir.map(|s| {
            let mut buf = SmallVec::<[u8; 256]>::new();
            buf.extend_from_slice(s.as_bytes());
            buf
        });
    }

    /// set_exe_directory - Mengatur direktori induk executable utama untuk pencarian DLL saudara.
    pub fn set_exe_directory(&mut self, windows_dir: Option<&str>) {
        self.exe_directory = windows_dir.map(|s| {
            let mut buf = SmallVec::<[u8; 256]>::new();
            buf.extend_from_slice(s.as_bytes());
            buf
        });
    }

    /// set_system32_override_dlls - Mengatur basename DLL yang diprioritaskan dari `C:\windows\system32\`.
    pub fn set_system32_override_dlls(&mut self, dlls: &[SmallVec<[u8; 64]>]) {
        self.system32_override_dlls.clear();
        for item in dlls {
            self.system32_override_dlls.push(item.clone());
        }
    }

    /// image_resource_dir - Mengembalikan `(base, image_size, rsrc_rva, rsrc_size)` modul PE terpetakan.
    pub(crate) fn image_resource_dir(
        &self,
        handle: ModuleHandle,
    ) -> Option<(NonNull<u8>, usize, RelativeVirtualAddress, u32)> {
        let img = self.images.iter().find(|im| im.handle == handle)?;
        let (rsrc_rva, rsrc_size) = img.rsrc_dir?;
        Some((img.base, img.image_size, rsrc_rva, rsrc_size))
    }

    /// filesystem_mut - Mengembalikan referensi mutable ke `HostFilesystem`.
    pub fn filesystem_mut(&mut self) -> &mut HostFilesystem {
        &mut self.filesystem
    }

    /// builtins_mut - Mengakses `BuiltinModuleRegistry` untuk mendaftarkan modul virtual host.
    ///
    /// # Returns
    /// Referensi mutable ke `BuiltinModuleRegistry`.
    ///
    /// # Context
    /// Jalur resmi yang dipakai `kernel32.dll`, `msvcrt.dll`, dan nantinya `vulkan-1.dll` (M2).
    pub fn builtins_mut(&mut self) -> &mut BuiltinModuleRegistry {
        &mut self.builtins
    }

    /// modules - Mengembalikan referensi immutable ke `ModuleTable`.
    ///
    /// # Returns
    /// Referensi `&ModuleTable`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn modules(&self) -> &ModuleTable {
        &self.modules
    }

    #[cfg(test)]
    pub(crate) fn modules_mut(&mut self) -> &mut ModuleTable {
        &mut self.modules
    }

    /// builtins - Mengembalikan referensi immutable ke `BuiltinModuleRegistry`.
    ///
    /// # Returns
    /// Referensi `&BuiltinModuleRegistry`.
    ///
    /// # Context
    /// Dipakai oleh `K32EnumProcessModules*` untuk mencacah modul builtin host.
    pub fn builtins(&self) -> &BuiltinModuleRegistry {
        &self.builtins
    }

    /// filesystem - Mengembalikan referensi ke `HostFilesystem`.
    ///
    /// # Returns
    /// Referensi `&HostFilesystem`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn filesystem(&self) -> &HostFilesystem {
        &self.filesystem
    }

    /// get_module_handle_by_name - Mencari `HMODULE` berdasarkan nama modul (case-insensitive).
    ///
    /// # Parameters
    /// - `name`: Nama DLL atau modul.
    ///
    /// # Returns
    /// `Some(ModuleHandle)` bila sudah termuat atau terdaftar sebagai builtin.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn get_module_handle_by_name(&self, name: &str) -> Option<ModuleHandle> {
        let basename = extract_module_basename(name);
        let lowered_base = normalize_ascii_lower(basename);
        let canonical_base = core::str::from_utf8(&lowered_base)
            .map(SymbolRegistry::canonicalize_library_name)
            .unwrap_or(basename);
        let with_ext = ensure_dll_extension(basename);
        // Prioritas `OverrideDisk`: langsung kembalikan builtin di atas modul disk.
        if let Some(builtin) = self
            .builtins
            .find(canonical_base)
            .or_else(|| self.builtins.find(basename))
            && builtin.priority == windows_runtime::core::module_table::BuiltinPriority::OverrideDisk
        {
            return Some(builtin.handle);
        }
        if let Ok(ext_str) = core::str::from_utf8(&with_ext) {
            let canonical_ext = SymbolRegistry::canonicalize_library_name(ext_str);
            if let Some(builtin) = self
                .builtins
                .find(canonical_ext)
                .or_else(|| self.builtins.find(ext_str))
                && builtin.priority == windows_runtime::core::module_table::BuiltinPriority::OverrideDisk
            {
                return Some(builtin.handle);
            }
        }
        // Cek modul disk yang sudah termuat sebelum fallback ke `FallbackAfterDisk`.
        if let Some(entry) = self
            .modules
            .find_by_name(canonical_base)
            .or_else(|| self.modules.find_by_name(basename))
            .or_else(|| {
                core::str::from_utf8(&with_ext).ok().and_then(|s| {
                    let canonical_ext = SymbolRegistry::canonicalize_library_name(s);
                    self.modules
                        .find_by_name(canonical_ext)
                        .or_else(|| self.modules.find_by_name(s))
                })
            })
        {
            return Some(entry.handle);
        }
        if let Some(builtin) = self
            .builtins
            .find(canonical_base)
            .or_else(|| self.builtins.find(basename))
        {
            if builtin.priority == windows_runtime::core::module_table::BuiltinPriority::FallbackAfterDisk
                && self.resolve_dll_path_with_fallbacks(name, basename).is_ok()
            {
                return None;
            }
            return Some(builtin.handle);
        }
        if let Ok(ext_str) = core::str::from_utf8(&with_ext) {
            let canonical_ext = SymbolRegistry::canonicalize_library_name(ext_str);
            if let Some(builtin) = self
                .builtins
                .find(canonical_ext)
                .or_else(|| self.builtins.find(ext_str))
            {
                if builtin.priority
                    == windows_runtime::core::module_table::BuiltinPriority::FallbackAfterDisk
                    && self.resolve_dll_path_with_fallbacks(name, ext_str).is_ok()
                {
                    return None;
                }
                return Some(builtin.handle);
            }
        }
        None
    }

    /// module_name_for_handle - Mengembalikan nama kanonis modul untuk log diagnostik loader.
    pub fn module_name_for_handle(&self, handle: ModuleHandle) -> Option<&str> {
        if let Some(builtin) = self.builtins.find_by_handle(handle) {
            return core::str::from_utf8(&builtin.canonical_name).ok();
        }
        self.modules
            .find_by_handle(handle)
            .map(windows_runtime::ModuleEntry::canonical_str)
    }

    /// get_loaded_module_handle_by_name - Mencari `HMODULE` yang benar-benar sudah termuat di `PEB->Ldr` (untuk `GetModuleHandle*`).
    pub fn get_loaded_module_handle_by_name(&self, name: &str) -> Option<ModuleHandle> {
        let basename = extract_module_basename(name);
        let lowered_base = normalize_ascii_lower(basename);
        let canonical_base = core::str::from_utf8(&lowered_base)
            .map(SymbolRegistry::canonicalize_library_name)
            .unwrap_or(basename);
        let with_ext = ensure_dll_extension(basename);
        let find_loaded_builtin = |candidate: &str| {
            self.builtins.find(candidate).filter(|b| {
                b.loaded_in_ldr && b.handle.0 < crate::runtime::guest_va::GUEST_VA_MAX
            })
        };
        if let Some(builtin) = find_loaded_builtin(canonical_base).or_else(|| find_loaded_builtin(basename))
            && builtin.priority == windows_runtime::core::module_table::BuiltinPriority::OverrideDisk
        {
            return Some(builtin.handle);
        }
        if let Ok(ext_str) = core::str::from_utf8(&with_ext) {
            let canonical_ext = SymbolRegistry::canonicalize_library_name(ext_str);
            if let Some(builtin) = find_loaded_builtin(canonical_ext).or_else(|| find_loaded_builtin(ext_str))
                && builtin.priority == windows_runtime::core::module_table::BuiltinPriority::OverrideDisk
            {
                return Some(builtin.handle);
            }
        }
        if let Some(entry) = self
            .modules
            .find_by_name(canonical_base)
            .or_else(|| self.modules.find_by_name(basename))
            .or_else(|| {
                core::str::from_utf8(&with_ext).ok().and_then(|s| {
                    let canonical_ext = SymbolRegistry::canonicalize_library_name(s);
                    self.modules
                        .find_by_name(canonical_ext)
                        .or_else(|| self.modules.find_by_name(s))
                })
            })
        {
            return Some(entry.handle);
        }
        if let Some(builtin) = find_loaded_builtin(canonical_base).or_else(|| find_loaded_builtin(basename)) {
            return Some(builtin.handle);
        }
        if let Ok(ext_str) = core::str::from_utf8(&with_ext) {
            let canonical_ext = SymbolRegistry::canonicalize_library_name(ext_str);
            if let Some(builtin) = find_loaded_builtin(canonical_ext).or_else(|| find_loaded_builtin(ext_str)) {
                return Some(builtin.handle);
            }
        }
        None
    }

    /// get_module_handle_by_address - Mencari `HMODULE` yang mencakup `address`.
    ///
    /// # Parameters
    /// - `address`: Alamat virtual (`GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS`).
    ///
    /// # Returns
    /// `Some(ModuleHandle)` jika ada modul terpetakan mencakup alamat tersebut.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn get_module_handle_by_address(&self, address: VirtualAddress) -> Option<ModuleHandle> {
        if let Some(entry) = self.modules.find_by_address(address) {
            return Some(entry.handle);
        }
        self.builtins
            .find_by_address(address.as_u64())
            .filter(|b| b.loaded_in_ldr && b.handle.0 < crate::runtime::guest_va::GUEST_VA_MAX)
            .map(|b| b.handle)
    }

    /// add_module_ref - Menambah `ref_count` modul atau menyematkannya permanen (`GET_MODULE_HANDLE_EX_FLAG_PIN`).
    ///
    /// # Parameters
    /// - `handle`: `HMODULE` target yang ditemukan oleh `GetModuleHandleExA/W`.
    /// - `pin`: `true` untuk menyematkan modul (`ref_count = u32::MAX`) agar `FreeLibrary` tidak pernah men-detach.
    ///
    /// # Context
    /// Modul builtin host selalu tersemat secara permanen (no-op).
    pub fn add_module_ref(&mut self, handle: ModuleHandle, pin: bool) {
        if self.builtins.find_by_handle(handle).is_some() {
            return;
        }
        if let Some(entry) = self.modules.find_by_handle_mut(handle) {
            if pin {
                entry.ref_count = u32::MAX;
            } else if entry.ref_count != u32::MAX {
                entry.ref_count = entry.ref_count.saturating_add(1);
            }
        }
    }

    /// lookup_module_page_protect - Mengembalikan proteksi Win32 aktual untuk satu halaman modul PE.
    pub fn lookup_module_page_protect(&self, handle: ModuleHandle, aligned_addr: u64) -> Option<u32> {
        if let Some(&(_, _, prot)) = self
            .module_page_prots
            .iter()
            .find(|(h, addr, _)| *h == handle && *addr == aligned_addr)
        {
            return Some(prot);
        }
        let rva_u64 = aligned_addr.checked_sub(handle.0)?;
        let rva = u32::try_from(rva_u64).ok()?;
        if let Some(&(_, _, _, prot)) = self
            .module_section_prots
            .iter()
            .find(|(h, start, end, _)| *h == handle && rva >= *start && rva < *end)
        {
            return Some(prot);
        }
        None
    }

    /// query_module_region - Mengembalikan `MemoryBasicInformation` (`MEM_IMAGE`) untuk halaman modul PE.
    ///
    /// # Parameters
    /// - `page_addr`: Alamat virtual yang telah diselaraskan ke batas halaman 4 KiB.
    ///
    /// # Returns
    /// `Some(MemoryBasicInformation)` jika `page_addr` berada di dalam modul PE terpetakan.
    ///
    /// # Context
    /// Menggabungkan seluruh halaman kontigu yang memiliki proteksi Win32 sama dalam satu modul.
    pub fn query_module_region(
        &self,
        page_addr: u64,
    ) -> Option<windows_runtime::core::virtual_memory::MemoryBasicInformation> {
        const PAGE_SIZE_U64: u64 = 0x1000;
        const MEM_COMMIT_FLAG: u32 = 0x1000;
        const MEM_IMAGE_FLAG: u32 = 0x0100_0000;
        const PAGE_EXECUTE_READ_FLAG: u32 = 0x20;
        const PAGE_READONLY_FLAG: u32 = 0x02;

        let entry = self.modules.find_by_address(VirtualAddress::new(page_addr))?;
        let alloc_base = entry.handle.0;
        let raw_end = alloc_base.checked_add(u64::from(entry.image_size))?;
        let mod_end = raw_end
            .checked_add(PAGE_SIZE_U64 - 1)
            .map_or(raw_end, |v| v & !(PAGE_SIZE_U64 - 1));
        if page_addr < alloc_base || page_addr >= mod_end {
            return None;
        }
        let protect = self
            .lookup_module_page_protect(entry.handle, page_addr)
            .unwrap_or(PAGE_READONLY_FLAG);
        let mut cur = page_addr.checked_add(PAGE_SIZE_U64)?;
        while cur < mod_end {
            let next_prot = self
                .lookup_module_page_protect(entry.handle, cur)
                .unwrap_or(PAGE_READONLY_FLAG);
            if next_prot != protect {
                break;
            }
            let Some(next) = cur.checked_add(PAGE_SIZE_U64) else {
                break;
            };
            cur = next;
        }
        Some(windows_runtime::core::virtual_memory::MemoryBasicInformation {
            base_address: page_addr,
            allocation_base: alloc_base,
            allocation_protect: PAGE_EXECUTE_READ_FLAG,
            partition_id: 0,
            padding0: 0,
            region_size: cur.saturating_sub(page_addr),
            state: MEM_COMMIT_FLAG,
            protect,
            memory_type: MEM_IMAGE_FLAG,
            padding1: 0,
        })
    }

    /// set_module_page_protect - Memperbarui catatan proteksi Win32 halaman modul PE pasca `mprotect`.
    pub fn set_module_page_protect(
        &mut self,
        handle: ModuleHandle,
        aligned_start: u64,
        aligned_end: u64,
        new_protect: u32,
    ) {
        let mut cur = aligned_start;
        while cur < aligned_end {
            if let Some(entry) = self
                .module_page_prots
                .iter_mut()
                .find(|(h, addr, _)| *h == handle && *addr == cur)
            {
                entry.2 = new_protect;
            } else {
                self.module_page_prots.push((handle, cur, new_protect));
            }
            let Some(next) = cur.checked_add(4096) else {
                break;
            };
            cur = next;
        }
    }

    #[cfg(test)]
    pub(crate) fn register_test_module_range(
        &mut self,
        handle: ModuleHandle,
        _base: VirtualAddress,
        image_size: u32,
    ) {
        self.modules.insert(windows_runtime::ModuleEntry {
            handle,
            canonical_name: windows_runtime::normalize_ascii_lower("test_mod.dll"),
            full_path_utf16: SmallVec::new(),
            image_size,
            ref_count: 1,
            tls_slot_index: None,
            origin: ModuleOrigin::MappedImage,
            state: ModuleInitState::Attached,
        });
    }

    #[cfg(test)]
    pub(crate) fn register_test_module_range_with_prot(
        &mut self,
        handle: ModuleHandle,
        image_size: u32,
        initial_protect: u32,
    ) {
        self.register_test_module_range(handle, VirtualAddress::new(handle.0), image_size);
        self.module_section_prots
            .push((handle, 0, image_size, initial_protect));
    }

    /// get_module_file_name_w - Mengambil path UTF-16LE modul berdasarkan `handle`.
    ///
    /// # Parameters
    /// - `handle`: `HMODULE` target.
    ///
    /// # Returns
    /// `Some(&[u16])` bila modul ditemukan.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn get_module_file_name_w(&self, handle: ModuleHandle) -> Option<&[u16]> {
        if let Some(entry) = self.modules.find_by_handle(handle) {
            return Some(&entry.full_path_utf16);
        }
        let builtin = self.builtins.find_by_handle(handle)?;
        if !builtin.loaded_in_ldr || builtin.handle.0 >= crate::runtime::guest_va::GUEST_VA_MAX {
            return None;
        }
        Some(&builtin.full_path_utf16)
    }

    /// module_info_for_handle - Mengembalikan `(lpBaseOfDll, SizeOfImage, EntryPoint)` untuk `K32GetModuleInformation`.
    ///
    /// # Parameters
    /// - `handle`: Handle modul terpetakan (`HMODULE`).
    ///
    /// # Returns
    /// `Some((base, size_of_image, entry_point))` bila ditemukan, atau `None` jika bukan image PE.
    pub fn module_info_for_handle(&self, handle: ModuleHandle) -> Option<(u64, u32, u64)> {
        if let Some(img) = self.images.iter().find(|item| item.handle == handle) {
            let base = u64::try_from(img.base.as_ptr().addr()).ok()?;
            let size = u32::try_from(img.image_size).ok()?;
            let entry = base.checked_add(u64::from(img.entry_point_rva.as_u32()))?;
            return Some((base, size, entry));
        }
        let builtin = self.builtins.find_by_handle(handle)?;
        if !builtin.loaded_in_ldr || builtin.handle.0 >= crate::runtime::guest_va::GUEST_VA_MAX {
            return None;
        }
        Some((builtin.handle.0, builtin.image_size.max(0x1000), builtin.entry_point))
    }

    #[cfg(test)]
    pub(crate) fn insert_mapped_image_for_test(
        &mut self,
        handle: ModuleHandle,
        base: NonNull<u8>,
        mapped_len: NonZeroUsize,
        entry_point_rva: RelativeVirtualAddress,
        pdata_dir: Option<(RelativeVirtualAddress, usize)>,
        readable_spans: SmallVec<[(u32, u32); 16]>,
    ) {
        self.images.push(LoadedImageData {
            handle,
            base,
            mapped_len,
            image_size: mapped_len.get(),
            entry_point_rva,
            is_dll: true,
            exports: SmallVec::new(),
            tls_callbacks: SmallVec::new(),
            tls_slot: None,
            tls_template: Vec::new(),
            tls_zero_fill: 0,
            pdata_dir,
            rsrc_dir: None,
            readable_spans,
        });
    }

    /// unwind_region_for_rva - Mengembalikan pointer & batas panjang region readable untuk `UNWIND_INFO`.
    ///
    /// # Parameters
    /// - `image_base`: `ModuleHandle` modul target.
    /// - `unwind_rva`: RVA awal struktur `UNWIND_INFO`.
    ///
    /// # Returns
    /// `Some((ptr, remaining_len))` yang dibatasi hingga akhir section readable terkait.
    ///
    /// # Context
    /// Mencegah pembacaan `UNWIND_INFO` menyentuh halaman `PROT_NONE` atau luar image.
    pub fn unwind_region_for_rva(
        &self,
        image_base: ModuleHandle,
        unwind_rva: RelativeVirtualAddress,
    ) -> Option<(NonNull<u8>, usize)> {
        let img = self.images.iter().find(|item| item.handle == image_base)?;
        let rva = unwind_rva.as_u32();
        for &(start, end) in &img.readable_spans {
            if rva >= start && rva < end {
                let offset = usize::try_from(rva).ok()?;
                let end_usize = usize::try_from(end).ok()?.min(img.image_size);
                let len = end_usize.checked_sub(offset)?;
                // SAFETY: `offset < end_usize <= img.image_size` pada region readable terpetakan.
                let ptr = unsafe { img.base.byte_add(offset) };
                return Some((ptr, len));
            }
        }
        None
    }

    /// load_executable_bytes - Memetakan `.exe` utama beserta dependensinya dan mengembalikan callback pending.
    ///
    /// # Parameters
    /// - `pe_bytes`: Isi mentah berkas executable utama.
    /// - `display_name`: Nama/path logis executable.
    /// - `thread_context`: `ThreadContext` utama untuk materialisasi Static TLS.
    ///
    /// # Returns
    /// Tuple `(ModuleHandle, VirtualAddress entry_point, PendingCallbacks)`.
    ///
    /// # Errors
    /// Mengembalikan `HostError` bila parsing, pemetaan, relokasi, atau TLS gagal.
    ///
    /// # Context
    /// Pemanggil wajib mengeksekusi callback pending di luar borrow `&mut RuntimeState`.
    pub fn load_executable_bytes(
        &mut self,
        pe_bytes: &[u8],
        display_name: &str,
        thread_context: &mut ThreadContext,
    ) -> Result<(ModuleHandle, VirtualAddress, SmallVec<[PendingModuleCallback; 8]>), HostError> {
        let mut pending = SmallVec::new();
        let (handle, entry_rva, callbacks) =
            self.map_and_init_pe(pe_bytes, display_name, false, thread_context, &mut pending)?;
        pending.push(PendingModuleCallback {
            handle,
            entry_rva,
            tls_callbacks: callbacks,
            reason: DllCallReason::ProcessAttach,
            invoke_dll_main: false,
        });
        let entry_va = VirtualAddress::new(handle.0.saturating_add(u64::from(entry_rva.as_u32())));
        Ok((handle, entry_va, pending))
    }

    /// load_library_deferred - Memuat modul builtin/DLL dan mengembalikan callback pending.
    ///
    /// # Parameters
    /// - `name`: Nama DLL target.
    /// - `thread_context`: `ThreadContext` aktif untuk materialisasi Static TLS.
    ///
    /// # Returns
    /// Pasangan `(ModuleHandle, SmallVec<[PendingModuleCallback; 8]>)`.
    ///
    /// # Errors
    /// Mengembalikan `HostError` bila DLL tidak ditemukan atau gagal dimuat.
    ///
    /// # Context
    /// Dipakai oleh `win64_api` agar `DllMain`/TLS callback dijalankan setelah borrow dilepas.
    pub fn load_library_deferred(
        &mut self,
        name: &str,
        thread_context: &mut ThreadContext,
    ) -> Result<(ModuleHandle, SmallVec<[PendingModuleCallback; 8]>), HostError> {
        let mut pending = SmallVec::new();
        let handle = self.load_library_inner(name, thread_context, &mut pending)?;
        Ok((handle, pending))
    }

    /// load_library - Memuat modul builtin atau berkas `.dll` lalu langsung menjalankan callback-nya.
    ///
    /// # Parameters
    /// - `name`: Nama DLL.
    /// - `thread_context`: `ThreadContext` aktif.
    ///
    /// # Returns
    /// `ModuleHandle` modul.
    ///
    /// # Errors
    /// Mengembalikan `HostError` bila DLL tidak ditemukan atau gagal dimuat.
    ///
    /// # Context
    /// Dipakai oleh unit test `linux-host` di luar `ACTIVE_RUNTIME`.
    pub fn load_library(
        &mut self,
        name: &str,
        thread_context: &mut ThreadContext,
    ) -> Result<ModuleHandle, HostError> {
        let (handle, pending) = self.load_library_deferred(name, thread_context)?;
        execute_pending_callbacks(&pending);
        Ok(handle)
    }

    pub(super) fn resolve_dll_path_with_fallbacks(&self, name: &str, basename: &str) -> Result<SmallVec<[u8; 256]>, HostError> {
        let lower_base = normalize_ascii_lower(basename);
        let force_sys32 = self.system32_override_dlls.iter().any(|entry| {
            let mut norm = SmallVec::<[u8; 64]>::new();
            for &b in entry.iter() {
                norm.push(b.to_ascii_lowercase());
            }
            norm.as_slice() == lower_base.as_slice()
        });
        if force_sys32 {
            let mut sys32 = SmallVec::<[u8; 128]>::new();
            sys32.extend_from_slice(br"C:\windows\system32\");
            sys32.extend_from_slice(basename.as_bytes());
            if let Ok(sys32_str) = core::str::from_utf8(&sys32)
                && let Ok(path) = self.filesystem.resolve_existing_path(sys32_str)
            {
                return Ok(path);
            }
        }
        if let Ok(path) = self.filesystem.resolve_existing_path(name) {
            return Ok(path);
        }
        if let Some(dir_bytes) = &self.dll_directory
            && let Ok(dir_str) = core::str::from_utf8(dir_bytes)
        {
            let mut joined = SmallVec::<[u8; 256]>::new();
            joined.extend_from_slice(dir_str.as_bytes());
            if !joined.ends_with(b"\\") && !joined.ends_with(b"/") {
                joined.push(b'\\');
            }
            joined.extend_from_slice(basename.as_bytes());
            if let Ok(joined_str) = core::str::from_utf8(&joined)
                && let Ok(path) = self.filesystem.resolve_existing_path(joined_str)
            {
                return Ok(path);
            }
        }
        if let Some(dir_bytes) = &self.exe_directory
            && let Ok(dir_str) = core::str::from_utf8(dir_bytes)
        {
            let mut joined = SmallVec::<[u8; 256]>::new();
            joined.extend_from_slice(dir_str.as_bytes());
            if !joined.ends_with(b"\\") && !joined.ends_with(b"/") {
                joined.push(b'\\');
            }
            joined.extend_from_slice(basename.as_bytes());
            if let Ok(joined_str) = core::str::from_utf8(&joined)
                && let Ok(path) = self.filesystem.resolve_existing_path(joined_str)
            {
                return Ok(path);
            }
        }
        if basename != name
            && let Ok(path) = self.filesystem.resolve_existing_path(basename)
        {
            return Ok(path);
        }
        let mut sys32 = SmallVec::<[u8; 128]>::new();
        sys32.extend_from_slice(br"C:\windows\system32\");
        sys32.extend_from_slice(basename.as_bytes());
        if let Ok(sys32_str) = core::str::from_utf8(&sys32)
            && let Ok(path) = self.filesystem.resolve_existing_path(sys32_str)
        {
            return Ok(path);
        }
        Err(HostError::SyscallFailed(crate::platform::syscall::Errno::ENOENT))
    }

    /// ensure_builtin_promoted - Mempromosikan builtin non-inti secara malas menjadi citra PE64 guest-VA.
    pub fn ensure_builtin_promoted(&mut self, canonical_name: &str) -> Option<(ModuleHandle, u32)> {
        let (old_handle, resolver, priority, existing_size, existing_path) = self
            .builtins
            .find(canonical_name)
            .map(|e| {
                let mut p = SmallVec::<[u16; 128]>::new();
                p.extend_from_slice(&e.full_path_utf16);
                (e.handle, e.resolver, e.priority, e.image_size, p)
            })?;
        let is_dwrite_stub = canonical_name.eq_ignore_ascii_case("dwrite.dll")
            && old_handle == crate::win32::dwrite::dwrite_module_handle();
        let needs_promote = crate::win32::handles::is_rodata_stub_handle(old_handle) || is_dwrite_stub;
        if !needs_promote {
            let base_w = windows_runtime::core::unicode::utf8_to_utf16le(canonical_name);
            let mut full_w = existing_path;
            if full_w.is_empty() {
                let mut win_path = SmallVec::<[u8; 128]>::new();
                win_path.extend_from_slice(br"C:\windows\system32\");
                win_path.extend_from_slice(canonical_name.as_bytes());
                full_w.extend_from_slice(&windows_runtime::core::unicode::utf8_to_utf16le(
                    core::str::from_utf8(&win_path).unwrap_or(canonical_name),
                ));
            }
            crate::runtime::thread::active_peb_append_ldr_module(
                old_handle.0,
                0,
                existing_size,
                &full_w,
                &base_w,
                true,
                0x0000_4000,
            );
            self.builtins.mark_loaded_in_ldr(canonical_name);
            return Some((old_handle, existing_size));
        }
        let (new_handle, image_size, disk_bytes) =
            crate::win32::pe_export_image::cached_mapped_builtin_for(canonical_name, resolver)?;
        if priority == windows_runtime::core::module_table::BuiltinPriority::OverrideDisk {
            let cfg = crate::win32::pe_export_image::current_pe_synth_config();
            let stamp = crate::platform::prefix_materializer::stamp_key_for_pe(
                canonical_name,
                &disk_bytes,
                cfg.compat_builtin_dos_stub,
            );
            let _ = crate::platform::prefix_materializer::materialize_builtin_pe_on_disk(
                &self.filesystem,
                canonical_name,
                &disk_bytes,
                stamp,
            );
        }
        let mut win_path = SmallVec::<[u8; 128]>::new();
        win_path.extend_from_slice(br"C:\windows\system32\");
        win_path.extend_from_slice(canonical_name.as_bytes());
        self.builtins.register_with_metadata(
            canonical_name,
            new_handle,
            resolver,
            priority,
            image_size,
            0,
            &win_path,
        );
        self.builtins.mark_loaded_in_ldr(canonical_name);
        let full_w = windows_runtime::core::unicode::utf8_to_utf16le(
            core::str::from_utf8(&win_path).unwrap_or(canonical_name),
        );
        let base_w = windows_runtime::core::unicode::utf8_to_utf16le(canonical_name);
        crate::runtime::thread::active_peb_append_ldr_module(
            new_handle.0,
            0,
            image_size,
            &full_w,
            &base_w,
            true,
            0x0000_4000,
        );
        Some((new_handle, image_size))
    }

    pub(super) fn load_library_inner(
        &mut self,
        name: &str,
        thread_context: &mut ThreadContext,
        pending: &mut SmallVec<[PendingModuleCallback; 8]>,
    ) -> Result<ModuleHandle, HostError> {
        let basename_raw = extract_module_basename(name);
        let normalized_bytes = ensure_dll_extension(basename_raw);
        let normalized_name = core::str::from_utf8(&normalized_bytes)
            .map_err(|_| HostError::IoError("invalid DLL name encoding"))?;
        let canonical_name = SymbolRegistry::canonicalize_library_name(normalized_name);

        // Modul `OverrideDisk` selalu mengungguli berkas `.dll` di disk, termasuk path penuh atau API-set.
        let matched_builtin = self
            .builtins
            .find(canonical_name)
            .or_else(|| self.builtins.find(normalized_name))
            .map(|entry| (entry.handle, entry.priority));
        if let Some((_handle, windows_runtime::core::module_table::BuiltinPriority::OverrideDisk)) =
            matched_builtin
        {
            if let Some((promoted_h, _)) = self.ensure_builtin_promoted(canonical_name) {
                return Ok(promoted_h);
            }
            if let Some((promoted_h, _)) = self.ensure_builtin_promoted(normalized_name) {
                return Ok(promoted_h);
            }
            if let Some((h, _)) = matched_builtin {
                return Ok(h);
            }
        }
        if let Some(existing) = self.modules.find_by_name_mut(canonical_name) {
            existing.ref_count = existing.ref_count.saturating_add(1);
            return Ok(existing.handle);
        }
        if canonical_name != normalized_name
            && let Some(existing) = self.modules.find_by_name_mut(normalized_name)
        {
            existing.ref_count = existing.ref_count.saturating_add(1);
            return Ok(existing.handle);
        }

        let path_nul = match self.resolve_dll_path_with_fallbacks(name, normalized_name) {
            Ok(path) => path,
            Err(err) => {
                if let Some((
                    handle,
                    windows_runtime::core::module_table::BuiltinPriority::FallbackAfterDisk,
                )) = matched_builtin
                {
                    if let Some((promoted_h, _)) = self.ensure_builtin_promoted(canonical_name) {
                        return Ok(promoted_h);
                    }
                    if let Some((promoted_h, _)) = self.ensure_builtin_promoted(normalized_name) {
                        return Ok(promoted_h);
                    }
                    return Ok(handle);
                }
                return Err(err);
            }
        };
        let bytes = read_file_bytes(&path_nul)?;
        let path_trimmed = path_nul.strip_suffix(&[0]).unwrap_or(&path_nul);
        let full_win_path = self.filesystem.host_path_to_windows_path(path_trimmed);
        let display_full = full_win_path
            .as_deref()
            .and_then(|b| core::str::from_utf8(b).ok())
            .unwrap_or(normalized_name);
        let (handle, entry_rva, callbacks) =
            self.map_and_init_pe(&bytes, display_full, true, thread_context, pending)?;
        if let Some(entry) = self.modules.find_by_handle_mut(handle) {
            entry.state = ModuleInitState::Attached;
        }
        pending.push(PendingModuleCallback {
            handle,
            entry_rva,
            tls_callbacks: callbacks,
            reason: DllCallReason::ProcessAttach,
            invoke_dll_main: true,
        });
        Ok(handle)
    }

    pub(super) fn rollback_failed_module(&mut self, handle: ModuleHandle) {
        crate::runtime::thread::active_peb_unlink_ldr_module(handle.0);
        crate::platform::crash_handler::remove_module_snapshot(handle.0);
        self.module_section_prots.retain(|(h, _, _, _)| *h != handle);
        self.module_page_prots.retain(|(h, _, _)| *h != handle);
        let _ = self.modules.remove_by_handle(handle);
        if let Some(pos) = self.images.iter().position(|img| img.handle == handle) {
            let _ = self.images.remove(pos);
        }
    }

    /// free_library_deferred - Mengurangi refcount modul dan mengembalikan callback detach bila mencapai 0.
    ///
    /// # Parameters
    /// - `handle`: `HMODULE` yang akan dilepas.
    ///
    /// # Returns
    /// `Some(Option<PendingModuleCallback>)` bila modul ditemukan (`None` bila handle invalid).
    ///
    /// # Context
    /// Pemanggil menjalankan callback di luar borrow `&mut RuntimeState`.
    pub fn free_library_deferred(
        &mut self,
        handle: ModuleHandle,
    ) -> Option<Option<PendingModuleCallback>> {
        if (handle.0 & 3) != 0 {
            return Some(None);
        }
        if self.builtins.find_by_handle(handle).is_some() {
            return Some(None);
        }
        let should_detach = {
            let entry = self.modules.find_by_handle_mut(handle)?;
            if entry.ref_count == u32::MAX || entry.ref_count == 0 {
                false
            } else if entry.ref_count > 1 {
                entry.ref_count -= 1;
                false
            } else {
                entry.ref_count = 0;
                let was_attached = entry.state == ModuleInitState::Attached;
                entry.state = ModuleInitState::Detached;
                crate::runtime::thread::active_peb_unlink_ldr_module(handle.0);
                was_attached
            }
        };
        if should_detach
            && let Some(image) = self.images.iter().find(|img| img.handle == handle)
            && image.is_dll
        {
            return Some(Some(PendingModuleCallback {
                handle,
                entry_rva: image.entry_point_rva,
                tls_callbacks: image.tls_callbacks.clone(),
                reason: DllCallReason::ProcessDetach,
                invoke_dll_main: true,
            }));
        }
        Some(None)
    }

    /// free_library - Mengurangi refcount modul dan langsung menjalankan `DLL_PROCESS_DETACH` bila 0.
    ///
    /// # Parameters
    /// - `handle`: `HMODULE` yang akan dilepas.
    ///
    /// # Returns
    /// `true` jika modul valid dan ditemukan.
    ///
    /// # Context
    /// Modul builtin host selalu tetap terpasang (no-op sukses).
    pub fn free_library(&mut self, handle: ModuleHandle) -> bool {
        match self.free_library_deferred(handle) {
            Some(Some(cb)) => {
                cb.execute();
                true
            }
            Some(None) => true,
            None => false,
        }
    }

}
