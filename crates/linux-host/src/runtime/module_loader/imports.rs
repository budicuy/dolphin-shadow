// Copyright (c) budicuy by dolphin developer 2026
//! Pemetaan image PE32+, resolusi IAT/forwarder/trap stub, dan lookup `.pdata` runtime function.

extern crate alloc;

use alloc::vec::Vec;
use portable_executable::{
    IMAGE_SCN_MEM_READ, PortableExecutable, RelativeVirtualAddress, RuntimeFunction, SymbolLookup,
    VirtualAddress,
};
use smallvec::SmallVec;
use windows_runtime::core::module_table::{
    ModuleEntry, ModuleInitState, ModuleOrigin, extract_module_basename, normalize_ascii_lower,
};
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::core::unicode::utf8_to_utf16le;
use windows_runtime::symbols::SymbolRegistry;

use crate::HostError;
use crate::platform::syscall::{PROT_READ, PROT_WRITE, sys_munmap};
use crate::platform::trap_thunk::{MissingSymbolDescriptor, TrapTable};
use crate::runtime::thread::ThreadContext;
use super::tls::{PendingModuleCallback, setup_static_tls};
use super::{
    LoadedImageData, MAX_FORWARD_DEPTH, ModuleLoader, StaticTlsTemplate, align_up_page,
    apply_section_protections, cache_exports, copy_and_relocate,
    section_characteristics_to_win32_prot, split_forwarder,
};

impl ModuleLoader {
    /// find_missing_descriptor - Mencari deskriptor simbol hilang lintas seluruh `TrapTable` modul.
    ///
    /// # Parameters
    /// - `global_index`: Indeks global yang diterima `common_trap_stub` melalui register `eax`.
    ///
    /// # Returns
    /// `Some(&MissingSymbolDescriptor)` bila ditemukan.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn find_missing_descriptor(
        &self,
        global_index: usize,
    ) -> Option<&MissingSymbolDescriptor> {
        for table in &self.trap_tables {
            if let Some(desc) = table.descriptor(global_index) {
                return Some(desc);
            }
        }
        None
    }

    /// lookup_runtime_function_ptr - Mencari pointer `RuntimeFunction` terpetakan untuk `control_pc`.
    ///
    /// # Parameters
    /// - `control_pc`: Alamat instruksi absolut 64-bit.
    ///
    /// # Returns
    /// `Some((*const RuntimeFunction, ModuleHandle))` yang menunjuk langsung ke `.pdata`
    /// image terpetakan sehingga tetap valid setelah `FutexLock` dilepas.
    ///
    /// # Context
    /// Dipanggil oleh `win64_rtl_lookup_function_entry`.
    pub fn lookup_runtime_function_ptr(
        &self,
        control_pc: VirtualAddress,
    ) -> Option<(*const RuntimeFunction, ModuleHandle)> {
        let pc = control_pc.as_u64();
        for img in &self.images {
            let base = img.handle.0;
            let end = base.checked_add(u64::try_from(img.image_size).ok()?)?;
            if pc < base || pc >= end {
                continue;
            }
            let rva_u32 = u32::try_from(pc.checked_sub(base)?).ok()?;
            let (pdata_rva, entry_count) = img.pdata_dir?;
            let pdata_rva_u32 = pdata_rva.as_u32();
            let pdata_bytes = entry_count.checked_mul(12)?;
            let pdata_end_rva = pdata_rva_u32.checked_add(u32::try_from(pdata_bytes).ok()?)?;
            // Pastikan seluruh rentang `.pdata` berada di dalam section berizin `IMAGE_SCN_MEM_READ`.
            let is_readable = img
                .readable_spans
                .iter()
                .any(|&(start, span_end)| pdata_rva_u32 >= start && pdata_end_rva <= span_end);
            if !is_readable {
                return None;
            }
            let pdata_off = usize::try_from(pdata_rva_u32).ok()?;
            if pdata_off.checked_add(pdata_bytes)? > img.image_size {
                return None;
            }
            // Binary search O(log N) langsung di memori `.pdata` terpetakan tanpa salinan heap.
            let mut low = 0usize;
            let mut high = entry_count;
            while low < high {
                let mid = low + (high - low) / 2;
                let entry_off = pdata_off.checked_add(mid.checked_mul(12)?)?;
                // SAFETY: `entry_off..entry_off+12` berada dalam `readable_spans` (`PROT_READ`) dan `image_size`.
                let entry = unsafe {
                    img.base
                        .byte_add(entry_off)
                        .as_ptr()
                        .cast::<RuntimeFunction>()
                        .read_unaligned()
                };
                if rva_u32 < entry.begin_address.as_u32() {
                    high = mid;
                } else if rva_u32 >= entry.end_address.as_u32() {
                    low = mid + 1;
                } else {
                    // SAFETY: `entry_off..entry_off+12` berada dalam `readable_spans` dan `image_size`.
                    let entry_ptr = unsafe { img.base.byte_add(entry_off).as_ptr() };
                    return Some((entry_ptr.cast::<RuntimeFunction>(), img.handle));
                }
            }
            return None;
        }
        None
    }

    pub(super) fn map_and_init_pe(
        &mut self,
        pe_bytes: &[u8],
        display_name: &str,
        is_dll: bool,
        thread_context: &mut ThreadContext,
        pending: &mut SmallVec<[PendingModuleCallback; 8]>,
    ) -> Result<(ModuleHandle, RelativeVirtualAddress, SmallVec<[VirtualAddress; 8]>), HostError> {
        let executable = PortableExecutable::parse(pe_bytes)?;
        executable.validate_image_layout()?;
        let imports = executable.parse_imports()?;
        let cached_exports = cache_exports(&executable)?;
        let tls_dir = executable.parse_tls_directory()?;
        let pdata_dir = executable.validate_exception_directory_bounds()?;
        let mut readable_spans = SmallVec::<[(u32, u32); 16]>::new();
        let mut section_prot_entries = SmallVec::<[(u32, u32, u32); 16]>::new();
        for section in executable.sections() {
            let span = section.virtual_size.max(section.size_of_raw_data);
            if let Some(end) = section.virtual_address.as_u32().checked_add(span) {
                section_prot_entries.push((
                    section.virtual_address.as_u32(),
                    end,
                    section_characteristics_to_win32_prot(section.characteristics),
                ));
                if (section.characteristics & IMAGE_SCN_MEM_READ) != 0 {
                    readable_spans.push((section.virtual_address.as_u32(), end));
                }
            }
        }

        let image_size = usize::try_from(executable.size_of_image())
            .map_err(|_| HostError::IoError("image size overflow"))?;
        let mapped_len = align_up_page(image_size).ok_or(HostError::IoError("invalid image size"))?;
        let base = crate::runtime::guest_va::mmap_in_guest_arena(
            Some(executable.image_base().as_u64()),
            mapped_len,
            PROT_READ | PROT_WRITE,
            true,
        )?;

        let actual_base = match copy_and_relocate(&executable, base, mapped_len) {
            Ok(va) => va,
            Err(err) => {
                let _ = sys_munmap(base, mapped_len);
                return Err(err);
            }
        };
        let handle = ModuleHandle(actual_base.as_u64());
        for (start, end, prot) in section_prot_entries {
            self.module_section_prots.push((handle, start, end, prot));
        }

        let (tls_slot_index, tls_callbacks, tls_template, tls_zero_fill) = match tls_dir {
            Some(ref dir) => match setup_static_tls(
                &executable,
                dir,
                actual_base,
                executable.image_base(),
                base,
                image_size,
                &mut self.next_tls_slot,
                thread_context,
            ) {
                Ok(setup) => (
                    Some(setup.slot),
                    setup.callbacks,
                    setup.template,
                    setup.zero_fill,
                ),
                Err(err) => {
                    let _ = sys_munmap(base, mapped_len);
                    return Err(err);
                }
            },
            None => (None, SmallVec::new(), Vec::new(), 0),
        };

        let mut win_path = SmallVec::<[u8; 256]>::new();
        let bytes_display = display_name.as_bytes();
        if bytes_display.len() >= 2 && bytes_display[1] == b':' {
            win_path.extend_from_slice(bytes_display);
        } else {
            win_path.push(self.filesystem.drive_map().default_drive().as_upper_ascii());
            win_path.extend_from_slice(b":\\");
            win_path.extend_from_slice(bytes_display);
        }
        let win_path_str = core::str::from_utf8(&win_path).unwrap_or(display_name);
        let canonical_key = extract_module_basename(display_name);

        // Daftarkan modul & image ekspor SEBELUM rekursi dependensi agar siklus impor A <-> B
        // tetap dapat meresolusi ekspor A melalui `get_proc_address_inner`.
        let full_w = utf8_to_utf16le(win_path_str);
        let base_w = utf8_to_utf16le(canonical_key);
        let entry_va = actual_base
            .as_u64()
            .saturating_add(u64::from(executable.entry_point_rva().as_u32()));
        if is_dll {
            crate::runtime::thread::active_peb_append_ldr_module(
                handle.0,
                entry_va,
                executable.size_of_image(),
                &full_w,
                &base_w,
                true,
                0x0000_4000,
            );
        } else {
            crate::runtime::thread::active_peb_prepend_ldr_module(
                handle.0,
                entry_va,
                executable.size_of_image(),
                &full_w,
                &base_w,
                0x0000_4000,
            );
        }
        self.modules.insert(ModuleEntry {
            handle,
            canonical_name: normalize_ascii_lower(canonical_key),
            full_path_utf16: full_w,
            image_size: executable.size_of_image(),
            ref_count: 1,
            tls_slot_index,
            origin: ModuleOrigin::MappedImage,
            state: ModuleInitState::Loading,
        });
        if let Some(slot) = tls_slot_index {
            self.pending_tls_templates.push(StaticTlsTemplate {
                slot,
                data: tls_template.clone(),
                zero_fill: tls_zero_fill,
            });
        }
        let rsrc_dir = executable
            .data_directory(portable_executable::RESOURCE_DIRECTORY_INDEX)
            .filter(|d| d.virtual_address.as_u32() != 0 && d.size != 0)
            .map(|d| (d.virtual_address, d.size));
        self.images.push(LoadedImageData {
            handle,
            base,
            mapped_len,
            image_size,
            entry_point_rva: executable.entry_point_rva(),
            is_dll,
            exports: cached_exports,
            tls_callbacks: tls_callbacks.clone(),
            tls_slot: tls_slot_index,
            tls_template,
            tls_zero_fill,
            pdata_dir,
            rsrc_dir,
            readable_spans,
        });
        crate::platform::crash_handler::publish_module_snapshot(
            handle.0,
            u64::from(executable.size_of_image()),
            display_name,
        );

        // Muat setiap DLL unik tepat SEKALI agar `ref_count` tidak membengkak per simbol.
        let mut resolved_libs = SmallVec::<[Option<ModuleHandle>; 8]>::new();
        for lib in &imports.libraries {
            let canonical_dll = SymbolRegistry::canonicalize_library_name(lib.canonical_str());
            let override_handle = self
                .builtins
                .find(canonical_dll)
                .filter(|b| {
                    b.priority == windows_runtime::core::module_table::BuiltinPriority::OverrideDisk
                })
                .map(|b| b.handle);
            if let Some(orig_h) = override_handle {
                let h = self
                    .ensure_builtin_promoted(canonical_dll)
                    .map_or(orig_h, |(promoted, _)| promoted);
                resolved_libs.push(Some(h));
            } else if let Ok(dep_handle) =
                self.load_library_inner(lib.canonical_str(), thread_context, pending)
            {
                resolved_libs.push(Some(dep_handle));
            } else {
                resolved_libs.push(None);
            }
        }

        let mut missing_descriptors = SmallVec::<[MissingSymbolDescriptor; 16]>::new();
        let mut patches =
            SmallVec::<[(RelativeVirtualAddress, Option<VirtualAddress>, Option<usize>); 64]>::new();

        for imported in &imports.symbols {
            let Some(lib) = imports.libraries.get(imported.library_index) else {
                continue;
            };
            let dep_handle_opt = resolved_libs.get(imported.library_index).copied().flatten();
            let resolved_addr = dep_handle_opt
                .and_then(|dep_handle| self.get_proc_address_inner(dep_handle, imported.lookup, 0));

            if let Some(addr) = resolved_addr {
                patches.push((imported.iat_slot_rva, Some(addr), None));
            } else {
                let miss_index = missing_descriptors.len();
                let mut library = SmallVec::<[u8; 32]>::new();
                library.extend_from_slice(lib.original_name.as_bytes());
                let (name, ordinal) = match imported.lookup {
                    SymbolLookup::Name(text) => {
                        let mut sym = SmallVec::<[u8; 64]>::new();
                        sym.extend_from_slice(text.as_bytes());
                        (Some(sym), None)
                    }
                    SymbolLookup::Ordinal(ord) => (None, Some(ord)),
                };
                missing_descriptors.push(MissingSymbolDescriptor {
                    library,
                    name,
                    ordinal,
                });
                patches.push((imported.iat_slot_rva, None, Some(miss_index)));
            }
        }

        let missing_count_u32 = match u32::try_from(missing_descriptors.len()) {
            Ok(c) => c,
            Err(_) => {
                self.rollback_failed_module(handle);
                return Err(HostError::TrapTableOverflow);
            }
        };
        let trap_base = self.next_trap_index;
        let trap_table = match TrapTable::build_with_base(
            missing_descriptors,
            self.common_trap_handler,
            trap_base,
        ) {
            Ok(table) => table,
            Err(err) => {
                self.rollback_failed_module(handle);
                return Err(err);
            }
        };
        let Some(next_index) = trap_base.checked_add(missing_count_u32) else {
            self.rollback_failed_module(handle);
            return Err(HostError::TrapTableOverflow);
        };
        self.next_trap_index = next_index;

        for (slot_rva, resolved, missing_idx) in patches {
            let target = match (resolved, missing_idx) {
                (Some(addr), _) => addr,
                (None, Some(idx)) => match trap_table.entry_address(idx) {
                    Some(addr) => addr,
                    None => {
                        self.rollback_failed_module(handle);
                        return Err(HostError::TrapTableOverflow);
                    }
                },
                (None, None) => continue,
            };
            let Ok(slot_offset) = usize::try_from(slot_rva.as_u32()) else {
                self.rollback_failed_module(handle);
                return Err(HostError::IoError("IAT RVA overflow"));
            };
            if slot_offset.saturating_add(8) > image_size {
                self.rollback_failed_module(handle);
                return Err(HostError::IoError("IAT slot out of bounds"));
            }
            // SAFETY: Slot IAT berada dalam image writable sebelum `apply_section_protections`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    target.to_le_bytes().as_ptr(),
                    base.byte_add(slot_offset).as_ptr(),
                    8,
                );
            }
        }

        if let Err(err) = apply_section_protections(&executable, base, mapped_len) {
            self.rollback_failed_module(handle);
            return Err(err);
        }

        self.trap_tables.push(trap_table);

        if !is_dll && let Some(entry) = self.modules.find_by_handle_mut(handle) {
            entry.state = ModuleInitState::Attached;
        }

        Ok((handle, executable.entry_point_rva(), tls_callbacks))
    }

    /// get_proc_address - Mencari alamat fungsi ekspor atau forwarder berantai dari `handle`.
    ///
    /// # Parameters
    /// - `handle`: `HMODULE` modul target.
    /// - `lookup`: Nama atau ordinal simbol.
    ///
    /// # Returns
    /// `Some(VirtualAddress)` bila ditemukan dan bebas siklus forwarder.
    ///
    /// # Context
    /// Mendukung forwarder berantai hingga kedalaman `MAX_FORWARD_DEPTH = 16`.
    pub fn get_proc_address(
        &self,
        handle: ModuleHandle,
        lookup: SymbolLookup<'_>,
    ) -> Option<VirtualAddress> {
        self.get_proc_address_inner(handle, lookup, 0)
    }

    fn get_proc_address_inner(
        &self,
        handle: ModuleHandle,
        lookup: SymbolLookup<'_>,
        depth: usize,
    ) -> Option<VirtualAddress> {
        if depth > MAX_FORWARD_DEPTH {
            return None;
        }
        if self.builtins.find_by_handle(handle).is_some() {
            if let Some(in_image) =
                crate::win32::pe_export_image::resolve_in_image_export(handle, lookup)
            {
                return Some(in_image);
            }
            return self.builtins.resolve_symbol(handle, lookup);
        }
        let image = self.images.iter().find(|img| img.handle == handle)?;
        let export = match lookup {
            SymbolLookup::Name(target_name) => image.exports.iter().find(|item| {
                item.name
                    .as_ref()
                    .and_then(|bytes| core::str::from_utf8(bytes).ok())
                    == Some(target_name)
            }),
            SymbolLookup::Ordinal(ord) => image
                .exports
                .iter()
                .find(|item| item.ordinal == u32::from(ord)),
        }?;

        if let Some(rva) = export.rva {
            let offset = usize::try_from(rva.as_u32()).ok()?;
            if offset >= image.image_size {
                return None;
            }
            return Some(VirtualAddress::new(
                handle.0.saturating_add(u64::from(rva.as_u32())),
            ));
        }
        if let Some(forwarder_bytes) = &export.forwarder {
            let text = core::str::from_utf8(forwarder_bytes).ok()?;
            let (target_dll, target_lookup) = split_forwarder(text)?;
            let target_handle = self.get_module_handle_by_name(target_dll)?;
            return self.get_proc_address_inner(target_handle, target_lookup, depth + 1);
        }
        None
    }

}
