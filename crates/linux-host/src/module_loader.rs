// Copyright (c) budicuy by dolphin developer 2026
//! Multi-DLL loader PE32+ dengan `BuiltinModuleRegistry`, forwarder berantai, Static TLS, dan `DllMain`.

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use portable_executable::{
    BASE_RELOCATION_DIRECTORY_INDEX, ExportTarget,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE, PortableExecutable,
    RelativeVirtualAddress, RuntimeFunction, SymbolLookup, TlsDirectory64, VirtualAddress,
    apply_relocations,
};
use smallvec::SmallVec;
use windows_runtime::MAX_STATIC_TLS_SLOTS;
use windows_runtime::core::module_table::{
    BuiltinModuleRegistry, ModuleEntry, ModuleInitState, ModuleOrigin, ModuleTable,
    extract_module_basename, normalize_ascii_lower,
};
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::symbols::SymbolRegistry;
use windows_runtime::core::unicode::utf8_to_utf16le;

use crate::HostError;
use crate::platform::filesystem::HostFilesystem;
use crate::platform::syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, O_CLOEXEC, O_RDONLY, PROT_EXEC, PROT_NONE, PROT_READ, PROT_WRITE,
    sys_close, sys_fstat_size, sys_mmap, sys_mprotect, sys_munmap, sys_openat, sys_read,
};
use crate::thread_context::ThreadContext;
use crate::platform::trap_thunk::{MissingSymbolDescriptor, TrapTable};

const PAGE_SIZE: usize = 4096;
const MAX_FORWARD_DEPTH: usize = 16;

/// DllCallReason - Alasan pemanggilan `DllMain` / TLS callback sesuai ABI Windows.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DllCallReason {
    /// Proses atau DLL sedang dilepas (`DLL_PROCESS_DETACH`).
    ProcessDetach = 0,
    /// Proses atau DLL baru selesai dimuat (`DLL_PROCESS_ATTACH`).
    ProcessAttach = 1,
    /// Thread sekunder baru berjalan (`DLL_THREAD_ATTACH`).
    ThreadAttach = 2,
    /// Thread sekunder akan berakhir (`DLL_THREAD_DETACH`).
    ThreadDetach = 3,
}

#[derive(Clone, Debug)]
struct CachedExport {
    ordinal: u32,
    name: Option<SmallVec<[u8; 64]>>,
    rva: Option<RelativeVirtualAddress>,
    forwarder: Option<SmallVec<[u8; 96]>>,
}

struct LoadedImageData {
    handle: ModuleHandle,
    base: NonNull<u8>,
    mapped_len: NonZeroUsize,
    image_size: usize,
    entry_point_rva: RelativeVirtualAddress,
    is_dll: bool,
    exports: SmallVec<[CachedExport; 32]>,
    tls_callbacks: SmallVec<[VirtualAddress; 8]>,
    tls_slot: Option<u32>,
    tls_template: Vec<u8>,
    tls_zero_fill: usize,
    pdata_dir: Option<(RelativeVirtualAddress, usize)>,
    readable_spans: SmallVec<[(u32, u32); 16]>,
}

/// StaticTlsTemplate - Snapshot template Static TLS satu modul untuk diinisialisasi di thread baru.
#[derive(Clone, Debug)]
pub struct StaticTlsTemplate {
    /// Indeks slot `gs:[0x58][slot]`.
    pub slot: u32,
    /// Byte template awal dari berkas PE32+.
    pub data: Vec<u8>,
    /// Jumlah byte nol tambahan setelah `data`.
    pub zero_fill: usize,
}

impl Drop for LoadedImageData {
    fn drop(&mut self) {
        let _ = sys_munmap(self.base, self.mapped_len);
    }
}

fn align_up_page(value: usize) -> Option<NonZeroUsize> {
    let mask = PAGE_SIZE.checked_sub(1)?;
    let rounded = value.checked_add(mask)? & !mask;
    NonZeroUsize::new(rounded)
}

fn align_down_page(value: usize) -> usize {
    value & !(PAGE_SIZE - 1)
}

fn section_characteristics_to_prot(characteristics: u32) -> i32 {
    let mut prot = PROT_NONE;
    if (characteristics & IMAGE_SCN_MEM_READ) != 0 {
        prot |= PROT_READ;
    }
    if (characteristics & IMAGE_SCN_MEM_WRITE) != 0 {
        prot |= PROT_WRITE;
    }
    if (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 {
        prot |= PROT_EXEC;
    }
    prot
}

fn section_characteristics_to_win32_prot(characteristics: u32) -> u32 {
    let r = (characteristics & IMAGE_SCN_MEM_READ) != 0;
    let w = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;
    let x = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    match (x, w, r) {
        (true, true, _) => 0x40,  // PAGE_EXECUTE_READWRITE
        (true, false, true) => 0x20,  // PAGE_EXECUTE_READ
        (true, false, false) => 0x10, // PAGE_EXECUTE
        (false, true, _) => 0x04, // PAGE_READWRITE
        (false, false, true) => 0x02, // PAGE_READONLY
        (false, false, false) => 0x01, // PAGE_NOACCESS
    }
}

fn signed_delta(actual: VirtualAddress, preferred: VirtualAddress) -> i64 {
    let diff = actual.as_u64().wrapping_sub(preferred.as_u64());
    i64::from_ne_bytes(diff.to_ne_bytes())
}

fn read_file_bytes(path_nul: &[u8]) -> Result<Vec<u8>, HostError> {
    let fd = sys_openat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        path_nul,
        O_RDONLY | O_CLOEXEC,
        0,
    )
    .map_err(HostError::SyscallFailed)?;
    let size_u64 = match sys_fstat_size(fd) {
        Ok(size) => size,
        Err(err) => {
            let _ = sys_close(fd);
            return Err(HostError::SyscallFailed(err));
        }
    };
    let size = match usize::try_from(size_u64) {
        Ok(len) => len,
        Err(_) => {
            let _ = sys_close(fd);
            return Err(HostError::IoError("DLL size exceeds address space"));
        }
    };
    let mut contents = vec![0u8; size];
    let mut offset = 0usize;
    while offset < size {
        let Some(slice) = contents.get_mut(offset..) else {
            let _ = sys_close(fd);
            return Err(HostError::IoError("DLL read slice out of bounds"));
        };
        match sys_read(fd, slice) {
            Ok(0) => {
                contents.truncate(offset);
                break;
            }
            Ok(read_bytes) => {
                offset = offset.saturating_add(read_bytes);
            }
            Err(err) => {
                let _ = sys_close(fd);
                return Err(HostError::SyscallFailed(err));
            }
        }
    }
    let _ = sys_close(fd);
    Ok(contents)
}

fn copy_and_relocate(
    executable: &PortableExecutable<'_>,
    base: NonNull<u8>,
    mapped_len: NonZeroUsize,
) -> Result<VirtualAddress, HostError> {
    let image_size = usize::try_from(executable.size_of_image())
        .map_err(|_| HostError::IoError("image size overflow"))?;
    let header_size = usize::try_from(executable.size_of_headers())
        .map_err(|_| HostError::IoError("header size overflow"))?;
    let raw = executable.raw_bytes();
    if header_size > raw.len() || header_size > mapped_len.get() {
        return Err(HostError::IoError("PE header size exceeds buffer"));
    }

    // SAFETY: `base` baru dipetakan `PROT_READ | PROT_WRITE` sepanjang `mapped_len`.
    unsafe {
        core::ptr::copy_nonoverlapping(raw.as_ptr(), base.as_ptr(), header_size);
    }

    for section in executable.sections() {
        if section.size_of_raw_data == 0 {
            continue;
        }
        let src_start = usize::try_from(section.pointer_to_raw_data)
            .map_err(|_| HostError::IoError("section raw offset overflow"))?;
        let copy_len = usize::try_from(section.size_of_raw_data)
            .map_err(|_| HostError::IoError("section raw size overflow"))?;
        let dst_start = usize::try_from(section.virtual_address.as_u32())
            .map_err(|_| HostError::IoError("section virtual offset overflow"))?;
        let src_end = src_start
            .checked_add(copy_len)
            .ok_or(HostError::IoError("section source overflow"))?;
        let dst_end = dst_start
            .checked_add(copy_len)
            .ok_or(HostError::IoError("section destination overflow"))?;
        if src_end > raw.len() || dst_end > image_size {
            return Err(HostError::IoError("section exceeds image bounds"));
        }
        // SAFETY: Rentang sumber dan tujuan sudah divalidasi.
        unsafe {
            core::ptr::copy_nonoverlapping(
                raw.as_ptr().add(src_start),
                base.byte_add(dst_start).as_ptr(),
                copy_len,
            );
        }
    }

    let actual_base = VirtualAddress::new(
        u64::try_from(base.as_ptr().addr())
            .map_err(|_| HostError::IoError("mapped base exceeds 64-bit"))?,
    );
    if actual_base != executable.image_base()
        && let Some(reloc_dir) = executable.data_directory(BASE_RELOCATION_DIRECTORY_INDEX)
    {
        let delta = signed_delta(actual_base, executable.image_base());
        // SAFETY: `base` unik, writable, dan berukuran minimal `image_size` byte.
        let image_slice = unsafe { core::slice::from_raw_parts_mut(base.as_ptr(), image_size) };
        let _ = apply_relocations(image_slice, reloc_dir, delta)?;
    }

    Ok(actual_base)
}

fn apply_section_protections(
    executable: &PortableExecutable<'_>,
    base: NonNull<u8>,
    mapped_len: NonZeroUsize,
) -> Result<(), HostError> {
    let header_len = usize::try_from(executable.size_of_headers())
        .ok()
        .and_then(align_up_page)
        .unwrap_or(mapped_len);
    sys_mprotect(base, header_len.min(mapped_len), PROT_READ).map_err(HostError::SyscallFailed)?;

    for section in executable.sections() {
        let span = section.virtual_size.max(section.size_of_raw_data);
        if span == 0 {
            continue;
        }
        let raw_start = usize::try_from(section.virtual_address.as_u32())
            .map_err(|_| HostError::IoError("section VA overflow"))?;
        let raw_span =
            usize::try_from(span).map_err(|_| HostError::IoError("section span overflow"))?;
        let page_start = align_down_page(raw_start);
        let page_end = raw_start
            .checked_add(raw_span)
            .and_then(align_up_page)
            .map(NonZeroUsize::get)
            .ok_or(HostError::IoError("section page end overflow"))?;
        let page_len = page_end
            .checked_sub(page_start)
            .and_then(NonZeroUsize::new)
            .ok_or(HostError::IoError("empty section page span"))?;

        let mut prot = section_characteristics_to_prot(section.characteristics);
        if (prot & PROT_EXEC) != 0 && (prot & PROT_WRITE) != 0 {
            prot &= !PROT_WRITE;
        }

        // SAFETY: Rentang halaman berada di dalam `mapped_len`.
        let section_ptr = unsafe { base.byte_add(page_start) };
        sys_mprotect(section_ptr, page_len, prot).map_err(HostError::SyscallFailed)?;
    }

    Ok(())
}

fn cache_exports(executable: &PortableExecutable<'_>) -> Result<SmallVec<[CachedExport; 32]>, HostError> {
    let export_table = executable.parse_exports()?;
    let mut cached = SmallVec::new();
    for symbol in export_table.symbols {
        let name = symbol.name.map(|text| {
            let mut buf = SmallVec::<[u8; 64]>::new();
            buf.extend_from_slice(text.as_bytes());
            buf
        });
        let (rva, forwarder) = match symbol.target {
            ExportTarget::Rva(addr) => (Some(addr), None),
            ExportTarget::Forwarder(text) => {
                let mut fwd = SmallVec::<[u8; 96]>::new();
                fwd.extend_from_slice(text.as_bytes());
                (None, Some(fwd))
            }
        };
        cached.push(CachedExport {
            ordinal: symbol.ordinal,
            name,
            rva,
            forwarder,
        });
    }
    Ok(cached)
}

struct StaticTlsSetup {
    slot: u32,
    callbacks: SmallVec<[VirtualAddress; 8]>,
    template: Vec<u8>,
    zero_fill: usize,
}

fn setup_static_tls(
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
        let rva = u32::try_from(rva_start).map_err(|_| HostError::IoError("TLS start overflow"))?;
        let file_off = executable
            .rva_to_file_offset(RelativeVirtualAddress::new(rva))?
            .as_usize();
        if file_off.saturating_add(template_len) > executable.raw_bytes().len() {
            return Err(HostError::IoError("TLS template out of bounds"));
        }
        template_buf.copy_from_slice(&executable.raw_bytes()[file_off..file_off + template_len]);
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

fn split_forwarder(text: &str) -> Option<(&str, SymbolLookup<'_>)> {
    let dot_pos = text.rfind('.')?;
    let dll_stem = text.get(..dot_pos)?;
    let target = text.get(dot_pos + 1..)?;
    if let Some(ord_str) = target.strip_prefix('#') {
        let ordinal = ord_str.parse::<u16>().ok()?;
        Some((dll_stem, SymbolLookup::Ordinal(ordinal)))
    } else {
        Some((dll_stem, SymbolLookup::Name(target)))
    }
}

fn ensure_dll_extension(stem: &str) -> SmallVec<[u8; 64]> {
    let mut name = normalize_ascii_lower(stem);
    let has_known_ext = name.ends_with(b".dll")
        || name.ends_with(b".drv")
        || name.ends_with(b".exe")
        || name.ends_with(b".sys")
        || name.ends_with(b".ocx")
        || name.ends_with(b".cpl");
    if !has_known_ext {
        name.extend_from_slice(b".dll");
    }
    name
}

/// ModuleLoader - Pengelola multi-DLL, builtin host hooks, ekspor/forwarder, Static TLS, dan `DllMain`.
pub struct ModuleLoader {
    builtins: BuiltinModuleRegistry,
    modules: ModuleTable,
    images: SmallVec<[LoadedImageData; 16]>,
    trap_tables: SmallVec<[TrapTable; 16]>,
    next_trap_index: u32,
    filesystem: HostFilesystem,
    dll_directory: Option<SmallVec<[u8; 256]>>,
    exe_directory: Option<SmallVec<[u8; 256]>>,
    module_section_prots: Vec<(ModuleHandle, u32, u32, u32)>,
    module_page_prots: Vec<(ModuleHandle, u64, u32)>,
    common_trap_handler: VirtualAddress,
    next_tls_slot: u32,
    pending_tls_templates: SmallVec<[StaticTlsTemplate; 8]>,
}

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

    /// filesystem_mut - Mengembalikan referensi mutable ke `HostFilesystem`.
    pub fn filesystem_mut(&mut self) -> &mut HostFilesystem {
        &mut self.filesystem
    }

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
        self.modules.find_by_address(address).map(|e| e.handle)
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
        Some(0x02) // Default header PE: PAGE_READONLY.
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
        let entry = self.modules.find_by_handle(handle)?;
        Some(&entry.full_path_utf16)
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

    /// module_info_for_handle - Mengembalikan `(lpBaseOfDll, SizeOfImage, EntryPoint)` untuk `K32GetModuleInformation`.
    ///
    /// # Parameters
    /// - `handle`: Handle modul terpetakan (`HMODULE`).
    ///
    /// # Returns
    /// `Some((base, size_of_image, entry_point))` bila ditemukan, atau `None` jika bukan image PE.
    pub fn module_info_for_handle(&self, handle: ModuleHandle) -> Option<(u64, u32, u64)> {
        let img = self.images.iter().find(|item| item.handle == handle)?;
        let base = u64::try_from(img.base.as_ptr().addr()).ok()?;
        let size = u32::try_from(img.image_size).ok()?;
        let entry = base.checked_add(u64::from(img.entry_point_rva.as_u32()))?;
        Some((base, size, entry))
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

    fn resolve_dll_path_with_fallbacks(&self, name: &str, basename: &str) -> Result<SmallVec<[u8; 256]>, HostError> {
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

    fn load_library_inner(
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
        if let Some((handle, windows_runtime::core::module_table::BuiltinPriority::OverrideDisk)) =
            matched_builtin
        {
            return Ok(handle);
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

    fn rollback_failed_module(&mut self, handle: ModuleHandle) {
        crate::platform::crash_handler::remove_module_snapshot(handle.0);
        self.module_section_prots.retain(|(h, _, _, _)| *h != handle);
        self.module_page_prots.retain(|(h, _, _)| *h != handle);
        let _ = self.modules.remove_by_handle(handle);
        if let Some(pos) = self.images.iter().position(|img| img.handle == handle) {
            let _ = self.images.remove(pos);
        }
    }

    fn map_and_init_pe(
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
        let base = sys_mmap(
            Some(executable.image_base()),
            mapped_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        )
        .map_err(HostError::SyscallFailed)?;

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
        self.modules.insert(ModuleEntry {
            handle,
            canonical_name: normalize_ascii_lower(canonical_key),
            full_path_utf16: utf8_to_utf16le(win_path_str),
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
            if let Some(builtin) = self.builtins.find(canonical_dll)
                && builtin.priority == windows_runtime::core::module_table::BuiltinPriority::OverrideDisk
            {
                resolved_libs.push(Some(builtin.handle));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn probe_resolver(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
        match lookup {
            SymbolLookup::Name("ProbePing") => Some(VirtualAddress::new(0x0000_7777_0000_0042)),
            _ => None,
        }
    }

    #[test]
    fn module_loader_resolves_builtin_virtual_module_without_disk_file() {
        let fs = HostFilesystem::new(b"/tmp");
        let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
        let handle = ModuleHandle(0xFFFF_0000_0000_00AA);
        loader
            .builtins_mut()
            .register("host_virtual_probe.dll", handle, probe_resolver);

        let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
            Ok(c) => c,
            Err(err) => panic!("expected ThreadContext: {err:?}"),
        };
        let loaded = loader.load_library("HOST_VIRTUAL_PROBE.DLL", &mut ctx);
        assert_eq!(loaded, Ok(handle));
        assert_eq!(
            loader.get_proc_address(handle, SymbolLookup::Name("ProbePing")),
            Some(VirtualAddress::new(0x0000_7777_0000_0042))
        );
        assert_eq!(
            loader.get_proc_address(handle, SymbolLookup::Name("MissingFn")),
            None
        );
    }

    #[test]
    fn module_loader_rejects_forwarder_cycle_without_infinite_recursion() {
        let fs = HostFilesystem::new(b"/tmp");
        let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
        let page_len = match NonZeroUsize::new(4096) {
            Some(len) => len,
            None => panic!("constant page size"),
        };
        let dummy_base = match sys_mmap(
            None,
            page_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) {
            Ok(ptr) => ptr,
            Err(err) => panic!("expected mmap: {err:?}"),
        };
        let handle = ModuleHandle(u64::try_from(dummy_base.as_ptr().addr()).unwrap_or(0));
        let mut sym_name = SmallVec::<[u8; 64]>::new();
        sym_name.extend_from_slice(b"Loop");
        let mut fwd = SmallVec::<[u8; 96]>::new();
        fwd.extend_from_slice(b"cycle.Loop");
        let mut exports = SmallVec::new();
        exports.push(CachedExport {
            ordinal: 1,
            name: Some(sym_name),
            rva: None,
            forwarder: Some(fwd),
        });
        loader.images.push(LoadedImageData {
            handle,
            base: dummy_base,
            mapped_len: page_len,
            image_size: 4096,
            entry_point_rva: RelativeVirtualAddress::new(0),
            is_dll: true,
            exports,
            tls_callbacks: SmallVec::new(),
            tls_slot: None,
            tls_template: Vec::new(),
            tls_zero_fill: 0,
            pdata_dir: None,
            readable_spans: SmallVec::new(),
        });
        loader.modules.insert(ModuleEntry {
            handle,
            canonical_name: normalize_ascii_lower("cycle.dll"),
            full_path_utf16: SmallVec::new(),
            image_size: 4096,
            ref_count: 1,
            tls_slot_index: None,
            origin: ModuleOrigin::MappedImage,
            state: ModuleInitState::Attached,
        });

        assert_eq!(
            loader.get_proc_address(handle, SymbolLookup::Name("Loop")),
            None
        );
    }

    #[test]
    fn module_loader_lookup_runtime_function_rejects_non_readable_pdata() {
        let fs = HostFilesystem::new(b"/tmp");
        let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
        let page_len = match NonZeroUsize::new(4096) {
            Some(len) => len,
            None => panic!("constant page size"),
        };
        let dummy_base = match sys_mmap(
            None,
            page_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) {
            Ok(ptr) => ptr,
            Err(err) => panic!("expected mmap: {err:?}"),
        };
        let handle = ModuleHandle(u64::try_from(dummy_base.as_ptr().addr()).unwrap_or(0));
        // Tulis satu entri RuntimeFunction di offset 0x400, tetapi readable_spans kosong!
        // SAFETY: `dummy_base` berukuran 4096 byte writable.
        unsafe {
            let p = dummy_base.byte_add(0x400).as_ptr();
            core::ptr::copy_nonoverlapping(0x100u32.to_le_bytes().as_ptr(), p, 4);
            core::ptr::copy_nonoverlapping(0x180u32.to_le_bytes().as_ptr(), p.add(4), 4);
            core::ptr::copy_nonoverlapping(0x200u32.to_le_bytes().as_ptr(), p.add(8), 4);
        }
        loader.images.push(LoadedImageData {
            handle,
            base: dummy_base,
            mapped_len: page_len,
            image_size: 4096,
            entry_point_rva: RelativeVirtualAddress::new(0),
            is_dll: false,
            exports: SmallVec::new(),
            tls_callbacks: SmallVec::new(),
            tls_slot: None,
            tls_template: Vec::new(),
            tls_zero_fill: 0,
            pdata_dir: Some((RelativeVirtualAddress::new(0x400), 1)),
            readable_spans: SmallVec::new(),
        });
        assert_eq!(
            loader.lookup_runtime_function_ptr(VirtualAddress::new(handle.0 + 0x110)),
            None
        );
    }

    fn probe_ordinal_builtin_resolver(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
        match lookup {
            SymbolLookup::Ordinal(42) => Some(VirtualAddress::new(0x0000_7FFF_0000_0042)),
            _ => None,
        }
    }

    #[test]
    fn module_loader_builtin_overrides_disk_dll_even_with_full_path_and_resolves_ordinal() {
        let pid = crate::platform::syscall::sys_getpid();
        let mut game_dir = SmallVec::<[u8; 96]>::new();
        game_dir.extend_from_slice(b"/tmp/win64_override_");
        let mut num_buf = [0u8; 16];
        let mut n = pid;
        let mut digits = 0usize;
        while n > 0 {
            num_buf[digits] = b'0' + u8::try_from(n % 10).unwrap_or(0);
            n /= 10;
            digits += 1;
        }
        for i in (0..digits).rev() {
            game_dir.push(num_buf[i]);
        }
        let mut dir_nul = game_dir.clone();
        dir_nul.push(0);
        let _ = crate::platform::syscall::sys_mkdirat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            &dir_nul,
            0o755,
        );
        let mut decoy_nul = game_dir.clone();
        decoy_nul.extend_from_slice(b"/probe_override.dll\0");
        if let Ok(fd) = sys_openat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            &decoy_nul,
            O_CLOEXEC | crate::platform::syscall::O_WRONLY | crate::platform::syscall::O_CREAT | crate::platform::syscall::O_TRUNC,
            0o644,
        ) {
            let _ = crate::platform::syscall::sys_write(fd, b"NOT_A_VALID_PE_DECOY");
            let _ = sys_close(fd);
        }

        let mut map = windows_runtime::core::path::DriveMap::flat_legacy(&game_dir);
        let Ok(drive_d) = windows_runtime::core::path::DriveLetter::new(b'D') else {
            panic!("expected drive D");
        };
        let _ = map.add_drive(drive_d, &game_dir);
        let fs = HostFilesystem::new_with_drives(
            map,
            windows_runtime::core::compat_config::PrefixMode::FlatLegacy,
        );
        let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x0000_7000_0000_0000));
        let builtin_handle = ModuleHandle(0xFFFF_0000_0000_00FE);
        loader.builtins_mut().register(
            "probe_override.dll",
            builtin_handle,
            probe_ordinal_builtin_resolver,
        );

        let mut thread_ctx = match ThreadContext::allocate(1, 0x7FFF_0000, 0x7FFE_0000) {
            Ok(ctx) => ctx,
            Err(err) => panic!("expected thread ctx: {err:?}"),
        };
        let loaded = loader.load_library(r"D:\probe_override.dll", &mut thread_ctx);
        assert_eq!(loaded, Ok(builtin_handle));
        assert_eq!(
            loader.get_proc_address(builtin_handle, SymbolLookup::Ordinal(42)),
            Some(VirtualAddress::new(0x0000_7FFF_0000_0042))
        );
    }

    #[test]
    fn module_loader_searches_exe_directory_for_sibling_dll() {
        let mut pfx_dir = SmallVec::<[u8; 256]>::new();
        pfx_dir.extend_from_slice(b"/tmp/win64_exe_dir_pfx_");
        let mut pid = crate::platform::syscall::sys_getpid();
        let mut digits = [0u8; 16];
        let mut dlen = 0usize;
        if pid == 0 {
            digits[0] = b'0';
            dlen = 1;
        } else {
            while pid > 0 && dlen < digits.len() {
                digits[dlen] = b'0' + u8::try_from(pid % 10).unwrap_or(0);
                pid /= 10;
                dlen += 1;
            }
        }
        for i in (0..dlen).rev() {
            pfx_dir.push(digits[i]);
        }
        let mut game_dir = SmallVec::<[u8; 256]>::new();
        game_dir.extend_from_slice(b"/tmp/win64_exe_dir_game_");
        for i in (0..dlen).rev() {
            game_dir.push(digits[i]);
        }
        let mut pfx_nul = pfx_dir.clone();
        pfx_nul.push(0);
        let mut game_nul = game_dir.clone();
        game_nul.push(0);
        let _ = crate::platform::syscall::sys_mkdirat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            &pfx_nul,
            0o755,
        );
        let _ = crate::platform::syscall::sys_mkdirat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            &game_nul,
            0o755,
        );
        let mut dll_nul = game_dir.clone();
        dll_nul.extend_from_slice(b"/sibling_probe.dll\0");
        if let Ok(fd) = sys_openat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            &dll_nul,
            O_CLOEXEC | crate::platform::syscall::O_WRONLY | crate::platform::syscall::O_CREAT | crate::platform::syscall::O_TRUNC,
            0o644,
        ) {
            let _ = crate::platform::syscall::sys_write(fd, b"DUMMY");
            let _ = sys_close(fd);
        }

        let mut map = windows_runtime::core::path::DriveMap::thin_prefix(&pfx_dir);
        let _ = map.add_drive(windows_runtime::core::path::DriveLetter::D, &game_dir);
        let fs = HostFilesystem::new_with_drives(
            map,
            windows_runtime::core::compat_config::PrefixMode::ThinPrefix,
        );
        let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x0000_7000_0000_0000));
        loader.set_exe_directory(Some(r"D:\"));
        let found = loader.resolve_dll_path_with_fallbacks("sibling_probe.dll", "sibling_probe.dll");
        assert!(found.is_ok(), "expected sibling_probe.dll found in D:\\");
    }

    #[test]
    fn module_loader_forwards_kernelbase_and_api_set_to_canonical_builtins() {
        let fs = HostFilesystem::new(b"/tmp");
        let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
        let k32 = ModuleHandle(0xFFFF_0000_0000_0001);
        let adv = ModuleHandle(0xFFFF_0000_0000_0003);
        let u32_h = ModuleHandle(0xFFFF_0000_0000_0006);
        loader
            .builtins_mut()
            .register("kernel32.dll", k32, probe_ordinal_builtin_resolver);
        loader
            .builtins_mut()
            .register("advapi32.dll", adv, probe_ordinal_builtin_resolver);
        loader
            .builtins_mut()
            .register("user32.dll", u32_h, probe_ordinal_builtin_resolver);

        let mut ctx = match ThreadContext::allocate(2, 0x7FFF_0000, 0x7FFE_0000) {
            Ok(c) => c,
            Err(err) => panic!("thread ctx failed: {err:?}"),
        };
        assert_eq!(loader.load_library("kernelbase.dll", &mut ctx), Ok(k32));
        assert_eq!(
            loader.load_library("api-ms-win-core-fibers-l1-1-1.dll", &mut ctx),
            Ok(k32)
        );
        assert_eq!(
            loader.load_library("api-ms-win-security-base-l1-1-0.dll", &mut ctx),
            Ok(adv)
        );
        assert_eq!(
            loader.load_library("ext-ms-win-ntuser-dialogbox-l1-1-0.dll", &mut ctx),
            Ok(u32_h)
        );
        assert_eq!(loader.get_module_handle_by_name("kernelbase.dll"), Some(k32));
        assert_eq!(
            loader.get_module_handle_by_name("ext-ms-win-ntuser-dialogbox-l1-1-0.dll"),
            Some(u32_h)
        );
        assert_eq!(loader.module_name_for_handle(k32), Some("kernel32.dll"));
    }

    #[test]
    fn module_loader_lookup_runtime_function_uses_mapped_pdata_without_heap_copy() {
        let fs = HostFilesystem::new(b"/tmp");
        let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
        let page_len = match NonZeroUsize::new(4096) {
            Some(len) => len,
            None => panic!("constant page size"),
        };
        let dummy_base = match sys_mmap(
            None,
            page_len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            None,
            0,
        ) {
            Ok(ptr) => ptr,
            Err(err) => panic!("expected mmap: {err:?}"),
        };
        let handle = ModuleHandle(u64::try_from(dummy_base.as_ptr().addr()).unwrap_or(0));
        // Tulis dua entri RuntimeFunction langsung di memori terpetakan pada offset 0x400.
        // SAFETY: `dummy_base` berukuran 4096 byte writable.
        unsafe {
            let p = dummy_base.byte_add(0x400).as_ptr();
            core::ptr::copy_nonoverlapping(0x100u32.to_le_bytes().as_ptr(), p, 4);
            core::ptr::copy_nonoverlapping(0x140u32.to_le_bytes().as_ptr(), p.add(4), 4);
            core::ptr::copy_nonoverlapping(0x200u32.to_le_bytes().as_ptr(), p.add(8), 4);
            core::ptr::copy_nonoverlapping(0x180u32.to_le_bytes().as_ptr(), p.add(12), 4);
            core::ptr::copy_nonoverlapping(0x1C0u32.to_le_bytes().as_ptr(), p.add(16), 4);
            core::ptr::copy_nonoverlapping(0x240u32.to_le_bytes().as_ptr(), p.add(20), 4);
        }
        let mut readable_spans = SmallVec::new();
        readable_spans.push((0x400u32, 0x800u32));
        loader.images.push(LoadedImageData {
            handle,
            base: dummy_base,
            mapped_len: page_len,
            image_size: 4096,
            entry_point_rva: RelativeVirtualAddress::new(0),
            is_dll: false,
            exports: SmallVec::new(),
            tls_callbacks: SmallVec::new(),
            tls_slot: None,
            tls_template: Vec::new(),
            tls_zero_fill: 0,
            pdata_dir: Some((RelativeVirtualAddress::new(0x400), 2)),
            readable_spans,
        });
        let found = loader.lookup_runtime_function_ptr(VirtualAddress::new(handle.0 + 0x190));
        let Some((rf_ptr, found_h)) = found else {
            panic!("expected RuntimeFunction in mapped .pdata");
        };
        assert_eq!(found_h, handle);
        // SAFETY: `rf_ptr` menunjuk entri kedua di `dummy_base + 0x400 + 12`.
        let rf = unsafe { rf_ptr.read_unaligned() };
        assert_eq!(rf.begin_address.as_u32(), 0x180);
        assert_eq!(rf.end_address.as_u32(), 0x1C0);
        assert_eq!(
            loader.lookup_runtime_function_ptr(VirtualAddress::new(handle.0 + 0x150)),
            None
        );
    }

    fn build_minimal_pe64_dll_bytes() -> SmallVec<[u8; 1024]> {
        let mut img = SmallVec::<[u8; 1024]>::new();
        img.resize(1024, 0);
        // DOS header: MZ + e_lfanew = 0x80
        img[0] = b'M';
        img[1] = b'Z';
        img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        // PE signature
        img[0x80..0x84].copy_from_slice(b"PE\0\0");
        // COFF FileHeader (20 bytes @ 0x84)
        img[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine = AMD64
        img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
        img[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader = 240
        img[0x96..0x98].copy_from_slice(&0x2022u16.to_le_bytes()); // EXECUTABLE | LARGE_ADDR | DLL
        // OptionalHeader PE32+ (240 bytes @ 0x98)
        let opt = 0x98;
        img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // Magic = PE32+
        img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        img[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_8000_0000u64.to_le_bytes()); // ImageBase
        img[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        img[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        img[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        img[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
        // Section header `.text` (40 bytes @ 0x188)
        let sec = 0x188;
        img[sec..sec + 5].copy_from_slice(b".text");
        img[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes()); // VirtualSize
        img[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
        img[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        img[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        img[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ
        // Entry point @ raw 0x200: `mov eax, 1; ret`
        img[0x200..0x206].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
        img
    }

    #[test]
    fn module_loader_fallback_after_disk_loads_disk_dll_when_present_and_builtin_when_absent() {
        let mut dir = SmallVec::<[u8; 256]>::new();
        dir.extend_from_slice(b"/tmp/win64_fb_disk_");
        let mut pid = crate::platform::syscall::sys_getpid();
        let mut digits = [0u8; 16];
        let mut dlen = 0usize;
        if pid == 0 {
            digits[0] = b'0';
            dlen = 1;
        } else {
            while pid > 0 && dlen < digits.len() {
                digits[dlen] = b'0' + u8::try_from(pid % 10).unwrap_or(0);
                pid /= 10;
                dlen += 1;
            }
        }
        for i in (0..dlen).rev() {
            dir.push(digits[i]);
        }
        let mut dir_nul = dir.clone();
        dir_nul.push(0);
        let _ = crate::platform::syscall::sys_mkdirat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            &dir_nul,
            0o755,
        );

        let pe_bytes = build_minimal_pe64_dll_bytes();
        let mut fb_dll_nul = dir.clone();
        fb_dll_nul.extend_from_slice(b"/vcruntime140.dll\0");
        let mut ov_dll_nul = dir.clone();
        ov_dll_nul.extend_from_slice(b"/dinput8.dll\0");
        for path in [&fb_dll_nul, &ov_dll_nul] {
            if let Ok(fd) = sys_openat(
                crate::platform::syscall::FileDescriptor::AT_FDCWD,
                path,
                O_CLOEXEC | crate::platform::syscall::O_WRONLY | crate::platform::syscall::O_CREAT | crate::platform::syscall::O_TRUNC,
                0o644,
            ) {
                let _ = crate::platform::syscall::sys_write(fd, &pe_bytes);
                let _ = sys_close(fd);
            }
        }

        let fb_builtin = ModuleHandle(0xFFFF_0000_0000_0027);
        let ov_builtin = ModuleHandle(0xFFFF_0000_0000_0023);
        let crt_builtin = ModuleHandle(0xFFFF_0000_0000_0002);

        // Kasus 1: File disk ada -> FallbackAfterDisk memuat PE disk, OverrideDisk tetap builtin.
        let fs_with = HostFilesystem::new(&dir);
        let mut loader_with = ModuleLoader::new(fs_with, VirtualAddress::new(0x1000));
        loader_with.set_exe_directory(Some(r"C:\"));
        loader_with.builtins_mut().register_with_priority(
            "vcruntime140.dll",
            fb_builtin,
            probe_ordinal_builtin_resolver,
            windows_runtime::core::module_table::BuiltinPriority::FallbackAfterDisk,
        );
        loader_with.builtins_mut().register_with_priority(
            "dinput8.dll",
            ov_builtin,
            probe_ordinal_builtin_resolver,
            windows_runtime::core::module_table::BuiltinPriority::OverrideDisk,
        );
        loader_with
            .builtins_mut()
            .register("msvcrt.dll", crt_builtin, probe_ordinal_builtin_resolver);
        let mut ctx = match ThreadContext::allocate(3, 0x7FFF_0000, 0x7FFE_0000) {
            Ok(c) => c,
            Err(err) => panic!("thread ctx failed: {err:?}"),
        };
        // Sebelum `LoadLibraryW`, `GetModuleHandleW` tidak boleh mengembalikan handle builtin
        // bila berkas disk untuk modul `FallbackAfterDisk` tersedia.
        assert_eq!(loader_with.get_module_handle_by_name("vcruntime140.dll"), None);
        assert_eq!(
            loader_with.get_module_handle_by_name("dinput8.dll"),
            Some(ov_builtin)
        );
        let loaded_fb = loader_with.load_library("vcruntime140.dll", &mut ctx);
        let Ok(disk_handle) = loaded_fb else {
            panic!("expected disk vcruntime140.dll loaded: {loaded_fb:?}");
        };
        assert_ne!(disk_handle, fb_builtin);
        assert_eq!(
            loader_with.get_module_handle_by_name("vcruntime140.dll"),
            Some(disk_handle)
        );
        assert_eq!(loader_with.load_library("dinput8.dll", &mut ctx), Ok(ov_builtin));
        assert_eq!(
            loader_with.load_library("api-ms-win-crt-runtime-l1-1-0.dll", &mut ctx),
            Ok(crt_builtin)
        );

        // Bersihkan file disk sementara.
        let _ = crate::platform::syscall::sys_unlinkat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            &fb_dll_nul,
            0,
        );
        let _ = crate::platform::syscall::sys_unlinkat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            &ov_dll_nul,
            0,
        );

        // Kasus 2: File disk tidak ada -> FallbackAfterDisk jatuh ke builtin.
        let fs_without = HostFilesystem::new(&dir);
        let mut loader_without = ModuleLoader::new(fs_without, VirtualAddress::new(0x1000));
        loader_without.set_exe_directory(Some(r"C:\"));
        loader_without.builtins_mut().register_with_priority(
            "vcruntime140.dll",
            fb_builtin,
            probe_ordinal_builtin_resolver,
            windows_runtime::core::module_table::BuiltinPriority::FallbackAfterDisk,
        );
        assert_eq!(
            loader_without.load_library("vcruntime140.dll", &mut ctx),
            Ok(fb_builtin)
        );
        let _ = crate::platform::syscall::sys_unlinkat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            &dir_nul,
            0x200, // AT_REMOVEDIR
        );
    }

    #[test]
    fn module_loader_preserves_drv_extension_for_winspool_builtin_and_ordinal_lookup() {
        let fs = HostFilesystem::new(b"/tmp");
        let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
        let spool_handle = ModuleHandle(0xFFFF_0000_0000_003D);
        loader.builtins_mut().register(
            "winspool.drv",
            spool_handle,
            crate::cef_thin_modules_wave5b::resolve_winspool_symbol,
        );
        assert_eq!(
            core::str::from_utf8(&ensure_dll_extension("WINSPOOL.DRV")).ok(),
            Some("winspool.drv")
        );
        assert_eq!(
            core::str::from_utf8(&ensure_dll_extension("driver.sys")).ok(),
            Some("driver.sys")
        );
        assert_eq!(
            core::str::from_utf8(&ensure_dll_extension("kernel32")).ok(),
            Some("kernel32.dll")
        );
        let mut ctx = match ThreadContext::allocate(4, 0x7FFF_0000, 0x7FFE_0000) {
            Ok(c) => c,
            Err(err) => panic!("thread ctx failed: {err:?}"),
        };
        assert_eq!(loader.load_library("WINSPOOL.DRV", &mut ctx), Ok(spool_handle));
        assert_eq!(
            loader.get_module_handle_by_name("winspool.drv"),
            Some(spool_handle)
        );
        assert!(
            loader
                .get_proc_address(spool_handle, SymbolLookup::Ordinal(203))
                .is_some()
        );
        assert!(
            loader
                .get_proc_address(spool_handle, SymbolLookup::Name("OpenPrinterW"))
                .is_some()
        );
    }

    #[test]
    fn module_loader_query_module_region_returns_mem_image_and_section_protect() {
        let fs = HostFilesystem::new(b"/tmp");
        let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
        let Some(len) = core::num::NonZeroUsize::new(0x3000) else {
            panic!("constant size");
        };
        let Ok(base_ptr) = crate::platform::syscall::sys_mmap(
            None,
            len,
            crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
            crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
            None,
            0,
        ) else {
            panic!("mmap failed");
        };
        let base_addr = u64::try_from(base_ptr.as_ptr().addr()).unwrap_or(0);
        let handle = ModuleHandle(base_addr);
        loader.register_test_module_range(handle, VirtualAddress::new(base_addr), 0x3000);
        loader.insert_mapped_image_for_test(
            handle,
            base_ptr,
            len,
            portable_executable::RelativeVirtualAddress::new(0x1000),
            None,
            SmallVec::new(),
        );
        loader.set_module_page_protect(handle, base_addr + 0x1000, base_addr + 0x2000, 0x20);
        loader.set_module_page_protect(handle, base_addr + 0x2000, base_addr + 0x3000, 0x04);

        let hdr = match loader.query_module_region(base_addr) {
            Some(mbi) => mbi,
            None => panic!("expected header MBI"),
        };
        assert_eq!(hdr.base_address, base_addr);
        assert_eq!(hdr.allocation_base, base_addr);
        assert_eq!(hdr.region_size, 0x1000);
        assert_eq!(hdr.state, 0x1000);
        assert_eq!(hdr.protect, 0x02);
        assert_eq!(hdr.memory_type, 0x0100_0000);

        let text = match loader.query_module_region(base_addr + 0x1000) {
            Some(mbi) => mbi,
            None => panic!("expected .text MBI"),
        };
        assert_eq!(text.protect, 0x20);
        assert_eq!(text.region_size, 0x1000);

        assert!(loader.query_module_region(base_addr + 0x3000).is_none());
    }
}
