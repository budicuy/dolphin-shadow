// Copyright (c) budicuy by dolphin developer 2026
//! Pembangun citra PE64 sintetis in-memory dengan `IMAGE_EXPORT_DIRECTORY` terurut dan trampoline x86-64.

extern crate alloc;

use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicU64, Ordering};

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::symbols::SymbolRegistry;

use crate::platform::syscall::{
    MAP_ANONYMOUS, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE, sys_mmap, sys_mprotect,
    sys_munmap,
};

const PAGE_SIZE: usize = 4096;
const HEADERS_SIZE: usize = 0x400;
const EXPORT_DIR_RVA: usize = 0x1000;
const EXPORT_DIR_SIZE: usize = 40;
const THUNK_SIZE: usize = 12;

fn align_up(value: usize, align: usize) -> Option<usize> {
    let rem = value % align;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(align - rem)
    }
}

fn write_u16(buf: &mut [u8], off: usize, val: u16) {
    if let Some(dst) = buf.get_mut(off..off + 2) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

fn write_u32(buf: &mut [u8], off: usize, val: u32) {
    if let Some(dst) = buf.get_mut(off..off + 4) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

fn write_u64(buf: &mut [u8], off: usize, val: u64) {
    if let Some(dst) = buf.get_mut(off..off + 8) {
        dst.copy_from_slice(&val.to_le_bytes());
    }
}

fn write_section_header(
    buf: &mut [u8],
    off: usize,
    name: &[u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    raw_size: u32,
    raw_ptr: u32,
    characteristics: u32,
) {
    if let Some(dst) = buf.get_mut(off..off + 8) {
        dst.copy_from_slice(name);
    }
    write_u32(buf, off + 8, virtual_size);
    write_u32(buf, off + 12, virtual_address);
    write_u32(buf, off + 16, raw_size);
    write_u32(buf, off + 20, raw_ptr);
    write_u32(buf, off + 36, characteristics);
}

/// build_pe64_export_image - Memetakan citra PE64 RX/RO valid lengkap dengan `IMAGE_EXPORT_DIRECTORY` terurut.
///
/// # Parameters
/// - `dll_name`: Nama berkas DLL ASCII (mis. `"kernel32.dll"`).
/// - `exports`: Daftar pasangan `(nama_ekspor, alamat_handler_win64)`.
///
/// # Returns
/// `Some(ModuleHandle)` menunjuk halaman DOS/PE image hasil `sys_mmap`, atau `None` bila kosong/gagal.
pub fn build_pe64_export_image(
    dll_name: &str,
    exports: &[(&str, VirtualAddress)],
) -> Option<ModuleHandle> {
    build_pe64_export_image_with_len(dll_name, exports).map(|(handle, _)| handle)
}

fn build_pe64_export_image_with_len(
    dll_name: &str,
    exports: &[(&str, VirtualAddress)],
) -> Option<(ModuleHandle, NonZeroUsize)> {
    if exports.is_empty() {
        return None;
    }
    let mut sorted: Vec<(&str, VirtualAddress)> = exports.to_vec();
    sorted.sort_unstable_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    sorted.dedup_by(|a, b| a.0 == b.0);
    let count = sorted.len();
    let count_u32 = u32::try_from(count).ok()?;

    let funcs_off = EXPORT_DIR_SIZE;
    let names_off = funcs_off.checked_add(count.checked_mul(4)?)?;
    let ords_off = names_off.checked_add(count.checked_mul(4)?)?;
    let strings_start = ords_off.checked_add(count.checked_mul(2)?)?;

    let mut string_cursor = strings_start;
    let dll_name_off = string_cursor;
    string_cursor = string_cursor.checked_add(dll_name.len().checked_add(1)?)?;
    let mut name_offsets: Vec<usize> = Vec::with_capacity(count);
    for &(name, _) in &sorted {
        name_offsets.push(string_cursor);
        string_cursor = string_cursor.checked_add(name.len().checked_add(1)?)?;
    }

    let edata_size = string_cursor;
    let edata_span = align_up(edata_size, PAGE_SIZE)?;
    let text_rva = EXPORT_DIR_RVA.checked_add(edata_span)?;
    let text_size = count.checked_mul(THUNK_SIZE)?;
    let text_span = align_up(text_size, PAGE_SIZE)?;
    let image_size = text_rva.checked_add(text_span)?;
    let image_len = NonZeroUsize::new(image_size)?;

    let mapping = sys_mmap(None, image_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, None, 0).ok()?;
    let base_u64 = match u64::try_from(mapping.as_ptr().addr()) {
        Ok(v) => v,
        Err(_) => {
            let _ = sys_munmap(mapping, image_len);
            return None;
        }
    };
    // SAFETY: `mapping` baru dialokasikan unik sepanjang `image_size` byte dengan akses `RW`.
    let img = unsafe { core::slice::from_raw_parts_mut(mapping.as_ptr(), image_size) };
    img.fill(0);

    // DOS header ("MZ", e_lfanew = 0x40) dan PE signature ("PE\0\0").
    img[0] = b'M';
    img[1] = b'Z';
    write_u32(img, 0x3C, 0x40);
    write_u32(img, 0x40, 0x0000_4550);

    // IMAGE_FILE_HEADER (AMD64, 2 section, OptionalHeader = 0xF0, DLL).
    write_u16(img, 0x44, 0x8664);
    write_u16(img, 0x46, 2);
    write_u16(img, 0x54, 0x00F0);
    write_u16(img, 0x56, 0x2022);

    // IMAGE_OPTIONAL_HEADER64 (mulai di `0x58`).
    write_u16(img, 0x58, 0x020B);
    write_u32(img, 0x6C, u32::try_from(text_rva).unwrap_or(0)); // BaseOfCode
    write_u64(img, 0x70, base_u64); // ImageBase
    write_u32(img, 0x78, u32::try_from(PAGE_SIZE).unwrap_or(0)); // SectionAlignment
    write_u32(img, 0x7C, u32::try_from(PAGE_SIZE).unwrap_or(0)); // FileAlignment
    write_u32(img, 0x90, u32::try_from(image_size).unwrap_or(0)); // SizeOfImage
    write_u32(img, 0x94, u32::try_from(HEADERS_SIZE).unwrap_or(0)); // SizeOfHeaders
    write_u32(img, 0xC4, 16); // NumberOfRvaAndSizes
    // DataDirectory[0] (Export Directory) berada di `e_lfanew + 0x88` = `0xC8`.
    write_u32(img, 0xC8, u32::try_from(EXPORT_DIR_RVA).unwrap_or(0));
    write_u32(img, 0xCC, u32::try_from(edata_size).unwrap_or(0));

    // Section headers mulai di `0x58 + 0xF0 = 0x148`.
    write_section_header(
        img,
        0x148,
        b".edata\0\0",
        u32::try_from(edata_size).ok()?,
        u32::try_from(EXPORT_DIR_RVA).ok()?,
        u32::try_from(edata_span).ok()?,
        u32::try_from(EXPORT_DIR_RVA).ok()?,
        0x4000_0040, // IMAGE_SCN_CNT_INITIALIZED_DATA | MEM_READ
    );
    write_section_header(
        img,
        0x148 + 40,
        b".text\0\0\0",
        u32::try_from(text_size).ok()?,
        u32::try_from(text_rva).ok()?,
        u32::try_from(text_span).ok()?,
        u32::try_from(text_rva).ok()?,
        0x6000_0020, // IMAGE_SCN_CNT_CODE | MEM_EXECUTE | MEM_READ
    );

    // IMAGE_EXPORT_DIRECTORY di `EXPORT_DIR_RVA`.
    let ed = EXPORT_DIR_RVA;
    write_u32(img, ed + 12, u32::try_from(EXPORT_DIR_RVA + dll_name_off).ok()?);
    write_u32(img, ed + 16, 1); // Base ordinal
    write_u32(img, ed + 20, count_u32);
    write_u32(img, ed + 24, count_u32);
    write_u32(img, ed + 28, u32::try_from(EXPORT_DIR_RVA + funcs_off).ok()?);
    write_u32(img, ed + 32, u32::try_from(EXPORT_DIR_RVA + names_off).ok()?);
    write_u32(img, ed + 36, u32::try_from(EXPORT_DIR_RVA + ords_off).ok()?);

    if let Some(dst) = img.get_mut(ed + dll_name_off..ed + dll_name_off + dll_name.len()) {
        dst.copy_from_slice(dll_name.as_bytes());
    }

    for (idx, &(name, target_va)) in sorted.iter().enumerate() {
        let thunk_rva = text_rva + idx * THUNK_SIZE;
        let name_rva = EXPORT_DIR_RVA + name_offsets[idx];
        write_u32(img, ed + funcs_off + idx * 4, u32::try_from(thunk_rva).ok()?);
        write_u32(img, ed + names_off + idx * 4, u32::try_from(name_rva).ok()?);
        write_u16(img, ed + ords_off + idx * 2, u16::try_from(idx).ok()?);

        let str_off = ed + name_offsets[idx];
        if let Some(dst) = img.get_mut(str_off..str_off + name.len()) {
            dst.copy_from_slice(name.as_bytes());
        }

        // Trampoline x86-64: `movabs rax, target; jmp rax` (mempertahankan semua register argumen Win64).
        let t = thunk_rva;
        img[t] = 0x48;
        img[t + 1] = 0xB8;
        write_u64(img, t + 2, target_va.as_u64());
        img[t + 10] = 0xFF;
        img[t + 11] = 0xE0;
    }

    // W^X: Header + `.edata` menjadi `PROT_READ`, `.text` menjadi `PROT_READ | PROT_EXEC`.
    let (Some(ro_len), Some(rx_len)) = (NonZeroUsize::new(text_rva), NonZeroUsize::new(text_span))
    else {
        let _ = sys_munmap(mapping, image_len);
        return None;
    };
    if sys_mprotect(mapping, ro_len, PROT_READ).is_err() {
        let _ = sys_munmap(mapping, image_len);
        return None;
    }
    // SAFETY: `mapping.add(text_rva)` berada di batas halaman dan masih di dalam `mapping`.
    let text_ptr = unsafe { core::ptr::NonNull::new_unchecked(mapping.as_ptr().add(text_rva)) };
    if sys_mprotect(text_ptr, rx_len, PROT_READ | PROT_EXEC).is_err() {
        let _ = sys_munmap(mapping, image_len);
        return None;
    }

    Some((ModuleHandle(base_u64), image_len))
}

/// build_builtin_export_handle - Membangun citra PE64 export dari katalog simbol dan resolver host.
pub fn build_builtin_export_handle(
    dll_name: &str,
    registry: &SymbolRegistry,
    resolver: fn(SymbolLookup<'_>) -> Option<VirtualAddress>,
) -> Option<ModuleHandle> {
    build_builtin_export_handle_with_len(dll_name, registry, resolver).map(|(h, _)| h)
}

fn build_builtin_export_handle_with_len(
    dll_name: &str,
    registry: &SymbolRegistry,
    resolver: fn(SymbolLookup<'_>) -> Option<VirtualAddress>,
) -> Option<(ModuleHandle, NonZeroUsize)> {
    let mut exports: Vec<(&str, VirtualAddress)> = Vec::new();
    for entry in registry.entries() {
        if entry.library.eq_ignore_ascii_case(dll_name)
            && let Some(va) = resolver(SymbolLookup::Name(entry.name))
        {
            exports.push((entry.name, va));
        }
    }
    if dll_name.eq_ignore_ascii_case("ntdll.dll") {
        for &zw_name in &crate::win32::ntdll::zw_stubs::ZW_EXPORT_NAMES {
            if let Some(va) = resolver(SymbolLookup::Name(zw_name)) {
                exports.push((zw_name, va));
            }
        }
    }
    build_pe64_export_image_with_len(dll_name, &exports)
}

static CACHED_K32_EXPORT_HANDLE: AtomicU64 = AtomicU64::new(0);
static CACHED_NTDLL_EXPORT_HANDLE: AtomicU64 = AtomicU64::new(0);
static CACHED_USER32_EXPORT_HANDLE: AtomicU64 = AtomicU64::new(0);

/// cached_export_handle_for - Mengembalikan (atau membangun sekali) citra PE64 ber-export untuk `kernel32`/`ntdll`/`user32`.
pub(crate) fn cached_export_handle_for(
    dll_name: &str,
    resolver: fn(SymbolLookup<'_>) -> Option<VirtualAddress>,
) -> Option<ModuleHandle> {
    let slot = if dll_name.eq_ignore_ascii_case("kernel32.dll") {
        &CACHED_K32_EXPORT_HANDLE
    } else if dll_name.eq_ignore_ascii_case("ntdll.dll") {
        &CACHED_NTDLL_EXPORT_HANDLE
    } else if dll_name.eq_ignore_ascii_case("user32.dll") {
        &CACHED_USER32_EXPORT_HANDLE
    } else {
        return None;
    };
    let existing = slot.load(Ordering::Acquire);
    if existing != 0 {
        return Some(ModuleHandle(existing));
    }
    let (built, built_len) =
        build_builtin_export_handle_with_len(dll_name, &SymbolRegistry::full(), resolver)?;
    match slot.compare_exchange(0, built.0, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Some(built),
        Err(winner) => {
            if let Ok(addr) = usize::try_from(built.0)
                && let Some(ptr) = core::ptr::NonNull::new(
                    core::ptr::with_exposed_provenance_mut::<u8>(addr),
                )
            {
                let _ = sys_munmap(ptr, built_len);
            }
            Some(ModuleHandle(winner))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use portable_executable::{SymbolLookup, VirtualAddress};
    use windows_runtime::symbols::SymbolRegistry;

    extern "win64" fn sample_alpha(x: u64) -> u64 {
        x.wrapping_add(11)
    }

    extern "win64" fn sample_middle(x: u64) -> u64 {
        x.wrapping_add(22)
    }

    extern "win64" fn sample_zeta(x: u64) -> u64 {
        x.wrapping_add(33)
    }

    #[test]
    fn pe_export_image_builds_valid_pe64_with_sorted_exports_and_working_thunks() {
        let exports: [(&str, VirtualAddress); 3] = [
            ("Zeta", VirtualAddress::new(u64::try_from((sample_zeta as *const ()).addr()).unwrap_or(0))),
            ("Alpha", VirtualAddress::new(u64::try_from((sample_alpha as *const ()).addr()).unwrap_or(0))),
            ("Middle", VirtualAddress::new(u64::try_from((sample_middle as *const ()).addr()).unwrap_or(0))),
        ];
        let Some(handle) = build_pe64_export_image("sample.dll", &exports) else {
            panic!("expected valid PE64 export image");
        };
        let base = core::ptr::with_exposed_provenance::<u8>(usize::try_from(handle.0).unwrap_or(0));
        // SAFETY: `build_pe64_export_image` memetakan citra PE64 RX lengkap selama proses berjalan.
        unsafe {
            assert_eq!(base.cast::<u16>().read_unaligned(), 0x5A4D);
            let e_lfanew = usize::try_from(base.add(0x3C).cast::<u32>().read_unaligned()).unwrap_or(0);
            assert_eq!(base.add(e_lfanew).cast::<u32>().read_unaligned(), 0x0000_4550);
            assert_eq!(base.add(e_lfanew + 0x18).cast::<u16>().read_unaligned(), 0x020B);
            let exp_rva = usize::try_from(base.add(e_lfanew + 0x88).cast::<u32>().read_unaligned()).unwrap_or(0);
            let exp_size = usize::try_from(base.add(e_lfanew + 0x8C).cast::<u32>().read_unaligned()).unwrap_or(0);
            assert!(exp_rva > 0 && exp_size >= 40);

            // Verify PE32+ IMAGE_OPTIONAL_HEADER64 offsets (not shifted +8 bytes).
            assert_eq!(base.add(0x6C).cast::<u32>().read_unaligned(), 0x2000); // BaseOfCode
            assert_eq!(base.add(0x70).cast::<u64>().read_unaligned(), handle.0); // ImageBase
            assert_eq!(base.add(0x78).cast::<u32>().read_unaligned(), 0x1000); // SectionAlignment
            assert_eq!(base.add(0x7C).cast::<u32>().read_unaligned(), 0x1000); // FileAlignment
            assert_eq!(base.add(0x80).cast::<u32>().read_unaligned(), 0); // OS version not overwritten
            let size_of_image = usize::try_from(base.add(0x90).cast::<u32>().read_unaligned()).unwrap_or(0);
            let full_bytes = core::slice::from_raw_parts(base, size_of_image);
            assert!(
                portable_executable::PortableExecutable::parse(full_bytes).is_ok(),
                "synthetic PE64 export image must pass PortableExecutable::parse"
            );

            let dir = base.add(exp_rva);
            let num_funcs = usize::try_from(dir.add(20).cast::<u32>().read_unaligned()).unwrap_or(0);
            let num_names = usize::try_from(dir.add(24).cast::<u32>().read_unaligned()).unwrap_or(0);
            assert_eq!(num_funcs, 3);
            assert_eq!(num_names, 3);

            let addr_funcs = usize::try_from(dir.add(28).cast::<u32>().read_unaligned()).unwrap_or(0);
            let addr_names = usize::try_from(dir.add(32).cast::<u32>().read_unaligned()).unwrap_or(0);
            let addr_ords = usize::try_from(dir.add(36).cast::<u32>().read_unaligned()).unwrap_or(0);

            let read_cstr = |rva: usize| -> alloc::string::String {
                let mut s = alloc::string::String::new();
                let mut i = 0usize;
                loop {
                    let b = base.add(rva + i).read();
                    if b == 0 {
                        break;
                    }
                    s.push(char::from(b));
                    i += 1;
                }
                s
            };
            let name_rvas = [
                usize::try_from(base.add(addr_names).cast::<u32>().read_unaligned()).unwrap_or(0),
                usize::try_from(base.add(addr_names + 4).cast::<u32>().read_unaligned()).unwrap_or(0),
                usize::try_from(base.add(addr_names + 8).cast::<u32>().read_unaligned()).unwrap_or(0),
            ];
            let names = [
                read_cstr(name_rvas[0]),
                read_cstr(name_rvas[1]),
                read_cstr(name_rvas[2]),
            ];
            assert_eq!(names, ["Alpha", "Middle", "Zeta"]);

            // Panggil trampoline Alpha (index 0)
            let ord0 = usize::from(base.add(addr_ords).cast::<u16>().read_unaligned());
            let thunk_rva = usize::try_from(base.add(addr_funcs + ord0 * 4).cast::<u32>().read_unaligned()).unwrap_or(0);
            let thunk_ptr = base.add(thunk_rva);
            let alpha_fn: extern "win64" fn(u64) -> u64 = core::mem::transmute(thunk_ptr);
            assert_eq!(alpha_fn(31), 42);
        }
    }

    #[test]
    fn pe_export_image_handles_empty_symbol_list_and_skips_missing_resolvers() {
        assert!(build_pe64_export_image("empty.dll", &[]).is_none());
        let reg = SymbolRegistry::full();
        let k32 = build_builtin_export_handle(
            "kernel32.dll",
            &reg,
            crate::win32::kernel32::resolve_kernel32_symbol,
        );
        let ntdll = build_builtin_export_handle(
            "ntdll.dll",
            &reg,
            crate::win32::ntdll::resolve_ntdll_symbol,
        );
        assert!(k32.is_some());
        assert!(ntdll.is_some());
        assert_ne!(k32, ntdll);
        let _ = crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name("GetProcAddress"));
    }
}
