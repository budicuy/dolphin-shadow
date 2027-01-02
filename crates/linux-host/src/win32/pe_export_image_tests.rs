// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `pe_export_image.rs`.

use super::*;
use crate::runtime::guest_va::GUEST_VA_MAX;
use portable_executable::PortableExecutable;

extern "win64" fn sample_alpha(x: u64) -> u64 {
    x.wrapping_add(11)
}

#[test]
fn pe_export_image_builds_valid_pe64_with_sorted_exports_and_working_thunks() {
    let alpha_va = VirtualAddress::new(u64::try_from((sample_alpha as *const ()).addr()).unwrap_or(0));
    let Some(handle) = build_pe64_export_image("sample.dll", &[("Zeta", alpha_va), ("Alpha", alpha_va)]) else {
        panic!("expected valid PE64 export image");
    };
    assert!(handle.0 < GUEST_VA_MAX);
    let base = core::ptr::with_exposed_provenance::<u8>(usize::try_from(handle.0).unwrap_or(0));
    // SAFETY: citra baru dipetakan selama proses test hidup.
    unsafe {
        assert_eq!(base.cast::<u16>().read_unaligned(), 0x5A4D);
        let e_lfanew = usize::try_from(base.add(0x3C).cast::<u32>().read_unaligned()).unwrap_or(0);
        assert_eq!(e_lfanew, 0x78);
        let size_of_image = usize::try_from(base.add(e_lfanew + 0x50).cast::<u32>().read_unaligned()).unwrap_or(0);
        let parsed = match PortableExecutable::parse(core::slice::from_raw_parts(base, size_of_image)) {
            Ok(p) => p,
            Err(err) => panic!("PE parse failed: {err:?}"),
        };
        let exports = match parsed.parse_exports() {
            Ok(e) => e,
            Err(err) => panic!("exports parse failed: {err:?}"),
        };
        assert_eq!(exports.symbols.len(), 2);
        let alpha_sym = match exports.symbols.iter().find(|s| s.name == Some("Alpha")) {
            Some(s) => s,
            None => panic!("missing Alpha export"),
        };
        let portable_executable::ExportTarget::Rva(rva) = alpha_sym.target else {
            panic!("expected RVA export");
        };
        let thunk_ptr = base.add(usize::try_from(rva.as_u32()).unwrap_or(0));
        let f: extern "win64" fn(u64) -> u64 = core::mem::transmute(thunk_ptr);
        assert_eq!(f(31), 42);
    }
}

#[test]
fn pe_export_image_get_proc_address_returns_in_image_text_va_matching_export_dir() {
    let Some((ntdll_h, ntdll_sz, _)) = cached_mapped_builtin_for(
        "ntdll.dll",
        crate::win32::ntdll::resolve_ntdll_symbol,
    ) else {
        panic!("expected mapped ntdll");
    };
    assert!(ntdll_h.0 < GUEST_VA_MAX);
    let addr = match resolve_in_image_export(
        ntdll_h,
        SymbolLookup::Name("NtQuerySystemInformation"),
    ) {
        Some(a) => a.as_u64(),
        None => panic!("expected NtQuerySystemInformation in-image VA"),
    };
    assert!(addr >= ntdll_h.0 && addr < ntdll_h.0 + u64::from(ntdll_sz));

    // Verify byte at in-image VA starts with Win10 syscall stub `mov r10, rcx; mov eax, 0x36`.
    let ptr = core::ptr::with_exposed_provenance::<u8>(usize::try_from(addr).unwrap_or(0));
    // SAFETY: `addr` berada di `.text` citra `ntdll.dll` yang dipetakan RX.
    let head = unsafe { core::slice::from_raw_parts(ptr, 8) };
    assert_eq!(head, &[0x4C, 0x8B, 0xD1, 0xB8, 0x36, 0x00, 0x00, 0x00]);

    // Verify exported RVA in PE header matches `addr - ntdll_h.0`.
    let base = core::ptr::with_exposed_provenance::<u8>(usize::try_from(ntdll_h.0).unwrap_or(0));
    // SAFETY: `ntdll_h` menunjuk citra PE64 valid sepanjang `ntdll_sz`.
    let parsed_rva = unsafe {
        let parsed = match PortableExecutable::parse(core::slice::from_raw_parts(
            base,
            usize::try_from(ntdll_sz).unwrap_or(0),
        )) {
            Ok(p) => p,
            Err(err) => panic!("ntdll parse failed: {err:?}"),
        };
        let exports = match parsed.parse_exports() {
            Ok(e) => e,
            Err(err) => panic!("ntdll exports parse failed: {err:?}"),
        };
        let sym = match exports.symbols.iter().find(|s| s.name == Some("NtQuerySystemInformation")) {
            Some(s) => s,
            None => panic!("missing export"),
        };
        match sym.target {
            portable_executable::ExportTarget::Rva(r) => r.as_u32(),
            _ => panic!("expected RVA"),
        }
    };
    assert_eq!(addr, ntdll_h.0 + u64::from(parsed_rva));
}
