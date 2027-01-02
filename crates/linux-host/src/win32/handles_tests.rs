// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `handles.rs`.

use super::*;

#[test]
fn builtin_handles_are_unique_contiguous_and_nonzero() {
    let count = ALL_BUILTIN_HANDLES.len();
    assert_eq!(count, 84);
    let mut seen = [0u64; 84];
    for (idx, &(name, handle)) in ALL_BUILTIN_HANDLES.iter().enumerate() {
        let raw = handle.0;
        assert!(
            (0xFFFF_0000_0000_0001..=0xFFFF_0000_0000_0059).contains(&raw),
            "out of range handle for {name}: {raw:#x}"
        );
        for prev in &seen[..idx] {
            assert_ne!(*prev, raw, "duplicate handle for {name}: {raw:#x}");
        }
        seen[idx] = raw;
    }
    assert_eq!(BUILTIN_DWRITE_HANDLE.0, 0xFFFF_0000_0000_0032);
    assert_eq!(BUILTIN_PDH_HANDLE.0, 0xFFFF_0000_0000_0040);
    assert_eq!(BUILTIN_KERNELBASE_HANDLE.0, 0xFFFF_0000_0000_0041);
    assert_eq!(BUILTIN_UCRTBASE_HANDLE.0, 0xFFFF_0000_0000_0042);
}

#[test]
fn all_builtin_module_handles_point_to_distinct_minimal_pe64_headers() {
    let mut seen = [0u64; 84];
    for (idx, &(name, slot)) in ALL_BUILTIN_HANDLES.iter().enumerate() {
        let mapped = pe64_module_handle_for(slot);
        assert_ne!(mapped.0, slot.0, "slot {name} must map to PE64 stub");
        for prev in &seen[..idx] {
            assert_ne!(*prev, mapped.0, "duplicate PE64 stub for {name}");
        }
        seen[idx] = mapped.0;
        let ptr = core::ptr::with_exposed_provenance::<u8>(
            usize::try_from(mapped.0).unwrap_or(0),
        );
        // SAFETY: `pe64_module_handle_for` mengarah ke halaman stub PE64 4 KiB statis.
        unsafe {
            assert_eq!(ptr.cast::<u16>().read_unaligned(), 0x5A4D);
            let e_lfanew = usize::try_from(ptr.add(0x3C).cast::<u32>().read_unaligned())
                .unwrap_or(0);
            assert_eq!(ptr.add(e_lfanew).cast::<u32>().read_unaligned(), 0x0000_4550);
            assert_eq!(
                ptr.add(e_lfanew + 0x18).cast::<u16>().read_unaligned(),
                0x020B
            );
            assert_eq!(
                ptr.add(0x78).cast::<u32>().read_unaligned(),
                0x1000,
                "SectionAlignment must be 0x1000"
            );
            assert_eq!(
                ptr.add(0x7C).cast::<u32>().read_unaligned(),
                0x0200,
                "FileAlignment must be 0x200"
            );
            assert_eq!(
                ptr.add(e_lfanew + 0x88).cast::<u32>().read_unaligned(),
                0
            );
        }
    }
    // Slot tinggi 0x57..=0x59 wajib tetap terpetakan meski 5 slot tengah dipangkas.
    for slot in [
        BUILTIN_D3DCOMPILER47_HANDLE,
        BUILTIN_MFREADWRITE_HANDLE,
        BUILTIN_TDH_HANDLE,
    ] {
        assert_ne!(pe64_module_handle_for(slot), slot);
    }
    // Slot terhapus (0x28 msvcp140.dll, 0x2F d3d9.dll) tidak lagi dipetakan.
    for removed in [
        ModuleHandle(0xFFFF_0000_0000_0028),
        ModuleHandle(0xFFFF_0000_0000_002F),
    ] {
        assert_eq!(pe64_module_handle_for(removed), removed);
    }
    // Handle di luar rentang slot (mis. `dwrite_module_handle()`) tidak diubah.
    let custom = ModuleHandle(0x1234_5000);
    assert_eq!(pe64_module_handle_for(custom), custom);
}
