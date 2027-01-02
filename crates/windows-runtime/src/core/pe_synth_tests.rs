// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `pe_synth.rs`.

use super::*;
use portable_executable::PortableExecutable;

#[test]
fn pe_synth_builds_valid_pe64_with_syscall_and_hdisp_stubs() {
    let specs = [
        PeExportSpec {
            name: "NtQuerySystemInformation",
            ordinal: None,
            stub_kind: PeStubKind::Win10Syscall { ssn: 0x36 },
        },
        PeExportSpec {
            name: "AlphaFunc",
            ordinal: Some(5),
            stub_kind: PeStubKind::IndirectHdisp,
        },
        PeExportSpec {
            name: "BetaFunc",
            ordinal: Some(10),
            stub_kind: PeStubKind::IndirectHdisp,
        },
    ];

    let std_pe = match synthesize_pe64_export_image(
        "ntdll.dll",
        0x1_8000_0000,
        &specs,
        PeSynthConfig {
            compat_builtin_dos_stub: false,
        },
    ) {
        Some(p) => p,
        None => panic!("expected synthesized PE64"),
    };

    let parsed = match PortableExecutable::parse(&std_pe.bytes) {
        Ok(p) => p,
        Err(err) => panic!("PE parse failed: {err:?}"),
    };
    assert_eq!(parsed.sections().len(), 3);
    let exports = match parsed.parse_exports() {
        Ok(e) => e,
        Err(err) => panic!("export parse failed: {err:?}"),
    };
    assert_eq!(exports.symbols.len(), 3);

    // Verify e_lfanew = 0x78 and NO Wine string when compat flag is false.
    let e_lfanew = u32::from_le_bytes([
        std_pe.bytes[0x3C],
        std_pe.bytes[0x3D],
        std_pe.bytes[0x3E],
        std_pe.bytes[0x3F],
    ]);
    assert_eq!(e_lfanew, 0x78);
    assert!(!std_pe.bytes[0x40..0x60].starts_with(b"Wine builtin DLL\0"));

    // Verify Win10 22H2 syscall stub bytes for SSN 0x36.
    let sc_off = usize::try_from(std_pe.entries[0].thunk_rva).unwrap_or(0);
    let expected_sc: [u8; 24] = [
        0x4C, 0x8B, 0xD1, 0xB8, 0x36, 0x00, 0x00, 0x00,
        0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01,
        0x75, 0x03, 0x0F, 0x05, 0xC3, 0xCD, 0x2E, 0xC3,
    ];
    assert_eq!(&std_pe.bytes[sc_off..sc_off + 24], &expected_sc);

    // Verify IndirectHdisp jump target points into `.hdisp[idx]` and `.hdisp` is zero on disk.
    let h_off = usize::try_from(std_pe.entries[1].thunk_rva).unwrap_or(0);
    assert_eq!(&std_pe.bytes[h_off..h_off + 2], &[0xFF, 0x25]);
    let disp = i32::from_le_bytes([
        std_pe.bytes[h_off + 2],
        std_pe.bytes[h_off + 3],
        std_pe.bytes[h_off + 4],
        std_pe.bytes[h_off + 5],
    ]);
    let target_rva = i64::from(std_pe.entries[1].thunk_rva) + 6 + i64::from(disp);
    assert_eq!(target_rva, i64::from(std_pe.hdisp_rva));
    let hdisp_file_off = usize::try_from(std_pe.hdisp_rva).unwrap_or(0);
    assert_eq!(&std_pe.bytes[hdisp_file_off..hdisp_file_off + 16], &[0u8; 16]);

    // Verify opt-in DOS stub experiment flag.
    let exp_pe = match synthesize_pe64_export_image(
        "ntdll.dll",
        0x1_8000_0000,
        &specs,
        PeSynthConfig {
            compat_builtin_dos_stub: true,
        },
    ) {
        Some(p) => p,
        None => panic!("expected synthesized experimental PE64"),
    };
    assert_eq!(&exp_pe.bytes[0x40..0x51], b"Wine builtin DLL\0");
}

#[test]
fn pe_synth_generates_valid_pe64_with_wine_dos_stub_0x78_and_sorted_exports() {
    let specs = [
        PeExportSpec {
            name: "ZwQuerySystemInformation",
            ordinal: None,
            stub_kind: PeStubKind::Win10Syscall { ssn: 0x36 },
        },
        PeExportSpec {
            name: "NtQuerySystemInformation",
            ordinal: None,
            stub_kind: PeStubKind::Win10Syscall { ssn: 0x36 },
        },
        PeExportSpec {
            name: "AlphaExport",
            ordinal: None,
            stub_kind: PeStubKind::IndirectHdisp,
        },
    ];

    let pe = match synthesize_pe64_export_image(
        "ntdll.dll",
        0x1_8000_0000,
        &specs,
        PeSynthConfig {
            compat_builtin_dos_stub: true,
        },
    ) {
        Some(img) => img,
        None => panic!("expected synthesized PE64 with Wine DOS stub"),
    };

    let e_lfanew = u32::from_le_bytes([
        pe.bytes[0x3C],
        pe.bytes[0x3D],
        pe.bytes[0x3E],
        pe.bytes[0x3F],
    ]);
    assert_eq!(e_lfanew, 0x78);
    assert_eq!(&pe.bytes[0x40..0x51], b"Wine builtin DLL\0");

    // Nt* and Zw* sharing the same SSN must alias the exact same thunk RVA.
    assert_eq!(pe.entries[0].thunk_rva, pe.entries[1].thunk_rva);

    // Verify 32-byte Wine syscall stub ends with call qword ptr [0x7ffe1000]; ret.
    let stub_off = usize::try_from(pe.entries[0].thunk_rva).unwrap_or(0);
    assert_eq!(
        &pe.bytes[stub_off + 24..stub_off + 32],
        &[0xFF, 0x14, 0x25, 0x00, 0x10, 0xFE, 0x7F, 0xC3]
    );

    // Verify raw NPT (AddressOfNames) entries are lexicographically sorted for PE binary search.
    let edata_rva = u32::from_le_bytes([
        pe.bytes[0x78 + 24 + 112],
        pe.bytes[0x78 + 24 + 113],
        pe.bytes[0x78 + 24 + 114],
        pe.bytes[0x78 + 24 + 115],
    ]) as usize;
    let num_names = u32::from_le_bytes([
        pe.bytes[edata_rva + 24],
        pe.bytes[edata_rva + 25],
        pe.bytes[edata_rva + 26],
        pe.bytes[edata_rva + 27],
    ]) as usize;
    let npt_rva = u32::from_le_bytes([
        pe.bytes[edata_rva + 32],
        pe.bytes[edata_rva + 33],
        pe.bytes[edata_rva + 34],
        pe.bytes[edata_rva + 35],
    ]) as usize;
    assert_eq!(num_names, 3);
    let mut npt_names: Vec<&str> = Vec::with_capacity(num_names);
    for i in 0..num_names {
        let name_rva = u32::from_le_bytes([
            pe.bytes[npt_rva + i * 4],
            pe.bytes[npt_rva + i * 4 + 1],
            pe.bytes[npt_rva + i * 4 + 2],
            pe.bytes[npt_rva + i * 4 + 3],
        ]) as usize;
        let end = pe.bytes[name_rva..]
            .iter()
            .position(|&b| b == 0)
            .map(|p| name_rva + p)
            .unwrap_or(name_rva);
        let s = core::str::from_utf8(&pe.bytes[name_rva..end]).unwrap_or("");
        npt_names.push(s);
    }
    assert_eq!(
        npt_names,
        vec![
            "AlphaExport",
            "NtQuerySystemInformation",
            "ZwQuerySystemInformation"
        ]
    );

    let parsed = match PortableExecutable::parse(&pe.bytes) {
        Ok(p) => p,
        Err(err) => panic!("PE parse failed: {err:?}"),
    };
    let exports = match parsed.parse_exports() {
        Ok(e) => e,
        Err(err) => panic!("export parse failed: {err:?}"),
    };
    assert_eq!(exports.symbols.len(), 3);
}
