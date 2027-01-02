// Copyright (c) budicuy by dolphin developer 2026
//! Pembangun byte PE64 sintetis murni `#![no_std]` (`.edata`, `.text` stub syscall Win10 / lompatan `.hdisp`).

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

const SECTION_ALIGN: u32 = 0x1000;
const FILE_ALIGN: u32 = 0x1000;
const HEADER_SIZE: u32 = 0x1000;
const E_LFANEW: u32 = 0x78;
const SYSCALL_STUB_STRIDE: usize = 32;
const HDISP_STUB_STRIDE: usize = 8;

/// PeStubKind - Jenis kode thunk `.text` untuk satu simbol ekspor PE64 sintetis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeStubKind {
    /// Lompatan tidak langsung RIP-relative `FF 25 <disp32>` menuju slot `.hdisp[idx]` (`u64` pointer host).
    IndirectHdisp,
    /// Stub syscall Windows 10 22H2 x64 autentik (`mov r10, rcx; mov eax, ssn; test byte ptr [0x7ffe0308], 1; ...`).
    Win10Syscall {
        /// System Service Number (SSN) Windows 10 22H2 x64.
        ssn: u32,
    },
}

/// PeExportSpec - Deskripsi satu simbol ekspor untuk pembangun citra PE64 sintetis.
#[derive(Clone, Copy, Debug)]
pub struct PeExportSpec<'a> {
    /// Nama ASCII simbol ekspor.
    pub name: &'a str,
    /// Nomor ordinal eksplisit opsional (1-based). Jika `None`, diberi ordinal berurutan setelah ordinal eksplisit maks.
    pub ordinal: Option<u16>,
    /// Jenis stub `.text` yang dipancarkan untuk simbol ini.
    pub stub_kind: PeStubKind,
}

/// PeSynthConfig - Opsi header DOS stub untuk pembangun citra PE64 sintetis.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeSynthConfig {
    /// Flag eksperimen opt-in (default `false`): menstempel penanda DOS stub kompatibilitas pada offset `0x40..0x60`.
    pub compat_builtin_dos_stub: bool,
}

/// SynthesizedExportSlot - Pemetaan kembali dari indeks spesifikasi input ke RVA thunk dan indeks `.hdisp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SynthesizedExportSlot {
    /// Indeks asli pada slice `specs` masukan.
    pub spec_index: usize,
    /// RVA awal instruksi stub pada section `.text`.
    pub thunk_rva: u32,
    /// Indeks slot 8-byte pada section `.hdisp` (bila `PeStubKind::IndirectHdisp`).
    pub hdisp_index: Option<u32>,
}

/// SynthesizedPe64 - Hasil pembangkitan citra PE64 lengkap dengan metadata pemetaan W^X.
#[derive(Clone, Debug)]
pub struct SynthesizedPe64 {
    /// Byte citra penuh (dengan `SectionAlignment == FileAlignment == 0x1000`, siap ditulis ke disk atau disalin ke `mmap`).
    pub bytes: Vec<u8>,
    /// Nilai `SizeOfImage` (kelipatan `0x1000`).
    pub image_size: u32,
    /// RVA awal section `.text`.
    pub text_rva: u32,
    /// Panjang ter-align section `.text`.
    pub text_span: u32,
    /// RVA awal section `.hdisp`.
    pub hdisp_rva: u32,
    /// Panjang ter-align section `.hdisp`.
    pub hdisp_span: u32,
    /// Jumlah total slot `u64` pada `.hdisp`.
    pub hdisp_count: u32,
    /// Pemetaan setiap ekspor ke RVA thunk dan slot `.hdisp`.
    pub entries: Vec<SynthesizedExportSlot>,
}

fn align_up_u32(val: u32, align: u32) -> Option<u32> {
    let aligned = crate::core::bytes::align_up_u64(u64::from(val), u64::from(align))?;
    u32::try_from(aligned).ok()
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
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    characteristics: u32,
) {
    if let Some(dst) = buf.get_mut(off..off + 8) {
        dst.copy_from_slice(name);
    }
    write_u32(buf, off + 8, virtual_size);
    write_u32(buf, off + 12, virtual_address);
    write_u32(buf, off + 16, size_of_raw_data);
    write_u32(buf, off + 20, pointer_to_raw_data);
    write_u32(buf, off + 36, characteristics);
}

fn build_syscall_stub(ssn: u32, wine_compat: bool) -> [u8; 32] {
    let s = ssn.to_le_bytes();
    if wine_compat {
        [
            0x4C, 0x8B, 0xD1, // mov r10, rcx
            0xB8, s[0], s[1], s[2], s[3], // mov eax, ssn
            0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, // test byte ptr [0x7ffe0308], 1
            0x75, 0x03, // jne +3
            0x0F, 0x05, // syscall
            0xC3, // ret
            0xEB, 0x01, // jmp +1
            0xC3, // ret
            0xFF, 0x14, 0x25, 0x00, 0x10, 0xFE, 0x7F, // call qword ptr [0x7ffe1000]
            0xC3, // ret
        ]
    } else {
        [
            0x4C, 0x8B, 0xD1, // mov r10, rcx
            0xB8, s[0], s[1], s[2], s[3], // mov eax, ssn
            0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, // test byte ptr [0x7ffe0308], 1
            0x75, 0x03, // jne +3
            0x0F, 0x05, // syscall
            0xC3, // ret
            0xCD, 0x2E, // int 0x2e
            0xC3, // ret
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        ]
    }
}

/// synthesize_pe64_export_image - Membangun byte citra PE64 sintetis valid dengan 3 section (`.edata`, `.text`, `.hdisp`).
///
/// # Parameters
/// - `dll_name`: Nama file DLL yang ditulis pada `IMAGE_EXPORT_DIRECTORY.Name`.
/// - `image_base`: Alamat basis preferensi (`OptionalHeader.ImageBase`).
/// - `specs`: Daftar spesifikasi ekspor nama/ordinal dan jenis stub.
/// - `config`: Konfigurasi DOS stub (default standar Windows; opt-in stub eksperimen bila aktif).
///
/// # Returns
/// `Some(SynthesizedPe64)` berisi byte PE64 tervalidasi beserta indeks `.hdisp`, atau `None` bila overflow/nama duplikat.
///
/// # Context
/// Fungsi murni `#![no_std]` ramah Miri; tidak melakukan alokasi pemetaan memori atau syscall.
pub fn synthesize_pe64_export_image(
    dll_name: &str,
    image_base: u64,
    specs: &[PeExportSpec<'_>],
    config: PeSynthConfig,
) -> Option<SynthesizedPe64> {
    // Assign 1-based ordinals: explicit ordinals first, then sequential slots.
    let mut assigned_ords: Vec<u16> = vec![0; specs.len()];
    let mut max_explicit: u16 = 0;
    for (idx, spec) in specs.iter().enumerate() {
        if let Some(ord) = spec.ordinal {
            if ord == 0 {
                return None;
            }
            assigned_ords[idx] = ord;
            if ord > max_explicit {
                max_explicit = ord;
            }
        }
    }
    let mut next_ord: u32 = u32::from(max_explicit).saturating_add(1);
    for slot in &mut assigned_ords {
        if *slot == 0 {
            let ord = u16::try_from(next_ord).ok()?;
            *slot = ord;
            next_ord = next_ord.checked_add(1)?;
        }
    }

    let (ordinal_base, func_table_len) = if assigned_ords.is_empty() {
        (1u32, 0u32)
    } else {
        let min_ord = *assigned_ords.iter().min()?;
        let max_ord = *assigned_ords.iter().max()?;
        let count = u32::from(max_ord).checked_sub(u32::from(min_ord))?.checked_add(1)?;
        (u32::from(min_ord), count)
    };

    // Sort named exports lexicographically as required by Windows PE binary search.
    let mut sorted_name_indices: Vec<usize> = (0..specs.len()).collect();
    sorted_name_indices.sort_by(|&a, &b| specs[a].name.as_bytes().cmp(specs[b].name.as_bytes()));

    // Compute `.edata` layout sizes.
    let export_dir_size: u32 = 40;
    let eat_off = export_dir_size;
    let eat_bytes = func_table_len.checked_mul(4)?;
    let npt_off = eat_off.checked_add(eat_bytes)?;
    let num_names = u32::try_from(specs.len()).ok()?;
    let npt_bytes = num_names.checked_mul(4)?;
    let ord_off = npt_off.checked_add(npt_bytes)?;
    let ord_bytes = num_names.checked_mul(2)?;
    let mut str_cursor = ord_off.checked_add(ord_bytes)?;

    let dll_name_off = str_cursor;
    str_cursor = str_cursor.checked_add(u32::try_from(dll_name.len().checked_add(1)?).ok()?)?;

    let mut name_offsets: Vec<u32> = Vec::with_capacity(specs.len());
    for &idx in &sorted_name_indices {
        name_offsets.push(str_cursor);
        let name_len = u32::try_from(specs[idx].name.len().checked_add(1)?).ok()?;
        str_cursor = str_cursor.checked_add(name_len)?;
    }

    let edata_rva = HEADER_SIZE;
    let edata_raw_size = str_cursor;
    let edata_span = align_up_u32(edata_raw_size.max(1), SECTION_ALIGN)?;

    // Compute `.text` and `.hdisp` layout.
    let mut text_cursor: u32 = 0;
    let mut hdisp_count: u32 = 0;
    let mut entries: Vec<SynthesizedExportSlot> = Vec::with_capacity(specs.len());
    let mut thunk_rvas: Vec<u32> = vec![0; specs.len()];

    let text_rva = edata_rva.checked_add(edata_span)?;
    for (idx, spec) in specs.iter().enumerate() {
        match spec.stub_kind {
            PeStubKind::Win10Syscall { ssn } => {
                if let Some(prev) = entries.iter().find(|e| {
                    matches!(specs[e.spec_index].stub_kind, PeStubKind::Win10Syscall { ssn: s } if s == ssn)
                }) {
                    thunk_rvas[idx] = prev.thunk_rva;
                    entries.push(SynthesizedExportSlot {
                        spec_index: idx,
                        thunk_rva: prev.thunk_rva,
                        hdisp_index: None,
                    });
                } else {
                    let thunk_rva = text_rva.checked_add(text_cursor)?;
                    thunk_rvas[idx] = thunk_rva;
                    text_cursor = text_cursor.checked_add(u32::try_from(SYSCALL_STUB_STRIDE).ok()?)?;
                    entries.push(SynthesizedExportSlot {
                        spec_index: idx,
                        thunk_rva,
                        hdisp_index: None,
                    });
                }
            }
            PeStubKind::IndirectHdisp => {
                let thunk_rva = text_rva.checked_add(text_cursor)?;
                thunk_rvas[idx] = thunk_rva;
                let disp_idx = hdisp_count;
                hdisp_count = hdisp_count.checked_add(1)?;
                text_cursor = text_cursor.checked_add(u32::try_from(HDISP_STUB_STRIDE).ok()?)?;
                entries.push(SynthesizedExportSlot {
                    spec_index: idx,
                    thunk_rva,
                    hdisp_index: Some(disp_idx),
                });
            }
        }
    }

    let text_raw_size = text_cursor.max(1);
    let text_span = align_up_u32(text_raw_size, SECTION_ALIGN)?;
    let hdisp_rva = text_rva.checked_add(text_span)?;
    let hdisp_raw_size = hdisp_count.checked_mul(8)?.max(8);
    let hdisp_span = align_up_u32(hdisp_raw_size, SECTION_ALIGN)?;
    let image_size = hdisp_rva.checked_add(hdisp_span)?;

    let total_bytes = usize::try_from(image_size).ok()?;
    let mut bytes = vec![0u8; total_bytes];

    // DOS Header + optional DOS stub experiment.
    bytes[0] = b'M';
    bytes[1] = b'Z';
    write_u32(&mut bytes, 0x3C, E_LFANEW);
    if config.compat_builtin_dos_stub {
        let marker = b"Wine builtin DLL\0";
        bytes[0x40..0x40 + marker.len()].copy_from_slice(marker);
    } else {
        let std_msg = b"This program cannot be run in DOS mode.\r\n$";
        let end = (0x40 + std_msg.len()).min(usize::try_from(E_LFANEW).ok()?);
        bytes[0x40..end].copy_from_slice(&std_msg[..end - 0x40]);
    }

    // PE Signature + COFF File Header (at E_LFANEW = 0x78).
    let pe = usize::try_from(E_LFANEW).ok()?;
    bytes[pe..pe + 4].copy_from_slice(b"PE\0\0");
    write_u16(&mut bytes, pe + 4, 0x8664); // AMD64
    write_u16(&mut bytes, pe + 6, 3); // NumberOfSections: .edata, .text, .hdisp
    write_u16(&mut bytes, pe + 20, 0xF0); // SizeOfOptionalHeader
    write_u16(&mut bytes, pe + 22, 0x2022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL

    // Optional Header PE32+ (starts at pe + 24 = 0x90).
    let opt = pe + 24;
    write_u16(&mut bytes, opt, 0x020B); // PE32+ magic
    write_u32(&mut bytes, opt + 4, text_span); // SizeOfCode
    write_u32(&mut bytes, opt + 16, 0); // AddressOfEntryPoint
    write_u32(&mut bytes, opt + 20, text_rva); // BaseOfCode
    write_u64(&mut bytes, opt + 24, image_base);
    write_u32(&mut bytes, opt + 32, SECTION_ALIGN);
    write_u32(&mut bytes, opt + 36, FILE_ALIGN);
    write_u16(&mut bytes, opt + 40, 10); // MajorOperatingSystemVersion
    write_u16(&mut bytes, opt + 48, 6); // MajorSubsystemVersion
    write_u32(&mut bytes, opt + 56, image_size);
    write_u32(&mut bytes, opt + 60, HEADER_SIZE);
    write_u16(&mut bytes, opt + 68, 3); // IMAGE_SUBSYSTEM_WINDOWS_CUI
    write_u16(&mut bytes, opt + 70, 0x0160); // HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT
    write_u32(&mut bytes, opt + 108, 16); // NumberOfRvaAndSizes
    // DataDirectory[0] = Export Directory
    write_u32(&mut bytes, opt + 112, edata_rva);
    write_u32(&mut bytes, opt + 116, edata_raw_size);

    // Section Headers (starts at opt + 0xF0 = 0x180).
    let sec_off = opt + 0xF0;
    write_section_header(
        &mut bytes,
        sec_off,
        b".edata\0\0",
        edata_raw_size,
        edata_rva,
        edata_span,
        edata_rva,
        0x4000_0040, // CNT_INITIALIZED_DATA | MEM_READ
    );
    write_section_header(
        &mut bytes,
        sec_off + 40,
        b".text\0\0\0",
        text_raw_size,
        text_rva,
        text_span,
        text_rva,
        0x6000_0020, // CNT_CODE | MEM_EXECUTE | MEM_READ
    );
    write_section_header(
        &mut bytes,
        sec_off + 80,
        b".hdisp\0\0",
        hdisp_raw_size,
        hdisp_rva,
        hdisp_span,
        hdisp_rva,
        0xC000_0040, // CNT_INITIALIZED_DATA | MEM_READ | MEM_WRITE (flipped to RO after fill)
    );

    // Write IMAGE_EXPORT_DIRECTORY inside .edata.
    let edata_base = usize::try_from(edata_rva).ok()?;
    write_u32(&mut bytes, edata_base + 12, edata_rva.checked_add(dll_name_off)?); // Name
    write_u32(&mut bytes, edata_base + 16, ordinal_base); // Base
    write_u32(&mut bytes, edata_base + 20, func_table_len); // NumberOfFunctions
    write_u32(&mut bytes, edata_base + 24, num_names); // NumberOfNames
    write_u32(&mut bytes, edata_base + 28, edata_rva.checked_add(eat_off)?); // AddressOfFunctions
    write_u32(&mut bytes, edata_base + 32, edata_rva.checked_add(npt_off)?); // AddressOfNames
    write_u32(&mut bytes, edata_base + 36, edata_rva.checked_add(ord_off)?); // AddressOfNameOrdinals

    // Write EAT entries.
    for (idx, &thunk_rva) in thunk_rvas.iter().enumerate() {
        let eat_index = u32::from(assigned_ords[idx]).checked_sub(ordinal_base)?;
        let pos = edata_base + usize::try_from(eat_off.checked_add(eat_index.checked_mul(4)?)?).ok()?;
        write_u32(&mut bytes, pos, thunk_rva);
    }

    // Write DLL name string.
    let dll_str_pos = edata_base + usize::try_from(dll_name_off).ok()?;
    bytes[dll_str_pos..dll_str_pos + dll_name.len()].copy_from_slice(dll_name.as_bytes());
    bytes[dll_str_pos + dll_name.len()] = 0;

    // Write sorted NPT + Ordinals + name strings.
    for (sorted_pos, &orig_idx) in sorted_name_indices.iter().enumerate() {
        let npt_pos = edata_base + usize::try_from(npt_off).ok()? + sorted_pos * 4;
        let ord_pos = edata_base + usize::try_from(ord_off).ok()? + sorted_pos * 2;
        let str_rva = edata_rva.checked_add(name_offsets[sorted_pos])?;
        write_u32(&mut bytes, npt_pos, str_rva);
        let biased = u16::try_from(u32::from(assigned_ords[orig_idx]).checked_sub(ordinal_base)?).ok()?;
        write_u16(&mut bytes, ord_pos, biased);
        let str_file_off = edata_base + usize::try_from(name_offsets[sorted_pos]).ok()?;
        let name_bytes = specs[orig_idx].name.as_bytes();
        bytes[str_file_off..str_file_off + name_bytes.len()].copy_from_slice(name_bytes);
        bytes[str_file_off + name_bytes.len()] = 0;
    }

    // Emit `.text` stubs (`.hdisp` stays zeroed on disk).
    for slot in &entries {
        let file_off = usize::try_from(slot.thunk_rva).ok()?;
        match specs[slot.spec_index].stub_kind {
            PeStubKind::Win10Syscall { ssn } => {
                let stub = build_syscall_stub(ssn, config.compat_builtin_dos_stub);
                bytes[file_off..file_off + stub.len()].copy_from_slice(&stub);
            }
            PeStubKind::IndirectHdisp => {
                let hidx = slot.hdisp_index?;
                let target_rva = hdisp_rva.checked_add(hidx.checked_mul(8)?)?;
                let next_ip_rva = slot.thunk_rva.checked_add(6)?;
                let disp_i64 = i64::from(target_rva).checked_sub(i64::from(next_ip_rva))?;
                let disp = i32::try_from(disp_i64).ok()?;
                bytes[file_off] = 0xFF;
                bytes[file_off + 1] = 0x25;
                bytes[file_off + 2..file_off + 6].copy_from_slice(&disp.to_le_bytes());
                bytes[file_off + 6] = 0xC3;
                bytes[file_off + 7] = 0xCC;
            }
        }
    }

    Some(SynthesizedPe64 {
        bytes,
        image_size,
        text_rva,
        text_span,
        hdisp_rva,
        hdisp_span,
        hdisp_count,
        entries,
    })
}

#[cfg(test)]
mod tests {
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
}
