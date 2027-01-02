// Copyright (c) budicuy by dolphin developer 2026
//! Formatter diagnostik bebas `std` untuk laporan `inspect`, `[CALL]`, dan `[MISSING]`.

use core::fmt::Write;
use portable_executable::{PortableExecutable, SymbolLookup, VirtualAddress};

use crate::symbols::ImportAuditReport;

/// format_inspect_report - Menulis ringkasan header PE32+ dan tabel audit impor.
///
/// # Parameters
/// - `writer`: Sink `core::fmt::Write` (buffer stack di `linux-host` atau `String` di test).
/// - `executable`: Berkas PE32+ yang sudah ter-parse.
/// - `report`: Laporan klasifikasi simbol `READY`/`MISSING`.
///
/// # Returns
/// `Ok(())` bila seluruh teks berhasil ditulis.
///
/// # Errors
/// Meneruskan `core::fmt::Error` dari `writer`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn format_inspect_report<W: Write>(
    writer: &mut W,
    executable: &PortableExecutable<'_>,
    report: &ImportAuditReport<'_>,
) -> core::fmt::Result {
    writeln!(writer, "PE32+ image report")?;
    writeln!(writer, "  image_base: 0x{:x}", executable.image_base().as_u64())?;
    writeln!(
        writer,
        "  entry_point_rva: 0x{:x}",
        executable.entry_point_rva().as_u32()
    )?;
    writeln!(writer, "  size_of_image: 0x{:x}", executable.size_of_image())?;
    writeln!(writer, "  subsystem: {}", executable.subsystem())?;
    writeln!(writer, "  sections: {}", executable.sections().len())?;
    writeln!(writer, "Imports:")?;
    for entry in &report.entries {
        let label = match entry.status {
            crate::symbols::SymbolStatus::Ready(_) => "READY",
            crate::symbols::SymbolStatus::Bundled => "BUNDLED",
            crate::symbols::SymbolStatus::Missing => "MISSING",
        };
        match entry.lookup {
            SymbolLookup::Name(name) => {
                writeln!(writer, "  [{label}] {}!{name}", entry.library_name)?;
            }
            SymbolLookup::Ordinal(ordinal) => {
                writeln!(writer, "  [{label}] {}!#{ordinal}", entry.library_name)?;
            }
        }
    }
    if report.bundled_count > 0 {
        writeln!(
            writer,
            "Summary: {} ready, {} bundled, {} missing",
            report.ready_count, report.bundled_count, report.missing_count
        )
    } else {
        writeln!(
            writer,
            "Summary: {} ready, {} missing",
            report.ready_count, report.missing_count
        )
    }
}

/// format_missing_symbol - Menulis pesan trap simbol hilang ke formatter target.
///
/// # Parameters
/// - `writer`: Sink `core::fmt::Write`.
/// - `library`: Nama DLL kanonis atau asli.
/// - `lookup`: Nama simbol atau ordinal yang gagal diresolusi.
/// - `caller_rip`: Alamat instruksi pemanggil saat trap terpicu.
///
/// # Returns
/// `Ok(())` bila pesan berhasil ditulis.
///
/// # Errors
/// Meneruskan `core::fmt::Error` dari `writer`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn format_missing_symbol<W: Write>(
    writer: &mut W,
    library: &str,
    lookup: SymbolLookup<'_>,
    caller_rip: VirtualAddress,
) -> core::fmt::Result {
    match lookup {
        SymbolLookup::Name(name) => writeln!(
            writer,
            "[MISSING] {library}!{name} (called from 0x{:x})",
            caller_rip.as_u64()
        ),
        SymbolLookup::Ordinal(ordinal) => writeln!(
            writer,
            "[MISSING] {library}!#{ordinal} (called from 0x{:x})",
            caller_rip.as_u64()
        ),
    }
}

/// format_symbol_call - Menulis jejak satu panggilan API Win64 saat `--trace-symbols` aktif.
///
/// # Parameters
/// - `writer`: Sink `core::fmt::Write`.
/// - `library`: Nama DLL kanonis.
/// - `name`: Nama fungsi API Win64 yang dipanggil.
/// - `result_hex`: Nilai kembalian mentah 64-bit dalam format heksadesimal.
///
/// # Returns
/// `Ok(())` bila pesan berhasil ditulis.
///
/// # Errors
/// Meneruskan `core::fmt::Error` dari `writer`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn format_symbol_call<W: Write>(
    writer: &mut W,
    library: &str,
    name: &str,
    result_hex: u64,
) -> core::fmt::Result {
    writeln!(writer, "[CALL] {library}!{name} -> 0x{result_hex:x}")
}

#[cfg(test)]
mod tests {
    extern crate alloc;

    use alloc::string::String;
    use alloc::vec;
    use portable_executable::{IMAGE_SCN_MEM_READ, RelativeVirtualAddress};
    use smallvec::SmallVec;

    use super::*;
    use crate::symbols::{AuditedSymbol, SymbolId, SymbolStatus};

    fn minimal_pe_bytes() -> alloc::vec::Vec<u8> {
        let mut buf = vec![0u8; 0x400];
        buf[0..2].copy_from_slice(&0x5A4Du16.to_le_bytes());
        buf[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        buf[0x80..0x84].copy_from_slice(b"PE\0\0");
        buf[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        buf[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        buf[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        buf[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes());
        buf[0x98 + 16..0x98 + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[0x98 + 24..0x98 + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        buf[0x98 + 32..0x98 + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[0x98 + 56..0x98 + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        buf[0x98 + 60..0x98 + 64].copy_from_slice(&0x200u32.to_le_bytes());
        buf[0x98 + 68..0x98 + 70].copy_from_slice(&3u16.to_le_bytes());
        buf[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        let sec = 0x98 + 240;
        buf[sec..sec + 8].copy_from_slice(b".text\0\0\0");
        buf[sec + 8..sec + 12].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        buf[sec + 36..sec + 40].copy_from_slice(&IMAGE_SCN_MEM_READ.to_le_bytes());
        buf
    }

    #[test]
    fn diagnostics_format_missing_symbol_matches_spec_for_name_and_ordinal() {
        let mut by_name = String::new();
        let name_res = format_missing_symbol(
            &mut by_name,
            "kernel32.dll",
            SymbolLookup::Name("GetVolumeInformationW"),
            VirtualAddress::new(0x1_4000_1040),
        );
        assert!(name_res.is_ok());
        assert_eq!(
            by_name,
            "[MISSING] kernel32.dll!GetVolumeInformationW (called from 0x140001040)\n"
        );

        let mut by_ord = String::new();
        let ord_res = format_missing_symbol(
            &mut by_ord,
            "kernel32.dll",
            SymbolLookup::Ordinal(42),
            VirtualAddress::new(0x1_4000_1080),
        );
        assert!(ord_res.is_ok());
        assert_eq!(
            by_ord,
            "[MISSING] kernel32.dll!#42 (called from 0x140001080)\n"
        );
    }

    #[test]
    fn diagnostics_format_symbol_call_emits_call_line() {
        let mut out = String::new();
        assert!(format_symbol_call(&mut out, "kernel32.dll", "WriteFile", 1).is_ok());
        assert_eq!(out, "[CALL] kernel32.dll!WriteFile -> 0x1\n");
    }

    #[test]
    fn diagnostics_format_inspect_report_lists_headers_status_and_summary() {
        let bytes = minimal_pe_bytes();
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+, got: {err:?}"),
        };
        let mut report = ImportAuditReport {
            entries: SmallVec::new(),
            ready_count: 2,
            bundled_count: 0,
            missing_count: 1,
        };
        let mut k32 = SmallVec::<[u8; 32]>::new();
        k32.extend_from_slice(b"kernel32.dll");
        report.entries.push(AuditedSymbol {
            library_name: "kernel32.dll",
            canonical_library: k32.clone(),
            lookup: SymbolLookup::Name("WriteFile"),
            iat_slot_rva: RelativeVirtualAddress::new(0x2000),
            status: SymbolStatus::Ready(SymbolId::WriteFile),
        });
        report.entries.push(AuditedSymbol {
            library_name: "kernel32.dll",
            canonical_library: k32.clone(),
            lookup: SymbolLookup::Name("ExitProcess"),
            iat_slot_rva: RelativeVirtualAddress::new(0x2008),
            status: SymbolStatus::Ready(SymbolId::ExitProcess),
        });
        report.entries.push(AuditedSymbol {
            library_name: "kernel32.dll",
            canonical_library: k32,
            lookup: SymbolLookup::Name("GetVolumeInformationW"),
            iat_slot_rva: RelativeVirtualAddress::new(0x2010),
            status: SymbolStatus::Missing,
        });

        let mut out = String::new();
        assert!(format_inspect_report(&mut out, &pe, &report).is_ok());
        assert!(out.contains("0x1000"));
        assert!(out.contains("0x140000000"));
        assert!(out.contains("sections: 1"));
        assert!(out.contains("READY"));
        assert!(out.contains("MISSING"));
        assert!(out.contains("2 ready, 1 missing"));
        let lowered = out.to_ascii_lowercase();
        assert!(!lowered.contains("dolphin"));
        assert!(!lowered.contains("shadow"));
    }

    #[test]
    fn diagnostics_format_inspect_report_emits_bundled_tag_and_conditional_summary() {
        let bytes = minimal_pe_bytes();
        let pe = match PortableExecutable::parse(&bytes) {
            Ok(p) => p,
            Err(err) => panic!("expected valid PE32+, got: {err:?}"),
        };
        let mut dll = SmallVec::<[u8; 32]>::new();
        dll.extend_from_slice(b"msvcp140.dll");
        let mut report = ImportAuditReport {
            entries: SmallVec::new(),
            ready_count: 1,
            bundled_count: 1,
            missing_count: 0,
        };
        report.entries.push(AuditedSymbol {
            library_name: "kernel32.dll",
            canonical_library: SmallVec::from_slice(b"kernel32.dll"),
            lookup: SymbolLookup::Name("ExitProcess"),
            iat_slot_rva: RelativeVirtualAddress::new(0x2000),
            status: SymbolStatus::Ready(SymbolId::ExitProcess),
        });
        report.entries.push(AuditedSymbol {
            library_name: "msvcp140.dll",
            canonical_library: dll,
            lookup: SymbolLookup::Name("?_Xlength_error@std@@YAXPEBD@Z"),
            iat_slot_rva: RelativeVirtualAddress::new(0x2008),
            status: SymbolStatus::Bundled,
        });
        let mut out = String::new();
        assert!(format_inspect_report(&mut out, &pe, &report).is_ok());
        assert!(out.contains("  [BUNDLED] msvcp140.dll!?_Xlength_error@std@@YAXPEBD@Z\n"));
        assert!(out.ends_with("Summary: 1 ready, 1 bundled, 0 missing\n"));

        // Saat bundled_count == 0, format lama tetap dipertahankan tanpa kata "bundled".
        report.entries.pop();
        report.bundled_count = 0;
        out.clear();
        assert!(format_inspect_report(&mut out, &pe, &report).is_ok());
        assert!(!out.contains("bundled"));
        assert!(out.ends_with("Summary: 1 ready, 0 missing\n"));
    }
}
