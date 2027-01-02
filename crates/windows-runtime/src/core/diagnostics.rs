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
#[path = "diagnostics_tests.rs"]
mod tests;
