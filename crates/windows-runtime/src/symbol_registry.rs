// Copyright (c) budicuy by dolphin developer 2026
//! Registri 24 simbol Milestone 0, forwarding `api-ms-win-core-*`, dan audit impor PE32+.

use portable_executable::{ImportTable, RelativeVirtualAddress, SymbolLookup};
use smallvec::SmallVec;

/// SymbolId - Identifikator unik untuk seluruh 24 simbol host Win64 pada Milestone 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SymbolId {
    /// Mengambil pseudo-handle konsol standar (`stdin`/`stdout`/`stderr`).
    GetStdHandle,
    /// Menulis byte mentah ke aliran output.
    WriteFile,
    /// Menulis string UTF-16LE ke konsol.
    WriteConsoleW,
    /// Mengembalikan jenis berkas/handle.
    GetFileType,
    /// Mengakhiri proses dengan exit code.
    ExitProcess,
    /// Mengembalikan ID proses saat ini.
    GetCurrentProcessId,
    /// Mengembalikan ID thread saat ini.
    GetCurrentThreadId,
    /// Membaca nilai last-error thread dari TEB.
    GetLastError,
    /// Menetapkan nilai last-error thread di TEB.
    SetLastError,
    /// Mengembalikan handle heap proses default.
    GetProcessHeap,
    /// Mengalokasikan blok memori dari heap proses.
    HeapAlloc,
    /// Mengubah ukuran blok memori pada heap proses.
    HeapReAlloc,
    /// Membebaskan blok memori dari heap proses.
    HeapFree,
    /// Mengalokasikan region memori virtual.
    VirtualAlloc,
    /// Membebaskan region memori virtual.
    VirtualFree,
    /// Mengalokasikan slot Thread-Local Storage (TLS).
    TlsAlloc,
    /// Membaca nilai slot TLS milik thread aktif.
    TlsGetValue,
    /// Menyimpan nilai slot TLS milik thread aktif.
    TlsSetValue,
    /// Membebaskan slot TLS.
    TlsFree,
    /// Membuat objek event sinkronisasi berbasis `/dev/ntsync`.
    CreateEventW,
    /// Menjadikan event NTSync signaled.
    SetEvent,
    /// Menjadikan event NTSync nonsignaled.
    ResetEvent,
    /// Menunggu satu objek sinkronisasi NTSync.
    WaitForSingleObject,
    /// Menutup handle kernel atau mengabaikan pseudo-handle konsol.
    CloseHandle,
}

/// SymbolEntry - Satu entri tabel simbol yang sudah tersedia pada runtime host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymbolEntry {
    /// Identifikator enumerasi simbol.
    pub id: SymbolId,
    /// Nama pustaka kanonis lowercase (`"kernel32.dll"`).
    pub library: &'static str,
    /// Nama simbol case-sensitive sesuai ekspor Windows.
    pub name: &'static str,
}

/// SymbolStatus - Status ketersediaan simbol hasil audit statis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolStatus {
    /// Simbol tersedia di host Rust dan dipetakan ke `SymbolId`.
    Ready(SymbolId),
    /// Simbol belum tersedia dan akan diarahkan ke trap thunk `RX`.
    Missing,
}

/// AuditedSymbol - Hasil audit satu simbol impor dari berkas PE32+.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditedSymbol<'a> {
    /// Nama asli pustaka sebagaimana tertulis di berkas PE32+.
    pub library_name: &'a str,
    /// Nama pustaka kanonis setelah lowercase dan forwarding `api-ms-win-core-*`.
    pub canonical_library: SmallVec<[u8; 32]>,
    /// Lookup simbol (nama atau ordinal).
    pub lookup: SymbolLookup<'a>,
    /// Alamat relatif slot IAT 8-byte yang akan ditambal saat loading.
    pub iat_slot_rva: RelativeVirtualAddress,
    /// Status ketersediaan simbol (`Ready` atau `Missing`).
    pub status: SymbolStatus,
}

/// ImportAuditReport - Ringkasan audit seluruh impor PE32+.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportAuditReport<'a> {
    /// Daftar seluruh simbol impor hasil audit (inline hingga 64 entri).
    pub entries: SmallVec<[AuditedSymbol<'a>; 64]>,
    /// Jumlah simbol berstatus `Ready`.
    pub ready_count: usize,
    /// Jumlah simbol berstatus `Missing`.
    pub missing_count: usize,
}

/// MILESTONE_ZERO_SYMBOLS - Daftar statis tepat 24 simbol yang diimplementasikan di Milestone 0.
pub const MILESTONE_ZERO_SYMBOLS: [SymbolEntry; 24] = [
    SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    },
    SymbolEntry {
        id: SymbolId::WriteFile,
        library: "kernel32.dll",
        name: "WriteFile",
    },
    SymbolEntry {
        id: SymbolId::WriteConsoleW,
        library: "kernel32.dll",
        name: "WriteConsoleW",
    },
    SymbolEntry {
        id: SymbolId::GetFileType,
        library: "kernel32.dll",
        name: "GetFileType",
    },
    SymbolEntry {
        id: SymbolId::ExitProcess,
        library: "kernel32.dll",
        name: "ExitProcess",
    },
    SymbolEntry {
        id: SymbolId::GetCurrentProcessId,
        library: "kernel32.dll",
        name: "GetCurrentProcessId",
    },
    SymbolEntry {
        id: SymbolId::GetCurrentThreadId,
        library: "kernel32.dll",
        name: "GetCurrentThreadId",
    },
    SymbolEntry {
        id: SymbolId::GetLastError,
        library: "kernel32.dll",
        name: "GetLastError",
    },
    SymbolEntry {
        id: SymbolId::SetLastError,
        library: "kernel32.dll",
        name: "SetLastError",
    },
    SymbolEntry {
        id: SymbolId::GetProcessHeap,
        library: "kernel32.dll",
        name: "GetProcessHeap",
    },
    SymbolEntry {
        id: SymbolId::HeapAlloc,
        library: "kernel32.dll",
        name: "HeapAlloc",
    },
    SymbolEntry {
        id: SymbolId::HeapReAlloc,
        library: "kernel32.dll",
        name: "HeapReAlloc",
    },
    SymbolEntry {
        id: SymbolId::HeapFree,
        library: "kernel32.dll",
        name: "HeapFree",
    },
    SymbolEntry {
        id: SymbolId::VirtualAlloc,
        library: "kernel32.dll",
        name: "VirtualAlloc",
    },
    SymbolEntry {
        id: SymbolId::VirtualFree,
        library: "kernel32.dll",
        name: "VirtualFree",
    },
    SymbolEntry {
        id: SymbolId::TlsAlloc,
        library: "kernel32.dll",
        name: "TlsAlloc",
    },
    SymbolEntry {
        id: SymbolId::TlsGetValue,
        library: "kernel32.dll",
        name: "TlsGetValue",
    },
    SymbolEntry {
        id: SymbolId::TlsSetValue,
        library: "kernel32.dll",
        name: "TlsSetValue",
    },
    SymbolEntry {
        id: SymbolId::TlsFree,
        library: "kernel32.dll",
        name: "TlsFree",
    },
    SymbolEntry {
        id: SymbolId::CreateEventW,
        library: "kernel32.dll",
        name: "CreateEventW",
    },
    SymbolEntry {
        id: SymbolId::SetEvent,
        library: "kernel32.dll",
        name: "SetEvent",
    },
    SymbolEntry {
        id: SymbolId::ResetEvent,
        library: "kernel32.dll",
        name: "ResetEvent",
    },
    SymbolEntry {
        id: SymbolId::WaitForSingleObject,
        library: "kernel32.dll",
        name: "WaitForSingleObject",
    },
    SymbolEntry {
        id: SymbolId::CloseHandle,
        library: "kernel32.dll",
        name: "CloseHandle",
    },
];

/// SymbolRegistry - Tabel resolusi simbol host dan auditor impor PE32+.
#[derive(Clone, Copy, Debug)]
pub struct SymbolRegistry {
    entries: &'static [SymbolEntry],
}

impl SymbolRegistry {
    /// milestone_zero - Membuat registri berisi tepat 24 simbol Milestone 0.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada tabel statis `MILESTONE_ZERO_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn milestone_zero() -> Self {
        Self {
            entries: &MILESTONE_ZERO_SYMBOLS,
        }
    }

    /// entries - Mengembalikan irisan seluruh entri simbol terdaftar.
    ///
    /// # Returns
    /// Slice statis `&'static [SymbolEntry]`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn entries(&self) -> &'static [SymbolEntry] {
        self.entries
    }

    /// canonicalize_library_name - Menerapkan forwarding `api-ms-win-core-*` ke `kernel32.dll`.
    ///
    /// # Parameters
    /// - `lowercase_library`: Nama DLL yang sudah dinormalisasi lowercase ASCII.
    ///
    /// # Returns
    /// `"kernel32.dll"` jika berawalan `"api-ms-win-core-"`, selain itu nilai asli.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn canonicalize_library_name(lowercase_library: &str) -> &str {
        if lowercase_library.starts_with("api-ms-win-core-") {
            "kernel32.dll"
        } else {
            lowercase_library
        }
    }

    /// resolve - Mencari `SymbolId` berdasarkan pasangan `(library_lowercase, symbol_name)`.
    ///
    /// # Parameters
    /// - `lowercase_library`: Nama DLL lowercase ASCII.
    /// - `symbol_name`: Nama fungsi ekspor Windows.
    ///
    /// # Returns
    /// `Some(SymbolId)` jika tersedia pada host, atau `None` bila belum diimplementasikan.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn resolve(&self, lowercase_library: &str, symbol_name: &str) -> Option<SymbolId> {
        let canonical = Self::canonicalize_library_name(lowercase_library);
        for entry in self.entries {
            if entry.library == canonical && entry.name == symbol_name {
                return Some(entry.id);
            }
        }
        None
    }

    /// audit_imports - Mengklasifikasikan seluruh simbol pada `ImportTable` PE32+.
    ///
    /// # Parameters
    /// - `imports`: Hasil `PortableExecutable::parse_imports`.
    ///
    /// # Returns
    /// `ImportAuditReport` berisi status `Ready`/`Missing` beserta totalnya.
    ///
    /// # Context
    /// Fungsi `no_std`; menyimpan hingga 64 entri secara inline di stack.
    pub fn audit_imports<'a>(&self, imports: &ImportTable<'a>) -> ImportAuditReport<'a> {
        let mut report = ImportAuditReport::default();
        for imported in &imports.symbols {
            let Some(library) = imports.libraries.get(imported.library_index) else {
                continue;
            };
            let canonical_str = Self::canonicalize_library_name(library.canonical_str());
            let mut canonical_library = SmallVec::<[u8; 32]>::new();
            canonical_library.extend_from_slice(canonical_str.as_bytes());

            let status = match imported.lookup {
                SymbolLookup::Name(name) => match self.resolve(library.canonical_str(), name) {
                    Some(id) => SymbolStatus::Ready(id),
                    None => SymbolStatus::Missing,
                },
                SymbolLookup::Ordinal(_) => SymbolStatus::Missing,
            };

            match status {
                SymbolStatus::Ready(_) => report.ready_count = report.ready_count.saturating_add(1),
                SymbolStatus::Missing => {
                    report.missing_count = report.missing_count.saturating_add(1);
                }
            }

            report.entries.push(AuditedSymbol {
                library_name: library.original_name,
                canonical_library,
                lookup: imported.lookup,
                iat_slot_rva: imported.iat_slot_rva,
                status,
            });
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use portable_executable::ImportedLibrary;
    use portable_executable::ImportedSymbol;

    use super::*;

    fn make_lib<'a>(original: &'a str, lower: &str) -> ImportedLibrary<'a> {
        let mut canonical = SmallVec::<[u8; 32]>::new();
        canonical.extend_from_slice(lower.as_bytes());
        ImportedLibrary {
            original_name: original,
            canonical_name: canonical,
        }
    }

    #[test]
    fn symbol_registry_resolves_all_twenty_four_milestone_zero_symbols() {
        let registry = SymbolRegistry::milestone_zero();
        assert_eq!(registry.entries().len(), 24);
        for entry in registry.entries() {
            assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
        }
    }

    #[test]
    fn symbol_registry_forwards_api_ms_win_core_dlls_to_kernel32() {
        let registry = SymbolRegistry::milestone_zero();
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-core-processthreads-l1-1-0.dll"),
            "kernel32.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("user32.dll"),
            "user32.dll"
        );
        assert_eq!(
            registry.resolve("api-ms-win-core-processthreads-l1-1-0.dll", "ExitProcess"),
            Some(SymbolId::ExitProcess)
        );
        assert_eq!(
            registry.resolve("api-ms-win-core-synch-l1-2-0.dll", "CreateEventW"),
            Some(SymbolId::CreateEventW)
        );
        assert_eq!(registry.resolve("user32.dll", "CreateEventW"), None);
    }

    #[test]
    fn symbol_registry_audit_imports_classifies_ready_missing_and_ordinals() {
        let registry = SymbolRegistry::milestone_zero();
        let mut imports = ImportTable::default();
        imports.libraries.push(make_lib("KERNEL32.DLL", "kernel32.dll"));
        imports.libraries.push(make_lib(
            "api-ms-win-core-heap-l1-1-0.dll",
            "api-ms-win-core-heap-l1-1-0.dll",
        ));
        imports.symbols.push(ImportedSymbol {
            library_index: 0,
            lookup: SymbolLookup::Name("WriteFile"),
            iat_slot_rva: RelativeVirtualAddress::new(0x2000),
        });
        imports.symbols.push(ImportedSymbol {
            library_index: 1,
            lookup: SymbolLookup::Name("HeapAlloc"),
            iat_slot_rva: RelativeVirtualAddress::new(0x2008),
        });
        imports.symbols.push(ImportedSymbol {
            library_index: 0,
            lookup: SymbolLookup::Name("GetVolumeInformationW"),
            iat_slot_rva: RelativeVirtualAddress::new(0x2010),
        });
        imports.symbols.push(ImportedSymbol {
            library_index: 0,
            lookup: SymbolLookup::Ordinal(99),
            iat_slot_rva: RelativeVirtualAddress::new(0x2018),
        });

        let report = registry.audit_imports(&imports);
        assert_eq!(report.entries.len(), 4);
        assert_eq!(report.ready_count, 2);
        assert_eq!(report.missing_count, 2);
        assert_eq!(report.entries[0].status, SymbolStatus::Ready(SymbolId::WriteFile));
        assert_eq!(report.entries[1].status, SymbolStatus::Ready(SymbolId::HeapAlloc));
        assert_eq!(report.entries[2].status, SymbolStatus::Missing);
        assert_eq!(report.entries[3].status, SymbolStatus::Missing);
    }
}
