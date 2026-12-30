// Copyright (c) budicuy by dolphin developer 2026
//! Tabel modul termuat dan registri modul builtin/virtual milik host (siap untuk `vulkan-1.dll` M2).

use portable_executable::{SymbolLookup, VirtualAddress};
use smallvec::SmallVec;

use crate::core::nt_types::ModuleHandle;

/// ModuleOrigin - Asal modul yang terdaftar di `ModuleTable`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleOrigin {
    /// Modul virtual/builtin yang disediakan langsung oleh host Rust.
    BuiltinHost,
    /// Berkas PE32+ (`.exe` atau `.dll`) yang dipetakan dari disk.
    MappedImage,
}

/// ModuleInitState - Status siklus hidup `DllMain` satu modul.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleInitState {
    /// Sedang dimuat / dependensi sedang diselesaikan (penjaga siklus).
    Loading,
    /// Sudah selesai menjalankan `DLL_PROCESS_ATTACH`.
    Attached,
    /// Sudah menjalankan `DLL_PROCESS_DETACH`.
    Detached,
}

/// ModuleEntry - Metadata satu modul `.exe`/`.dll`/builtin di ruang alamat proses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleEntry {
    /// Basis alamat atau handle sintetis modul (`HMODULE`).
    pub handle: ModuleHandle,
    /// Nama kanonis lowercase ASCII (mis. `"plugin_core.dll"`).
    pub canonical_name: SmallVec<[u8; 64]>,
    /// Path lengkap UTF-16LE untuk `GetModuleFileNameW`.
    pub full_path_utf16: SmallVec<[u16; 128]>,
    /// Ukuran image virtual dalam byte (`0` untuk modul builtin virtual).
    pub image_size: u32,
    /// Jumlah referensi pemuatan aktif.
    pub ref_count: u32,
    /// Indeks slot Static TLS pada `gs:[0x58]` bila modul memiliki direktori `.tls`.
    pub tls_slot_index: Option<u32>,
    /// Asal modul (`BuiltinHost` atau `MappedImage`).
    pub origin: ModuleOrigin,
    /// Status inisialisasi `DllMain`.
    pub state: ModuleInitState,
}

impl ModuleEntry {
    /// canonical_str - Mengembalikan nama kanonis lowercase sebagai `&str`.
    ///
    /// # Returns
    /// Irisan `&str` dari `canonical_name`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn canonical_str(&self) -> &str {
        core::str::from_utf8(&self.canonical_name).unwrap_or("")
    }

    /// contains_address - Mengecek apakah `address` berada di rentang `[handle, handle + image_size)`.
    ///
    /// # Parameters
    /// - `address`: Alamat virtual yang diperiksa (`GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS`).
    ///
    /// # Returns
    /// `true` jika modul image mencakup alamat tersebut.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn contains_address(&self, address: VirtualAddress) -> bool {
        if self.image_size == 0 {
            return false;
        }
        let start = self.handle.0;
        let Some(end) = start.checked_add(u64::from(self.image_size)) else {
            return false;
        };
        address.as_u64() >= start && address.as_u64() < end
    }
}

/// normalize_ascii_lower - Mengubah nama modul ke huruf kecil ASCII inline-first.
///
/// # Parameters
/// - `name`: Nama berkas DLL atau modul.
///
/// # Returns
/// `SmallVec<[u8; 64]>` berisi byte lowercase ASCII.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap hingga 64 byte.
pub fn normalize_ascii_lower(name: &str) -> SmallVec<[u8; 64]> {
    let mut lowered = SmallVec::<[u8; 64]>::new();
    for byte in name.bytes() {
        lowered.push(byte.to_ascii_lowercase());
    }
    lowered
}

/// ModuleTable - Daftar seluruh modul aktif dalam proses beserta urutan load/detach.
#[derive(Clone, Debug, Default)]
pub struct ModuleTable {
    entries: SmallVec<[ModuleEntry; 16]>,
}

impl ModuleTable {
    /// new - Membuat `ModuleTable` kosong (inline hingga 16 modul).
    ///
    /// # Returns
    /// Instance `ModuleTable` baru.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap hingga melebihi 16 modul.
    pub fn new() -> Self {
        Self {
            entries: SmallVec::new(),
        }
    }

    /// insert - Mendaftarkan modul baru ke tabel sesuai urutan pemuatan.
    ///
    /// # Parameters
    /// - `entry`: Metadata modul baru.
    ///
    /// # Context
    /// Fungsi `no_std` dengan penyimpanan inline-first.
    pub fn insert(&mut self, entry: ModuleEntry) {
        self.entries.push(entry);
    }

    /// entries - Mengembalikan seluruh modul terdaftar.
    ///
    /// # Returns
    /// Irisan `&[ModuleEntry]`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn entries(&self) -> &[ModuleEntry] {
        &self.entries
    }

    /// find_by_name - Mencari modul secara case-insensitive berdasarkan nama.
    ///
    /// # Parameters
    /// - `name`: Nama modul (mis. `"KERNEL32.DLL"`).
    ///
    /// # Returns
    /// `Some(&ModuleEntry)` bila ditemukan.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn find_by_name(&self, name: &str) -> Option<&ModuleEntry> {
        let key = normalize_ascii_lower(name);
        self.entries
            .iter()
            .find(|entry| entry.canonical_name.as_slice() == key.as_slice())
    }

    /// find_by_name_mut - Mencari referensi mutable modul berdasarkan nama.
    ///
    /// # Parameters
    /// - `name`: Nama modul (case-insensitive).
    ///
    /// # Returns
    /// `Some(&mut ModuleEntry)` bila ditemukan.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn find_by_name_mut(&mut self, name: &str) -> Option<&mut ModuleEntry> {
        let key = normalize_ascii_lower(name);
        self.entries
            .iter_mut()
            .find(|entry| entry.canonical_name.as_slice() == key.as_slice())
    }

    /// find_by_handle - Mencari modul berdasarkan `ModuleHandle`.
    ///
    /// # Parameters
    /// - `handle`: `HMODULE` yang dicari.
    ///
    /// # Returns
    /// `Some(&ModuleEntry)` bila ditemukan.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn find_by_handle(&self, handle: ModuleHandle) -> Option<&ModuleEntry> {
        self.entries.iter().find(|entry| entry.handle == handle)
    }

    /// find_by_handle_mut - Mencari referensi mutable modul berdasarkan `ModuleHandle`.
    ///
    /// # Parameters
    /// - `handle`: `HMODULE` yang dicari.
    ///
    /// # Returns
    /// `Some(&mut ModuleEntry)` bila ditemukan.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn find_by_handle_mut(&mut self, handle: ModuleHandle) -> Option<&mut ModuleEntry> {
        self.entries.iter_mut().find(|entry| entry.handle == handle)
    }

    /// find_by_address - Mencari modul image yang mencakup `address`.
    ///
    /// # Parameters
    /// - `address`: Alamat virtual yang dicari.
    ///
    /// # Returns
    /// `Some(&ModuleEntry)` bila ditemukan.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn find_by_address(&self, address: VirtualAddress) -> Option<&ModuleEntry> {
        self.entries
            .iter()
            .find(|entry| entry.contains_address(address))
    }

    /// detach_order_reversed - Mengembalikan daftar handle modul terurut terbalik untuk `DLL_PROCESS_DETACH`.
    ///
    /// # Returns
    /// `SmallVec<[ModuleHandle; 16]>` dalam urutan LIFO pemuatan.
    ///
    /// # Context
    /// Fungsi `no_std` inline-first hingga 16 modul.
    pub fn detach_order_reversed(&self) -> SmallVec<[ModuleHandle; 16]> {
        let mut order = SmallVec::new();
        for entry in self.entries.iter().rev() {
            if entry.state == ModuleInitState::Attached {
                order.push(entry.handle);
            }
        }
        order
    }

    /// remove_by_handle - Menghapus modul dari tabel berdasarkan `handle`.
    ///
    /// # Parameters
    /// - `handle`: `HMODULE` yang akan dihapus.
    ///
    /// # Returns
    /// `Some(ModuleEntry)` jika modul ada di tabel.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn remove_by_handle(&mut self, handle: ModuleHandle) -> Option<ModuleEntry> {
        let pos = self
            .entries
            .iter()
            .position(|entry| entry.handle == handle)?;
        Some(self.entries.remove(pos))
    }
}

/// Fungsi resolver simbol untuk modul virtual/builtin milik host.
pub type BuiltinSymbolResolver = fn(lookup: SymbolLookup<'_>) -> Option<VirtualAddress>;

/// BuiltinPriority - Kebijakan prioritas modul builtin terhadap DLL di disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BuiltinPriority {
    /// Modul builtin selalu memprioritaskan implementasi host di atas berkas `.dll` disk.
    #[default]
    OverrideDisk,
    /// Modul builtin hanya dipakai bila berkas `.dll` dengan nama sama tidak ditemukan di disk.
    FallbackAfterDisk,
}

/// extract_module_basename - Mengekstrak nama berkas modul dari path Windows maupun Unix.
///
/// # Parameters
/// - `raw_name`: Nama DLL polos atau path lengkap (`D:\...\vulkan-1.dll`).
///
/// # Returns
/// Irisan `&str` setelah separator `\` atau `/` terakhir.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap; mencegah file decoy di folder game membajak builtin.
pub fn extract_module_basename(raw_name: &str) -> &str {
    match raw_name.rfind(['\\', '/']) {
        Some(pos) => raw_name.get(pos + 1..).unwrap_or(raw_name),
        None => raw_name,
    }
}

/// BuiltinModuleEntry - Satu definisi modul virtual milik host (mis. `kernel32.dll`, `vulkan-1.dll`).
#[derive(Clone, Debug)]
pub struct BuiltinModuleEntry {
    /// Nama kanonis lowercase ASCII.
    pub canonical_name: SmallVec<[u8; 64]>,
    /// Handle sintetis unik modul builtin.
    pub handle: ModuleHandle,
    /// Callback resolusi simbol `GetProcAddress`.
    pub resolver: BuiltinSymbolResolver,
    /// Kebijakan prioritas terhadap DLL di disk.
    pub priority: BuiltinPriority,
    /// Ukuran citra memori modul builtin dalam byte (`SizeOfImage`).
    pub image_size: u32,
    /// Alamat VA entry point modul builtin (`0` bila tidak ada).
    pub entry_point: u64,
    /// Path Windows kanonis UTF-16LE (mis. `C:\windows\system32\ntdll.dll`).
    pub full_path_utf16: SmallVec<[u16; 128]>,
    /// Menandai modul builtin sudah dimuat dan tertaut di `PEB->Ldr`.
    pub loaded_in_ldr: bool,
}

/// BuiltinModuleRegistry - Hook registrasi modul virtual/builtin sebelum pencarian `.dll` di disk.
#[derive(Clone, Debug, Default)]
pub struct BuiltinModuleRegistry {
    entries: SmallVec<[BuiltinModuleEntry; 8]>,
}

fn default_builtin_path_utf16(canonical_name: &[u8]) -> SmallVec<[u16; 128]> {
    let mut path = SmallVec::<[u16; 128]>::new();
    for &b in br"C:\windows\system32\" {
        path.push(u16::from(b));
    }
    for &b in canonical_name {
        path.push(u16::from(b));
    }
    path
}

impl BuiltinModuleRegistry {
    /// new - Membuat registri modul builtin kosong.
    ///
    /// # Returns
    /// Instance `BuiltinModuleRegistry` baru.
    ///
    /// # Context
    /// Fungsi `no_std` inline-first hingga 8 modul builtin.
    pub fn new() -> Self {
        Self {
            entries: SmallVec::new(),
        }
    }

    /// register - Mendaftarkan satu modul virtual/builtin host dengan prioritas `OverrideDisk`.
    ///
    /// # Parameters
    /// - `name`: Nama DLL (dinormalisasi lowercase ASCII).
    /// - `handle`: Handle sintetis unik modul.
    /// - `resolver`: Fungsi resolusi simbol untuk modul tersebut.
    ///
    /// # Context
    /// Memungkinkan M2 mendaftarkan `vulkan-1.dll` tanpa mengubah logika inti `ModuleLoader`.
    pub fn register(&mut self, name: &str, handle: ModuleHandle, resolver: BuiltinSymbolResolver) {
        self.register_with_priority(name, handle, resolver, BuiltinPriority::OverrideDisk);
    }

    /// register_with_priority - Mendaftarkan satu modul virtual/builtin host beserta prioritas disknya.
    ///
    /// # Parameters
    /// - `name`: Nama DLL (dinormalisasi lowercase ASCII).
    /// - `handle`: Handle sintetis unik modul.
    /// - `resolver`: Fungsi resolusi simbol untuk modul tersebut.
    /// - `priority`: Kebijakan pencarian terhadap DLL di disk (`OverrideDisk` atau `FallbackAfterDisk`).
    ///
    /// # Context
    /// Re-registrasi nama yang sama memperbarui `handle`, `resolver`, dan `priority`.
    pub fn register_with_priority(
        &mut self,
        name: &str,
        handle: ModuleHandle,
        resolver: BuiltinSymbolResolver,
        priority: BuiltinPriority,
    ) {
        let canonical_name = normalize_ascii_lower(name);
        let full_path_utf16 = default_builtin_path_utf16(&canonical_name);
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|entry| entry.canonical_name.as_slice() == canonical_name.as_slice())
        {
            existing.handle = handle;
            existing.resolver = resolver;
            existing.priority = priority;
            if existing.image_size == 0 {
                existing.image_size = 0x1000;
            }
            if existing.full_path_utf16.is_empty() {
                existing.full_path_utf16 = full_path_utf16;
            }
            return;
        }
        self.entries.push(BuiltinModuleEntry {
            canonical_name,
            handle,
            resolver,
            priority,
            image_size: 0x1000,
            entry_point: 0,
            full_path_utf16,
            loaded_in_ldr: false,
        });
    }

    /// register_with_metadata - Mendaftarkan modul builtin beserta ukuran citra, entry point, dan path Windows.
    pub fn register_with_metadata(
        &mut self,
        name: &str,
        handle: ModuleHandle,
        resolver: BuiltinSymbolResolver,
        priority: BuiltinPriority,
        image_size: u32,
        entry_point: u64,
        win_path_ascii: &[u8],
    ) {
        let canonical_name = normalize_ascii_lower(name);
        let mut full_path_utf16 = SmallVec::<[u16; 128]>::new();
        for &b in win_path_ascii {
            full_path_utf16.push(u16::from(b));
        }
        if full_path_utf16.is_empty() {
            full_path_utf16 = default_builtin_path_utf16(&canonical_name);
        }
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|entry| entry.canonical_name.as_slice() == canonical_name.as_slice())
        {
            existing.handle = handle;
            existing.resolver = resolver;
            existing.priority = priority;
            existing.image_size = image_size.max(0x1000);
            existing.entry_point = entry_point;
            existing.full_path_utf16 = full_path_utf16;
            return;
        }
        self.entries.push(BuiltinModuleEntry {
            canonical_name,
            handle,
            resolver,
            priority,
            image_size: image_size.max(0x1000),
            entry_point,
            full_path_utf16,
            loaded_in_ldr: false,
        });
    }

    /// mark_loaded_in_ldr - Menandai modul builtin sudah tertaut di `PEB->Ldr`.
    pub fn mark_loaded_in_ldr(&mut self, name: &str) {
        let key = normalize_ascii_lower(name);
        if let Some(entry) = self
            .entries
            .iter_mut()
            .find(|entry| entry.canonical_name.as_slice() == key.as_slice())
        {
            entry.loaded_in_ldr = true;
        }
    }

    /// find_by_address - Mencari modul builtin yang rentang `[handle, handle + image_size)`-nya mencakup `address`.
    pub fn find_by_address(&self, address: u64) -> Option<&BuiltinModuleEntry> {
        self.entries.iter().find(|entry| {
            let start = entry.handle.0;
            let size = u64::from(entry.image_size.max(0x1000));
            start != 0 && address >= start && address < start.saturating_add(size)
        })
    }

    /// entries - Mengembalikan seluruh entri modul builtin terdaftar.
    ///
    /// # Returns
    /// Irisan `&[BuiltinModuleEntry]`.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap; dipakai oleh `K32EnumProcessModules*`.
    pub fn entries(&self) -> &[BuiltinModuleEntry] {
        &self.entries
    }

    /// find_by_path_or_name - Mengekstrak basename lalu mencari modul builtin case-insensitive.
    ///
    /// # Parameters
    /// - `name_or_path`: Nama modul atau path penuh Windows/Unix.
    ///
    /// # Returns
    /// `Some(&BuiltinModuleEntry)` bila basename cocok dengan modul builtin terdaftar.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn find_by_path_or_name(&self, name_or_path: &str) -> Option<&BuiltinModuleEntry> {
        let basename = extract_module_basename(name_or_path);
        self.find(basename)
    }

    /// find - Mencari modul builtin secara case-insensitive berdasarkan nama.
    ///
    /// # Parameters
    /// - `name`: Nama modul yang diminta.
    ///
    /// # Returns
    /// `Some(&BuiltinModuleEntry)` bila terdaftar.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn find(&self, name: &str) -> Option<&BuiltinModuleEntry> {
        let key = normalize_ascii_lower(name);
        self.entries
            .iter()
            .find(|entry| entry.canonical_name.as_slice() == key.as_slice())
    }

    /// find_by_handle - Mencari modul builtin berdasarkan handle sintetisnya.
    ///
    /// # Parameters
    /// - `handle`: Handle sintetis modul.
    ///
    /// # Returns
    /// `Some(&BuiltinModuleEntry)` bila terdaftar.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn find_by_handle(&self, handle: ModuleHandle) -> Option<&BuiltinModuleEntry> {
        self.entries.iter().find(|entry| entry.handle == handle)
    }

    /// resolve_symbol - Meresolusi simbol dari modul builtin yang cocok dengan `handle`.
    ///
    /// # Parameters
    /// - `handle`: Handle sintetis modul builtin.
    /// - `lookup`: Nama atau ordinal simbol yang diminta.
    ///
    /// # Returns
    /// `Some(VirtualAddress)` bila simbol tersedia.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn resolve_symbol(
        &self,
        handle: ModuleHandle,
        lookup: SymbolLookup<'_>,
    ) -> Option<VirtualAddress> {
        let entry = self.find_by_handle(handle)?;
        (entry.resolver)(lookup)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_resolver(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
        match lookup {
            SymbolLookup::Name("ProbePing") => Some(VirtualAddress::new(0x0000_7000_0000_1234)),
            _ => None,
        }
    }

    #[test]
    fn module_table_lookup_by_name_handle_and_address_succeeds() {
        let mut table = ModuleTable::new();
        table.insert(ModuleEntry {
            handle: ModuleHandle(0x1_4000_0000),
            canonical_name: normalize_ascii_lower("App.exe"),
            full_path_utf16: SmallVec::new(),
            image_size: 0x3000,
            ref_count: 1,
            tls_slot_index: None,
            origin: ModuleOrigin::MappedImage,
            state: ModuleInitState::Attached,
        });
        table.insert(ModuleEntry {
            handle: ModuleHandle(0x1_8000_0000),
            canonical_name: normalize_ascii_lower("Plugin_Core.DLL"),
            full_path_utf16: SmallVec::new(),
            image_size: 0x2000,
            ref_count: 1,
            tls_slot_index: Some(0),
            origin: ModuleOrigin::MappedImage,
            state: ModuleInitState::Attached,
        });

        assert_eq!(
            table.find_by_name("plugin_core.dll").map(|e| e.handle),
            Some(ModuleHandle(0x1_8000_0000))
        );
        assert_eq!(
            table
                .find_by_address(VirtualAddress::new(0x1_8000_1040))
                .map(|e| e.canonical_str()),
            Some("plugin_core.dll")
        );
        assert_eq!(
            table.detach_order_reversed().as_slice(),
            &[ModuleHandle(0x1_8000_0000), ModuleHandle(0x1_4000_0000)]
        );
        assert!(table.remove_by_handle(ModuleHandle(0x1_8000_0000)).is_some());
        assert!(table.find_by_handle(ModuleHandle(0x1_8000_0000)).is_none());
    }

    #[test]
    fn builtin_module_registry_resolves_registered_virtual_module_and_symbol() {
        let mut registry = BuiltinModuleRegistry::new();
        let handle = ModuleHandle(0xFFFF_0000_0000_0001);
        registry.register("Host_Virtual_Probe.DLL", handle, sample_resolver);

        let found = registry.find("host_virtual_probe.dll");
        assert_eq!(found.map(|e| e.handle), Some(handle));
        assert_eq!(
            registry.resolve_symbol(handle, SymbolLookup::Name("ProbePing")),
            Some(VirtualAddress::new(0x0000_7000_0000_1234))
        );
        assert_eq!(
            registry.resolve_symbol(handle, SymbolLookup::Name("Unknown")),
            None
        );
    }

    #[test]
    fn builtin_module_registry_extracts_basename_from_full_windows_and_unix_paths() {
        assert_eq!(
            extract_module_basename(r"D:\HSR\StarRail_Data\Plugins\x86_64\vulkan-1.dll"),
            "vulkan-1.dll"
        );
        assert_eq!(
            extract_module_basename("/tmp/pfx/drive_c/windows/system32/VULKAN-1.DLL"),
            "VULKAN-1.DLL"
        );
        assert_eq!(extract_module_basename("kernel32.dll"), "kernel32.dll");

        let mut registry = BuiltinModuleRegistry::new();
        let handle = ModuleHandle(0xFFFF_0000_0000_0008);
        registry.register("vulkan-1.dll", handle, sample_resolver);
        assert_eq!(
            registry
                .find_by_path_or_name(r"D:\HSR\StarRail_Data\Plugins\x86_64\VULKAN-1.DLL")
                .map(|entry| (entry.handle, entry.priority)),
            Some((handle, BuiltinPriority::OverrideDisk))
        );
    }

    #[test]
    fn builtin_module_registry_preserves_override_and_fallback_after_disk_priorities() {
        let mut registry = BuiltinModuleRegistry::new();
        let override_handle = ModuleHandle(0xFFFF_0000_0000_0023);
        let fallback_handle = ModuleHandle(0xFFFF_0000_0000_0027);
        registry.register_with_priority(
            "dinput8.dll",
            override_handle,
            sample_resolver,
            BuiltinPriority::OverrideDisk,
        );
        registry.register_with_priority(
            "VCRUNTIME140.DLL",
            fallback_handle,
            sample_resolver,
            BuiltinPriority::FallbackAfterDisk,
        );

        assert_eq!(
            registry.find("DINPUT8.DLL").map(|entry| (entry.handle, entry.priority)),
            Some((override_handle, BuiltinPriority::OverrideDisk))
        );
        assert_eq!(
            registry.find("vcruntime140.dll").map(|entry| (entry.handle, entry.priority)),
            Some((fallback_handle, BuiltinPriority::FallbackAfterDisk))
        );

        // Re-registrasi wajib memperbarui priority bila modul sama didaftarkan ulang.
        registry.register_with_priority(
            "vcruntime140.dll",
            fallback_handle,
            sample_resolver,
            BuiltinPriority::OverrideDisk,
        );
        assert_eq!(
            registry.find("vcruntime140.dll").map(|entry| entry.priority),
            Some(BuiltinPriority::OverrideDisk)
        );
    }

    #[test]
    fn builtin_module_registry_entries_exposes_all_registered_builtins() {
        let mut registry = BuiltinModuleRegistry::new();
        assert!(registry.entries().is_empty());
        let h1 = ModuleHandle(0xFFFF_0000_0000_0001);
        let h2 = ModuleHandle(0xFFFF_0000_0000_0002);
        registry.register("kernel32.dll", h1, sample_resolver);
        registry.register("ntdll.dll", h2, sample_resolver);
        assert_eq!(registry.entries().len(), 2);
        assert_eq!(registry.entries()[0].handle, h1);
        assert_eq!(registry.entries()[1].handle, h2);
    }
}
