// Copyright (c) budicuy by dolphin developer 2026
//! Namespace perangkat virtual (`\\.\*` / `\\?\*`) `#![no_std]` tanpa akses filesystem host.

use smallvec::SmallVec;

/// DeviceId - Newtype `#[repr(transparent)]` untuk identifikator perangkat virtual.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeviceId(pub u32);

const _: () = assert!(core::mem::size_of::<DeviceId>() == 4);

/// DeviceRecordView - Tampilan immutable satu perangkat virtual terdaftar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceRecordView<'a> {
    /// Identifikator perangkat.
    pub id: DeviceId,
    /// Nama perangkat kanonis (huruf kecil ASCII).
    pub name: &'a str,
    /// Nama service pemilik (huruf kecil ASCII), bila berasal dari Virtual SCM.
    pub owner_service: Option<&'a str>,
    /// Jumlah handle terbuka yang merujuk perangkat ini.
    pub open_refs: u32,
}

#[derive(Clone, Debug)]
struct DeviceEntry {
    id: DeviceId,
    name: SmallVec<[u8; 64]>,
    owner_service: Option<SmallVec<[u8; 64]>>,
    open_refs: u32,
    pending_remove: bool,
}

/// DeviceNamespace - Registri in-process perangkat virtual `\\.\<nama>`.
#[derive(Clone, Debug, Default)]
pub struct DeviceNamespace {
    devices: SmallVec<[DeviceEntry; 8]>,
    next_id: u32,
}

fn lower_bytes(s: &str) -> SmallVec<[u8; 64]> {
    let mut out = SmallVec::new();
    for b in s.bytes() {
        out.push(b.to_ascii_lowercase());
    }
    out
}

/// parse_device_path - Mengekstrak nama perangkat dari path Win32 `\\.\<nama>` atau `\\?\<nama>`.
///
/// Menolak path kosong, path drive extended (`\\?\C:\...`), pemisah direktori tambahan
/// (`\` atau `/`), serta komponen traversal (`..`).
///
/// # Parameters
/// - `raw_path`: Path Win32 UTF-8 yang diterima dari `CreateFileA/W`.
///
/// # Returns
/// `Some(nama)` untuk path perangkat virtual valid, atau `None` untuk path filesystem biasa / tidak aman.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn parse_device_path(raw_path: &str) -> Option<&str> {
    let mut rest = raw_path
        .strip_prefix(r"\\.\")
        .or_else(|| raw_path.strip_prefix(r"\\?\"))?;
    // Beberapa pemanggil Win32 menumpuk prefiks lokal seperti `\\.\.\<nama>` (nested device namespace).
    while let Some(stripped) = rest
        .strip_prefix(r".\")
        .or_else(|| rest.strip_prefix(r"\\.\"))
        .or_else(|| rest.strip_prefix(r"\\?\"))
    {
        rest = stripped;
    }
    if rest.is_empty() || rest == "." || rest.contains("..") {
        return None;
    }
    if rest.contains('\\') || rest.contains('/') {
        return None;
    }
    // Tolak path volume/drive seperti `\\?\C:` atau `\\?\C:\foo`.
    let bytes = rest.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return None;
    }
    Some(rest)
}

impl DeviceNamespace {
    /// new - Membuat `DeviceNamespace` kosong inline-first.
    pub fn new() -> Self {
        Self::default()
    }

    /// register - Mendaftarkan perangkat virtual baru atau mengembalikan ID yang sudah ada.
    pub fn register(&mut self, device_name: &str, owner_service: Option<&str>) -> Option<DeviceId> {
        if device_name.is_empty()
            || device_name.contains('\\')
            || device_name.contains('/')
            || device_name.contains("..")
        {
            return None;
        }
        let lower = lower_bytes(device_name);
        if let Some(existing) = self.devices.iter_mut().find(|d| d.name == lower) {
            existing.pending_remove = false;
            return Some(existing.id);
        }
        let id = self.next_id.checked_add(1)?;
        self.next_id = id;
        let owner = owner_service.map(lower_bytes);
        self.devices.push(DeviceEntry {
            id: DeviceId(id),
            name: lower,
            owner_service: owner,
            open_refs: 0,
            pending_remove: false,
        });
        Some(DeviceId(id))
    }

    /// unregister_by_service - Menghapus atau menandai hapus perangkat milik satu service.
    pub fn unregister_by_service(&mut self, service_name: &str) {
        let lower = lower_bytes(service_name);
        let mut idx = 0usize;
        while idx < self.devices.len() {
            let owned = self.devices[idx]
                .owner_service
                .as_ref()
                .is_some_and(|o| *o == lower);
            if owned {
                if self.devices[idx].open_refs == 0 {
                    self.devices.swap_remove(idx);
                    continue;
                }
                self.devices[idx].pending_remove = true;
            }
            idx += 1;
        }
    }

    /// open - Membuka referensi baru ke perangkat virtual terdaftar (case-insensitive).
    pub fn open(&mut self, device_name: &str) -> Option<DeviceId> {
        let lower = lower_bytes(device_name);
        let entry = self
            .devices
            .iter_mut()
            .find(|d| d.name == lower && !d.pending_remove)?;
        entry.open_refs = entry.open_refs.checked_add(1)?;
        Some(entry.id)
    }

    /// close - Melepas satu referensi handle perangkat virtual dan menghapus jika tertunda.
    pub fn close(&mut self, id: DeviceId) -> bool {
        let Some(pos) = self.devices.iter().position(|d| d.id == id) else {
            return false;
        };
        if self.devices[pos].open_refs == 0 {
            return false;
        }
        self.devices[pos].open_refs -= 1;
        if self.devices[pos].open_refs == 0 && self.devices[pos].pending_remove {
            self.devices.swap_remove(pos);
        }
        true
    }

    /// get - Mengambil tampilan immutable perangkat berdasarkan `DeviceId`.
    pub fn get(&self, id: DeviceId) -> Option<DeviceRecordView<'_>> {
        let entry = self.devices.iter().find(|d| d.id == id)?;
        Some(DeviceRecordView {
            id: entry.id,
            name: core::str::from_utf8(&entry.name).ok()?,
            owner_service: entry
                .owner_service
                .as_ref()
                .and_then(|b| core::str::from_utf8(b).ok()),
            open_refs: entry.open_refs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_namespace_parse_rejects_dos_drive_and_traversal_and_tracks_open_refs() {
        assert_eq!(parse_device_path(r"\\.\MyDrv"), Some("MyDrv"));
        assert_eq!(parse_device_path(r"\\?\MyDrv"), Some("MyDrv"));
        assert_eq!(parse_device_path(r"\\?\C:\file.txt"), None);
        assert_eq!(parse_device_path(r"\\?\C:"), None);
        assert_eq!(parse_device_path(r"\\.\"), None);
        assert_eq!(parse_device_path(r"\\.\..\etc"), None);
        assert_eq!(parse_device_path(r"\\.\a\b"), None);
        assert_eq!(parse_device_path(r"C:\test"), None);

        let mut ns = DeviceNamespace::new();
        let Some(dev_id) = ns.register("TestSvcDev", Some("TestDrvSvc")) else {
            panic!("expected device registration");
        };
        assert_eq!(ns.open("testsvcdev"), Some(dev_id));
        assert_eq!(ns.open("unknown"), None);
        let Some(view) = ns.get(dev_id) else {
            panic!("expected device view");
        };
        assert_eq!(view.name, "testsvcdev");
        assert_eq!(view.owner_service, Some("testdrvsvc"));
        assert_eq!(view.open_refs, 1);

        // Unregister saat handle masih terbuka menunda penghapusan sampai `close`.
        ns.unregister_by_service("TESTDRVSVC");
        assert_eq!(ns.open("testsvcdev"), None);
        assert!(ns.get(dev_id).is_some());
        assert!(ns.close(dev_id));
        assert!(!ns.close(dev_id));
        assert!(ns.get(dev_id).is_none());
    }

    #[test]
    fn device_namespace_parse_strips_nested_win32_device_prefixes() {
        assert_eq!(parse_device_path(r"\\.\.\DriverDev"), Some("DriverDev"));
        assert_eq!(parse_device_path(r"\\?\.\DriverDev"), Some("DriverDev"));
        assert_eq!(parse_device_path(r"\\.\.\.\DriverDev"), Some("DriverDev"));
        assert_eq!(parse_device_path(r"\\.\.\"), None);
        assert_eq!(parse_device_path(r"\\.\.\C:\bad"), None);
        assert_eq!(parse_device_path(r"\\.\.\..\escape"), None);
    }
}
