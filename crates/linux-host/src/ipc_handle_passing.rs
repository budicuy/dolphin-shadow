// Copyright (c) budicuy by dolphin developer 2026
//! Serialisasi pewarisan handle lintas `exec`, remapping fd bebas bentrok, dan helper `SCM_RIGHTS`.

extern crate alloc;

use alloc::string::String;
use core::fmt::Write as _;
use smallvec::SmallVec;

use crate::syscall::FileDescriptor;

/// InheritedHandleKind - Jenis objek kernel yang dapat diwariskan lintas `exec` atau `SCM_RIGHTS`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InheritedHandleKind {
    /// Berkas reguler atau pipe anonim (`HandleEntry::File`).
    File = 1,
    /// Named pipe `AF_UNIX` yang sudah terhubung (`HandleEntry::NamedPipe`).
    NamedPipe = 2,
    /// Pemetaan memori bernama atau anonim `memfd` (`HandleEntry::FileMapping`).
    FileMapping = 3,
    /// Event sinkronisasi `/dev/ntsync`.
    NtSyncEvent = 4,
    /// Mutex sinkronisasi `/dev/ntsync`.
    NtSyncMutex = 5,
    /// Semaphore sinkronisasi `/dev/ntsync`.
    NtSyncSemaphore = 6,
}

impl InheritedHandleKind {
    /// from_u32 - Mengonversi tag numerik biner/teks kembali menjadi `InheritedHandleKind`.
    pub const fn from_u32(value: u32) -> Option<Self> {
        match value {
            1 => Some(Self::File),
            2 => Some(Self::NamedPipe),
            3 => Some(Self::FileMapping),
            4 => Some(Self::NtSyncEvent),
            5 => Some(Self::NtSyncMutex),
            6 => Some(Self::NtSyncSemaphore),
            _ => None,
        }
    }
}

/// InheritedHandleSpec - Satu entri handle Win32 beserta descriptor Linux dan metadata pewarisannya.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InheritedHandleSpec {
    /// Nilai `HANDLE` Win64 persis yang harus dipasang di proses anak.
    pub win32_handle: u64,
    /// Jenis objek kernel.
    pub kind: InheritedHandleKind,
    /// File descriptor Linux sumber (induk) atau tujuan (anak setelah remapping).
    pub fd: FileDescriptor,
    /// Metadata spesifik jenis (ukuran untuk `FileMapping`, `is_message_mode` untuk `NamedPipe`).
    pub meta: u64,
}

/// serialize_inherited_handles - Mengodekan daftar `InheritedHandleSpec` menjadi string env.
///
/// Format: `<handle_hex>:<kind_dec>:<fd_dec>:<meta_hex>,...`
///
/// # Parameters
/// - `specs`: Daftar handle yang akan dikirim lewat `WIN64_INHERITED_HANDLES`.
///
/// # Returns
/// String ASCII deterministik siap dioper ke proses anak.
pub fn serialize_inherited_handles(specs: &[InheritedHandleSpec]) -> String {
    let mut out = String::new();
    for (idx, spec) in specs.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{:x}:{}:{}:{:x}",
            spec.win32_handle,
            spec.kind as u32,
            spec.fd.as_raw(),
            spec.meta
        );
    }
    out
}

/// parse_inherited_handles - Mengurai nilai `WIN64_INHERITED_HANDLES` menjadi daftar spec.
///
/// Entri rusak atau dengan tag `kind` tidak dikenal diabaikan secara aman tanpa panic.
///
/// # Parameters
/// - `raw`: String ASCII dari environment variable `WIN64_INHERITED_HANDLES`.
///
/// # Returns
/// `SmallVec<[InheritedHandleSpec; 16]>` berisi entri valid.
pub fn parse_inherited_handles(raw: &str) -> SmallVec<[InheritedHandleSpec; 16]> {
    let mut out = SmallVec::new();
    if raw.is_empty() {
        return out;
    }
    for part in raw.split(',') {
        let mut fields = part.split(':');
        let (Some(h_s), Some(k_s), Some(fd_s), Some(m_s), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            continue;
        };
        let Ok(win32_handle) = u64::from_str_radix(h_s, 16) else {
            continue;
        };
        let Ok(kind_num) = k_s.parse::<u32>() else {
            continue;
        };
        let Some(kind) = InheritedHandleKind::from_u32(kind_num) else {
            continue;
        };
        let Ok(fd_raw) = fd_s.parse::<i32>() else {
            continue;
        };
        if fd_raw < 0 {
            continue;
        }
        let Ok(meta) = u64::from_str_radix(m_s, 16) else {
            continue;
        };
        out.push(InheritedHandleSpec {
            win32_handle,
            kind,
            fd: FileDescriptor::from_raw(fd_raw),
            meta,
        });
    }
    out
}

/// plan_pre_exec_fd_remap - Merencanakan nomor fd tujuan bebas bentrok untuk `pre_exec`.
///
/// Seluruh fd tujuan dialokasikan mulai di atas `max(10, max_source_fd + 1)` sehingga `dup2`
/// di dalam `pre_exec` tidak pernah menimpa fd sumber lain yang belum disalin.
///
/// # Parameters
/// - `ntsync_fd`: Descriptor `/dev/ntsync` induk.
/// - `specs`: Daftar handle yang akan diwariskan ke child.
///
/// # Returns
/// Pasangan `(target_ntsync_fd, remapped_specs)` dengan nomor fd tujuan `>= 10` yang unik.
pub fn plan_pre_exec_fd_remap(
    ntsync_fd: FileDescriptor,
    specs: &[InheritedHandleSpec],
) -> (i32, SmallVec<[InheritedHandleSpec; 16]>) {
    let mut max_src = ntsync_fd.as_raw().max(0);
    for spec in specs {
        if spec.fd.as_raw() > max_src {
            max_src = spec.fd.as_raw();
        }
    }
    let mut next_fd = max_src.saturating_add(1).max(10);
    let target_ntsync = next_fd;
    next_fd = next_fd.saturating_add(1);

    let mut remapped = SmallVec::new();
    for spec in specs {
        remapped.push(InheritedHandleSpec {
            win32_handle: spec.win32_handle,
            kind: spec.kind,
            fd: FileDescriptor::from_raw(next_fd),
            meta: spec.meta,
        });
        next_fd = next_fd.saturating_add(1);
    }
    (target_ntsync, remapped)
}

#[cfg(test)]
mod tests {
    use super::{
        InheritedHandleKind, InheritedHandleSpec, parse_inherited_handles,
        plan_pre_exec_fd_remap, serialize_inherited_handles,
    };
    use crate::syscall::FileDescriptor;

    #[test]
    fn ipc_handle_passing_round_trips_specs_and_avoids_fd_collisions() {
        let specs = [
            InheritedHandleSpec {
                win32_handle: 0x0000_0004,
                kind: InheritedHandleKind::FileMapping,
                fd: FileDescriptor::from_raw(5),
                meta: 65536,
            },
            InheritedHandleSpec {
                win32_handle: 0x0001_0008,
                kind: InheritedHandleKind::NtSyncEvent,
                fd: FileDescriptor::from_raw(10),
                meta: 0,
            },
            InheritedHandleSpec {
                win32_handle: 0x0002_000C,
                kind: InheritedHandleKind::NamedPipe,
                fd: FileDescriptor::from_raw(11),
                meta: 1,
            },
            InheritedHandleSpec {
                win32_handle: 0x0000_0010,
                kind: InheritedHandleKind::File,
                fd: FileDescriptor::from_raw(12),
                meta: 0,
            },
        ];
        let encoded = serialize_inherited_handles(&specs);
        let decoded = parse_inherited_handles(&encoded);
        assert_eq!(decoded.as_slice(), &specs);

        // Input rusak wajib diabaikan tanpa panic.
        let garbage = parse_inherited_handles("bad,1:99:5:0,zzzz:1:5:0,4:1:5:0");
        assert_eq!(garbage.len(), 1);
        assert_eq!(garbage[0].win32_handle, 4);

        let (ntsync_target, remapped) =
            plan_pre_exec_fd_remap(FileDescriptor::from_raw(3), &specs);
        assert!(ntsync_target >= 10);
        let mut seen = smallvec::SmallVec::<[i32; 8]>::new();
        seen.push(ntsync_target);
        for item in &remapped {
            assert!(item.fd.as_raw() >= 10);
            assert!(!seen.contains(&item.fd.as_raw()));
            seen.push(item.fd.as_raw());
        }
    }
}
