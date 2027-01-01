// Copyright (c) budicuy by dolphin developer 2026
//! Manajemen proses anak (`CreateProcessW` + event `/dev/ntsync`) dan snapshot parent opt-in.

extern crate alloc;

use alloc::sync::Arc;
use core::sync::atomic::{AtomicI32, Ordering};
use smallvec::SmallVec;
use windows_runtime::core::compat_config::CompatOptions;
use windows_runtime::core::nt_types::ProcessObjectId;
use windows_runtime::sync::ntsync::{EventResetMode, InitialEventState, NtSyncBackend, NtSyncObjectId};
use windows_runtime::core::unicode::utf8_to_utf16le;

use crate::HostError;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::platform::syscall::{FileDescriptor, sys_wait4};

/// PID sintetis untuk emulasi proses induk opt-in (mis. `--emulate-parent-process=steam.exe`).
pub const SYNTHETIC_PARENT_PID: u32 = 4000;
/// Exit code Win32 saat proses anak masih berjalan (`STILL_ACTIVE`).
pub const STILL_ACTIVE_EXIT_CODE: u32 = 259;
/// Nilai `WNOHANG` untuk `wait4`.
const WNOHANG: i32 = 1;

/// StartupInfoWLayout - Struct ABI `STARTUPINFOW` Win64 (104 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartupInfoWLayout {
    /// Ukuran struct dalam byte (`104`).
    pub cb: u32,
    /// Padding penyelarasan 64-bit.
    pub padding0: u32,
    /// Direservasi (`0`).
    pub reserved: u64,
    /// Nama desktop (`0` / UTF-16LE pointer).
    pub desktop: u64,
    /// Judul konsol/window (`0` / UTF-16LE pointer).
    pub title: u64,
    /// Posisi X.
    pub x: u32,
    /// Posisi Y.
    pub y: u32,
    /// Lebar X.
    pub x_size: u32,
    /// Tinggi Y.
    pub y_size: u32,
    /// Lebar karakter konsol.
    pub x_count_chars: u32,
    /// Tinggi karakter konsol.
    pub y_count_chars: u32,
    /// Atribut warna konsol.
    pub fill_attribute: u32,
    /// Bitmask `STARTF_*`.
    pub flags: u32,
    /// Flag `SW_*`.
    pub show_window: u16,
    /// Direservasi (`0`).
    pub cb_reserved2: u16,
    /// Padding penyelarasan 64-bit.
    pub padding1: u32,
    /// Direservasi (`0`).
    pub reserved2: u64,
    /// Handle `stdin`.
    pub std_input: u64,
    /// Handle `stdout`.
    pub std_output: u64,
    /// Handle `stderr`.
    pub std_error: u64,
}

const _: () = assert!(core::mem::size_of::<StartupInfoWLayout>() == 104);
const _: () = assert!(core::mem::offset_of!(StartupInfoWLayout, flags) == 60);
const _: () = assert!(core::mem::offset_of!(StartupInfoWLayout, std_input) == 80);

/// ProcessInformationLayout - Struct ABI `PROCESS_INFORMATION` Win64 (24 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessInformationLayout {
    /// Handle proses anak.
    pub process_handle: u64,
    /// Handle thread utama proses anak.
    pub thread_handle: u64,
    /// ID proses anak (`DWORD`).
    pub process_id: u32,
    /// ID thread utama anak (`DWORD`).
    pub thread_id: u32,
}

const _: () = assert!(core::mem::size_of::<ProcessInformationLayout>() == 24);
const _: () = assert!(core::mem::offset_of!(ProcessInformationLayout, process_id) == 16);

/// ProcessEntry32WLayout - Struct ABI `PROCESSENTRY32W` Win64 (568 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessEntry32WLayout {
    /// Ukuran struct dalam byte (`568`).
    pub dw_size: u32,
    /// Tidak dipakai (`0`).
    pub cnt_usage: u32,
    /// ID proses (`DWORD`).
    pub th32_process_id: u32,
    /// Padding penyelarasan 64-bit.
    pub padding0: u32,
    /// Heap ID default (`0`).
    pub th32_default_heap_id: u64,
    /// Module ID (`0`).
    pub th32_module_id: u32,
    /// Jumlah thread (`1`).
    pub cnt_threads: u32,
    /// ID proses induk (`DWORD`).
    pub th32_parent_process_id: u32,
    /// Prioritas dasar (`8`).
    pub pc_pri_class_base: i32,
    /// Flag (`0`).
    pub dw_flags: u32,
    /// Nama executable UTF-16LE (`MAX_PATH = 260`).
    pub sz_exe_file: [u16; 260],
}

impl Default for ProcessEntry32WLayout {
    fn default() -> Self {
        Self {
            dw_size: 568,
            cnt_usage: 0,
            th32_process_id: 0,
            padding0: 0,
            th32_default_heap_id: 0,
            th32_module_id: 0,
            cnt_threads: 1,
            th32_parent_process_id: 0,
            pc_pri_class_base: 8,
            dw_flags: 0,
            sz_exe_file: [0u16; 260],
        }
    }
}

const _: () = assert!(core::mem::size_of::<ProcessEntry32WLayout>() == 568);
const _: () = assert!(core::mem::offset_of!(ProcessEntry32WLayout, th32_parent_process_id) == 32);
const _: () = assert!(core::mem::offset_of!(ProcessEntry32WLayout, sz_exe_file) == 44);

/// ModuleEntry32WLayout - Struct ABI `MODULEENTRY32W` Win64 (1080 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleEntry32WLayout {
    /// Ukuran struct (`1080`).
    pub dw_size: u32,
    /// Tidak dipakai (`1`).
    pub th32_module_id: u32,
    /// ID proses pemilik.
    pub th32_process_id: u32,
    /// Jumlah referensi global (`1`).
    pub glblcnt_usage: u32,
    /// Jumlah referensi proses.
    pub proccnt_usage: u32,
    /// Padding penyelarasan 64-bit.
    pub padding0: u32,
    /// Basis alamat modul.
    pub mod_base_addr: u64,
    /// Ukuran image virtual.
    pub mod_base_size: u32,
    /// Padding penyelarasan 64-bit.
    pub padding1: u32,
    /// Handle modul (`HMODULE`).
    pub h_module: u64,
    /// Nama modul (`MAX_MODULE_NAME32 + 1 = 256`).
    pub sz_module: [u16; 256],
    /// Path lengkap modul (`MAX_PATH = 260`).
    pub sz_exe_path: [u16; 260],
}

impl Default for ModuleEntry32WLayout {
    fn default() -> Self {
        Self {
            dw_size: 1080,
            th32_module_id: 1,
            th32_process_id: 0,
            glblcnt_usage: 1,
            proccnt_usage: 1,
            padding0: 0,
            mod_base_addr: 0,
            mod_base_size: 0,
            padding1: 0,
            h_module: 0,
            sz_module: [0u16; 256],
            sz_exe_path: [0u16; 260],
        }
    }
}

const _: () = assert!(core::mem::size_of::<ModuleEntry32WLayout>() == 1080);
const _: () = assert!(core::mem::offset_of!(ModuleEntry32WLayout, sz_module) == 48);
const _: () = assert!(core::mem::offset_of!(ModuleEntry32WLayout, sz_exe_path) == 560);

/// ThreadEntry32Layout - Struct ABI `THREADENTRY32` Win64 (28 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadEntry32Layout {
    /// Ukuran struct (`28`).
    pub dw_size: u32,
    /// Tidak dipakai (`0`).
    pub cnt_usage: u32,
    /// ID thread.
    pub th32_thread_id: u32,
    /// ID proses pemilik thread.
    pub th32_owner_process_id: u32,
    /// Prioritas dasar (`8`).
    pub tp_base_pri: i32,
    /// Delta prioritas (`0`).
    pub tp_delta_pri: i32,
    /// Flag (`0`).
    pub dw_flags: u32,
}

const _: () = assert!(core::mem::size_of::<ThreadEntry32Layout>() == 28);

/// UnicodeStringLayout - Struct ABI `UNICODE_STRING` Win64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnicodeStringLayout {
    /// Panjang string dalam byte (tanpa null).
    pub length: u16,
    /// Kapasitas buffer dalam byte.
    pub maximum_length: u16,
    /// Padding penyelarasan 64-bit.
    pub padding0: u32,
    /// Alamat buffer UTF-16LE.
    pub buffer: u64,
}

const _: () = assert!(core::mem::size_of::<UnicodeStringLayout>() == 16);
const _: () = assert!(core::mem::offset_of!(UnicodeStringLayout, buffer) == 8);

/// SystemProcessInformationLayout - Header `SYSTEM_PROCESS_INFORMATION` Win64 (256 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemProcessInformationLayout {
    /// Offset byte ke entri berikutnya (`0` pada entri terakhir).
    pub next_entry_offset: u32,
    /// Jumlah thread dalam proses.
    pub number_of_threads: u32,
    /// Counter kernel cadangan.
    pub reserved_counters: [u64; 6],
    /// `ImageName` (`UNICODE_STRING` di offset `56`).
    pub image_name: UnicodeStringLayout,
    /// Prioritas dasar.
    pub base_priority: i32,
    /// Padding penyelarasan 64-bit.
    pub padding0: u32,
    /// `UniqueProcessId` (offset `80`).
    pub unique_process_id: u64,
    /// `InheritedFromUniqueProcessId` (offset `88`).
    pub inherited_from_unique_process_id: u64,
    /// Jumlah handle terbuka.
    pub handle_count: u32,
    /// ID sesi.
    pub session_id: u32,
    /// Padding tail ABI 256 byte.
    pub reserved_tail: [u64; 19],
}

const _: () = assert!(core::mem::size_of::<SystemProcessInformationLayout>() == 256);
const _: () = assert!(core::mem::offset_of!(SystemProcessInformationLayout, image_name) == 56);
const _: () = assert!(core::mem::offset_of!(SystemProcessInformationLayout, unique_process_id) == 80);
const _: () = assert!(
    core::mem::offset_of!(SystemProcessInformationLayout, inherited_from_unique_process_id) == 88
);

/// ChildExitShared - State bersama yang aman terhadap `CloseHandle` dini maupun double-wait.
///
/// Menutup `done_event_fd` otomatis ketika pemilik terakhir (`ProcessManager` atau monitor thread)
/// melepas `Arc`, sehingga early `CloseHandle` tidak pernah membocorkan fd maupun memicu UAF.
#[derive(Debug)]
pub struct ChildExitShared {
    /// Kode keluar proses anak (`-1` selama masih aktif).
    pub exit_code: AtomicI32,
    /// File descriptor event manual-reset `/dev/ntsync`.
    pub done_event_fd: FileDescriptor,
}

impl Drop for ChildExitShared {
    fn drop(&mut self) {
        if self.done_event_fd.as_raw() >= 0 {
            let _ = crate::platform::syscall::sys_close(self.done_event_fd);
        }
    }
}

/// ProcessSpawnRequest - Permintaan peluncuran proses anak dari `CreateProcessW`.
pub struct ProcessSpawnRequest<'a> {
    /// Path Linux executable target (tanpa byte null wajib).
    pub executable_host_path: &'a [u8],
    /// Baris perintah Windows UTF-8 lengkap.
    pub command_line_utf8: &'a str,
    /// Direktori kerja host opsional.
    pub current_dir_host_path: Option<&'a [u8]>,
    /// File descriptor `/dev/ntsync` induk untuk diwariskan ke seluruh pohon proses.
    pub ntsync_device_fd: Option<FileDescriptor>,
    /// Daftar handle eksplisit untuk diwariskan pada nomor `HANDLE` Win64 yang sama.
    pub inherited_handles: &'a [crate::ipc::handle_passing::InheritedHandleSpec],
}

/// SpawnedProcessInfo - Informasi hasil peluncuran proses anak OS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnedProcessInfo {
    /// PID OS proses anak.
    pub child_pid: u32,
}

/// ProcessSpawner - Hook peluncuran proses anak yang dapat disuntikkan runner.
pub trait ProcessSpawner: Send + Sync {
    /// owns_wait_reap - Mengembalikan `true` bila spawner memiliki monitor thread `waitpid` sendiri.
    ///
    /// Bila `true`, `ProcessManager::get_exit_code` tidak akan memanggil `sys_wait4` paralel
    /// agar tidak terjadi race `ECHILD` yang menimpa exit code.
    fn owns_wait_reap(&self) -> bool {
        false
    }

    /// spawn_child - Meluncurkan proses anak dan men-signal `shared.done_event_fd` saat selesai.
    ///
    /// # Parameters
    /// - `request`: Path executable, command line, dan direktori kerja.
    /// - `shared`: State bersama berisi slot exit code dan fd event `/dev/ntsync`.
    ///
    /// # Returns
    /// `SpawnedProcessInfo` berisi PID proses anak.
    ///
    /// # Errors
    /// Mengembalikan `HostError` bila peluncuran gagal.
    fn spawn_child(
        &self,
        request: &ProcessSpawnRequest<'_>,
        shared: Arc<ChildExitShared>,
    ) -> Result<SpawnedProcessInfo, HostError>;
}

/// ProcessSnapshotItem - Satu entri ringkas proses untuk `Toolhelp32` & `NtQuerySystemInformation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessSnapshotItem {
    /// PID proses.
    pub pid: u32,
    /// PID proses induk (`SYNTHETIC_PARENT_PID` bila emulasi opt-in aktif).
    pub parent_pid: u32,
    /// Nama executable ASCII/UTF-8 (mis. `"steam.exe"` atau `"app.exe"`).
    pub exe_name: SmallVec<[u8; 64]>,
}

impl ProcessSnapshotItem {
    /// exe_name_str - Mengembalikan nama executable sebagai `&str`.
    pub fn exe_name_str(&self) -> &str {
        core::str::from_utf8(&self.exe_name).unwrap_or("")
    }
}

struct ChildProcessRecord {
    id: ProcessObjectId,
    pid: u32,
    event_id: NtSyncObjectId,
    shared: Arc<ChildExitShared>,
    ref_count: u32,
    spawner_owns_reap: bool,
}

/// ProcessManager - Pengelola handle proses anak, spawner pluggable, dan emulasi parent opt-in.
pub struct ProcessManager {
    compat: CompatOptions,
    real_parent_pid: Option<u32>,
    spawner: Option<&'static dyn ProcessSpawner>,
    next_id: u32,
    children: SmallVec<[ChildProcessRecord; 8]>,
}

impl ProcessManager {
    /// new - Membuat `ProcessManager` baru dengan opsi kompatibilitas generik.
    pub fn new(compat: CompatOptions) -> Self {
        Self {
            compat,
            real_parent_pid: None,
            spawner: None,
            next_id: 1,
            children: SmallVec::new(),
        }
    }

    /// compat_options - Mengembalikan referensi ke `CompatOptions` aktif.
    pub fn compat_options(&self) -> &CompatOptions {
        &self.compat
    }

    /// set_real_parent_pid - Mencatat PID induk OS nyata (mis. dari `WIN64_PARENT_PID`).
    pub fn set_real_parent_pid(&mut self, ppid: Option<u32>) {
        self.real_parent_pid = ppid;
    }

    /// effective_parent_pid - Mengembalikan PID proses induk aktif (nyata, sintetis opt-in, atau `0`).
    pub fn effective_parent_pid(&self) -> u32 {
        if let Some(ppid) = self.real_parent_pid
            && ppid != 0
        {
            return ppid;
        }
        if self.compat.parent_process_str().is_some() {
            SYNTHETIC_PARENT_PID
        } else {
            0
        }
    }

    /// set_spawner - Memasang implementasi `ProcessSpawner` kustom (mis. `PosixProcessSpawner`).
    pub fn set_spawner(&mut self, spawner: Option<&'static dyn ProcessSpawner>) {
        self.spawner = spawner;
    }

    /// spawn_child - Membuat event manual-reset `/dev/ntsync` lalu meluncurkan proses anak dengan `ref_count = 1`.
    pub fn spawn_child(
        &mut self,
        ntsync: &mut LinuxNtSyncDevice,
        request: &ProcessSpawnRequest<'_>,
    ) -> Result<(ProcessObjectId, u32), HostError> {
        self.spawn_child_with_refs(ntsync, request, 1)
    }

    /// spawn_child_with_refs - Meluncurkan proses anak dengan jumlah handle awal eksplisit (mis. `2` untuk `hProcess` + `hThread`).
    pub fn spawn_child_with_refs(
        &mut self,
        ntsync: &mut LinuxNtSyncDevice,
        request: &ProcessSpawnRequest<'_>,
        initial_refs: u32,
    ) -> Result<(ProcessObjectId, u32), HostError> {
        let spawner = self
            .spawner
            .ok_or(HostError::IoError("no ProcessSpawner configured"))?;
        let event_id = ntsync
            .create_event(EventResetMode::Manual, InitialEventState::Nonsignaled)
            .map_err(|_| HostError::IoError("failed to create child process NTSync event"))?;
        let event_fd = FileDescriptor::from_raw(i32::try_from(event_id.0).unwrap_or(-1));
        let shared = Arc::new(ChildExitShared {
            exit_code: AtomicI32::new(-1),
            done_event_fd: event_fd,
        });
        let spawned = match spawner.spawn_child(request, Arc::clone(&shared)) {
            Ok(info) => info,
            Err(err) => {
                // `ChildExitShared::drop` menutup `done_event_fd` tepat satu kali (tanpa double-close).
                return Err(err);
            }
        };
        let id = ProcessObjectId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.children.push(ChildProcessRecord {
            id,
            pid: spawned.child_pid,
            event_id,
            shared,
            ref_count: initial_refs.max(1),
            spawner_owns_reap: spawner.owns_wait_reap(),
        });
        Ok((id, spawned.child_pid))
    }

    /// ntsync_event_for - Mengembalikan ID event `/dev/ntsync` untuk `WaitForSingleObject`/`Multiple`.
    pub fn ntsync_event_for(&self, id: ProcessObjectId) -> Option<NtSyncObjectId> {
        self.children
            .iter()
            .find(|rec| rec.id == id)
            .map(|rec| rec.event_id)
    }

    /// pid_for - Mengembalikan PID OS proses anak untuk `AssignProcessToJobObject`.
    pub fn pid_for(&self, id: ProcessObjectId) -> Option<u32> {
        self.children
            .iter()
            .find(|rec| rec.id == id)
            .map(|rec| rec.pid)
    }

    /// find_id_by_pid - Mencari `ProcessObjectId` proses anak berdasarkan PID OS.
    ///
    /// # Parameters
    /// - `pid`: PID OS Linux dari proses anak target.
    ///
    /// # Returns
    /// `Some(ProcessObjectId)` bila PID tercatat sebagai proses anak aktif, `None` bila tidak.
    pub fn find_id_by_pid(&self, pid: u32) -> Option<ProcessObjectId> {
        self.children
            .iter()
            .find(|rec| rec.pid == pid)
            .map(|rec| rec.id)
    }

    /// get_exit_code - Mengembalikan exit code proses anak (`STILL_ACTIVE_EXIT_CODE` bila belum selesai).
    pub fn get_exit_code(&self, id: ProcessObjectId) -> Option<u32> {
        let rec = self.children.iter().find(|r| r.id == id)?;
        let current = rec.shared.exit_code.load(Ordering::Acquire);
        if current >= 0 {
            return u32::try_from(current).ok();
        }
        // Hanya poll `sys_wait4` bila spawner tidak memiliki monitor thread sendiri.
        if !rec.spawner_owns_reap
            && let Ok(pid_i32) = i32::try_from(rec.pid)
        {
            let mut status = 0i32;
            if let Ok(done_pid) = sys_wait4(pid_i32, &mut status, WNOHANG)
                && done_pid == pid_i32
            {
                let decoded = if (status & 0x7F) == 0 {
                    (status >> 8) & 0xFF
                } else {
                    128 + (status & 0x7F)
                };
                let _ = rec.shared.exit_code.compare_exchange(
                    -1,
                    decoded,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
                let _ = LinuxNtSyncDevice::set_event_raw_fd(rec.shared.done_event_fd);
                let published = rec.shared.exit_code.load(Ordering::Acquire);
                return u32::try_from(published.max(0)).ok();
            }
        }
        Some(STILL_ACTIVE_EXIT_CODE)
    }

    /// retain_handle - Menambah refcount record proses anak untuk duplikasi handle.
    ///
    /// # Parameters
    /// - `id`: Identifier objek proses anak.
    ///
    /// # Returns
    /// `true` bila record ditemukan dan refcount bertambah tanpa overflow.
    pub fn retain_handle(&mut self, id: ProcessObjectId) -> bool {
        let Some(rec) = self.children.iter_mut().find(|rec| rec.id == id) else {
            return false;
        };
        let Some(next) = rec.ref_count.checked_add(1) else {
            return false;
        };
        rec.ref_count = next;
        true
    }

    /// release_handle - Mengurangi refcount dan melepas record proses anak saat mencapai `0`.
    pub fn release_handle(&mut self, id: ProcessObjectId, _ntsync: &mut LinuxNtSyncDevice) {
        if let Some(pos) = self.children.iter().position(|rec| rec.id == id) {
            if self.children[pos].ref_count > 1 {
                self.children[pos].ref_count -= 1;
                return;
            }
            let _rec = self.children.remove(pos);
            // `ChildExitShared::drop` menutup `done_event_fd` tepat saat `Arc` terakhir dilepas.
        }
    }

    /// build_process_snapshot - Membangun daftar proses untuk `Toolhelp32` & `NtQuerySystemInformation`.
    pub fn build_process_snapshot(
        &self,
        current_pid: u32,
        current_exe_name: &str,
    ) -> SmallVec<[ProcessSnapshotItem; 4]> {
        let mut items: SmallVec<[ProcessSnapshotItem; 4]> = SmallVec::new();
        let ipc_root = crate::ipc::namespace::active_ipc_root();
        let live = if !ipc_root.is_empty() {
            crate::ipc::process_registry::list_live_processes(&ipc_root)
        } else {
            alloc::vec::Vec::new()
        };
        let mut saw_self = false;
        for rec in &live {
            if rec.pid == current_pid {
                saw_self = true;
            }
            let mut name_buf = SmallVec::<[u8; 64]>::new();
            name_buf.extend_from_slice(rec.exe_basename_str().as_bytes());
            items.push(ProcessSnapshotItem {
                pid: rec.pid,
                parent_pid: rec.ppid,
                exe_name: name_buf,
            });
        }
        let has_synthetic_parent = if let Some(parent_name) = self.compat.parent_process_str() {
            if !items.iter().any(|it| it.pid == SYNTHETIC_PARENT_PID) {
                let mut name_buf = SmallVec::<[u8; 64]>::new();
                name_buf.extend_from_slice(parent_name.as_bytes());
                items.insert(
                    0,
                    ProcessSnapshotItem {
                        pid: SYNTHETIC_PARENT_PID,
                        parent_pid: 0,
                        exe_name: name_buf,
                    },
                );
            }
            true
        } else {
            false
        };
        if !saw_self {
            let parent_pid = if let Some(ppid) = self.real_parent_pid
                && ppid != 0
            {
                ppid
            } else if has_synthetic_parent {
                SYNTHETIC_PARENT_PID
            } else {
                0
            };
            let mut self_name = SmallVec::<[u8; 64]>::new();
            self_name.extend_from_slice(current_exe_name.as_bytes());
            items.push(ProcessSnapshotItem {
                pid: current_pid,
                parent_pid,
                exe_name: self_name,
            });
        }
        items
    }

    /// write_system_process_information - Menulis rangkaian struct `SYSTEM_PROCESS_INFORMATION` ke buffer guest.
    pub fn write_system_process_information(
        &self,
        current_pid: u32,
        current_exe_name: &str,
        out_buf: &mut [u8],
    ) -> Result<usize, usize> {
        let snap = self.build_process_snapshot(current_pid, current_exe_name);
        let header_size = core::mem::size_of::<SystemProcessInformationLayout>();
        const THREAD_INFO_SIZE: usize = 80; // sizeof(SYSTEM_THREAD_INFORMATION) pada x64
        let body_size = header_size.saturating_add(THREAD_INFO_SIZE);
        let mut total_needed = 0usize;
        let mut utf16_names: SmallVec<[SmallVec<[u16; 64]>; 4]> = SmallVec::new();
        for item in &snap {
            let wide = utf8_to_utf16le(item.exe_name_str());
            let name_bytes = (wide.len().saturating_add(1)).saturating_mul(2);
            let stride = (body_size.saturating_add(name_bytes) + 7) & !7;
            total_needed = total_needed.saturating_add(stride);
            let mut copy = SmallVec::<[u16; 64]>::new();
            copy.extend_from_slice(&wide);
            utf16_names.push(copy);
        }
        if out_buf.len() < total_needed {
            return Err(total_needed);
        }

        let base_addr = out_buf.as_ptr().addr();
        let mut cursor = 0usize;
        for (idx, item) in snap.iter().enumerate() {
            let wide = &utf16_names[idx];
            let name_bytes = (wide.len().saturating_add(1)).saturating_mul(2);
            let stride = (body_size.saturating_add(name_bytes) + 7) & !7;
            let next_offset = if idx + 1 == snap.len() {
                0u32
            } else {
                u32::try_from(stride).unwrap_or(0)
            };
            let str_addr = u64::try_from(base_addr.saturating_add(cursor).saturating_add(body_size))
                .unwrap_or(0);
            let byte_len = u16::try_from(wide.len().saturating_mul(2)).unwrap_or(0);
            let max_len = byte_len.saturating_add(2);
            let entry = SystemProcessInformationLayout {
                next_entry_offset: next_offset,
                number_of_threads: 1,
                reserved_counters: [0u64; 6],
                image_name: UnicodeStringLayout {
                    length: byte_len,
                    maximum_length: max_len,
                    padding0: 0,
                    buffer: str_addr,
                },
                base_priority: 8,
                padding0: 0,
                unique_process_id: u64::from(item.pid),
                inherited_from_unique_process_id: u64::from(item.parent_pid),
                handle_count: 8,
                session_id: 1,
                reserved_tail: [0u64; 19],
            };
            // SAFETY: `cursor + body_size <= total_needed <= out_buf.len()`.
            unsafe {
                core::ptr::copy_nonoverlapping(
                    core::ptr::from_ref(&entry).cast::<u8>(),
                    out_buf.as_mut_ptr().add(cursor),
                    header_size,
                );
                let ti_ptr = out_buf.as_mut_ptr().add(cursor + header_size);
                core::ptr::write_bytes(ti_ptr, 0, THREAD_INFO_SIZE);
                ti_ptr.add(0x28).cast::<u64>().write_unaligned(u64::from(item.pid));
                ti_ptr.add(0x30).cast::<u64>().write_unaligned(u64::from(item.pid));
                ti_ptr.add(0x38).cast::<u32>().write_unaligned(8);
                ti_ptr.add(0x3C).cast::<u32>().write_unaligned(8);
            }
            let str_off = cursor.saturating_add(body_size);
            for (ch_idx, unit) in wide.iter().enumerate() {
                let b = unit.to_le_bytes();
                let pos = str_off + ch_idx * 2;
                out_buf[pos] = b[0];
                out_buf[pos + 1] = b[1];
            }
            let term_pos = str_off + wide.len() * 2;
            out_buf[term_pos] = 0;
            out_buf[term_pos + 1] = 0;
            cursor = cursor.saturating_add(stride);
        }
        Ok(total_needed)
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use core::sync::atomic::Ordering;
    use smallvec::SmallVec;
    use windows_runtime::core::compat_config::CompatOptions;

    use super::*;
    use crate::platform::ntsync_device::LinuxNtSyncDevice;

    struct FakeSpawner;

    impl ProcessSpawner for FakeSpawner {
        fn spawn_child(
            &self,
            _request: &ProcessSpawnRequest<'_>,
            shared: Arc<ChildExitShared>,
        ) -> Result<SpawnedProcessInfo, HostError> {
            shared.exit_code.store(42, Ordering::Release);
            let _ = LinuxNtSyncDevice::set_event_raw_fd(shared.done_event_fd);
            Ok(SpawnedProcessInfo { child_pid: 9999 })
        }
    }

    #[test]
    fn process_manager_snapshot_injects_parent_only_when_opt_in_enabled() {
        let mgr_plain = ProcessManager::new(CompatOptions::default());
        let plain = mgr_plain.build_process_snapshot(1234, "app.exe");
        assert_eq!(plain.len(), 1);
        assert_eq!(plain[0].pid, 1234);
        assert_eq!(plain[0].parent_pid, 0);

        let mut parent = SmallVec::<[u8; 64]>::new();
        parent.extend_from_slice(b"steam.exe");
        let opts = CompatOptions {
            parent_process_name: Some(parent),
            ..CompatOptions::default()
        };
        let mgr_opt = ProcessManager::new(opts);
        let snap = mgr_opt.build_process_snapshot(1234, "app.exe");
        assert_eq!(snap.len(), 2);
        assert_eq!(snap[0].pid, SYNTHETIC_PARENT_PID);
        assert_eq!(snap[0].exe_name_str(), "steam.exe");
        assert_eq!(snap[1].pid, 1234);
        assert_eq!(snap[1].parent_pid, SYNTHETIC_PARENT_PID);

        let mut sys_buf = [0u8; 1024];
        let written = match mgr_opt.write_system_process_information(1234, "app.exe", &mut sys_buf)
        {
            Ok(n) => n,
            Err(err) => panic!("expected SystemProcessInformation buffer write: {err:?}"),
        };
        assert!(written >= core::mem::size_of::<SystemProcessInformationLayout>() * 2);
        let next_off = u32::from_le_bytes([sys_buf[0], sys_buf[1], sys_buf[2], sys_buf[3]]) as usize;
        assert!(next_off >= core::mem::size_of::<SystemProcessInformationLayout>());
        let second_parent_pid = u64::from_le_bytes([
            sys_buf[next_off + 88],
            sys_buf[next_off + 89],
            sys_buf[next_off + 90],
            sys_buf[next_off + 91],
            sys_buf[next_off + 92],
            sys_buf[next_off + 93],
            sys_buf[next_off + 94],
            sys_buf[next_off + 95],
        ]);
        assert_eq!(second_parent_pid, u64::from(SYNTHETIC_PARENT_PID));
    }

    #[test]
    fn process_manager_child_ntsync_wait_exit_code_and_early_close_are_safe() {
        let Ok(mut ntsync) = LinuxNtSyncDevice::open() else {
            panic!("expected /dev/ntsync available");
        };
        let mut mgr = ProcessManager::new(CompatOptions::default());
        static FAKE_SPAWNER: FakeSpawner = FakeSpawner;
        mgr.set_spawner(Some(&FAKE_SPAWNER));

        let req = ProcessSpawnRequest {
            executable_host_path: b"/tmp/child.exe",
            command_line_utf8: "D:\\child.exe",
            current_dir_host_path: None,
            ntsync_device_fd: None,
            inherited_handles: &[],
        };
        let (proc_id, pid) = match mgr.spawn_child(&mut ntsync, &req) {
            Ok(pair) => pair,
            Err(err) => panic!("expected fake spawn: {err:?}"),
        };
        assert_eq!(pid, 9999);
        let Some(event_id) = mgr.ntsync_event_for(proc_id) else {
            panic!("expected child NTSync event");
        };
        assert_eq!(
            ntsync.wait_single(event_id, 1000),
            Ok(windows_runtime::sync::ntsync::NtSyncWaitOutcome::Signaled)
        );
        assert_eq!(
            ntsync.wait_single(event_id, 0),
            Ok(windows_runtime::sync::ntsync::NtSyncWaitOutcome::Signaled)
        );
        assert_eq!(mgr.get_exit_code(proc_id), Some(42));
        mgr.release_handle(proc_id, &mut ntsync);
        mgr.release_handle(proc_id, &mut ntsync);
        assert_eq!(mgr.get_exit_code(proc_id), None);
    }

    struct FailingSpawner;
    impl ProcessSpawner for FailingSpawner {
        fn spawn_child(
            &self,
            _request: &ProcessSpawnRequest<'_>,
            _shared: Arc<ChildExitShared>,
        ) -> Result<SpawnedProcessInfo, HostError> {
            Err(HostError::IoError("intentional spawn failure"))
        }
    }

    #[test]
    fn process_manager_fix_pass_refcount_and_single_close_on_spawn_error() {
        let Ok(mut ntsync) = LinuxNtSyncDevice::open() else {
            panic!("expected /dev/ntsync");
        };
        let mut mgr = ProcessManager::new(CompatOptions::default());
        static FAIL_SPAWNER: FailingSpawner = FailingSpawner;
        mgr.set_spawner(Some(&FAIL_SPAWNER));
        let req = ProcessSpawnRequest {
            executable_host_path: b"/tmp/nope.exe",
            command_line_utf8: "D:\\nope.exe",
            current_dir_host_path: None,
            ntsync_device_fd: None,
            inherited_handles: &[],
        };
        // Critical #2: Must not double-close done_event_fd when spawner returns Err.
        assert!(mgr.spawn_child(&mut ntsync, &req).is_err());

        // Critical #1: Refcount 2 lets hThread close independently without invalidating hProcess.
        static FAKE_SPAWNER: FakeSpawner = FakeSpawner;
        mgr.set_spawner(Some(&FAKE_SPAWNER));
        let (proc_id, _) = match mgr.spawn_child_with_refs(&mut ntsync, &req, 2) {
            Ok(pair) => pair,
            Err(err) => panic!("expected spawn: {err:?}"),
        };
        mgr.release_handle(proc_id, &mut ntsync);
        assert_eq!(mgr.get_exit_code(proc_id), Some(42));
        assert!(mgr.ntsync_event_for(proc_id).is_some());
        mgr.release_handle(proc_id, &mut ntsync);
        assert_eq!(mgr.get_exit_code(proc_id), None);
    }
}
