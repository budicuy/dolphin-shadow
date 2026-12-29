// Copyright (c) budicuy by dolphin developer 2026
//! Virtual Service Control Manager (`ServiceTable`) `#![no_std]` tanpa daemon eksternal.

use smallvec::SmallVec;

use crate::core::nt_types::Win32Error;

/// Tag bit atas handle SCM agar mustahil bertabrakan dengan `HandleTable` kernel atau `ServiceHandle`.
const SCM_HANDLE_TAG: u64 = 0x534D_0000_0000_0000;
/// Tag bit atas handle service agar mustahil bertabrakan dengan `HandleTable` kernel atau `ServiceManagerHandle`.
const SVC_HANDLE_TAG: u64 = 0x5356_0000_0000_0000;
const HANDLE_TAG_MASK: u64 = 0xFFFF_0000_0000_0000;

/// Tipe service driver kernel Windows (`SERVICE_KERNEL_DRIVER`).
pub const SERVICE_KERNEL_DRIVER: u32 = 0x0000_0001;
/// Tipe service proses sendiri (`SERVICE_WIN32_OWN_PROCESS`).
pub const SERVICE_WIN32_OWN_PROCESS: u32 = 0x0000_0010;
/// Kode kontrol stop (`SERVICE_CONTROL_STOP`).
pub const SERVICE_CONTROL_STOP: u32 = 0x0000_0001;
/// Kode kontrol interrogate (`SERVICE_CONTROL_INTERROGATE`).
pub const SERVICE_CONTROL_INTERROGATE: u32 = 0x0000_0004;
/// Flag kontrol stop diterima (`SERVICE_ACCEPT_STOP`).
pub const SERVICE_ACCEPT_STOP: u32 = 0x0000_0001;
/// Nilai status Win32 `SERVICE_STOPPED`.
pub const SERVICE_STOPPED_VALUE: u32 = 0x0000_0001;
/// Nilai status Win32 `SERVICE_START_PENDING`.
pub const SERVICE_START_PENDING_VALUE: u32 = 0x0000_0002;
/// Nilai status Win32 `SERVICE_STOP_PENDING`.
pub const SERVICE_STOP_PENDING_VALUE: u32 = 0x0000_0003;
/// Nilai status Win32 `SERVICE_RUNNING`.
pub const SERVICE_RUNNING_VALUE: u32 = 0x0000_0004;

/// Nilai `dwStartType` `SERVICE_NO_CHANGE` (`0xFFFF_FFFF`).
pub const SERVICE_NO_CHANGE: u32 = 0xFFFF_FFFF;

/// ServiceManagerHandle - Newtype `#[repr(transparent)]` untuk handle `SC_HANDLE` manager.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServiceManagerHandle(pub u64);

const _: () = assert!(core::mem::size_of::<ServiceManagerHandle>() == 8);

/// ServiceHandle - Newtype `#[repr(transparent)]` untuk handle `SC_HANDLE` service individual.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ServiceHandle(pub u64);

const _: () = assert!(core::mem::size_of::<ServiceHandle>() == 8);

/// ServiceState - Status siklus hidup service pada `ServiceTable`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ServiceState {
    /// Service berhenti (`SERVICE_STOPPED = 1`).
    #[default]
    Stopped,
    /// Service sedang dalam proses start (`SERVICE_START_PENDING = 2`).
    StartPending,
    /// Service sedang berhenti (`SERVICE_STOP_PENDING = 3`).
    StopPending,
    /// Service berjalan aktif (`SERVICE_RUNNING = 4`).
    Running,
}

impl ServiceState {
    /// to_win32 - Mengembalikan nilai konstanta Win32 `dwCurrentState`.
    ///
    /// # Returns
    /// Nilai `u32` standar Win32 (`1..=4`).
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn to_win32(self) -> u32 {
        match self {
            Self::Stopped => SERVICE_STOPPED_VALUE,
            Self::StartPending => SERVICE_START_PENDING_VALUE,
            Self::StopPending => SERVICE_STOP_PENDING_VALUE,
            Self::Running => SERVICE_RUNNING_VALUE,
        }
    }
}

/// ServiceStatusLayout - Layout ABI `SERVICE_STATUS` Windows (`28` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceStatusLayout {
    /// Tipe service (`dwServiceType`).
    pub service_type: u32,
    /// Status berjalan (`dwCurrentState`).
    pub current_state: u32,
    /// Mask kode kontrol yang diterima (`dwControlsAccepted`).
    pub controls_accepted: u32,
    /// Kode exit Win32 (`dwWin32ExitCode`).
    pub win32_exit_code: u32,
    /// Kode exit spesifik service (`dwServiceSpecificExitCode`).
    pub service_specific_exit_code: u32,
    /// Nilai checkpoint operasi pending (`dwCheckPoint`).
    pub check_point: u32,
    /// Estimasi waktu tunggu milidetik (`dwWaitHint`).
    pub wait_hint: u32,
}

const _: () = assert!(core::mem::size_of::<ServiceStatusLayout>() == 28);
const _: () = assert!(core::mem::offset_of!(ServiceStatusLayout, current_state) == 4);
const _: () = assert!(core::mem::offset_of!(ServiceStatusLayout, wait_hint) == 24);

/// ServiceStatusProcessLayout - Layout ABI `SERVICE_STATUS_PROCESS` Windows (`36` byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ServiceStatusProcessLayout {
    /// Tipe service (`dwServiceType`).
    pub service_type: u32,
    /// Status berjalan (`dwCurrentState`).
    pub current_state: u32,
    /// Mask kode kontrol yang diterima (`dwControlsAccepted`).
    pub controls_accepted: u32,
    /// Kode exit Win32 (`dwWin32ExitCode`).
    pub win32_exit_code: u32,
    /// Kode exit spesifik service (`dwServiceSpecificExitCode`).
    pub service_specific_exit_code: u32,
    /// Nilai checkpoint operasi pending (`dwCheckPoint`).
    pub check_point: u32,
    /// Estimasi waktu tunggu milidetik (`dwWaitHint`).
    pub wait_hint: u32,
    /// ID proses pemilik service (`dwProcessId`).
    pub process_id: u32,
    /// Flag tambahan service (`dwServiceFlags`).
    pub service_flags: u32,
}

const _: () = assert!(core::mem::size_of::<ServiceStatusProcessLayout>() == 36);
const _: () = assert!(core::mem::offset_of!(ServiceStatusProcessLayout, process_id) == 28);
const _: () = assert!(core::mem::offset_of!(ServiceStatusProcessLayout, service_flags) == 32);

/// ServiceError - Kesalahan operasi Virtual SCM beserta pemetaan ke kode Win32.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceError {
    /// Handle SCM atau service tidak valid atau sudah ditutup (`ERROR_INVALID_HANDLE = 6`).
    InvalidHandle,
    /// Parameter nama/kontrol tidak valid (`ERROR_INVALID_PARAMETER = 87`).
    InvalidParameter,
    /// Kapasitas tabel service/handle penuh (`ERROR_NOT_ENOUGH_MEMORY = 8`).
    TableFull,
    /// Nama service belum terdaftar (`ERROR_SERVICE_DOES_NOT_EXIST = 1060`).
    DoesNotExist,
    /// Nama service sudah terdaftar (`ERROR_SERVICE_EXISTS = 1073`).
    AlreadyExists,
    /// Service sudah ditandai hapus (`ERROR_SERVICE_MARKED_FOR_DELETE = 1072`).
    MarkedForDelete,
    /// Service sudah berjalan (`ERROR_SERVICE_ALREADY_RUNNING = 1056`).
    AlreadyRunning,
    /// Service belum berjalan (`ERROR_SERVICE_NOT_ACTIVE = 1062`).
    NotActive,
    /// Kode kontrol tidak didukung (`ERROR_INVALID_SERVICE_CONTROL = 1052`).
    InvalidControl,
}

impl ServiceError {
    /// to_win32 - Memetakan `ServiceError` ke kode `Win32Error`.
    ///
    /// # Returns
    /// Kode `Win32Error` standar Windows.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn to_win32(self) -> Win32Error {
        match self {
            Self::InvalidHandle => Win32Error::ERROR_INVALID_HANDLE,
            Self::InvalidParameter => Win32Error::ERROR_INVALID_PARAMETER,
            Self::TableFull => Win32Error::ERROR_NOT_ENOUGH_MEMORY,
            Self::DoesNotExist => Win32Error(1060),
            Self::AlreadyExists => Win32Error(1073),
            Self::MarkedForDelete => Win32Error(1072),
            Self::AlreadyRunning => Win32Error(1056),
            Self::NotActive => Win32Error(1062),
            Self::InvalidControl => Win32Error(1052),
        }
    }
}

/// ServiceRecordView - Tampilan immutable sementara satu entri service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceRecordView<'a> {
    /// Nama service kanonis (huruf kecil ASCII).
    pub name: &'a str,
    /// Nama tampilan service.
    pub display_name: &'a str,
    /// Path biner driver/service.
    pub binary_path: &'a str,
    /// Tipe service (`SERVICE_KERNEL_DRIVER`, dll.).
    pub service_type: u32,
    /// Tipe startup (`SERVICE_DEMAND_START`, dll.).
    pub start_type: u32,
    /// Status siklus hidup saat ini.
    pub state: ServiceState,
    /// Apakah service sudah ditandai hapus (`DeleteService`).
    pub marked_for_delete: bool,
}

const MAX_INLINE_SERVICES: usize = 8;
const MAX_INLINE_HANDLES: usize = 16;
const MAX_SERVICE_NAME_BYTES: usize = 64;
const MAX_SERVICE_PATH_BYTES: usize = 256;

#[derive(Clone, Debug)]
struct ServiceEntry {
    name: SmallVec<[u8; MAX_SERVICE_NAME_BYTES]>,
    display_name: SmallVec<[u8; MAX_SERVICE_NAME_BYTES]>,
    binary_path: SmallVec<[u8; MAX_SERVICE_PATH_BYTES]>,
    service_type: u32,
    start_type: u32,
    state: ServiceState,
    marked_for_delete: bool,
    open_handles: u32,
    generation: u32,
}

#[derive(Clone, Copy, Debug)]
struct OpenScmHandle {
    handle_id: u64,
}

#[derive(Clone, Copy, Debug)]
struct OpenServiceHandle {
    handle_id: u64,
    service_index: usize,
    service_generation: u32,
}

/// ServiceEnumList - Tipe ringkas daftar hasil enumerasi service `ServiceTable`.
pub type ServiceEnumList<'a> = SmallVec<[(&'a str, &'a str, ServiceStatusProcessLayout); 8]>;

/// ServiceTable - Tabel state machine Virtual SCM `#![no_std]` tanpa daemon.
#[derive(Clone, Debug, Default)]
pub struct ServiceTable {
    services: SmallVec<[ServiceEntry; MAX_INLINE_SERVICES]>,
    scm_handles: SmallVec<[OpenScmHandle; 8]>,
    svc_handles: SmallVec<[OpenServiceHandle; MAX_INLINE_HANDLES]>,
    next_id: u32,
}

fn normalize_lower_bytes(src: &str) -> SmallVec<[u8; MAX_SERVICE_NAME_BYTES]> {
    let mut out = SmallVec::new();
    for b in src.bytes() {
        out.push(b.to_ascii_lowercase());
    }
    out
}

fn utf8_lossy_empty(bytes: &[u8]) -> &str {
    core::str::from_utf8(bytes).unwrap_or("")
}

impl ServiceTable {
    /// new - Membuat `ServiceTable` kosong inline-first.
    ///
    /// # Returns
    /// Instance `ServiceTable` baru tanpa alokasi heap awal.
    pub fn new() -> Self {
        Self::default()
    }

    fn alloc_id(&mut self) -> Result<u32, ServiceError> {
        let id = self.next_id.checked_add(1).ok_or(ServiceError::TableFull)?;
        self.next_id = id;
        Ok(id)
    }

    fn validate_scm(&self, scm: ServiceManagerHandle) -> Result<(), ServiceError> {
        if (scm.0 & HANDLE_TAG_MASK) != SCM_HANDLE_TAG {
            return Err(ServiceError::InvalidHandle);
        }
        if self.scm_handles.iter().any(|h| h.handle_id == scm.0) {
            Ok(())
        } else {
            Err(ServiceError::InvalidHandle)
        }
    }

    fn service_index_for_handle(&self, handle: ServiceHandle) -> Result<usize, ServiceError> {
        if (handle.0 & HANDLE_TAG_MASK) != SVC_HANDLE_TAG {
            return Err(ServiceError::InvalidHandle);
        }
        let Some(open) = self.svc_handles.iter().find(|h| h.handle_id == handle.0) else {
            return Err(ServiceError::InvalidHandle);
        };
        let Some(entry) = self.services.get(open.service_index) else {
            return Err(ServiceError::InvalidHandle);
        };
        if entry.generation != open.service_generation {
            return Err(ServiceError::InvalidHandle);
        }
        Ok(open.service_index)
    }

    /// open_sc_manager - Membuka handle `SC_HANDLE` ke manager SCM virtual.
    ///
    /// # Returns
    /// `ServiceManagerHandle` unik dengan tag bit atas `0x534D`.
    pub fn open_sc_manager(&mut self) -> Result<ServiceManagerHandle, ServiceError> {
        let id = self.alloc_id()?;
        let handle = SCM_HANDLE_TAG | u64::from(id);
        self.scm_handles.push(OpenScmHandle { handle_id: handle });
        Ok(ServiceManagerHandle(handle))
    }

    /// create_service - Mendaftarkan service baru dan mengembalikan handle terbuka.
    ///
    /// # Parameters
    /// - `scm`: Handle manager aktif.
    /// - `name`: Nama service (non-kosong, dibandingkan ASCII case-insensitive).
    /// - `display_name`: Nama tampilan opsional (jika kosong memakai `name`).
    /// - `service_type`: Tipe service (`SERVICE_KERNEL_DRIVER`, dsb.).
    /// - `start_type`: Tipe startup (`dwStartType`).
    /// - `binary_path`: Path biner service/driver.
    ///
    /// # Returns
    /// `ServiceHandle` baru yang menunjuk entri service tersebut.
    pub fn create_service(
        &mut self,
        scm: ServiceManagerHandle,
        name: &str,
        display_name: &str,
        service_type: u32,
        start_type: u32,
        binary_path: &str,
    ) -> Result<ServiceHandle, ServiceError> {
        self.validate_scm(scm)?;
        if name.is_empty() {
            return Err(ServiceError::InvalidParameter);
        }
        let lower = normalize_lower_bytes(name);
        if self.services.iter().any(|s| s.name == lower) {
            return Err(ServiceError::AlreadyExists);
        }
        let generation = self.alloc_id()?;
        let mut disp = SmallVec::new();
        if display_name.is_empty() {
            disp.extend_from_slice(name.as_bytes());
        } else {
            disp.extend_from_slice(display_name.as_bytes());
        }
        let mut bin = SmallVec::new();
        bin.extend_from_slice(binary_path.as_bytes());

        let idx = self.services.len();
        let handle_raw = SVC_HANDLE_TAG | u64::from(self.alloc_id()?);
        self.services.push(ServiceEntry {
            name: lower,
            display_name: disp,
            binary_path: bin,
            service_type,
            start_type,
            state: ServiceState::Stopped,
            marked_for_delete: false,
            open_handles: 1,
            generation,
        });
        self.svc_handles.push(OpenServiceHandle {
            handle_id: handle_raw,
            service_index: idx,
            service_generation: generation,
        });
        Ok(ServiceHandle(handle_raw))
    }

    /// open_service - Membuka handle tambahan ke service terdaftar (case-insensitive).
    pub fn open_service(
        &mut self,
        scm: ServiceManagerHandle,
        name: &str,
    ) -> Result<ServiceHandle, ServiceError> {
        self.validate_scm(scm)?;
        if name.is_empty() {
            return Err(ServiceError::InvalidParameter);
        }
        let lower = normalize_lower_bytes(name);
        let Some((idx, generation, marked)) = self
            .services
            .iter()
            .enumerate()
            .find(|(_, s)| s.name == lower)
            .map(|(i, s)| (i, s.generation, s.marked_for_delete))
        else {
            return Err(ServiceError::DoesNotExist);
        };
        if marked {
            return Err(ServiceError::MarkedForDelete);
        }
        let id = self.alloc_id()?;
        let handle_raw = SVC_HANDLE_TAG | u64::from(id);
        let entry = &mut self.services[idx];
        entry.open_handles = entry.open_handles.checked_add(1).ok_or(ServiceError::TableFull)?;
        self.svc_handles.push(OpenServiceHandle {
            handle_id: handle_raw,
            service_index: idx,
            service_generation: generation,
        });
        Ok(ServiceHandle(handle_raw))
    }

    /// start_service - Mengubah state service dari `Stopped` menjadi `Running`.
    pub fn start_service(
        &mut self,
        handle: ServiceHandle,
    ) -> Result<ServiceRecordView<'_>, ServiceError> {
        let idx = self.service_index_for_handle(handle)?;
        let entry = &mut self.services[idx];
        if entry.marked_for_delete {
            return Err(ServiceError::MarkedForDelete);
        }
        if entry.state == ServiceState::Running {
            return Err(ServiceError::AlreadyRunning);
        }
        entry.state = ServiceState::Running;
        Ok(ServiceRecordView {
            name: utf8_lossy_empty(&entry.name),
            display_name: utf8_lossy_empty(&entry.display_name),
            binary_path: utf8_lossy_empty(&entry.binary_path),
            service_type: entry.service_type,
            start_type: entry.start_type,
            state: entry.state,
            marked_for_delete: entry.marked_for_delete,
        })
    }

    /// control_service - Mengirim kode kontrol (`STOP` / `INTERROGATE`) ke service.
    pub fn control_service(
        &mut self,
        handle: ServiceHandle,
        control_code: u32,
    ) -> Result<ServiceStatusLayout, ServiceError> {
        let idx = self.service_index_for_handle(handle)?;
        let entry = &mut self.services[idx];
        match control_code {
            SERVICE_CONTROL_STOP => {
                if entry.state != ServiceState::Running {
                    return Err(ServiceError::NotActive);
                }
                entry.state = ServiceState::Stopped;
            }
            SERVICE_CONTROL_INTERROGATE => {}
            _ => return Err(ServiceError::InvalidControl),
        }
        Ok(Self::build_status(entry))
    }

    /// change_service_config - Memperbarui tipe, start type, atau binary path service.
    pub fn change_service_config(
        &mut self,
        handle: ServiceHandle,
        service_type: u32,
        start_type: u32,
        binary_path: Option<&str>,
    ) -> Result<(), ServiceError> {
        let idx = self.service_index_for_handle(handle)?;
        let entry = &mut self.services[idx];
        if entry.marked_for_delete {
            return Err(ServiceError::MarkedForDelete);
        }
        if service_type != SERVICE_NO_CHANGE {
            entry.service_type = service_type;
        }
        if start_type != SERVICE_NO_CHANGE {
            entry.start_type = start_type;
        }
        if let Some(path) = binary_path {
            entry.binary_path.clear();
            entry.binary_path.extend_from_slice(path.as_bytes());
        }
        Ok(())
    }

    /// delete_service - Menandai service untuk dihapus (dihapus fisik saat semua handle tertutup).
    pub fn delete_service(&mut self, handle: ServiceHandle) -> Result<(), ServiceError> {
        let idx = self.service_index_for_handle(handle)?;
        let entry = &mut self.services[idx];
        if entry.marked_for_delete {
            return Err(ServiceError::MarkedForDelete);
        }
        entry.marked_for_delete = true;
        Ok(())
    }

    /// query_service_record - Mengembalikan tampilan immutable entri untuk handle valid.
    pub fn query_service_record(
        &self,
        handle: ServiceHandle,
    ) -> Result<ServiceRecordView<'_>, ServiceError> {
        let idx = self.service_index_for_handle(handle)?;
        let entry = &self.services[idx];
        Ok(ServiceRecordView {
            name: utf8_lossy_empty(&entry.name),
            display_name: utf8_lossy_empty(&entry.display_name),
            binary_path: utf8_lossy_empty(&entry.binary_path),
            service_type: entry.service_type,
            start_type: entry.start_type,
            state: entry.state,
            marked_for_delete: entry.marked_for_delete,
        })
    }

    fn build_status(entry: &ServiceEntry) -> ServiceStatusLayout {
        let controls_accepted = if entry.state == ServiceState::Running {
            SERVICE_ACCEPT_STOP
        } else {
            0
        };
        ServiceStatusLayout {
            service_type: entry.service_type,
            current_state: entry.state.to_win32(),
            controls_accepted,
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            check_point: 0,
            wait_hint: 0,
        }
    }

    fn build_status_process(entry: &ServiceEntry, process_id: u32) -> ServiceStatusProcessLayout {
        let base = Self::build_status(entry);
        ServiceStatusProcessLayout {
            service_type: base.service_type,
            current_state: base.current_state,
            controls_accepted: base.controls_accepted,
            win32_exit_code: base.win32_exit_code,
            service_specific_exit_code: base.service_specific_exit_code,
            check_point: base.check_point,
            wait_hint: base.wait_hint,
            process_id: if entry.state == ServiceState::Running {
                process_id
            } else {
                0
            },
            service_flags: 0,
        }
    }

    /// query_service_status - Membaca `SERVICE_STATUS` (28 byte) untuk handle service valid.
    pub fn query_service_status(
        &self,
        handle: ServiceHandle,
    ) -> Result<ServiceStatusLayout, ServiceError> {
        let idx = self.service_index_for_handle(handle)?;
        Ok(Self::build_status(&self.services[idx]))
    }

    /// query_service_status_process - Membaca `SERVICE_STATUS_PROCESS` (36 byte) untuk handle service valid.
    pub fn query_service_status_process(
        &self,
        handle: ServiceHandle,
        process_id: u32,
    ) -> Result<ServiceStatusProcessLayout, ServiceError> {
        let idx = self.service_index_for_handle(handle)?;
        Ok(Self::build_status_process(&self.services[idx], process_id))
    }

    /// enum_services - Mengenumerasi seluruh service terdaftar untuk `EnumServicesStatusExW`.
    pub fn enum_services(
        &self,
        scm: ServiceManagerHandle,
        process_id: u32,
    ) -> Result<ServiceEnumList<'_>, ServiceError> {
        self.validate_scm(scm)?;
        let mut out = SmallVec::new();
        for entry in &self.services {
            out.push((
                utf8_lossy_empty(&entry.name),
                utf8_lossy_empty(&entry.display_name),
                Self::build_status_process(entry, process_id),
            ));
        }
        Ok(out)
    }

    /// close_handle - Menutup handle SCM atau service dan memfinalisasi penghapusan tertunda.
    ///
    /// # Returns
    /// `true` jika handle valid berhasil ditutup, `false` untuk handle invalid/double-close.
    pub fn close_handle(&mut self, raw: u64) -> bool {
        if (raw & HANDLE_TAG_MASK) == SCM_HANDLE_TAG {
            if let Some(pos) = self.scm_handles.iter().position(|h| h.handle_id == raw) {
                self.scm_handles.swap_remove(pos);
                return true;
            }
            return false;
        }
        if (raw & HANDLE_TAG_MASK) == SVC_HANDLE_TAG {
            let Some(pos) = self.svc_handles.iter().position(|h| h.handle_id == raw) else {
                return false;
            };
            let removed = self.svc_handles.swap_remove(pos);
            let should_delete = if let Some(entry) = self.services.get_mut(removed.service_index)
                && entry.generation == removed.service_generation
            {
                entry.open_handles = entry.open_handles.saturating_sub(1);
                entry.open_handles == 0 && entry.marked_for_delete
            } else {
                false
            };
            if should_delete {
                let last_idx = self.services.len().saturating_sub(1);
                self.services.swap_remove(removed.service_index);
                if removed.service_index < last_idx {
                    for open in &mut self.svc_handles {
                        if open.service_index == last_idx {
                            open.service_index = removed.service_index;
                        }
                    }
                }
            }
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_table_lifecycle_deferred_delete_and_handle_isolation() {
        let mut table = ServiceTable::new();
        let Ok(scm) = table.open_sc_manager() else {
            panic!("open_sc_manager failed");
        };
        assert_eq!(scm.0 & HANDLE_TAG_MASK, SCM_HANDLE_TAG);
        assert_ne!(scm.0 >> 32, 0);

        let Ok(svc1) = table.create_service(
            scm,
            "SampleDrv",
            "Sample Driver",
            SERVICE_KERNEL_DRIVER,
            3,
            r"C:\sample.sys",
        ) else {
            panic!("create_service failed");
        };
        assert_eq!(svc1.0 & HANDLE_TAG_MASK, SVC_HANDLE_TAG);
        assert_ne!(svc1.0, scm.0);
        // Handle SCM tidak boleh diterima sebagai handle service.
        assert_eq!(
            table.query_service_status(ServiceHandle(scm.0)),
            Err(ServiceError::InvalidHandle)
        );
        // Duplikat nama (case-insensitive) ditolak.
        assert_eq!(
            table.create_service(scm, "sampledrv", "", SERVICE_KERNEL_DRIVER, 3, ""),
            Err(ServiceError::AlreadyExists)
        );

        let Ok(svc2) = table.open_service(scm, "SAMPLEDRV") else {
            panic!("open_service failed");
        };
        assert_ne!(svc1, svc2);

        let Ok(started) = table.start_service(svc1) else {
            panic!("start_service failed");
        };
        assert_eq!(started.state, ServiceState::Running);
        let Ok(proc_status) = table.query_service_status_process(svc2, 1234) else {
            panic!("query_service_status_process failed");
        };
        assert_eq!(proc_status.current_state, SERVICE_RUNNING_VALUE);
        assert_eq!(proc_status.process_id, 1234);
        assert_eq!(proc_status.controls_accepted, SERVICE_ACCEPT_STOP);

        assert_eq!(
            table.change_service_config(svc1, SERVICE_NO_CHANGE, 2, Some(r"C:\new.sys")),
            Ok(())
        );
        let Ok(listed) = table.enum_services(scm, 1234) else {
            panic!("enum_services failed");
        };
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, "sampledrv");
        drop(listed);

        assert_eq!(table.delete_service(svc1), Ok(()));
        // Masih bisa di-query selama svc2 terbuka, namun start/open baru ditolak.
        assert!(table.query_service_status(svc2).is_ok());
        assert_eq!(
            table.open_service(scm, "sampledrv"),
            Err(ServiceError::MarkedForDelete)
        );
        assert_eq!(
            table.control_service(svc2, SERVICE_CONTROL_STOP).map(|s| s.current_state),
            Ok(SERVICE_STOPPED_VALUE)
        );
        assert_eq!(table.start_service(svc2), Err(ServiceError::MarkedForDelete));

        assert!(table.close_handle(svc1.0));
        assert!(!table.close_handle(svc1.0));
        // Masih ada svc2.
        assert!(table.query_service_status(svc2).is_ok());
        assert!(table.close_handle(svc2.0));
        // Setelah semua handle ditutup, service benar-benar terhapus.
        assert_eq!(
            table.open_service(scm, "sampledrv"),
            Err(ServiceError::DoesNotExist)
        );
        assert!(table.close_handle(scm.0));
        assert!(!table.close_handle(scm.0));
    }
}
