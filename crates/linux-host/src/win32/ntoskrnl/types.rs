// Copyright (c) budicuy by dolphin developer 2026
//! Layout ABI WDM/DDK x64 (`DRIVER_OBJECT`, `DEVICE_OBJECT`, `IRP`, `IO_STACK_LOCATION`, `FILE_OBJECT`, `KEVENT`, `KGUARDED_MUTEX`).

/// ListEntry - `LIST_ENTRY` 64-bit (`16` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ListEntry {
    pub flink: u64,
    pub blink: u64,
}

/// UnicodeString - `UNICODE_STRING` Windows x64 (`16` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub _pad: u32,
    pub buffer: u64,
}

/// AnsiString - `ANSI_STRING` / `STRING` Windows x64 (`16` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AnsiString {
    pub length: u16,
    pub maximum_length: u16,
    pub _pad: u32,
    pub buffer: u64,
}

/// IoStatusBlock - `IO_STATUS_BLOCK` Windows x64 (`16` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoStatusBlock {
    pub status: u32,
    pub _pad: u32,
    pub information: u64,
}

/// DispatcherHeader - `DISPATCHER_HEADER` Windows x64 (`24` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct DispatcherHeader {
    pub r#type: u8,
    pub absolute: u8,
    pub size: u8,
    pub inserted: u8,
    pub signal_state: i32,
    pub wait_list_head: ListEntry,
}

/// KEvent - `KEVENT` Windows x64 (`24` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KEvent {
    pub header: DispatcherHeader,
}

/// KGuardedMutex - `KGUARDED_MUTEX` / `FAST_MUTEX` Windows x64 (`56` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct KGuardedMutex {
    pub count: i32,
    pub _pad0: u32,
    pub owner: u64,
    pub contention: u32,
    pub _pad1: u32,
    pub event: KEvent,
    pub old_irql: u32,
    pub _pad2: u32,
}

/// DriverObject - `DRIVER_OBJECT` Windows x64 (`336` byte).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DriverObject {
    pub r#type: i16,
    pub size: i16,
    pub _pad0: u32,
    pub device_object: u64,
    pub flags: u32,
    pub _pad1: u32,
    pub driver_start: u64,
    pub driver_size: u32,
    pub _pad2: u32,
    pub driver_section: u64,
    pub driver_extension: u64,
    pub driver_name: UnicodeString,
    pub hardware_database: u64,
    pub fast_io_dispatch: u64,
    pub driver_init: u64,
    pub driver_start_io: u64,
    pub driver_unload: u64,
    pub major_function: [u64; 28],
}

impl Default for DriverObject {
    fn default() -> Self {
        Self {
            r#type: 4,
            size: 336,
            _pad0: 0,
            device_object: 0,
            flags: 0,
            _pad1: 0,
            driver_start: 0,
            driver_size: 0,
            _pad2: 0,
            driver_section: 0,
            driver_extension: 0,
            driver_name: UnicodeString::default(),
            hardware_database: 0,
            fast_io_dispatch: 0,
            driver_init: 0,
            driver_start_io: 0,
            driver_unload: 0,
            major_function: [0u64; 28],
        }
    }
}

/// DeviceObject - `DEVICE_OBJECT` Windows x64 (`328` byte, cocok `ddk/wdm.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct DeviceObject {
    pub r#type: i16,
    pub size: u16,
    pub reference_count: i32,
    pub driver_object: u64,
    pub next_device: u64,
    pub attached_device: u64,
    pub current_irp: u64,
    pub timer: u64,
    pub flags: u32,
    pub characteristics: u32,
    pub vpb: u64,
    pub device_extension: u64,
    pub device_type: u32,
    pub stack_size: i8,
    pub _pad_tail: [u8; 251],
}

impl Default for DeviceObject {
    fn default() -> Self {
        Self {
            r#type: 3,
            size: 328,
            reference_count: 1,
            driver_object: 0,
            next_device: 0,
            attached_device: 0,
            current_irp: 0,
            timer: 0,
            flags: 0,
            characteristics: 0,
            vpb: 0,
            device_extension: 0,
            device_type: 0,
            stack_size: 1,
            _pad_tail: [0u8; 251],
        }
    }
}

/// Irp - `IRP` Windows x64 (`208` byte, cocok `ddk/wdm.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Irp {
    pub r#type: i16,
    pub size: u16,
    pub _pad0: u32,
    pub mdl_address: u64,
    pub flags: u32,
    pub _pad1: u32,
    pub system_buffer: u64,
    pub thread_list_entry: ListEntry,
    pub io_status: IoStatusBlock,
    pub requestor_mode: i8,
    pub pending_returned: u8,
    pub stack_count: i8,
    pub current_location: i8,
    pub cancel: u8,
    pub cancel_irql: u8,
    pub apc_environment: i8,
    pub allocation_flags: u8,
    pub user_iosb: u64,
    pub user_event: u64,
    pub overlay_async: [u64; 2],
    pub cancel_routine: u64,
    pub user_buffer: u64,
    pub tail_driver_context: [u64; 4],
    pub tail_thread: u64,
    pub tail_aux_buffer: u64,
    pub tail_list_entry: ListEntry,
    pub current_stack_location: u64,
    pub original_file_object: u64,
    pub _tail_pad: u64,
}

impl Default for Irp {
    fn default() -> Self {
        Self {
            r#type: 6,
            size: 208,
            _pad0: 0,
            mdl_address: 0,
            flags: 0,
            _pad1: 0,
            system_buffer: 0,
            thread_list_entry: ListEntry::default(),
            io_status: IoStatusBlock::default(),
            requestor_mode: 1, // UserMode
            pending_returned: 0,
            stack_count: 1,
            current_location: 1,
            cancel: 0,
            cancel_irql: 0,
            apc_environment: 0,
            allocation_flags: 0,
            user_iosb: 0,
            user_event: 0,
            overlay_async: [0u64; 2],
            cancel_routine: 0,
            user_buffer: 0,
            tail_driver_context: [0u64; 4],
            tail_thread: 0,
            tail_aux_buffer: 0,
            tail_list_entry: ListEntry::default(),
            current_stack_location: 0,
            original_file_object: 0,
            _tail_pad: 0,
        }
    }
}

/// IoStackLocation - `IO_STACK_LOCATION` Windows x64 (`72` byte, cocok `ddk/wdm.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoStackLocation {
    pub major_function: u8,
    pub minor_function: u8,
    pub flags: u8,
    pub control: u8,
    pub _pad0: u32,
    pub output_buffer_length: u32,
    pub _pad1: u32,
    pub input_buffer_length: u32,
    pub _pad2: u32,
    pub io_control_code: u32,
    pub _pad3: u32,
    pub type3_input_buffer: u64,
    pub device_object: u64,
    pub file_object: u64,
    pub completion_routine: u64,
    pub context: u64,
}

/// FileObject - `FILE_OBJECT` Windows x64 (`184` byte, cocok `ddk/wdm.h`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FileObject {
    pub r#type: i16,
    pub size: i16,
    pub _pad0: u32,
    pub device_object: u64,
    pub vpb: u64,
    pub fs_context: u64,
    pub fs_context2: u64,
    pub _rest: [u8; 144],
}

impl Default for FileObject {
    fn default() -> Self {
        Self {
            r#type: 5,
            size: 184,
            _pad0: 0,
            device_object: 0,
            vpb: 0,
            fs_context: 0,
            fs_context2: 0,
            _rest: [0u8; 144],
        }
    }
}

const _: () = assert!(core::mem::size_of::<UnicodeString>() == 16);
const _: () = assert!(core::mem::size_of::<AnsiString>() == 16);
const _: () = assert!(core::mem::size_of::<KEvent>() == 24);
const _: () = assert!(core::mem::offset_of!(KEvent, header) == 0);
const _: () = assert!(core::mem::size_of::<KGuardedMutex>() == 56);
const _: () = assert!(core::mem::offset_of!(KGuardedMutex, count) == 0x00);
const _: () = assert!(core::mem::offset_of!(KGuardedMutex, owner) == 0x08);
const _: () = assert!(core::mem::offset_of!(KGuardedMutex, contention) == 0x10);
const _: () = assert!(core::mem::offset_of!(KGuardedMutex, event) == 0x18);
const _: () = assert!(core::mem::size_of::<DriverObject>() == 336);
const _: () = assert!(core::mem::offset_of!(DriverObject, device_object) == 0x08);
const _: () = assert!(core::mem::offset_of!(DriverObject, driver_unload) == 0x68);
const _: () = assert!(core::mem::offset_of!(DriverObject, major_function) == 0x70);
const _: () = assert!(core::mem::size_of::<DeviceObject>() == 328);
const _: () = assert!(core::mem::offset_of!(DeviceObject, driver_object) == 0x08);
const _: () = assert!(core::mem::offset_of!(DeviceObject, next_device) == 0x10);
const _: () = assert!(core::mem::offset_of!(DeviceObject, current_irp) == 0x20);
const _: () = assert!(core::mem::offset_of!(DeviceObject, flags) == 0x30);
const _: () = assert!(core::mem::offset_of!(DeviceObject, device_extension) == 0x40);
const _: () = assert!(core::mem::offset_of!(DeviceObject, device_type) == 0x48);
const _: () = assert!(core::mem::offset_of!(DeviceObject, stack_size) == 0x4C);
const _: () = assert!(core::mem::size_of::<Irp>() == 208);
const _: () = assert!(core::mem::offset_of!(Irp, mdl_address) == 0x08);
const _: () = assert!(core::mem::offset_of!(Irp, flags) == 0x10);
const _: () = assert!(core::mem::offset_of!(Irp, system_buffer) == 0x18);
const _: () = assert!(core::mem::offset_of!(Irp, io_status) == 0x30);
const _: () = assert!(core::mem::offset_of!(Irp, requestor_mode) == 0x40);
const _: () = assert!(core::mem::offset_of!(Irp, stack_count) == 0x42);
const _: () = assert!(core::mem::offset_of!(Irp, current_location) == 0x43);
const _: () = assert!(core::mem::offset_of!(Irp, user_buffer) == 0x70);
const _: () = assert!(core::mem::offset_of!(Irp, current_stack_location) == 0xB8);
const _: () = assert!(core::mem::offset_of!(Irp, original_file_object) == 0xC0);
const _: () = assert!(core::mem::size_of::<IoStackLocation>() == 72);
const _: () = assert!(core::mem::offset_of!(IoStackLocation, major_function) == 0x00);
const _: () = assert!(core::mem::offset_of!(IoStackLocation, output_buffer_length) == 0x08);
const _: () = assert!(core::mem::offset_of!(IoStackLocation, input_buffer_length) == 0x10);
const _: () = assert!(core::mem::offset_of!(IoStackLocation, io_control_code) == 0x18);
const _: () = assert!(core::mem::offset_of!(IoStackLocation, type3_input_buffer) == 0x20);
const _: () = assert!(core::mem::offset_of!(IoStackLocation, device_object) == 0x28);
const _: () = assert!(core::mem::offset_of!(IoStackLocation, file_object) == 0x30);
const _: () = assert!(core::mem::offset_of!(IoStackLocation, completion_routine) == 0x38);
const _: () = assert!(core::mem::offset_of!(IoStackLocation, context) == 0x40);
const _: () = assert!(core::mem::size_of::<FileObject>() == 184);
const _: () = assert!(core::mem::offset_of!(FileObject, device_object) == 0x08);
const _: () = assert!(core::mem::offset_of!(FileObject, fs_context) == 0x18);
const _: () = assert!(core::mem::offset_of!(FileObject, fs_context2) == 0x20);
