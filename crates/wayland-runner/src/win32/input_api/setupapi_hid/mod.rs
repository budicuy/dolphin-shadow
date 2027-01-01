// Copyright (c) budicuy by dolphin developer 2026
//! Enumerasi perangkat HID via `setupapi.dll` dengan fallback bersih ke `linux_host::win32::advapi32::dxvk_base`.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

use linux_host::set_last_error_code;
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::input::hid_gamepad::{
    CanonicalGamepadState, GUID_DEVINTERFACE_HID, assign_universal_hid_ids, format_hid_device_path,
};
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::utf8_to_utf16le;

use crate::backend::input::evdev::global_evdev_hub;

/// Handle modul builtin `setupapi.dll` (berbagi slot dengan stub DXVK `linux-host`).
pub const BUILTIN_SETUPAPI_HANDLE: ModuleHandle = linux_host::win32::handles::BUILTIN_SETUPAPI_HANDLE;

const INVALID_HANDLE_VALUE: u64 = u64::MAX;
const DEVINFO_HANDLE_BASE: u64 = 0x5345_0000_0000_0001;
const DIGCF_ALLCLASSES: u32 = 0x0000_0004;

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_NO_MORE_ITEMS: u32 = 259;
const ERROR_NOT_FOUND: u32 = 1168;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_DATA: u32 = 13;
const ERROR_INVALID_USER_BUFFER: u32 = 1784;
const ERROR_NO_SUCH_DEVINST: u32 = 0xE000_020B;
const ERROR_NO_SUCH_DEVICE_INTERFACE: u32 = 0xE000_0213;

const SPDRP_DEVICEDESC: u32 = 0;
const SPDRP_HARDWAREID: u32 = 1;
const SPDRP_CLASS: u32 = 7;
const SPDRP_MFG: u32 = 11;
const SPDRP_FRIENDLYNAME: u32 = 12;

const REG_SZ: u32 = 1;
const REG_MULTI_SZ: u32 = 7;

const SPINT_ACTIVE: u32 = 0x0000_0001;

/// SpDeviceInterfaceDataLayout - Representasi ABI `SP_DEVICE_INTERFACE_DATA` Windows x64 (32 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SpDeviceInterfaceDataLayout {
    cb_size: u32,
    interface_class_guid: [u8; 16],
    flags: u32,
    reserved: u64,
}

const _: () = assert!(core::mem::size_of::<SpDeviceInterfaceDataLayout>() == 32);
const _: () = assert!(core::mem::offset_of!(SpDeviceInterfaceDataLayout, interface_class_guid) == 4);
const _: () = assert!(core::mem::offset_of!(SpDeviceInterfaceDataLayout, reserved) == 24);

/// SpDevinfoDataLayout - Representasi ABI `SP_DEVINFO_DATA` Windows x64 (32 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SpDevinfoDataLayout {
    cb_size: u32,
    class_guid: [u8; 16],
    dev_inst: u32,
    reserved: u64,
}

const _: () = assert!(core::mem::size_of::<SpDevinfoDataLayout>() == 32);
const _: () = assert!(core::mem::offset_of!(SpDevinfoDataLayout, class_guid) == 4);
const _: () = assert!(core::mem::offset_of!(SpDevinfoDataLayout, dev_inst) == 20);
const _: () = assert!(core::mem::offset_of!(SpDevinfoDataLayout, reserved) == 24);

struct DevInfoEntry {
    slot: usize,
    state: CanonicalGamepadState,
}

struct DevInfoSetTable {
    next_handle: u64,
    sets: HashMap<u64, Vec<DevInfoEntry>>,
}

static DEVINFO_SETS: OnceLock<Mutex<DevInfoSetTable>> = OnceLock::new();

fn devinfo_table() -> &'static Mutex<DevInfoSetTable> {
    DEVINFO_SETS.get_or_init(|| {
        Mutex::new(DevInfoSetTable {
            next_handle: DEVINFO_HANDLE_BASE,
            sets: HashMap::new(),
        })
    })
}

fn insert_devinfo_set(entries: Vec<DevInfoEntry>) -> u64 {
    let Ok(mut table) = devinfo_table().lock() else {
        return INVALID_HANDLE_VALUE;
    };
    let handle = table.next_handle;
    table.next_handle = table.next_handle.saturating_add(1);
    table.sets.insert(handle, entries);
    handle
}

fn dev_inst_for_slot(slot: usize) -> u32 {
    0x4849_4400u32.saturating_add(u32::try_from(slot).unwrap_or(0))
}

fn slot_from_dev_inst(dev_inst: u32) -> Option<usize> {
    let off = dev_inst.checked_sub(0x4849_4400)?;
    (off < 8).then_some(off as usize)
}

fn format_instance_id(slot: usize) -> String {
    let (vid, pid, ig_opt) = assign_universal_hid_ids(slot);
    if let Some(ig) = ig_opt {
        format!("HID\\VID_{vid:04X}&PID_{pid:04X}&IG_{ig:02}\\SLOT_{slot}")
    } else {
        format!("HID\\VID_{vid:04X}&PID_{pid:04X}\\SLOT_{slot}")
    }
}

fn format_hardware_id(slot: usize) -> String {
    let (vid, pid, ig_opt) = assign_universal_hid_ids(slot);
    if let Some(ig) = ig_opt {
        format!("HID\\VID_{vid:04X}&PID_{pid:04X}&IG_{ig:02}")
    } else {
        format!("HID\\VID_{vid:04X}&PID_{pid:04X}")
    }
}

fn product_name_str(state: &CanonicalGamepadState) -> &str {
    let end = state
        .name_utf8
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(state.name_utf8.len());
    if end == 0 {
        "Universal HID Gamepad"
    } else {
        core::str::from_utf8(&state.name_utf8[..end]).unwrap_or("Universal HID Gamepad")
    }
}

fn write_wstr_with_req(
    dst: *mut u16,
    cap_chars: u32,
    required_chars: *mut u32,
    text: &str,
    double_nul: bool,
) -> u32 {
    let mut u16_buf = utf8_to_utf16le(text);
    u16_buf.push(0);
    if double_nul {
        u16_buf.push(0);
    }
    let req = u32::try_from(u16_buf.len()).unwrap_or(u32::MAX);
    if !required_chars.is_null() {
        // SAFETY: `required_chars` non-null writable 4 byte.
        unsafe { required_chars.write_unaligned(req) };
    }
    if dst.is_null() || cap_chars < req {
        set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (i, unit) in u16_buf.iter().enumerate() {
        // SAFETY: `dst` non-null writable sepanjang `u16_buf.len() <= cap_chars` unit `u16`.
        unsafe { dst.add(i).write_unaligned(*unit) };
    }
    1
}

fn write_astr_with_req(
    dst: *mut u8,
    cap_bytes: u32,
    required_bytes: *mut u32,
    text: &str,
    double_nul: bool,
) -> u32 {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    if double_nul {
        bytes.push(0);
    }
    let req = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    if !required_bytes.is_null() {
        // SAFETY: `required_bytes` non-null writable 4 byte.
        unsafe { required_bytes.write_unaligned(req) };
    }
    if dst.is_null() || cap_bytes < req {
        set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    // SAFETY: `dst` non-null writable sepanjang `bytes.len() <= cap_bytes` byte.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len()) };
    1
}

fn write_bytes_with_req(
    dst: *mut u8,
    cap_bytes: u32,
    required_bytes: *mut u32,
    payload: &[u8],
) -> u32 {
    let req = u32::try_from(payload.len()).unwrap_or(u32::MAX);
    if !required_bytes.is_null() {
        // SAFETY: `required_bytes` non-null writable 4 byte.
        unsafe { required_bytes.write_unaligned(req) };
    }
    if dst.is_null() || cap_bytes < req {
        set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    // SAFETY: `dst` non-null writable sepanjang `payload.len() <= cap_bytes` byte.
    unsafe { core::ptr::copy_nonoverlapping(payload.as_ptr(), dst, payload.len()) };
    1
}

fn get_class_devs_impl(class_guid: *const [u8; 16], flags: u32) -> u64 {
    let wants_all = (flags & DIGCF_ALLCLASSES) != 0;
    let matches_hid = if class_guid.is_null() {
        wants_all
    } else {
        // SAFETY: `class_guid` non-null readable 16 byte.
        unsafe { class_guid.read_unaligned() == GUID_DEVINTERFACE_HID }
    };
    if !matches_hid && !wants_all {
        // Sesuai Wine `dlls/setupapi/devinst.c`: class GUID non-HID tetap mengembalikan
        // set `HDEVINFO` kosong yang valid agar loop `SetupDiEnumDeviceInfo` berhenti di `ERROR_NO_MORE_ITEMS`.
        return insert_devinfo_set(Vec::new());
    }
    let snapshot = global_evdev_hub()
        .lock()
        .map(|mut hub| hub.active_slots())
        .unwrap_or_default();
    let entries = snapshot
        .into_iter()
        .map(|(slot, state)| DevInfoEntry { slot, state })
        .collect();
    insert_devinfo_set(entries)
}

extern "win64" fn setup_di_get_class_devs_w(
    class_guid: *const [u8; 16],
    _enumerator: *const u16,
    _hwnd_parent: u64,
    flags: u32,
) -> u64 {
    get_class_devs_impl(class_guid, flags)
}

extern "win64" fn setup_di_get_class_devs_ex_w(
    class_guid: *const [u8; 16],
    enumerator: *const u16,
    hwnd_parent: u64,
    flags: u32,
    _device_info_set: u64,
    _machine_name: *const u16,
    _reserved: u64,
) -> u64 {
    setup_di_get_class_devs_w(class_guid, enumerator, hwnd_parent, flags)
}

extern "win64" fn setup_di_get_class_devs_a(
    class_guid: *const [u8; 16],
    _enumerator: *const u8,
    _hwnd_parent: u64,
    flags: u32,
) -> u64 {
    get_class_devs_impl(class_guid, flags)
}

extern "win64" fn setup_di_enum_device_interfaces(
    device_info_set: u64,
    _device_info_data: *const SpDevinfoDataLayout,
    interface_class_guid: *const [u8; 16],
    member_index: u32,
    device_interface_data: *mut SpDeviceInterfaceDataLayout,
) -> u32 {
    if interface_class_guid.is_null() || device_interface_data.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `interface_class_guid` readable 16 byte.
    let guid = unsafe { interface_class_guid.read_unaligned() };
    // SAFETY: `device_interface_data` readable 4 byte.
    let cb_size = unsafe { device_interface_data.cast::<u32>().read_unaligned() };
    if cb_size != 32 {
        set_last_error_code(ERROR_INVALID_USER_BUFFER);
        return 0;
    }
    if guid != GUID_DEVINTERFACE_HID {
        set_last_error_code(ERROR_NO_MORE_ITEMS);
        return 0;
    }
    let idx = usize::try_from(member_index).unwrap_or(usize::MAX);
    let slot_opt = {
        let Ok(table) = devinfo_table().lock() else {
            set_last_error_code(ERROR_INVALID_HANDLE);
            return 0;
        };
        let Some(entries) = table.sets.get(&device_info_set) else {
            set_last_error_code(ERROR_INVALID_HANDLE);
            return 0;
        };
        entries.get(idx).map(|e| e.slot)
    };
    let Some(slot) = slot_opt else {
        set_last_error_code(ERROR_NO_MORE_ITEMS);
        return 0;
    };
    let out = SpDeviceInterfaceDataLayout {
        cb_size: 32,
        interface_class_guid: GUID_DEVINTERFACE_HID,
        flags: SPINT_ACTIVE,
        reserved: u64::try_from(slot).unwrap_or(0),
    };
    // SAFETY: `device_interface_data` non-null writable 32 byte.
    unsafe { device_interface_data.write_unaligned(out) };
    1
}

extern "win64" fn setup_di_get_device_interface_detail_w(
    device_info_set: u64,
    device_interface_data: *const SpDeviceInterfaceDataLayout,
    detail_data: *mut u8,
    detail_data_size: u32,
    required_size: *mut u32,
    device_info_data: *mut SpDevinfoDataLayout,
) -> u32 {
    if device_interface_data.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `device_interface_data` non-null readable 32 byte.
    let if_data = unsafe { device_interface_data.read_unaligned() };
    let slot = usize::try_from(if_data.reserved).unwrap_or(usize::MAX);
    let exists = {
        let Ok(table) = devinfo_table().lock() else {
            set_last_error_code(ERROR_INVALID_HANDLE);
            return 0;
        };
        table
            .sets
            .get(&device_info_set)
            .is_some_and(|entries| entries.iter().any(|e| e.slot == slot))
    };
    if !exists {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    }

    let mut path_buf = [0u8; 128];
    let n = format_hid_device_path(slot, &mut path_buf);
    let path_str = core::str::from_utf8(&path_buf[..n]).unwrap_or("");
    let mut u16_path = utf8_to_utf16le(path_str);
    u16_path.push(0);
    let needed = u32::try_from(4usize.saturating_add(u16_path.len().saturating_mul(2)))
        .unwrap_or(u32::MAX);

    if !required_size.is_null() {
        // SAFETY: `required_size` non-null writable 4 byte.
        unsafe { required_size.write_unaligned(needed) };
    }
    if detail_data.is_null() || detail_data_size < needed {
        set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    // SAFETY: `detail_data` non-null readable 4 byte (`cbSize`).
    let cb_size = unsafe { detail_data.cast::<u32>().read_unaligned() };
    if cb_size != 8 && cb_size != 6 {
        set_last_error_code(ERROR_INVALID_USER_BUFFER);
        return 0;
    }
    // SAFETY: `detail_data_size >= needed > 4`, sehingga offset `+4` valid di dalam alokasi pemanggil.
    let path_dst = unsafe { detail_data.add(4) }.cast::<u16>();
    for (i, unit) in u16_path.iter().enumerate() {
        // SAFETY: `detail_data_size >= needed = 4 + u16_path.len() * 2`.
        unsafe { path_dst.add(i).write_unaligned(*unit) };
    }
    if !device_info_data.is_null() {
        // SAFETY: `device_info_data` readable 4 byte (`cbSize`).
        let di_cb = unsafe { device_info_data.cast::<u32>().read_unaligned() };
        if di_cb == 32 {
            let out_di = SpDevinfoDataLayout {
                cb_size: 32,
                class_guid: GUID_DEVINTERFACE_HID,
                dev_inst: dev_inst_for_slot(slot),
                reserved: u64::try_from(slot).unwrap_or(0),
            };
            // SAFETY: `device_info_data` writable 32 byte.
            unsafe { device_info_data.write_unaligned(out_di) };
        }
    }
    1
}

extern "win64" fn setup_di_enum_device_info(
    device_info_set: u64,
    member_index: u32,
    device_info_data: *mut SpDevinfoDataLayout,
) -> u32 {
    if device_info_data.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `device_info_data` readable 4 byte.
    let cb_size = unsafe { device_info_data.cast::<u32>().read_unaligned() };
    if cb_size != 32 {
        set_last_error_code(ERROR_INVALID_USER_BUFFER);
        return 0;
    }
    let idx = usize::try_from(member_index).unwrap_or(usize::MAX);
    let slot_opt = {
        let Ok(table) = devinfo_table().lock() else {
            set_last_error_code(ERROR_INVALID_HANDLE);
            return 0;
        };
        let Some(entries) = table.sets.get(&device_info_set) else {
            set_last_error_code(ERROR_INVALID_HANDLE);
            return 0;
        };
        entries.get(idx).map(|e| e.slot)
    };
    let Some(slot) = slot_opt else {
        set_last_error_code(ERROR_NO_MORE_ITEMS);
        return 0;
    };
    let out = SpDevinfoDataLayout {
        cb_size: 32,
        class_guid: GUID_DEVINTERFACE_HID,
        dev_inst: dev_inst_for_slot(slot),
        reserved: u64::try_from(slot).unwrap_or(0),
    };
    // SAFETY: `device_info_data` writable 32 byte.
    unsafe { device_info_data.write_unaligned(out) };
    1
}

fn lookup_entry_state(device_info_set: u64, device_info_data: *const SpDevinfoDataLayout) -> Option<(usize, CanonicalGamepadState)> {
    if device_info_data.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return None;
    }
    // SAFETY: `device_info_data` readable 32 byte.
    let di = unsafe { device_info_data.read_unaligned() };
    let slot = slot_from_dev_inst(di.dev_inst)?;
    let table = devinfo_table().lock().ok()?;
    let entries = table.sets.get(&device_info_set)?;
    entries
        .iter()
        .find(|e| e.slot == slot)
        .map(|e| (e.slot, e.state))
}

extern "win64" fn setup_di_get_device_instance_id_w(
    device_info_set: u64,
    device_info_data: *const SpDevinfoDataLayout,
    id_buf: *mut u16,
    id_size_chars: u32,
    required_size: *mut u32,
) -> u32 {
    let Some((slot, _)) = lookup_entry_state(device_info_set, device_info_data) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let id = format_instance_id(slot);
    write_wstr_with_req(id_buf, id_size_chars, required_size, &id, false)
}

extern "win64" fn setup_di_get_device_instance_id_a(
    device_info_set: u64,
    device_info_data: *const SpDevinfoDataLayout,
    id_buf: *mut u8,
    id_size_bytes: u32,
    required_size: *mut u32,
) -> u32 {
    let Some((slot, _)) = lookup_entry_state(device_info_set, device_info_data) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let id = format_instance_id(slot);
    write_astr_with_req(id_buf, id_size_bytes, required_size, &id, false)
}

fn registry_property_payload(slot: usize, state: &CanonicalGamepadState, property: u32) -> Option<(u32, String, bool)> {
    match property {
        SPDRP_DEVICEDESC | SPDRP_FRIENDLYNAME => {
            Some((REG_SZ, product_name_str(state).to_string(), false))
        }
        SPDRP_HARDWAREID => Some((REG_MULTI_SZ, format_hardware_id(slot), true)),
        SPDRP_CLASS => Some((REG_SZ, "HIDClass".to_string(), false)),
        SPDRP_MFG => Some((REG_SZ, "Universal HID".to_string(), false)),
        _ => None,
    }
}

extern "win64" fn setup_di_get_device_registry_property_w(
    device_info_set: u64,
    device_info_data: *const SpDevinfoDataLayout,
    property: u32,
    property_reg_data_type: *mut u32,
    property_buffer: *mut u8,
    property_buffer_size: u32,
    required_size: *mut u32,
) -> u32 {
    let Some((slot, state)) = lookup_entry_state(device_info_set, device_info_data) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let Some((reg_type, text, multi)) = registry_property_payload(slot, &state, property) else {
        set_last_error_code(ERROR_INVALID_DATA);
        return 0;
    };
    if !property_reg_data_type.is_null() {
        // SAFETY: `property_reg_data_type` non-null writable 4 byte.
        unsafe { property_reg_data_type.write_unaligned(reg_type) };
    }
    let mut u16_buf = utf8_to_utf16le(&text);
    u16_buf.push(0);
    if multi {
        u16_buf.push(0);
    }
    let mut bytes = Vec::with_capacity(u16_buf.len() * 2);
    for unit in u16_buf {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    write_bytes_with_req(property_buffer, property_buffer_size, required_size, &bytes)
}

extern "win64" fn setup_di_get_device_registry_property_a(
    device_info_set: u64,
    device_info_data: *const SpDevinfoDataLayout,
    property: u32,
    property_reg_data_type: *mut u32,
    property_buffer: *mut u8,
    property_buffer_size: u32,
    required_size: *mut u32,
) -> u32 {
    let Some((slot, state)) = lookup_entry_state(device_info_set, device_info_data) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let Some((reg_type, text, multi)) = registry_property_payload(slot, &state, property) else {
        set_last_error_code(ERROR_INVALID_DATA);
        return 0;
    };
    if !property_reg_data_type.is_null() {
        // SAFETY: `property_reg_data_type` non-null writable 4 byte.
        unsafe { property_reg_data_type.write_unaligned(reg_type) };
    }
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    if multi {
        bytes.push(0);
    }
    write_bytes_with_req(property_buffer, property_buffer_size, required_size, &bytes)
}

fn read_c_wstr_bounded(ptr: *const u16, max_units: usize) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut units = Vec::new();
    for i in 0..max_units {
        // SAFETY: `ptr` berasal dari pemanggil Win64 dan pembacaan berhenti pada NUL atau `max_units`.
        let unit = unsafe { ptr.add(i).read_unaligned() };
        if unit == 0 {
            return Some(String::from_utf16_lossy(&units));
        }
        units.push(unit);
    }
    None
}

extern "win64" fn setup_di_create_device_info_list(
    _class_guid: *const [u8; 16],
    _hwnd_parent: u64,
) -> u64 {
    insert_devinfo_set(Vec::new())
}

extern "win64" fn setup_di_open_device_info_w(
    device_info_set: u64,
    device_instance_id: *const u16,
    _hwnd_parent: u64,
    _open_flags: u32,
    device_info_data: *mut SpDevinfoDataLayout,
) -> u32 {
    let Some(target) = read_c_wstr_bounded(device_instance_id, 512) else {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if !device_info_data.is_null() {
        // SAFETY: `device_info_data` non-null readable 4 byte (`cbSize`).
        let cb_size = unsafe { device_info_data.cast::<u32>().read_unaligned() };
        if cb_size != 32 {
            set_last_error_code(ERROR_INVALID_USER_BUFFER);
            return 0;
        }
    }
    let found_slot = {
        let Ok(table) = devinfo_table().lock() else {
            set_last_error_code(ERROR_INVALID_HANDLE);
            return 0;
        };
        let Some(entries) = table.sets.get(&device_info_set) else {
            set_last_error_code(ERROR_INVALID_HANDLE);
            return 0;
        };
        entries
            .iter()
            .find(|e| format_instance_id(e.slot).eq_ignore_ascii_case(&target))
            .map(|e| e.slot)
    };
    let Some(slot) = found_slot else {
        set_last_error_code(ERROR_NO_SUCH_DEVINST);
        return 0;
    };
    if !device_info_data.is_null() {
        let out = SpDevinfoDataLayout {
            cb_size: 32,
            class_guid: GUID_DEVINTERFACE_HID,
            dev_inst: dev_inst_for_slot(slot),
            reserved: u64::try_from(slot).unwrap_or(0),
        };
        // SAFETY: `device_info_data` non-null writable 32 byte dengan `cbSize == 32`.
        unsafe { device_info_data.write_unaligned(out) };
    }
    1
}

extern "win64" fn setup_di_open_device_interface_w(
    device_info_set: u64,
    device_path: *const u16,
    _open_flags: u32,
    device_interface_data: *mut SpDeviceInterfaceDataLayout,
) -> u32 {
    let Some(target) = read_c_wstr_bounded(device_path, 512) else {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if !device_interface_data.is_null() {
        // SAFETY: `device_interface_data` non-null readable 4 byte (`cbSize`).
        let cb_size = unsafe { device_interface_data.cast::<u32>().read_unaligned() };
        if cb_size != 32 {
            set_last_error_code(ERROR_INVALID_USER_BUFFER);
            return 0;
        }
    }
    let found_slot = {
        let Ok(table) = devinfo_table().lock() else {
            set_last_error_code(ERROR_INVALID_HANDLE);
            return 0;
        };
        let Some(entries) = table.sets.get(&device_info_set) else {
            set_last_error_code(ERROR_INVALID_HANDLE);
            return 0;
        };
        entries
            .iter()
            .find(|e| {
                let mut path_buf = [0u8; 128];
                let n = format_hid_device_path(e.slot, &mut path_buf);
                core::str::from_utf8(&path_buf[..n])
                    .is_ok_and(|path| path.eq_ignore_ascii_case(&target))
            })
            .map(|e| e.slot)
    };
    let Some(slot) = found_slot else {
        set_last_error_code(ERROR_NO_SUCH_DEVICE_INTERFACE);
        return 0;
    };
    if !device_interface_data.is_null() {
        let out = SpDeviceInterfaceDataLayout {
            cb_size: 32,
            interface_class_guid: GUID_DEVINTERFACE_HID,
            flags: SPINT_ACTIVE,
            reserved: u64::try_from(slot).unwrap_or(0),
        };
        // SAFETY: `device_interface_data` non-null writable 32 byte dengan `cbSize == 32`.
        unsafe { device_interface_data.write_unaligned(out) };
    }
    1
}

extern "win64" fn setup_di_get_device_property_w(
    device_info_set: u64,
    device_info_data: *const SpDevinfoDataLayout,
    property_key: *const u8,
    _property_type: *mut u32,
    _property_buffer: *mut u8,
    _property_buffer_size: u32,
    required_size: *mut u32,
    _flags: u32,
) -> u32 {
    if property_key.is_null() || device_info_data.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if !required_size.is_null() {
        // SAFETY: `required_size` non-null writable 4 byte.
        unsafe { required_size.write_unaligned(0) };
    }
    if lookup_entry_state(device_info_set, device_info_data).is_none() {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    }
    set_last_error_code(ERROR_NOT_FOUND);
    0
}

extern "win64" fn setup_di_destroy_device_info_list(device_info_set: u64) -> u32 {
    let Ok(mut table) = devinfo_table().lock() else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    if table.sets.remove(&device_info_set).is_some() {
        1
    } else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        0
    }
}

/// resolve_setupapi_symbol - Resolver modul builtin `setupapi.dll` untuk enumerasi HID (+ fallback DXVK).
pub fn resolve_setupapi_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return linux_host::win32::advapi32::resolve_setupapi_symbol(lookup);
    };
    let addr = match name {
        "SetupDiGetClassDevsW" => (setup_di_get_class_devs_w as *const ()).addr(),
        "SetupDiGetClassDevsExW" => (setup_di_get_class_devs_ex_w as *const ()).addr(),
        "SetupDiGetClassDevsA" => (setup_di_get_class_devs_a as *const ()).addr(),
        "SetupDiEnumDeviceInterfaces" => (setup_di_enum_device_interfaces as *const ()).addr(),
        "SetupDiGetDeviceInterfaceDetailW" => {
            (setup_di_get_device_interface_detail_w as *const ()).addr()
        }
        "SetupDiEnumDeviceInfo" => (setup_di_enum_device_info as *const ()).addr(),
        "SetupDiGetDeviceInstanceIdW" => (setup_di_get_device_instance_id_w as *const ()).addr(),
        "SetupDiGetDeviceInstanceIdA" => (setup_di_get_device_instance_id_a as *const ()).addr(),
        "SetupDiGetDeviceRegistryPropertyW" => {
            (setup_di_get_device_registry_property_w as *const ()).addr()
        }
        "SetupDiGetDeviceRegistryPropertyA" => {
            (setup_di_get_device_registry_property_a as *const ()).addr()
        }
        "SetupDiCreateDeviceInfoList" => (setup_di_create_device_info_list as *const ()).addr(),
        "SetupDiOpenDeviceInfoW" => (setup_di_open_device_info_w as *const ()).addr(),
        "SetupDiOpenDeviceInterfaceW" => (setup_di_open_device_interface_w as *const ()).addr(),
        "SetupDiGetDevicePropertyW" => (setup_di_get_device_property_w as *const ()).addr(),
        "SetupDiDestroyDeviceInfoList" => (setup_di_destroy_device_info_list as *const ()).addr(),
        _ => return linux_host::win32::advapi32::resolve_setupapi_symbol(lookup),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}


#[cfg(test)]
mod tests;
