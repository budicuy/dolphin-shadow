// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin `hid.dll` lengkap (19 simbol) di atas model kanonik `hid_gamepad` & `HidDeviceHook`.

use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::{Mutex, OnceLock};

use linux_host::runtime::hid_hook::active_hid_hook;
use linux_host::media_stubs_wave3b;
use linux_host::set_last_error_code;
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::input::hid_gamepad::{
    GUID_DEVINTERFACE_HID, HID_INPUT_REPORT_LEN, HID_OUTPUT_REPORT_LEN, HID_REPORT_ID,
    HID_USAGE_PAGE_BUTTON, HID_USAGE_PAGE_GENERIC, HIDP_STATUS_BUFFER_TOO_SMALL,
    HIDP_STATUS_INVALID_PREPARSED_DATA, HIDP_STATUS_INVALID_REPORT_LENGTH, HIDP_STATUS_SUCCESS,
    HIDP_STATUS_USAGE_NOT_FOUND, HIDP_STATUS_VALUE_OUT_OF_RANGE, HidAttributesLayout,
    HidButtonCapsLayout, HidCapsLayout, HidDataLayout, HidPreparsedDescriptorLayout,
    HidUsageAndPageLayout, HidValueCapsLayout, assign_universal_hid_ids, canonical_hid_button_caps,
    canonical_hid_caps, canonical_hid_value_caps, decode_hid_data, decode_hid_output_rumble,
    decode_hid_scaled_usage_value, decode_hid_usage_value, decode_hid_usages_ex,
};
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::utf8_to_utf16le;

use crate::evdev_hub::global_evdev_hub;

/// Handle modul builtin `hid.dll` (berbagi slot dengan stub `linux-host`).
pub const BUILTIN_HID_HANDLE: ModuleHandle = media_stubs_wave3b::BUILTIN_HID_HANDLE;

const HIDP_INPUT: u32 = 0;
const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_DEVICE_NOT_CONNECTED: u32 = 1167;

static REGISTERED_PPD: OnceLock<Mutex<HashMap<u64, (usize, bool)>>> = OnceLock::new();

fn ppd_registry() -> &'static Mutex<HashMap<u64, (usize, bool)>> {
    REGISTERED_PPD.get_or_init(|| Mutex::new(HashMap::new()))
}

/// register_external_preparsed - Mendaftarkan buffer `RIDI_PREPARSEDDATA` agar diterima `HidP_*`.
pub fn register_external_preparsed(addr: u64, slot: usize) {
    if addr == 0 {
        return;
    }
    if let Ok(mut map) = ppd_registry().lock() {
        map.entry(addr).or_insert((slot, false));
    }
}

fn alloc_preparsed_for_slot(slot: usize) -> u64 {
    let raw = Box::into_raw(Box::new(HidPreparsedDescriptorLayout::new_for_slot(slot)));
    let addr = raw.addr() as u64;
    if let Ok(mut map) = ppd_registry().lock() {
        map.insert(addr, (slot, true));
    }
    addr
}

fn preparsed_token_to_slot(token: u64) -> Option<usize> {
    if token == 0 {
        return None;
    }
    ppd_registry().lock().ok()?.get(&token).map(|&(slot, _)| slot)
}

fn free_preparsed_token(token: u64) -> bool {
    let entry = ppd_registry()
        .lock()
        .ok()
        .and_then(|mut map| map.remove(&token));
    let Some((_, owned)) = entry else {
        return false;
    };
    if owned {
        let ptr = core::ptr::with_exposed_provenance_mut::<HidPreparsedDescriptorLayout>(
            usize::try_from(token).unwrap_or(0),
        );
        // SAFETY: `token` dialokasikan via `Box::into_raw` oleh `alloc_preparsed_for_slot` dan baru dihapus dari tabel.
        unsafe { drop(Box::from_raw(ptr)) };
    }
    true
}

fn handle_to_slot(handle: u64) -> Option<usize> {
    active_hid_hook()?.query_slot(handle)
}

fn write_utf16_string(buf: *mut c_void, buf_len: u32, text: &str) -> u32 {
    if buf.is_null() || buf_len < 2 {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut encoded = utf8_to_utf16le(text);
    encoded.push(0);
    let byte_len = encoded.len().saturating_mul(2);
    let avail = usize::try_from(buf_len).unwrap_or(0);
    if byte_len > avail {
        let max_units = avail / 2;
        if max_units == 0 {
            set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        let dst = buf.cast::<u16>();
        for (i, unit) in encoded.iter().take(max_units - 1).enumerate() {
            // SAFETY: `buf` non-null writable sepanjang `buf_len >= max_units * 2`.
            unsafe { dst.add(i).write_unaligned(*unit) };
        }
        // SAFETY: terminator NUL tetap berada di dalam `buf_len`.
        unsafe { dst.add(max_units - 1).write_unaligned(0) };
        return 1;
    }
    let dst = buf.cast::<u16>();
    for (i, unit) in encoded.iter().enumerate() {
        // SAFETY: `buf` non-null writable sepanjang `buf_len >= byte_len`.
        unsafe { dst.add(i).write_unaligned(*unit) };
    }
    1
}

fn cstr_from_fixed_buf<'a>(buf: &'a [u8], fallback: &'a str) -> &'a str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    if end == 0 {
        return fallback;
    }
    core::str::from_utf8(&buf[..end]).unwrap_or(fallback)
}

fn read_report_slice<'a>(report: *const u8, report_len: u32) -> Option<&'a [u8]> {
    if report.is_null() {
        return None;
    }
    let len = usize::try_from(report_len).ok()?;
    if len < HID_INPUT_REPORT_LEN {
        return None;
    }
    // SAFETY: pemanggil Win32 menjamin `report` readable sepanjang `report_len` byte.
    Some(unsafe { core::slice::from_raw_parts(report, len) })
}

extern "win64" fn hid_d_get_hid_guid(hid_guid: *mut [u8; 16]) {
    if hid_guid.is_null() {
        return;
    }
    // SAFETY: `hid_guid` non-null writable 16 byte sesuai kontrak `HidD_GetHidGuid`.
    unsafe { hid_guid.write_unaligned(GUID_DEVINTERFACE_HID) };
}

extern "win64" fn hid_d_get_attributes(
    handle: u64,
    attributes: *mut HidAttributesLayout,
) -> u32 {
    if attributes.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `attributes` non-null readable 4 byte (`Size`).
    let size = unsafe { attributes.cast::<u32>().read_unaligned() };
    if size < 12 {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(slot) = handle_to_slot(handle) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let (vid, pid, _) = assign_universal_hid_ids(slot);
    let version = global_evdev_hub()
        .lock()
        .ok()
        .and_then(|mut h| h.snapshot_slot(slot))
        .map_or(0x0100, |s| s.version);
    let out = HidAttributesLayout {
        size: 12,
        vendor_id: vid,
        product_id: pid,
        version_number: version,
        pad0: 0,
    };
    // SAFETY: `attributes` non-null writable 12 byte (`size >= 12`).
    unsafe { attributes.write_unaligned(out) };
    1
}

extern "win64" fn hid_d_get_manufacturer_string(
    handle: u64,
    buffer: *mut c_void,
    buffer_length: u32,
) -> u32 {
    if handle_to_slot(handle).is_none() {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    }
    write_utf16_string(buffer, buffer_length, "Universal HID")
}

extern "win64" fn hid_d_get_product_string(
    handle: u64,
    buffer: *mut c_void,
    buffer_length: u32,
) -> u32 {
    let Some(slot) = handle_to_slot(handle) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let snap = global_evdev_hub()
        .lock()
        .ok()
        .and_then(|mut h| h.snapshot_slot(slot));
    match snap {
        Some(s) => {
            let name = cstr_from_fixed_buf(&s.name_utf8, "Universal HID Gamepad");
            write_utf16_string(buffer, buffer_length, name)
        }
        None => write_utf16_string(buffer, buffer_length, "Universal HID Gamepad"),
    }
}

extern "win64" fn hid_d_get_serial_number_string(
    handle: u64,
    buffer: *mut c_void,
    buffer_length: u32,
) -> u32 {
    let Some(slot) = handle_to_slot(handle) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let snap = global_evdev_hub()
        .lock()
        .ok()
        .and_then(|mut h| h.snapshot_slot(slot));
    match snap {
        Some(s) => {
            let serial = cstr_from_fixed_buf(&s.serial_utf8, "00000000");
            write_utf16_string(buffer, buffer_length, serial)
        }
        None => write_utf16_string(buffer, buffer_length, "00000000"),
    }
}

extern "win64" fn hid_d_get_preparsed_data(handle: u64, preparsed_data: *mut u64) -> u32 {
    if preparsed_data.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(slot) = handle_to_slot(handle) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    // SAFETY: `preparsed_data` non-null writable 8 byte.
    unsafe { preparsed_data.write_unaligned(alloc_preparsed_for_slot(slot)) };
    1
}

extern "win64" fn hid_d_free_preparsed_data(preparsed_data: u64) -> u32 {
    u32::from(free_preparsed_token(preparsed_data))
}

extern "win64" fn hid_p_get_caps(preparsed_data: u64, capabilities: *mut HidCapsLayout) -> u32 {
    if preparsed_token_to_slot(preparsed_data).is_none() || capabilities.is_null() {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    // SAFETY: `capabilities` non-null writable 64 byte (`HidCapsLayout`).
    unsafe { capabilities.write_unaligned(canonical_hid_caps()) };
    HIDP_STATUS_SUCCESS
}

extern "win64" fn hid_p_get_button_caps(
    report_type: u32,
    button_caps: *mut HidButtonCapsLayout,
    button_caps_length: *mut u16,
    preparsed_data: u64,
) -> u32 {
    if preparsed_token_to_slot(preparsed_data).is_none() || button_caps_length.is_null() {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    if report_type != HIDP_INPUT {
        // SAFETY: `button_caps_length` non-null writable 2 byte.
        unsafe { button_caps_length.write_unaligned(0) };
        return HIDP_STATUS_USAGE_NOT_FOUND;
    }
    // SAFETY: `button_caps_length` non-null readable/writable 2 byte.
    let cap = unsafe { button_caps_length.read_unaligned() };
    if cap < 1 || button_caps.is_null() {
        // SAFETY: `button_caps_length` non-null writable 2 byte.
        unsafe { button_caps_length.write_unaligned(1) };
        return HIDP_STATUS_BUFFER_TOO_SMALL;
    }
    // SAFETY: `button_caps` non-null writable minimal 1 elemen `HidButtonCapsLayout`.
    unsafe {
        button_caps.write_unaligned(canonical_hid_button_caps());
        button_caps_length.write_unaligned(1);
    }
    HIDP_STATUS_SUCCESS
}

extern "win64" fn hid_p_get_value_caps(
    report_type: u32,
    value_caps: *mut HidValueCapsLayout,
    value_caps_length: *mut u16,
    preparsed_data: u64,
) -> u32 {
    if preparsed_token_to_slot(preparsed_data).is_none() || value_caps_length.is_null() {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    if report_type != HIDP_INPUT {
        // SAFETY: `value_caps_length` non-null writable 2 byte.
        unsafe { value_caps_length.write_unaligned(0) };
        return HIDP_STATUS_USAGE_NOT_FOUND;
    }
    let caps = canonical_hid_value_caps();
    // SAFETY: `value_caps_length` non-null readable/writable 2 byte.
    let cap = unsafe { value_caps_length.read_unaligned() };
    if usize::from(cap) < caps.len() || value_caps.is_null() {
        // SAFETY: `value_caps_length` non-null writable 2 byte.
        unsafe { value_caps_length.write_unaligned(7) };
        return HIDP_STATUS_BUFFER_TOO_SMALL;
    }
    for (i, item) in caps.iter().enumerate() {
        // SAFETY: `value_caps` non-null writable minimal 7 elemen `HidValueCapsLayout`.
        unsafe { value_caps.add(i).write_unaligned(*item) };
    }
    // SAFETY: `value_caps_length` non-null writable 2 byte.
    unsafe { value_caps_length.write_unaligned(7) };
    HIDP_STATUS_SUCCESS
}

extern "win64" fn hid_p_max_data_list_length(report_type: u32, preparsed_data: u64) -> u32 {
    if preparsed_token_to_slot(preparsed_data).is_none() {
        return 0;
    }
    if report_type == HIDP_INPUT { 23 } else { 0 }
}

extern "win64" fn hid_p_get_data(
    report_type: u32,
    data_list: *mut HidDataLayout,
    data_length: *mut u32,
    preparsed_data: u64,
    report: *const u8,
    report_length: u32,
) -> u32 {
    if preparsed_token_to_slot(preparsed_data).is_none() || data_length.is_null() {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    if report_type != HIDP_INPUT {
        return HIDP_STATUS_USAGE_NOT_FOUND;
    }
    let Some(report_bytes) = read_report_slice(report, report_length) else {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    };
    // SAFETY: `data_length` non-null readable/writable 4 byte.
    let cap = usize::try_from(unsafe { data_length.read_unaligned() }).unwrap_or(0);
    if data_list.is_null() && cap > 0 {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    let mut tmp = [HidDataLayout::default(); 23];
    let count = match decode_hid_data(report_bytes, &mut tmp) {
        Ok(n) => n,
        Err(status) => return status,
    };
    if cap < count {
        // SAFETY: `data_length` non-null writable 4 byte.
        unsafe { data_length.write_unaligned(u32::try_from(count).unwrap_or(23)) };
        return HIDP_STATUS_BUFFER_TOO_SMALL;
    }
    for (i, entry) in tmp.iter().take(count).enumerate() {
        // SAFETY: `data_list` non-null writable minimal `count <= cap` elemen.
        unsafe { data_list.add(i).write_unaligned(*entry) };
    }
    // SAFETY: `data_length` non-null writable 4 byte.
    unsafe { data_length.write_unaligned(u32::try_from(count).unwrap_or(0)) };
    HIDP_STATUS_SUCCESS
}

extern "win64" fn hid_p_get_usage_value(
    report_type: u32,
    usage_page: u16,
    _link_collection: u16,
    usage: u16,
    usage_value: *mut u32,
    preparsed_data: u64,
    report: *const u8,
    report_length: u32,
) -> u32 {
    if preparsed_token_to_slot(preparsed_data).is_none() || usage_value.is_null() {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    if report_type != HIDP_INPUT {
        return HIDP_STATUS_USAGE_NOT_FOUND;
    }
    let Some(report_bytes) = read_report_slice(report, report_length) else {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    };
    match decode_hid_usage_value(report_bytes, usage_page, usage) {
        Ok(val) => {
            // SAFETY: `usage_value` non-null writable 4 byte.
            unsafe { usage_value.write_unaligned(val) };
            HIDP_STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

extern "win64" fn hid_p_get_scaled_usage_value(
    report_type: u32,
    usage_page: u16,
    _link_collection: u16,
    usage: u16,
    usage_value: *mut i32,
    preparsed_data: u64,
    report: *const u8,
    report_length: u32,
) -> u32 {
    if preparsed_token_to_slot(preparsed_data).is_none() || usage_value.is_null() {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    if report_type != HIDP_INPUT {
        return HIDP_STATUS_USAGE_NOT_FOUND;
    }
    let Some(report_bytes) = read_report_slice(report, report_length) else {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    };
    match decode_hid_scaled_usage_value(report_bytes, usage_page, usage) {
        Ok(val) => {
            // SAFETY: `usage_value` non-null writable 4 byte.
            unsafe { usage_value.write_unaligned(val) };
            HIDP_STATUS_SUCCESS
        }
        Err(status) => status,
    }
}

extern "win64" fn hid_p_get_usages_ex(
    report_type: u32,
    _link_collection: u16,
    button_list: *mut HidUsageAndPageLayout,
    usage_length: *mut u32,
    preparsed_data: u64,
    report: *const u8,
    report_length: u32,
) -> u32 {
    if preparsed_token_to_slot(preparsed_data).is_none() || usage_length.is_null() {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    if report_type != HIDP_INPUT {
        return HIDP_STATUS_USAGE_NOT_FOUND;
    }
    let Some(report_bytes) = read_report_slice(report, report_length) else {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    };
    // SAFETY: `usage_length` non-null readable/writable 4 byte.
    let cap = usize::try_from(unsafe { usage_length.read_unaligned() }).unwrap_or(0);
    if button_list.is_null() && cap > 0 {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    let mut tmp = [HidUsageAndPageLayout::default(); 16];
    let count = match decode_hid_usages_ex(report_bytes, &mut tmp) {
        Ok(n) => n,
        Err(status) => return status,
    };
    if cap < count {
        // SAFETY: `usage_length` non-null writable 4 byte.
        unsafe { usage_length.write_unaligned(u32::try_from(count).unwrap_or(16)) };
        return HIDP_STATUS_BUFFER_TOO_SMALL;
    }
    for (i, entry) in tmp.iter().take(count).enumerate() {
        // SAFETY: `button_list` non-null writable minimal `count <= cap` elemen.
        unsafe { button_list.add(i).write_unaligned(*entry) };
    }
    // SAFETY: `usage_length` non-null writable 4 byte.
    unsafe { usage_length.write_unaligned(u32::try_from(count).unwrap_or(0)) };
    HIDP_STATUS_SUCCESS
}

extern "win64" fn hid_p_set_usages(
    report_type: u32,
    usage_page: u16,
    _link_collection: u16,
    usage_list: *const u16,
    usage_length: *mut u32,
    preparsed_data: u64,
    report: *mut u8,
    report_length: u32,
) -> u32 {
    if preparsed_token_to_slot(preparsed_data).is_none() || usage_length.is_null() || report.is_null()
    {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    if report_type != HIDP_INPUT || usage_page != HID_USAGE_PAGE_BUTTON {
        return HIDP_STATUS_USAGE_NOT_FOUND;
    }
    let rep_len = usize::try_from(report_length).unwrap_or(0);
    if rep_len < HID_INPUT_REPORT_LEN {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    // SAFETY: `usage_length` readable 4 byte.
    let count = usize::try_from(unsafe { usage_length.read_unaligned() }).unwrap_or(0);
    if count > 0 && usage_list.is_null() {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    // SAFETY: `report` writable sepanjang `HID_INPUT_REPORT_LEN <= rep_len`.
    let dst = unsafe { core::slice::from_raw_parts_mut(report, HID_INPUT_REPORT_LEN) };
    dst[0] = HID_REPORT_ID;
    let mut buttons = u16::from_le_bytes([dst[1], dst[2]]);
    let mut applied = 0u32;
    for i in 0..count {
        // SAFETY: `usage_list` readable minimal `count` elemen.
        let usage = unsafe { usage_list.add(i).read_unaligned() };
        if (1..=16).contains(&usage) {
            buttons |= 1u16 << (usage - 1);
            applied = applied.saturating_add(1);
        } else {
            dst[1..3].copy_from_slice(&buttons.to_le_bytes());
            // SAFETY: `usage_length` non-null writable 4 byte.
            unsafe { usage_length.write_unaligned(applied) };
            return HIDP_STATUS_USAGE_NOT_FOUND;
        }
    }
    dst[1..3].copy_from_slice(&buttons.to_le_bytes());
    // SAFETY: `usage_length` non-null writable 4 byte.
    unsafe { usage_length.write_unaligned(applied) };
    HIDP_STATUS_SUCCESS
}

extern "win64" fn hid_p_set_usage_value(
    report_type: u32,
    usage_page: u16,
    _link_collection: u16,
    usage: u16,
    usage_value: u32,
    preparsed_data: u64,
    report: *mut u8,
    report_length: u32,
) -> u32 {
    if preparsed_token_to_slot(preparsed_data).is_none() || report.is_null() {
        return HIDP_STATUS_INVALID_PREPARSED_DATA;
    }
    if report_type != HIDP_INPUT || usage_page != HID_USAGE_PAGE_GENERIC {
        return HIDP_STATUS_USAGE_NOT_FOUND;
    }
    let rep_len = usize::try_from(report_length).unwrap_or(0);
    if rep_len < HID_INPUT_REPORT_LEN {
        return HIDP_STATUS_INVALID_REPORT_LENGTH;
    }
    // SAFETY: `report` writable sepanjang `HID_INPUT_REPORT_LEN <= rep_len`.
    let dst = unsafe { core::slice::from_raw_parts_mut(report, HID_INPUT_REPORT_LEN) };
    dst[0] = HID_REPORT_ID;
    match usage {
        0x30 => {
            let Ok(v) = u16::try_from(usage_value) else {
                return HIDP_STATUS_VALUE_OUT_OF_RANGE;
            };
            dst[3..5].copy_from_slice(&v.to_le_bytes());
        }
        0x31 => {
            let Ok(v) = u16::try_from(usage_value) else {
                return HIDP_STATUS_VALUE_OUT_OF_RANGE;
            };
            dst[5..7].copy_from_slice(&v.to_le_bytes());
        }
        0x32 => {
            let Ok(v) = u8::try_from(usage_value) else {
                return HIDP_STATUS_VALUE_OUT_OF_RANGE;
            };
            dst[11] = v;
        }
        0x33 => {
            let Ok(v) = u16::try_from(usage_value) else {
                return HIDP_STATUS_VALUE_OUT_OF_RANGE;
            };
            dst[7..9].copy_from_slice(&v.to_le_bytes());
        }
        0x34 => {
            let Ok(v) = u16::try_from(usage_value) else {
                return HIDP_STATUS_VALUE_OUT_OF_RANGE;
            };
            dst[9..11].copy_from_slice(&v.to_le_bytes());
        }
        0x35 => {
            let Ok(v) = u8::try_from(usage_value) else {
                return HIDP_STATUS_VALUE_OUT_OF_RANGE;
            };
            dst[12] = v;
        }
        0x39 => {
            if usage_value > 8 {
                return HIDP_STATUS_VALUE_OUT_OF_RANGE;
            }
            dst[13] = u8::try_from(usage_value).unwrap_or(8);
        }
        _ => return HIDP_STATUS_USAGE_NOT_FOUND,
    }
    HIDP_STATUS_SUCCESS
}

extern "win64" fn hid_d_set_output_report(
    handle: u64,
    report_buffer: *const u8,
    report_buffer_length: u32,
) -> u32 {
    if report_buffer.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let len = usize::try_from(report_buffer_length).unwrap_or(0);
    if len < HID_OUTPUT_REPORT_LEN {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: `report_buffer` non-null readable sepanjang `len` byte.
    let slice = unsafe { core::slice::from_raw_parts(report_buffer, len) };
    if decode_hid_output_rumble(slice).is_none() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Some(hook) = active_hid_hook() else {
        set_last_error_code(ERROR_DEVICE_NOT_CONNECTED);
        return 0;
    };
    if hook.write_report(handle, slice).is_some() {
        1
    } else {
        set_last_error_code(ERROR_DEVICE_NOT_CONNECTED);
        0
    }
}

extern "win64" fn hid_d_get_feature(
    handle: u64,
    report_buffer: *mut u8,
    report_buffer_length: u32,
) -> u32 {
    if report_buffer.is_null() || report_buffer_length == 0 {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if handle_to_slot(handle).is_none() {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    }
    set_last_error_code(ERROR_INVALID_PARAMETER);
    0
}

/// resolve_hid_symbol - Resolver modul builtin `hid.dll` lengkap (19 simbol + fallback `linux-host`).
pub fn resolve_hid_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return media_stubs_wave3b::resolve_hid_symbol(lookup);
    };
    let addr = match name {
        "HidD_GetHidGuid" => (hid_d_get_hid_guid as *const ()).addr(),
        "HidD_GetAttributes" => (hid_d_get_attributes as *const ()).addr(),
        "HidD_GetManufacturerString" => (hid_d_get_manufacturer_string as *const ()).addr(),
        "HidD_GetProductString" => (hid_d_get_product_string as *const ()).addr(),
        "HidD_GetSerialNumberString" => (hid_d_get_serial_number_string as *const ()).addr(),
        "HidD_GetPreparsedData" => (hid_d_get_preparsed_data as *const ()).addr(),
        "HidD_FreePreparsedData" => (hid_d_free_preparsed_data as *const ()).addr(),
        "HidP_GetCaps" => (hid_p_get_caps as *const ()).addr(),
        "HidP_GetButtonCaps" => (hid_p_get_button_caps as *const ()).addr(),
        "HidP_GetValueCaps" => (hid_p_get_value_caps as *const ()).addr(),
        "HidP_GetData" => (hid_p_get_data as *const ()).addr(),
        "HidP_GetUsageValue" => (hid_p_get_usage_value as *const ()).addr(),
        "HidP_GetScaledUsageValue" => (hid_p_get_scaled_usage_value as *const ()).addr(),
        "HidP_GetUsagesEx" => (hid_p_get_usages_ex as *const ()).addr(),
        "HidP_MaxDataListLength" => (hid_p_max_data_list_length as *const ()).addr(),
        "HidP_SetUsages" => (hid_p_set_usages as *const ()).addr(),
        "HidP_SetUsageValue" => (hid_p_set_usage_value as *const ()).addr(),
        "HidD_SetOutputReport" => (hid_d_set_output_report as *const ()).addr(),
        "HidD_GetFeature" => (hid_d_get_feature as *const ()).addr(),
        _ => return media_stubs_wave3b::resolve_hid_symbol(lookup),
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicU16, Ordering};
    use linux_host::runtime::hid_hook::{HidDeviceHook, HidReadOutcome, set_active_hid_hook};
    use std::sync::Mutex;
    use windows_runtime::input::hid_gamepad::{
        CanonicalGamepadState, UNIVERSAL_XINPUT_PID, UNIVERSAL_XINPUT_VID, encode_hid_input_report,
    };

    static TEST_HOOK_LOCK: Mutex<()> = Mutex::new(());
    static LAST_RUMBLE_LEFT: AtomicU16 = AtomicU16::new(0);
    static LAST_RUMBLE_RIGHT: AtomicU16 = AtomicU16::new(0);

    struct MockHidHook;
    static MOCK_HID_HOOK: MockHidHook = MockHidHook;

    impl HidDeviceHook for MockHidHook {
        fn open_device(&self, _path_utf8: &[u8], _overlapped: bool) -> Option<u64> {
            Some(0x5400_0000_0000_0001)
        }
        fn read_report(&self, _handle: u64, _dst: &mut [u8], _overlapped: bool) -> HidReadOutcome {
            HidReadOutcome::Pending
        }
        fn poll_overlapped(&self, _handle: u64, _wait: bool, _dst: &mut [u8]) -> HidReadOutcome {
            HidReadOutcome::Pending
        }
        fn write_report(&self, handle: u64, src: &[u8]) -> Option<usize> {
            if handle != 0x5400_0000_0000_0001 {
                return None;
            }
            let (l, r) = decode_hid_output_rumble(src)?;
            LAST_RUMBLE_LEFT.store(l, Ordering::Release);
            LAST_RUMBLE_RIGHT.store(r, Ordering::Release);
            Some(src.len())
        }
        fn cancel_io(&self, _handle: u64) -> bool {
            false
        }
        fn close_device(&self, _handle: u64) -> bool {
            true
        }
        fn query_device_path(&self, _handle: u64, _out: &mut [u8; 128]) -> Option<usize> {
            None
        }
        fn query_slot(&self, handle: u64) -> Option<usize> {
            (handle == 0x5400_0000_0000_0001).then_some(0)
        }
    }

    struct HookGuard(Option<&'static dyn HidDeviceHook>);
    impl Drop for HookGuard {
        fn drop(&mut self) {
            set_active_hid_hook(self.0);
        }
    }

    #[test]
    fn hid_api_resolves_all_19_symbols_and_decodes_preparsed_report() {
        let _guard = TEST_HOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = active_hid_hook();
        set_active_hid_hook(Some(&MOCK_HID_HOOK));
        let _restore = HookGuard(prev);

        let all_19 = [
            "HidD_GetHidGuid",
            "HidD_GetAttributes",
            "HidD_GetManufacturerString",
            "HidD_GetProductString",
            "HidD_GetSerialNumberString",
            "HidD_GetPreparsedData",
            "HidD_FreePreparsedData",
            "HidP_GetCaps",
            "HidP_GetButtonCaps",
            "HidP_GetValueCaps",
            "HidP_GetData",
            "HidP_GetUsageValue",
            "HidP_GetScaledUsageValue",
            "HidP_GetUsagesEx",
            "HidP_MaxDataListLength",
            "HidP_SetUsages",
            "HidP_SetUsageValue",
            "HidD_SetOutputReport",
            "HidD_GetFeature",
        ];
        for sym in all_19 {
            assert!(
                resolve_hid_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing symbol {sym}"
            );
        }

        let mut guid = [0u8; 16];
        hid_d_get_hid_guid(&mut guid);
        assert_eq!(guid, GUID_DEVINTERFACE_HID);

        let h = 0x5400_0000_0000_0001u64;
        let mut attrs = HidAttributesLayout {
            size: 12,
            ..HidAttributesLayout::default()
        };
        assert_eq!(hid_d_get_attributes(h, &mut attrs), 1);
        assert_eq!(attrs.vendor_id, UNIVERSAL_XINPUT_VID);
        assert_eq!(attrs.product_id, UNIVERSAL_XINPUT_PID);

        let mut ppd = 0u64;
        assert_eq!(hid_d_get_preparsed_data(h, &mut ppd), 1);
        assert_ne!(ppd, 0);

        let mut caps = HidCapsLayout::default();
        assert_eq!(hid_p_get_caps(ppd, &mut caps), HIDP_STATUS_SUCCESS);
        assert_eq!(caps.input_report_byte_length, 16);
        assert_eq!(hid_p_max_data_list_length(HIDP_INPUT, ppd), 23);

        let mut btn_caps = HidButtonCapsLayout::default();
        let mut btn_len = 1u16;
        assert_eq!(
            hid_p_get_button_caps(HIDP_INPUT, &mut btn_caps, &mut btn_len, ppd),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(btn_len, 1);

        let mut val_caps = [HidValueCapsLayout::default(); 7];
        let mut val_len = 7u16;
        assert_eq!(
            hid_p_get_value_caps(HIDP_INPUT, val_caps.as_mut_ptr(), &mut val_len, ppd),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(val_len, 7);

        let mut st = CanonicalGamepadState::neutral(0);
        st.buttons_mask = 0b0101; // tombol 1 dan 3
        st.lx = 16_384;
        st.lt = 200;
        let report = encode_hid_input_report(&st);

        let mut data = [HidDataLayout::default(); 23];
        let mut data_len = 23u32;
        assert_eq!(
            hid_p_get_data(
                HIDP_INPUT,
                data.as_mut_ptr(),
                &mut data_len,
                ppd,
                report.as_ptr(),
                report.len() as u32
            ),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(data_len, 9); // 2 tombol + 7 sumbu

        let mut raw_lt = 0u32;
        assert_eq!(
            hid_p_get_usage_value(
                HIDP_INPUT,
                HID_USAGE_PAGE_GENERIC,
                0,
                0x32,
                &mut raw_lt,
                ppd,
                report.as_ptr(),
                report.len() as u32
            ),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(raw_lt, 200);

        let mut scaled_lx = 0i32;
        assert_eq!(
            hid_p_get_scaled_usage_value(
                HIDP_INPUT,
                HID_USAGE_PAGE_GENERIC,
                0,
                0x30,
                &mut scaled_lx,
                ppd,
                report.as_ptr(),
                report.len() as u32
            ),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(scaled_lx, 16_384);

        let mut usages = [HidUsageAndPageLayout::default(); 16];
        let mut usages_len = 16u32;
        assert_eq!(
            hid_p_get_usages_ex(
                HIDP_INPUT,
                0,
                usages.as_mut_ptr(),
                &mut usages_len,
                ppd,
                report.as_ptr(),
                report.len() as u32
            ),
            HIDP_STATUS_SUCCESS
        );
        assert_eq!(usages_len, 2);
        assert_eq!(usages[0].usage, 1);
        assert_eq!(usages[1].usage, 3);

        assert_eq!(hid_d_free_preparsed_data(ppd), 1);
    }

    #[test]
    fn hid_api_output_report_and_fallback_safety() {
        let _guard = TEST_HOOK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = active_hid_hook();
        set_active_hid_hook(Some(&MOCK_HID_HOOK));
        let _restore = HookGuard(prev);

        LAST_RUMBLE_LEFT.store(0, Ordering::Release);
        LAST_RUMBLE_RIGHT.store(0, Ordering::Release);
        let h = 0x5400_0000_0000_0001u64;

        let short = [HID_REPORT_ID, 1, 2];
        assert_eq!(hid_d_set_output_report(h, short.as_ptr(), 3), 0);
        assert_eq!(hid_d_set_output_report(h, core::ptr::null(), 8), 0);

        let mut out = [0u8; 8];
        out[0] = HID_REPORT_ID;
        out[1..3].copy_from_slice(&0x1234u16.to_le_bytes());
        out[3..5].copy_from_slice(&0x5678u16.to_le_bytes());
        assert_eq!(hid_d_set_output_report(h, out.as_ptr(), 8), 1);
        assert_eq!(LAST_RUMBLE_LEFT.load(Ordering::Acquire), 0x1234);
        assert_eq!(LAST_RUMBLE_RIGHT.load(Ordering::Acquire), 0x5678);

        let mut caps = HidCapsLayout::default();
        assert_eq!(
            hid_p_get_caps(0xDEAD_BEEF, &mut caps),
            HIDP_STATUS_INVALID_PREPARSED_DATA
        );

        let ext_buf = HidPreparsedDescriptorLayout::new_for_slot(0);
        let ext_addr = core::ptr::from_ref(&ext_buf).addr() as u64;
        register_external_preparsed(ext_addr, 0);
        assert_eq!(hid_p_get_caps(ext_addr, &mut caps), HIDP_STATUS_SUCCESS);
        let _ = free_preparsed_token(ext_addr);

        let ppd = alloc_preparsed_for_slot(0);
        let mut rep = [0u8; 16];
        let mut short_len = 1u32;
        let bad_usage = 99u16;
        assert_eq!(
            hid_p_set_usages(
                HIDP_INPUT,
                HID_USAGE_PAGE_BUTTON,
                0,
                &bad_usage,
                &mut short_len,
                ppd,
                rep.as_mut_ptr(),
                8,
            ),
            HIDP_STATUS_INVALID_REPORT_LENGTH
        );
        assert_eq!(
            hid_p_set_usages(
                HIDP_INPUT,
                HID_USAGE_PAGE_BUTTON,
                0,
                &bad_usage,
                &mut short_len,
                ppd,
                rep.as_mut_ptr(),
                16,
            ),
            HIDP_STATUS_USAGE_NOT_FOUND
        );
        assert_eq!(short_len, 0);
        assert_eq!(
            hid_p_set_usage_value(
                HIDP_INPUT,
                HID_USAGE_PAGE_GENERIC,
                0,
                0x39,
                256,
                ppd,
                rep.as_mut_ptr(),
                16,
            ),
            HIDP_STATUS_VALUE_OUT_OF_RANGE
        );
        assert_eq!(hid_d_free_preparsed_data(ppd), 1);
    }
}
