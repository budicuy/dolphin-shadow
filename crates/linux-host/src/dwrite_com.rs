// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi COM DirectWrite minimal `#![no_std]` berbasis font TrueType sistem host Linux.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::syscall::{FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_fstat_size, sys_openat, sys_read};

const S_OK: u32 = 0;
const E_NOINTERFACE: u32 = 0x8000_4002;
const E_POINTER: u32 = 0x8000_4003;
const E_NOTIMPL: u32 = 0x8000_4001;
const E_INVALIDARG: u32 = 0x8007_0057;
const E_INSUFFICIENT_BUFFER: u32 = 0x8007_007A;
const E_FAIL: u32 = 0x8000_4005;

const DWRITE_FONT_WEIGHT_NORMAL: u32 = 400;
const DWRITE_FONT_STRETCH_NORMAL: u32 = 5;
const DWRITE_FONT_STYLE_NORMAL: u32 = 0;
const DWRITE_FONT_FACE_TYPE_TRUETYPE: u32 = 1;
const DWRITE_FONT_FILE_TYPE_TRUETYPE: u32 = 2;

const MAX_FONT_BYTES: u64 = 16 * 1024 * 1024;

const FONT_CANDIDATES: &[&[u8]] = &[
    b"/usr/share/fonts/TTF/DejaVuSans.ttf\0",
    b"/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf\0",
    b"/usr/share/fonts/liberation/LiberationSans-Regular.ttf\0",
    b"/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf\0",
    b"/usr/share/fonts/Adwaita/AdwaitaSans-Regular.ttf\0",
    b"/usr/share/fonts/noto/NotoSans-Regular.ttf\0",
    b"/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf\0",
    b"/usr/share/fonts/gnu-free/FreeSans.ttf\0",
    b"/usr/share/fonts/truetype/freefont/FreeSans.ttf\0",
];

const IID_IUNKNOWN: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const IID_IDWRITE_FACTORY: [u8; 16] = [
    0x5A, 0xEE, 0x59, 0xB8, 0x38, 0xD8, 0x5B, 0x4B, 0xA2, 0xE8, 0x1A, 0xDC, 0x7D, 0x93, 0xDB, 0x48,
];
const IID_IDWRITE_FONT_COLLECTION: [u8; 16] = [
    0x02, 0xEE, 0x4C, 0xA8, 0xEA, 0x3E, 0xEE, 0x4E, 0xA8, 0x27, 0x87, 0xC1, 0xA0, 0x2A, 0x0F, 0xCC,
];

const FAMILY_NAME_UTF16: &[u16] = &[b'D' as u16, b'e' as u16, b'j' as u16, b'a' as u16, b'V' as u16, b'u' as u16, b' ' as u16, b'S' as u16, b'a' as u16, b'n' as u16, b's' as u16];
const FACE_NAME_UTF16: &[u16] = &[b'R' as u16, b'e' as u16, b'g' as u16, b'u' as u16, b'l' as u16, b'a' as u16, b'r' as u16];
const LOCALE_UTF16: &[u16] = &[b'e' as u16, b'n' as u16, b'-' as u16, b'U' as u16, b'S' as u16];
const REF_KEY_BYTES: &[u8] = b"system-sans-regular";

#[repr(C)]
#[derive(Clone, Copy)]
struct DWriteFontMetrics {
    design_units_per_em: u16,
    ascent: u16,
    descent: u16,
    line_gap: i16,
    cap_height: u16,
    x_height: u16,
    underline_position: i16,
    underline_thickness: u16,
    strikethrough_position: i16,
    strikethrough_thickness: u16,
}
const _: () = assert!(core::mem::size_of::<DWriteFontMetrics>() == 20);

const DEFAULT_METRICS: DWriteFontMetrics = DWriteFontMetrics {
    design_units_per_em: 2048,
    ascent: 1901,
    descent: 483,
    line_gap: 0,
    cap_height: 1493,
    x_height: 1118,
    underline_position: -180,
    underline_thickness: 90,
    strikethrough_position: 530,
    strikethrough_thickness: 90,
};

#[repr(C)]
struct ComObj {
    vtbl: *const usize,
    tag: u8,
}
// SAFETY: Objek COM statis hanya menunjuk vtable dan data read-only imutabel.
unsafe impl Sync for ComObj {}

struct DWriteState {
    factory: ComObj,
    collection: ComObj,
    family: ComObj,
    font: ComObj,
    font_face: ComObj,
    font_file: ComObj,
    loader: ComObj,
    stream: ComObj,
    family_names: ComObj,
    face_names: ComObj,
    font_bytes: Vec<u8>,
}

struct DWriteVtbls {
    factory: [usize; 24],
    collection: [usize; 7],
    family: [usize; 9],
    font: [usize; 14],
    font_face: [usize; 18],
    font_file: [usize; 6],
    loader: [usize; 4],
    stream: [usize; 7],
    strings: [usize; 9],
}

static INIT_DONE: AtomicBool = AtomicBool::new(false);
static INIT_LOCK: AtomicBool = AtomicBool::new(false);
static STATE_PTR: AtomicU64 = AtomicU64::new(0);

fn load_system_ttf() -> Vec<u8> {
    for path in FONT_CANDIDATES {
        let Ok(fd) = sys_openat(FileDescriptor::AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0) else {
            continue;
        };
        let Ok(sz) = sys_fstat_size(fd) else {
            let _ = sys_close(fd);
            continue;
        };
        if sz == 0 || sz > MAX_FONT_BYTES {
            let _ = sys_close(fd);
            continue;
        }
        let Ok(len) = usize::try_from(sz) else {
            let _ = sys_close(fd);
            continue;
        };
        let mut buf = alloc::vec![0u8; len];
        let mut off = 0usize;
        while off < len {
            match sys_read(fd, &mut buf[off..]) {
                Ok(0) => break,
                Ok(n) => off = off.saturating_add(n),
                Err(_) => {
                    off = 0;
                    break;
                }
            }
        }
        let _ = sys_close(fd);
        if off > 0 {
            buf.truncate(off);
            return buf;
        }
    }
    Vec::new()
}

fn state_ref() -> &'static DWriteState {
    if !INIT_DONE.load(Ordering::Acquire) {
        let _ = init_dwrite_state();
    }
    let ptr = core::ptr::with_exposed_provenance::<DWriteState>(
        usize::try_from(STATE_PTR.load(Ordering::Acquire)).unwrap_or(0),
    );
    // SAFETY: `STATE_PTR` diinisialisasi sekali via `Box::leak` sebelum `INIT_DONE = true`.
    unsafe { &*ptr }
}

fn matches_iid(iid_ptr: *const u8, expected: &[u8; 16]) -> bool {
    if iid_ptr.is_null() {
        return false;
    }
    // SAFETY: Pemanggil Win64 menjamin `iid_ptr` readable 16 byte bila non-null.
    unsafe { core::slice::from_raw_parts(iid_ptr, 16) == expected }
}

fn write_out_u64(out: *mut u64, val: u64) -> bool {
    if out.is_null() {
        return false;
    }
    // SAFETY: `out` sudah dipastikan non-null dan writable 8 byte oleh kontrak Win64.
    unsafe { out.write(val) };
    true
}

fn addr_of_obj(obj: &ComObj) -> u64 {
    u64::try_from(core::ptr::from_ref(obj).addr()).unwrap_or(0)
}

extern "win64" fn dw_add_ref(_this: u64) -> u32 {
    1
}

extern "win64" fn dw_release(_this: u64) -> u32 {
    1
}

extern "win64" fn dw_not_impl() -> u32 {
    E_NOTIMPL
}

extern "win64" fn dw_generic_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    if !write_out_u64(ppv, 0) {
        return E_POINTER;
    }
    if matches_iid(iid, &IID_IUNKNOWN) {
        write_out_u64(ppv, this);
        return S_OK;
    }
    E_NOINTERFACE
}

extern "win64" fn dw_factory_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    if !write_out_u64(ppv, 0) {
        return E_POINTER;
    }
    if matches_iid(iid, &IID_IUNKNOWN) || matches_iid(iid, &IID_IDWRITE_FACTORY) {
        write_out_u64(ppv, this);
        return S_OK;
    }
    E_NOINTERFACE
}

extern "win64" fn dw_factory_get_sys_collection(
    _this: u64,
    pp_collection: *mut u64,
    _check_for_updates: i32,
) -> u32 {
    if !write_out_u64(pp_collection, addr_of_obj(&state_ref().collection)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_coll_qi(this: u64, iid: *const u8, ppv: *mut u64) -> u32 {
    if !write_out_u64(ppv, 0) {
        return E_POINTER;
    }
    if matches_iid(iid, &IID_IUNKNOWN) || matches_iid(iid, &IID_IDWRITE_FONT_COLLECTION) {
        write_out_u64(ppv, this);
        return S_OK;
    }
    E_NOINTERFACE
}

extern "win64" fn dw_coll_get_family_count(_this: u64) -> u32 {
    if state_ref().font_bytes.is_empty() { 0 } else { 1 }
}

extern "win64" fn dw_coll_get_family(_this: u64, index: u32, pp_family: *mut u64) -> u32 {
    if index != 0 || state_ref().font_bytes.is_empty() {
        write_out_u64(pp_family, 0);
        return E_INVALIDARG;
    }
    if !write_out_u64(pp_family, addr_of_obj(&state_ref().family)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_coll_find_family(
    _this: u64,
    _name: *const u16,
    index_out: *mut u32,
    exists_out: *mut i32,
) -> u32 {
    let has_font = !state_ref().font_bytes.is_empty();
    if !index_out.is_null() {
        // SAFETY: `index_out` non-null writable 4 byte.
        unsafe { index_out.write(0) };
    }
    if !exists_out.is_null() {
        // SAFETY: `exists_out` non-null writable 4 byte.
        unsafe { exists_out.write(i32::from(has_font)) };
    }
    S_OK
}

extern "win64" fn dw_coll_get_font_from_face(
    _this: u64,
    _font_face: u64,
    pp_font: *mut u64,
) -> u32 {
    if state_ref().font_bytes.is_empty() {
        write_out_u64(pp_font, 0);
        return E_FAIL;
    }
    if !write_out_u64(pp_font, addr_of_obj(&state_ref().font)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_family_get_collection(_this: u64, pp_collection: *mut u64) -> u32 {
    if !write_out_u64(pp_collection, addr_of_obj(&state_ref().collection)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_family_get_font_count(_this: u64) -> u32 {
    1
}

extern "win64" fn dw_family_get_font(_this: u64, index: u32, pp_font: *mut u64) -> u32 {
    if index != 0 {
        write_out_u64(pp_font, 0);
        return E_INVALIDARG;
    }
    if !write_out_u64(pp_font, addr_of_obj(&state_ref().font)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_family_get_family_names(_this: u64, pp_names: *mut u64) -> u32 {
    if !write_out_u64(pp_names, addr_of_obj(&state_ref().family_names)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_family_get_first_matching_font(
    _this: u64,
    _weight: u32,
    _stretch: u32,
    _style: u32,
    pp_font: *mut u64,
) -> u32 {
    if !write_out_u64(pp_font, addr_of_obj(&state_ref().font)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_family_get_matching_fonts(
    _this: u64,
    _weight: u32,
    _stretch: u32,
    _style: u32,
    pp_list: *mut u64,
) -> u32 {
    if !write_out_u64(pp_list, addr_of_obj(&state_ref().family)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_font_get_family(_this: u64, pp_family: *mut u64) -> u32 {
    if !write_out_u64(pp_family, addr_of_obj(&state_ref().family)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_font_get_weight(_this: u64) -> u32 {
    DWRITE_FONT_WEIGHT_NORMAL
}

extern "win64" fn dw_font_get_stretch(_this: u64) -> u32 {
    DWRITE_FONT_STRETCH_NORMAL
}

extern "win64" fn dw_font_get_style(_this: u64) -> u32 {
    DWRITE_FONT_STYLE_NORMAL
}

extern "win64" fn dw_font_ret_zero(_this: u64) -> u32 {
    0
}

extern "win64" fn dw_font_get_face_names(_this: u64, pp_names: *mut u64) -> u32 {
    if !write_out_u64(pp_names, addr_of_obj(&state_ref().face_names)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_font_get_info_strings(
    _this: u64,
    _id: u32,
    pp_strings: *mut u64,
    exists: *mut i32,
) -> u32 {
    write_out_u64(pp_strings, 0);
    if !exists.is_null() {
        // SAFETY: `exists` non-null writable 4 byte.
        unsafe { exists.write(0) };
    }
    S_OK
}

extern "win64" fn dw_font_get_metrics(_this: u64, metrics_out: *mut DWriteFontMetrics) {
    if !metrics_out.is_null() {
        // SAFETY: `metrics_out` non-null writable 20 byte.
        unsafe { core::ptr::write_unaligned(metrics_out, DEFAULT_METRICS) };
    }
}

extern "win64" fn dw_font_has_character(_this: u64, _cp: u32, exists: *mut i32) -> u32 {
    if !exists.is_null() {
        // SAFETY: `exists` non-null writable 4 byte.
        unsafe { exists.write(1) };
    }
    S_OK
}

extern "win64" fn dw_font_create_font_face(_this: u64, pp_face: *mut u64) -> u32 {
    if !write_out_u64(pp_face, addr_of_obj(&state_ref().font_face)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_face_get_type(_this: u64) -> u32 {
    DWRITE_FONT_FACE_TYPE_TRUETYPE
}

extern "win64" fn dw_face_get_files(
    _this: u64,
    num_files: *mut u32,
    font_files: *mut u64,
) -> u32 {
    if num_files.is_null() {
        return E_POINTER;
    }
    if font_files.is_null() {
        // SAFETY: `num_files` non-null writable 4 byte.
        unsafe { num_files.write(1) };
        return S_OK;
    }
    // SAFETY: `num_files` non-null readable/writable 4 byte.
    let cap = unsafe { num_files.read() };
    // SAFETY: `num_files` non-null writable 4 byte.
    unsafe { num_files.write(1) };
    if cap == 0 {
        return E_INSUFFICIENT_BUFFER;
    }
    write_out_u64(font_files, addr_of_obj(&state_ref().font_file));
    S_OK
}

extern "win64" fn dw_face_get_glyph_count(_this: u64) -> u16 {
    256
}

extern "win64" fn dw_face_try_get_font_table(
    _this: u64,
    _tag: u32,
    table_data: *mut u64,
    table_size: *mut u32,
    table_ctx: *mut u64,
    exists: *mut i32,
) -> u32 {
    write_out_u64(table_data, 0);
    if !table_size.is_null() {
        // SAFETY: `table_size` non-null writable 4 byte.
        unsafe { table_size.write(0) };
    }
    write_out_u64(table_ctx, 0);
    if !exists.is_null() {
        // SAFETY: `exists` non-null writable 4 byte.
        unsafe { exists.write(0) };
    }
    S_OK
}

extern "win64" fn dw_face_release_font_table(_this: u64, _ctx: u64) {}

extern "win64" fn dw_file_get_ref_key(
    _this: u64,
    key_out: *mut u64,
    key_size_out: *mut u32,
) -> u32 {
    write_out_u64(key_out, u64::try_from(REF_KEY_BYTES.as_ptr().addr()).unwrap_or(0));
    if !key_size_out.is_null() {
        // SAFETY: `key_size_out` non-null writable 4 byte.
        unsafe { key_size_out.write(u32::try_from(REF_KEY_BYTES.len()).unwrap_or(0)) };
    }
    S_OK
}

extern "win64" fn dw_file_get_loader(_this: u64, pp_loader: *mut u64) -> u32 {
    if !write_out_u64(pp_loader, addr_of_obj(&state_ref().loader)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_file_analyze(
    _this: u64,
    is_supported: *mut i32,
    file_type: *mut u32,
    face_type: *mut u32,
    num_faces: *mut u32,
) -> u32 {
    let ok = !state_ref().font_bytes.is_empty();
    if !is_supported.is_null() {
        // SAFETY: `is_supported` non-null writable 4 byte.
        unsafe { is_supported.write(i32::from(ok)) };
    }
    if !file_type.is_null() {
        // SAFETY: `file_type` non-null writable 4 byte.
        unsafe { file_type.write(DWRITE_FONT_FILE_TYPE_TRUETYPE) };
    }
    if !face_type.is_null() {
        // SAFETY: `face_type` non-null writable 4 byte.
        unsafe { face_type.write(DWRITE_FONT_FACE_TYPE_TRUETYPE) };
    }
    if !num_faces.is_null() {
        // SAFETY: `num_faces` non-null writable 4 byte.
        unsafe { num_faces.write(u32::from(ok)) };
    }
    S_OK
}

extern "win64" fn dw_loader_create_stream(
    _this: u64,
    _key: *const u8,
    _key_size: u32,
    pp_stream: *mut u64,
) -> u32 {
    if !write_out_u64(pp_stream, addr_of_obj(&state_ref().stream)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_stream_read_fragment(
    _this: u64,
    fragment_start: *mut u64,
    file_offset: u64,
    fragment_size: u64,
    fragment_ctx: *mut u64,
) -> u32 {
    write_out_u64(fragment_ctx, 0);
    let bytes = &state_ref().font_bytes;
    let Ok(off) = usize::try_from(file_offset) else {
        write_out_u64(fragment_start, 0);
        return E_INVALIDARG;
    };
    let Ok(sz) = usize::try_from(fragment_size) else {
        write_out_u64(fragment_start, 0);
        return E_INVALIDARG;
    };
    let Some(end) = off.checked_add(sz) else {
        write_out_u64(fragment_start, 0);
        return E_INVALIDARG;
    };
    if end > bytes.len() {
        write_out_u64(fragment_start, 0);
        return E_INVALIDARG;
    }
    // SAFETY: `off <= bytes.len()` telah divalidasi di atas; buffer `font_bytes` hidup permanen.
    let ptr = unsafe { bytes.as_ptr().add(off) };
    write_out_u64(fragment_start, u64::try_from(ptr.addr()).unwrap_or(0));
    S_OK
}

extern "win64" fn dw_stream_release_fragment(_this: u64, _ctx: u64) {}

extern "win64" fn dw_stream_get_file_size(_this: u64, file_size: *mut u64) -> u32 {
    if !write_out_u64(file_size, u64::try_from(state_ref().font_bytes.len()).unwrap_or(0)) {
        return E_POINTER;
    }
    S_OK
}

extern "win64" fn dw_stream_get_last_write_time(_this: u64, last_write_time: *mut u64) -> u32 {
    if !write_out_u64(last_write_time, 0) {
        return E_POINTER;
    }
    S_OK
}

fn strings_slice_for(this: u64) -> &'static [u16] {
    let ptr = core::ptr::with_exposed_provenance::<ComObj>(usize::try_from(this).unwrap_or(0));
    if ptr.is_null() {
        return FAMILY_NAME_UTF16;
    }
    // SAFETY: `this` berasal dari objek `ComObj` statis `family_names`/`face_names`.
    let tag = unsafe { (*ptr).tag };
    if tag == 1 { FACE_NAME_UTF16 } else { FAMILY_NAME_UTF16 }
}

fn copy_utf16_out(src: &[u16], dst: *mut u16, cap: u32) -> u32 {
    let need = src.len().saturating_add(1);
    if dst.is_null() || usize::try_from(cap).unwrap_or(0) < need {
        return E_INSUFFICIENT_BUFFER;
    }
    // SAFETY: `dst` non-null dan `cap >= src.len() + 1` elemen `u16`.
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
        dst.add(src.len()).write(0);
    }
    S_OK
}

extern "win64" fn dw_strings_get_count(_this: u64) -> u32 {
    1
}

extern "win64" fn dw_strings_find_locale(
    _this: u64,
    _locale: *const u16,
    index_out: *mut u32,
    exists_out: *mut i32,
) -> u32 {
    if !index_out.is_null() {
        // SAFETY: `index_out` non-null writable 4 byte.
        unsafe { index_out.write(0) };
    }
    if !exists_out.is_null() {
        // SAFETY: `exists_out` non-null writable 4 byte.
        unsafe { exists_out.write(1) };
    }
    S_OK
}

extern "win64" fn dw_strings_get_locale_len(_this: u64, index: u32, len_out: *mut u32) -> u32 {
    if index != 0 {
        return E_INVALIDARG;
    }
    if !len_out.is_null() {
        // SAFETY: `len_out` non-null writable 4 byte.
        unsafe { len_out.write(u32::try_from(LOCALE_UTF16.len()).unwrap_or(0)) };
    }
    S_OK
}

extern "win64" fn dw_strings_get_locale(
    _this: u64,
    index: u32,
    buf: *mut u16,
    size: u32,
) -> u32 {
    if index != 0 {
        return E_INVALIDARG;
    }
    copy_utf16_out(LOCALE_UTF16, buf, size)
}

extern "win64" fn dw_strings_get_string_len(this: u64, index: u32, len_out: *mut u32) -> u32 {
    if index != 0 {
        return E_INVALIDARG;
    }
    let s = strings_slice_for(this);
    if !len_out.is_null() {
        // SAFETY: `len_out` non-null writable 4 byte.
        unsafe { len_out.write(u32::try_from(s.len()).unwrap_or(0)) };
    }
    S_OK
}

extern "win64" fn dw_strings_get_string(
    this: u64,
    index: u32,
    buf: *mut u16,
    size: u32,
) -> u32 {
    if index != 0 {
        return E_INVALIDARG;
    }
    copy_utf16_out(strings_slice_for(this), buf, size)
}

fn init_dwrite_state() -> (u64, u64) {
    if INIT_DONE.load(Ordering::Acquire) {
        let s = state_ref();
        return (addr_of_obj(&s.factory), addr_of_obj(&s.collection));
    }
    while INIT_LOCK
        .compare_exchange_weak(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        core::hint::spin_loop();
    }
    if !INIT_DONE.load(Ordering::Acquire) {
        let stub = (dw_not_impl as *const ()).addr();
        let add = (dw_add_ref as *const ()).addr();
        let rel = (dw_release as *const ()).addr();
        let qi = (dw_generic_qi as *const ()).addr();
        let vtbls = Box::leak(Box::new(DWriteVtbls {
            factory: [
                (dw_factory_qi as *const ()).addr(), add, rel,
                (dw_factory_get_sys_collection as *const ()).addr(),
                stub, stub, stub, stub, stub, stub, stub, stub, stub, stub,
                stub, stub, stub, stub, stub, stub, stub, stub, stub, stub,
            ],
            collection: [
                (dw_coll_qi as *const ()).addr(), add, rel,
                (dw_coll_get_family_count as *const ()).addr(),
                (dw_coll_get_family as *const ()).addr(),
                (dw_coll_find_family as *const ()).addr(),
                (dw_coll_get_font_from_face as *const ()).addr(),
            ],
            family: [
                qi, add, rel,
                (dw_family_get_collection as *const ()).addr(),
                (dw_family_get_font_count as *const ()).addr(),
                (dw_family_get_font as *const ()).addr(),
                (dw_family_get_family_names as *const ()).addr(),
                (dw_family_get_first_matching_font as *const ()).addr(),
                (dw_family_get_matching_fonts as *const ()).addr(),
            ],
            font: [
                qi, add, rel,
                (dw_font_get_family as *const ()).addr(),
                (dw_font_get_weight as *const ()).addr(),
                (dw_font_get_stretch as *const ()).addr(),
                (dw_font_get_style as *const ()).addr(),
                (dw_font_ret_zero as *const ()).addr(),
                (dw_font_get_face_names as *const ()).addr(),
                (dw_font_get_info_strings as *const ()).addr(),
                (dw_font_ret_zero as *const ()).addr(),
                (dw_font_get_metrics as *const ()).addr(),
                (dw_font_has_character as *const ()).addr(),
                (dw_font_create_font_face as *const ()).addr(),
            ],
            font_face: [
                qi, add, rel,
                (dw_face_get_type as *const ()).addr(),
                (dw_face_get_files as *const ()).addr(),
                (dw_font_ret_zero as *const ()).addr(),
                (dw_font_ret_zero as *const ()).addr(),
                (dw_font_ret_zero as *const ()).addr(),
                (dw_font_get_metrics as *const ()).addr(),
                (dw_face_get_glyph_count as *const ()).addr(),
                stub, stub,
                (dw_face_try_get_font_table as *const ()).addr(),
                (dw_face_release_font_table as *const ()).addr(),
                stub, stub, stub, stub,
            ],
            font_file: [
                qi, add, rel,
                (dw_file_get_ref_key as *const ()).addr(),
                (dw_file_get_loader as *const ()).addr(),
                (dw_file_analyze as *const ()).addr(),
            ],
            loader: [
                qi, add, rel,
                (dw_loader_create_stream as *const ()).addr(),
            ],
            stream: [
                qi, add, rel,
                (dw_stream_read_fragment as *const ()).addr(),
                (dw_stream_release_fragment as *const ()).addr(),
                (dw_stream_get_file_size as *const ()).addr(),
                (dw_stream_get_last_write_time as *const ()).addr(),
            ],
            strings: [
                qi, add, rel,
                (dw_strings_get_count as *const ()).addr(),
                (dw_strings_find_locale as *const ()).addr(),
                (dw_strings_get_locale_len as *const ()).addr(),
                (dw_strings_get_locale as *const ()).addr(),
                (dw_strings_get_string_len as *const ()).addr(),
                (dw_strings_get_string as *const ()).addr(),
            ],
        }));
        let state = Box::leak(Box::new(DWriteState {
            factory: ComObj { vtbl: vtbls.factory.as_ptr(), tag: 0 },
            collection: ComObj { vtbl: vtbls.collection.as_ptr(), tag: 0 },
            family: ComObj { vtbl: vtbls.family.as_ptr(), tag: 0 },
            font: ComObj { vtbl: vtbls.font.as_ptr(), tag: 0 },
            font_face: ComObj { vtbl: vtbls.font_face.as_ptr(), tag: 0 },
            font_file: ComObj { vtbl: vtbls.font_file.as_ptr(), tag: 0 },
            loader: ComObj { vtbl: vtbls.loader.as_ptr(), tag: 0 },
            stream: ComObj { vtbl: vtbls.stream.as_ptr(), tag: 0 },
            family_names: ComObj { vtbl: vtbls.strings.as_ptr(), tag: 0 },
            face_names: ComObj { vtbl: vtbls.strings.as_ptr(), tag: 1 },
            font_bytes: load_system_ttf(),
        }));
        STATE_PTR.store(
            u64::try_from(core::ptr::from_ref(state).addr()).unwrap_or(0),
            Ordering::Release,
        );
        INIT_DONE.store(true, Ordering::Release);
    }
    INIT_LOCK.store(false, Ordering::Release);
    let s = state_ref();
    (addr_of_obj(&s.factory), addr_of_obj(&s.collection))
}

/// dwrite_create_factory_impl - Implementasi `dwrite.dll!DWriteCreateFactory`.
///
/// # Parameters
/// - `_factory_type`: Jenis factory DirectWrite (`DWRITE_FACTORY_TYPE`).
/// - `iid`: Pointer GUID `IID_IDWriteFactory` atau `IID_IUnknown` (16 byte).
/// - `factory_out`: Keluaran pointer COM `IDWriteFactory*`.
///
/// # Returns
/// `S_OK (0)` bila didukung, `E_POINTER` bila `factory_out` null, atau `E_NOTIMPL`.
pub fn dwrite_create_factory_impl(
    _factory_type: u32,
    iid: *const u8,
    factory_out: *mut u64,
) -> u32 {
    if !write_out_u64(factory_out, 0) {
        return E_POINTER;
    }
    if matches_iid(iid, &IID_IUNKNOWN) || matches_iid(iid, &IID_IDWRITE_FACTORY) {
        let (factory_addr, _coll_addr) = init_dwrite_state();
        write_out_u64(factory_out, factory_addr);
        S_OK
    } else {
        E_NOTIMPL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dwrite_system_collection_exposes_real_ttf_font_stream() {
        let mut factory = 0u64;
        assert_eq!(dwrite_create_factory_impl(0, IID_IDWRITE_FACTORY.as_ptr(), &mut factory), S_OK);
        assert_ne!(factory, 0);

        let mut coll = 0u64;
        assert_eq!(dw_factory_get_sys_collection(factory, &mut coll, 0), S_OK);
        assert_ne!(coll, 0);
        let count = dw_coll_get_family_count(coll);
        assert_eq!(count, 1, "expected at least one Linux system TTF font");

        let mut idx = 99u32;
        let mut exists = 0i32;
        assert_eq!(dw_coll_find_family(coll, core::ptr::null(), &mut idx, &mut exists), S_OK);
        assert_eq!(idx, 0);
        assert_eq!(exists, 1);

        let mut fam = 0u64;
        assert_eq!(dw_coll_get_family(coll, 0, &mut fam), S_OK);
        let mut font = 0u64;
        assert_eq!(dw_family_get_first_matching_font(fam, 400, 5, 0, &mut font), S_OK);
        let mut face = 0u64;
        assert_eq!(dw_font_create_font_face(font, &mut face), S_OK);
        let mut nfiles = 0u32;
        assert_eq!(dw_face_get_files(face, &mut nfiles, core::ptr::null_mut()), S_OK);
        assert_eq!(nfiles, 1);
        let mut file = 0u64;
        assert_eq!(dw_face_get_files(face, &mut nfiles, &mut file), S_OK);
        let mut loader = 0u64;
        assert_eq!(dw_file_get_loader(file, &mut loader), S_OK);
        let mut stream = 0u64;
        assert_eq!(dw_loader_create_stream(loader, core::ptr::null(), 0, &mut stream), S_OK);
        let mut file_size = 0u64;
        assert_eq!(dw_stream_get_file_size(stream, &mut file_size), S_OK);
        assert!(file_size > 1024);

        let mut frag = 0u64;
        let mut ctx = 0u64;
        assert_eq!(dw_stream_read_fragment(stream, &mut frag, 0, 4, &mut ctx), S_OK);
        assert_ne!(frag, 0);
        let mut names = 0u64;
        assert_eq!(dw_family_get_family_names(fam, &mut names), S_OK);
        let mut slen = 0u32;
        assert_eq!(dw_strings_get_string_len(names, 0, &mut slen), S_OK);
        assert_eq!(slen, u32::try_from(FAMILY_NAME_UTF16.len()).unwrap_or(0));
    }
}
