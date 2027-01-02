// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `ole32.dll` (`Co*`, `PropVariant*`, `RoInitialize`) dan `oleaut32.dll` (BSTR, Variant, SafeArray, 22 ordinal).

use super::*;
use core::sync::atomic::Ordering;
use linux_host::win32::guest_mem;

use portable_executable::{SymbolLookup, VirtualAddress};



// --- `ole32.dll` (14 simbol) ---

pub(super) extern "win64" fn ole_ret_s_ok(_a: u64) -> u32 {
    S_OK
}

pub(super) extern "win64" fn ole_co_init(_reserved: u64) -> u32 {
    linux_host::win32::ole_tls::co_initialize_ex(
        linux_host::win32::ole_tls::COINIT_APARTMENTTHREADED,
    )
}

pub(super) extern "win64" fn ole_co_init_ex(_reserved: u64, coinit: u32) -> u32 {
    linux_host::win32::ole_tls::co_initialize_ex(coinit)
}

pub(super) extern "win64" fn ole_co_uninit() {
    linux_host::win32::ole_tls::co_uninitialize();
}

pub(super) unsafe extern "win64" fn ole_co_get_apartment_type(
    apt_type_out: *mut i32,
    apt_qualifier_out: *mut u32,
) -> u32 {
    // SAFETY: Pemanggil `CoGetApartmentType` menjamin pointer output null atau writable 4 byte.
    unsafe { linux_host::win32::ole_tls::co_get_apartment_type(apt_type_out, apt_qualifier_out) }
}
pub(super) extern "win64" fn ole_co_init_security(_a: u64, _b: i32, _c: u64, _d: u64, _e: u32, _f: u32, _g: u64, _h: u32, _i: u64) -> u32 {
    S_OK
}
pub(super) extern "win64" fn ole_co_set_proxy_blanket(_a: u64, _b: u32, _c: u32, _d: u64, _e: u32, _f: u32, _g: u64, _h: u32) -> u32 {
    S_OK
}
pub(super) extern "win64" fn ole_co_get_context_token(token_out: *mut u64) -> u32 {
    // SAFETY: `token_out` dicek null oleh `guest_mem::write_out_u64`.
    unsafe { guest_mem::write_out_u64(token_out, 0) };
    CO_E_NOTINITIALIZED
}
pub(super) extern "win64" fn ole_co_create_guid(guid_out: *mut GuidLayout) -> u32 {
    if guid_out.is_null() {
        return E_POINTER;
    }
    let n = GUID_COUNTER.fetch_add(1, Ordering::AcqRel);
    let bytes = n.to_le_bytes();
    // SAFETY: `guid_out` writable 16 byte.
    unsafe {
        guest_mem::write_opt(
            guid_out,
            GuidLayout {
                data1: u32::try_from(n & 0xFFFF_FFFF).unwrap_or(1),
                data2: 0x4000,
                data3: 0x8000,
                data4: bytes,
            },
        );
    }
    S_OK
}
fn parse_hex_u16_slice(units: &[u16]) -> Option<u32> {
    let mut acc = 0u32;
    for &u in units {
        let d = match u8::try_from(u).ok()? {
            b'0'..=b'9' => u32::from(u as u8 - b'0'),
            b'a'..=b'f' => u32::from(u as u8 - b'a' + 10),
            b'A'..=b'F' => u32::from(u as u8 - b'A' + 10),
            _ => return None,
        };
        acc = (acc << 4) | d;
    }
    Some(acc)
}

pub(super) extern "win64" fn ole_iid_from_string(
    lpsz: *const u16,
    lpiid: *mut GuidLayout,
) -> u32 {
    const CO_E_IIDSTRING: u32 = 0x8004_01F3;
    if lpiid.is_null() {
        return E_INVALIDARG;
    }
    if lpsz.is_null() {
        // SAFETY: `lpiid` non-null writable 16 byte.
        unsafe {
            guest_mem::write_opt(
                lpiid,
                GuidLayout {
                    data1: 0,
                    data2: 0,
                    data3: 0,
                    data4: [0; 8],
                },
            );
        }
        return S_OK;
    }
    let mut w = [0u16; 38];
    for (i, slot) in w.iter_mut().enumerate() {
        // SAFETY: `lpsz` adalah string GUID UTF-16LE NUL-terminated.
        let c = unsafe { guest_mem::read_opt(lpsz.add(i)) }.unwrap_or(0);
        if c == 0 {
            return CO_E_IIDSTRING;
        }
        *slot = c;
    }
    // SAFETY: 38 UTF-16 code units sudah terverifikasi non-NUL; wajib cek NUL terminator di indeks 38.
    if unsafe { guest_mem::read_opt(lpsz.add(38)) }.unwrap_or(1) != 0 {
        return CO_E_IIDSTRING;
    }
    if w[0] != u16::from(b'{')
        || w[9] != u16::from(b'-')
        || w[14] != u16::from(b'-')
        || w[19] != u16::from(b'-')
        || w[24] != u16::from(b'-')
        || w[37] != u16::from(b'}')
    {
        return CO_E_IIDSTRING;
    }
    let (Some(d1), Some(d2), Some(d3)) = (
        parse_hex_u16_slice(&w[1..9]),
        parse_hex_u16_slice(&w[10..14]),
        parse_hex_u16_slice(&w[15..19]),
    ) else {
        return CO_E_IIDSTRING;
    };
    let mut d4 = [0u8; 8];
    let offsets = [20usize, 22, 25, 27, 29, 31, 33, 35];
    for (i, &off) in offsets.iter().enumerate() {
        let Some(v) = parse_hex_u16_slice(&w[off..off + 2]) else {
            return CO_E_IIDSTRING;
        };
        d4[i] = u8::try_from(v).unwrap_or(0);
    }
    // SAFETY: `lpiid` non-null writable 16 byte.
    unsafe {
        guest_mem::write_opt(
            lpiid,
            GuidLayout {
                data1: d1,
                data2: u16::try_from(d2).unwrap_or(0),
                data3: u16::try_from(d3).unwrap_or(0),
                data4: d4,
            },
        );
    }
    S_OK
}

pub(super) extern "win64" fn ole_string_from_guid2(guid: *const GuidLayout, buf: *mut u16, cch_max: i32) -> i32 {
    if guid.is_null() || buf.is_null() || cch_max < 39 {
        return 0;
    }
    // SAFETY: `guid` non-null 16 byte.
    let Some(g) = (unsafe { guest_mem::read_opt(guid) }) else {
        return 0;
    };
    let text = format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, g.data4[0], g.data4[1], g.data4[2], g.data4[3],
        g.data4[4], g.data4[5], g.data4[6], g.data4[7]
    );
    let wide: Vec<u16> = text.encode_utf16().chain(core::iter::once(0)).collect();
    let max_u = usize::try_from(cch_max).unwrap_or(0);
    if wide.len() > max_u {
        return 0;
    }
    // SAFETY: `buf` writable minimal `wide.len()` unit `u16`.
    unsafe { guest_mem::copy_to_guest(buf, max_u, &wide) };
    i32::try_from(wide.len()).unwrap_or(0)
}
pub(super) extern "win64" fn ole_co_task_mem_alloc(bytes: u64) -> *mut u8 {
    co_alloc(usize::try_from(bytes).unwrap_or(0))
}
pub(super) unsafe extern "win64" fn ole_co_task_mem_realloc(pv: *mut u8, cb: u64) -> *mut u8 {
    super::wasapi::co_realloc(pv, usize::try_from(cb).unwrap_or(0))
}
pub(super) extern "win64" fn ole_co_task_mem_free(ptr: *mut u8) {
    co_free(ptr);
}
pub(super) extern "win64" fn ole_co_create_instance(
    clsid: *const GuidLayout,
    _outer: *mut u8,
    _clsctx: u32,
    iid: *const GuidLayout,
    out: *mut *mut u8,
) -> u32 {
    if clsid.is_null() || out.is_null() {
        return E_POINTER;
    }
    // SAFETY: `clsid` non-null 16 byte.
    if unsafe { *clsid } == CLSID_MMDEVICE_ENUMERATOR {
        if !iid.is_null() {
            // SAFETY: `iid` valid 16 byte.
            let req = unsafe { *iid };
            if req != IID_IUNKNOWN && req != IID_IMMDEVICE_ENUMERATOR && req != CLSID_MMDEVICE_ENUMERATOR {
                // SAFETY: `out` writable 8 byte.
                unsafe { guest_mem::write_opt(out, core::ptr::null_mut()) };
                return E_NOINTERFACE;
            }
        }
        let obj = Box::into_raw(Box::new(MmDeviceEnumeratorObj {
            header: super::com_base::ComHeader::new(&MM_DEVICE_ENUM_VTBL),
        }));
        // SAFETY: `out` writable 8 byte.
        unsafe { guest_mem::write_opt(out, obj.cast::<u8>()) };
        S_OK
    } else {
        // SAFETY: `out` writable 8 byte.
        unsafe { guest_mem::write_opt(out, core::ptr::null_mut()) };
        CLASS_E_CLASSNOTAVAILABLE
    }
}
pub(super) extern "win64" fn ole_co_create_ftm(_outer: *mut u8, out: *mut *mut u8) -> u32 {
    // SAFETY: `out` dicek null oleh `guest_mem::write_opt`.
    unsafe { guest_mem::write_opt(out, core::ptr::null_mut()) };
    E_NOINTERFACE
}
pub(super) extern "win64" fn ole_prop_variant_clear(pv: *mut u8) -> u32 {
    if pv.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `PROPVARIANT` Win64 berukuran 24 byte; bebaskan payload `VT_LPWSTR` (31) atau `VT_BLOB` (65).
    unsafe {
        let vt = guest_mem::read_opt(pv.cast::<u16>()).unwrap_or(0);
        if vt == 31 {
            let addr = guest_mem::read_opt(pv.add(8).cast::<u64>()).unwrap_or(0);
            if let Ok(u) = usize::try_from(addr)
                && u != 0
            {
                co_free(core::ptr::with_exposed_provenance_mut::<u8>(u));
            }
        } else if vt == 65 {
            let addr = guest_mem::read_opt(pv.add(16).cast::<u64>()).unwrap_or(0);
            if let Ok(u) = usize::try_from(addr)
                && u != 0
            {
                co_free(core::ptr::with_exposed_provenance_mut::<u8>(u));
            }
        }
        guest_mem::zero_opt(pv.cast::<[u8; 24]>());
    }
    S_OK
}
pub(super) extern "win64" fn ole_prop_variant_copy(dst: *mut u8, src: *const u8) -> u32 {
    if dst.is_null() || src.is_null() {
        return E_INVALIDARG;
    }
    if dst.cast_const() != src {
        // SAFETY: `PROPVARIANT` Win64 berukuran 24 byte; gunakan `copy` untuk keamanan overlap.
        unsafe { core::ptr::copy(src, dst, 24) };
    }
    S_OK
}

// --- `oleaut32.dll` (9 ordinal Win64 standar) ---

pub(super) extern "win64" fn oa_sys_alloc_string(s: *const u16) -> *mut u16 {
    if s.is_null() {
        return core::ptr::null_mut();
    }
    let mut len = 0usize;
    while len < 65_536 {
        // SAFETY: `s` null-terminated UTF-16LE.
        if unsafe { guest_mem::read_opt(s.add(len)) }.unwrap_or(0) == 0 {
            break;
        }
        len += 1;
    }
    oa_sys_alloc_string_len(s, u32::try_from(len).unwrap_or(0))
}
pub(super) extern "win64" fn oa_sys_alloc_string_len(s: *const u16, len: u32) -> *mut u16 {
    let count = usize::try_from(len).unwrap_or(0);
    let byte_len = count.saturating_mul(2);
    let total = 4usize.saturating_add(byte_len).saturating_add(2);
    let base = co_alloc(total);
    if base.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `base` writable sepanjang `total` byte (`4` header panjang + `byte_len` + `2` null).
    unsafe {
        guest_mem::write_opt(base.cast::<u32>(), u32::try_from(byte_len).unwrap_or(0));
        let data_ptr = base.add(4).cast::<u16>();
        if !s.is_null() && byte_len > 0
            && let Some(src_bytes) = guest_mem::guest_bytes(s.cast::<u8>(), byte_len)
        {
            guest_mem::copy_to_guest(data_ptr.cast::<u8>(), byte_len, src_bytes);
        }
        guest_mem::write_opt(data_ptr.add(count), 0u16);
        data_ptr
    }
}
pub(super) extern "win64" fn oa_sys_free_string(bstr: *mut u16) {
    if bstr.is_null() {
        return;
    }
    // SAFETY: BSTR dialokasikan 4 byte setelah pointer dasar oleh `oa_sys_alloc_string_len`.
    let base = unsafe { bstr.cast::<u8>().sub(4) };
    co_free(base);
}
pub(super) extern "win64" fn oa_sys_string_len(bstr: *const u16) -> u32 {
    if bstr.is_null() {
        return 0;
    }
    // SAFETY: Panjang byte BSTR disimpan di `bstr - 4`.
    let byte_len = unsafe { guest_mem::read_opt(bstr.cast::<u8>().sub(4).cast::<u32>()) }.unwrap_or(0);
    byte_len / 2
}
pub(super) extern "win64" fn oa_sys_string_byte_len(bstr: *const u16) -> u32 {
    if bstr.is_null() {
        return 0;
    }
    // SAFETY: Panjang byte BSTR disimpan di `bstr - 4`.
    unsafe { guest_mem::read_opt(bstr.cast::<u8>().sub(4).cast::<u32>()) }.unwrap_or(0)
}
pub(super) extern "win64" fn oa_sys_alloc_string_byte_len(psz: *const u8, len: u32) -> *mut u16 {
    let byte_len = usize::try_from(len).unwrap_or(0);
    let total = 4usize.saturating_add(byte_len).saturating_add(2);
    let base = co_alloc(total);
    if base.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: `base` writable sepanjang `total` byte (`4` header panjang + `byte_len` + `2` null).
    unsafe {
        guest_mem::write_opt(base.cast::<u32>(), len);
        let data_ptr = base.add(4);
        if !psz.is_null() && byte_len > 0
            && let Some(src_bytes) = guest_mem::guest_bytes(psz, byte_len)
        {
            guest_mem::copy_to_guest(data_ptr, byte_len, src_bytes);
        }
        guest_mem::write_opt(data_ptr.add(byte_len), 0u8);
        guest_mem::write_opt(data_ptr.add(byte_len + 1), 0u8);
        data_ptr.cast::<u16>()
    }
}
pub(super) extern "win64" fn oa_variant_init(var: *mut u8) {
    // SAFETY: `VARIANT` Win64 berukuran 24 byte dan dicek null oleh `zero_opt`.
    unsafe { guest_mem::zero_opt(var.cast::<[u8; 24]>()) };
}
pub(super) extern "win64" fn oa_variant_clear(var: *mut u8) -> u32 {
    ole_prop_variant_clear(var)
}
/// oa_variant_change_type - Handler ordinal `#12` (`VariantChangeType`).
pub(super) extern "win64" fn oa_variant_change_type(
    dst: *mut u8,
    src: *const u8,
    _flags: u16,
    vt: u16,
) -> u32 {
    if dst.is_null() || src.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `vt` disimpan di offset 0 pada `VARIANT` Win64 (24 byte).
    let src_vt = unsafe { guest_mem::read_opt(src.cast::<u16>()) }.unwrap_or(0);
    if src_vt == vt {
        return ole_prop_variant_copy(dst, src);
    }
    E_NOTIMPL
}
/// SafeArrayBoundLayout - Representasi ABI `SAFEARRAYBOUND` Windows x64 (8 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SafeArrayBoundLayout {
    /// Jumlah elemen pada dimensi ini.
    pub c_elements: u32,
    /// Indeks batas bawah (boleh negatif).
    pub l_lbound: i32,
}

const _: () = assert!(core::mem::size_of::<SafeArrayBoundLayout>() == 8);
const _: () = assert!(core::mem::offset_of!(SafeArrayBoundLayout, l_lbound) == 4);

/// SafeArrayLayout - Representasi ABI `SAFEARRAY` Windows x64 (32 byte dengan 1 `rgsabound`).
#[repr(C)]
pub struct SafeArrayLayout {
    /// Jumlah dimensi (`1..=64`).
    pub c_dims: u16,
    /// Flag fitur `FADF_*`.
    pub f_features: u16,
    /// Ukuran satu elemen dalam byte.
    pub cb_elements: u32,
    /// Jumlah lock aktif.
    pub c_locks: u32,
    /// Padding penyelarasan 8-byte sebelum `pv_data`.
    pub _pad: u32,
    /// Pointer ke buffer data elemen.
    pub pv_data: *mut u8,
    /// Array dimensi Win32 (right-to-left: dimensi 1 berada di indeks `c_dims - 1`).
    pub rgsabound: [SafeArrayBoundLayout; 1],
}

const _: () = assert!(core::mem::size_of::<SafeArrayLayout>() == 32);
const _: () = assert!(core::mem::offset_of!(SafeArrayLayout, f_features) == 2);
const _: () = assert!(core::mem::offset_of!(SafeArrayLayout, cb_elements) == 4);
const _: () = assert!(core::mem::offset_of!(SafeArrayLayout, c_locks) == 8);
const _: () = assert!(core::mem::offset_of!(SafeArrayLayout, pv_data) == 16);
const _: () = assert!(core::mem::offset_of!(SafeArrayLayout, rgsabound) == 24);

const DISP_E_BADINDEX: u32 = 0x8002_000B;

fn safearray_element_size(vt: u16) -> Option<u32> {
    if (vt & 0xF000) != 0 {
        // Tolak VT_VECTOR (0x1000), VT_ARRAY (0x2000), VT_BYREF (0x4000), VT_RESERVED (0x8000).
        return None;
    }
    match vt {
        16 | 17 => Some(1),                 // VT_I1, VT_UI1
        2 | 11 | 18 => Some(2),             // VT_I2, VT_BOOL, VT_UI2
        3 | 4 | 10 | 19 | 22 | 23 => Some(4), // VT_I4, VT_R4, VT_ERROR, VT_UI4, VT_INT, VT_UINT
        5 | 6 | 7 | 8 | 9 | 13 | 20 | 21 => Some(8), // VT_R8, VT_CY, VT_DATE, VT_BSTR, VT_DISPATCH, VT_UNKNOWN, VT_I8, VT_UI8
        14 => Some(16),                     // VT_DECIMAL
        12 => Some(24),                     // VT_VARIANT
        _ => None,                          // Tolak VT_EMPTY (0), VT_NULL (1), atau tipe tak dikenal.
    }
}

/// oa_safearray_create - Implementasi ordinal `#15` (`SafeArrayCreate`).
pub(super) extern "win64" fn oa_safearray_create(
    vt: u16,
    c_dims: u32,
    rgsabound: *const SafeArrayBoundLayout,
) -> *mut SafeArrayLayout {
    if c_dims == 0 || c_dims > 64 || rgsabound.is_null() {
        return core::ptr::null_mut();
    }
    let Some(elem_size) = safearray_element_size(vt) else {
        return core::ptr::null_mut();
    };
    let dims_usize = usize::try_from(c_dims).unwrap_or(0);
    let mut total_elems = 1usize;
    for idx in 0..dims_usize {
        // SAFETY: Pemanggil menyediakan `c_dims` entri `SafeArrayBoundLayout` di `rgsabound`.
        let Some(bound) = (unsafe { guest_mem::read_opt(rgsabound.add(idx)) }) else {
            return core::ptr::null_mut();
        };
        let count = usize::try_from(bound.c_elements).unwrap_or(0);
        let Some(next) = total_elems.checked_mul(count) else {
            return core::ptr::null_mut();
        };
        total_elems = next;
    }
    let elem_usize = usize::try_from(elem_size).unwrap_or(0);
    let Some(total_bytes) = total_elems.checked_mul(elem_usize) else {
        return core::ptr::null_mut();
    };
    let Some(desc_bytes) = 24usize.checked_add(dims_usize.saturating_mul(8)) else {
        return core::ptr::null_mut();
    };
    let raw_desc = co_alloc(desc_bytes);
    if raw_desc.is_null() {
        return core::ptr::null_mut();
    }
    let data_ptr = if total_bytes == 0 {
        core::ptr::null_mut()
    } else {
        let p = co_alloc(total_bytes);
        if p.is_null() {
            co_free(raw_desc);
            return core::ptr::null_mut();
        }
        // SAFETY: `p` baru dialokasikan sepanjang `total_bytes`.
        unsafe { core::ptr::write_bytes(p, 0, total_bytes) };
        p
    };
    // SAFETY: `raw_desc` baru dialokasikan sepanjang `desc_bytes` dan dapat menampung header + `c_dims` bound.
    unsafe {
        core::ptr::write_bytes(raw_desc, 0, desc_bytes);
        let sa = raw_desc.cast::<SafeArrayLayout>();
        (*sa).c_dims = u16::try_from(c_dims).unwrap_or(0);
        (*sa).f_features = 0;
        (*sa).cb_elements = elem_size;
        (*sa).c_locks = 0;
        (*sa)._pad = 0;
        (*sa).pv_data = data_ptr;
        let bound_bytes = dims_usize.saturating_mul(core::mem::size_of::<SafeArrayBoundLayout>());
        if let Some(src_bytes) = guest_mem::guest_bytes(rgsabound.cast::<u8>(), bound_bytes) {
            guest_mem::copy_to_guest(raw_desc.add(24), bound_bytes, src_bytes);
        }
        sa
    }
}

/// oa_safearray_destroy - Implementasi ordinal `#16` (`SafeArrayDestroy`).
pub(super) extern "win64" fn oa_safearray_destroy(psa: *mut SafeArrayLayout) -> u32 {
    if psa.is_null() {
        return S_OK;
    }
    // SAFETY: `psa` dialokasikan oleh `oa_safearray_create` via `co_alloc`.
    let pv_data = unsafe { (*psa).pv_data };
    if !pv_data.is_null() {
        co_free(pv_data);
    }
    co_free(psa.cast::<u8>());
    S_OK
}

/// oa_safearray_get_dim - Implementasi ordinal `#17` (`SafeArrayGetDim`).
pub(super) extern "win64" fn oa_safearray_get_dim(psa: *const SafeArrayLayout) -> u32 {
    if psa.is_null() {
        return 0;
    }
    // SAFETY: `psa` sudah diverifikasi non-null dan menunjuk `SafeArrayLayout`.
    u32::from(unsafe { (*psa).c_dims })
}

fn safearray_bound_for_dim(psa: *const SafeArrayLayout, dim: u32) -> Option<SafeArrayBoundLayout> {
    // SAFETY: Pemanggil sudah memverifikasi `psa` non-null.
    let c_dims = u32::from(unsafe { (*psa).c_dims });
    if dim == 0 || dim > c_dims {
        return None;
    }
    // Urutan Win32 right-to-left: dimensi 1 berada di indeks `c_dims - 1`.
    let idx = usize::try_from(c_dims.checked_sub(dim)?).ok()?;
    // SAFETY: Indeks `idx < c_dims` berada dalam alokasi `rgsabound` di offset 24.
    unsafe {
        guest_mem::read_opt(
            psa.cast::<u8>()
                .add(24)
                .cast::<SafeArrayBoundLayout>()
                .add(idx),
        )
    }
}

/// oa_safearray_get_ubound - Implementasi ordinal `#19` (`SafeArrayGetUBound`).
pub(super) extern "win64" fn oa_safearray_get_ubound(
    psa: *const SafeArrayLayout,
    dim: u32,
    ubound_out: *mut i32,
) -> u32 {
    if psa.is_null() || ubound_out.is_null() {
        return E_INVALIDARG;
    }
    let Some(bound) = safearray_bound_for_dim(psa, dim) else {
        return DISP_E_BADINDEX;
    };
    let upper = i64::from(bound.l_lbound) + i64::from(bound.c_elements) - 1;
    let Ok(upper_i32) = i32::try_from(upper) else {
        return DISP_E_BADINDEX;
    };
    // SAFETY: `ubound_out` sudah diverifikasi non-null dan writable 4 byte.
    unsafe { guest_mem::write_opt(ubound_out, upper_i32) };
    S_OK
}

/// oa_safearray_get_lbound - Implementasi ordinal `#20` (`SafeArrayGetLBound`).
pub(super) extern "win64" fn oa_safearray_get_lbound(
    psa: *const SafeArrayLayout,
    dim: u32,
    lbound_out: *mut i32,
) -> u32 {
    if psa.is_null() || lbound_out.is_null() {
        return E_INVALIDARG;
    }
    let Some(bound) = safearray_bound_for_dim(psa, dim) else {
        return DISP_E_BADINDEX;
    };
    // SAFETY: `lbound_out` sudah diverifikasi non-null dan writable 4 byte.
    unsafe { guest_mem::write_opt(lbound_out, bound.l_lbound) };
    S_OK
}

pub(super) extern "win64" fn oa_safearray_access_data(
    psa: *mut SafeArrayLayout,
    out: *mut *mut u8,
) -> u32 {
    if out.is_null() {
        return E_INVALIDARG;
    }
    if psa.is_null() {
        // SAFETY: `out` sudah diverifikasi non-null dan writable 8 byte.
        unsafe { guest_mem::write_opt(out, core::ptr::null_mut()) };
        return E_INVALIDARG;
    }
    // SAFETY: `psa` non-null dan `out` writable 8 byte.
    unsafe {
        (*psa).c_locks = (*psa).c_locks.saturating_add(1);
        guest_mem::write_opt(out, (*psa).pv_data);
    }
    S_OK
}
pub(super) extern "win64" fn oa_safearray_unaccess_data(psa: *mut SafeArrayLayout) -> u32 {
    if !psa.is_null() {
        // SAFETY: `psa` non-null.
        unsafe { (*psa).c_locks = (*psa).c_locks.saturating_sub(1) };
    }
    S_OK
}

pub(super) extern "win64" fn ole_co_register_init_spy(_spy: *const u8, cookie: *mut u64) -> u32 {
    // SAFETY: `cookie` dicek null oleh `guest_mem::write_out_u64`.
    unsafe { guest_mem::write_out_u64(cookie, 1) };
    S_OK
}

pub(super) extern "win64" fn ole_co_revoke_init_spy(_cookie: u64) -> u32 {
    S_OK
}

pub(super) extern "win64" fn ole_ro_init(init_type: u32) -> u32 {
    linux_host::win32::ole_tls::ro_initialize(init_type)
}

pub(super) extern "win64" fn ole_string_from_clsid(
    rclsid: *const GuidLayout,
    lplpsz: *mut *mut u16,
) -> u32 {
    use windows_runtime::core::com_types::{E_OUTOFMEMORY, E_POINTER};
    if rclsid.is_null() || lplpsz.is_null() {
        return E_POINTER;
    }
    let buf = ole_co_task_mem_alloc(39 * 2).cast::<u16>();
    if buf.is_null() {
        return E_OUTOFMEMORY;
    }
    let written = ole_string_from_guid2(rclsid, buf, 39);
    if written == 0 {
        ole_co_task_mem_free(buf.cast::<u8>());
        return E_OUTOFMEMORY;
    }
    // SAFETY: `lplpsz` sudah diverifikasi non-null dan writable 8 byte.
    unsafe { guest_mem::write_opt(lplpsz, buf) };
    S_OK
}

pub(super) extern "win64" fn ole_create_default_handler(
    _clsid: *const GuidLayout,
    _outer: *mut u8,
    _iid: *const GuidLayout,
    out: *mut *mut u8,
) -> u32 {
    // SAFETY: `out` dicek null oleh `guest_mem::write_opt`.
    unsafe { guest_mem::write_opt(out, core::ptr::null_mut()) };
    E_NOTIMPL
}

pub(super) extern "win64" fn ole_flush_clipboard() -> u32 {
    S_OK
}

pub(super) extern "win64" fn ole_get_clipboard(out: *mut *mut u8) -> u32 {
    // SAFETY: `out` dicek null oleh `guest_mem::write_opt`.
    unsafe { guest_mem::write_opt(out, core::ptr::null_mut()) };
    E_NOTIMPL
}

pub(super) extern "win64" fn ole_set_clipboard(_data_obj: *mut u8) -> u32 {
    S_OK
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct StgMediumLayout {
    tymed: u32,
    pad0: u32,
    data: u64,
    punk_for_release: *mut u8,
}

const _: () = assert!(core::mem::size_of::<StgMediumLayout>() == 24);

pub(super) extern "win64" fn ole_release_stg_medium(medium: *mut StgMediumLayout) {
    if medium.is_null() {
        return;
    }
    // SAFETY: `medium` non-null menunjuk `STGMEDIUM` 24 byte valid.
    let Some(m) = (unsafe { guest_mem::read_opt(medium) }) else {
        return;
    };
    if m.punk_for_release.is_null() {
        if m.tymed == 1 && m.data != 0 {
            // TYMED_HGLOBAL: bebas melalui ProcessHeap (`GlobalFree`).
            let ptr = core::ptr::with_exposed_provenance_mut::<u8>(
                usize::try_from(m.data).unwrap_or(0),
            );
            co_free(ptr);
        }
    } else {
        // SAFETY: `pUnkForRelease` adalah pointer COM `IUnknown*` valid (vtable slot 2 = `Release`).
        unsafe {
            let vtbl = guest_mem::read_opt(m.punk_for_release.cast::<*const usize>()).unwrap_or(core::ptr::null());
            if !vtbl.is_null() {
                let rel_addr = guest_mem::read_opt(vtbl.add(2)).unwrap_or(0);
                if rel_addr != 0 {
                    let rel_fn: extern "win64" fn(*mut u8) -> u32 =
                        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(rel_addr));
                    let _ = rel_fn(m.punk_for_release);
                }
            }
        }
    }
    // SAFETY: Reset `tymed = TYMED_NULL` dan `pUnkForRelease = NULL` sesuai Wine `ole32/ole2.c`.
    unsafe {
        (*medium).tymed = 0;
        (*medium).punk_for_release = core::ptr::null_mut();
    }
}

/// resolve_ole32_symbol - Resolver builtin `ole32.dll`.
pub fn resolve_ole32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CoCreateFreeThreadedMarshaler" => (ole_co_create_ftm as *const ()).addr(),
        "CoCreateGuid" => (ole_co_create_guid as *const ()).addr(),
        "CoCreateInstance" => (ole_co_create_instance as *const ()).addr(),
        "CoGetApartmentType" => (ole_co_get_apartment_type as *const ()).addr(),
        "CoGetContextToken" => (ole_co_get_context_token as *const ()).addr(),
        "CoInitialize" => (ole_co_init as *const ()).addr(),
        "CoInitializeEx" => (ole_co_init_ex as *const ()).addr(),
        "CoInitializeSecurity" => (ole_co_init_security as *const ()).addr(),
        "CoRegisterInitializeSpy" => (ole_co_register_init_spy as *const ()).addr(),
        "CoRevokeInitializeSpy" => (ole_co_revoke_init_spy as *const ()).addr(),
        "CoSetProxyBlanket" => (ole_co_set_proxy_blanket as *const ()).addr(),
        "CoTaskMemAlloc" => (ole_co_task_mem_alloc as *const ()).addr(),
        "CoTaskMemFree" => (ole_co_task_mem_free as *const ()).addr(),
        "CoTaskMemRealloc" => (ole_co_task_mem_realloc as *const ()).addr(),
        "CoUninitialize" => (ole_co_uninit as *const ()).addr(),
        "IIDFromString" | "CLSIDFromString" => (ole_iid_from_string as *const ()).addr(),
        "OleCreateDefaultHandler" => (ole_create_default_handler as *const ()).addr(),
        "OleFlushClipboard" => (ole_flush_clipboard as *const ()).addr(),
        "OleGetClipboard" => (ole_get_clipboard as *const ()).addr(),
        "OleInitialize" => (ole_co_init as *const ()).addr(),
        "OleSetClipboard" => (ole_set_clipboard as *const ()).addr(),
        "OleUninitialize" => (ole_co_uninit as *const ()).addr(),
        "PropVariantClear" => (ole_prop_variant_clear as *const ()).addr(),
        "PropVariantCopy" => (ole_prop_variant_copy as *const ()).addr(),
        "ReleaseStgMedium" => (ole_release_stg_medium as *const ()).addr(),
        "RoInitialize" => (ole_ro_init as *const ()).addr(),
        "RoUninitialize" => (ole_co_uninit as *const ()).addr(),
        "StringFromCLSID" => (ole_string_from_clsid as *const ()).addr(),
        "StringFromGUID2" => (ole_string_from_guid2 as *const ()).addr(),
        "RegisterDragDrop" | "RevokeDragDrop" => (ole_ret_s_ok as *const ()).addr(),
        "CoGetMalloc" | "StgCreateDocfile" => (ole_create_default_handler as *const ()).addr(),
        "CreateStreamOnHGlobal" => {
            (super::hglobal_stream::ole_create_stream_on_hglobal as *const ()).addr()
        }
        "GetHGlobalFromStream" => {
            (super::hglobal_stream::ole_get_hglobal_from_stream as *const ()).addr()
        }
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

pub(super) extern "win64" fn oa_sys_realloc_string(pbstr: *mut *mut u16, psz: *const u16) -> i32 {
    if pbstr.is_null() {
        return 0;
    }
    let new_bstr = oa_sys_alloc_string(psz);
    // SAFETY: `pbstr` non-null writable pointer ke BSTR lama.
    let old = unsafe { guest_mem::read_opt(pbstr) }.unwrap_or(core::ptr::null_mut());
    oa_sys_free_string(old);
    // SAFETY: `pbstr` non-null writable.
    unsafe { guest_mem::write_opt(pbstr, new_bstr) };
    1
}
pub(super) extern "win64" fn oa_sys_realloc_string_len(
    pbstr: *mut *mut u16,
    psz: *const u16,
    len: u32,
) -> i32 {
    if pbstr.is_null() {
        return 0;
    }
    let new_bstr = oa_sys_alloc_string_len(psz, len);
    // SAFETY: `pbstr` non-null writable pointer ke BSTR lama.
    let old = unsafe { guest_mem::read_opt(pbstr) }.unwrap_or(core::ptr::null_mut());
    oa_sys_free_string(old);
    // SAFETY: `pbstr` non-null writable.
    unsafe { guest_mem::write_opt(pbstr, new_bstr) };
    1
}
pub(super) extern "win64" fn oa_variant_copy(dst: *mut u8, src: *const u8) -> u32 {
    ole_prop_variant_copy(dst, src)
}
pub(super) extern "win64" fn oa_variant_change_type_ex(
    dst: *mut u8,
    src: *const u8,
    _lcid: u32,
    flags: u16,
    vt: u16,
) -> u32 {
    oa_variant_change_type(dst, src, flags, vt)
}
pub(super) extern "win64" fn oa_safearray_get_elemsize(psa: *const SafeArrayLayout) -> u32 {
    if psa.is_null() {
        return 0;
    }
    // SAFETY: `psa` non-null menunjuk `SafeArrayLayout`.
    unsafe { (*psa).cb_elements }
}
pub(super) extern "win64" fn oa_safearray_lock(psa: *mut SafeArrayLayout) -> u32 {
    if psa.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `psa` non-null writable.
    unsafe { (*psa).c_locks = (*psa).c_locks.saturating_add(1) };
    S_OK
}
pub(super) extern "win64" fn oa_safearray_unlock(psa: *mut SafeArrayLayout) -> u32 {
    if psa.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `psa` non-null writable.
    unsafe { (*psa).c_locks = (*psa).c_locks.saturating_sub(1) };
    S_OK
}
pub(super) extern "win64" fn oa_get_error_info(_reserved: u32, out: *mut *mut u8) -> u32 {
    // SAFETY: `out` dicek null oleh `guest_mem::write_opt`.
    unsafe { guest_mem::write_opt(out, core::ptr::null_mut()) };
    1 // S_FALSE (tidak ada error info aktif)
}
pub(super) extern "win64" fn oa_set_error_info(_reserved: u32, _perr: *mut u8) -> u32 {
    S_OK
}
pub(super) extern "win64" fn oa_ret_e_notimpl() -> u32 {
    E_NOTIMPL
}
pub(super) extern "win64" fn oa_ret_zero() -> i32 {
    0
}

linux_host::define_traced_stub!(oa_stub_10, "oleaut32.dll", "#10", linux_host::debug::stub_log::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_26, "oleaut32.dll", "#26", linux_host::debug::stub_log::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_77, "oleaut32.dll", "#77", linux_host::debug::stub_log::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_161, "oleaut32.dll", "#161", linux_host::debug::stub_log::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_162, "oleaut32.dll", "#162", linux_host::debug::stub_log::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_185, "oleaut32.dll", "#185", linux_host::debug::stub_log::StubReturnKind::Zero);
linux_host::define_traced_stub!(oa_stub_277, "oleaut32.dll", "#277", linux_host::debug::stub_log::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_314, "oleaut32.dll", "#314", linux_host::debug::stub_log::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_411, "oleaut32.dll", "#411", linux_host::debug::stub_log::StubReturnKind::Zero);

/// resolve_oleaut32_symbol - Resolver builtin `oleaut32.dll` (44 simbol ordinal & nama standar Win64).
pub fn resolve_oleaut32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let ord = match lookup {
        SymbolLookup::Ordinal(o) => o,
        SymbolLookup::Name(name) => match name {
            "SysAllocString" => 2,
            "SysReAllocString" => 3,
            "SysAllocStringLen" => 4,
            "SysReAllocStringLen" => 5,
            "SysFreeString" => 6,
            "SysStringLen" => 7,
            "VariantInit" => 8,
            "VariantClear" => 9,
            "VariantCopy" => 10,
            "VariantCopyInd" => 11,
            "VariantChangeType" => 12,
            "SafeArrayCreate" => 15,
            "SafeArrayDestroy" => 16,
            "SafeArrayGetDim" => 17,
            "SafeArrayGetElemsize" => 18,
            "SafeArrayGetUBound" => 19,
            "SafeArrayGetLBound" => 20,
            "SafeArrayLock" => 21,
            "SafeArrayUnlock" => 22,
            "SafeArrayAccessData" => 23,
            "SafeArrayUnaccessData" => 24,
            "SafeArrayGetElement" => 25,
            "SafeArrayPutElement" => 26,
            "SafeArrayCopy" => 27,
            "DispGetIDsOfNames" => 29,
            "DispInvoke" => 30,
            "RegisterActiveObject" => 33,
            "RevokeActiveObject" => 34,
            "GetActiveObject" => 35,
            "SafeArrayRedim" => 40,
            "SafeArrayGetVartype" => 77,
            "VariantChangeTypeEx" => 147,
            "SysStringByteLen" => 149,
            "SysAllocStringByteLen" => 150,
            "LoadTypeLib" => 161,
            "LoadRegTypeLib" => 162,
            "LoadTypeLibEx" => 183,
            "SystemTimeToVariantTime" => 184,
            "VariantTimeToSystemTime" => 185,
            "GetErrorInfo" => 200,
            "SetErrorInfo" => 201,
            "CreateErrorInfo" => 202,
            "VarUI4FromStr" => 277,
            "VarBstrCmp" => 314,
            "SafeArrayCreateVector" => 411,
            _ => return None,
        },
    };
    let addr = match ord {
        2 => (oa_sys_alloc_string as *const ()).addr(),
        3 => (oa_sys_realloc_string as *const ()).addr(),
        4 => (oa_sys_alloc_string_len as *const ()).addr(),
        5 => (oa_sys_realloc_string_len as *const ()).addr(),
        6 => (oa_sys_free_string as *const ()).addr(),
        7 => (oa_sys_string_len as *const ()).addr(),
        8 => (oa_variant_init as *const ()).addr(),
        9 => (oa_variant_clear as *const ()).addr(),
        10 => (oa_stub_10 as *const ()).addr(),
        11 => (oa_variant_copy as *const ()).addr(),
        12 => (oa_variant_change_type as *const ()).addr(),
        15 => (oa_safearray_create as *const ()).addr(),
        16 => (oa_safearray_destroy as *const ()).addr(),
        17 => (oa_safearray_get_dim as *const ()).addr(),
        18 => (oa_safearray_get_elemsize as *const ()).addr(),
        19 => (oa_safearray_get_ubound as *const ()).addr(),
        20 => (oa_safearray_get_lbound as *const ()).addr(),
        21 => (oa_safearray_lock as *const ()).addr(),
        22 => (oa_safearray_unlock as *const ()).addr(),
        23 => (oa_safearray_access_data as *const ()).addr(),
        24 => (oa_safearray_unaccess_data as *const ()).addr(),
        25 | 27 | 29 | 30 | 33 | 34 | 35 | 40 | 183 | 202 => (oa_ret_e_notimpl as *const ()).addr(),
        26 => (oa_stub_26 as *const ()).addr(),
        77 => (oa_stub_77 as *const ()).addr(),
        147 => (oa_variant_change_type_ex as *const ()).addr(),
        149 => (oa_sys_string_byte_len as *const ()).addr(),
        150 => (oa_sys_alloc_string_byte_len as *const ()).addr(),
        161 => (oa_stub_161 as *const ()).addr(),
        162 => (oa_stub_162 as *const ()).addr(),
        184 => (oa_ret_zero as *const ()).addr(),
        185 => (oa_stub_185 as *const ()).addr(),
        200 => (oa_get_error_info as *const ()).addr(),
        201 => (oa_set_error_info as *const ()).addr(),
        277 => (oa_stub_277 as *const ()).addr(),
        314 => (oa_stub_314 as *const ()).addr(),
        411 => (oa_stub_411 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

