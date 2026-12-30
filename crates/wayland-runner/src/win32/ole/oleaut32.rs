// Copyright (c) budicuy by dolphin developer 2026
//! Implementasi `ole32.dll` (`Co*`, `PropVariant*`, `RoInitialize`) dan `oleaut32.dll` (BSTR, Variant, SafeArray, 22 ordinal).

use super::*;
use core::sync::atomic::{AtomicU32, Ordering};

use portable_executable::{SymbolLookup, VirtualAddress};



// --- `ole32.dll` (14 simbol) ---

pub(super) extern "win64" fn ole_co_init(_reserved: u64) -> u32 {
    S_OK
}
pub(super) extern "win64" fn ole_co_init_ex(_reserved: u64, _coinit: u32) -> u32 {
    S_OK
}
pub(super) extern "win64" fn ole_co_uninit() {}
pub(super) extern "win64" fn ole_co_init_security(_a: u64, _b: i32, _c: u64, _d: u64, _e: u32, _f: u32, _g: u64, _h: u32, _i: u64) -> u32 {
    S_OK
}
pub(super) extern "win64" fn ole_co_set_proxy_blanket(_a: u64, _b: u32, _c: u32, _d: u64, _e: u32, _f: u32, _g: u64, _h: u32) -> u32 {
    S_OK
}
pub(super) extern "win64" fn ole_co_get_context_token(token_out: *mut u64) -> u32 {
    if !token_out.is_null() {
        // SAFETY: `token_out` writable 8 byte.
        unsafe { token_out.write(0) };
    }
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
        guid_out.write(GuidLayout {
            data1: u32::try_from(n & 0xFFFF_FFFF).unwrap_or(1),
            data2: 0x4000,
            data3: 0x8000,
            data4: bytes,
        });
    }
    S_OK
}
pub(super) extern "win64" fn ole_string_from_guid2(guid: *const GuidLayout, buf: *mut u16, cch_max: i32) -> i32 {
    if guid.is_null() || buf.is_null() || cch_max < 39 {
        return 0;
    }
    // SAFETY: `guid` non-null 16 byte.
    let g = unsafe { *guid };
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
    unsafe { core::ptr::copy_nonoverlapping(wide.as_ptr(), buf, wide.len()) };
    i32::try_from(wide.len()).unwrap_or(0)
}
pub(super) extern "win64" fn ole_co_task_mem_alloc(bytes: u64) -> *mut u8 {
    co_alloc(usize::try_from(bytes).unwrap_or(0))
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
                unsafe { out.write(core::ptr::null_mut()) };
                return E_NOINTERFACE;
            }
        }
        let obj = Box::into_raw(Box::new(MmDeviceEnumeratorObj {
            vtbl: &MM_DEVICE_ENUM_VTBL,
            refs: AtomicU32::new(1),
        }));
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(obj.cast::<u8>()) };
        S_OK
    } else {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
        CLASS_E_CLASSNOTAVAILABLE
    }
}
pub(super) extern "win64" fn ole_co_create_ftm(_outer: *mut u8, out: *mut *mut u8) -> u32 {
    if !out.is_null() {
        // SAFETY: `out` writable 8 byte.
        unsafe { out.write(core::ptr::null_mut()) };
    }
    E_NOINTERFACE
}
pub(super) extern "win64" fn ole_prop_variant_clear(pv: *mut u8) -> u32 {
    if pv.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: `PROPVARIANT` Win64 berukuran 24 byte; bebaskan payload `VT_LPWSTR` (31) atau `VT_BLOB` (65).
    unsafe {
        let vt = pv.cast::<u16>().read_unaligned();
        if vt == 31 {
            let addr = pv.add(8).cast::<u64>().read_unaligned();
            if let Ok(u) = usize::try_from(addr)
                && u != 0
            {
                co_free(core::ptr::with_exposed_provenance_mut::<u8>(u));
            }
        } else if vt == 65 {
            let addr = pv.add(16).cast::<u64>().read_unaligned();
            if let Ok(u) = usize::try_from(addr)
                && u != 0
            {
                co_free(core::ptr::with_exposed_provenance_mut::<u8>(u));
            }
        }
        core::ptr::write_bytes(pv, 0, 24);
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
        if unsafe { s.add(len).read() } == 0 {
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
        base.cast::<u32>().write_unaligned(u32::try_from(byte_len).unwrap_or(0));
        let data_ptr = base.add(4).cast::<u16>();
        if !s.is_null() && count > 0 {
            core::ptr::copy_nonoverlapping(s, data_ptr, count);
        }
        data_ptr.add(count).write(0);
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
    let byte_len = unsafe { bstr.cast::<u8>().sub(4).cast::<u32>().read_unaligned() };
    byte_len / 2
}
pub(super) extern "win64" fn oa_variant_init(var: *mut u8) {
    if !var.is_null() {
        // SAFETY: `VARIANT` Win64 berukuran 24 byte.
        unsafe { core::ptr::write_bytes(var, 0, 24) };
    }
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
    let src_vt = unsafe { src.cast::<u16>().read_unaligned() };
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
        let bound = unsafe { rgsabound.add(idx).read_unaligned() };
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
        core::ptr::copy_nonoverlapping(
            rgsabound.cast::<u8>(),
            raw_desc.add(24),
            dims_usize.saturating_mul(core::mem::size_of::<SafeArrayBoundLayout>()),
        );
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
    Some(unsafe {
        psa.cast::<u8>()
            .add(24)
            .cast::<SafeArrayBoundLayout>()
            .add(idx)
            .read_unaligned()
    })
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
    unsafe { ubound_out.write_unaligned(upper_i32) };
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
    unsafe { lbound_out.write_unaligned(bound.l_lbound) };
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
        unsafe { out.write(core::ptr::null_mut()) };
        return E_INVALIDARG;
    }
    // SAFETY: `psa` non-null dan `out` writable 8 byte.
    unsafe {
        (*psa).c_locks = (*psa).c_locks.saturating_add(1);
        out.write((*psa).pv_data);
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
    if !cookie.is_null() {
        // SAFETY: `cookie` non-null dan writable 8 byte.
        unsafe { cookie.write(1) };
    }
    S_OK
}

pub(super) extern "win64" fn ole_co_revoke_init_spy(_cookie: u64) -> u32 {
    S_OK
}

pub(super) extern "win64" fn ole_ro_init(init_type: u32) -> u32 {
    const E_INVALIDARG: u32 = 0x8007_0057;
    let coinit = match init_type {
        0 => 0x2, // RO_INIT_SINGLETHREADED -> COINIT_APARTMENTTHREADED
        1 => 0x0, // RO_INIT_MULTITHREADED -> COINIT_MULTITHREADED
        _ => return E_INVALIDARG,
    };
    ole_co_init_ex(0, coinit)
}

/// resolve_ole32_symbol - Resolver builtin `ole32.dll` (16 simbol).
pub fn resolve_ole32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CoCreateFreeThreadedMarshaler" => (ole_co_create_ftm as *const ()).addr(),
        "CoCreateGuid" => (ole_co_create_guid as *const ()).addr(),
        "CoCreateInstance" => (ole_co_create_instance as *const ()).addr(),
        "CoGetContextToken" => (ole_co_get_context_token as *const ()).addr(),
        "CoInitialize" => (ole_co_init as *const ()).addr(),
        "CoInitializeEx" => (ole_co_init_ex as *const ()).addr(),
        "CoInitializeSecurity" => (ole_co_init_security as *const ()).addr(),
        "CoRegisterInitializeSpy" => (ole_co_register_init_spy as *const ()).addr(),
        "CoRevokeInitializeSpy" => (ole_co_revoke_init_spy as *const ()).addr(),
        "CoSetProxyBlanket" => (ole_co_set_proxy_blanket as *const ()).addr(),
        "CoTaskMemAlloc" => (ole_co_task_mem_alloc as *const ()).addr(),
        "CoTaskMemFree" => (ole_co_task_mem_free as *const ()).addr(),
        "CoUninitialize" => (ole_co_uninit as *const ()).addr(),
        "OleInitialize" => (ole_co_init as *const ()).addr(),
        "OleUninitialize" => (ole_co_uninit as *const ()).addr(),
        "PropVariantClear" => (ole_prop_variant_clear as *const ()).addr(),
        "PropVariantCopy" => (ole_prop_variant_copy as *const ()).addr(),
        "RoInitialize" => (ole_ro_init as *const ()).addr(),
        "RoUninitialize" => (ole_co_uninit as *const ()).addr(),
        "StringFromGUID2" => (ole_string_from_guid2 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

linux_host::define_traced_stub!(oa_stub_10, "oleaut32.dll", "#10", linux_host::runtime::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_26, "oleaut32.dll", "#26", linux_host::runtime::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_77, "oleaut32.dll", "#77", linux_host::runtime::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_161, "oleaut32.dll", "#161", linux_host::runtime::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_162, "oleaut32.dll", "#162", linux_host::runtime::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_185, "oleaut32.dll", "#185", linux_host::runtime::traced_stub::StubReturnKind::Zero);
linux_host::define_traced_stub!(oa_stub_277, "oleaut32.dll", "#277", linux_host::runtime::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_314, "oleaut32.dll", "#314", linux_host::runtime::traced_stub::StubReturnKind::Hresult(E_NOTIMPL));
linux_host::define_traced_stub!(oa_stub_411, "oleaut32.dll", "#411", linux_host::runtime::traced_stub::StubReturnKind::Zero);

/// resolve_oleaut32_symbol - Resolver builtin `oleaut32.dll` (23 ordinal standar Win64).
pub fn resolve_oleaut32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Ordinal(ord) = lookup else {
        return None;
    };
    let addr = match ord {
        2 => (oa_sys_alloc_string as *const ()).addr(),
        4 => (oa_sys_alloc_string_len as *const ()).addr(),
        6 => (oa_sys_free_string as *const ()).addr(),
        7 => (oa_sys_string_len as *const ()).addr(),
        8 => (oa_variant_init as *const ()).addr(),
        9 => (oa_variant_clear as *const ()).addr(),
        10 => (oa_stub_10 as *const ()).addr(),
        12 => (oa_variant_change_type as *const ()).addr(),
        15 => (oa_safearray_create as *const ()).addr(),
        16 => (oa_safearray_destroy as *const ()).addr(),
        17 => (oa_safearray_get_dim as *const ()).addr(),
        19 => (oa_safearray_get_ubound as *const ()).addr(),
        20 => (oa_safearray_get_lbound as *const ()).addr(),
        23 => (oa_safearray_access_data as *const ()).addr(),
        24 => (oa_safearray_unaccess_data as *const ()).addr(),
        26 => (oa_stub_26 as *const ()).addr(),
        77 => (oa_stub_77 as *const ()).addr(),
        161 => (oa_stub_161 as *const ()).addr(),
        162 => (oa_stub_162 as *const ()).addr(),
        185 => (oa_stub_185 as *const ()).addr(),
        277 => (oa_stub_277 as *const ()).addr(),
        314 => (oa_stub_314 as *const ()).addr(),
        411 => (oa_stub_411 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

