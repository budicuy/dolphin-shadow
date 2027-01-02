// Copyright (c) budicuy by dolphin developer 2026
//! API opsi, callback, proxy, `WinHttpCrackUrl`, dan resolver `winhttp.dll`.

use super::*;

use linux_host::set_last_error_code;
use portable_executable::{SymbolLookup, VirtualAddress};



pub(super) extern "win64" fn wh_set_status_callback(
    handle: u64,
    callback: Option<WinHttpStatusCallback>,
    _notification_flags: u32,
    _reserved: u64,
) -> u64 {
    let cb_addr = |opt: Option<CallbackBinding>| -> u64 {
        opt.and_then(|b| u64::try_from((b.func as *const ()).addr()).ok())
            .unwrap_or(0)
    };
    if let Ok(mut store) = STORE.lock() {
        match store.entries.get_mut(&handle) {
            Some(WinHttpObject::Session(s)) => {
                let old = cb_addr(s.callback);
                s.callback = callback.map(|func| CallbackBinding { func, context: 0 });
                old
            }
            Some(WinHttpObject::Connection(c)) => {
                let old = cb_addr(c.callback);
                c.callback = callback.map(|func| CallbackBinding { func, context: 0 });
                old
            }
            Some(WinHttpObject::Request(shared)) => {
                if let Ok(mut r) = shared.0.lock() {
                    let old = cb_addr(r.callback);
                    let ctx = r.context;
                    r.callback = callback.map(|func| CallbackBinding { func, context: ctx });
                    old
                } else {
                    0
                }
            }
            None => u64::MAX,
        }
    } else {
        u64::MAX
    }
}

pub(super) extern "win64" fn wh_set_timeouts(
    handle: u64,
    _resolve_ms: i32,
    connect_ms: i32,
    _send_ms: i32,
    receive_ms: i32,
) -> i32 {
    let timeout = u64::try_from(connect_ms.max(receive_ms).max(1000)).unwrap_or(30_000);
    if let Ok(mut store) = STORE.lock() {
        match store.entries.get_mut(&handle) {
            Some(WinHttpObject::Session(s)) => s.timeout_ms = timeout,
            Some(WinHttpObject::Connection(c)) => c.timeout_ms = timeout,
            Some(WinHttpObject::Request(shared)) => {
                if let Ok(mut r) = shared.0.lock() {
                    r.timeout_ms = timeout;
                }
            }
            None => return 0,
        }
    }
    1
}

pub(super) extern "win64" fn wh_set_option(
    handle: u64,
    option: u32,
    buffer: *const u8,
    len: u32,
) -> i32 {
    if trace_http_enabled() {
        debug_log!("[WH] SetOption handle=0x{handle:x} option={option} len={len}");
    }
    const WINHTTP_OPTION_SECURITY_FLAGS: u32 = 31;
    const WINHTTP_OPTION_CONTEXT_VALUE: u32 = 45;
    if let Some(shared) = get_request_shared(handle)
        && let Ok(mut r) = shared.0.lock()
    {
        if option == WINHTTP_OPTION_SECURITY_FLAGS && !buffer.is_null() && len >= 4 {
            // SAFETY: `buffer` valid dibaca 4 byte.
            let sec_flags = unsafe { buffer.cast::<u32>().read_unaligned() };
            if (sec_flags & 0x0000_3300) != 0 {
                r.verify_tls = false;
            }
        } else if option == WINHTTP_OPTION_CONTEXT_VALUE && !buffer.is_null() && len >= 8 {
            // SAFETY: `buffer` valid dibaca 8 byte.
            let ctx = unsafe { buffer.cast::<u64>().read_unaligned() };
            r.context = ctx;
            if let Some(binding) = r.callback.as_mut() {
                binding.context = ctx;
            }
        }
    }
    1
}

pub(super) extern "win64" fn wh_query_option(
    handle: u64,
    option: u32,
    _buffer: *mut u8,
    buffer_len: *mut u32,
) -> i32 {
    if trace_http_enabled() {
        debug_log!("[WH] QueryOption handle=0x{handle:x} option={option}");
    }
    if !buffer_len.is_null() {
        // SAFETY: `buffer_len` writable 4 byte.
        unsafe { buffer_len.write(0) };
    }
    1
}

pub(super) extern "win64" fn wh_query_auth_schemes(
    _req_h: u64,
    supported: *mut u32,
    first_scheme: *mut u32,
    auth_target: *mut u32,
) -> i32 {
    if !supported.is_null() {
        // SAFETY: `supported` writable 4 byte.
        unsafe { supported.write(0) };
    }
    if !first_scheme.is_null() {
        // SAFETY: `first_scheme` writable 4 byte.
        unsafe { first_scheme.write(0) };
    }
    if !auth_target.is_null() {
        // SAFETY: `auth_target` writable 4 byte.
        unsafe { auth_target.write(0) };
    }
    1
}

pub(super) extern "win64" fn wh_set_credentials(
    _req_h: u64,
    _targets: u32,
    _scheme: u32,
    _user: *const u16,
    _pass: *const u16,
    _params: u64,
) -> i32 {
    1
}

pub(super) extern "win64" fn wh_close_handle(handle: u64) -> i32 {
    let removed = {
        let Ok(mut store) = STORE.lock() else {
            return 0;
        };
        store.entries.remove(&handle)
    };
    if let Some(WinHttpObject::Request(shared)) = removed {
        if let Ok(mut r) = shared.0.lock() {
            r.closed = true;
            r.callback = None;
        }
        shared.1.notify_all();
        1
    } else {
        i32::from(removed.is_some())
    }
}

pub(super) extern "win64" fn wh_get_default_proxy_config(info: *mut WinHttpProxyInfoLayout) -> i32 {
    if info.is_null() {
        return 0;
    }
    // SAFETY: `info` writable 24 byte sesuai ABI `WINHTTP_PROXY_INFO`.
    unsafe {
        info.write(WinHttpProxyInfoLayout {
            dw_access_type: 1, // WINHTTP_ACCESS_TYPE_NO_PROXY
            padding0: 0,
            lpsz_proxy: 0,
            lpsz_proxy_bypass: 0,
        });
    }
    1
}

pub(super) extern "win64" fn wh_get_ie_proxy_config(
    config: *mut WinHttpCurrentUserIeProxyConfigLayout,
) -> i32 {
    if config.is_null() {
        return 0;
    }
    // SAFETY: `config` writable 32 byte.
    unsafe {
        config.write(WinHttpCurrentUserIeProxyConfigLayout {
            f_auto_detect: 0,
            padding0: 0,
            lpsz_auto_config_url: 0,
            lpsz_proxy: 0,
            lpsz_proxy_bypass: 0,
        });
    }
    1
}

pub(super) extern "win64" fn wh_get_proxy_for_url(
    _session: u64,
    _url: *const u16,
    _opts: u64,
    info: *mut WinHttpProxyInfoLayout,
) -> i32 {
    wh_get_default_proxy_config(info)
}

/// UrlComponentsWLayout - Layout ABI Win64 untuk `URL_COMPONENTSW` (104 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct UrlComponentsWLayout {
    pub(super) dw_struct_size: u32,
    pub(super) pad0: u32,
    pub(super) lpsz_scheme: u64,
    pub(super) dw_scheme_length: u32,
    pub(super) n_scheme: u32,
    pub(super) lpsz_host_name: u64,
    pub(super) dw_host_name_length: u32,
    pub(super) n_port: u16,
    pub(super) pad1: u16,
    pub(super) lpsz_user_name: u64,
    pub(super) dw_user_name_length: u32,
    pub(super) pad2: u32,
    pub(super) lpsz_password: u64,
    pub(super) dw_password_length: u32,
    pub(super) pad3: u32,
    pub(super) lpsz_url_path: u64,
    pub(super) dw_url_path_length: u32,
    pub(super) pad4: u32,
    pub(super) lpsz_extra_info: u64,
    pub(super) dw_extra_info_length: u32,
    pub(super) pad5: u32,
}

const _: () = assert!(core::mem::size_of::<UrlComponentsWLayout>() == 104);
const _: () = assert!(core::mem::offset_of!(UrlComponentsWLayout, lpsz_host_name) == 24);
const _: () = assert!(core::mem::offset_of!(UrlComponentsWLayout, n_port) == 36);
const _: () = assert!(core::mem::offset_of!(UrlComponentsWLayout, lpsz_url_path) == 72);
const _: () = assert!(core::mem::offset_of!(UrlComponentsWLayout, dw_url_path_length) == 80);

pub(super) fn assign_url_component(
    base_ptr: *const u16,
    units: &[u16],
    range: core::ops::Range<usize>,
    out_ptr: &mut u64,
    out_len: &mut u32,
) -> Result<(), u32> {
    if *out_len == 0 && *out_ptr == 0 {
        return Ok(());
    }
    let slice = &units[range.clone()];
    let slice_len = u32::try_from(slice.len()).unwrap_or(0);
    if *out_ptr == 0 {
        // Mode zero-copy: arahkan pointer langsung ke dalam string URL input.
        // SAFETY: `range.start <= units.len()` berada di dalam string input.
        let p = unsafe { base_ptr.add(range.start) };
        *out_ptr = u64::try_from(p.addr()).unwrap_or(0);
        *out_len = slice_len;
        Ok(())
    } else {
        // Mode copy: salin UTF-16LE + null terminator ke buffer pemanggil.
        if *out_len <= slice_len {
            *out_len = slice_len.saturating_add(1);
            return Err(ERROR_INSUFFICIENT_BUFFER);
        }
        let dst = core::ptr::with_exposed_provenance_mut::<u16>(
            usize::try_from(*out_ptr).unwrap_or(0),
        );
        // SAFETY: Kapasitas `*out_len > slice.len()` menjamin muat bersama null terminator.
        unsafe {
            core::ptr::copy_nonoverlapping(slice.as_ptr(), dst, slice.len());
            dst.add(slice.len()).write_unaligned(0);
        }
        *out_len = slice_len;
        Ok(())
    }
}

pub(super) extern "win64" fn wh_crack_url(
    url_ptr: *const u16,
    url_len: u32,
    _flags: u32,
    components_ptr: *mut UrlComponentsWLayout,
) -> i32 {
    if url_ptr.is_null() || components_ptr.is_null() {
        set_last_error_code(ERROR_WINHTTP_INVALID_URL);
        return 0;
    }
    // SAFETY: `components_ptr` telah diverifikasi non-null berukuran 104 byte.
    let mut comp = unsafe { components_ptr.read_unaligned() };
    if comp.dw_struct_size != 104 {
        set_last_error_code(ERROR_WINHTTP_INVALID_URL);
        return 0;
    }
    let units_buf: smallvec::SmallVec<[u16; 256]> = if url_len == 0 {
        // SAFETY: `url_ptr` valid UTF-16LE null-terminated hingga batas 4096 unit (bisa unaligned).
        unsafe { linux_host::win32::guest_mem::read_wide_units(url_ptr, 4096) }.unwrap_or_default()
    } else {
        let count = usize::try_from(url_len).unwrap_or(0).min(4096);
        let mut buf = smallvec::SmallVec::<[u16; 256]>::with_capacity(count);
        for idx in 0..count {
            // SAFETY: `url_ptr` valid sepanjang `count` code unit UTF-16LE (bisa unaligned).
            buf.push(unsafe { url_ptr.add(idx).read_unaligned() });
        }
        buf
    };
    let units = units_buf.as_slice();
    let text = String::from_utf16_lossy(units);
    let Some(scheme_sep) = text.find("://") else {
        set_last_error_code(ERROR_WINHTTP_INVALID_URL);
        return 0;
    };
    let scheme_str = &text[..scheme_sep];
    let (n_scheme, default_port) = if scheme_str.eq_ignore_ascii_case("http") {
        (1u32, 80u16)
    } else if scheme_str.eq_ignore_ascii_case("https") {
        (2u32, 443u16)
    } else {
        set_last_error_code(ERROR_WINHTTP_INVALID_URL);
        return 0;
    };
    let after_scheme = scheme_sep + 3;
    let rest = &text[after_scheme..];
    let auth_end_rel = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end_rel];
    if authority.is_empty() {
        set_last_error_code(ERROR_WINHTTP_INVALID_URL);
        return 0;
    }
    let (host_start, host_end, port) = if let Some(colon) = authority.rfind(':') {
        let port_str = &authority[colon + 1..];
        let Ok(parsed_port) = port_str.parse::<u16>() else {
            set_last_error_code(ERROR_WINHTTP_INVALID_URL);
            return 0;
        };
        (after_scheme, after_scheme + colon, parsed_port)
    } else {
        (after_scheme, after_scheme + auth_end_rel, default_port)
    };
    let path_abs = after_scheme + auth_end_rel;
    let extra_abs = text[path_abs..]
        .find(['?', '#'])
        .map_or(text.len(), |r| path_abs + r);

    // Pastikan seluruh offset ASCII sesuai indeks code unit UTF-16LE.
    if !text.is_ascii() {
        set_last_error_code(ERROR_WINHTTP_INVALID_URL);
        return 0;
    }
    comp.n_scheme = n_scheme;
    comp.n_port = port;
    if let Err(err) = assign_url_component(
        url_ptr,
        units,
        0..scheme_sep,
        &mut comp.lpsz_scheme,
        &mut comp.dw_scheme_length,
    )
    .and_then(|()| {
        assign_url_component(
            url_ptr,
            units,
            host_start..host_end,
            &mut comp.lpsz_host_name,
            &mut comp.dw_host_name_length,
        )
    })
    .and_then(|()| {
        assign_url_component(
            url_ptr,
            units,
            path_abs..extra_abs,
            &mut comp.lpsz_url_path,
            &mut comp.dw_url_path_length,
        )
    })
    .and_then(|()| {
        assign_url_component(
            url_ptr,
            units,
            extra_abs..units.len(),
            &mut comp.lpsz_extra_info,
            &mut comp.dw_extra_info_length,
        )
    }) {
        if err == ERROR_INSUFFICIENT_BUFFER {
            // Tulis balik panjang yang dibutuhkan (`dw*Length`) agar pemanggil dapat mengalokasikan buffer cukup.
            // SAFETY: `components_ptr` valid dan writable 104 byte.
            unsafe { components_ptr.write_unaligned(comp) };
        }
        set_last_error_code(err);
        return 0;
    }
    // SAFETY: `components_ptr` valid dan writable 104 byte.
    unsafe { components_ptr.write_unaligned(comp) };
    1
}

extern "win64" fn wh_check_platform() -> i32 {
    1
}

extern "win64" fn wh_ret_not_supported() -> u32 {
    120 // ERROR_CALL_NOT_IMPLEMENTED
}

extern "win64" fn wh_free_proxy_result(_res: *mut u8) {}

/// resolve_winhttp_symbol - Mencari alamat handler builtin `winhttp.dll`.
pub fn resolve_winhttp_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "WinHttpCheckPlatform" => (wh_check_platform as *const ()).addr(),
        "WinHttpCreateProxyResolver"
        | "WinHttpGetProxyForUrlEx"
        | "WinHttpGetProxyResult" => (wh_ret_not_supported as *const ()).addr(),
        "WinHttpFreeProxyResult" => (wh_free_proxy_result as *const ()).addr(),
        "WinHttpAddRequestHeaders" => (wh_add_request_headers as *const ()).addr(),
        "WinHttpCloseHandle" => (wh_close_handle as *const ()).addr(),
        "WinHttpConnect" => (wh_connect as *const ()).addr(),
        "WinHttpCrackUrl" => (wh_crack_url as *const ()).addr(),
        "WinHttpGetDefaultProxyConfiguration" => (wh_get_default_proxy_config as *const ()).addr(),
        "WinHttpGetIEProxyConfigForCurrentUser" => (wh_get_ie_proxy_config as *const ()).addr(),
        "WinHttpGetProxyForUrl" => (wh_get_proxy_for_url as *const ()).addr(),
        "WinHttpOpen" => (wh_open as *const ()).addr(),
        "WinHttpOpenRequest" => (wh_open_request as *const ()).addr(),
        "WinHttpQueryAuthSchemes" => (wh_query_auth_schemes as *const ()).addr(),
        "WinHttpQueryDataAvailable" => (wh_query_data_available as *const ()).addr(),
        "WinHttpQueryHeaders" => (wh_query_headers as *const ()).addr(),
        "WinHttpQueryOption" => (wh_query_option as *const ()).addr(),
        "WinHttpReadData" => (wh_read_data as *const ()).addr(),
        "WinHttpReceiveResponse" => (wh_receive_response as *const ()).addr(),
        "WinHttpSendRequest" => (wh_send_request as *const ()).addr(),
        "WinHttpSetCredentials" => (wh_set_credentials as *const ()).addr(),
        "WinHttpSetOption" => (wh_set_option as *const ()).addr(),
        "WinHttpSetStatusCallback" => (wh_set_status_callback as *const ()).addr(),
        "WinHttpSetTimeouts" => (wh_set_timeouts as *const ()).addr(),
        "WinHttpWriteData" => (wh_write_data as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

