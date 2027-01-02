// Copyright (c) budicuy by dolphin developer 2026
//! API `WinHttpOpen`, `Connect`, `OpenRequest`, `SendRequest`, `ReadData`, dan `QueryHeaders`.

use super::*;
use super::transport::{read_utf16_cstr, read_utf16_len};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use linux_host::set_last_error_code;



pub(super) extern "win64" fn wh_open(
    user_agent: *const u16,
    _access_type: u32,
    _proxy_name: *const u16,
    _proxy_bypass: *const u16,
    flags: u32,
) -> u64 {
    // SAFETY: `user_agent` null atau UTF-16LE null-terminated.
    let _ua = unsafe { read_utf16_cstr(user_agent) };
    let Ok(mut store) = STORE.lock() else {
        return 0;
    };
    store.insert(WinHttpObject::Session(SessionState {
        async_mode: (flags & WINHTTP_FLAG_ASYNC) != 0,
        timeout_ms: 30_000,
        callback: None,
    }))
}

pub(super) extern "win64" fn wh_connect(
    session_h: u64,
    server_name: *const u16,
    server_port: u16,
    _reserved: u32,
) -> u64 {
    // SAFETY: `server_name` null atau UTF-16LE null-terminated.
    let Some(host) = (unsafe { read_utf16_cstr(server_name) }) else {
        set_last_error_code(ERROR_WINHTTP_INVALID_URL);
        return 0;
    };
    let Ok(mut store) = STORE.lock() else {
        return 0;
    };
    let Some(WinHttpObject::Session(sess)) = store.entries.get(&session_h) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let conn = ConnectionState {
        host,
        port: server_port,
        async_mode: sess.async_mode,
        timeout_ms: sess.timeout_ms,
        callback: sess.callback,
    };
    store.insert(WinHttpObject::Connection(conn))
}

pub(super) extern "win64" fn wh_open_request(
    conn_h: u64,
    verb_ptr: *const u16,
    object_ptr: *const u16,
    _version: *const u16,
    _referrer: *const u16,
    _accept_types: *const *const u16,
    flags: u32,
) -> u64 {
    // SAFETY: `verb_ptr` dan `object_ptr` null atau UTF-16LE null-terminated.
    let verb = unsafe { read_utf16_cstr(verb_ptr) }.unwrap_or_else(|| "GET".to_string());
    // SAFETY: `object_ptr` null atau UTF-16LE null-terminated.
    let obj_path = unsafe { read_utf16_cstr(object_ptr) }.unwrap_or_else(|| "/".to_string());
    let Ok(mut store) = STORE.lock() else {
        return 0;
    };
    let Some(WinHttpObject::Connection(conn)) = store.entries.get(&conn_h) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let secure = (flags & WINHTTP_FLAG_SECURE) != 0;
    let resolved_port = if conn.port == 0 {
        if secure { 443 } else { 80 }
    } else {
        conn.port
    };
    let req = RequestInner {
        host: conn.host.clone(),
        port: resolved_port,
        verb,
        object_path: obj_path,
        secure,
        verify_tls: true,
        async_mode: conn.async_mode,
        timeout_ms: conn.timeout_ms,
        headers: Vec::new(),
        body_to_send: Vec::new(),
        expected_total_len: 0,
        dispatched: false,
        context: 0,
        callback: conn.callback,
        response: None,
        last_error: None,
        closed: false,
        completed: false,
    };
    store.insert(WinHttpObject::Request(Arc::new((Mutex::new(req), Condvar::new()))))
}

pub(super) extern "win64" fn wh_add_request_headers(
    req_h: u64,
    headers_ptr: *const u16,
    headers_len: u32,
    _modifiers: u32,
) -> i32 {
    let Some(shared) = get_request_shared(req_h) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let arc = &shared.0;
    let text = if headers_len == u32::MAX {
        // SAFETY: `headers_ptr` null atau UTF-16LE null-terminated.
        unsafe { read_utf16_cstr(headers_ptr) }.unwrap_or_default()
    } else {
        // SAFETY: `headers_ptr` valid sepanjang `headers_len` unit UTF-16LE.
        unsafe { read_utf16_len(headers_ptr, headers_len) }
    };
    if let Ok(mut req) = arc.lock() {
        for line in text.split("\r\n") {
            if let Some((k, v)) = line.split_once(':') {
                req.headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        1
    } else {
        0
    }
}

pub(super) fn execute_and_record(
    shared: &RequestShared,
    snapshot: &RequestInner,
    is_async: bool,
) -> Result<(), u32> {
    let res = execute_http_with_redirects(snapshot);
    if trace_http_enabled() {
        let mode = if is_async { "async" } else { "sync" };
        let clean_path = path_without_query(&snapshot.object_path);
        match &res {
            Ok(resp) => debug_log!(
                "[WH] {mode} {} {}{} -> status={} body_len={} req_body={}",
                snapshot.verb,
                snapshot.host,
                clean_path,
                resp.status_code,
                resp.body.len(),
                snapshot.body_to_send.len()
            ),
            Err(code) => debug_log!(
                "[WH] {mode} {} {}{} -> ERR={} req_body={}",
                snapshot.verb,
                snapshot.host,
                clean_path,
                code,
                snapshot.body_to_send.len()
            ),
        }
    }
    let err_opt = res.as_ref().err().copied();
    if let Ok(mut guard) = shared.0.lock() {
        match res {
            Ok(resp) => {
                guard.response = Some(resp);
                guard.last_error = None;
            }
            Err(code) => {
                guard.last_error = Some(code);
            }
        }
        guard.completed = true;
        shared.1.notify_all();
    }
    match err_opt {
        Some(code) => Err(code),
        None => Ok(()),
    }
}

pub(super) extern "win64" fn wh_send_request(
    req_h: u64,
    headers_ptr: *const u16,
    headers_len: u32,
    optional_ptr: *const u8,
    optional_len: u32,
    total_len: u32,
    context: u64,
) -> i32 {
    if trace_http_enabled() {
        debug_log!("[WH] SendRequest req=0x{req_h:x} opt_len={optional_len} total_len={total_len}");
    }
    let Some(shared) = get_request_shared(req_h) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let arc = &shared.0;
    let (async_mode, cb, needs_more_body, snapshot) = {
        let Ok(mut req) = arc.lock() else {
            return 0;
        };
        if !headers_ptr.is_null() {
            let text = if headers_len == u32::MAX {
                // SAFETY: `headers_ptr` null-terminated UTF-16LE.
                unsafe { read_utf16_cstr(headers_ptr) }.unwrap_or_default()
            } else {
                // SAFETY: `headers_ptr` valid sepanjang `headers_len`.
                unsafe { read_utf16_len(headers_ptr, headers_len) }
            };
            for line in text.split("\r\n") {
                if let Some((k, v)) = line.split_once(':') {
                    req.headers.push((k.trim().to_string(), v.trim().to_string()));
                }
            }
        }
        if !optional_ptr.is_null() && optional_len > 0 {
            let n = usize::try_from(optional_len).unwrap_or(0);
            // SAFETY: `optional_ptr` valid dibaca sepanjang `n` byte.
            let slice = unsafe { core::slice::from_raw_parts(optional_ptr, n) };
            req.body_to_send.extend_from_slice(slice);
        }
        if context != 0 {
            req.context = context;
            if let Some(binding) = req.callback.as_mut() {
                binding.context = context;
            }
        }
        req.expected_total_len = usize::try_from(total_len).unwrap_or(0);
        let more = req.body_to_send.len() < req.expected_total_len;
        req.dispatched = !more;
        (req.async_mode, req.callback, more, req.clone())
    };
    if trace_http_enabled() {
        debug_log!(
            "[WH] SendRequest dispatch req=0x{req_h:x} async={async_mode} cb={} deferred={needs_more_body}",
            cb.is_some()
        );
    }
    if needs_more_body {
        // Tunda pengiriman TCP/TLS hingga body ditulis penuh lewat `WinHttpWriteData`
        // dan diambil lewat `WinHttpReceiveResponse`.
        if async_mode && let Some(binding) = cb {
            let shared_bg = Arc::clone(&shared);
            let _ = std::thread::spawn(move || {
                let closed = shared_bg.0.lock().is_ok_and(|g| g.closed);
                if !closed {
                    invoke_callback_with_guest_teb(
                        binding,
                        req_h,
                        WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE,
                        core::ptr::null(),
                        0,
                    );
                }
            });
        }
        return 1;
    }
    if async_mode {
        let shared_bg = Arc::clone(&shared);
        let _ = std::thread::spawn(move || {
            let outcome = execute_and_record(&shared_bg, &snapshot, true);
            let active_cb = shared_bg
                .0
                .lock()
                .ok()
                .and_then(|g| if g.closed { None } else { g.callback });
            if let Some(binding) = active_cb {
                match outcome {
                    Err(code) => {
                        let async_res = WinHttpAsyncResultLayout {
                            dw_result: 1, // API_SEND_REQUEST
                            dw_error: code,
                            padding0: 0,
                        };
                        invoke_callback_with_guest_teb(
                            binding,
                            req_h,
                            WINHTTP_CALLBACK_STATUS_REQUEST_ERROR,
                            core::ptr::from_ref(&async_res).cast::<u8>(),
                            16,
                        );
                    }
                    Ok(()) => {
                        invoke_callback_with_guest_teb(
                            binding,
                            req_h,
                            WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE,
                            core::ptr::null(),
                            0,
                        );
                    }
                }
            }
        });
        1
    } else {
        match execute_and_record(&shared, &snapshot, false) {
            Ok(()) => 1,
            Err(code) => {
                set_last_error_code(code);
                0
            }
        }
    }
}

pub(super) extern "win64" fn wh_write_data(
    req_h: u64,
    buffer: *const u8,
    bytes_to_write: u32,
    bytes_written: *mut u32,
) -> i32 {
    let Some(shared) = get_request_shared(req_h) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let arc = &shared.0;
    let n = usize::try_from(bytes_to_write).unwrap_or(0);
    if trace_http_enabled() {
        debug_log!("[WH] WriteData req=0x{req_h:x} len={n}");
    }
    let cb = if let Ok(mut req) = arc.lock() {
        if !buffer.is_null() && n > 0 {
            // SAFETY: `buffer` valid dibaca sepanjang `n` byte.
            let slice = unsafe { core::slice::from_raw_parts(buffer, n) };
            req.body_to_send.extend_from_slice(slice);
        }
        req.callback.filter(|_| req.async_mode)
    } else {
        return 0;
    };
    if !bytes_written.is_null() {
        // SAFETY: `bytes_written` writable 4 byte.
        unsafe { bytes_written.write(bytes_to_write) };
    }
    if let Some(binding) = cb {
        let len_bytes = bytes_to_write.to_ne_bytes();
        (binding.func)(
            req_h,
            binding.context,
            WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE,
            len_bytes.as_ptr(),
            4,
        );
    }
    1
}

pub(super) extern "win64" fn wh_receive_response(req_h: u64, _reserved: u64) -> i32 {
    let Some(shared) = get_request_shared(req_h) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let arc = &shared.0;
    let (async_mode, cb, has_resp, err, deferred_snapshot) = {
        let Ok(mut guard) = arc.lock() else {
            return 0;
        };
        let deferred = if !guard.dispatched {
            guard.dispatched = true;
            Some(guard.clone())
        } else {
            None
        };
        (
            guard.async_mode,
            guard.callback,
            guard.response.is_some(),
            guard.last_error,
            deferred,
        )
    };
    if trace_http_enabled() {
        debug_log!(
            "[WH] ReceiveResponse req=0x{req_h:x} async={async_mode} has_resp={has_resp} deferred={} err={err:?}",
            deferred_snapshot.is_some()
        );
    }
    if async_mode {
        if let Some(snapshot) = deferred_snapshot {
            let shared_bg = Arc::clone(&shared);
            let _ = std::thread::spawn(move || {
                let outcome = execute_and_record(&shared_bg, &snapshot, true);
                let active_cb = shared_bg
                    .0
                    .lock()
                    .ok()
                    .and_then(|g| if g.closed { None } else { g.callback });
                if let Some(binding) = active_cb {
                    match outcome {
                        Ok(()) => invoke_callback_with_guest_teb(
                            binding,
                            req_h,
                            WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE,
                            core::ptr::null(),
                            0,
                        ),
                        Err(code) => {
                            let async_res = WinHttpAsyncResultLayout {
                                dw_result: 2, // API_RECEIVE_RESPONSE
                                dw_error: code,
                                padding0: 0,
                            };
                            invoke_callback_with_guest_teb(
                                binding,
                                req_h,
                                WINHTTP_CALLBACK_STATUS_REQUEST_ERROR,
                                core::ptr::from_ref(&async_res).cast::<u8>(),
                                16,
                            );
                        }
                    }
                }
            });
            return 1;
        }
        if cb.is_some() {
            let shared_bg = Arc::clone(&shared);
            let _ = std::thread::spawn(move || {
                let outcome = match shared_bg.0.lock() {
                    Ok(guard) => {
                        let wait_dur = Duration::from_millis(guard.timeout_ms.max(1000));
                        let (g, _) = shared_bg
                            .1
                            .wait_timeout_while(guard, wait_dur, |st| !st.completed && !st.closed)
                            .unwrap_or_else(|e| e.into_inner());
                        if g.closed {
                            None
                        } else {
                            g.callback
                                .map(|binding| (binding, g.response.is_some(), g.last_error))
                        }
                    }
                    Err(_) => None,
                };
                if let Some((binding, has_ok, err_opt)) = outcome {
                    if has_ok && err_opt.is_none() {
                        invoke_callback_with_guest_teb(
                            binding,
                            req_h,
                            WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE,
                            core::ptr::null(),
                            0,
                        );
                    } else {
                        let async_res = WinHttpAsyncResultLayout {
                            dw_result: 2, // API_RECEIVE_RESPONSE
                            dw_error: err_opt.unwrap_or(ERROR_WINHTTP_TIMEOUT),
                            padding0: 0,
                        };
                        invoke_callback_with_guest_teb(
                            binding,
                            req_h,
                            WINHTTP_CALLBACK_STATUS_REQUEST_ERROR,
                            core::ptr::from_ref(&async_res).cast::<u8>(),
                            16,
                        );
                    }
                }
            });
        }
        1
    } else if let Some(snapshot) = deferred_snapshot {
        match execute_and_record(&shared, &snapshot, false) {
            Ok(()) => 1,
            Err(code) => {
                set_last_error_code(code);
                0
            }
        }
    } else if has_resp {
        1
    } else {
        set_last_error_code(err.unwrap_or(ERROR_WINHTTP_CANNOT_CONNECT));
        0
    }
}

pub(super) extern "win64" fn wh_query_data_available(req_h: u64, avail_out: *mut u32) -> i32 {
    let Some(shared) = get_request_shared(req_h) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let arc = &shared.0;
    let (avail, async_mode, cb) = {
        let Ok(guard) = arc.lock() else {
            return 0;
        };
        let remaining = guard
            .response
            .as_ref()
            .map(|r| r.body.len().saturating_sub(r.read_cursor))
            .unwrap_or(0);
        (
            u32::try_from(remaining).unwrap_or(u32::MAX),
            guard.async_mode,
            guard.callback,
        )
    };
    if !avail_out.is_null() {
        // SAFETY: `avail_out` writable 4 byte.
        unsafe { avail_out.write(avail) };
    }
    if async_mode && let Some(binding) = cb {
        let info = avail.to_ne_bytes();
        (binding.func)(
            req_h,
            binding.context,
            WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE,
            info.as_ptr(),
            4,
        );
    }
    1
}

pub(super) extern "win64" fn wh_read_data(
    req_h: u64,
    buffer: *mut u8,
    bytes_to_read: u32,
    bytes_read_out: *mut u32,
) -> i32 {
    let Some(shared) = get_request_shared(req_h) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let arc = &shared.0;
    let (copied, async_mode, cb) = {
        let Ok(mut guard) = arc.lock() else {
            return 0;
        };
        let count = if let Some(resp) = guard.response.as_mut() {
            let rem = resp.body.len().saturating_sub(resp.read_cursor);
            let want = usize::try_from(bytes_to_read).unwrap_or(0).min(rem);
            if want > 0 && !buffer.is_null() {
                // SAFETY: `buffer` writable sepanjang `want` byte.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        resp.body.as_ptr().add(resp.read_cursor),
                        buffer,
                        want,
                    );
                }
                resp.read_cursor = resp.read_cursor.saturating_add(want);
            }
            u32::try_from(want).unwrap_or(0)
        } else {
            0
        };
        (count, guard.async_mode, guard.callback)
    };
    if !bytes_read_out.is_null() {
        // SAFETY: `bytes_read_out` writable 4 byte.
        unsafe { bytes_read_out.write(copied) };
    }
    if async_mode && let Some(binding) = cb {
        (binding.func)(
            req_h,
            binding.context,
            WINHTTP_CALLBACK_STATUS_READ_COMPLETE,
            buffer,
            copied,
        );
    }
    1
}

pub(super) extern "win64" fn wh_query_headers(
    req_h: u64,
    info_level: u32,
    name_ptr: *const u16,
    buffer: *mut u8,
    buffer_len: *mut u32,
    _index: *mut u32,
) -> i32 {
    let Some(shared) = get_request_shared(req_h) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    let arc = &shared.0;
    let Ok(guard) = arc.lock() else {
        return 0;
    };
    let Some(resp) = guard.response.as_ref() else {
        return 0;
    };
    if buffer_len.is_null() {
        return 0;
    }
    let level = info_level & 0xFFFF;
    if (info_level & WINHTTP_QUERY_FLAG_NUMBER) != 0 && level == WINHTTP_QUERY_STATUS_CODE {
        // SAFETY: `buffer_len` valid dibaca/ditulis 4 byte.
        let cap = unsafe { buffer_len.read() };
        // SAFETY: `buffer_len` writable 4 byte.
        unsafe { buffer_len.write(4) };
        if cap < 4 || buffer.is_null() {
            set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
            return 0;
        }
        // SAFETY: `buffer` writable 4 byte.
        unsafe { buffer.cast::<u32>().write_unaligned(resp.status_code) };
        return 1;
    }
    let text = if level == WINHTTP_QUERY_STATUS_CODE {
        resp.status_code.to_string()
    } else if level == WINHTTP_QUERY_RAW_HEADERS_CRLF {
        let mut s = format!("HTTP/1.1 {}\r\n", resp.status_code);
        for (k, v) in &resp.raw_headers {
            s.push_str(&format!("{k}: {v}\r\n"));
        }
        s.push_str("\r\n");
        s
    } else if level == WINHTTP_QUERY_CONTENT_LENGTH {
        resp.raw_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| resp.body.len().to_string())
    } else if level == WINHTTP_QUERY_CONTENT_TYPE {
        let Some((_, val)) = resp
            .raw_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        else {
            return 0;
        };
        val.clone()
    } else if name_ptr.addr() == WINHTTP_HEADER_NAME_BY_INDEX {
        return 0;
    } else {
        // SAFETY: `name_ptr` null atau UTF-16LE null-terminated.
        let wanted = unsafe { read_utf16_cstr(name_ptr) }.unwrap_or_default();
        let Some((_, val)) = resp
            .raw_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&wanted))
        else {
            return 0;
        };
        val.clone()
    };
    let wide = encode_utf16_nul(&text);
    let need_bytes = u32::try_from(wide.len().saturating_mul(2)).unwrap_or(0);
    // SAFETY: `buffer_len` valid dibaca/ditulis 4 byte.
    let cap = unsafe { buffer_len.read() };
    // SAFETY: `buffer_len` writable 4 byte.
    unsafe { buffer_len.write(need_bytes) };
    if cap < need_bytes || buffer.is_null() {
        set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    // SAFETY: `buffer` writable sepanjang `need_bytes` byte.
    unsafe {
        core::ptr::copy_nonoverlapping(
            wide.as_ptr().cast::<u8>(),
            buffer,
            usize::try_from(need_bytes).unwrap_or(0),
        );
    }
    1
}

