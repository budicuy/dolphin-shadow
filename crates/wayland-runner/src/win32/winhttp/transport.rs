// Copyright (c) budicuy by dolphin developer 2026
//! State sesi/koneksi/request WinHTTP, layout ABI, dan transport HTTP/HTTPS OpenSSL.

use core::ffi::{c_char, c_int, c_long, c_void};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use linux_host::runtime::thread::ThreadContext;

use crate::backend::process::ffi::{DynamicLibrary, pthread_current_stack_bounds};


/// Handle sintetis modul builtin `winhttp.dll`.
pub use linux_host::win32::handles::BUILTIN_WINHTTP_HANDLE;

pub(super) const WINHTTP_FLAG_ASYNC: u32 = 0x1000_0000;
pub(super) const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
pub(super) const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
pub(super) const WINHTTP_QUERY_RAW_HEADERS_CRLF: u32 = 22;
pub(super) const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
pub(super) const WINHTTP_HEADER_NAME_BY_INDEX: usize = 0;

// Nilai resmi dari Microsoft Windows SDK `winhttp.h`.
pub(super) const WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE: u32 = 0x0002_0000;
pub(super) const WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE: u32 = 0x0004_0000;
pub(super) const WINHTTP_CALLBACK_STATUS_READ_COMPLETE: u32 = 0x0008_0000;
pub(super) const WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE: u32 = 0x0010_0000;
pub(super) const WINHTTP_CALLBACK_STATUS_REQUEST_ERROR: u32 = 0x0020_0000;
pub(super) const WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE: u32 = 0x0040_0000;

pub(super) const ERROR_INVALID_HANDLE: u32 = 6;
pub(super) const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub(super) const ERROR_WINHTTP_CANNOT_CONNECT: u32 = 12029;
pub(super) const ERROR_WINHTTP_TIMEOUT: u32 = 12002;
pub(super) const ERROR_WINHTTP_INVALID_URL: u32 = 12005;

pub(super) const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
pub(super) const TLSEXT_NAMETYPE_HOST_NAME: c_long = 0;
pub(super) const SSL_VERIFY_PEER: c_int = 1;
pub(super) const SSL_VERIFY_NONE: c_int = 0;
pub(super) const MAX_REDIRECTS: usize = 5;
pub(super) const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
pub(super) const WINHTTP_QUERY_CONTENT_TYPE: u32 = 1;

/// WinHttpAsyncResultLayout - Layout ABI `WINHTTP_ASYNC_RESULT` Win64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct WinHttpAsyncResultLayout {
    pub(super) dw_result: u64,
    pub(super) dw_error: u32,
    pub(super) padding0: u32,
}

const _: () = assert!(core::mem::size_of::<WinHttpAsyncResultLayout>() == 16);
const _: () = assert!(core::mem::offset_of!(WinHttpAsyncResultLayout, dw_error) == 8);

pub(super) const SYSTEM_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

pub(super) type TlsClientMethodFn = unsafe extern "C" fn() -> *const c_void;
pub(super) type SslCtxNewFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
pub(super) type SslCtxFreeFn = unsafe extern "C" fn(*mut c_void);
pub(super) type SslCtxSetDefaultVerifyPathsFn = unsafe extern "C" fn(*mut c_void) -> c_int;
pub(super) type SslCtxLoadVerifyLocationsFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;
pub(super) type SslCtxSetVerifyFn = unsafe extern "C" fn(*mut c_void, c_int, *const c_void);
pub(super) type SslNewFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
pub(super) type SslFreeFn = unsafe extern "C" fn(*mut c_void);
pub(super) type SslSetFdFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
pub(super) type SslSet1HostFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
pub(super) type SslCtrlFn = unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long;
pub(super) type SslConnectFn = unsafe extern "C" fn(*mut c_void) -> c_int;
pub(super) type SslReadFn = unsafe extern "C" fn(*mut c_void, *mut c_void, c_int) -> c_int;
pub(super) type SslWriteFn = unsafe extern "C" fn(*mut c_void, *const c_void, c_int) -> c_int;
pub(super) type SslShutdownFn = unsafe extern "C" fn(*mut c_void) -> c_int;

pub(super) struct OpenSslTlsApi {
    pub(super) _lib: &'static DynamicLibrary,
    pub(super) tls_client_method: TlsClientMethodFn,
    pub(super) ctx_new: SslCtxNewFn,
    pub(super) ctx_free: SslCtxFreeFn,
    pub(super) ctx_set_default_verify_paths: SslCtxSetDefaultVerifyPathsFn,
    pub(super) ctx_load_verify_locations: SslCtxLoadVerifyLocationsFn,
    pub(super) ctx_set_verify: SslCtxSetVerifyFn,
    pub(super) ssl_new: SslNewFn,
    pub(super) ssl_free: SslFreeFn,
    pub(super) ssl_set_fd: SslSetFdFn,
    pub(super) ssl_set1_host: SslSet1HostFn,
    pub(super) ssl_ctrl: SslCtrlFn,
    pub(super) ssl_connect: SslConnectFn,
    pub(super) ssl_read: SslReadFn,
    pub(super) ssl_write: SslWriteFn,
    pub(super) ssl_shutdown: SslShutdownFn,
}

// SAFETY: Pointer fungsi berasal dari `libssl.so` residen seumur hidup proses.
unsafe impl Send for OpenSslTlsApi {}
// SAFETY: Fungsi OpenSSL thread-safe ketika setiap koneksi memakai objek `SSL`/`SSL_CTX` sendiri.
unsafe impl Sync for OpenSslTlsApi {}

pub(super) static OPENSSL_TLS: OnceLock<Result<OpenSslTlsApi, String>> = OnceLock::new();

pub(super) fn load_tls_api() -> Result<&'static OpenSslTlsApi, &'static str> {
    let res = OPENSSL_TLS.get_or_init(|| {
        let lib = DynamicLibrary::open("libssl.so.3")
            .or_else(|_| DynamicLibrary::open("libssl.so.4"))
            .or_else(|_| DynamicLibrary::open("libssl.so"))?;
        let leaked: &'static DynamicLibrary = Box::leak(Box::new(lib));
        let method_p = leaked.symbol("TLS_client_method")?;
        let ctx_new_p = leaked.symbol("SSL_CTX_new")?;
        let ctx_free_p = leaked.symbol("SSL_CTX_free")?;
        let def_paths_p = leaked.symbol("SSL_CTX_set_default_verify_paths")?;
        let load_loc_p = leaked.symbol("SSL_CTX_load_verify_locations")?;
        let set_verify_p = leaked.symbol("SSL_CTX_set_verify")?;
        let ssl_new_p = leaked.symbol("SSL_new")?;
        let ssl_free_p = leaked.symbol("SSL_free")?;
        let ssl_set_fd_p = leaked.symbol("SSL_set_fd")?;
        let ssl_set1_host_p = leaked.symbol("SSL_set1_host")?;
        let ssl_ctrl_p = leaked.symbol("SSL_ctrl")?;
        let ssl_connect_p = leaked.symbol("SSL_connect")?;
        let ssl_read_p = leaked.symbol("SSL_read")?;
        let ssl_write_p = leaked.symbol("SSL_write")?;
        let ssl_shutdown_p = leaked.symbol("SSL_shutdown")?;
        // SAFETY: Seluruh simbol cocok dengan ABI C OpenSSL 3/4.
        unsafe {
            Ok(OpenSslTlsApi {
                _lib: leaked,
                tls_client_method: core::mem::transmute::<*mut c_void, TlsClientMethodFn>(method_p.as_ptr()),
                ctx_new: core::mem::transmute::<*mut c_void, SslCtxNewFn>(ctx_new_p.as_ptr()),
                ctx_free: core::mem::transmute::<*mut c_void, SslCtxFreeFn>(ctx_free_p.as_ptr()),
                ctx_set_default_verify_paths: core::mem::transmute::<*mut c_void, SslCtxSetDefaultVerifyPathsFn>(def_paths_p.as_ptr()),
                ctx_load_verify_locations: core::mem::transmute::<*mut c_void, SslCtxLoadVerifyLocationsFn>(load_loc_p.as_ptr()),
                ctx_set_verify: core::mem::transmute::<*mut c_void, SslCtxSetVerifyFn>(set_verify_p.as_ptr()),
                ssl_new: core::mem::transmute::<*mut c_void, SslNewFn>(ssl_new_p.as_ptr()),
                ssl_free: core::mem::transmute::<*mut c_void, SslFreeFn>(ssl_free_p.as_ptr()),
                ssl_set_fd: core::mem::transmute::<*mut c_void, SslSetFdFn>(ssl_set_fd_p.as_ptr()),
                ssl_set1_host: core::mem::transmute::<*mut c_void, SslSet1HostFn>(ssl_set1_host_p.as_ptr()),
                ssl_ctrl: core::mem::transmute::<*mut c_void, SslCtrlFn>(ssl_ctrl_p.as_ptr()),
                ssl_connect: core::mem::transmute::<*mut c_void, SslConnectFn>(ssl_connect_p.as_ptr()),
                ssl_read: core::mem::transmute::<*mut c_void, SslReadFn>(ssl_read_p.as_ptr()),
                ssl_write: core::mem::transmute::<*mut c_void, SslWriteFn>(ssl_write_p.as_ptr()),
                ssl_shutdown: core::mem::transmute::<*mut c_void, SslShutdownFn>(ssl_shutdown_p.as_ptr()),
            })
        }
    });
    match res {
        Ok(api) => Ok(api),
        Err(_) => Err("libssl unavailable"),
    }
}

pub(super) type WinHttpStatusCallback = extern "win64" fn(u64, u64, u32, *const u8, u32);

#[derive(Clone, Copy)]
pub(super) struct CallbackBinding {
    pub(super) func: WinHttpStatusCallback,
    pub(super) context: u64,
}

#[derive(Clone)]
pub(super) struct SessionState {
    pub(super) async_mode: bool,
    pub(super) timeout_ms: u64,
    pub(super) callback: Option<CallbackBinding>,
}

#[derive(Clone)]
pub(super) struct ConnectionState {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) async_mode: bool,
    pub(super) timeout_ms: u64,
    pub(super) callback: Option<CallbackBinding>,
}

#[derive(Clone)]
pub(super) struct ResponseData {
    pub(super) status_code: u32,
    pub(super) raw_headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
    pub(super) read_cursor: usize,
}

#[derive(Clone)]
pub(super) struct RequestInner {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) verb: String,
    pub(super) object_path: String,
    pub(super) secure: bool,
    pub(super) verify_tls: bool,
    pub(super) async_mode: bool,
    pub(super) timeout_ms: u64,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body_to_send: Vec<u8>,
    pub(super) expected_total_len: usize,
    pub(super) dispatched: bool,
    pub(super) context: u64,
    pub(super) callback: Option<CallbackBinding>,
    pub(super) response: Option<ResponseData>,
    pub(super) last_error: Option<u32>,
    pub(super) closed: bool,
    pub(super) completed: bool,
}

pub(super) type RequestShared = Arc<(Mutex<RequestInner>, Condvar)>;

pub(super) enum WinHttpObject {
    Session(SessionState),
    Connection(ConnectionState),
    Request(RequestShared),
}

pub(super) struct HandleStore {
    pub(super) next_id: u64,
    pub(super) entries: BTreeMap<u64, WinHttpObject>,
}

impl HandleStore {
    const fn new() -> Self {
        Self {
            next_id: 0x1000,
            entries: BTreeMap::new(),
        }
    }

    pub(super) fn insert(&mut self, obj: WinHttpObject) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.entries.insert(id, obj);
        id
    }
}

pub(super) static STORE: Mutex<HandleStore> = Mutex::new(HandleStore::new());

/// WinHttpProxyInfoLayout - Layout ABI `WINHTTP_PROXY_INFO` Win64 (24 byte).
#[repr(C)]
pub(super) struct WinHttpProxyInfoLayout {
    pub(super) dw_access_type: u32,
    pub(super) padding0: u32,
    pub(super) lpsz_proxy: u64,
    pub(super) lpsz_proxy_bypass: u64,
}

const _: () = assert!(core::mem::size_of::<WinHttpProxyInfoLayout>() == 24);

/// WinHttpCurrentUserIeProxyConfigLayout - Layout ABI `WINHTTP_CURRENT_USER_IE_PROXY_CONFIG` Win64 (32 byte).
#[repr(C)]
pub(super) struct WinHttpCurrentUserIeProxyConfigLayout {
    pub(super) f_auto_detect: i32,
    pub(super) padding0: u32,
    pub(super) lpsz_auto_config_url: u64,
    pub(super) lpsz_proxy: u64,
    pub(super) lpsz_proxy_bypass: u64,
}

const _: () = assert!(core::mem::size_of::<WinHttpCurrentUserIeProxyConfigLayout>() == 32);

/// # Safety
/// `ptr` harus null atau menunjuk string UTF-16LE null-terminated valid.
pub(super) unsafe fn read_utf16_cstr(ptr: *const u16) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    let mut units = Vec::new();
    let mut idx = 0usize;
    while idx < 8192 {
        // SAFETY: `ptr` valid hingga terminator null sesuai kontrak ABI Win64.
        let ch = unsafe { ptr.add(idx).read() };
        if ch == 0 {
            break;
        }
        units.push(ch);
        idx = idx.saturating_add(1);
    }
    Some(String::from_utf16_lossy(&units))
}

/// # Safety
/// `ptr` harus null atau menunjuk minimal `len` unit UTF-16LE valid.
pub(super) unsafe fn read_utf16_len(ptr: *const u16, len: u32) -> String {
    if ptr.is_null() || len == 0 {
        return String::new();
    }
    let count = usize::try_from(len).unwrap_or(0).min(8192);
    // SAFETY: `ptr` valid sepanjang `count` unit UTF-16LE.
    let slice = unsafe { core::slice::from_raw_parts(ptr, count) };
    String::from_utf16_lossy(slice)
}

pub(super) fn encode_utf16_nul(text: &str) -> Vec<u16> {
    let mut out: Vec<u16> = text.encode_utf16().collect();
    out.push(0);
    out
}

pub(super) fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = core::str::from_utf8(&raw[pos..pos + rel_end]).unwrap_or("");
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        pos = pos.saturating_add(rel_end).saturating_add(2);
        if chunk_len == 0 {
            break;
        }
        let end = pos.saturating_add(chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = end;
        if raw.get(pos..pos + 2) == Some(b"\r\n") {
            pos = pos.saturating_add(2);
        }
    }
    out
}

pub(super) fn parse_http_response(raw: &[u8]) -> Result<ResponseData, u32> {
    let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(ERROR_WINHTTP_CANNOT_CONNECT);
    };
    let head = core::str::from_utf8(&raw[..hdr_end]).unwrap_or("");
    let body_raw = &raw[hdr_end + 4..];
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let mut headers = Vec::new();
    let mut is_chunked = false;
    let mut content_len: Option<usize> = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse::<usize>().ok();
            }
            headers.push((key, val));
        }
    }
    let body = if is_chunked {
        decode_chunked_body(body_raw)
    } else if let Some(len) = content_len {
        body_raw[..body_raw.len().min(len)].to_vec()
    } else {
        body_raw.to_vec()
    };
    Ok(ResponseData {
        status_code,
        raw_headers: headers,
        body,
        read_cursor: 0,
    })
}

pub(super) fn parse_redirect_url(location: &str, cur_host: &str, cur_port: u16, cur_secure: bool) -> Option<(String, u16, String, bool)> {
    if let Some(rest) = location.strip_prefix("https://") {
        let (host_port, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
            None => (host_port.to_string(), 443),
        };
        Some((host, port, path.to_string(), true))
    } else if let Some(rest) = location.strip_prefix("http://") {
        let (host_port, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
            None => (host_port.to_string(), 80),
        };
        Some((host, port, path.to_string(), false))
    } else if location.starts_with('/') {
        Some((cur_host.to_string(), cur_port, location.to_string(), cur_secure))
    } else {
        None
    }
}

pub(super) fn build_http_request_bytes(
    verb: &str,
    path: &str,
    host: &str,
    port: u16,
    secure: bool,
    headers: &[(String, String)],
    body: &[u8],
) -> Vec<u8> {
    let default_port = if secure { 443 } else { 80 };
    let host_header = if port == default_port {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let path_norm = if path.is_empty() { "/" } else { path };
    let mut out = format!("{verb} {path_norm} HTTP/1.1\r\n").into_bytes();
    let has_host = headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
    if !has_host {
        out.extend_from_slice(format!("Host: {host_header}\r\n").as_bytes());
    }
    let has_conn = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"));
    if !has_conn {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    for (k, v) in headers {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    let has_cl = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    if !body.is_empty() && !has_cl {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

pub(super) fn perform_plain_exchange(
    host: &str,
    port: u16,
    req_bytes: &[u8],
    timeout_ms: u64,
) -> Result<Vec<u8>, u32> {
    let mut stream =
        TcpStream::connect((host, port)).map_err(|_| ERROR_WINHTTP_CANNOT_CONNECT)?;
    let dur = Duration::from_millis(timeout_ms.max(1000));
    let _ = stream.set_read_timeout(Some(dur));
    let _ = stream.set_write_timeout(Some(dur));
    stream
        .write_all(req_bytes)
        .map_err(|_| ERROR_WINHTTP_CANNOT_CONNECT)?;
    let _ = stream.flush();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                if buf.is_empty() {
                    return Err(ERROR_WINHTTP_TIMEOUT);
                }
                break;
            }
            Err(_) => {
                if buf.is_empty() {
                    return Err(ERROR_WINHTTP_CANNOT_CONNECT);
                }
                break;
            }
        }
    }
    Ok(buf)
}

pub(super) fn perform_tls_exchange(
    host: &str,
    port: u16,
    req_bytes: &[u8],
    timeout_ms: u64,
    verify_tls: bool,
) -> Result<Vec<u8>, u32> {
    let api = load_tls_api().map_err(|_| ERROR_WINHTTP_CANNOT_CONNECT)?;
    let stream = TcpStream::connect((host, port)).map_err(|_| ERROR_WINHTTP_CANNOT_CONNECT)?;
    let dur = Duration::from_millis(timeout_ms.max(1000));
    let _ = stream.set_read_timeout(Some(dur));
    let _ = stream.set_write_timeout(Some(dur));

    // SAFETY: `tls_client_method` dan `ctx_new` mengikuti ABI OpenSSL 3/4.
    let ctx = unsafe { (api.ctx_new)((api.tls_client_method)()) };
    if ctx.is_null() {
        return Err(ERROR_WINHTTP_CANNOT_CONNECT);
    }
    // SAFETY: `ctx` valid non-null.
    let mut ca_ok = unsafe { (api.ctx_set_default_verify_paths)(ctx) == 1 };
    if !ca_ok {
        for path in SYSTEM_CA_PATHS {
            if let Ok(c_path) = CString::new(*path) {
                // SAFETY: `ctx` valid dan `c_path` null-terminated.
                if unsafe { (api.ctx_load_verify_locations)(ctx, c_path.as_ptr(), core::ptr::null()) } == 1 {
                    ca_ok = true;
                    break;
                }
            }
        }
    }
    if verify_tls && !ca_ok {
        // SAFETY: `ctx` valid non-null dan dibersihkan saat gagal memuat CA sistem.
        unsafe { (api.ctx_free)(ctx) };
        return Err(ERROR_WINHTTP_CANNOT_CONNECT);
    }
    let verify_mode = if verify_tls {
        SSL_VERIFY_PEER
    } else {
        SSL_VERIFY_NONE
    };
    // SAFETY: `ctx` valid non-null.
    unsafe { (api.ctx_set_verify)(ctx, verify_mode, core::ptr::null()) };

    // SAFETY: `ctx` valid non-null.
    let ssl = unsafe { (api.ssl_new)(ctx) };
    if ssl.is_null() {
        // SAFETY: `ctx` valid non-null.
        unsafe { (api.ctx_free)(ctx) };
        return Err(ERROR_WINHTTP_CANNOT_CONNECT);
    }
    // SAFETY: `ssl` valid dan fd hidup selama `stream` masih hidup.
    if unsafe { (api.ssl_set_fd)(ssl, stream.as_raw_fd()) } != 1 {
        // SAFETY: `ssl` dan `ctx` valid dan dibersihkan.
        unsafe {
            (api.ssl_free)(ssl);
            (api.ctx_free)(ctx);
        }
        return Err(ERROR_WINHTTP_CANNOT_CONNECT);
    }
    if let Ok(c_host) = CString::new(host) {
        // SAFETY: `c_host` null-terminated dan dipakai sinkron saat `SSL_ctrl` SNI.
        let _ = unsafe {
            (api.ssl_ctrl)(
                ssl,
                SSL_CTRL_SET_TLSEXT_HOSTNAME,
                TLSEXT_NAMETYPE_HOST_NAME,
                c_host.as_ptr().cast_mut().cast::<c_void>(),
            )
        };
        if verify_tls {
            // SAFETY: `ssl` valid dan `c_host` null-terminated untuk validasi hostname X.509.
            if unsafe { (api.ssl_set1_host)(ssl, c_host.as_ptr()) } != 1 {
                // SAFETY: `ssl` dan `ctx` valid dan dibersihkan.
                unsafe {
                    (api.ssl_free)(ssl);
                    (api.ctx_free)(ctx);
                }
                return Err(ERROR_WINHTTP_CANNOT_CONNECT);
            }
        }
    }
    // SAFETY: `ssl` valid dengan fd terbuka.
    let conn_ok = unsafe { (api.ssl_connect)(ssl) };
    let result = if conn_ok != 1 {
        Err(ERROR_WINHTTP_CANNOT_CONNECT)
    } else {
        let mut written = 0usize;
        let mut write_failed = false;
        while written < req_bytes.len() {
            let chunk_len = c_int::try_from(req_bytes.len() - written).unwrap_or(16384);
            // SAFETY: `ssl` terhubung dan slice `req_bytes[written..]` valid.
            let n = unsafe {
                (api.ssl_write)(
                    ssl,
                    req_bytes[written..].as_ptr().cast::<c_void>(),
                    chunk_len,
                )
            };
            if n <= 0 {
                write_failed = true;
                break;
            }
            written = written.saturating_add(usize::try_from(n).unwrap_or(0));
        }
        if write_failed {
            Err(ERROR_WINHTTP_CANNOT_CONNECT)
        } else {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let cap = c_int::try_from(tmp.len()).unwrap_or(4096);
                // SAFETY: `ssl` terhubung dan `tmp` writable sepanjang `cap`.
                let n = unsafe { (api.ssl_read)(ssl, tmp.as_mut_ptr().cast::<c_void>(), cap) };
                if n <= 0 {
                    break;
                }
                let take = usize::try_from(n).unwrap_or(0).min(tmp.len());
                buf.extend_from_slice(&tmp[..take]);
            }
            // SAFETY: `ssl` terhubung.
            let _ = unsafe { (api.ssl_shutdown)(ssl) };
            Ok(buf)
        }
    };
    // SAFETY: `ssl` dan `ctx` valid dan dilepas tepat sekali.
    unsafe {
        (api.ssl_free)(ssl);
        (api.ctx_free)(ctx);
    }
    result
}

pub(super) fn execute_http_with_redirects(req: &RequestInner) -> Result<ResponseData, u32> {
    let mut host = req.host.clone();
    let mut port = req.port;
    let mut path = req.object_path.clone();
    let mut secure = req.secure;
    let mut verb = req.verb.clone();
    let mut body = req.body_to_send.clone();
    let mut headers = req.headers.clone();

    for _ in 0..=MAX_REDIRECTS {
        let raw_req = build_http_request_bytes(
            &verb,
            &path,
            &host,
            port,
            secure,
            &headers,
            &body,
        );
        let raw_resp = if secure {
            perform_tls_exchange(&host, port, &raw_req, req.timeout_ms, req.verify_tls)?
        } else {
            perform_plain_exchange(&host, port, &raw_req, req.timeout_ms)?
        };
        let parsed = parse_http_response(&raw_resp)?;
        let is_redir = matches!(parsed.status_code, 301 | 302 | 303 | 307 | 308);
        if !is_redir {
            return Ok(parsed);
        }
        let Some((_, loc)) = parsed
            .raw_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
        else {
            return Ok(parsed);
        };
        let Some((nh, np, npth, ns)) = parse_redirect_url(loc, &host, port, secure) else {
            return Err(ERROR_WINHTTP_INVALID_URL);
        };
        // Tolak downgrade HTTPS -> HTTP dan buang header sensitif lintas origin.
        if secure && !ns {
            return Err(ERROR_WINHTTP_INVALID_URL);
        }
        let cross_origin = !nh.eq_ignore_ascii_case(&host) || np != port || ns != secure;
        headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("host")
                && !(cross_origin
                    && (k.eq_ignore_ascii_case("authorization")
                        || k.eq_ignore_ascii_case("cookie")))
        });
        host = nh;
        port = np;
        path = npth;
        secure = ns;
        if parsed.status_code == 303 {
            verb = "GET".to_string();
            body.clear();
        }
    }
    Err(ERROR_WINHTTP_CANNOT_CONNECT)
}

pub(super) fn trace_http_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("WIN64_TRACE_HTTP").is_some())
}

pub(super) fn path_without_query(path: &str) -> &str {
    path.split_once('?').map_or(path, |(p, _)| p)
}

pub(super) fn invoke_callback_with_guest_teb(
    cb: CallbackBinding,
    req_handle: u64,
    status: u32,
    info_ptr: *const u8,
    info_len: u32,
) {
    let bounds = pthread_current_stack_bounds().unwrap_or((0x1000, 0x10_0000));
    let shared_peb = linux_host::active_peb_addr();
    let mut temp_ctx = if shared_peb != 0 {
        ThreadContext::allocate_with_shared_peb(shared_peb, bounds.1, bounds.0).ok()
    } else {
        ThreadContext::allocate(0, bounds.1, bounds.0).ok()
    };
    if let Some(ctx) = temp_ctx.as_mut() {
        let ptr = core::ptr::from_mut(ctx);
        ctx.set_host_context_ptr(ptr);
        let _ = ctx.install_gs();
    }
    (cb.func)(req_handle, cb.context, status, info_ptr, info_len);
    if let Some(ctx) = temp_ctx.as_mut() {
        ctx.clear_host_context_ptr();
        ctx.reset_gs();
    }
}

pub(super) fn get_request_shared(handle: u64) -> Option<RequestShared> {
    let guard = STORE.lock().ok()?;
    match guard.entries.get(&handle) {
        Some(WinHttpObject::Request(arc)) => Some(Arc::clone(arc)),
        _ => None,
    }
}

