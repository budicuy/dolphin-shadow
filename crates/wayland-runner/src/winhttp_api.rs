// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `winhttp.dll` (20 simbol): HTTP/1.1 & HTTPS via `libssl.so.3`/`.4` (sync + `WINHTTP_FLAG_ASYNC`).

use core::ffi::{c_char, c_int, c_long, c_void};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use linux_host::set_last_error_code;
use linux_host::runtime::thread::ThreadContext;
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::nt_types::ModuleHandle;

use crate::ffi::{DynamicLibrary, pthread_current_stack_bounds};

/// Handle sintetis modul builtin `winhttp.dll`.
pub const BUILTIN_WINHTTP_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001C);

const WINHTTP_FLAG_ASYNC: u32 = 0x1000_0000;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_RAW_HEADERS_CRLF: u32 = 22;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
const WINHTTP_HEADER_NAME_BY_INDEX: usize = 0;

// Nilai resmi dari Microsoft Windows SDK `winhttp.h`.
const WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE: u32 = 0x0002_0000;
const WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE: u32 = 0x0004_0000;
const WINHTTP_CALLBACK_STATUS_READ_COMPLETE: u32 = 0x0008_0000;
const WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE: u32 = 0x0010_0000;
const WINHTTP_CALLBACK_STATUS_REQUEST_ERROR: u32 = 0x0020_0000;
const WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE: u32 = 0x0040_0000;

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_WINHTTP_CANNOT_CONNECT: u32 = 12029;
const ERROR_WINHTTP_TIMEOUT: u32 = 12002;
const ERROR_WINHTTP_INVALID_URL: u32 = 12005;

const SSL_CTRL_SET_TLSEXT_HOSTNAME: c_int = 55;
const TLSEXT_NAMETYPE_HOST_NAME: c_long = 0;
const SSL_VERIFY_PEER: c_int = 1;
const SSL_VERIFY_NONE: c_int = 0;
const MAX_REDIRECTS: usize = 5;
const WINHTTP_QUERY_CONTENT_LENGTH: u32 = 5;
const WINHTTP_QUERY_CONTENT_TYPE: u32 = 1;

/// WinHttpAsyncResultLayout - Layout ABI `WINHTTP_ASYNC_RESULT` Win64 (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy)]
struct WinHttpAsyncResultLayout {
    dw_result: u64,
    dw_error: u32,
    padding0: u32,
}

const _: () = assert!(core::mem::size_of::<WinHttpAsyncResultLayout>() == 16);
const _: () = assert!(core::mem::offset_of!(WinHttpAsyncResultLayout, dw_error) == 8);

const SYSTEM_CA_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

type TlsClientMethodFn = unsafe extern "C" fn() -> *const c_void;
type SslCtxNewFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
type SslCtxFreeFn = unsafe extern "C" fn(*mut c_void);
type SslCtxSetDefaultVerifyPathsFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type SslCtxLoadVerifyLocationsFn =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;
type SslCtxSetVerifyFn = unsafe extern "C" fn(*mut c_void, c_int, *const c_void);
type SslNewFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type SslFreeFn = unsafe extern "C" fn(*mut c_void);
type SslSetFdFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type SslSet1HostFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
type SslCtrlFn = unsafe extern "C" fn(*mut c_void, c_int, c_long, *mut c_void) -> c_long;
type SslConnectFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type SslReadFn = unsafe extern "C" fn(*mut c_void, *mut c_void, c_int) -> c_int;
type SslWriteFn = unsafe extern "C" fn(*mut c_void, *const c_void, c_int) -> c_int;
type SslShutdownFn = unsafe extern "C" fn(*mut c_void) -> c_int;

struct OpenSslTlsApi {
    _lib: &'static DynamicLibrary,
    tls_client_method: TlsClientMethodFn,
    ctx_new: SslCtxNewFn,
    ctx_free: SslCtxFreeFn,
    ctx_set_default_verify_paths: SslCtxSetDefaultVerifyPathsFn,
    ctx_load_verify_locations: SslCtxLoadVerifyLocationsFn,
    ctx_set_verify: SslCtxSetVerifyFn,
    ssl_new: SslNewFn,
    ssl_free: SslFreeFn,
    ssl_set_fd: SslSetFdFn,
    ssl_set1_host: SslSet1HostFn,
    ssl_ctrl: SslCtrlFn,
    ssl_connect: SslConnectFn,
    ssl_read: SslReadFn,
    ssl_write: SslWriteFn,
    ssl_shutdown: SslShutdownFn,
}

// SAFETY: Pointer fungsi berasal dari `libssl.so` residen seumur hidup proses.
unsafe impl Send for OpenSslTlsApi {}
// SAFETY: Fungsi OpenSSL thread-safe ketika setiap koneksi memakai objek `SSL`/`SSL_CTX` sendiri.
unsafe impl Sync for OpenSslTlsApi {}

static OPENSSL_TLS: OnceLock<Result<OpenSslTlsApi, String>> = OnceLock::new();

fn load_tls_api() -> Result<&'static OpenSslTlsApi, &'static str> {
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

type WinHttpStatusCallback = extern "win64" fn(u64, u64, u32, *const u8, u32);

#[derive(Clone, Copy)]
struct CallbackBinding {
    func: WinHttpStatusCallback,
    context: u64,
}

#[derive(Clone)]
struct SessionState {
    async_mode: bool,
    timeout_ms: u64,
    callback: Option<CallbackBinding>,
}

#[derive(Clone)]
struct ConnectionState {
    host: String,
    port: u16,
    async_mode: bool,
    timeout_ms: u64,
    callback: Option<CallbackBinding>,
}

#[derive(Clone)]
struct ResponseData {
    status_code: u32,
    raw_headers: Vec<(String, String)>,
    body: Vec<u8>,
    read_cursor: usize,
}

#[derive(Clone)]
struct RequestInner {
    host: String,
    port: u16,
    verb: String,
    object_path: String,
    secure: bool,
    verify_tls: bool,
    async_mode: bool,
    timeout_ms: u64,
    headers: Vec<(String, String)>,
    body_to_send: Vec<u8>,
    expected_total_len: usize,
    dispatched: bool,
    context: u64,
    callback: Option<CallbackBinding>,
    response: Option<ResponseData>,
    last_error: Option<u32>,
    closed: bool,
    completed: bool,
}

type RequestShared = Arc<(Mutex<RequestInner>, Condvar)>;

enum WinHttpObject {
    Session(SessionState),
    Connection(ConnectionState),
    Request(RequestShared),
}

struct HandleStore {
    next_id: u64,
    entries: BTreeMap<u64, WinHttpObject>,
}

impl HandleStore {
    const fn new() -> Self {
        Self {
            next_id: 0x1000,
            entries: BTreeMap::new(),
        }
    }

    fn insert(&mut self, obj: WinHttpObject) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.entries.insert(id, obj);
        id
    }
}

static STORE: Mutex<HandleStore> = Mutex::new(HandleStore::new());

/// WinHttpProxyInfoLayout - Layout ABI `WINHTTP_PROXY_INFO` Win64 (24 byte).
#[repr(C)]
struct WinHttpProxyInfoLayout {
    dw_access_type: u32,
    padding0: u32,
    lpsz_proxy: u64,
    lpsz_proxy_bypass: u64,
}

const _: () = assert!(core::mem::size_of::<WinHttpProxyInfoLayout>() == 24);

/// WinHttpCurrentUserIeProxyConfigLayout - Layout ABI `WINHTTP_CURRENT_USER_IE_PROXY_CONFIG` Win64 (32 byte).
#[repr(C)]
struct WinHttpCurrentUserIeProxyConfigLayout {
    f_auto_detect: i32,
    padding0: u32,
    lpsz_auto_config_url: u64,
    lpsz_proxy: u64,
    lpsz_proxy_bypass: u64,
}

const _: () = assert!(core::mem::size_of::<WinHttpCurrentUserIeProxyConfigLayout>() == 32);

/// # Safety
/// `ptr` harus null atau menunjuk string UTF-16LE null-terminated valid.
unsafe fn read_utf16_cstr(ptr: *const u16) -> Option<String> {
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
unsafe fn read_utf16_len(ptr: *const u16, len: u32) -> String {
    if ptr.is_null() || len == 0 {
        return String::new();
    }
    let count = usize::try_from(len).unwrap_or(0).min(8192);
    // SAFETY: `ptr` valid sepanjang `count` unit UTF-16LE.
    let slice = unsafe { core::slice::from_raw_parts(ptr, count) };
    String::from_utf16_lossy(slice)
}

fn encode_utf16_nul(text: &str) -> Vec<u16> {
    let mut out: Vec<u16> = text.encode_utf16().collect();
    out.push(0);
    out
}

fn decode_chunked_body(raw: &[u8]) -> Vec<u8> {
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

fn parse_http_response(raw: &[u8]) -> Result<ResponseData, u32> {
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

fn parse_redirect_url(location: &str, cur_host: &str, cur_port: u16, cur_secure: bool) -> Option<(String, u16, String, bool)> {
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

fn build_http_request_bytes(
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

fn perform_plain_exchange(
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

fn perform_tls_exchange(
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

fn execute_http_with_redirects(req: &RequestInner) -> Result<ResponseData, u32> {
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

fn trace_http_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("WIN64_TRACE_HTTP").is_some())
}

fn path_without_query(path: &str) -> &str {
    path.split_once('?').map_or(path, |(p, _)| p)
}

fn invoke_callback_with_guest_teb(
    cb: CallbackBinding,
    req_handle: u64,
    status: u32,
    info_ptr: *const u8,
    info_len: u32,
) {
    let bounds = pthread_current_stack_bounds().unwrap_or((0x1000, 0x10_0000));
    let mut temp_ctx = ThreadContext::allocate(0, bounds.1, bounds.0).ok();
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

fn get_request_shared(handle: u64) -> Option<RequestShared> {
    let guard = STORE.lock().ok()?;
    match guard.entries.get(&handle) {
        Some(WinHttpObject::Request(arc)) => Some(Arc::clone(arc)),
        _ => None,
    }
}

extern "win64" fn wh_open(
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

extern "win64" fn wh_connect(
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

extern "win64" fn wh_open_request(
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

extern "win64" fn wh_add_request_headers(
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

fn execute_and_record(
    shared: &RequestShared,
    snapshot: &RequestInner,
    is_async: bool,
) -> Result<(), u32> {
    let res = execute_http_with_redirects(snapshot);
    if trace_http_enabled() {
        let mode = if is_async { "async" } else { "sync" };
        let clean_path = path_without_query(&snapshot.object_path);
        match &res {
            Ok(resp) => eprintln!(
                "[WH] {mode} {} {}{} -> status={} body_len={} req_body={}",
                snapshot.verb,
                snapshot.host,
                clean_path,
                resp.status_code,
                resp.body.len(),
                snapshot.body_to_send.len()
            ),
            Err(code) => eprintln!(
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

extern "win64" fn wh_send_request(
    req_h: u64,
    headers_ptr: *const u16,
    headers_len: u32,
    optional_ptr: *const u8,
    optional_len: u32,
    total_len: u32,
    context: u64,
) -> i32 {
    if trace_http_enabled() {
        eprintln!("[WH] SendRequest req=0x{req_h:x} opt_len={optional_len} total_len={total_len}");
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
        eprintln!(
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

extern "win64" fn wh_write_data(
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
        eprintln!("[WH] WriteData req=0x{req_h:x} len={n}");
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

extern "win64" fn wh_receive_response(req_h: u64, _reserved: u64) -> i32 {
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
        eprintln!(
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

extern "win64" fn wh_query_data_available(req_h: u64, avail_out: *mut u32) -> i32 {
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

extern "win64" fn wh_read_data(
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

extern "win64" fn wh_query_headers(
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

extern "win64" fn wh_set_status_callback(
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

extern "win64" fn wh_set_timeouts(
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

extern "win64" fn wh_set_option(
    handle: u64,
    option: u32,
    buffer: *const u8,
    len: u32,
) -> i32 {
    if trace_http_enabled() {
        eprintln!("[WH] SetOption handle=0x{handle:x} option={option} len={len}");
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

extern "win64" fn wh_query_option(
    handle: u64,
    option: u32,
    _buffer: *mut u8,
    buffer_len: *mut u32,
) -> i32 {
    if trace_http_enabled() {
        eprintln!("[WH] QueryOption handle=0x{handle:x} option={option}");
    }
    if !buffer_len.is_null() {
        // SAFETY: `buffer_len` writable 4 byte.
        unsafe { buffer_len.write(0) };
    }
    1
}

extern "win64" fn wh_query_auth_schemes(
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

extern "win64" fn wh_set_credentials(
    _req_h: u64,
    _targets: u32,
    _scheme: u32,
    _user: *const u16,
    _pass: *const u16,
    _params: u64,
) -> i32 {
    1
}

extern "win64" fn wh_close_handle(handle: u64) -> i32 {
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

extern "win64" fn wh_get_default_proxy_config(info: *mut WinHttpProxyInfoLayout) -> i32 {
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

extern "win64" fn wh_get_ie_proxy_config(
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

extern "win64" fn wh_get_proxy_for_url(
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
struct UrlComponentsWLayout {
    dw_struct_size: u32,
    pad0: u32,
    lpsz_scheme: u64,
    dw_scheme_length: u32,
    n_scheme: u32,
    lpsz_host_name: u64,
    dw_host_name_length: u32,
    n_port: u16,
    pad1: u16,
    lpsz_user_name: u64,
    dw_user_name_length: u32,
    pad2: u32,
    lpsz_password: u64,
    dw_password_length: u32,
    pad3: u32,
    lpsz_url_path: u64,
    dw_url_path_length: u32,
    pad4: u32,
    lpsz_extra_info: u64,
    dw_extra_info_length: u32,
    pad5: u32,
}

const _: () = assert!(core::mem::size_of::<UrlComponentsWLayout>() == 104);
const _: () = assert!(core::mem::offset_of!(UrlComponentsWLayout, lpsz_host_name) == 24);
const _: () = assert!(core::mem::offset_of!(UrlComponentsWLayout, n_port) == 36);
const _: () = assert!(core::mem::offset_of!(UrlComponentsWLayout, lpsz_url_path) == 72);
const _: () = assert!(core::mem::offset_of!(UrlComponentsWLayout, dw_url_path_length) == 80);

fn assign_url_component(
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

extern "win64" fn wh_crack_url(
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
    let count = if url_len == 0 {
        let mut n = 0usize;
        while n < 4096 {
            // SAFETY: Membaca UTF-16LE null-terminated hingga batas 4096 code unit.
            if unsafe { url_ptr.add(n).read_unaligned() } == 0 {
                break;
            }
            n += 1;
        }
        n
    } else {
        usize::try_from(url_len).unwrap_or(0)
    };
    // SAFETY: `url_ptr` valid sepanjang `count` code unit UTF-16LE.
    let units = unsafe { core::slice::from_raw_parts(url_ptr, count) };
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

/// resolve_winhttp_symbol - Mencari alamat handler builtin `winhttp.dll` (21 simbol).
pub fn resolve_winhttp_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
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

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};

    use super::*;

    const WINHTTP_SYMBOLS: &[&str] = &[
        "WinHttpAddRequestHeaders",
        "WinHttpCloseHandle",
        "WinHttpConnect",
        "WinHttpGetDefaultProxyConfiguration",
        "WinHttpGetIEProxyConfigForCurrentUser",
        "WinHttpGetProxyForUrl",
        "WinHttpOpen",
        "WinHttpOpenRequest",
        "WinHttpQueryAuthSchemes",
        "WinHttpQueryDataAvailable",
        "WinHttpQueryHeaders",
        "WinHttpQueryOption",
        "WinHttpReadData",
        "WinHttpReceiveResponse",
        "WinHttpSendRequest",
        "WinHttpSetCredentials",
        "WinHttpSetOption",
        "WinHttpSetStatusCallback",
        "WinHttpSetTimeouts",
        "WinHttpWriteData",
    ];

    static ASYNC_SEND_DONE: AtomicBool = AtomicBool::new(false);
    static ASYNC_HEADERS_DONE: AtomicBool = AtomicBool::new(false);
    static ASYNC_DATA_AVAIL: AtomicUsize = AtomicUsize::new(0);

    extern "win64" fn test_status_cb(
        _req: u64,
        _ctx: u64,
        status: u32,
        _info: *const u8,
        _info_len: u32,
    ) {
        match status {
            WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE => {
                ASYNC_SEND_DONE.store(true, Ordering::Release);
            }
            WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE => {
                ASYNC_HEADERS_DONE.store(true, Ordering::Release);
            }
            WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE => {
                ASYNC_DATA_AVAIL.fetch_add(1, Ordering::AcqRel);
            }
            _ => {}
        }
    }

    fn spawn_chunked_server() -> (u16, std::thread::JoinHandle<()>) {
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(err) => panic!("bind failed: {err}"),
        };
        let port = match listener.local_addr() {
            Ok(addr) => addr.port(),
            Err(err) => panic!("local_addr failed: {err}"),
        };
        let handle = std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut req_buf = [0u8; 2048];
                let _ = stream.read(&mut req_buf);
                let resp = concat!(
                    "HTTP/1.1 200 OK\r\n",
                    "Transfer-Encoding: chunked\r\n",
                    "Connection: close\r\n",
                    "\r\n",
                    "6\r\nhello-\r\n",
                    "7\r\nwinhttp\r\n",
                    "0\r\n\r\n"
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });
        (port, handle)
    }

    #[test]
    fn winhttp_resolves_all_twenty_symbols_and_handles_sync_and_async_local_http() {
        for sym in WINHTTP_SYMBOLS {
            assert!(
                resolve_winhttp_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing winhttp symbol {sym}"
            );
        }
        assert!(load_tls_api().is_ok(), "expected libssl.so.3 or .4 to load");

        let (port, server) = spawn_chunked_server();
        let ua = encode_utf16_nul("TestAgent/1.0");
        let host = encode_utf16_nul("127.0.0.1");
        let verb = encode_utf16_nul("GET");
        let path = encode_utf16_nul("/hello");

        // Sync flow
        let sess = wh_open(ua.as_ptr(), 1, core::ptr::null(), core::ptr::null(), 0);
        assert_ne!(sess, 0);
        let conn = wh_connect(sess, host.as_ptr(), port, 0);
        assert_ne!(conn, 0);
        let req = wh_open_request(
            conn,
            verb.as_ptr(),
            path.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            0,
        );
        assert_ne!(req, 0);
        assert_eq!(wh_send_request(req, core::ptr::null(), 0, core::ptr::null(), 0, 0, 0), 1);
        assert_eq!(wh_receive_response(req, 0), 1);
        let mut status_code = 0u32;
        let mut status_len = 4u32;
        assert_eq!(
            wh_query_headers(
                req,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                core::ptr::null(),
                core::ptr::from_mut(&mut status_code).cast::<u8>(),
                &mut status_len,
                core::ptr::null_mut(),
            ),
            1
        );
        assert_eq!(status_code, 200);
        let mut avail = 0u32;
        assert_eq!(wh_query_data_available(req, &mut avail), 1);
        assert_eq!(avail, 13);
        let mut body = [0u8; 32];
        let mut read_n = 0u32;
        assert_eq!(wh_read_data(req, body.as_mut_ptr(), 32, &mut read_n), 1);
        assert_eq!(&body[..usize::try_from(read_n).unwrap_or(0)], b"hello-winhttp");
        assert_eq!(wh_close_handle(req), 1);
        assert_eq!(wh_close_handle(conn), 1);
        assert_eq!(wh_close_handle(sess), 1);

        // Async flow
        ASYNC_SEND_DONE.store(false, Ordering::Release);
        ASYNC_HEADERS_DONE.store(false, Ordering::Release);
        ASYNC_DATA_AVAIL.store(0, Ordering::Release);

        let a_sess = wh_open(
            ua.as_ptr(),
            1,
            core::ptr::null(),
            core::ptr::null(),
            WINHTTP_FLAG_ASYNC,
        );
        assert_ne!(a_sess, 0);
        wh_set_status_callback(a_sess, Some(test_status_cb), u32::MAX, 0);
        let a_conn = wh_connect(a_sess, host.as_ptr(), port, 0);
        let a_req = wh_open_request(
            a_conn,
            verb.as_ptr(),
            path.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            0,
        );
        assert_eq!(
            wh_send_request(a_req, core::ptr::null(), 0, core::ptr::null(), 0, 0, 7),
            1
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while !ASYNC_SEND_DONE.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(ASYNC_SEND_DONE.load(Ordering::Acquire), "expected SENDREQUEST_COMPLETE");
        assert_eq!(wh_receive_response(a_req, 0), 1);
        while !ASYNC_HEADERS_DONE.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(ASYNC_HEADERS_DONE.load(Ordering::Acquire), "expected HEADERS_AVAILABLE");
        let mut a_avail = 0u32;
        assert_eq!(wh_query_data_available(a_req, &mut a_avail), 1);
        assert_eq!(a_avail, 13);
        assert!(ASYNC_DATA_AVAIL.load(Ordering::Acquire) >= 1, "expected DATA_AVAILABLE");
        let mut a_body = [0u8; 32];
        let mut a_read = 0u32;
        assert_eq!(wh_read_data(a_req, a_body.as_mut_ptr(), 32, &mut a_read), 1);
        assert_eq!(&a_body[..usize::try_from(a_read).unwrap_or(0)], b"hello-winhttp");
        assert_eq!(wh_close_handle(a_req), 1);
        assert_eq!(wh_close_handle(a_conn), 1);
        assert_eq!(wh_close_handle(a_sess), 1);
        let _ = server.join();
    }

    #[test]
    fn winhttp_connect_port_zero_uses_443_for_secure_request_and_async_result_is_16b() {
        assert_eq!(core::mem::size_of::<WinHttpAsyncResultLayout>(), 16);
        let ua = encode_utf16_nul("PortTest/1.0");
        let host = encode_utf16_nul("example.invalid");
        let verb = encode_utf16_nul("GET");
        let path = encode_utf16_nul("/");
        let sess = wh_open(ua.as_ptr(), 1, core::ptr::null(), core::ptr::null(), 0);
        let conn = wh_connect(sess, host.as_ptr(), 0, 0);
        let req_tls = wh_open_request(
            conn,
            verb.as_ptr(),
            path.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        let shared = get_request_shared(req_tls).unwrap_or_else(|| panic!("missing req"));
        let port = shared.0.lock().map(|r| r.port).unwrap_or(0);
        assert_eq!(port, 443);
        assert_eq!(wh_close_handle(req_tls), 1);
        assert_eq!(wh_close_handle(conn), 1);
        assert_eq!(wh_close_handle(sess), 1);
    }

    #[test]
    fn winhttp_crack_url_supports_zero_copy_and_copy_modes_and_rejects_bad_urls() {
        let Some(va) = resolve_winhttp_symbol(SymbolLookup::Name("WinHttpCrackUrl")) else {
            panic!("missing WinHttpCrackUrl");
        };
        // SAFETY: Signature `WinHttpCrackUrl(LPCWSTR, DWORD, DWORD, LPURL_COMPONENTS) -> BOOL`.
        let crack: extern "win64" fn(*const u16, u32, u32, *mut u8) -> i32 = unsafe {
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(va.as_u64()).unwrap_or(0),
            ))
        };

        let url = encode_utf16_nul("https://api.example.com:8443/v1/login?k=1");
        let mut uc = [0u8; 104];
        uc[0..4].copy_from_slice(&104u32.to_le_bytes());
        // Zero-copy host (ptr=0, len=1) + path (ptr=0, len=1)
        uc[32..36].copy_from_slice(&1u32.to_le_bytes());
        uc[80..84].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(crack(url.as_ptr(), 0, 0, uc.as_mut_ptr()), 1);
        let port = u16::from_le_bytes([uc[36], uc[37]]);
        let host_len = u32::from_le_bytes([uc[32], uc[33], uc[34], uc[35]]);
        let host_ptr = u64::from_le_bytes([uc[24], uc[25], uc[26], uc[27], uc[28], uc[29], uc[30], uc[31]]);
        assert_eq!(port, 8443);
        assert_eq!(host_len, 15);
        assert_eq!(host_ptr, u64::try_from(url.as_ptr().addr()).unwrap_or(0) + 16);

        // Copy mode
        let mut host_buf = [0u16; 32];
        let mut uc_copy = [0u8; 104];
        uc_copy[0..4].copy_from_slice(&104u32.to_le_bytes());
        uc_copy[24..32].copy_from_slice(&u64::try_from(host_buf.as_mut_ptr().addr()).unwrap_or(0).to_le_bytes());
        uc_copy[32..36].copy_from_slice(&32u32.to_le_bytes());
        assert_eq!(crack(url.as_ptr(), 0, 0, uc_copy.as_mut_ptr()), 1);
        assert_eq!(&host_buf[..15], &url[8..23]);
        assert_eq!(host_buf[15], 0);

        // Invalid struct size & invalid scheme
        let mut bad_uc = [0u8; 104];
        bad_uc[0..4].copy_from_slice(&64u32.to_le_bytes());
        assert_eq!(crack(url.as_ptr(), 0, 0, bad_uc.as_mut_ptr()), 0);
        // Copy mode with too-small buffer writes back required length (15 + 1 = 16).
        let mut tiny_host = [0u16; 4];
        let mut uc_tiny = [0u8; 104];
        uc_tiny[0..4].copy_from_slice(&104u32.to_le_bytes());
        uc_tiny[24..32].copy_from_slice(
            &u64::try_from(tiny_host.as_mut_ptr().addr())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        uc_tiny[32..36].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(crack(url.as_ptr(), 0, 0, uc_tiny.as_mut_ptr()), 0);
        let required_len = u32::from_le_bytes([uc_tiny[32], uc_tiny[33], uc_tiny[34], uc_tiny[35]]);
        assert_eq!(required_len, 16);
        let ftp = encode_utf16_nul("ftp://example.com/file");
        assert_eq!(crack(ftp.as_ptr(), 0, 0, uc.as_mut_ptr()), 0);
        // Pastikan konstanta status callback async cocok persis dengan Windows SDK `winhttp.h`.
        assert_eq!(WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, 0x0002_0000);
        assert_eq!(WINHTTP_CALLBACK_STATUS_DATA_AVAILABLE, 0x0004_0000);
        assert_eq!(WINHTTP_CALLBACK_STATUS_READ_COMPLETE, 0x0008_0000);
        assert_eq!(WINHTTP_CALLBACK_STATUS_WRITE_COMPLETE, 0x0010_0000);
        assert_eq!(WINHTTP_CALLBACK_STATUS_REQUEST_ERROR, 0x0020_0000);
        assert_eq!(WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, 0x0040_0000);
    }

    #[test]
    fn winhttp_send_request_waits_for_write_data_before_sending_post_body() {
        let listener = match std::net::TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(err) => panic!("bind failed: {err}"),
        };
        let port = match listener.local_addr() {
            Ok(a) => a.port(),
            Err(err) => panic!("local_addr failed: {err}"),
        };
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match stream.read(&mut tmp) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                let hdr = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                                let cl = hdr
                                    .lines()
                                    .find_map(|l| l.strip_prefix("content-length:"))
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                if buf.len() >= pos + 4 + cl {
                                    break;
                                }
                            }
                        }
                    }
                }
                let _ = tx.send(String::from_utf8_lossy(&buf).into_owned());
                let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(resp);
            }
        });

        let payload = b"{\"hello\":\"world\"}";
        let payload_len = u32::try_from(payload.len()).unwrap_or(0);
        let ua = encode_utf16_nul("test-agent");
        let host = encode_utf16_nul("127.0.0.1");
        let post = encode_utf16_nul("POST");
        let path = encode_utf16_nul("/login");

        // 1) Sync: SendRequest(opt_len=0, total_len=len) -> WriteData -> ReceiveResponse
        let sess = wh_open(ua.as_ptr(), 0, core::ptr::null(), core::ptr::null(), 0);
        let conn = wh_connect(sess, host.as_ptr(), port, 0);
        let req = wh_open_request(
            conn,
            post.as_ptr(),
            path.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            0,
        );
        assert_eq!(
            wh_send_request(req, core::ptr::null(), 0, core::ptr::null(), 0, payload_len, 0),
            1
        );
        let mut written = 0u32;
        assert_eq!(wh_write_data(req, payload.as_ptr(), payload_len, &mut written), 1);
        assert_eq!(written, payload_len);
        assert_eq!(wh_receive_response(req, 0), 1);
        let sync_raw = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
        assert!(
            sync_raw.ends_with("{\"hello\":\"world\"}"),
            "sync POST missing body: {sync_raw:?}"
        );
        let _ = wh_close_handle(req);
        let _ = wh_close_handle(conn);
        let _ = wh_close_handle(sess);

        // 2) Async: SendRequest(opt_len=0, total_len=len) -> WriteData -> ReceiveResponse
        let a_sess = wh_open(ua.as_ptr(), 0, core::ptr::null(), core::ptr::null(), 0x1000_0000);
        let _ = wh_set_status_callback(a_sess, Some(test_status_cb), 0xFFFF_FFFF, 0);
        let a_conn = wh_connect(a_sess, host.as_ptr(), port, 0);
        let a_req = wh_open_request(
            a_conn,
            post.as_ptr(),
            path.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            core::ptr::null(),
            0,
        );
        assert_eq!(
            wh_send_request(a_req, core::ptr::null(), 0, core::ptr::null(), 0, payload_len, 0),
            1
        );
        let mut a_written = 0u32;
        assert_eq!(wh_write_data(a_req, payload.as_ptr(), payload_len, &mut a_written), 1);
        assert_eq!(a_written, payload_len);
        assert_eq!(wh_receive_response(a_req, 0), 1);
        let async_raw = rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
        assert!(
            async_raw.ends_with("{\"hello\":\"world\"}"),
            "async POST missing body: {async_raw:?}"
        );
        let _ = wh_close_handle(a_req);
        let _ = wh_close_handle(a_conn);
        let _ = wh_close_handle(a_sess);
        let _ = server.join();
    }
}
