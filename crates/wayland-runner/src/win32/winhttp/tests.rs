// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `winhttp.dll` (parser URL, header, status, proxy, request lifecycle).

use super::*;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use portable_executable::SymbolLookup;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::{Duration, Instant};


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
