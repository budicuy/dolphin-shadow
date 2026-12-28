// Copyright (c) budicuy by dolphin developer 2026
//! Hook DNS glibc (`getaddrinfo`) dan verifikasi X.509 OpenSSL (`libcrypto.so.3`/`.4`).

use core::ffi::{c_char, c_int, c_void};
use std::ffi::CString;
use std::sync::OnceLock;

use linux_host::{CryptoVerifier, DnsAddressRecord, DnsResolver};
use smallvec::SmallVec;

use crate::ffi::DynamicLibrary;

const AF_INET: c_int = 2;
const AF_INET6: c_int = 10;

/// AddrInfoLayout - Layout ABI `struct addrinfo` glibc Linux x86-64 (48 byte fixed-width).
#[repr(C)]
struct AddrInfoLayout {
    ai_flags: i32,
    ai_family: i32,
    ai_socktype: i32,
    ai_protocol: i32,
    ai_addrlen: u32,
    padding0: u32,
    ai_addr: *mut u8,
    ai_canonname: *mut c_char,
    ai_next: *mut AddrInfoLayout,
}

const _: () = assert!(core::mem::size_of::<AddrInfoLayout>() == 48);
const _: () = assert!(core::mem::offset_of!(AddrInfoLayout, ai_addr) == 24);
const _: () = assert!(core::mem::offset_of!(AddrInfoLayout, ai_canonname) == 32);
const _: () = assert!(core::mem::offset_of!(AddrInfoLayout, ai_next) == 40);

/// SockAddrInLayout - Layout ABI `struct sockaddr_in` Linux (16 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrInLayout {
    sin_family: u16,
    sin_port: u16,
    sin_addr: [u8; 4],
    sin_zero: [u8; 8],
}

const _: () = assert!(core::mem::size_of::<SockAddrInLayout>() == 16);

/// SockAddrIn6Layout - Layout ABI `struct sockaddr_in6` Linux (28 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn6Layout {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

const _: () = assert!(core::mem::size_of::<SockAddrIn6Layout>() == 28);

unsafe extern "C" {
    fn getaddrinfo(
        node: *const c_char,
        service: *const c_char,
        hints: *const AddrInfoLayout,
        res: *mut *mut AddrInfoLayout,
    ) -> c_int;
    fn freeaddrinfo(res: *mut AddrInfoLayout);
}

/// GlibcDnsResolver - Implementasi `DnsResolver` berbasis `getaddrinfo` glibc.
pub struct GlibcDnsResolver;

/// Instance statis `GlibcDnsResolver`.
pub static GLIBC_DNS_RESOLVER: GlibcDnsResolver = GlibcDnsResolver;

impl DnsResolver for GlibcDnsResolver {
    fn resolve(
        &self,
        node: &str,
        service: Option<&str>,
    ) -> Result<SmallVec<[DnsAddressRecord; 4]>, i32> {
        let c_node = CString::new(node).map_err(|_| 11001)?;
        let c_service = match service {
            Some(s) if !s.is_empty() => Some(CString::new(s).map_err(|_| 11001)?),
            _ => None,
        };
        let service_ptr = c_service
            .as_ref()
            .map_or(core::ptr::null(), |s| s.as_ptr());
        let mut res_head: *mut AddrInfoLayout = core::ptr::null_mut();
        // SAFETY: `c_node` dan `service_ptr` null-terminated valid; `res_head` pointer stack valid.
        let rc = unsafe { getaddrinfo(c_node.as_ptr(), service_ptr, core::ptr::null(), &mut res_head) };
        if rc != 0 || res_head.is_null() {
            return Err(11001);
        }

        let mut records = SmallVec::<[DnsAddressRecord; 4]>::new();
        let mut cursor = res_head;
        while !cursor.is_null() && records.len() < 16 {
            // SAFETY: `cursor` berasal dari linked list valid milik `getaddrinfo`.
            let entry = unsafe { &*cursor };
            if entry.ai_family == AF_INET && !entry.ai_addr.is_null() && entry.ai_addrlen >= 16 {
                // SAFETY: `ai_addr` valid sepanjang minimal 16 byte untuk `AF_INET`.
                let sa = unsafe { core::ptr::read_unaligned(entry.ai_addr.cast::<SockAddrInLayout>()) };
                records.push(DnsAddressRecord::Ipv4 {
                    addr: sa.sin_addr,
                    port_be: sa.sin_port,
                });
            } else if entry.ai_family == AF_INET6
                && !entry.ai_addr.is_null()
                && entry.ai_addrlen >= 28
            {
                // SAFETY: `ai_addr` valid sepanjang minimal 28 byte untuk `AF_INET6`.
                let sa6 = unsafe { core::ptr::read_unaligned(entry.ai_addr.cast::<SockAddrIn6Layout>()) };
                records.push(DnsAddressRecord::Ipv6 {
                    addr: sa6.sin6_addr,
                    port_be: sa6.sin6_port,
                });
            }
            cursor = entry.ai_next;
        }
        // SAFETY: `res_head` berasal dari `getaddrinfo` dan dibebaskan tepat sekali.
        unsafe { freeaddrinfo(res_head) };
        if records.is_empty() {
            Err(11001)
        } else {
            Ok(records)
        }
    }
}

type D2iX509Fn = unsafe extern "C" fn(*mut *mut c_void, *mut *const u8, isize) -> *mut c_void;
type X509FreeFn = unsafe extern "C" fn(*mut c_void);
type X509StoreNewFn = unsafe extern "C" fn() -> *mut c_void;
type X509StoreFreeFn = unsafe extern "C" fn(*mut c_void);
type X509StoreAddCertFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
type X509StoreCtxNewFn = unsafe extern "C" fn() -> *mut c_void;
type X509StoreCtxFreeFn = unsafe extern "C" fn(*mut c_void);
type X509StoreCtxInitFn =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void, *mut c_void) -> c_int;
type X509VerifyCertFn = unsafe extern "C" fn(*mut c_void) -> c_int;

struct OpenSslCryptoApi {
    _lib: &'static DynamicLibrary,
    d2i_x509: D2iX509Fn,
    x509_free: X509FreeFn,
    store_new: X509StoreNewFn,
    store_free: X509StoreFreeFn,
    store_add_cert: X509StoreAddCertFn,
    ctx_new: X509StoreCtxNewFn,
    ctx_free: X509StoreCtxFreeFn,
    ctx_init: X509StoreCtxInitFn,
    verify_cert: X509VerifyCertFn,
}

// SAFETY: Seluruh function pointer berasal dari `libcrypto.so` residen seumur proses.
unsafe impl Send for OpenSslCryptoApi {}
// SAFETY: Fungsi X.509 OpenSSL thread-safe ketika tiap panggilan memakai `X509_STORE` dan `X509_STORE_CTX` terpisah.
unsafe impl Sync for OpenSslCryptoApi {}

static OPENSSL_CRYPTO: OnceLock<Result<OpenSslCryptoApi, String>> = OnceLock::new();

fn load_crypto_api() -> Result<&'static OpenSslCryptoApi, &'static str> {
    let res = OPENSSL_CRYPTO.get_or_init(|| {
        let lib = DynamicLibrary::open("libcrypto.so.3")
            .or_else(|_| DynamicLibrary::open("libcrypto.so.4"))
            .or_else(|_| DynamicLibrary::open("libcrypto.so"))?;
        let leaked: &'static DynamicLibrary = Box::leak(Box::new(lib));
        let d2i_ptr = leaked.symbol("d2i_X509")?;
        let free_ptr = leaked.symbol("X509_free")?;
        let store_new_ptr = leaked.symbol("X509_STORE_new")?;
        let store_free_ptr = leaked.symbol("X509_STORE_free")?;
        let store_add_ptr = leaked.symbol("X509_STORE_add_cert")?;
        let ctx_new_ptr = leaked.symbol("X509_STORE_CTX_new")?;
        let ctx_free_ptr = leaked.symbol("X509_STORE_CTX_free")?;
        let ctx_init_ptr = leaked.symbol("X509_STORE_CTX_init")?;
        let verify_ptr = leaked.symbol("X509_verify_cert")?;
        // SAFETY: Seluruh pointer simbol diresolve dari `libcrypto.so` dengan signature ABI C OpenSSL 3/4.
        unsafe {
            Ok(OpenSslCryptoApi {
                _lib: leaked,
                d2i_x509: core::mem::transmute::<*mut c_void, D2iX509Fn>(d2i_ptr.as_ptr()),
                x509_free: core::mem::transmute::<*mut c_void, X509FreeFn>(free_ptr.as_ptr()),
                store_new: core::mem::transmute::<*mut c_void, X509StoreNewFn>(store_new_ptr.as_ptr()),
                store_free: core::mem::transmute::<*mut c_void, X509StoreFreeFn>(store_free_ptr.as_ptr()),
                store_add_cert: core::mem::transmute::<*mut c_void, X509StoreAddCertFn>(store_add_ptr.as_ptr()),
                ctx_new: core::mem::transmute::<*mut c_void, X509StoreCtxNewFn>(ctx_new_ptr.as_ptr()),
                ctx_free: core::mem::transmute::<*mut c_void, X509StoreCtxFreeFn>(ctx_free_ptr.as_ptr()),
                ctx_init: core::mem::transmute::<*mut c_void, X509StoreCtxInitFn>(ctx_init_ptr.as_ptr()),
                verify_cert: core::mem::transmute::<*mut c_void, X509VerifyCertFn>(verify_ptr.as_ptr()),
            })
        }
    });
    match res {
        Ok(api) => Ok(api),
        Err(_) => Err("libcrypto unavailable"),
    }
}

/// OpenSslCryptoVerifier - Implementasi `CryptoVerifier` berbasis `dlopen("libcrypto.so.3"/".4")`.
pub struct OpenSslCryptoVerifier;

/// Instance statis `OpenSslCryptoVerifier`.
pub static OPENSSL_CRYPTO_VERIFIER: OpenSslCryptoVerifier = OpenSslCryptoVerifier;

impl CryptoVerifier for OpenSslCryptoVerifier {
    fn verify_der_chain(&self, leaf_der: &[u8], roots_der: &[Vec<u8>]) -> bool {
        if leaf_der.is_empty() {
            return false;
        }
        let Ok(api) = load_crypto_api() else {
            return false;
        };
        let Ok(leaf_len) = isize::try_from(leaf_der.len()) else {
            return false;
        };
        let mut leaf_cursor = leaf_der.as_ptr();
        // SAFETY: `leaf_cursor` menunjuk `leaf_der` yang valid sepanjang `leaf_len` byte.
        let leaf_cert = unsafe { (api.d2i_x509)(core::ptr::null_mut(), &mut leaf_cursor, leaf_len) };
        if leaf_cert.is_null() {
            return false;
        }
        // SAFETY: Mengalokasikan `X509_STORE` OpenSSL baru.
        let store = unsafe { (api.store_new)() };
        if store.is_null() {
            // SAFETY: `leaf_cert` valid non-null.
            unsafe { (api.x509_free)(leaf_cert) };
            return false;
        }
        for root_der in roots_der {
            let Ok(root_len) = isize::try_from(root_der.len()) else {
                continue;
            };
            let mut root_cursor = root_der.as_ptr();
            // SAFETY: `root_cursor` menunjuk `root_der` valid sepanjang `root_len` byte.
            let root_cert =
                unsafe { (api.d2i_x509)(core::ptr::null_mut(), &mut root_cursor, root_len) };
            if !root_cert.is_null() {
                // SAFETY: `store` dan `root_cert` valid non-null.
                let _ = unsafe { (api.store_add_cert)(store, root_cert) };
                // SAFETY: `X509_STORE_add_cert` menambah refcount sendiri sehingga salinan lokal dilepas.
                unsafe { (api.x509_free)(root_cert) };
            }
        }
        // SAFETY: Mengalokasikan `X509_STORE_CTX` baru.
        let ctx = unsafe { (api.ctx_new)() };
        let verified = if ctx.is_null() {
            false
        } else {
            // SAFETY: `ctx`, `store`, dan `leaf_cert` semuanya valid non-null.
            let init_ok = unsafe { (api.ctx_init)(ctx, store, leaf_cert, core::ptr::null_mut()) };
            let ok = if init_ok == 1 {
                // SAFETY: `ctx` telah berhasil diinisialisasi.
                unsafe { (api.verify_cert)(ctx) == 1 }
            } else {
                false
            };
            // SAFETY: `ctx` valid non-null dan dilepas tepat sekali.
            unsafe { (api.ctx_free)(ctx) };
            ok
        };
        // SAFETY: `store` dan `leaf_cert` valid non-null dan dilepas tepat sekali.
        unsafe {
            (api.store_free)(store);
            (api.x509_free)(leaf_cert);
        }
        verified
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glibc_dns_resolver_resolves_localhost_ipv4_and_openssl_crypto_loads_safely() {
        let records = match GLIBC_DNS_RESOLVER.resolve("localhost", Some("80")) {
            Ok(list) => list,
            Err(err) => panic!("expected localhost DNS resolution, got err {err}"),
        };
        assert!(
            records.iter().any(|rec| matches!(
                rec,
                DnsAddressRecord::Ipv4 { addr, port_be }
                    if *addr == [127, 0, 0, 1] && *port_be == 80u16.to_be()
            ) || matches!(
                rec,
                DnsAddressRecord::Ipv6 { addr, port_be }
                    if *addr == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                        && *port_be == 80u16.to_be()
            )),
            "expected localhost loopback record, got: {records:?}"
        );
        assert!(
            load_crypto_api().is_ok(),
            "expected libcrypto.so.3 or libcrypto.so.4 to load"
        );
        assert!(
            !OPENSSL_CRYPTO_VERIFIER.verify_der_chain(b"not-a-valid-der-cert", &[]),
            "corrupted DER must be rejected"
        );
    }
}
