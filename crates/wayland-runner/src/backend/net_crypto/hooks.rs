// Copyright (c) budicuy by dolphin developer 2026
//! Hook DNS glibc (`getaddrinfo`) dan verifikasi X.509 OpenSSL (`libcrypto.so.3`/`.4`).

use core::ffi::{c_char, c_int, c_void};
use std::ffi::CString;
use std::sync::OnceLock;

use linux_host::{
    CryptoProvider, CryptoProviderError, CryptoVerifier, DnsAddressRecord, DnsResolver,
};
use smallvec::SmallVec;
use windows_runtime::net_crypto::crypto_types::{CipherChainingMode, CryptoAlgorithm};

use crate::backend::process::ffi::DynamicLibrary;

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
        const AI_ADDRCONFIG: i32 = 0x0020;
        const SOCK_STREAM: i32 = 1;
        let hints = AddrInfoLayout {
            ai_flags: AI_ADDRCONFIG,
            ai_family: 0,
            ai_socktype: SOCK_STREAM,
            ai_protocol: 0,
            ai_addrlen: 0,
            padding0: 0,
            ai_addr: core::ptr::null_mut(),
            ai_canonname: core::ptr::null_mut(),
            ai_next: core::ptr::null_mut(),
        };
        let mut res_head: *mut AddrInfoLayout = core::ptr::null_mut();
        // SAFETY: `c_node`, `service_ptr`, `hints`, dan `res_head` valid sesuai ABI `getaddrinfo`.
        let mut rc = unsafe { getaddrinfo(c_node.as_ptr(), service_ptr, &hints, &mut res_head) };
        if rc != 0 || res_head.is_null() {
            let fallback_hints = AddrInfoLayout {
                ai_flags: 0,
                ..hints
            };
            // SAFETY: fallback tanpa `AI_ADDRCONFIG` untuk lingkungan loopback-only.
            rc = unsafe { getaddrinfo(c_node.as_ptr(), service_ptr, &fallback_hints, &mut res_head) };
        }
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
                let rec = DnsAddressRecord::Ipv4 {
                    addr: sa.sin_addr,
                    port_be: sa.sin_port,
                };
                if !records.contains(&rec) {
                    records.push(rec);
                }
            } else if entry.ai_family == AF_INET6
                && !entry.ai_addr.is_null()
                && entry.ai_addrlen >= 28
            {
                // SAFETY: `ai_addr` valid sepanjang minimal 28 byte untuk `AF_INET6`.
                let sa6 = unsafe { core::ptr::read_unaligned(entry.ai_addr.cast::<SockAddrIn6Layout>()) };
                let rec = DnsAddressRecord::Ipv6 {
                    addr: sa6.sin6_addr,
                    port_be: sa6.sin6_port,
                };
                if !records.contains(&rec) {
                    records.push(rec);
                }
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
type OpenSslSkNewNullFn = unsafe extern "C" fn() -> *mut c_void;
type OpenSslSkPushFn = unsafe extern "C" fn(*mut c_void, *const c_void) -> c_int;
type OpenSslSkFreeFn = unsafe extern "C" fn(*mut c_void);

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
    sk_new_null: OpenSslSkNewNullFn,
    sk_push: OpenSslSkPushFn,
    sk_free: OpenSslSkFreeFn,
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
        let sk_new_ptr = leaked.symbol("OPENSSL_sk_new_null")?;
        let sk_push_ptr = leaked.symbol("OPENSSL_sk_push")?;
        let sk_free_ptr = leaked.symbol("OPENSSL_sk_free")?;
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
                sk_new_null: core::mem::transmute::<*mut c_void, OpenSslSkNewNullFn>(sk_new_ptr.as_ptr()),
                sk_push: core::mem::transmute::<*mut c_void, OpenSslSkPushFn>(sk_push_ptr.as_ptr()),
                sk_free: core::mem::transmute::<*mut c_void, OpenSslSkFreeFn>(sk_free_ptr.as_ptr()),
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
        self.verify_der_chain_with_intermediates(leaf_der, &[], roots_der)
    }

    fn verify_authenticode_chain(&self, cert_ders: &[&[u8]]) -> Result<bool, u32> {
        super::authenticode::verify_authenticode_cert_chain(cert_ders)
    }

    fn verify_der_chain_with_intermediates(
        &self,
        leaf_der: &[u8],
        intermediates_der: &[Vec<u8>],
        roots_der: &[Vec<u8>],
    ) -> bool {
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

        // Bangun `STACK_OF(X509)` untrusted untuk sertifikat intermediate (mis. CA perantara TLS).
        let mut inter_certs: Vec<*mut c_void> = Vec::new();
        let untrusted_stack = if intermediates_der.is_empty() {
            core::ptr::null_mut()
        } else {
            // SAFETY: Mengalokasikan stack OpenSSL baru via `OPENSSL_sk_new_null`.
            let sk = unsafe { (api.sk_new_null)() };
            if !sk.is_null() {
                for inter_der in intermediates_der {
                    let Ok(inter_len) = isize::try_from(inter_der.len()) else {
                        continue;
                    };
                    let mut inter_cursor = inter_der.as_ptr();
                    // SAFETY: `inter_cursor` menunjuk `inter_der` valid sepanjang `inter_len` byte.
                    let cert = unsafe {
                        (api.d2i_x509)(core::ptr::null_mut(), &mut inter_cursor, inter_len)
                    };
                    if !cert.is_null() {
                        // SAFETY: `sk` dan `cert` valid non-null.
                        let _ = unsafe { (api.sk_push)(sk, cert.cast_const()) };
                        inter_certs.push(cert);
                    }
                }
            }
            sk
        };

        // SAFETY: Mengalokasikan `X509_STORE_CTX` baru.
        let ctx = unsafe { (api.ctx_new)() };
        let verified = if ctx.is_null() {
            false
        } else {
            // SAFETY: `ctx`, `store`, `leaf_cert`, dan `untrusted_stack` (atau null) valid selama verifikasi.
            let init_ok = unsafe { (api.ctx_init)(ctx, store, leaf_cert, untrusted_stack) };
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
        // SAFETY: Lepas stack untrusted, setiap `X509*` intermediate, `store`, dan `leaf_cert` tepat sekali.
        unsafe {
            if !untrusted_stack.is_null() {
                (api.sk_free)(untrusted_stack);
            }
            for cert in inter_certs {
                (api.x509_free)(cert);
            }
            (api.store_free)(store);
            (api.x509_free)(leaf_cert);
        }
        verified
    }
}

type EvpMdFn = unsafe extern "C" fn() -> *const c_void;
type EvpMdCtxNewFn = unsafe extern "C" fn() -> *mut c_void;
type EvpMdCtxFreeFn = unsafe extern "C" fn(*mut c_void);
type EvpDigestInitExFn =
    unsafe extern "C" fn(*mut c_void, *const c_void, *mut c_void) -> c_int;
type EvpDigestUpdateFn = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> c_int;
type EvpDigestFinalExFn = unsafe extern "C" fn(*mut c_void, *mut u8, *mut u32) -> c_int;
type HmacFn = unsafe extern "C" fn(
    *const c_void,
    *const c_void,
    c_int,
    *const u8,
    usize,
    *mut u8,
    *mut u32,
) -> *mut u8;
type EvpCipherFn = unsafe extern "C" fn() -> *const c_void;
type EvpCipherCtxNewFn = unsafe extern "C" fn() -> *mut c_void;
type EvpCipherCtxFreeFn = unsafe extern "C" fn(*mut c_void);
type EvpEncryptInitExFn = unsafe extern "C" fn(
    *mut c_void,
    *const c_void,
    *mut c_void,
    *const u8,
    *const u8,
) -> c_int;
type EvpCipherCtxSetPaddingFn = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
type EvpCipherCtxCtrlFn = unsafe extern "C" fn(*mut c_void, c_int, c_int, *mut c_void) -> c_int;
type EvpEncryptUpdateFn =
    unsafe extern "C" fn(*mut c_void, *mut u8, *mut c_int, *const u8, c_int) -> c_int;
type EvpEncryptFinalExFn = unsafe extern "C" fn(*mut c_void, *mut u8, *mut c_int) -> c_int;

const EVP_CTRL_GCM_SET_IVLEN: c_int = 0x9;
const EVP_CTRL_GCM_GET_TAG: c_int = 0x10;

struct OpenSslEvpApi {
    _lib: &'static DynamicLibrary,
    sha256: EvpMdFn,
    sha384: EvpMdFn,
    sha512: EvpMdFn,
    sha1: EvpMdFn,
    md5: EvpMdFn,
    md_ctx_new: EvpMdCtxNewFn,
    md_ctx_free: EvpMdCtxFreeFn,
    digest_init_ex: EvpDigestInitExFn,
    digest_update: EvpDigestUpdateFn,
    digest_final_ex: EvpDigestFinalExFn,
    hmac: HmacFn,
    aes_128_cbc: EvpCipherFn,
    aes_192_cbc: EvpCipherFn,
    aes_256_cbc: EvpCipherFn,
    aes_128_gcm: EvpCipherFn,
    aes_192_gcm: EvpCipherFn,
    aes_256_gcm: EvpCipherFn,
    cipher_ctx_new: EvpCipherCtxNewFn,
    cipher_ctx_free: EvpCipherCtxFreeFn,
    encrypt_init_ex: EvpEncryptInitExFn,
    cipher_ctx_set_padding: EvpCipherCtxSetPaddingFn,
    cipher_ctx_ctrl: EvpCipherCtxCtrlFn,
    encrypt_update: EvpEncryptUpdateFn,
    encrypt_final_ex: EvpEncryptFinalExFn,
}

// SAFETY: Seluruh pointer fungsi berasal dari `libcrypto.so` residen seumur hidup proses.
unsafe impl Send for OpenSslEvpApi {}
// SAFETY: Tiap pemanggilan memakai `EVP_MD_CTX`/`EVP_CIPHER_CTX` lokal tersendiri.
unsafe impl Sync for OpenSslEvpApi {}

static OPENSSL_EVP: OnceLock<Result<OpenSslEvpApi, String>> = OnceLock::new();

fn load_evp_api() -> Result<&'static OpenSslEvpApi, CryptoProviderError> {
    let res = OPENSSL_EVP.get_or_init(|| {
        let lib = DynamicLibrary::open("libcrypto.so.3")
            .or_else(|_| DynamicLibrary::open("libcrypto.so.4"))
            .or_else(|_| DynamicLibrary::open("libcrypto.so"))?;
        let leaked: &'static DynamicLibrary = Box::leak(Box::new(lib));
        let sha256_p = leaked.symbol("EVP_sha256")?;
        let sha384_p = leaked.symbol("EVP_sha384")?;
        let sha512_p = leaked.symbol("EVP_sha512")?;
        let sha1_p = leaked.symbol("EVP_sha1")?;
        let md5_p = leaked.symbol("EVP_md5")?;
        let md_new_p = leaked.symbol("EVP_MD_CTX_new")?;
        let md_free_p = leaked.symbol("EVP_MD_CTX_free")?;
        let dig_init_p = leaked.symbol("EVP_DigestInit_ex")?;
        let dig_upd_p = leaked.symbol("EVP_DigestUpdate")?;
        let dig_fin_p = leaked.symbol("EVP_DigestFinal_ex")?;
        let hmac_p = leaked.symbol("HMAC")?;
        let a128c_p = leaked.symbol("EVP_aes_128_cbc")?;
        let a192c_p = leaked.symbol("EVP_aes_192_cbc")?;
        let a256c_p = leaked.symbol("EVP_aes_256_cbc")?;
        let a128g_p = leaked.symbol("EVP_aes_128_gcm")?;
        let a192g_p = leaked.symbol("EVP_aes_192_gcm")?;
        let a256g_p = leaked.symbol("EVP_aes_256_gcm")?;
        let cctx_new_p = leaked.symbol("EVP_CIPHER_CTX_new")?;
        let cctx_free_p = leaked.symbol("EVP_CIPHER_CTX_free")?;
        let enc_init_p = leaked.symbol("EVP_EncryptInit_ex")?;
        let set_pad_p = leaked.symbol("EVP_CIPHER_CTX_set_padding")?;
        let ctrl_p = leaked.symbol("EVP_CIPHER_CTX_ctrl")?;
        let enc_upd_p = leaked.symbol("EVP_EncryptUpdate")?;
        let enc_fin_p = leaked.symbol("EVP_EncryptFinal_ex")?;
        // SAFETY: Seluruh simbol cocok dengan ABI C OpenSSL 3/4 EVP API.
        unsafe {
            Ok(OpenSslEvpApi {
                _lib: leaked,
                sha256: core::mem::transmute::<*mut c_void, EvpMdFn>(sha256_p.as_ptr()),
                sha384: core::mem::transmute::<*mut c_void, EvpMdFn>(sha384_p.as_ptr()),
                sha512: core::mem::transmute::<*mut c_void, EvpMdFn>(sha512_p.as_ptr()),
                sha1: core::mem::transmute::<*mut c_void, EvpMdFn>(sha1_p.as_ptr()),
                md5: core::mem::transmute::<*mut c_void, EvpMdFn>(md5_p.as_ptr()),
                md_ctx_new: core::mem::transmute::<*mut c_void, EvpMdCtxNewFn>(md_new_p.as_ptr()),
                md_ctx_free: core::mem::transmute::<*mut c_void, EvpMdCtxFreeFn>(md_free_p.as_ptr()),
                digest_init_ex: core::mem::transmute::<*mut c_void, EvpDigestInitExFn>(dig_init_p.as_ptr()),
                digest_update: core::mem::transmute::<*mut c_void, EvpDigestUpdateFn>(dig_upd_p.as_ptr()),
                digest_final_ex: core::mem::transmute::<*mut c_void, EvpDigestFinalExFn>(dig_fin_p.as_ptr()),
                hmac: core::mem::transmute::<*mut c_void, HmacFn>(hmac_p.as_ptr()),
                aes_128_cbc: core::mem::transmute::<*mut c_void, EvpCipherFn>(a128c_p.as_ptr()),
                aes_192_cbc: core::mem::transmute::<*mut c_void, EvpCipherFn>(a192c_p.as_ptr()),
                aes_256_cbc: core::mem::transmute::<*mut c_void, EvpCipherFn>(a256c_p.as_ptr()),
                aes_128_gcm: core::mem::transmute::<*mut c_void, EvpCipherFn>(a128g_p.as_ptr()),
                aes_192_gcm: core::mem::transmute::<*mut c_void, EvpCipherFn>(a192g_p.as_ptr()),
                aes_256_gcm: core::mem::transmute::<*mut c_void, EvpCipherFn>(a256g_p.as_ptr()),
                cipher_ctx_new: core::mem::transmute::<*mut c_void, EvpCipherCtxNewFn>(cctx_new_p.as_ptr()),
                cipher_ctx_free: core::mem::transmute::<*mut c_void, EvpCipherCtxFreeFn>(cctx_free_p.as_ptr()),
                encrypt_init_ex: core::mem::transmute::<*mut c_void, EvpEncryptInitExFn>(enc_init_p.as_ptr()),
                cipher_ctx_set_padding: core::mem::transmute::<*mut c_void, EvpCipherCtxSetPaddingFn>(set_pad_p.as_ptr()),
                cipher_ctx_ctrl: core::mem::transmute::<*mut c_void, EvpCipherCtxCtrlFn>(ctrl_p.as_ptr()),
                encrypt_update: core::mem::transmute::<*mut c_void, EvpEncryptUpdateFn>(enc_upd_p.as_ptr()),
                encrypt_final_ex: core::mem::transmute::<*mut c_void, EvpEncryptFinalExFn>(enc_fin_p.as_ptr()),
            })
        }
    });
    match res {
        Ok(api) => Ok(api),
        Err(_) => Err(CryptoProviderError::Unavailable),
    }
}

fn evp_md_for(api: &OpenSslEvpApi, alg: CryptoAlgorithm) -> Option<*const c_void> {
    // SAFETY: Fungsi `EVP_*` mengembalikan pointer statis `EVP_MD` konstan milik OpenSSL.
    unsafe {
        match alg {
            CryptoAlgorithm::Sha256 => Some((api.sha256)()),
            CryptoAlgorithm::Sha384 => Some((api.sha384)()),
            CryptoAlgorithm::Sha512 => Some((api.sha512)()),
            CryptoAlgorithm::Sha1 => Some((api.sha1)()),
            CryptoAlgorithm::Md5 => Some((api.md5)()),
            CryptoAlgorithm::Aes => None,
        }
    }
}

fn evp_cipher_for(
    api: &OpenSslEvpApi,
    mode: CipherChainingMode,
    key_len: usize,
) -> Option<*const c_void> {
    // SAFETY: Fungsi `EVP_aes_*` mengembalikan pointer statis `EVP_CIPHER` konstan.
    unsafe {
        match (mode, key_len) {
            (CipherChainingMode::Cbc, 16) => Some((api.aes_128_cbc)()),
            (CipherChainingMode::Cbc, 24) => Some((api.aes_192_cbc)()),
            (CipherChainingMode::Cbc, 32) => Some((api.aes_256_cbc)()),
            (CipherChainingMode::Gcm, 16) => Some((api.aes_128_gcm)()),
            (CipherChainingMode::Gcm, 24) => Some((api.aes_192_gcm)()),
            (CipherChainingMode::Gcm, 32) => Some((api.aes_256_gcm)()),
            _ => None,
        }
    }
}

/// OpenSslCryptoProvider - Implementasi `CryptoProvider` berbasis OpenSSL (`libcrypto.so.3`/`.4`).
pub struct OpenSslCryptoProvider;

/// Instance statis `OpenSslCryptoProvider`.
pub static OPENSSL_CRYPTO_PROVIDER: OpenSslCryptoProvider = OpenSslCryptoProvider;

impl CryptoProvider for OpenSslCryptoProvider {
    fn hash_oneshot(
        &self,
        alg: CryptoAlgorithm,
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoProviderError> {
        let Some(expected_u32) = alg.digest_len() else {
            return Err(CryptoProviderError::UnsupportedAlgorithm);
        };
        let expected = usize::try_from(expected_u32).map_err(|_| CryptoProviderError::BackendFailure)?;
        if out.len() < expected {
            return Err(CryptoProviderError::BufferTooSmall);
        }
        let api = load_evp_api()?;
        let md = evp_md_for(api, alg).ok_or(CryptoProviderError::UnsupportedAlgorithm)?;
        // SAFETY: Mengalokasikan dan melepas `EVP_MD_CTX` lokal dalam fungsi ini.
        unsafe {
            let ctx = (api.md_ctx_new)();
            if ctx.is_null() {
                return Err(CryptoProviderError::BackendFailure);
            }
            let mut out_len = 0u32;
            let ok = (api.digest_init_ex)(ctx, md, core::ptr::null_mut()) == 1
                && (data.is_empty()
                    || (api.digest_update)(ctx, data.as_ptr().cast::<c_void>(), data.len()) == 1)
                && (api.digest_final_ex)(ctx, out.as_mut_ptr(), &mut out_len) == 1;
            (api.md_ctx_free)(ctx);
            if ok {
                usize::try_from(out_len).map_err(|_| CryptoProviderError::BackendFailure)
            } else {
                Err(CryptoProviderError::BackendFailure)
            }
        }
    }

    fn hmac_oneshot(
        &self,
        alg: CryptoAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoProviderError> {
        let Some(expected_u32) = alg.digest_len() else {
            return Err(CryptoProviderError::UnsupportedAlgorithm);
        };
        let expected = usize::try_from(expected_u32).map_err(|_| CryptoProviderError::BackendFailure)?;
        if out.len() < expected {
            return Err(CryptoProviderError::BufferTooSmall);
        }
        let key_len_i32 = c_int::try_from(key.len()).map_err(|_| CryptoProviderError::InvalidParameter)?;
        let api = load_evp_api()?;
        let md = evp_md_for(api, alg).ok_or(CryptoProviderError::UnsupportedAlgorithm)?;
        let mut out_len = 0u32;
        // SAFETY: Buffer `key`, `data`, dan `out` valid selama panggilan `HMAC`.
        let ptr = unsafe {
            (api.hmac)(
                md,
                key.as_ptr().cast::<c_void>(),
                key_len_i32,
                data.as_ptr(),
                data.len(),
                out.as_mut_ptr(),
                &mut out_len,
            )
        };
        if ptr.is_null() {
            return Err(CryptoProviderError::BackendFailure);
        }
        usize::try_from(out_len).map_err(|_| CryptoProviderError::BackendFailure)
    }

    fn aes_encrypt(
        &self,
        mode: CipherChainingMode,
        key: &[u8],
        iv_or_nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pkcs7_pad: bool,
        out: &mut [u8],
        tag_out: Option<&mut [u8]>,
    ) -> Result<usize, CryptoProviderError> {
        let api = load_evp_api()?;
        let cipher = evp_cipher_for(api, mode, key.len())
            .ok_or(CryptoProviderError::InvalidParameter)?;
        if mode == CipherChainingMode::Cbc && !pkcs7_pad && !plaintext.len().is_multiple_of(16) {
            return Err(CryptoProviderError::InvalidBufferSize);
        }
        let required = match mode {
            CipherChainingMode::Cbc if pkcs7_pad => plaintext.len() + (16 - (plaintext.len() % 16)),
            _ => plaintext.len(),
        };
        if out.len() < required {
            return Err(CryptoProviderError::BufferTooSmall);
        }
        let mut iv_buf = [0u8; 16];
        let iv_ptr = match mode {
            CipherChainingMode::Cbc => {
                let copy_n = iv_or_nonce.len().min(16);
                iv_buf[..copy_n].copy_from_slice(&iv_or_nonce[..copy_n]);
                iv_buf.as_ptr()
            }
            CipherChainingMode::Gcm => iv_or_nonce.as_ptr(),
        };
        // Validasi seluruh panjang sebelum mengalokasikan `EVP_CIPHER_CTX` agar nol leak.
        let nonce_len_i32 = if mode == CipherChainingMode::Gcm {
            if iv_or_nonce.is_empty() {
                return Err(CryptoProviderError::InvalidParameter);
            }
            c_int::try_from(iv_or_nonce.len()).map_err(|_| CryptoProviderError::InvalidParameter)?
        } else {
            0
        };
        let aad_len_i32 = if mode == CipherChainingMode::Gcm && !aad.is_empty() {
            c_int::try_from(aad.len()).map_err(|_| CryptoProviderError::InvalidParameter)?
        } else {
            0
        };
        let pt_len_i32 =
            c_int::try_from(plaintext.len()).map_err(|_| CryptoProviderError::InvalidParameter)?;
        let tag_len_i32 = match (mode, tag_out.as_ref()) {
            (CipherChainingMode::Gcm, Some(t)) => {
                c_int::try_from(t.len()).map_err(|_| CryptoProviderError::InvalidParameter)?
            }
            _ => 0,
        };

        struct CipherCtxGuard {
            api: &'static OpenSslEvpApi,
            ctx: *mut c_void,
        }
        impl Drop for CipherCtxGuard {
            fn drop(&mut self) {
                if !self.ctx.is_null() {
                    // SAFETY: `ctx` berasal dari `EVP_CIPHER_CTX_new` dan dilepas tepat sekali.
                    unsafe { (self.api.cipher_ctx_free)(self.ctx) };
                }
            }
        }

        // SAFETY: `ctx` dimiliki oleh `CipherCtxGuard`, seluruh buffer valid selama pemanggilan.
        unsafe {
            let ctx = (api.cipher_ctx_new)();
            if ctx.is_null() {
                return Err(CryptoProviderError::BackendFailure);
            }
            let _guard = CipherCtxGuard { api, ctx };
            let init_ok = if mode == CipherChainingMode::Gcm {
                (api.encrypt_init_ex)(ctx, cipher, core::ptr::null_mut(), core::ptr::null(), core::ptr::null()) == 1
                    && (api.cipher_ctx_ctrl)(ctx, EVP_CTRL_GCM_SET_IVLEN, nonce_len_i32, core::ptr::null_mut()) == 1
                    && (api.encrypt_init_ex)(ctx, core::ptr::null(), core::ptr::null_mut(), key.as_ptr(), iv_ptr) == 1
            } else {
                (api.encrypt_init_ex)(ctx, cipher, core::ptr::null_mut(), key.as_ptr(), iv_ptr) == 1
                    && (api.cipher_ctx_set_padding)(ctx, i32::from(pkcs7_pad)) == 1
            };
            if !init_ok {
                return Err(CryptoProviderError::BackendFailure);
            }
            let mut tmp_len: c_int = 0;
            if mode == CipherChainingMode::Gcm
                && !aad.is_empty()
                && (api.encrypt_update)(ctx, core::ptr::null_mut(), &mut tmp_len, aad.as_ptr(), aad_len_i32) != 1
            {
                return Err(CryptoProviderError::BackendFailure);
            }
            let mut out_len1: c_int = 0;
            let upd_ok = if plaintext.is_empty() {
                true
            } else {
                (api.encrypt_update)(ctx, out.as_mut_ptr(), &mut out_len1, plaintext.as_ptr(), pt_len_i32) == 1
            };
            let mut out_len2: c_int = 0;
            let written1 = usize::try_from(out_len1.max(0)).unwrap_or(0);
            let fin_ok = upd_ok
                && (api.encrypt_final_ex)(ctx, out.as_mut_ptr().add(written1), &mut out_len2) == 1;
            let mut tag_ok = fin_ok;
            if tag_ok
                && mode == CipherChainingMode::Gcm
                && let Some(tag_slice) = tag_out
            {
                tag_ok = (api.cipher_ctx_ctrl)(
                    ctx,
                    EVP_CTRL_GCM_GET_TAG,
                    tag_len_i32,
                    tag_slice.as_mut_ptr().cast::<c_void>(),
                ) == 1;
            }
            if tag_ok {
                let written2 = usize::try_from(out_len2.max(0)).unwrap_or(0);
                Ok(written1.saturating_add(written2))
            } else {
                Err(CryptoProviderError::BackendFailure)
            }
        }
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
        assert!(
            !OPENSSL_CRYPTO_VERIFIER.verify_der_chain_with_intermediates(
                b"not-a-valid-der-cert",
                &[b"not-a-valid-intermediate".to_vec()],
                &[],
            ),
            "corrupted DER with intermediate stack must be rejected cleanly"
        );
    }

    #[test]
    fn openssl_crypto_provider_matches_nist_sha256_rfc4231_hmac_and_aes_cbc_gcm() {
        let mut digest = [0u8; 32];
        let n = OPENSSL_CRYPTO_PROVIDER.hash_oneshot(CryptoAlgorithm::Sha256, b"abc", &mut digest);
        assert_eq!(n, Ok(32));
        let expected_sha256: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        assert_eq!(digest, expected_sha256);

        let key_hmac = [0x0bu8; 20];
        let mut mac = [0u8; 32];
        let m = OPENSSL_CRYPTO_PROVIDER.hmac_oneshot(
            CryptoAlgorithm::Sha256,
            &key_hmac,
            b"Hi There",
            &mut mac,
        );
        assert_eq!(m, Ok(32));
        let expected_hmac: [u8; 32] = [
            0xb0, 0x34, 0x4c, 0x61, 0xd8, 0xdb, 0x38, 0x53, 0x5c, 0xa8, 0xaf, 0xce, 0xaf, 0x0b,
            0xf1, 0x2b, 0x88, 0x1d, 0xc2, 0x00, 0xc9, 0x83, 0x3d, 0xa7, 0x26, 0xe9, 0x37, 0x6c,
            0x2e, 0x32, 0xcf, 0xf7,
        ];
        assert_eq!(mac, expected_hmac);

        // AES-128-CBC dengan PKCS7 padding & tanpa padding
        let aes128_key = [0x2bu8; 16];
        let iv = [0x01u8; 16];
        let mut ct_pad = [0u8; 32];
        let c1 = OPENSSL_CRYPTO_PROVIDER.aes_encrypt(
            CipherChainingMode::Cbc,
            &aes128_key,
            &iv,
            &[],
            b"hello world",
            true,
            &mut ct_pad,
            None,
        );
        assert_eq!(c1, Ok(16));
        assert_ne!(&ct_pad[..16], &[0u8; 16]);

        let mut ct_nopad = [0u8; 16];
        let c2 = OPENSSL_CRYPTO_PROVIDER.aes_encrypt(
            CipherChainingMode::Cbc,
            &aes128_key,
            &iv,
            &[],
            b"0123456789abcdef",
            false,
            &mut ct_nopad,
            None,
        );
        assert_eq!(c2, Ok(16));
        assert_ne!(ct_nopad, [0u8; 16]);

        let err_short = OPENSSL_CRYPTO_PROVIDER.aes_encrypt(
            CipherChainingMode::Cbc,
            &aes128_key,
            &iv,
            &[],
            b"short",
            false,
            &mut ct_nopad,
            None,
        );
        assert_eq!(err_short, Err(CryptoProviderError::InvalidBufferSize));

        // AES-256-GCM dengan auth tag 16 byte non-nol
        let aes256_key = [0x42u8; 32];
        let nonce = [0x09u8; 12];
        let mut gcm_ct = [0u8; 11];
        let mut tag = [0u8; 16];
        let c3 = OPENSSL_CRYPTO_PROVIDER.aes_encrypt(
            CipherChainingMode::Gcm,
            &aes256_key,
            &nonce,
            b"aad",
            b"secret data",
            false,
            &mut gcm_ct,
            Some(&mut tag),
        );
        assert_eq!(c3, Ok(11));
        assert_ne!(tag, [0u8; 16]);
        assert_ne!(gcm_ct, *b"secret data");

        let empty_nonce_err = OPENSSL_CRYPTO_PROVIDER.aes_encrypt(
            CipherChainingMode::Gcm,
            &aes256_key,
            &[],
            b"aad",
            b"secret data",
            false,
            &mut gcm_ct,
            Some(&mut tag),
        );
        assert_eq!(empty_nonce_err, Err(CryptoProviderError::InvalidParameter));
    }
}
