// Copyright (c) budicuy by dolphin developer 2026
//! Verifikasi rantai sertifikat Authenticode permisif berbasis `libcrypto.so` (kebijakan 1A).

use core::ffi::{c_int, c_void};
use std::sync::OnceLock;

use crate::backend::process::ffi::DynamicLibrary;

type D2iX509Fn = unsafe extern "C" fn(*mut *mut c_void, *mut *const u8, isize) -> *mut c_void;
type X509FreeFn = unsafe extern "C" fn(*mut c_void);
type X509GetNameFn = unsafe extern "C" fn(*const c_void) -> *const c_void;
type X509NameCmpFn = unsafe extern "C" fn(*const c_void, *const c_void) -> c_int;
type X509Get0PubkeyFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
type X509VerifyFn = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;

struct AuthCryptoApi {
    _lib: &'static DynamicLibrary,
    d2i_x509: D2iX509Fn,
    x509_free: X509FreeFn,
    get_subject_name: X509GetNameFn,
    get_issuer_name: X509GetNameFn,
    name_cmp: X509NameCmpFn,
    get0_pubkey: X509Get0PubkeyFn,
    verify: X509VerifyFn,
}

// SAFETY: Function pointer berasal dari `libcrypto.so` residen seumur proses.
unsafe impl Send for AuthCryptoApi {}
// SAFETY: Fungsi X.509 OpenSSL thread-safe untuk objek `X509` lokal per pemanggilan.
unsafe impl Sync for AuthCryptoApi {}

static AUTH_API: OnceLock<Result<AuthCryptoApi, String>> = OnceLock::new();

fn load_auth_api() -> Result<&'static AuthCryptoApi, u32> {
    let res = AUTH_API.get_or_init(|| {
        let lib = DynamicLibrary::open("libcrypto.so.3")
            .or_else(|_| DynamicLibrary::open("libcrypto.so.4"))
            .or_else(|_| DynamicLibrary::open("libcrypto.so"))?;
        let leaked: &'static DynamicLibrary = Box::leak(Box::new(lib));
        let d2i_p = leaked.symbol("d2i_X509")?;
        let free_p = leaked.symbol("X509_free")?;
        let subj_p = leaked.symbol("X509_get_subject_name")?;
        let iss_p = leaked.symbol("X509_get_issuer_name")?;
        let cmp_p = leaked.symbol("X509_NAME_cmp")?;
        let pkey_p = leaked.symbol("X509_get0_pubkey")?;
        let ver_p = leaked.symbol("X509_verify")?;
        // SAFETY: Seluruh simbol diresolve dari `libcrypto.so` sesuai ABI C OpenSSL 3/4.
        unsafe {
            Ok(AuthCryptoApi {
                _lib: leaked,
                d2i_x509: core::mem::transmute::<*mut c_void, D2iX509Fn>(d2i_p.as_ptr()),
                x509_free: core::mem::transmute::<*mut c_void, X509FreeFn>(free_p.as_ptr()),
                get_subject_name: core::mem::transmute::<*mut c_void, X509GetNameFn>(subj_p.as_ptr()),
                get_issuer_name: core::mem::transmute::<*mut c_void, X509GetNameFn>(iss_p.as_ptr()),
                name_cmp: core::mem::transmute::<*mut c_void, X509NameCmpFn>(cmp_p.as_ptr()),
                get0_pubkey: core::mem::transmute::<*mut c_void, X509Get0PubkeyFn>(pkey_p.as_ptr()),
                verify: core::mem::transmute::<*mut c_void, X509VerifyFn>(ver_p.as_ptr()),
            })
        }
    });
    res.as_ref().map_err(|_| 0x800B_0109)
}

/// verify_authenticode_cert_chain - Memvalidasi tanda tangan rantai X.509 Authenticode secara permisif.
///
/// Melewati pemeriksaan kadaluwarsa (`X509_V_FLAG_NO_CHECK_TIME`) dan mengizinkan root Windows non-TLS
/// selama seluruh tautan issuer-ke-subject yang hadir di `cert_ders` memiliki tanda tangan valid.
pub fn verify_authenticode_cert_chain(cert_ders: &[&[u8]]) -> Result<bool, u32> {
    if cert_ders.is_empty() {
        return Ok(false);
    }
    let api = load_auth_api()?;
    let mut certs: Vec<*mut c_void> = Vec::with_capacity(cert_ders.len());
    for der in cert_ders {
        let Ok(len) = isize::try_from(der.len()) else {
            continue;
        };
        let mut cursor = der.as_ptr();
        // SAFETY: `cursor` menunjuk buffer DER valid sepanjang `len` byte.
        let x = unsafe { (api.d2i_x509)(core::ptr::null_mut(), &mut cursor, len) };
        if !x.is_null() {
            certs.push(x);
        }
    }
    if certs.is_empty() {
        return Ok(false);
    }
    let mut all_ok = true;
    for &cert in &certs {
        // SAFETY: `cert` berasal dari `d2i_X509` yang valid.
        let issuer_name = unsafe { (api.get_issuer_name)(cert) };
        if issuer_name.is_null() {
            all_ok = false;
            break;
        }
        // Cari issuer di dalam bundel PKCS#7 yang sama; jika tidak ada, anggap akar eksternal permisif.
        let mut found_issuer = false;
        let mut verified_by_issuer = false;
        for &candidate in &certs {
            // SAFETY: `candidate` valid non-null.
            let subj_name = unsafe { (api.get_subject_name)(candidate) };
            // SAFETY: Membandingkan dua `X509_NAME` valid.
            if !subj_name.is_null() && unsafe { (api.name_cmp)(issuer_name, subj_name) } == 0 {
                found_issuer = true;
                // SAFETY: `candidate` valid non-null.
                let pubkey = unsafe { (api.get0_pubkey)(candidate) };
                // SAFETY: `cert` dan `pubkey` valid bila non-null.
                if !pubkey.is_null() && unsafe { (api.verify)(cert, pubkey) } == 1 {
                    verified_by_issuer = true;
                    break;
                }
            }
        }
        if found_issuer && !verified_by_issuer {
            all_ok = false;
            break;
        }
    }
    for cert in certs {
        // SAFETY: Setiap `X509*` dilepas tepat sekali.
        unsafe { (api.x509_free)(cert) };
    }
    Ok(all_ok)
}
