// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `crypt32.dll` (24 simbol + CA bundle Linux + `CryptoVerifier`) & `wintrust.dll` (`STUB_WINTRUST=1`).


extern crate alloc;
pub(super) use alloc::sync::Arc;
pub(super) use alloc::vec::Vec;
pub(super) use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
pub(super) use portable_executable::{SymbolLookup, VirtualAddress};
pub(super) use windows_runtime::net_crypto::cert_pem::parse_pem_certificates;
pub(super) use windows_runtime::core::unicode::utf8_to_utf16le;

pub(super) use crate::runtime::sync_primitives::FutexLock;
pub(super) use crate::platform::syscall::{FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_fstat_size, sys_openat, sys_read};
pub(super) use crate::debug::stub_log::StubReturnKind;

/// Handle sintetis modul builtin `crypt32.dll`.
pub use crate::win32::handles::BUILTIN_CRYPT32_HANDLE;
/// Handle sintetis modul builtin `wintrust.dll`.
pub use crate::win32::handles::BUILTIN_WINTRUST_HANDLE;

/// CryptoVerifier - Hook verifikasi rantai X.509 opsional (diinjeksi `wayland-runner` via `libcrypto`).
pub trait CryptoVerifier: Send + Sync {
    /// verify_der_chain - Memvalidasi sertifikat leaf DER terhadap root CA DER sistem.
    fn verify_der_chain(&self, leaf_der: &[u8], roots_der: &[Vec<u8>]) -> bool;

    /// verify_der_chain_with_intermediates - Memvalidasi leaf DER dengan rantai intermediate + root CA sistem.
    fn verify_der_chain_with_intermediates(
        &self,
        leaf_der: &[u8],
        intermediates_der: &[Vec<u8>],
        roots_der: &[Vec<u8>],
    ) -> bool {
        let _ = intermediates_der;
        self.verify_der_chain(leaf_der, roots_der)
    }

    /// verify_authenticode_chain - Memvalidasi rantai sertifikat Authenticode secara permisif
    /// (kebijakan 1A: mengizinkan root Windows non-TLS dan mengabaikan masa berlaku bila diminta).
    fn verify_authenticode_chain(&self, cert_ders: &[&[u8]]) -> Result<bool, u32> {
        Ok(!cert_ders.is_empty())
    }
}

/// CatalogInfoLayout - Struct ABI `CATALOG_INFO` Win64 (524 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CatalogInfoLayout {
    /// Ukuran struct (`524`).
    pub cb_struct: u32,
    /// Path file katalog UTF-16LE (`MAX_PATH = 260`).
    pub wsz_catalog_file: [u16; 260],
}

impl Default for CatalogInfoLayout {
    fn default() -> Self {
        Self {
            cb_struct: 524,
            wsz_catalog_file: [0u16; 260],
        }
    }
}

const _: () = assert!(core::mem::size_of::<CatalogInfoLayout>() == 524);

pub(super) static STUB_WINTRUST_ENABLED: AtomicBool = AtomicBool::new(false);
pub(super) static CRYPTO_VERIFIER: FutexLock<Option<&'static dyn CryptoVerifier>> = FutexLock::new(None);
pub(super) static CACHED_CA_CERTS: FutexLock<Option<Vec<Arc<[u8]>>>> = FutexLock::new(None);
pub(super) static NEXT_STORE_HANDLE: AtomicU64 = AtomicU64::new(0xA000_0001);
pub(super) static NEXT_MSG_HANDLE: AtomicU64 = AtomicU64::new(0xA100_0001);

pub(super) struct CryptMsgState {
    pub(super) handle: u64,
    pub(super) certs: Vec<Arc<[u8]>>,
    pub(super) signer_issuer: Vec<u8>,
    pub(super) signer_serial: Vec<u8>,
}

pub(super) static CRYPT_MSGS: FutexLock<Vec<CryptMsgState>> = FutexLock::new(Vec::new());

/// der_read_tlv - Membaca satu elemen DER `(tag, value, rest)` dengan panjang bentuk pasti.
pub(super) fn der_read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = data.first()?;
    let &len_byte = data.get(1)?;
    let (content_start, len) = if (len_byte & 0x80) == 0 {
        (2usize, usize::from(len_byte))
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 {
            return None;
        }
        let len_slice = data.get(2..2 + count)?;
        let mut acc = 0usize;
        for &b in len_slice {
            acc = (acc << 8) | usize::from(b);
        }
        (2 + count, acc)
    };
    let end = content_start.checked_add(len)?;
    let value = data.get(content_start..end)?;
    let rest = data.get(end..)?;
    Some((tag, value, rest))
}

pub(super) struct DerTlv<'a> {
    tag: u8,
    raw: &'a [u8],
    rest: &'a [u8],
}

/// der_read_tlv_full - Membaca satu elemen DER lengkap beserta slice mentah TLV.
pub(super) fn der_read_tlv_full(data: &[u8]) -> Option<DerTlv<'_>> {
    let (tag, _value, rest) = der_read_tlv(data)?;
    let total = data.len().checked_sub(rest.len())?;
    let raw = data.get(..total)?;
    Some(DerTlv { tag, raw, rest })
}

pub(super) fn extract_pkcs7_certificates(pkcs7_der: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Some((0x30, ci_body, _)) = der_read_tlv(pkcs7_der) else {
        return out;
    };
    // ContentInfo: OID (0x06) + [0] EXPLICIT SignedData (0xA0).
    let Some((0x06, _oid, after_oid)) = der_read_tlv(ci_body) else {
        return out;
    };
    let Some((0xA0, explicit_sd, _)) = der_read_tlv(after_oid) else {
        return out;
    };
    let Some((0x30, mut sd_cursor, _)) = der_read_tlv(explicit_sd) else {
        return out;
    };
    // Lewati version, digestAlgorithms, encapContentInfo (3 elemen wajib), lalu cari tag `[0]` (0xA0).
    for _ in 0..3 {
        let Some((_, _, next)) = der_read_tlv(sd_cursor) else {
            return out;
        };
        sd_cursor = next;
    }
    while !sd_cursor.is_empty() {
        let Some((tag, val, next)) = der_read_tlv(sd_cursor) else {
            break;
        };
        if tag == 0xA0 {
            let mut cert_cur = val;
            while !cert_cur.is_empty() {
                let Some(tlv) = der_read_tlv_full(cert_cur) else {
                    break;
                };
                if tlv.tag == 0x30 {
                    out.push(tlv.raw.to_vec());
                }
                cert_cur = tlv.rest;
            }
            break;
        }
        sd_cursor = next;
    }
    out
}

pub(super) fn extract_pe_authenticode_pkcs7(pe_bytes: &[u8]) -> Option<Vec<u8>> {
    if pe_bytes.len() < 0x40 || pe_bytes.get(0..2) != Some(b"MZ") {
        return None;
    }
    let pe_off = usize::try_from(u32::from_le_bytes([
        pe_bytes[0x3C],
        pe_bytes[0x3D],
        pe_bytes[0x3E],
        pe_bytes[0x3F],
    ]))
    .ok()?;
    if pe_bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return None;
    }
    let opt_off = pe_off.checked_add(24)?;
    let magic = u16::from_le_bytes([*pe_bytes.get(opt_off)?, *pe_bytes.get(opt_off + 1)?]);
    // Security Directory berada pada DataDirectory[4]: offset 128 (PE32) atau 144 (PE32+) dari OptionalHeader.
    let sec_dir_rel = match magic {
        0x010B => 96 + 4 * 8,
        0x020B => 112 + 4 * 8,
        _ => return None,
    };
    let sec_off = opt_off.checked_add(sec_dir_rel)?;
    let cert_file_off = usize::try_from(u32::from_le_bytes([
        *pe_bytes.get(sec_off)?,
        *pe_bytes.get(sec_off + 1)?,
        *pe_bytes.get(sec_off + 2)?,
        *pe_bytes.get(sec_off + 3)?,
    ]))
    .ok()?;
    let cert_size = usize::try_from(u32::from_le_bytes([
        *pe_bytes.get(sec_off + 4)?,
        *pe_bytes.get(sec_off + 5)?,
        *pe_bytes.get(sec_off + 6)?,
        *pe_bytes.get(sec_off + 7)?,
    ]))
    .ok()?;
    if cert_file_off == 0 || cert_size <= 8 {
        return None;
    }
    let end = cert_file_off.checked_add(cert_size)?;
    let win_cert = pe_bytes.get(cert_file_off..end)?;
    let dw_len = usize::try_from(u32::from_le_bytes([
        win_cert[0],
        win_cert[1],
        win_cert[2],
        win_cert[3],
    ]))
    .ok()?;
    let cert_type = u16::from_le_bytes([win_cert[6], win_cert[7]]);
    // WIN_CERT_TYPE_PKCS_SIGNED_DATA == 2
    if cert_type != 2 || dw_len <= 8 || dw_len > win_cert.len() {
        return None;
    }
    Some(win_cert[8..dw_len].to_vec())
}

pub(super) fn decode_der_string_to_utf8(tag: u8, val: &[u8]) -> Option<Vec<u8>> {
    if tag == 0x1E {
        // BMPString: UTF-16BE
        if !val.len().is_multiple_of(2) {
            return None;
        }
        let mut units = Vec::with_capacity(val.len() / 2);
        for chunk in val.as_chunks::<2>().0 {
            units.push(u16::from_be_bytes(*chunk));
        }
        Some(windows_runtime::core::unicode::utf16le_to_utf8(&units).into_vec())
    } else {
        Some(val.to_vec())
    }
}

pub(super) fn parse_tbs_fields(cert_der: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (0x30, cert_body, _) = der_read_tlv(cert_der)? else {
        return None;
    };
    let (0x30, mut cur, _) = der_read_tlv(cert_body)? else {
        return None;
    };
    // Optional [0] EXPLICIT version
    if cur.first() == Some(&0xA0) {
        let (_, _, next) = der_read_tlv(cur)?;
        cur = next;
    }
    // serialNumber (INTEGER)
    let (0x02, serial_val, next) = der_read_tlv(cur)? else {
        return None;
    };
    // signature (AlgorithmIdentifier)
    let (_, _, next) = der_read_tlv(next)?;
    // issuer (Name SEQUENCE)
    let issuer_tlv = der_read_tlv_full(next)?;
    if issuer_tlv.tag != 0x30 {
        return None;
    }
    let issuer_raw = issuer_tlv.raw;
    let next = issuer_tlv.rest;
    // validity (Validity SEQUENCE)
    let (_, _, next) = der_read_tlv(next)?;
    // subject (Name SEQUENCE)
    let (0x30, subject_val, _) = der_read_tlv(next)? else {
        return None;
    };
    Some((issuer_raw, serial_val, subject_val))
}

pub(super) fn extract_x509_subject_cn_or_org(cert_der: &[u8]) -> Option<Vec<u8>> {
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    const OID_O: &[u8] = &[0x55, 0x04, 0x0A];
    const OID_OU: &[u8] = &[0x55, 0x04, 0x0B];
    let (_, _, mut subject_cur) = parse_tbs_fields(cert_der)?;
    let mut fallback_org: Option<Vec<u8>> = None;
    while !subject_cur.is_empty() {
        let (0x31, mut rdn_cur, next_rdn) = der_read_tlv(subject_cur)? else {
            break;
        };
        subject_cur = next_rdn;
        while !rdn_cur.is_empty() {
            let (0x30, atv_body, next_atv) = der_read_tlv(rdn_cur)? else {
                break;
            };
            rdn_cur = next_atv;
            let Some((0x06, oid, after_oid)) = der_read_tlv(atv_body) else {
                continue;
            };
            let Some((val_tag, val_bytes, _)) = der_read_tlv(after_oid) else {
                continue;
            };
            if oid == OID_CN {
                return decode_der_string_to_utf8(val_tag, val_bytes);
            }
            if (oid == OID_O || oid == OID_OU) && fallback_org.is_none() {
                fallback_org = decode_der_string_to_utf8(val_tag, val_bytes);
            }
        }
    }
    fallback_org
}

pub(super) fn extract_x509_issuer_and_serial(cert_der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let (issuer_raw, serial_val, _) = parse_tbs_fields(cert_der)?;
    // Windows CryptoAPI menyimpan SerialNumber dalam urutan byte terbalik (little-endian).
    let mut serial_le = serial_val.to_vec();
    serial_le.reverse();
    Some((issuer_raw.to_vec(), serial_le))
}

/// set_stub_wintrust_enabled - Mengaktifkan/menonaktifkan flag opt-in `STUB_WINTRUST=1`.
pub fn set_stub_wintrust_enabled(enabled: bool) {
    STUB_WINTRUST_ENABLED.store(enabled, Ordering::Release);
}

/// set_crypto_verifier - Memasang hook `CryptoVerifier` berbasis `libcrypto`.
pub fn set_crypto_verifier(verifier: Option<&'static dyn CryptoVerifier>) {
    *CRYPTO_VERIFIER.lock() = verifier;
}

pub(super) fn read_file_raw(path_nul: &[u8]) -> Option<Vec<u8>> {
    let fd = sys_openat(FileDescriptor::AT_FDCWD, path_nul, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let size = usize::try_from(sys_fstat_size(fd).ok()?).ok()?;
    let mut out = alloc::vec![0u8; size];
    let mut off = 0usize;
    while off < size {
        let Some(tail) = out.get_mut(off..) else {
            break;
        };
        match sys_read(fd, tail) {
            Ok(0) => {
                out.truncate(off);
                break;
            }
            Ok(n) => off = off.saturating_add(n),
            Err(crate::platform::syscall::Errno::EINTR) => continue,
            Err(_) => {
                let _ = sys_close(fd);
                return None;
            }
        }
    }
    let _ = sys_close(fd);
    Some(out)
}

/// load_system_ca_der_certs - Membaca & men-decode bundle CA sistem Linux menjadi daftar DER.
pub fn load_system_ca_der_certs() -> Vec<Vec<u8>> {
    let candidates: [&[u8]; 3] = [
        b"/etc/ssl/certs/ca-certificates.crt\0",
        b"/etc/pki/tls/certs/ca-bundle.crt\0",
        b"/etc/ssl/ca-bundle.pem\0",
    ];
    for path in candidates {
        if let Some(bytes) = read_file_raw(path)
            && let Ok(text) = core::str::from_utf8(&bytes)
            && let Ok(certs) = parse_pem_certificates(text)
            && !certs.is_empty()
        {
            return certs;
        }
    }
    Vec::new()
}

// --- `crypt32.dll` (24 simbol) ---

pub(super) fn cached_system_ca_arcs() -> Vec<Arc<[u8]>> {
    let mut cache = CACHED_CA_CERTS.lock();
    if let Some(existing) = cache.as_ref() {
        return existing.clone();
    }
    let loaded: Vec<Arc<[u8]>> = load_system_ca_der_certs()
        .into_iter()
        .map(Arc::<[u8]>::from)
        .collect();
    *cache = Some(loaded.clone());
    loaded
}

pub(super) static OID_SHA256_WITH_RSA: &[u8] = b"1.2.840.113549.1.1.11\0";
pub(super) static OID_RSA_PUBLIC_KEY: &[u8] = b"1.2.840.113549.1.1.1\0";

pub(super) struct CertStoreState {
    pub(super) handle: u64,
    pub(super) certs: Vec<Arc<[u8]>>,
    pub(super) closed: bool,
}

pub(super) static CERT_STORES: FutexLock<Vec<CertStoreState>> = FutexLock::new(Vec::new());

/// store_has_live_contexts - Memeriksa apakah masih ada `CERT_CONTEXT` hidup yang merujuk `store`.
///
/// # Parameters
/// - `ctxs`: Snapshot slice `CERT_CONTEXTS` di bawah lock `CERT_CONTEXTS`.
/// - `store`: Handle store yang diperiksa.
///
/// # Returns
/// `true` jika minimal satu konteks hidup memiliki `h_cert_store == store`.
///
/// # Context
/// Dipanggil hanya saat lock `CERT_CONTEXTS` sedang dipegang (urutan lock: `CERT_CONTEXTS` -> `CERT_STORES`).
pub(super) fn store_has_live_contexts(ctxs: &[CertContextPtr], store: u64) -> bool {
    if store == 0 {
        return false;
    }
    ctxs.iter().any(|slot| {
        // SAFETY: `slot.0` valid selama tersimpan di `CERT_CONTEXTS` di bawah lock.
        let entry = unsafe { slot.0.as_ref() };
        entry.ctx.h_cert_store == store
    })
}

/// release_cert_ctx_and_gc_store - Menurunkan refcount konteks pada `pos` dan membersihkan store tertunda bila tak lagi dirujuk.
///
/// # Parameters
/// - `ctxs`: Guard mutable vector `CERT_CONTEXTS`.
/// - `pos`: Indeks valid `< ctxs.len()` konteks yang dilepas.
///
/// # Context
/// Menjaga urutan lock tetap `CERT_CONTEXTS` -> `CERT_STORES` agar bebas deadlock dan race condition.
pub(super) fn release_cert_ctx_and_gc_store(ctxs: &mut Vec<CertContextPtr>, pos: usize) {
    // SAFETY: `pos < ctxs.len()` dan `ctxs[pos].0` valid di bawah lock `CERT_CONTEXTS`.
    // Hanya meminjam `&CertContextAlloc` + atomik `refs` agar tidak pernah membuat `&mut` saat guest membaca `ctx`.
    let prev = unsafe { ctxs[pos].0.as_ref().refs.fetch_sub(1, Ordering::AcqRel) };
    if prev <= 1 {
        let removed = ctxs.swap_remove(pos);
        core::sync::atomic::fence(Ordering::Acquire);
        // SAFETY: `removed.0` berasal dari `Box::into_raw` dan refcount mencapai 0.
        let owned = unsafe { alloc::boxed::Box::from_raw(removed.0.as_ptr()) };
        let store_h = owned.ctx.h_cert_store;
        drop(owned);
        if store_h != 0 && !store_has_live_contexts(ctxs, store_h) {
            CERT_STORES
                .lock()
                .retain(|s| !(s.handle == store_h && s.closed));
        }
    }
}

pub(super) extern "win64" fn crypt32_open_system_store_w(_prov: u64, _name: *const u16) -> u64 {
    let handle = NEXT_STORE_HANDLE.fetch_add(1, Ordering::Relaxed);
    let certs = cached_system_ca_arcs();
    CERT_STORES.lock().push(CertStoreState {
        handle,
        certs,
        closed: false,
    });
    handle
}

pub(super) extern "win64" fn crypt32_open_system_store_a(_prov: u64, _name: *const u8) -> u64 {
    crypt32_open_system_store_w(0, core::ptr::null())
}

pub(super) extern "win64" fn crypt32_open_store(
    provider: u64,
    _encoding: u32,
    _crypt_prov: u64,
    _flags: u32,
    _para: u64,
) -> u64 {
    let handle = NEXT_STORE_HANDLE.fetch_add(1, Ordering::Relaxed);
    // Provider sistem/registry Win32 (7, 9, 10, 12, 13, 14) otomatis memuat CA root Linux.
    let certs = match provider {
        7 | 9 | 10 | 12 | 13 | 14 => cached_system_ca_arcs(),
        _ => Vec::new(),
    };
    CERT_STORES.lock().push(CertStoreState {
        handle,
        certs,
        closed: false,
    });
    handle
}

/// crypt32_add_store_to_collection - Menyalin sertifikat dari `sibling_store` ke `collection_store`.
pub(crate) extern "win64" fn crypt32_add_store_to_collection(
    collection_store: u64,
    sibling_store: u64,
    _update_flags: u32,
    _priority: u32,
) -> i32 {
    if collection_store == 0 || sibling_store == 0 {
        return 0;
    }
    let mut stores = CERT_STORES.lock();
    let Some(sibling_certs) = stores
        .iter()
        .find(|s| s.handle == sibling_store)
        .map(|s| s.certs.clone())
    else {
        return 0;
    };
    let Some(coll) = stores.iter_mut().find(|s| s.handle == collection_store) else {
        return 0;
    };
    for cert in sibling_certs {
        if !coll.certs.iter().any(|existing| existing.as_ref() == cert.as_ref()) {
            coll.certs.push(cert);
        }
    }
    1
}

pub(super) extern "win64" fn crypt32_close_store(store: u64, _flags: u32) -> i32 {
    if store == 0 {
        return 1;
    }
    // Kontrak Win32 `CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG`: pertahankan store
    // selama masih ada `CERT_CONTEXT` hidup yang merujuknya agar `CertGetCertificateChain`
    // tetap dapat membaca rantai intermediate dari `ctx->hCertStore`.
    let ctxs = CERT_CONTEXTS.lock();
    let has_refs = store_has_live_contexts(&ctxs, store);
    let mut stores = CERT_STORES.lock();
    if has_refs {
        if let Some(st) = stores.iter_mut().find(|s| s.handle == store) {
            st.closed = true;
        }
    } else {
        stores.retain(|s| s.handle != store);
    }
    1
}

pub(super) fn alloc_cert_context_from_arc(store: u64, cert_arc: Arc<[u8]>, index: usize) -> *const CertContextLayout {
    let der_ptr = cert_arc.as_ptr();
    let der_len = u32::try_from(cert_arc.len()).unwrap_or(0);
    let cert_info_raw = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(CertInfoLayout {
        dw_version: 2, // CERT_V3
        padding0: 0,
        serial_number: [0u8; 16],
        signature_algo_oid: OID_SHA256_WITH_RSA.as_ptr(),
        signature_algo_params: [0u8; 16],
        issuer_validity_subject: [0u8; 48],
        subject_public_key_algo_oid: OID_RSA_PUBLIC_KEY.as_ptr(),
        subject_public_key_rest: [0u8; 40],
        unique_ids: [0u8; 48],
        c_extension: 0,
        padding1: 0,
        rg_extension: core::ptr::null(),
    }));
    let Some(cert_info_nn) = core::ptr::NonNull::new(cert_info_raw) else {
        return core::ptr::null();
    };
    let cert_info_ptr: *mut u8 = cert_info_nn.as_ptr().cast::<u8>();
    let raw = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(CertContextAlloc {
        ctx: CertContextLayout {
            dw_cert_encoding_type: 1, // X509_ASN_ENCODING
            padding0: 0,
            pb_cert_encoded: der_ptr,
            cb_cert_encoded: der_len,
            padding1: 0,
            p_cert_info: cert_info_ptr,
            h_cert_store: store,
        },
        cert_info: cert_info_nn,
        _der_owner: cert_arc,
        index,
        refs: core::sync::atomic::AtomicU32::new(1),
    }));
    let Some(nn) = core::ptr::NonNull::new(raw) else {
        return core::ptr::null();
    };
    // SAFETY: `nn` baru dialokasikan dari `Box::into_raw` dan tetap stabil di heap.
    let out_ptr: *const CertContextLayout = unsafe { &raw const (*nn.as_ptr()).ctx };
    CERT_CONTEXTS.lock().push(CertContextPtr(nn));
    out_ptr
}

pub(super) extern "win64" fn crypt32_add_encoded_cert(
    store: u64,
    _encoding: u32,
    pb_encoded: *const u8,
    cb_encoded: u32,
    _disp: u32,
    ctx_out: *mut u64,
) -> i32 {
    if pb_encoded.is_null() || cb_encoded == 0 {
        return 0;
    }
    let len = usize::try_from(cb_encoded).unwrap_or(0);
    // SAFETY: `pb_encoded` readable sepanjang `len` byte.
    let slice = unsafe { core::slice::from_raw_parts(pb_encoded, len) };
    let arc = Arc::<[u8]>::from(slice);
    let inserted_idx = {
        let mut stores = CERT_STORES.lock();
        let Some(st) = stores.iter_mut().find(|s| s.handle == store) else {
            return 0;
        };
        let idx = st.certs.len();
        st.certs.push(Arc::clone(&arc));
        idx
    };
    if !ctx_out.is_null() {
        let ptr = alloc_cert_context_from_arc(store, arc, inserted_idx);
        // SAFETY: `ctx_out` diverifikasi non-null dan writable 8 byte.
        unsafe { ctx_out.write_unaligned(u64::try_from(ptr.addr()).unwrap_or(0)) };
    }
    1
}

/// CertContextLayout - Layout ABI `CERT_CONTEXT` Windows x64 (40 byte fixed-width).
#[repr(C)]
pub struct CertContextLayout {
    /// Tipe encoding sertifikat (`X509_ASN_ENCODING = 1`).
    pub dw_cert_encoding_type: u32,
    /// Padding penyelarasan 64-bit.
    pub padding0: u32,
    /// Pointer ke byte DER sertifikat.
    pub pb_cert_encoded: *const u8,
    /// Ukuran byte DER sertifikat.
    pub cb_cert_encoded: u32,
    /// Padding penyelarasan 64-bit.
    pub padding1: u32,
    /// Pointer `CERT_INFO` (opsional, nol jika belum didekode).
    pub p_cert_info: *mut u8,
    /// Handle store pemilik sertifikat.
    pub h_cert_store: u64,
}

const _: () = assert!(core::mem::size_of::<CertContextLayout>() == 40);
const _: () = assert!(core::mem::offset_of!(CertContextLayout, pb_cert_encoded) == 8);
const _: () = assert!(core::mem::offset_of!(CertContextLayout, cb_cert_encoded) == 16);
const _: () = assert!(core::mem::offset_of!(CertContextLayout, h_cert_store) == 32);

/// CertInfoLayout - Layout ABI `CERT_INFO` Windows x64 (208 byte fixed-width).
#[repr(C)]
pub(super) struct CertInfoLayout {
    pub(super) dw_version: u32,
    pub(super) padding0: u32,
    pub(super) serial_number: [u8; 16],
    /// `SignatureAlgorithm.pszObjId` (offset ABI `0x18`).
    pub(super) signature_algo_oid: *const u8,
    pub(super) signature_algo_params: [u8; 16],
    pub(super) issuer_validity_subject: [u8; 48],
    /// `SubjectPublicKeyInfo.Algorithm.pszObjId` (offset ABI `0x60`).
    pub(super) subject_public_key_algo_oid: *const u8,
    pub(super) subject_public_key_rest: [u8; 40],
    pub(super) unique_ids: [u8; 48],
    pub(super) c_extension: u32,
    pub(super) padding1: u32,
    pub(super) rg_extension: *const u8,
}

const _: () = assert!(core::mem::size_of::<CertInfoLayout>() == 208);
const _: () = assert!(core::mem::offset_of!(CertInfoLayout, signature_algo_oid) == 0x18);
const _: () = assert!(core::mem::offset_of!(CertInfoLayout, subject_public_key_algo_oid) == 0x60);
const _: () = assert!(core::mem::offset_of!(CertInfoLayout, c_extension) == 0xC0);
const _: () = assert!(core::mem::offset_of!(CertInfoLayout, rg_extension) == 0xC8);

pub(super) struct CertContextAlloc {
    pub(super) ctx: CertContextLayout,
    pub(super) cert_info: core::ptr::NonNull<CertInfoLayout>,
    pub(super) _der_owner: Arc<[u8]>,
    pub(super) index: usize,
    pub(super) refs: core::sync::atomic::AtomicU32,
}

impl Drop for CertContextAlloc {
    fn drop(&mut self) {
        // SAFETY: `self.cert_info` dialokasikan via `Box::into_raw` dan dibebaskan tepat sekali di `Drop`.
        unsafe { drop(alloc::boxed::Box::from_raw(self.cert_info.as_ptr())) };
    }
}

// SAFETY: Akses `CertContextAlloc` selalu diserialisasi oleh `CERT_CONTEXTS` (`FutexLock`),
// dan `_der_owner: Arc<[u8]>` menjaga buffer `pb_cert_encoded` tetap valid bahkan setelah `CertCloseStore`.
unsafe impl Send for CertContextAlloc {}

pub(super) struct CertContextPtr(pub(super) core::ptr::NonNull<CertContextAlloc>);

// SAFETY: Pointer dimiliki eksklusif oleh `CERT_CONTEXTS` (`FutexLock`) dan dibebaskan via `Box::from_raw`.
unsafe impl Send for CertContextPtr {}

pub(super) static CERT_CONTEXTS: FutexLock<Vec<CertContextPtr>> = FutexLock::new(Vec::new());

/// CertChainElementLayout - Layout ABI `CERT_CHAIN_ELEMENT` Windows x64 (56 byte fixed-width).
#[repr(C)]
pub(super) struct CertChainElementLayout {
    pub(super) cb_size: u32,
    pub(super) padding0: u32,
    pub(super) p_cert_context: *const CertContextLayout,
    pub(super) dw_error_status: u32,
    pub(super) dw_info_status: u32,
    pub(super) p_revocation_info: *const u8,
    pub(super) p_issuance_usage: *const u8,
    pub(super) p_application_usage: *const u8,
    pub(super) pwsz_extended_error_info: *const u16,
}

const _: () = assert!(core::mem::size_of::<CertChainElementLayout>() == 56);
const _: () = assert!(core::mem::offset_of!(CertChainElementLayout, p_cert_context) == 8);

/// CertSimpleChainLayout - Layout ABI `CERT_SIMPLE_CHAIN` Windows x64 (40 byte fixed-width).
#[repr(C)]
pub(super) struct CertSimpleChainLayout {
    pub(super) cb_size: u32,
    pub(super) dw_error_status: u32,
    pub(super) dw_info_status: u32,
    pub(super) c_element: u32,
    pub(super) rgp_element: *const *const CertChainElementLayout,
    pub(super) p_trust_list_info: *const u8,
    pub(super) f_has_revocation_freshness_time: i32,
    pub(super) dw_revocation_freshness_time: u32,
}

const _: () = assert!(core::mem::size_of::<CertSimpleChainLayout>() == 40);
const _: () = assert!(core::mem::offset_of!(CertSimpleChainLayout, c_element) == 12);
const _: () = assert!(core::mem::offset_of!(CertSimpleChainLayout, rgp_element) == 16);

/// CertChainContextLayout - Layout ABI `CERT_CHAIN_CONTEXT` Windows x64 (56 byte fixed-width).
#[repr(C)]
pub(super) struct CertChainContextLayout {
    pub(super) cb_size: u32,
    pub(super) dw_error_status: u32,
    pub(super) dw_info_status: u32,
    pub(super) c_chain: u32,
    pub(super) rgp_chain: *const *const CertSimpleChainLayout,
    pub(super) c_lower_quality_chain_context: u32,
    pub(super) padding0: u32,
    pub(super) rgp_lower_quality_chain_context: *const u8,
    pub(super) f_has_revocation_freshness_time: i32,
    pub(super) dw_revocation_freshness_time: u32,
    pub(super) dw_create_flags: u32,
    pub(super) padding1: u32,
}

const _: () = assert!(core::mem::size_of::<CertChainContextLayout>() == 56);
const _: () = assert!(core::mem::offset_of!(CertChainContextLayout, c_chain) == 12);
const _: () = assert!(core::mem::offset_of!(CertChainContextLayout, rgp_chain) == 16);

#[repr(C)]
pub(super) struct CertChainAlloc {
    pub(super) ctx: CertChainContextLayout,
    pub(super) simple: core::ptr::NonNull<CertSimpleChainLayout>,
    pub(super) simple_ptrs: core::ptr::NonNull<[*const CertSimpleChainLayout; 1]>,
    pub(super) elements: core::ptr::NonNull<[CertChainElementLayout]>,
    pub(super) element_ptrs: core::ptr::NonNull<[*const CertChainElementLayout]>,
    pub(super) owned_certs: Vec<*const CertContextLayout>,
}

impl Drop for CertChainAlloc {
    fn drop(&mut self) {
        // SAFETY: Seluruh sub-alokasi berasal dari `Box::into_raw` dengan kepemilikan eksklusif;
        // dibebaskan berurutan dari pemilik pointer terluar ke terdalam.
        unsafe {
            drop(alloc::boxed::Box::from_raw(self.simple_ptrs.as_ptr()));
            drop(alloc::boxed::Box::from_raw(self.simple.as_ptr()));
            drop(alloc::boxed::Box::from_raw(self.element_ptrs.as_ptr()));
            drop(alloc::boxed::Box::from_raw(self.elements.as_ptr()));
        }
    }
}

// SAFETY: `CertChainAlloc` dimiliki eksklusif oleh `CERT_CHAINS` (`FutexLock`) dan dibebaskan via `Box::from_raw`.
unsafe impl Send for CertChainAlloc {}

pub(super) struct ChainContextPtr(pub(super) core::ptr::NonNull<CertChainAlloc>);

// SAFETY: Dimiliki eksklusif oleh `CERT_CHAINS` (`FutexLock`) dan dibebaskan via `Box::from_raw`.
unsafe impl Send for ChainContextPtr {}

pub(super) static CERT_CHAINS: FutexLock<Vec<ChainContextPtr>> = FutexLock::new(Vec::new());

pub(super) extern "win64" fn crypt32_enum_certs_in_store(
    store: u64,
    prev: *const CertContextLayout,
) -> *const CertContextLayout {
    let next_idx = if prev.is_null() {
        0usize
    } else {
        let mut ctxs = CERT_CONTEXTS.lock();
        let found_pos = ctxs.iter().position(|p| {
            // SAFETY: `p.0` valid selama tersimpan di `CERT_CONTEXTS`.
            let entry = unsafe { p.0.as_ref() };
            core::ptr::addr_eq(&entry.ctx, prev)
        });
        let Some(pos) = found_pos else {
            return core::ptr::null();
        };
        // SAFETY: `ctxs[pos].0` valid di bawah lock.
        let next = unsafe { ctxs[pos].0.as_ref().index.saturating_add(1) };
        // Kontrak Win32: `CertEnumCertificatesInStore` membebaskan `pPrevCertContext`.
        release_cert_ctx_and_gc_store(&mut ctxs, pos);
        next
    };
    let cert_arc = {
        let stores = CERT_STORES.lock();
        let Some(st) = stores.iter().find(|s| s.handle == store) else {
            return core::ptr::null();
        };
        let Some(cert) = st.certs.get(next_idx) else {
            return core::ptr::null();
        };
        Arc::clone(cert)
    };
    alloc_cert_context_from_arc(store, cert_arc, next_idx)
}

pub(super) extern "win64" fn crypt32_dup_cert_ctx(ctx: *const CertContextLayout) -> *const CertContextLayout {
    if ctx.is_null() {
        return core::ptr::null();
    }
    let ctxs = CERT_CONTEXTS.lock();
    for slot in ctxs.iter() {
        // SAFETY: `slot.0` valid selama tersimpan di `CERT_CONTEXTS`; hanya `&CertContextAlloc` yang dipinjam.
        let entry = unsafe { slot.0.as_ref() };
        if core::ptr::addr_eq(&entry.ctx, ctx) {
            let _ = entry.refs.fetch_add(1, Ordering::Relaxed);
            return ctx;
        }
    }
    core::ptr::null()
}

pub(super) extern "win64" fn crypt32_free_cert_ctx(ctx: *const CertContextLayout) -> i32 {
    if ctx.is_null() {
        return 1;
    }
    let mut ctxs = CERT_CONTEXTS.lock();
    let pos_opt = ctxs.iter().position(|slot| {
        // SAFETY: `slot.0` valid selama tersimpan di `CERT_CONTEXTS`.
        let entry = unsafe { slot.0.as_ref() };
        core::ptr::addr_eq(&entry.ctx, ctx)
    });
    if let Some(pos) = pos_opt {
        release_cert_ctx_and_gc_store(&mut ctxs, pos);
    }
    1
}

