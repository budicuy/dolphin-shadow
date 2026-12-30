// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `crypt32.dll` (24 simbol + CA bundle Linux + `CryptoVerifier`) & `wintrust.dll` (`STUB_WINTRUST=1`).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::net_crypto::cert_pem::parse_pem_certificates;
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::core::unicode::utf8_to_utf16le;

use crate::define_traced_stub;
use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::{FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_fstat_size, sys_openat, sys_read};
use crate::runtime::traced_stub::StubReturnKind;

/// Handle sintetis modul builtin `crypt32.dll`.
pub const BUILTIN_CRYPT32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000B);
/// Handle sintetis modul builtin `wintrust.dll`.
pub const BUILTIN_WINTRUST_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000C);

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

static STUB_WINTRUST_ENABLED: AtomicBool = AtomicBool::new(false);
static CRYPTO_VERIFIER: FutexLock<Option<&'static dyn CryptoVerifier>> = FutexLock::new(None);
static CACHED_CA_CERTS: FutexLock<Option<Vec<Arc<[u8]>>>> = FutexLock::new(None);
static NEXT_STORE_HANDLE: AtomicU64 = AtomicU64::new(0xA000_0001);
static NEXT_MSG_HANDLE: AtomicU64 = AtomicU64::new(0xA100_0001);

struct CryptMsgState {
    handle: u64,
    certs: Vec<Arc<[u8]>>,
    signer_issuer: Vec<u8>,
    signer_serial: Vec<u8>,
}

static CRYPT_MSGS: FutexLock<Vec<CryptMsgState>> = FutexLock::new(Vec::new());

/// der_read_tlv - Membaca satu elemen DER `(tag, value, rest)` dengan panjang bentuk pasti.
fn der_read_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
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

struct DerTlv<'a> {
    tag: u8,
    raw: &'a [u8],
    rest: &'a [u8],
}

/// der_read_tlv_full - Membaca satu elemen DER lengkap beserta slice mentah TLV.
fn der_read_tlv_full(data: &[u8]) -> Option<DerTlv<'_>> {
    let (tag, _value, rest) = der_read_tlv(data)?;
    let total = data.len().checked_sub(rest.len())?;
    let raw = data.get(..total)?;
    Some(DerTlv { tag, raw, rest })
}

fn extract_pkcs7_certificates(pkcs7_der: &[u8]) -> Vec<Vec<u8>> {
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

fn extract_pe_authenticode_pkcs7(pe_bytes: &[u8]) -> Option<Vec<u8>> {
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

fn decode_der_string_to_utf8(tag: u8, val: &[u8]) -> Option<Vec<u8>> {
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

fn parse_tbs_fields(cert_der: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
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

fn extract_x509_subject_cn_or_org(cert_der: &[u8]) -> Option<Vec<u8>> {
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

fn extract_x509_issuer_and_serial(cert_der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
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

fn read_file_raw(path_nul: &[u8]) -> Option<Vec<u8>> {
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

fn cached_system_ca_arcs() -> Vec<Arc<[u8]>> {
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

static OID_SHA256_WITH_RSA: &[u8] = b"1.2.840.113549.1.1.11\0";
static OID_RSA_PUBLIC_KEY: &[u8] = b"1.2.840.113549.1.1.1\0";

struct CertStoreState {
    handle: u64,
    certs: Vec<Arc<[u8]>>,
    closed: bool,
}

static CERT_STORES: FutexLock<Vec<CertStoreState>> = FutexLock::new(Vec::new());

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
fn store_has_live_contexts(ctxs: &[CertContextPtr], store: u64) -> bool {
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
fn release_cert_ctx_and_gc_store(ctxs: &mut Vec<CertContextPtr>, pos: usize) {
    // SAFETY: `pos < ctxs.len()` dan `ctxs[pos].0` valid serta dimiliki eksklusif di bawah lock `CERT_CONTEXTS`.
    let entry = unsafe { ctxs[pos].0.as_mut() };
    if entry.refs <= 1 {
        let removed = ctxs.swap_remove(pos);
        // SAFETY: `removed.0` berasal dari `Box::into_raw` dan refcount mencapai 0.
        let owned = unsafe { alloc::boxed::Box::from_raw(removed.0.as_ptr()) };
        let store_h = owned.ctx.h_cert_store;
        drop(owned);
        if store_h != 0 && !store_has_live_contexts(ctxs, store_h) {
            CERT_STORES
                .lock()
                .retain(|s| !(s.handle == store_h && s.closed));
        }
    } else {
        entry.refs -= 1;
    }
}

extern "win64" fn crypt32_open_system_store_w(_prov: u64, _name: *const u16) -> u64 {
    let handle = NEXT_STORE_HANDLE.fetch_add(1, Ordering::Relaxed);
    let certs = cached_system_ca_arcs();
    CERT_STORES.lock().push(CertStoreState {
        handle,
        certs,
        closed: false,
    });
    handle
}

extern "win64" fn crypt32_open_system_store_a(_prov: u64, _name: *const u8) -> u64 {
    crypt32_open_system_store_w(0, core::ptr::null())
}

extern "win64" fn crypt32_open_store(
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

extern "win64" fn crypt32_close_store(store: u64, _flags: u32) -> i32 {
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

fn alloc_cert_context_from_arc(store: u64, cert_arc: Arc<[u8]>, index: usize) -> *const CertContextLayout {
    let der_ptr = cert_arc.as_ptr();
    let der_len = u32::try_from(cert_arc.len()).unwrap_or(0);
    let mut cert_info = alloc::boxed::Box::new(CertInfoLayout {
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
    });
    let cert_info_ptr: *mut u8 = core::ptr::from_mut(cert_info.as_mut()).cast::<u8>();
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
        _cert_info: cert_info,
        _der_owner: cert_arc,
        index,
        refs: 1,
    }));
    let Some(nn) = core::ptr::NonNull::new(raw) else {
        return core::ptr::null();
    };
    // SAFETY: `nn` baru dialokasikan dari `Box::into_raw` dan tetap stabil di heap.
    let out_ptr: *const CertContextLayout = unsafe { &raw const (*nn.as_ptr()).ctx };
    CERT_CONTEXTS.lock().push(CertContextPtr(nn));
    out_ptr
}

extern "win64" fn crypt32_add_encoded_cert(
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
struct CertInfoLayout {
    dw_version: u32,
    padding0: u32,
    serial_number: [u8; 16],
    /// `SignatureAlgorithm.pszObjId` (offset ABI `0x18`).
    signature_algo_oid: *const u8,
    signature_algo_params: [u8; 16],
    issuer_validity_subject: [u8; 48],
    /// `SubjectPublicKeyInfo.Algorithm.pszObjId` (offset ABI `0x60`).
    subject_public_key_algo_oid: *const u8,
    subject_public_key_rest: [u8; 40],
    unique_ids: [u8; 48],
    c_extension: u32,
    padding1: u32,
    rg_extension: *const u8,
}

const _: () = assert!(core::mem::size_of::<CertInfoLayout>() == 208);
const _: () = assert!(core::mem::offset_of!(CertInfoLayout, signature_algo_oid) == 0x18);
const _: () = assert!(core::mem::offset_of!(CertInfoLayout, subject_public_key_algo_oid) == 0x60);
const _: () = assert!(core::mem::offset_of!(CertInfoLayout, c_extension) == 0xC0);
const _: () = assert!(core::mem::offset_of!(CertInfoLayout, rg_extension) == 0xC8);

struct CertContextAlloc {
    ctx: CertContextLayout,
    _cert_info: alloc::boxed::Box<CertInfoLayout>,
    _der_owner: Arc<[u8]>,
    index: usize,
    refs: u32,
}

// SAFETY: Akses `CertContextAlloc` selalu diserialisasi oleh `CERT_CONTEXTS` (`FutexLock`),
// dan `_der_owner: Arc<[u8]>` menjaga buffer `pb_cert_encoded` tetap valid bahkan setelah `CertCloseStore`.
unsafe impl Send for CertContextAlloc {}

struct CertContextPtr(core::ptr::NonNull<CertContextAlloc>);

// SAFETY: Pointer dimiliki eksklusif oleh `CERT_CONTEXTS` (`FutexLock`) dan dibebaskan via `Box::from_raw`.
unsafe impl Send for CertContextPtr {}

static CERT_CONTEXTS: FutexLock<Vec<CertContextPtr>> = FutexLock::new(Vec::new());

/// CertChainElementLayout - Layout ABI `CERT_CHAIN_ELEMENT` Windows x64 (56 byte fixed-width).
#[repr(C)]
struct CertChainElementLayout {
    cb_size: u32,
    padding0: u32,
    p_cert_context: *const CertContextLayout,
    dw_error_status: u32,
    dw_info_status: u32,
    p_revocation_info: *const u8,
    p_issuance_usage: *const u8,
    p_application_usage: *const u8,
    pwsz_extended_error_info: *const u16,
}

const _: () = assert!(core::mem::size_of::<CertChainElementLayout>() == 56);
const _: () = assert!(core::mem::offset_of!(CertChainElementLayout, p_cert_context) == 8);

/// CertSimpleChainLayout - Layout ABI `CERT_SIMPLE_CHAIN` Windows x64 (40 byte fixed-width).
#[repr(C)]
struct CertSimpleChainLayout {
    cb_size: u32,
    dw_error_status: u32,
    dw_info_status: u32,
    c_element: u32,
    rgp_element: *const *const CertChainElementLayout,
    p_trust_list_info: *const u8,
    f_has_revocation_freshness_time: i32,
    dw_revocation_freshness_time: u32,
}

const _: () = assert!(core::mem::size_of::<CertSimpleChainLayout>() == 40);
const _: () = assert!(core::mem::offset_of!(CertSimpleChainLayout, c_element) == 12);
const _: () = assert!(core::mem::offset_of!(CertSimpleChainLayout, rgp_element) == 16);

/// CertChainContextLayout - Layout ABI `CERT_CHAIN_CONTEXT` Windows x64 (56 byte fixed-width).
#[repr(C)]
struct CertChainContextLayout {
    cb_size: u32,
    dw_error_status: u32,
    dw_info_status: u32,
    c_chain: u32,
    rgp_chain: *const *const CertSimpleChainLayout,
    c_lower_quality_chain_context: u32,
    padding0: u32,
    rgp_lower_quality_chain_context: *const u8,
    f_has_revocation_freshness_time: i32,
    dw_revocation_freshness_time: u32,
    dw_create_flags: u32,
    padding1: u32,
}

const _: () = assert!(core::mem::size_of::<CertChainContextLayout>() == 56);
const _: () = assert!(core::mem::offset_of!(CertChainContextLayout, c_chain) == 12);
const _: () = assert!(core::mem::offset_of!(CertChainContextLayout, rgp_chain) == 16);

#[repr(C)]
struct CertChainAlloc {
    ctx: CertChainContextLayout,
    _simple: alloc::boxed::Box<CertSimpleChainLayout>,
    _simple_ptrs: alloc::boxed::Box<[*const CertSimpleChainLayout; 1]>,
    _elements: alloc::boxed::Box<[CertChainElementLayout]>,
    _element_ptrs: alloc::boxed::Box<[*const CertChainElementLayout]>,
    owned_certs: Vec<*const CertContextLayout>,
}

// SAFETY: `CertChainAlloc` dimiliki eksklusif oleh `CERT_CHAINS` (`FutexLock`) dan dibebaskan via `Box::from_raw`.
unsafe impl Send for CertChainAlloc {}

struct ChainContextPtr(core::ptr::NonNull<CertChainAlloc>);

// SAFETY: Dimiliki eksklusif oleh `CERT_CHAINS` (`FutexLock`) dan dibebaskan via `Box::from_raw`.
unsafe impl Send for ChainContextPtr {}

static CERT_CHAINS: FutexLock<Vec<ChainContextPtr>> = FutexLock::new(Vec::new());

extern "win64" fn crypt32_enum_certs_in_store(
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

extern "win64" fn crypt32_dup_cert_ctx(ctx: *const CertContextLayout) -> *const CertContextLayout {
    if ctx.is_null() {
        return core::ptr::null();
    }
    let mut ctxs = CERT_CONTEXTS.lock();
    for slot in ctxs.iter_mut() {
        // SAFETY: `slot.0` valid selama tersimpan di `CERT_CONTEXTS`.
        let entry = unsafe { slot.0.as_mut() };
        if core::ptr::addr_eq(&entry.ctx, ctx) {
            entry.refs = entry.refs.saturating_add(1);
            return ctx;
        }
    }
    core::ptr::null()
}

extern "win64" fn crypt32_free_cert_ctx(ctx: *const CertContextLayout) -> i32 {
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

extern "win64" fn crypt32_get_cert_chain(
    _engine: u64,
    ctx: *const CertContextLayout,
    _time: u64,
    additional: u64,
    _para: u64,
    _flags: u32,
    _res: u64,
    chain_out: *mut u64,
) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    let mut inter_arcs: Vec<Arc<[u8]>> = Vec::new();
    // SAFETY: `ctx` menunjuk `CertContextLayout` valid yang dihasilkan store.
    let (pb, cb, ctx_store) =
        unsafe { ((*ctx).pb_cert_encoded, (*ctx).cb_cert_encoded, (*ctx).h_cert_store) };
    let verified = if !pb.is_null() && cb > 0 {
        let len = usize::try_from(cb).unwrap_or(0);
        // SAFETY: `pb` valid sepanjang `len` byte.
        let leaf = unsafe { core::slice::from_raw_parts(pb, len) };
        {
            let stores = CERT_STORES.lock();
            for store_h in [additional, ctx_store] {
                if store_h == 0 {
                    continue;
                }
                if let Some(st) = stores.iter().find(|s| s.handle == store_h) {
                    for cert in &st.certs {
                        if cert.as_ref() != leaf
                            && !inter_arcs.iter().any(|c| c.as_ref() == cert.as_ref())
                        {
                            inter_arcs.push(Arc::clone(cert));
                        }
                    }
                }
            }
        }
        let verifier = *CRYPTO_VERIFIER.lock();
        if let Some(v) = verifier {
            let intermediates: Vec<Vec<u8>> = inter_arcs.iter().map(|a| a.to_vec()).collect();
            let roots: Vec<Vec<u8>> = cached_system_ca_arcs()
                .into_iter()
                .map(|arc| arc.to_vec())
                .collect();
            v.verify_der_chain_with_intermediates(leaf, &intermediates, &roots)
        } else {
            false
        }
    } else {
        false
    };

    if !chain_out.is_null() {
        let err_status = if verified { 0 } else { 0x0000_0020 }; // CERT_TRUST_IS_UNTRUSTED_ROOT
        let mut owned_certs: Vec<*const CertContextLayout> = Vec::new();
        let mut elements: Vec<CertChainElementLayout> = Vec::new();

        let leaf_dup = crypt32_dup_cert_ctx(ctx);
        let leaf_elem_ctx = if !leaf_dup.is_null() {
            owned_certs.push(leaf_dup);
            leaf_dup
        } else {
            ctx
        };
        elements.push(CertChainElementLayout {
            cb_size: u32::try_from(core::mem::size_of::<CertChainElementLayout>()).unwrap_or(56),
            padding0: 0,
            p_cert_context: leaf_elem_ctx,
            dw_error_status: err_status,
            dw_info_status: 0,
            p_revocation_info: core::ptr::null(),
            p_issuance_usage: core::ptr::null(),
            p_application_usage: core::ptr::null(),
            pwsz_extended_error_info: core::ptr::null(),
        });

        for (idx, arc) in inter_arcs.into_iter().enumerate() {
            let ic = alloc_cert_context_from_arc(0, arc, idx);
            if !ic.is_null() {
                owned_certs.push(ic);
                elements.push(CertChainElementLayout {
                    cb_size: u32::try_from(core::mem::size_of::<CertChainElementLayout>())
                        .unwrap_or(56),
                    padding0: 0,
                    p_cert_context: ic,
                    dw_error_status: err_status,
                    dw_info_status: 0,
                    p_revocation_info: core::ptr::null(),
                    p_issuance_usage: core::ptr::null(),
                    p_application_usage: core::ptr::null(),
                    pwsz_extended_error_info: core::ptr::null(),
                });
            }
        }

        let elements = elements.into_boxed_slice();
        let element_ptrs: alloc::boxed::Box<[*const CertChainElementLayout]> = elements
            .iter()
            .map(core::ptr::from_ref)
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let simple = alloc::boxed::Box::new(CertSimpleChainLayout {
            cb_size: u32::try_from(core::mem::size_of::<CertSimpleChainLayout>()).unwrap_or(40),
            dw_error_status: err_status,
            dw_info_status: 0,
            c_element: u32::try_from(element_ptrs.len()).unwrap_or(1),
            rgp_element: element_ptrs.as_ptr(),
            p_trust_list_info: core::ptr::null(),
            f_has_revocation_freshness_time: 0,
            dw_revocation_freshness_time: 0,
        });
        let simple_ptrs = alloc::boxed::Box::new([core::ptr::from_ref(simple.as_ref())]);
        let rgp_chain_ptr = simple_ptrs.as_ptr();

        let chain_ptr = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(CertChainAlloc {
            ctx: CertChainContextLayout {
                cb_size: u32::try_from(core::mem::size_of::<CertChainContextLayout>())
                    .unwrap_or(56),
                dw_error_status: err_status,
                dw_info_status: 0,
                c_chain: 1,
                rgp_chain: rgp_chain_ptr,
                c_lower_quality_chain_context: 0,
                padding0: 0,
                rgp_lower_quality_chain_context: core::ptr::null(),
                f_has_revocation_freshness_time: 0,
                dw_revocation_freshness_time: 0,
                dw_create_flags: 0,
                padding1: 0,
            },
            _simple: simple,
            _simple_ptrs: simple_ptrs,
            _elements: elements,
            _element_ptrs: element_ptrs,
            owned_certs,
        }));
        if let Some(nn) = core::ptr::NonNull::new(chain_ptr) {
            CERT_CHAINS.lock().push(ChainContextPtr(nn));
            // SAFETY: `chain_out` non-null writable 8 byte; `ctx` berada di offset 0 `CertChainAlloc`.
            unsafe { chain_out.write(u64::try_from(chain_ptr.addr()).unwrap_or(0)) };
        }
    }
    1
}

extern "win64" fn crypt32_free_cert_chain(chain_ctx: u64) {
    if chain_ctx == 0 {
        return;
    }
    let Ok(addr) = usize::try_from(chain_ctx) else {
        return;
    };
    let removed = {
        let mut chains = CERT_CHAINS.lock();
        chains
            .iter()
            .position(|c| c.0.as_ptr().addr() == addr)
            .map(|pos| chains.swap_remove(pos))
    };
    if let Some(removed) = removed {
        // SAFETY: `removed.0` berasal dari `Box::into_raw` dan dimiliki eksklusif.
        let alloc_box = unsafe { alloc::boxed::Box::from_raw(removed.0.as_ptr()) };
        for cert_ptr in alloc_box.owned_certs {
            let _ = crypt32_free_cert_ctx(cert_ptr);
        }
    }
}

extern "win64" fn crypt32_verify_chain_policy(
    _policy_oid: u64,
    chain_ctx: u64,
    _para: u64,
    status_out: *mut u8,
) -> i32 {
    let ok = if chain_ctx == 0 {
        false
    } else if let Ok(addr) = usize::try_from(chain_ctx) {
        let chains = CERT_CHAINS.lock();
        chains.iter().find_map(|c| {
            if c.0.as_ptr().addr() == addr {
                // SAFETY: `c.0` valid selama tersimpan di `CERT_CHAINS`.
                Some(unsafe { c.0.as_ref().ctx.dw_error_status == 0 })
            } else {
                None
            }
        }).unwrap_or(false)
    } else {
        false
    };
    if !status_out.is_null() {
        // SAFETY: Baca `cbSize` 4 byte pertama terlebih dahulu sebelum menulis `dwError`.
        let cb_size = unsafe { status_out.cast::<u32>().read_unaligned() };
        if cb_size >= 8 {
            let err_code: u32 = if ok { 0 } else { 0x800B_0109 }; // CERT_E_UNTRUSTEDROOT
            // SAFETY: `cb_size >= 8` menjamin offset `+4..+8` writable.
            unsafe { status_out.add(4).cast::<u32>().write_unaligned(err_code) };
        }
    }
    1
}

extern "win64" fn crypt32_query_object(
    obj_type: u32,
    obj_ptr: *const u8,
    _expected_content_type_flags: u32,
    _expected_format_type_flags: u32,
    _flags: u32,
    msg_and_cert_encoding_out: *mut u32,
    content_type_out: *mut u32,
    format_type_out: *mut u32,
    cert_store_out: *mut u64,
    msg_out: *mut u64,
    ctx_out: *mut *const u8,
) -> i32 {
    const CERT_QUERY_OBJECT_FILE: u32 = 1;
    const CERT_QUERY_OBJECT_BLOB: u32 = 2;
    const CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED: u32 = 10;
    const CERT_QUERY_FORMAT_BINARY: u32 = 1;
    if obj_ptr.is_null() {
        return 0;
    }
    let raw_bytes: Vec<u8> = match obj_type {
        CERT_QUERY_OBJECT_FILE => {
            let Some(path_utf8) = crate::win64_api::read_wide_c_str(obj_ptr.cast::<u16>()) else {
                return 0;
            };
            let Ok(path_str) = core::str::from_utf8(&path_utf8) else {
                return 0;
            };
            let host_path = crate::win64_api::with_active_runtime(|state| {
                state
                    .module_loader
                    .filesystem()
                    .resolve_existing_path(path_str)
                    .ok()
            })
            .flatten();
            let Some(resolved) = host_path else {
                return 0;
            };
            let mut nul = resolved;
            if nul.last() != Some(&0) {
                nul.push(0);
            }
            let Some(file_bytes) = read_file_raw(&nul) else {
                return 0;
            };
            extract_pe_authenticode_pkcs7(&file_bytes).unwrap_or(file_bytes)
        }
        CERT_QUERY_OBJECT_BLOB => {
            // SAFETY: `CRYPTOAPI_BLOB` Win64: `cbData: u32` @0, `pbData: *const u8` @8.
            let (cb, pb) = unsafe {
                (
                    obj_ptr.cast::<u32>().read_unaligned(),
                    obj_ptr.add(8).cast::<*const u8>().read_unaligned(),
                )
            };
            if pb.is_null() || cb == 0 {
                return 0;
            }
            let len = usize::try_from(cb).unwrap_or(0);
            // SAFETY: `pb` valid sepanjang `len` byte.
            unsafe { core::slice::from_raw_parts(pb, len) }.to_vec()
        }
        _ => return 0,
    };

    let mut extracted = extract_pkcs7_certificates(&raw_bytes);
    if extracted.is_empty() && raw_bytes.first() == Some(&0x30) {
        extracted.push(raw_bytes);
    }
    if extracted.is_empty() {
        return 0;
    }
    let cert_arcs: Vec<Arc<[u8]>> = extracted.into_iter().map(Arc::<[u8]>::from).collect();
    let (signer_issuer, signer_serial) = cert_arcs
        .first()
        .and_then(|c| extract_x509_issuer_and_serial(c))
        .unwrap_or_default();

    // SAFETY: Setiap pointer output diperiksa non-null sebelum ditulis.
    unsafe {
        if !msg_and_cert_encoding_out.is_null() {
            msg_and_cert_encoding_out.write_unaligned(0x0001_0001); // X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
        }
        if !content_type_out.is_null() {
            content_type_out.write_unaligned(CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED);
        }
        if !format_type_out.is_null() {
            format_type_out.write_unaligned(CERT_QUERY_FORMAT_BINARY);
        }
        if !cert_store_out.is_null() {
            let store_h = NEXT_STORE_HANDLE.fetch_add(1, Ordering::Relaxed);
            CERT_STORES.lock().push(CertStoreState {
                handle: store_h,
                certs: cert_arcs.clone(),
                closed: false,
            });
            cert_store_out.write_unaligned(store_h);
        }
        if !msg_out.is_null() {
            let msg_h = NEXT_MSG_HANDLE.fetch_add(1, Ordering::Relaxed);
            CRYPT_MSGS.lock().push(CryptMsgState {
                handle: msg_h,
                certs: cert_arcs,
                signer_issuer,
                signer_serial,
            });
            msg_out.write_unaligned(msg_h);
        }
        if !ctx_out.is_null() {
            ctx_out.write_unaligned(core::ptr::null());
        }
    }
    1
}

extern "win64" fn crypt32_msg_get_param(
    h_msg: u64,
    param_type: u32,
    _index: u32,
    data_out: *mut u8,
    data_len_out: *mut u32,
) -> i32 {
    const CMSG_SIGNER_COUNT_PARAM: u32 = 5;
    const CMSG_SIGNER_INFO_PARAM: u32 = 6;
    const CMSG_CERT_COUNT_PARAM: u32 = 11;
    const ERROR_MORE_DATA: u32 = 234;
    if data_len_out.is_null() {
        return 0;
    }
    let snapshot = {
        let msgs = CRYPT_MSGS.lock();
        msgs.iter()
            .find(|m| m.handle == h_msg)
            .map(|m| (m.certs.len(), m.signer_issuer.clone(), m.signer_serial.clone()))
    };
    let Some((cert_count, issuer, serial)) = snapshot else {
        return 0;
    };
    // SAFETY: `data_len_out` diverifikasi non-null dan readable 4 byte.
    let provided = unsafe { data_len_out.read_unaligned() };
    match param_type {
        CMSG_SIGNER_COUNT_PARAM | CMSG_CERT_COUNT_PARAM => {
            let needed = 4u32;
            // SAFETY: `data_len_out` writable 4 byte.
            unsafe { data_len_out.write_unaligned(needed) };
            if data_out.is_null() {
                return 1;
            }
            if provided < needed {
                crate::win64_api::set_current_last_error(ERROR_MORE_DATA);
                return 0;
            }
            let val = if param_type == CMSG_SIGNER_COUNT_PARAM {
                1u32
            } else {
                u32::try_from(cert_count).unwrap_or(0)
            };
            // SAFETY: `provided >= 4`.
            unsafe { data_out.cast::<u32>().write_unaligned(val) };
            1
        }
        CMSG_SIGNER_INFO_PARAM => {
            // Layout ABI `CMSG_SIGNER_INFO` Windows x64 (120 byte header):
            // +0x00 dwVersion(4), +0x08 Issuer(CRYPTOAPI_BLOB: cb@8, pb@16),
            // +0x18 SerialNumber(CRYPTOAPI_BLOB: cb@24, pb@32).
            const SIGNER_INFO_HDR: usize = 120;
            let total = SIGNER_INFO_HDR
                .saturating_add(issuer.len())
                .saturating_add(serial.len());
            let needed = u32::try_from(total).unwrap_or(u32::MAX);
            // SAFETY: `data_len_out` writable 4 byte.
            unsafe { data_len_out.write_unaligned(needed) };
            if data_out.is_null() {
                return 1;
            }
            if provided < needed {
                crate::win64_api::set_current_last_error(ERROR_MORE_DATA);
                return 0;
            }
            // SAFETY: `provided >= total` menjamin `data_out` writable sepanjang `total` byte.
            unsafe {
                core::ptr::write_bytes(data_out, 0, total);
                data_out.cast::<u32>().write_unaligned(1); // dwVersion = 1
                let issuer_dst = data_out.add(SIGNER_INFO_HDR);
                let serial_dst = issuer_dst.add(issuer.len());
                if !issuer.is_empty() {
                    core::ptr::copy_nonoverlapping(issuer.as_ptr(), issuer_dst, issuer.len());
                }
                if !serial.is_empty() {
                    core::ptr::copy_nonoverlapping(serial.as_ptr(), serial_dst, serial.len());
                }
                data_out
                    .add(8)
                    .cast::<u32>()
                    .write_unaligned(u32::try_from(issuer.len()).unwrap_or(0));
                data_out
                    .add(16)
                    .cast::<u64>()
                    .write_unaligned(u64::try_from(issuer_dst.addr()).unwrap_or(0));
                data_out
                    .add(24)
                    .cast::<u32>()
                    .write_unaligned(u32::try_from(serial.len()).unwrap_or(0));
                data_out
                    .add(32)
                    .cast::<u64>()
                    .write_unaligned(u64::try_from(serial_dst.addr()).unwrap_or(0));
            }
            1
        }
        _ => 0,
    }
}

extern "win64" fn crypt32_msg_close(h_msg: u64) -> i32 {
    CRYPT_MSGS.lock().retain(|m| m.handle != h_msg);
    1
}

extern "win64" fn crypt32_find_cert_in_store(
    store: u64,
    _encoding: u32,
    _find_flags: u32,
    find_type: u32,
    find_para: *const u8,
    prev_ctx: *const CertContextLayout,
) -> *const CertContextLayout {
    const CERT_FIND_ANY: u32 = 0;
    const CERT_FIND_SUBJECT_CERT: u32 = 0x000B_0000;
    let start_idx = if prev_ctx.is_null() {
        0usize
    } else {
        let mut next = 0usize;
        {
            let ctxs = CERT_CONTEXTS.lock();
            for slot in ctxs.iter() {
                // SAFETY: `slot.0` valid selama tersimpan di `CERT_CONTEXTS`.
                let entry = unsafe { slot.0.as_ref() };
                if core::ptr::addr_eq(&entry.ctx, prev_ctx) {
                    next = entry.index.saturating_add(1);
                    break;
                }
            }
        }
        let _ = crypt32_free_cert_ctx(prev_ctx);
        next
    };

    let certs_snapshot = {
        let stores = CERT_STORES.lock();
        stores
            .iter()
            .find(|s| s.handle == store)
            .map(|s| s.certs.clone())
    };
    let Some(certs) = certs_snapshot else {
        return core::ptr::null();
    };
    if start_idx >= certs.len() {
        return core::ptr::null();
    }

    if find_type == CERT_FIND_SUBJECT_CERT && !find_para.is_null() {
        // Kontrak ABI Windows x64 `CERT_FIND_SUBJECT_CERT`: `pvFindPara` selalu menunjuk `CERT_INFO`
        // dengan `SerialNumber` (CRYPT_INTEGER_BLOB) di offset `+8` dan `Issuer` (CERT_NAME_BLOB) di `+48`.
        // Offset `+24`/`+32` adalah `SignatureAlgorithm` dan TIDAK boleh di-dereference sebagai BLOB.
        let read_blob = |base: *const u8, off: usize| -> Option<&[u8]> {
            // SAFETY: Pemanggil menjamin `CERT_INFO` valid dibaca pada offset ABI `+8` dan `+48`.
            let (cb, pb) = unsafe {
                (
                    base.add(off).cast::<u32>().read_unaligned(),
                    base.add(off + 8).cast::<*const u8>().read_unaligned(),
                )
            };
            if pb.is_null() || cb == 0 {
                return None;
            }
            // SAFETY: `pb` valid sepanjang `cb` byte.
            Some(unsafe { core::slice::from_raw_parts(pb, usize::try_from(cb).unwrap_or(0)) })
        };
        let target_serial = read_blob(find_para, 8);
        let target_issuer = read_blob(find_para, 48);
        if target_serial.is_some() || target_issuer.is_some() {
            for (idx, cert) in certs.iter().enumerate().skip(start_idx) {
                if let Some((iss, ser)) = extract_x509_issuer_and_serial(cert) {
                    let serial_ok = target_serial.is_none_or(|s| s == ser.as_slice());
                    let issuer_ok = target_issuer.is_none_or(|i| i == iss.as_slice());
                    if serial_ok && issuer_ok {
                        return alloc_cert_context_from_arc(store, Arc::clone(cert), idx);
                    }
                }
            }
        }
        return core::ptr::null();
    }

    if find_type == CERT_FIND_ANY || find_para.is_null() {
        return alloc_cert_context_from_arc(store, Arc::clone(&certs[start_idx]), start_idx);
    }
    core::ptr::null()
}

extern "win64" fn crypt32_get_name_string_w(
    ctx: *const CertContextLayout,
    _name_type: u32,
    _flags: u32,
    _type_para: u64,
    name_str: *mut u16,
    cch_name: u32,
) -> u32 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` menunjuk `CertContextLayout` valid.
    let (pb, cb) = unsafe { ((*ctx).pb_cert_encoded, (*ctx).cb_cert_encoded) };
    if pb.is_null() || cb == 0 {
        return 0;
    }
    // SAFETY: `pb` valid sepanjang `cb` byte.
    let der = unsafe { core::slice::from_raw_parts(pb, usize::try_from(cb).unwrap_or(0)) };
    let name_bytes = extract_x509_subject_cn_or_org(der).unwrap_or_default();
    let name_str_utf8 = core::str::from_utf8(&name_bytes).unwrap_or("");
    let wide = utf8_to_utf16le(name_str_utf8);
    let total_with_nul = u32::try_from(wide.len().saturating_add(1)).unwrap_or(1);
    if name_str.is_null() || cch_name == 0 {
        return total_with_nul;
    }
    let cap = usize::try_from(cch_name).unwrap_or(1);
    let copy_n = wide.len().min(cap.saturating_sub(1));
    // SAFETY: `name_str` writable minimal `cap` unit UTF-16.
    unsafe {
        if copy_n > 0 {
            core::ptr::copy_nonoverlapping(wide.as_ptr(), name_str, copy_n);
        }
        name_str.add(copy_n).write_unaligned(0);
    }
    u32::try_from(copy_n.saturating_add(1)).unwrap_or(1)
}

extern "win64" fn crypt32_get_name_string_a(
    ctx: *const CertContextLayout,
    _name_type: u32,
    _flags: u32,
    _type_para: u64,
    name_str: *mut u8,
    cch_name: u32,
) -> u32 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` menunjuk `CertContextLayout` valid.
    let (pb, cb) = unsafe { ((*ctx).pb_cert_encoded, (*ctx).cb_cert_encoded) };
    if pb.is_null() || cb == 0 {
        return 0;
    }
    // SAFETY: `pb` valid sepanjang `cb` byte.
    let der = unsafe { core::slice::from_raw_parts(pb, usize::try_from(cb).unwrap_or(0)) };
    let name_bytes = extract_x509_subject_cn_or_org(der).unwrap_or_default();
    let total_with_nul = u32::try_from(name_bytes.len().saturating_add(1)).unwrap_or(1);
    if name_str.is_null() || cch_name == 0 {
        return total_with_nul;
    }
    let cap = usize::try_from(cch_name).unwrap_or(1);
    let copy_n = name_bytes.len().min(cap.saturating_sub(1));
    // SAFETY: `name_str` writable minimal `cap` byte.
    unsafe {
        if copy_n > 0 {
            core::ptr::copy_nonoverlapping(name_bytes.as_ptr(), name_str, copy_n);
        }
        name_str.add(copy_n).write(0);
    }
    u32::try_from(copy_n.saturating_add(1)).unwrap_or(1)
}

define_traced_stub!(c32_stub_prop, "crypt32.dll", "CertGetCertificateContextProperty", StubReturnKind::Zero);
define_traced_stub!(c32_stub_eku, "crypt32.dll", "CertGetEnhancedKeyUsage", StubReturnKind::Zero);
define_traced_stub!(c32_stub_iku, "crypt32.dll", "CertGetIntendedKeyUsage", StubReturnKind::Zero);
define_traced_stub!(c32_stub_subj, "crypt32.dll", "CertGetSubjectCertificateFromStore", StubReturnKind::Zero);
define_traced_stub!(c32_stub_name_str, "crypt32.dll", "CertNameToStrW", StubReturnKind::Zero);
define_traced_stub!(c32_stub_decode, "crypt32.dll", "CryptDecodeObject", StubReturnKind::Zero);
define_traced_stub!(c32_stub_unprot, "crypt32.dll", "CryptUnprotectMemory", StubReturnKind::Zero);

/// resolve_crypt32_symbol - Resolver modul builtin `crypt32.dll` (24 simbol).
pub fn resolve_crypt32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CertOpenSystemStoreW" => (crypt32_open_system_store_w as *const ()).addr(),
        "CertOpenSystemStoreA" => (crypt32_open_system_store_a as *const ()).addr(),
        "CertOpenStore" => (crypt32_open_store as *const ()).addr(),
        "CertCloseStore" => (crypt32_close_store as *const ()).addr(),
        "CertAddEncodedCertificateToStore" => (crypt32_add_encoded_cert as *const ()).addr(),
        "CertGetCertificateChain" => (crypt32_get_cert_chain as *const ()).addr(),
        "CertDuplicateCertificateContext" => (crypt32_dup_cert_ctx as *const ()).addr(),
        "CertEnumCertificatesInStore" => (crypt32_enum_certs_in_store as *const ()).addr(),
        "CertFindCertificateInStore" => (crypt32_find_cert_in_store as *const ()).addr(),
        "CertFreeCertificateChain" => (crypt32_free_cert_chain as *const ()).addr(),
        "CertFreeCertificateContext" => (crypt32_free_cert_ctx as *const ()).addr(),
        "CertGetCertificateContextProperty" => (c32_stub_prop as *const ()).addr(),
        "CertGetEnhancedKeyUsage" => (c32_stub_eku as *const ()).addr(),
        "CertGetIntendedKeyUsage" => (c32_stub_iku as *const ()).addr(),
        "CertGetNameStringA" => (crypt32_get_name_string_a as *const ()).addr(),
        "CertGetNameStringW" => (crypt32_get_name_string_w as *const ()).addr(),
        "CertGetSubjectCertificateFromStore" => (c32_stub_subj as *const ()).addr(),
        "CertNameToStrW" => (c32_stub_name_str as *const ()).addr(),
        "CertVerifyCertificateChainPolicy" => (crypt32_verify_chain_policy as *const ()).addr(),
        "CryptDecodeObject" => (c32_stub_decode as *const ()).addr(),
        "CryptMsgClose" => (crypt32_msg_close as *const ()).addr(),
        "CryptMsgGetParam" => (crypt32_msg_get_param as *const ()).addr(),
        "CryptQueryObject" => (crypt32_query_object as *const ()).addr(),
        "CryptUnprotectMemory" => (c32_stub_unprot as *const ()).addr(),
        _ => {
            return crate::os_wave5a::resolve_crypt32_wave5a_symbol(name)
                .or_else(|| crate::cef_os_wave5b::resolve_crypt32_wave5b_symbol(name));
        }
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `wintrust.dll` (9 simbol + opt-in `STUB_WINTRUST=1`) ---

extern "win64" fn wintrust_enum_catalog_from_hash(
    _admin: u64,
    _hash: *const u8,
    _hash_len: u32,
    _flags: u32,
    _prev: *mut u64,
) -> u64 {
    if STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        1 // (HCATINFO)1
    } else {
        0
    }
}

extern "win64" fn wintrust_release_catalog_context(_admin: u64, _cat_info: u64, _flags: u32) -> i32 {
    if STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        1
    } else {
        0
    }
}

extern "win64" fn wintrust_catalog_info_from_context(
    _cat_info: u64,
    info_out: *mut CatalogInfoLayout,
    _flags: u32,
) -> i32 {
    if !STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        return 0;
    }
    if !info_out.is_null() {
        let mut info = CatalogInfoLayout::default();
        let wide = utf8_to_utf16le(r"C:\windows\system32\catroot\stub.cat");
        let n = wide.len().min(259);
        info.wsz_catalog_file[..n].copy_from_slice(&wide[..n]);
        // SAFETY: `info_out` non-null writable 524 byte.
        unsafe { info_out.write(info) };
    }
    1
}

extern "win64" fn wintrust_acquire_context(admin_out: *mut u64, _subsys: u64, _flags: u32) -> i32 {
    if !STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        return 0;
    }
    if !admin_out.is_null() {
        // SAFETY: writable 8 byte.
        unsafe { admin_out.write(1) };
    }
    1
}

extern "win64" fn wintrust_release_context(_admin: u64, _flags: u32) -> i32 {
    i32::from(STUB_WINTRUST_ENABLED.load(Ordering::Acquire))
}

extern "win64" fn wintrust_calc_hash(
    _file: u64,
    hash_len: *mut u32,
    hash_out: *mut u8,
    _flags: u32,
) -> i32 {
    if !STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        return 0;
    }
    if !hash_len.is_null() {
        // SAFETY: `hash_len` sudah dicek non-null dan valid dibaca/ditulis 4 byte oleh ABI Win64.
        let cap = unsafe { hash_len.read() };
        // SAFETY: `hash_len` sudah dicek non-null dan valid ditulis 4 byte oleh ABI Win64.
        unsafe { hash_len.write(20) };
        if !hash_out.is_null() {
            if cap < 20 {
                return 0;
            }
            // SAFETY: `hash_out` writable 20 byte.
            unsafe { core::ptr::write_bytes(hash_out, 0xAA, 20) };
        }
    }
    1
}

extern "win64" fn wintrust_win_verify_trust(_hwnd: u64, _action_guid: u64, _data: u64) -> u32 {
    if STUB_WINTRUST_ENABLED.load(Ordering::Acquire) {
        0 // ERROR_SUCCESS
    } else {
        0x800B_0100 // TRUST_E_NOSIGNATURE
    }
}

define_traced_stub!(wt_stub_signer, "wintrust.dll", "WTHelperGetProvSignerFromChain", StubReturnKind::Zero);
define_traced_stub!(wt_stub_prov_data, "wintrust.dll", "WTHelperProvDataFromStateData", StubReturnKind::Zero);

/// resolve_wintrust_symbol - Resolver modul builtin `wintrust.dll` (9 simbol).
pub fn resolve_wintrust_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CryptCATAdminEnumCatalogFromHash" => (wintrust_enum_catalog_from_hash as *const ()).addr(),
        "CryptCATAdminReleaseCatalogContext" => (wintrust_release_catalog_context as *const ()).addr(),
        "CryptCATCatalogInfoFromContext" => (wintrust_catalog_info_from_context as *const ()).addr(),
        "CryptCATAdminAcquireContext" => (wintrust_acquire_context as *const ()).addr(),
        "CryptCATAdminReleaseContext" => (wintrust_release_context as *const ()).addr(),
        "CryptCATAdminCalcHashFromFileHandle" => (wintrust_calc_hash as *const ()).addr(),
        "WTHelperGetProvSignerFromChain" => (wt_stub_signer as *const ()).addr(),
        "WTHelperProvDataFromStateData" => (wt_stub_prov_data as *const ()).addr(),
        "WinVerifyTrust" => (wintrust_win_verify_trust as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbols::SymbolRegistry;

    use super::*;

    #[test]
    fn crypt32_loads_system_ca_bundle_and_wintrust_honors_opt_in_flag() {
        let registry = SymbolRegistry::net_media();
        for entry in registry.entries() {
            if entry.library == "crypt32.dll" {
                assert!(
                    resolve_crypt32_symbol(SymbolLookup::Name(entry.name)).is_some(),
                    "missing crypt32.dll!{}",
                    entry.name
                );
            } else if entry.library == "wintrust.dll" {
                assert!(
                    resolve_wintrust_symbol(SymbolLookup::Name(entry.name)).is_some(),
                    "missing wintrust.dll!{}",
                    entry.name
                );
            }
        }
        let certs = load_system_ca_der_certs();
        assert!(!certs.is_empty(), "expected system CA certificates loaded");

        set_stub_wintrust_enabled(false);
        assert_eq!(
            wintrust_enum_catalog_from_hash(0, core::ptr::null(), 0, 0, core::ptr::null_mut()),
            0
        );
        set_stub_wintrust_enabled(true);
        assert_eq!(
            wintrust_enum_catalog_from_hash(0, core::ptr::null(), 0, 0, core::ptr::null_mut()),
            1
        );
        let mut info = CatalogInfoLayout::default();
        assert_eq!(wintrust_catalog_info_from_context(1, &mut info, 0), 1);
        assert_ne!(info.wsz_catalog_file[0], 0);
        assert_eq!(wintrust_release_catalog_context(0, 1, 0), 1);
        set_stub_wintrust_enabled(false);
    }

    #[test]
    fn crypt32_cert_context_survives_cert_close_store_and_chain_policy_checks_size() {
        let store = crypt32_open_store(0, 0, 0, 0, 0);
        assert_ne!(store, 0);
        let dummy_der = [0x30u8, 0x03, 0x02, 0x01, 0x05];
        assert_eq!(
            crypt32_add_encoded_cert(store, 1, dummy_der.as_ptr(), 5, 0, core::ptr::null_mut()),
            1
        );
        let ctx = crypt32_enum_certs_in_store(store, core::ptr::null());
        assert!(!ctx.is_null());
        // Tutup store terlebih dahulu — `ctx->pb_cert_encoded` WAJIB tetap valid!
        assert_eq!(crypt32_close_store(store, 0), 1);
        // SAFETY: `ctx` masih dimiliki pemanggil sampai `CertFreeCertificateContext`.
        let slice = unsafe {
            core::slice::from_raw_parts((*ctx).pb_cert_encoded, (*ctx).cb_cert_encoded as usize)
        };
        assert_eq!(slice, &dummy_der);

        let mut chain_ptr = 0u64;
        let _ = crypt32_get_cert_chain(0, ctx, 0, 0, 0, 0, 0, &mut chain_ptr);
        assert_ne!(chain_ptr, 0);
        // cbSize = 4 (< 8) tidak boleh menulis ke offset +4
        let mut tiny = [0xFFu8; 8];
        tiny[0..4].copy_from_slice(&4u32.to_le_bytes());
        assert_eq!(crypt32_verify_chain_policy(0, chain_ptr, 0, tiny.as_mut_ptr()), 1);
        assert_eq!(&tiny[4..8], &[0xFF; 4]);
        crypt32_free_cert_chain(chain_ptr);
        assert_eq!(crypt32_free_cert_ctx(ctx), 1);

        // wintrust_calc_hash harus gagal jika hash_out non-null dan cap < 20
        set_stub_wintrust_enabled(true);
        let mut len = 8u32;
        let mut small_buf = [0u8; 8];
        assert_eq!(wintrust_calc_hash(0, &mut len, small_buf.as_mut_ptr(), 0), 0);
        set_stub_wintrust_enabled(false);
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(tag);
        if content.len() < 128 {
            out.push(u8::try_from(content.len()).unwrap_or(0));
        } else {
            let len_bytes = content.len().to_be_bytes();
            let first_nz = len_bytes.iter().position(|&b| b != 0).unwrap_or(len_bytes.len() - 1);
            let n = len_bytes.len() - first_nz;
            out.push(0x80 | u8::try_from(n).unwrap_or(1));
            out.extend_from_slice(&len_bytes[first_nz..]);
        }
        out.extend_from_slice(content);
        out
    }

    fn build_synthetic_x509_der(cn: &[u8], serial: &[u8]) -> Vec<u8> {
        // OID 2.5.4.3 (CN)
        let oid_cn = der_tlv(0x06, &[0x55, 0x04, 0x03]);
        let val_cn = der_tlv(0x0C, cn); // UTF8String
        let mut atv = Vec::new();
        atv.extend_from_slice(&oid_cn);
        atv.extend_from_slice(&val_cn);
        let rdn = der_tlv(0x31, &der_tlv(0x30, &atv));
        let name = der_tlv(0x30, &rdn);
        let version = der_tlv(0xA0, &der_tlv(0x02, &[2]));
        let serial_tlv = der_tlv(0x02, serial);
        let alg_id = der_tlv(0x30, &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]));
        let validity = der_tlv(0x30, &[]);
        let spki = der_tlv(0x30, &[]);
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&version);
        tbs_body.extend_from_slice(&serial_tlv);
        tbs_body.extend_from_slice(&alg_id);
        tbs_body.extend_from_slice(&name); // issuer
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&name); // subject
        tbs_body.extend_from_slice(&spki);
        let tbs = der_tlv(0x30, &tbs_body);
        let sig_bits = der_tlv(0x03, &[0x00, 0xAA]);
        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs);
        cert_body.extend_from_slice(&alg_id);
        cert_body.extend_from_slice(&sig_bits);
        der_tlv(0x30, &cert_body)
    }

    fn build_synthetic_pkcs7_der(cert_der: &[u8]) -> Vec<u8> {
        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&der_tlv(0x02, &[1])); // version
        sd_body.extend_from_slice(&der_tlv(0x31, &[])); // digestAlgorithms
        sd_body.extend_from_slice(&der_tlv(0x30, &[])); // encapContentInfo
        sd_body.extend_from_slice(&der_tlv(0xA0, cert_der)); // [0] certificates
        sd_body.extend_from_slice(&der_tlv(0x31, &[])); // signerInfos
        let signed_data = der_tlv(0x30, &sd_body);
        let oid_sd = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]);
        let explicit_sd = der_tlv(0xA0, &signed_data);
        let mut ci_body = Vec::new();
        ci_body.extend_from_slice(&oid_sd);
        ci_body.extend_from_slice(&explicit_sd);
        der_tlv(0x30, &ci_body)
    }

    struct RecordingVerifier;
    static VERIFIER_INTERMEDIATE_COUNT: core::sync::atomic::AtomicUsize =
        core::sync::atomic::AtomicUsize::new(0);

    impl CryptoVerifier for RecordingVerifier {
        fn verify_der_chain(&self, _leaf_der: &[u8], _roots_der: &[Vec<u8>]) -> bool {
            false
        }

        fn verify_der_chain_with_intermediates(
            &self,
            _leaf_der: &[u8],
            intermediates_der: &[Vec<u8>],
            _roots_der: &[Vec<u8>],
        ) -> bool {
            VERIFIER_INTERMEDIATE_COUNT.store(intermediates_der.len(), Ordering::Release);
            !intermediates_der.is_empty()
        }
    }

    static RECORDING_VERIFIER: RecordingVerifier = RecordingVerifier;
    static VERIFIER_TEST_LOCK: FutexLock<()> = FutexLock::new(());

    #[test]
    fn crypt32_authenticode_der_parser_intermediates_collection_and_wintrust_verify() {
        let _verifier_guard = VERIFIER_TEST_LOCK.lock();
        let leaf_der = build_synthetic_x509_der(b"Test Signer Corp", &[0x01, 0x02, 0x03]);
        let inter_der = build_synthetic_x509_der(b"Intermediate CA", &[0x09, 0x0A]);
        let pkcs7 = build_synthetic_pkcs7_der(&leaf_der);

        // 1. CryptQueryObject(BLOB) + CryptMsgGetParam(CMSG_SIGNER_INFO_PARAM) + CertFindCertificateInStore + CertGetNameStringW/A
        #[repr(C)]
        struct CryptoBlob {
            cb: u32,
            pad: u32,
            pb: *const u8,
        }
        let blob = CryptoBlob {
            cb: u32::try_from(pkcs7.len()).unwrap_or(0),
            pad: 0,
            pb: pkcs7.as_ptr(),
        };
        let mut h_store = 0u64;
        let mut h_msg = 0u64;
        let mut enc_type = 0u32;
        let mut content_type = 0u32;
        let mut format_type = 0u32;
        let ok_query = crypt32_query_object(
            2, // CERT_QUERY_OBJECT_BLOB
            core::ptr::from_ref(&blob).cast::<u8>(),
            0xFFFF,
            0xFFFF,
            0,
            &mut enc_type,
            &mut content_type,
            &mut format_type,
            &mut h_store,
            &mut h_msg,
            core::ptr::null_mut(),
        );
        assert_eq!(ok_query, 1);
        assert_ne!(h_store, 0);
        assert_ne!(h_msg, 0);

        let mut signer_len = 0u32;
        assert_eq!(crypt32_msg_get_param(h_msg, 6, 0, core::ptr::null_mut(), &mut signer_len), 1);
        assert!(signer_len >= 120);
        let mut signer_buf = alloc::vec![0u8; usize::try_from(signer_len).unwrap_or(256)];
        assert_eq!(
            crypt32_msg_get_param(h_msg, 6, 0, signer_buf.as_mut_ptr(), &mut signer_len),
            1
        );

        // Bangun `CERT_INFO` standar Win64 (208 byte): SerialNumber @8, Issuer @48,
        // dan isi `SignatureAlgorithm` (@24 pszObjId, @32 Parameters.cbData=2) dengan nilai
        // non-zero agar probing offset 24 yang salah langsung tertangkap.
        let mut cert_info = [0u8; 208];
        // Salin SerialNumber dari `CMSG_SIGNER_INFO` (@24..40) ke `CERT_INFO.SerialNumber` (@8..24).
        cert_info[8..24].copy_from_slice(&signer_buf[24..40]);
        // Salin Issuer dari `CMSG_SIGNER_INFO` (@8..24) ke `CERT_INFO.Issuer` (@48..64).
        cert_info[48..64].copy_from_slice(&signer_buf[8..24]);
        // Isi `CERT_INFO.SignatureAlgorithm`: pszObjId @24 = non-zero, Parameters.cbData @32 = 2 (bukan pointer valid!).
        cert_info[24..32].copy_from_slice(&0x0000_0000_0000_0004u64.to_le_bytes());
        cert_info[32..40].copy_from_slice(&2u64.to_le_bytes());

        let found_ctx = crypt32_find_cert_in_store(
            h_store,
            1,
            0,
            0x000B_0000, // CERT_FIND_SUBJECT_CERT
            cert_info.as_ptr(),
            core::ptr::null(),
        );
        assert!(!found_ctx.is_null());

        // Serial tidak cocok dan find_type tidak didukung wajib mengembalikan NULL (bukan leaf fallback).
        let wrong_serial = [0xFFu8; 4];
        let mut wrong_ci = cert_info;
        wrong_ci[8..12].copy_from_slice(&4u32.to_le_bytes());
        wrong_ci[16..24]
            .copy_from_slice(&u64::try_from(wrong_serial.as_ptr().addr()).unwrap_or(0).to_le_bytes());
        assert!(
            crypt32_find_cert_in_store(
                h_store,
                1,
                0,
                0x000B_0000,
                wrong_ci.as_ptr(),
                core::ptr::null()
            )
            .is_null(),
            "non-matching CERT_FIND_SUBJECT_CERT must return NULL"
        );
        assert!(
            crypt32_find_cert_in_store(
                h_store,
                1,
                0,
                0xDEAD_BEEF,
                cert_info.as_ptr(),
                core::ptr::null()
            )
            .is_null(),
            "unsupported find_type must return NULL"
        );

        let mut name_w = [0u16; 64];
        let n_w = crypt32_get_name_string_w(found_ctx, 4, 0, 0, name_w.as_mut_ptr(), 64);
        assert!(n_w > 1);
        let utf8_w = windows_runtime::core::unicode::utf16le_to_utf8(
            &name_w[..usize::try_from(n_w - 1).unwrap_or(0)],
        );
        assert_eq!(core::str::from_utf8(&utf8_w).ok(), Some("Test Signer Corp"));

        let mut name_a = [0u8; 64];
        let n_a = crypt32_get_name_string_a(found_ctx, 4, 0, 0, name_a.as_mut_ptr(), 64);
        assert!(n_a > 1);
        assert_eq!(&name_a[..usize::try_from(n_a - 1).unwrap_or(0)], b"Test Signer Corp");

        assert_eq!(crypt32_free_cert_ctx(found_ctx), 1);
        assert_eq!(crypt32_msg_close(h_msg), 1);
        assert_eq!(crypt32_close_store(h_store, 0), 1);

        // 2. CertOpenStore(10) memuat CA sistem, CertAddEncodedCertificateToStore mengisi ctx_out,
        // CertAddStoreToCollection menggabungkan store, dan CertGetCertificateChain mengirim intermediates.
        let sys_store = crypt32_open_store(10, 0, 0, 0, 0);
        let first_sys = crypt32_enum_certs_in_store(sys_store, core::ptr::null());
        assert!(!first_sys.is_null());
        assert_eq!(crypt32_free_cert_ctx(first_sys), 1);
        assert_eq!(crypt32_close_store(sys_store, 0), 1);

        let leaf_store = crypt32_open_store(2, 0, 0, 0, 0);
        let inter_store = crypt32_open_store(2, 0, 0, 0, 0);
        let coll_store = crypt32_open_store(11, 0, 0, 0, 0);
        let mut leaf_ctx_raw = 0u64;
        assert_eq!(
            crypt32_add_encoded_cert(
                leaf_store,
                1,
                leaf_der.as_ptr(),
                u32::try_from(leaf_der.len()).unwrap_or(0),
                0,
                &mut leaf_ctx_raw
            ),
            1
        );
        assert_ne!(leaf_ctx_raw, 0);
        assert_eq!(
            crypt32_add_encoded_cert(
                inter_store,
                1,
                inter_der.as_ptr(),
                u32::try_from(inter_der.len()).unwrap_or(0),
                0,
                core::ptr::null_mut()
            ),
            1
        );
        assert_eq!(crypt32_add_store_to_collection(coll_store, inter_store, 0, 0), 1);

        VERIFIER_INTERMEDIATE_COUNT.store(0, Ordering::Release);
        set_crypto_verifier(Some(&RECORDING_VERIFIER));
        let mut chain_out = 0u64;
        let leaf_ctx_ptr = core::ptr::with_exposed_provenance::<CertContextLayout>(
            usize::try_from(leaf_ctx_raw).unwrap_or(0),
        );
        assert_eq!(
            crypt32_get_cert_chain(0, leaf_ctx_ptr, 0, coll_store, 0, 0, 0, &mut chain_out),
            1
        );
        assert_eq!(VERIFIER_INTERMEDIATE_COUNT.load(Ordering::Acquire), 1);
        set_crypto_verifier(None);
        crypt32_free_cert_chain(chain_out);
        assert_eq!(crypt32_free_cert_ctx(leaf_ctx_ptr), 1);
        assert_eq!(crypt32_close_store(leaf_store, 0), 1);
        assert_eq!(crypt32_close_store(inter_store, 0), 1);
        assert_eq!(crypt32_close_store(coll_store, 0), 1);

        // 3. WinVerifyTrust menghormati STUB_WINTRUST=1.
        set_stub_wintrust_enabled(false);
        assert_eq!(wintrust_win_verify_trust(0, 0, 0), 0x800B_0100);
        set_stub_wintrust_enabled(true);
        assert_eq!(wintrust_win_verify_trust(0, 0, 0), 0);
        set_stub_wintrust_enabled(false);
    }

    #[test]
    fn crypt32_cert_context_has_valid_cert_info_and_populated_chain_elements() {
        let store = crypt32_open_store(2, 0, 0, 0, 0);
        assert_ne!(store, 0);
        let der = [0x30u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let mut ctx_raw = 0u64;
        assert_eq!(
            crypt32_add_encoded_cert(
                store,
                1,
                der.as_ptr(),
                u32::try_from(der.len()).unwrap_or(0),
                4,
                &mut ctx_raw,
            ),
            1
        );
        assert_ne!(ctx_raw, 0);
        let ctx_ptr = core::ptr::with_exposed_provenance::<CertContextLayout>(
            usize::try_from(ctx_raw).unwrap_or(0),
        );
        // SAFETY: `ctx_ptr` dikembalikan oleh `crypt32_add_encoded_cert`.
        unsafe {
            assert!(!(*ctx_ptr).p_cert_info.is_null(), "pCertInfo wajib non-null");
            let c_ext = (*ctx_ptr).p_cert_info.add(0xC0).cast::<u32>().read_unaligned();
            let rg_ext = (*ctx_ptr).p_cert_info.add(0xC8).cast::<u64>().read_unaligned();
            assert_eq!(c_ext, 0);
            assert_eq!(rg_ext, 0);
        }

        let mut chain_raw = 0u64;
        assert_eq!(crypt32_get_cert_chain(0, ctx_ptr, 0, store, 0, 0, 0, &mut chain_raw), 1);
        assert_ne!(chain_raw, 0);
        let chain_ptr =
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(chain_raw).unwrap_or(0));
        // SAFETY: `chain_ptr` menunjuk `CERT_CHAIN_CONTEXT` Windows x64 (56 byte).
        unsafe {
            let cb_size = chain_ptr.cast::<u32>().read_unaligned();
            let c_chain = chain_ptr.add(12).cast::<u32>().read_unaligned();
            let rgp_chain = chain_ptr.add(16).cast::<*const *const u8>().read_unaligned();
            assert_eq!(cb_size, 56);
            assert_eq!(c_chain, 1);
            assert!(!rgp_chain.is_null());
            let simple = *rgp_chain;
            assert!(!simple.is_null());
            let c_elem = simple.add(12).cast::<u32>().read_unaligned();
            let rgp_elem = simple.add(16).cast::<*const *const u8>().read_unaligned();
            assert_eq!(c_elem, 1);
            assert!(!rgp_elem.is_null());
            let elem0 = *rgp_elem;
            assert!(!elem0.is_null());
            let elem_ctx = elem0.add(8).cast::<*const CertContextLayout>().read_unaligned();
            assert!(!elem_ctx.is_null());
            assert_eq!((*elem_ctx).cb_cert_encoded, u32::try_from(der.len()).unwrap_or(0));
        }

        crypt32_free_cert_chain(chain_raw);
        assert_eq!(crypt32_free_cert_ctx(ctx_ptr), 1);
        assert_eq!(crypt32_close_store(store, 0), 1);
    }

    #[test]
    fn crypt32_deferred_close_store_preserves_intermediates_and_populates_oid_ptrs() {
        let _verifier_guard = VERIFIER_TEST_LOCK.lock();

        // Edge case: store kosong langsung dibuang saat CertCloseStore dan handle 0 aman.
        assert_eq!(crypt32_close_store(0, 0), 1);
        let empty_store = crypt32_open_store(2, 0, 0, 0x4, 0);
        assert_ne!(empty_store, 0);
        assert_eq!(crypt32_close_store(empty_store, 0), 1);
        assert!(
            !CERT_STORES.lock().iter().any(|s| s.handle == empty_store),
            "empty store without live contexts must be removed immediately"
        );

        // Happy path Chromium `CreateCertContextWithCertStore`:
        // CertOpenStore(CERT_STORE_PROV_MEMORY=2, CERT_STORE_DEFER_CLOSE_UNTIL_LAST_FREE_FLAG=0x4)
        // -> add leaf (&leaf_ctx) + add intermediate (NULL) -> CertCloseStore(store) SEBELUM CertGetCertificateChain!
        let store = crypt32_open_store(2, 0, 0, 0x4, 0);
        assert_ne!(store, 0);
        let leaf_der = build_synthetic_x509_der(b"Leaf Host", &[0x11, 0x22]);
        let inter_der = build_synthetic_x509_der(b"Intermediate Host CA", &[0x33, 0x44]);

        let mut leaf_ctx_raw = 0u64;
        assert_eq!(
            crypt32_add_encoded_cert(
                store,
                1,
                leaf_der.as_ptr(),
                u32::try_from(leaf_der.len()).unwrap_or(0),
                4,
                &mut leaf_ctx_raw,
            ),
            1
        );
        assert_ne!(leaf_ctx_raw, 0);
        assert_eq!(
            crypt32_add_encoded_cert(
                store,
                1,
                inter_der.as_ptr(),
                u32::try_from(inter_der.len()).unwrap_or(0),
                4,
                core::ptr::null_mut(),
            ),
            1
        );
        // Chromium menutup store segera setelah memasukkan leaf + intermediates.
        assert_eq!(crypt32_close_store(store, 0), 1);

        let leaf_ctx_ptr = core::ptr::with_exposed_provenance::<CertContextLayout>(
            usize::try_from(leaf_ctx_raw).unwrap_or(0),
        );
        // SAFETY: `leaf_ctx_ptr` dikembalikan oleh `crypt32_add_encoded_cert` dan masih hidup.
        let h_store_from_ctx = unsafe { (*leaf_ctx_ptr).h_cert_store };
        assert_eq!(h_store_from_ctx, store);

        VERIFIER_INTERMEDIATE_COUNT.store(0, Ordering::Release);
        set_crypto_verifier(Some(&RECORDING_VERIFIER));
        let mut chain_raw = 0u64;
        assert_eq!(
            crypt32_get_cert_chain(
                0,
                leaf_ctx_ptr,
                0,
                h_store_from_ctx,
                0,
                0,
                0,
                &mut chain_raw,
            ),
            1
        );
        let inter_seen = VERIFIER_INTERMEDIATE_COUNT.load(Ordering::Acquire);
        set_crypto_verifier(None);
        assert_eq!(
            inter_seen, 1,
            "deferred CertCloseStore must keep intermediates alive for CertGetCertificateChain"
        );
        assert_ne!(chain_raw, 0);

        let chain_ptr =
            core::ptr::with_exposed_provenance::<u8>(usize::try_from(chain_raw).unwrap_or(0));
        // SAFETY: `chain_ptr` menunjuk `CERT_CHAIN_CONTEXT` valid dengan `c_chain == 1`.
        unsafe {
            let err_status = chain_ptr.add(4).cast::<u32>().read_unaligned();
            assert_eq!(err_status, 0, "verified chain must report dwErrorStatus == 0");
            let rgp_chain = chain_ptr.add(16).cast::<*const *const u8>().read_unaligned();
            let simple = *rgp_chain;
            let c_elem = simple.add(12).cast::<u32>().read_unaligned();
            assert_eq!(c_elem, 2, "chain must include leaf + intermediate elements");
            let rgp_elem = simple.add(16).cast::<*const *const u8>().read_unaligned();
            for idx in 0..2usize {
                let elem = *rgp_elem.add(idx);
                let elem_ctx = elem.add(8).cast::<*const CertContextLayout>().read_unaligned();
                assert!(!elem_ctx.is_null());
                let p_info = (*elem_ctx).p_cert_info;
                assert!(!p_info.is_null());
                let sig_oid = p_info.add(0x18).cast::<*const u8>().read_unaligned();
                let spki_oid = p_info.add(0x60).cast::<*const u8>().read_unaligned();
                assert!(!sig_oid.is_null(), "CERT_INFO.SignatureAlgorithm.pszObjId @0x18 must be non-null");
                assert!(
                    !spki_oid.is_null(),
                    "CERT_INFO.SubjectPublicKeyInfo.Algorithm.pszObjId @0x60 must be non-null"
                );
                assert_eq!(*sig_oid, b'1', "SignatureAlgorithm OID must start with ASCII '1'");
                assert_eq!(*spki_oid, b'1', "SubjectPublicKeyInfo OID must start with ASCII '1'");
            }
        }

        // Selama `leaf_ctx_ptr` belum dibebaskan, store tertutup masih dipertahankan.
        crypt32_free_cert_chain(chain_raw);
        assert!(
            CERT_STORES.lock().iter().any(|s| s.handle == store),
            "closed store must stay alive until the last referencing CERT_CONTEXT is freed"
        );
        // Setelah `leaf_ctx_ptr` dibebaskan, store tertutup otomatis dibersihkan (GC).
        assert_eq!(crypt32_free_cert_ctx(leaf_ctx_ptr), 1);
        assert!(
            !CERT_STORES.lock().iter().any(|s| s.handle == store),
            "closed store must be garbage-collected once its last CERT_CONTEXT is freed"
        );
    }
}
