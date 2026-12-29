// Copyright (c) budicuy by dolphin developer 2026
//! Builtin `crypt32.dll` (24 simbol + CA bundle Linux + `CryptoVerifier`) & `wintrust.dll` (`STUB_WINTRUST=1`).

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::cert_pem::parse_pem_certificates;
use windows_runtime::nt_types::ModuleHandle;
use windows_runtime::unicode::utf8_to_utf16le;

use crate::define_traced_stub;
use crate::sync_primitives::FutexLock;
use crate::syscall::{FileDescriptor, O_CLOEXEC, O_RDONLY, sys_close, sys_fstat_size, sys_openat, sys_read};
use crate::traced_stub::StubReturnKind;

/// Handle sintetis modul builtin `crypt32.dll`.
pub const BUILTIN_CRYPT32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000B);
/// Handle sintetis modul builtin `wintrust.dll`.
pub const BUILTIN_WINTRUST_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000C);

/// CryptoVerifier - Hook verifikasi rantai X.509 opsional (diinjeksi `wayland-runner` via `libcrypto`).
pub trait CryptoVerifier: Send + Sync {
    /// verify_der_chain - Memvalidasi sertifikat leaf DER terhadap root CA DER sistem.
    fn verify_der_chain(&self, leaf_der: &[u8], roots_der: &[Vec<u8>]) -> bool;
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

struct CertStoreState {
    handle: u64,
    certs: Vec<Arc<[u8]>>,
}

static CERT_STORES: FutexLock<Vec<CertStoreState>> = FutexLock::new(Vec::new());

extern "win64" fn crypt32_open_system_store_w(_prov: u64, _name: *const u16) -> u64 {
    let handle = NEXT_STORE_HANDLE.fetch_add(1, Ordering::Relaxed);
    let certs = cached_system_ca_arcs();
    CERT_STORES.lock().push(CertStoreState { handle, certs });
    handle
}

extern "win64" fn crypt32_open_system_store_a(_prov: u64, _name: *const u8) -> u64 {
    crypt32_open_system_store_w(0, core::ptr::null())
}

extern "win64" fn crypt32_open_store(
    _provider: u64,
    _encoding: u32,
    _crypt_prov: u64,
    _flags: u32,
    _para: u64,
) -> u64 {
    let handle = NEXT_STORE_HANDLE.fetch_add(1, Ordering::Relaxed);
    CERT_STORES.lock().push(CertStoreState {
        handle,
        certs: Vec::new(),
    });
    handle
}

extern "win64" fn crypt32_close_store(store: u64, _flags: u32) -> i32 {
    CERT_STORES.lock().retain(|s| s.handle != store);
    1
}

extern "win64" fn crypt32_add_encoded_cert(
    store: u64,
    _encoding: u32,
    pb_encoded: *const u8,
    cb_encoded: u32,
    _disp: u32,
    _ctx_out: *mut u64,
) -> i32 {
    if pb_encoded.is_null() || cb_encoded == 0 {
        return 0;
    }
    let len = usize::try_from(cb_encoded).unwrap_or(0);
    // SAFETY: `pb_encoded` readable sepanjang `len` byte.
    let slice = unsafe { core::slice::from_raw_parts(pb_encoded, len) };
    let mut stores = CERT_STORES.lock();
    let Some(st) = stores.iter_mut().find(|s| s.handle == store) else {
        return 0;
    };
    st.certs.push(Arc::<[u8]>::from(slice));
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

struct CertContextAlloc {
    ctx: CertContextLayout,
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

#[repr(C)]
struct MinimalCertChainContext {
    cb_size: u32,
    dw_error_status: u32,
    dw_info_status: u32,
    c_chain: u32,
}

const _: () = assert!(core::mem::size_of::<MinimalCertChainContext>() == 16);

struct ChainContextPtr(core::ptr::NonNull<MinimalCertChainContext>);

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
        let entry = unsafe { ctxs[pos].0.as_mut() };
        let next = entry.index.saturating_add(1);
        // Kontrak Win32: `CertEnumCertificatesInStore` membebaskan `pPrevCertContext`.
        if entry.refs <= 1 {
            let removed = ctxs.swap_remove(pos);
            // SAFETY: `removed.0` berasal dari `Box::into_raw` dan refcount mencapai 0.
            unsafe { drop(alloc::boxed::Box::from_raw(removed.0.as_ptr())) };
        } else {
            entry.refs -= 1;
        }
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
    let der_ptr = cert_arc.as_ptr();
    let der_len = u32::try_from(cert_arc.len()).unwrap_or(0);
    let raw = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(CertContextAlloc {
        ctx: CertContextLayout {
            dw_cert_encoding_type: 1, // X509_ASN_ENCODING
            padding0: 0,
            pb_cert_encoded: der_ptr,
            cb_cert_encoded: der_len,
            padding1: 0,
            p_cert_info: core::ptr::null_mut(),
            h_cert_store: store,
        },
        _der_owner: cert_arc,
        index: next_idx,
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
        // SAFETY: `ctxs[pos].0` valid dan dimiliki eksklusif di bawah lock.
        let entry = unsafe { ctxs[pos].0.as_mut() };
        if entry.refs <= 1 {
            let removed = ctxs.swap_remove(pos);
            // SAFETY: `removed.0` berasal dari `Box::into_raw` dan refcount mencapai 0.
            unsafe { drop(alloc::boxed::Box::from_raw(removed.0.as_ptr())) };
        } else {
            entry.refs -= 1;
        }
    }
    1
}

extern "win64" fn crypt32_get_cert_chain(
    _engine: u64,
    ctx: *const CertContextLayout,
    _time: u64,
    _additional: u64,
    _para: u64,
    _flags: u32,
    _res: u64,
    chain_out: *mut u64,
) -> i32 {
    let verified = if !ctx.is_null() {
        // SAFETY: `ctx` menunjuk `CertContextLayout` valid yang dihasilkan store.
        let (pb, cb) = unsafe { ((*ctx).pb_cert_encoded, (*ctx).cb_cert_encoded) };
        if !pb.is_null() && cb > 0 {
            let len = usize::try_from(cb).unwrap_or(0);
            // SAFETY: `pb` valid sepanjang `len` byte.
            let leaf = unsafe { core::slice::from_raw_parts(pb, len) };
            let verifier = *CRYPTO_VERIFIER.lock();
            if let Some(v) = verifier {
                let roots: Vec<Vec<u8>> = cached_system_ca_arcs()
                    .into_iter()
                    .map(|arc| arc.to_vec())
                    .collect();
                v.verify_der_chain(leaf, &roots)
            } else {
                false
            }
        } else {
            false
        }
    } else {
        false
    };
    if !chain_out.is_null() {
        let chain_ptr = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(MinimalCertChainContext {
            cb_size: 16,
            dw_error_status: if verified { 0 } else { 0x0000_0020 }, // CERT_TRUST_IS_UNTRUSTED_ROOT
            dw_info_status: 0,
            c_chain: 0,
        }));
        if let Some(nn) = core::ptr::NonNull::new(chain_ptr) {
            CERT_CHAINS.lock().push(ChainContextPtr(nn));
            // SAFETY: `chain_out` non-null writable 8 byte.
            unsafe { chain_out.write(u64::try_from(chain_ptr.addr()).unwrap_or(0)) };
        }
    }
    i32::from(verified)
}

extern "win64" fn crypt32_free_cert_chain(chain_ctx: u64) {
    if chain_ctx == 0 {
        return;
    }
    let Ok(addr) = usize::try_from(chain_ctx) else {
        return;
    };
    let mut chains = CERT_CHAINS.lock();
    if let Some(pos) = chains.iter().position(|c| c.0.as_ptr().addr() == addr) {
        let removed = chains.swap_remove(pos);
        // SAFETY: `removed.0` berasal dari `Box::into_raw` dan dimiliki eksklusif.
        unsafe { drop(alloc::boxed::Box::from_raw(removed.0.as_ptr())) };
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
                Some(unsafe { c.0.as_ref().dw_error_status == 0 })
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

define_traced_stub!(c32_stub_find, "crypt32.dll", "CertFindCertificateInStore", StubReturnKind::Zero);
define_traced_stub!(c32_stub_prop, "crypt32.dll", "CertGetCertificateContextProperty", StubReturnKind::Zero);
define_traced_stub!(c32_stub_eku, "crypt32.dll", "CertGetEnhancedKeyUsage", StubReturnKind::Zero);
define_traced_stub!(c32_stub_iku, "crypt32.dll", "CertGetIntendedKeyUsage", StubReturnKind::Zero);
define_traced_stub!(c32_stub_name_a, "crypt32.dll", "CertGetNameStringA", StubReturnKind::Zero);
define_traced_stub!(c32_stub_name_w, "crypt32.dll", "CertGetNameStringW", StubReturnKind::Zero);
define_traced_stub!(c32_stub_subj, "crypt32.dll", "CertGetSubjectCertificateFromStore", StubReturnKind::Zero);
define_traced_stub!(c32_stub_name_str, "crypt32.dll", "CertNameToStrW", StubReturnKind::Zero);
define_traced_stub!(c32_stub_decode, "crypt32.dll", "CryptDecodeObject", StubReturnKind::Zero);
define_traced_stub!(c32_stub_msg_close, "crypt32.dll", "CryptMsgClose", StubReturnKind::One);
define_traced_stub!(c32_stub_msg_param, "crypt32.dll", "CryptMsgGetParam", StubReturnKind::Zero);
define_traced_stub!(c32_stub_query_obj, "crypt32.dll", "CryptQueryObject", StubReturnKind::Zero);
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
        "CertFindCertificateInStore" => (c32_stub_find as *const ()).addr(),
        "CertFreeCertificateChain" => (crypt32_free_cert_chain as *const ()).addr(),
        "CertFreeCertificateContext" => (crypt32_free_cert_ctx as *const ()).addr(),
        "CertGetCertificateContextProperty" => (c32_stub_prop as *const ()).addr(),
        "CertGetEnhancedKeyUsage" => (c32_stub_eku as *const ()).addr(),
        "CertGetIntendedKeyUsage" => (c32_stub_iku as *const ()).addr(),
        "CertGetNameStringA" => (c32_stub_name_a as *const ()).addr(),
        "CertGetNameStringW" => (c32_stub_name_w as *const ()).addr(),
        "CertGetSubjectCertificateFromStore" => (c32_stub_subj as *const ()).addr(),
        "CertNameToStrW" => (c32_stub_name_str as *const ()).addr(),
        "CertVerifyCertificateChainPolicy" => (crypt32_verify_chain_policy as *const ()).addr(),
        "CryptDecodeObject" => (c32_stub_decode as *const ()).addr(),
        "CryptMsgClose" => (c32_stub_msg_close as *const ()).addr(),
        "CryptMsgGetParam" => (c32_stub_msg_param as *const ()).addr(),
        "CryptQueryObject" => (c32_stub_query_obj as *const ()).addr(),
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

define_traced_stub!(wt_stub_signer, "wintrust.dll", "WTHelperGetProvSignerFromChain", StubReturnKind::Zero);
define_traced_stub!(wt_stub_prov_data, "wintrust.dll", "WTHelperProvDataFromStateData", StubReturnKind::Zero);
define_traced_stub!(wt_stub_verify_trust, "wintrust.dll", "WinVerifyTrust", StubReturnKind::Hresult(0x800B_0100));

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
        "WinVerifyTrust" => (wt_stub_verify_trust as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use portable_executable::SymbolLookup;
    use windows_runtime::symbol_registry::SymbolRegistry;

    use super::*;

    #[test]
    fn crypt32_loads_system_ca_bundle_and_wintrust_honors_opt_in_flag() {
        let registry = SymbolRegistry::wave_three_b();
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
}
