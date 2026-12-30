// Copyright (c) budicuy by dolphin developer 2026
//! Trait `CryptoProvider` (`#![no_std]`) dan state-machine 11 API `bcrypt.dll` Wave 4C.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use portable_executable::VirtualAddress;
use smallvec::SmallVec;
use windows_runtime::net_crypto::crypto_types::{
    BCRYPT_ALG_HANDLE_HMAC_FLAG, BCRYPT_ALG_HANDLE_TAG, BCRYPT_BLOCK_PADDING,
    BCRYPT_HASH_HANDLE_TAG, BCRYPT_KEY_HANDLE_TAG, BCryptAlgHandle,
    BCryptAuthCipherModeInfoLayout, BCryptHashHandle, BCryptKeyHandle, CipherChainingMode,
    CryptoAlgorithm, parse_bcrypt_algorithm, parse_bcrypt_chaining_mode,
};
use windows_runtime::core::unicode::utf16le_to_utf8;

use crate::runtime::sync_primitives::FutexLock;
use crate::win64_api::trace_named_call;

const STATUS_SUCCESS: u32 = 0x0000_0000;
const STATUS_INVALID_HANDLE: u32 = 0xC000_0008;
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_BUFFER_TOO_SMALL: u32 = 0xC000_0023;
const STATUS_NOT_SUPPORTED: u32 = 0xC000_00BB;
const STATUS_INVALID_BUFFER_SIZE: u32 = 0xC000_0206;

/// CryptoProviderError - Kesalahan pada implementasi kriptografi host (mis. OpenSSL).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CryptoProviderError {
    /// Penyedia kriptografi belum dipasang oleh runner.
    Unavailable,
    /// Algoritma atau mode chaining tidak didukung.
    UnsupportedAlgorithm,
    /// Panjang buffer output tidak mencukupi.
    BufferTooSmall,
    /// Panjang key/IV/input tidak valid.
    InvalidParameter,
    /// Panjang input cipher blok tanpa padding bukan kelipatan ukuran blok.
    InvalidBufferSize,
    /// Kegagalan internal pustaka kriptografi host.
    BackendFailure,
}

impl CryptoProviderError {
    fn to_ntstatus(self) -> u32 {
        match self {
            Self::Unavailable | Self::UnsupportedAlgorithm => STATUS_NOT_SUPPORTED,
            Self::BufferTooSmall => STATUS_BUFFER_TOO_SMALL,
            Self::InvalidParameter => STATUS_INVALID_PARAMETER,
            Self::InvalidBufferSize => STATUS_INVALID_BUFFER_SIZE,
            Self::BackendFailure => 0xC000_0001,
        }
    }
}

/// CryptoProvider - Kontrak `#![no_std]` untuk hashing, HMAC, dan enkripsi simetris AES.
pub trait CryptoProvider: Send + Sync {
    /// hash_oneshot - Menghitung digest satu kali untuk `alg` atas `data`.
    fn hash_oneshot(
        &self,
        alg: CryptoAlgorithm,
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoProviderError>;

    /// hmac_oneshot - Menghitung HMAC satu kali untuk `alg` dengan `key` atas `data`.
    fn hmac_oneshot(
        &self,
        alg: CryptoAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoProviderError>;

    /// aes_encrypt - Mengenkripsi `plaintext` dengan AES-CBC atau AES-GCM.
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
    ) -> Result<usize, CryptoProviderError>;
}

struct AlgRecord {
    handle: BCryptAlgHandle,
    algorithm: CryptoAlgorithm,
    hmac_mode: bool,
    chaining_mode: CipherChainingMode,
}

struct HashRecord {
    handle: BCryptHashHandle,
    algorithm: CryptoAlgorithm,
    hmac_mode: bool,
    key: Vec<u8>,
    data: Vec<u8>,
}

struct KeyRecord {
    handle: BCryptKeyHandle,
    chaining_mode: CipherChainingMode,
    key: Vec<u8>,
}

static CRYPTO_PROVIDER: FutexLock<Option<&'static dyn CryptoProvider>> = FutexLock::new(None);
static NEXT_ALG_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_HASH_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_KEY_ID: AtomicU64 = AtomicU64::new(1);
static ALG_TABLE: FutexLock<Vec<AlgRecord>> = FutexLock::new(Vec::new());
static HASH_TABLE: FutexLock<Vec<HashRecord>> = FutexLock::new(Vec::new());
static KEY_TABLE: FutexLock<Vec<KeyRecord>> = FutexLock::new(Vec::new());

/// set_crypto_provider - Memasang implementasi `CryptoProvider` global (dipanggil runner).
///
/// # Parameters
/// - `provider`: Referensi statis implementasi `CryptoProvider` atau `None` untuk melepas.
///
/// # Context
/// Dipanggil saat inisialisasi runner sebelum kode guest mengeksekusi `bcrypt.dll`.
pub fn set_crypto_provider(provider: Option<&'static dyn CryptoProvider>) {
    *CRYPTO_PROVIDER.lock() = provider;
}

/// compute_hash_oneshot - Menghitung hash satu kali melalui `CryptoProvider` global aktif.
///
/// # Parameters
/// - `alg`: Algoritma hash (`Sha256`, `Sha384`, `Sha512`, `Sha1`, `Md5`).
/// - `data`: Data input yang akan di-hash.
/// - `out`: Buffer output tujuan digest.
///
/// # Returns
/// `Some(written)` bila penyedia terpasang dan sukses, atau `None` bila tidak tersedia/gagal.
///
/// # Context
/// Dipakai oleh `token_crypto_wave5c` agar CryptoAPI legacy memakai backend OpenSSL yang sama.
pub(crate) fn compute_hash_oneshot(alg: CryptoAlgorithm, data: &[u8], out: &mut [u8]) -> Option<usize> {
    let provider = (*CRYPTO_PROVIDER.lock())?;
    provider.hash_oneshot(alg, data, out).ok()
}

fn read_wide_c_str_utf8(ptr: *const u16) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() {
        return None;
    }
    let mut units = SmallVec::<[u16; 64]>::new();
    for idx in 0..256usize {
        // SAFETY: Membaca string UTF-16LE null-terminated hingga batas 256 code unit.
        let unit = unsafe { ptr.add(idx).read_unaligned() };
        if unit == 0 {
            return Some(utf16le_to_utf8(&units));
        }
        units.push(unit);
    }
    None
}

fn read_wide_bytes_utf8(ptr: *const u8, byte_len: u32) -> Option<SmallVec<[u8; 256]>> {
    if ptr.is_null() || byte_len < 2 {
        return None;
    }
    let n_bytes = usize::try_from(byte_len).ok()?;
    let n_units = n_bytes / 2;
    let mut units = SmallVec::<[u16; 64]>::new();
    for idx in 0..n_units {
        // SAFETY: `idx * 2 + 1 < n_bytes` di dalam buffer input valid.
        let lo = unsafe { *ptr.add(idx * 2) };
        // SAFETY: `idx * 2 + 1 < n_bytes` di dalam buffer input valid.
        let hi = unsafe { *ptr.add(idx * 2 + 1) };
        let unit = u16::from_le_bytes([lo, hi]);
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    Some(utf16le_to_utf8(&units))
}

extern "win64" fn bcrypt_open_algorithm_provider(
    ph_algorithm: *mut u64,
    alg_id_ptr: *const u16,
    _implementation: *const u16,
    flags: u32,
) -> u32 {
    if ph_algorithm.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(alg_bytes) = read_wide_c_str_utf8(alg_id_ptr) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(alg_str) = core::str::from_utf8(&alg_bytes) else {
        return STATUS_NOT_SUPPORTED;
    };
    let Some(algorithm) = parse_bcrypt_algorithm(alg_str) else {
        return STATUS_NOT_SUPPORTED;
    };
    let hmac_mode = (flags & BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0;
    let handle = BCryptAlgHandle(BCRYPT_ALG_HANDLE_TAG | NEXT_ALG_ID.fetch_add(1, Ordering::Relaxed));
    ALG_TABLE.lock().push(AlgRecord {
        handle,
        algorithm,
        hmac_mode,
        chaining_mode: CipherChainingMode::Cbc,
    });
    // SAFETY: `ph_algorithm` telah diverifikasi non-null.
    unsafe { *ph_algorithm = handle.0 };
    trace_named_call("bcrypt.dll", "BCryptOpenAlgorithmProvider", 0);
    STATUS_SUCCESS
}

extern "win64" fn bcrypt_close_algorithm_provider(h_algorithm: u64, _flags: u32) -> u32 {
    let mut table = ALG_TABLE.lock();
    let Some(pos) = table.iter().position(|r| r.handle.0 == h_algorithm) else {
        return STATUS_INVALID_HANDLE;
    };
    table.swap_remove(pos);
    trace_named_call("bcrypt.dll", "BCryptCloseAlgorithmProvider", 0);
    STATUS_SUCCESS
}

extern "win64" fn bcrypt_get_property(
    h_object: u64,
    psz_property: *const u16,
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    _flags: u32,
) -> u32 {
    if pcb_result.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(prop_bytes) = read_wide_c_str_utf8(psz_property) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(prop) = core::str::from_utf8(&prop_bytes) else {
        return STATUS_NOT_SUPPORTED;
    };
    let alg_info = ALG_TABLE
        .lock()
        .iter()
        .find(|r| r.handle.0 == h_object)
        .map(|r| r.algorithm);
    let Some(algorithm) = alg_info else {
        return STATUS_INVALID_HANDLE;
    };
    let val: u32 = if prop.eq_ignore_ascii_case("HashDigestLength") {
        let Some(dlen) = algorithm.digest_len() else {
            return STATUS_NOT_SUPPORTED;
        };
        dlen
    } else if prop.eq_ignore_ascii_case("BlockLength") {
        algorithm.block_len()
    } else if prop.eq_ignore_ascii_case("ObjectLength") {
        256
    } else {
        return STATUS_NOT_SUPPORTED;
    };
    // SAFETY: `pcb_result` telah diverifikasi non-null.
    unsafe { *pcb_result = 4 };
    if pb_output.is_null() {
        return STATUS_SUCCESS;
    }
    if cb_output < 4 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let bytes = val.to_le_bytes();
    // SAFETY: `pb_output` memiliki kapasitas minimal 4 byte.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), pb_output, 4) };
    STATUS_SUCCESS
}

extern "win64" fn bcrypt_set_property(
    h_object: u64,
    psz_property: *const u16,
    pb_input: *const u8,
    cb_input: u32,
    _flags: u32,
) -> u32 {
    let Some(prop_bytes) = read_wide_c_str_utf8(psz_property) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(prop) = core::str::from_utf8(&prop_bytes) else {
        return STATUS_NOT_SUPPORTED;
    };
    if !prop.eq_ignore_ascii_case("ChainingMode") {
        return STATUS_NOT_SUPPORTED;
    }
    let Some(mode_bytes) = read_wide_bytes_utf8(pb_input, cb_input) else {
        return STATUS_INVALID_PARAMETER;
    };
    let Ok(mode_str) = core::str::from_utf8(&mode_bytes) else {
        return STATUS_NOT_SUPPORTED;
    };
    let Some(mode) = parse_bcrypt_chaining_mode(mode_str) else {
        return STATUS_NOT_SUPPORTED;
    };
    let mut table = ALG_TABLE.lock();
    let Some(rec) = table.iter_mut().find(|r| r.handle.0 == h_object) else {
        return STATUS_INVALID_HANDLE;
    };
    rec.chaining_mode = mode;
    STATUS_SUCCESS
}

extern "win64" fn bcrypt_create_hash(
    h_algorithm: u64,
    ph_hash: *mut u64,
    _pb_hash_object: *mut u8,
    _cb_hash_object: u32,
    pb_secret: *const u8,
    cb_secret: u32,
    _flags: u32,
) -> u32 {
    if ph_hash.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let alg_info = ALG_TABLE
        .lock()
        .iter()
        .find(|r| r.handle.0 == h_algorithm)
        .map(|r| (r.algorithm, r.hmac_mode));
    let Some((algorithm, hmac_mode)) = alg_info else {
        return STATUS_INVALID_HANDLE;
    };
    if algorithm.digest_len().is_none() {
        return STATUS_NOT_SUPPORTED;
    }
    let mut key = Vec::new();
    if !pb_secret.is_null() && cb_secret > 0 {
        let len = usize::try_from(cb_secret).unwrap_or(0);
        // SAFETY: `pb_secret` valid sepanjang `len` byte.
        let slice = unsafe { core::slice::from_raw_parts(pb_secret, len) };
        key.extend_from_slice(slice);
    }
    let handle =
        BCryptHashHandle(BCRYPT_HASH_HANDLE_TAG | NEXT_HASH_ID.fetch_add(1, Ordering::Relaxed));
    HASH_TABLE.lock().push(HashRecord {
        handle,
        algorithm,
        hmac_mode,
        key,
        data: Vec::new(),
    });
    // SAFETY: `ph_hash` telah diverifikasi non-null.
    unsafe { *ph_hash = handle.0 };
    STATUS_SUCCESS
}

extern "win64" fn bcrypt_hash_data(
    h_hash: u64,
    pb_input: *const u8,
    cb_input: u32,
    _flags: u32,
) -> u32 {
    let mut table = HASH_TABLE.lock();
    let Some(rec) = table.iter_mut().find(|r| r.handle.0 == h_hash) else {
        return STATUS_INVALID_HANDLE;
    };
    if cb_input == 0 {
        return STATUS_SUCCESS;
    }
    if pb_input.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let len = usize::try_from(cb_input).unwrap_or(0);
    // SAFETY: `pb_input` valid sepanjang `len` byte.
    let slice = unsafe { core::slice::from_raw_parts(pb_input, len) };
    rec.data.extend_from_slice(slice);
    STATUS_SUCCESS
}

extern "win64" fn bcrypt_finish_hash(
    h_hash: u64,
    pb_output: *mut u8,
    cb_output: u32,
    _flags: u32,
) -> u32 {
    if pb_output.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(provider) = *CRYPTO_PROVIDER.lock() else {
        return STATUS_NOT_SUPPORTED;
    };
    let snapshot = HASH_TABLE
        .lock()
        .iter()
        .find(|r| r.handle.0 == h_hash)
        .map(|r| (r.algorithm, r.hmac_mode, r.key.clone(), r.data.clone()));
    let Some((alg, hmac_mode, key, data)) = snapshot else {
        return STATUS_INVALID_HANDLE;
    };
    let Some(expected_len) = alg.digest_len() else {
        return STATUS_NOT_SUPPORTED;
    };
    if cb_output < expected_len {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let out_len = usize::try_from(cb_output).unwrap_or(0);
    // SAFETY: `pb_output` writable sepanjang `out_len` byte.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(pb_output, out_len) };
    let res = if hmac_mode {
        provider.hmac_oneshot(alg, &key, &data, out_slice)
    } else {
        provider.hash_oneshot(alg, &data, out_slice)
    };
    match res {
        Ok(_) => STATUS_SUCCESS,
        Err(err) => err.to_ntstatus(),
    }
}

extern "win64" fn bcrypt_destroy_hash(h_hash: u64) -> u32 {
    let mut table = HASH_TABLE.lock();
    let Some(pos) = table.iter().position(|r| r.handle.0 == h_hash) else {
        return STATUS_INVALID_HANDLE;
    };
    table.swap_remove(pos);
    STATUS_SUCCESS
}

extern "win64" fn bcrypt_generate_symmetric_key(
    h_algorithm: u64,
    ph_key: *mut u64,
    _pb_key_object: *mut u8,
    _cb_key_object: u32,
    pb_secret: *const u8,
    cb_secret: u32,
    _flags: u32,
) -> u32 {
    if ph_key.is_null() || pb_secret.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let alg_info = ALG_TABLE
        .lock()
        .iter()
        .find(|r| r.handle.0 == h_algorithm)
        .map(|r| (r.algorithm, r.chaining_mode));
    let Some((algorithm, chaining_mode)) = alg_info else {
        return STATUS_INVALID_HANDLE;
    };
    if algorithm != CryptoAlgorithm::Aes {
        return STATUS_NOT_SUPPORTED;
    }
    let len = usize::try_from(cb_secret).unwrap_or(0);
    if !matches!(len, 16 | 24 | 32) {
        return STATUS_INVALID_PARAMETER;
    }
    // SAFETY: `pb_secret` valid sepanjang `len` byte.
    let key_bytes = unsafe { core::slice::from_raw_parts(pb_secret, len) };
    let handle =
        BCryptKeyHandle(BCRYPT_KEY_HANDLE_TAG | NEXT_KEY_ID.fetch_add(1, Ordering::Relaxed));
    KEY_TABLE.lock().push(KeyRecord {
        handle,
        chaining_mode,
        key: key_bytes.to_vec(),
    });
    // SAFETY: `ph_key` telah diverifikasi non-null.
    unsafe { *ph_key = handle.0 };
    STATUS_SUCCESS
}

extern "win64" fn bcrypt_encrypt(
    h_key: u64,
    pb_input: *const u8,
    cb_input: u32,
    p_padding_info: *mut u8,
    pb_iv: *mut u8,
    cb_iv: u32,
    pb_output: *mut u8,
    cb_output: u32,
    pcb_result: *mut u32,
    flags: u32,
) -> u32 {
    if pcb_result.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let key_info = KEY_TABLE
        .lock()
        .iter()
        .find(|r| r.handle.0 == h_key)
        .map(|r| (r.chaining_mode, r.key.clone()));
    let Some((mode, key)) = key_info else {
        return STATUS_INVALID_HANDLE;
    };
    let pkcs7_pad = (flags & BCRYPT_BLOCK_PADDING) != 0;
    let in_len = usize::try_from(cb_input).unwrap_or(0);
    let required_len = match mode {
        CipherChainingMode::Cbc => {
            if pkcs7_pad {
                in_len + (16 - (in_len % 16))
            } else if in_len.is_multiple_of(16) {
                in_len
            } else {
                return STATUS_INVALID_BUFFER_SIZE;
            }
        }
        CipherChainingMode::Gcm => in_len,
    };
    let req_u32 = u32::try_from(required_len).unwrap_or(u32::MAX);
    // SAFETY: `pcb_result` telah diverifikasi non-null.
    unsafe { *pcb_result = req_u32 };
    if pb_output.is_null() {
        return STATUS_SUCCESS;
    }
    if cb_output < req_u32 {
        return STATUS_BUFFER_TOO_SMALL;
    }
    let Some(provider) = *CRYPTO_PROVIDER.lock() else {
        return STATUS_NOT_SUPPORTED;
    };
    let plaintext = if in_len == 0 || pb_input.is_null() {
        &[][..]
    } else {
        // SAFETY: `pb_input` valid sepanjang `in_len` byte.
        unsafe { core::slice::from_raw_parts(pb_input, in_len) }
    };
    let mut gcm_nonce: &[u8] = &[];
    let mut gcm_aad: &[u8] = &[];
    let mut gcm_tag_slice: Option<&mut [u8]> = None;
    let iv_slice = if !pb_iv.is_null() && cb_iv > 0 {
        let n = usize::try_from(cb_iv).unwrap_or(0);
        // SAFETY: `pb_iv` valid sepanjang `n` byte.
        unsafe { core::slice::from_raw_parts(pb_iv, n) }
    } else {
        &[][..]
    };
    if mode == CipherChainingMode::Gcm {
        if p_padding_info.is_null() {
            return STATUS_INVALID_PARAMETER;
        }
        // Baca `cb_size` (4 byte) lebih dulu sebelum mendereferensikan struct 88 byte penuh.
        // SAFETY: `p_padding_info` telah diverifikasi non-null; minimal header 4-byte `cbSize` dibaca lebih dulu.
        let cb_size = unsafe { p_padding_info.cast::<u32>().read_unaligned() };
        if cb_size < 88 {
            return STATUS_INVALID_PARAMETER;
        }
        // SAFETY: `cb_size >= 88` menjamin struct `BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO` (88 byte) lengkap.
        let info = unsafe { p_padding_info.cast::<BCryptAuthCipherModeInfoLayout>().read_unaligned() };
        if info.dw_info_version != 1 || info.pb_nonce == 0 || info.cb_nonce == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        if info.pb_nonce != 0 && info.cb_nonce > 0 {
            let n = usize::try_from(info.cb_nonce).unwrap_or(0);
            let p = core::ptr::with_exposed_provenance::<u8>(usize::try_from(info.pb_nonce).unwrap_or(0));
            // SAFETY: Pointer nonce berasal dari struct guest tervalidasi.
            gcm_nonce = unsafe { core::slice::from_raw_parts(p, n) };
        }
        if info.pb_auth_data != 0 && info.cb_auth_data > 0 {
            let n = usize::try_from(info.cb_auth_data).unwrap_or(0);
            let p = core::ptr::with_exposed_provenance::<u8>(usize::try_from(info.pb_auth_data).unwrap_or(0));
            // SAFETY: Pointer AAD berasal dari struct guest tervalidasi.
            gcm_aad = unsafe { core::slice::from_raw_parts(p, n) };
        }
        if info.pb_tag != 0 && info.cb_tag > 0 {
            let n = usize::try_from(info.cb_tag).unwrap_or(0);
            let p = core::ptr::with_exposed_provenance_mut::<u8>(usize::try_from(info.pb_tag).unwrap_or(0));
            // SAFETY: Pointer tag berasal dari struct guest tervalidasi dan writable.
            gcm_tag_slice = Some(unsafe { core::slice::from_raw_parts_mut(p, n) });
        }
    }
    let iv_or_nonce = if mode == CipherChainingMode::Gcm {
        gcm_nonce
    } else {
        iv_slice
    };
    let out_len = usize::try_from(cb_output).unwrap_or(0);
    // SAFETY: `pb_output` writable sepanjang `out_len` byte.
    let out_slice = unsafe { core::slice::from_raw_parts_mut(pb_output, out_len) };
    match provider.aes_encrypt(
        mode,
        &key,
        iv_or_nonce,
        gcm_aad,
        plaintext,
        pkcs7_pad,
        out_slice,
        gcm_tag_slice,
    ) {
        Ok(written) => {
            // SAFETY: `pcb_result` telah diverifikasi non-null.
            unsafe { *pcb_result = u32::try_from(written).unwrap_or(u32::MAX) };
            STATUS_SUCCESS
        }
        Err(err) => err.to_ntstatus(),
    }
}

extern "win64" fn bcrypt_destroy_key(h_key: u64) -> u32 {
    let mut table = KEY_TABLE.lock();
    let Some(pos) = table.iter().position(|r| r.handle.0 == h_key) else {
        return STATUS_INVALID_HANDLE;
    };
    table.swap_remove(pos);
    STATUS_SUCCESS
}

/// resolve_bcrypt_wave4c_symbol - Meresolusi 11 simbol tambahan `bcrypt.dll` Wave 4C.
///
/// # Parameters
/// - `name`: Nama simbol ekspor `bcrypt.dll`.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan salah satu dari 11 simbol BCrypt Wave 4C.
///
/// # Context
/// Dipanggil dari `os_builtins_wave3a::resolve_bcrypt_symbol`.
pub fn resolve_bcrypt_wave4c_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "BCryptOpenAlgorithmProvider" => (bcrypt_open_algorithm_provider as *const ()).addr(),
        "BCryptCloseAlgorithmProvider" => (bcrypt_close_algorithm_provider as *const ()).addr(),
        "BCryptGetProperty" => (bcrypt_get_property as *const ()).addr(),
        "BCryptSetProperty" => (bcrypt_set_property as *const ()).addr(),
        "BCryptCreateHash" => (bcrypt_create_hash as *const ()).addr(),
        "BCryptHashData" => (bcrypt_hash_data as *const ()).addr(),
        "BCryptFinishHash" => (bcrypt_finish_hash as *const ()).addr(),
        "BCryptDestroyHash" => (bcrypt_destroy_hash as *const ()).addr(),
        "BCryptGenerateSymmetricKey" => (bcrypt_generate_symmetric_key as *const ()).addr(),
        "BCryptEncrypt" => (bcrypt_encrypt as *const ()).addr(),
        "BCryptDestroyKey" => (bcrypt_destroy_key as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
pub(crate) static CRYPTO_PROVIDER_TEST_LOCK: FutexLock<()> = FutexLock::new(());

#[cfg(test)]
mod tests {
    use super::*;
    use windows_runtime::core::unicode::utf8_to_utf16le;

    struct MockCryptoProvider;

    impl CryptoProvider for MockCryptoProvider {
        fn hash_oneshot(
            &self,
            alg: CryptoAlgorithm,
            data: &[u8],
            out: &mut [u8],
        ) -> Result<usize, CryptoProviderError> {
            let Some(len) = alg.digest_len() else {
                return Err(CryptoProviderError::UnsupportedAlgorithm);
            };
            let n = usize::try_from(len).unwrap_or(0);
            if out.len() < n {
                return Err(CryptoProviderError::BufferTooSmall);
            }
            let sum = data.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
            for slot in out.iter_mut().take(n) {
                *slot = sum;
            }
            Ok(n)
        }

        fn hmac_oneshot(
            &self,
            alg: CryptoAlgorithm,
            key: &[u8],
            data: &[u8],
            out: &mut [u8],
        ) -> Result<usize, CryptoProviderError> {
            let Some(len) = alg.digest_len() else {
                return Err(CryptoProviderError::UnsupportedAlgorithm);
            };
            let n = usize::try_from(len).unwrap_or(0);
            if out.len() < n {
                return Err(CryptoProviderError::BufferTooSmall);
            }
            let ksum = key.iter().fold(0x5Au8, |acc, &b| acc ^ b);
            let dsum = data.iter().fold(ksum, |acc, &b| acc.wrapping_add(b));
            for slot in out.iter_mut().take(n) {
                *slot = dsum;
            }
            Ok(n)
        }

        fn aes_encrypt(
            &self,
            mode: CipherChainingMode,
            key: &[u8],
            _iv: &[u8],
            _aad: &[u8],
            plaintext: &[u8],
            pkcs7_pad: bool,
            out: &mut [u8],
            tag_out: Option<&mut [u8]>,
        ) -> Result<usize, CryptoProviderError> {
            if !matches!(key.len(), 16 | 24 | 32) {
                return Err(CryptoProviderError::InvalidParameter);
            }
            let ct_len = match mode {
                CipherChainingMode::Cbc => {
                    if pkcs7_pad {
                        let pad = 16 - (plaintext.len() % 16);
                        plaintext.len() + pad
                    } else if plaintext.len().is_multiple_of(16) {
                        plaintext.len()
                    } else {
                        return Err(CryptoProviderError::InvalidBufferSize);
                    }
                }
                CipherChainingMode::Gcm => plaintext.len(),
            };
            if out.len() < ct_len {
                return Err(CryptoProviderError::BufferTooSmall);
            }
            for (i, &b) in plaintext.iter().enumerate() {
                out[i] = b ^ key[i % key.len()];
            }
            if let Some(tag) = tag_out {
                for slot in tag.iter_mut() {
                    *slot = 0xCC;
                }
            }
            Ok(ct_len)
        }
    }

    static MOCK_PROVIDER: MockCryptoProvider = MockCryptoProvider;

    fn resolve_fn(name: &str) -> *const () {
        let Some(va) = resolve_bcrypt_wave4c_symbol(name) else {
            panic!("missing bcrypt wave4c symbol: {name}");
        };
        core::ptr::with_exposed_provenance::<()>(usize::try_from(va.as_u64()).unwrap_or(0))
    }

    fn wide_nul(text: &str) -> SmallVec<[u16; 64]> {
        let mut w = SmallVec::<[u16; 64]>::new();
        w.extend_from_slice(&utf8_to_utf16le(text));
        w.push(0);
        w
    }

    #[test]
    fn bcrypt_state_machine_validates_handles_buffers_and_delegates_to_provider() {
        let _crypto_guard = CRYPTO_PROVIDER_TEST_LOCK.lock();
        set_crypto_provider(Some(&MOCK_PROVIDER));

        // SAFETY: Signature cocok dengan fungsi `extern "win64"` Win32 BCrypt.
        unsafe {
            let open_alg: extern "win64" fn(*mut u64, *const u16, *const u16, u32) -> u32 =
                core::mem::transmute(resolve_fn("BCryptOpenAlgorithmProvider"));
            let close_alg: extern "win64" fn(u64, u32) -> u32 =
                core::mem::transmute(resolve_fn("BCryptCloseAlgorithmProvider"));
            let get_prop: extern "win64" fn(u64, *const u16, *mut u8, u32, *mut u32, u32) -> u32 =
                core::mem::transmute(resolve_fn("BCryptGetProperty"));
            let set_prop: extern "win64" fn(u64, *const u16, *const u8, u32, u32) -> u32 =
                core::mem::transmute(resolve_fn("BCryptSetProperty"));
            let create_hash: extern "win64" fn(u64, *mut u64, *mut u8, u32, *const u8, u32, u32) -> u32 =
                core::mem::transmute(resolve_fn("BCryptCreateHash"));
            let hash_data: extern "win64" fn(u64, *const u8, u32, u32) -> u32 =
                core::mem::transmute(resolve_fn("BCryptHashData"));
            let finish_hash: extern "win64" fn(u64, *mut u8, u32, u32) -> u32 =
                core::mem::transmute(resolve_fn("BCryptFinishHash"));
            let destroy_hash: extern "win64" fn(u64) -> u32 =
                core::mem::transmute(resolve_fn("BCryptDestroyHash"));
            let gen_key: extern "win64" fn(u64, *mut u64, *mut u8, u32, *const u8, u32, u32) -> u32 =
                core::mem::transmute(resolve_fn("BCryptGenerateSymmetricKey"));
            let encrypt: extern "win64" fn(u64, *const u8, u32, *mut u8, *mut u8, u32, *mut u8, u32, *mut u32, u32) -> u32 =
                core::mem::transmute(resolve_fn("BCryptEncrypt"));
            let destroy_key: extern "win64" fn(u64) -> u32 =
                core::mem::transmute(resolve_fn("BCryptDestroyKey"));

            // SHA-256 hash flow
            let mut alg = 0u64;
            let sha = wide_nul("SHA256");
            assert_eq!(open_alg(&mut alg, sha.as_ptr(), core::ptr::null(), 0), 0);
            let prop_len = wide_nul("HashDigestLength");
            let mut dlen = 0u32;
            let mut res = 0u32;
            assert_eq!(
                get_prop(alg, prop_len.as_ptr(), core::ptr::from_mut(&mut dlen).cast(), 4, &mut res, 0),
                0
            );
            assert_eq!(dlen, 32);

            let mut hh = 0u64;
            assert_eq!(create_hash(alg, &mut hh, core::ptr::null_mut(), 0, core::ptr::null(), 0, 0), 0);
            assert_eq!(hash_data(hh, b"ab".as_ptr(), 2, 0), 0);
            assert_eq!(hash_data(hh, b"c".as_ptr(), 1, 0), 0);
            let mut short_out = [0u8; 8];
            assert_eq!(finish_hash(hh, short_out.as_mut_ptr(), 8, 0), 0xC000_0023);
            let mut out = [0u8; 32];
            assert_eq!(finish_hash(hh, out.as_mut_ptr(), 32, 0), 0);
            let expected_sum = b'a'.wrapping_add(b'b').wrapping_add(b'c');
            assert_eq!(out[0], expected_sum);
            assert_eq!(destroy_hash(hh), 0);
            assert_eq!(finish_hash(hh, out.as_mut_ptr(), 32, 0), 0xC000_0008);
            assert_eq!(close_alg(alg, 0), 0);

            // HMAC-SHA256 flag flow
            let mut hmac_alg = 0u64;
            assert_eq!(open_alg(&mut hmac_alg, sha.as_ptr(), core::ptr::null(), BCRYPT_ALG_HANDLE_HMAC_FLAG), 0);
            let mut hmac_h = 0u64;
            assert_eq!(create_hash(hmac_alg, &mut hmac_h, core::ptr::null_mut(), 0, b"key".as_ptr(), 3, 0), 0);
            assert_eq!(hash_data(hmac_h, b"msg".as_ptr(), 3, 0), 0);
            assert_eq!(finish_hash(hmac_h, out.as_mut_ptr(), 32, 0), 0);
            assert_eq!(destroy_hash(hmac_h), 0);
            assert_eq!(close_alg(hmac_alg, 0), 0);

            // AES CBC flow
            let mut aes_alg = 0u64;
            let aes = wide_nul("AES");
            assert_eq!(open_alg(&mut aes_alg, aes.as_ptr(), core::ptr::null(), 0), 0);
            let chain_prop = wide_nul("ChainingMode");
            let cbc_val = wide_nul("ChainingModeCBC");
            assert_eq!(
                set_prop(
                    aes_alg,
                    chain_prop.as_ptr(),
                    cbc_val.as_ptr().cast::<u8>(),
                    u32::try_from(cbc_val.len() * 2).unwrap_or(0),
                    0
                ),
                0
            );
            let key = [0x11u8; 16];
            let mut kh = 0u64;
            assert_eq!(gen_key(aes_alg, &mut kh, core::ptr::null_mut(), 0, key.as_ptr(), 16, 0), 0);
            let mut cb_out = 0u32;
            assert_eq!(
                encrypt(kh, b"short".as_ptr(), 5, core::ptr::null_mut(), core::ptr::null_mut(), 0, core::ptr::null_mut(), 0, &mut cb_out, 0),
                0xC000_0206
            );
            assert_eq!(
                encrypt(kh, b"short".as_ptr(), 5, core::ptr::null_mut(), core::ptr::null_mut(), 0, core::ptr::null_mut(), 0, &mut cb_out, BCRYPT_BLOCK_PADDING),
                0
            );
            assert_eq!(cb_out, 16);
            let mut ct = [0u8; 16];
            assert_eq!(
                encrypt(kh, b"short".as_ptr(), 5, core::ptr::null_mut(), core::ptr::null_mut(), 0, ct.as_mut_ptr(), 16, &mut cb_out, BCRYPT_BLOCK_PADDING),
                0
            );
            assert_eq!(cb_out, 16);
            assert_eq!(destroy_key(kh), 0);

            // AES GCM flow
            let gcm_val = wide_nul("ChainingModeGCM");
            assert_eq!(
                set_prop(
                    aes_alg,
                    chain_prop.as_ptr(),
                    gcm_val.as_ptr().cast::<u8>(),
                    u32::try_from(gcm_val.len() * 2).unwrap_or(0),
                    0
                ),
                0
            );
            let mut kh_gcm = 0u64;
            assert_eq!(gen_key(aes_alg, &mut kh_gcm, core::ptr::null_mut(), 0, key.as_ptr(), 16, 0), 0);
            let nonce = [0x01u8; 12];
            let mut tag = [0u8; 16];
            let mut info = BCryptAuthCipherModeInfoLayout {
                cb_size: 88,
                dw_info_version: 1,
                pb_nonce: u64::try_from(nonce.as_ptr().addr()).unwrap_or(0),
                cb_nonce: 12,
                pb_tag: u64::try_from(tag.as_mut_ptr().addr()).unwrap_or(0),
                cb_tag: 16,
                ..BCryptAuthCipherModeInfoLayout::default()
            };
            let mut gcm_ct = [0u8; 5];
            // Struct truncated 4 byte (cb_size = 4 < 88) wajib ditolak tanpa membaca 88 byte.
            let tiny_info = 4u32.to_le_bytes();
            assert_eq!(
                encrypt(
                    kh_gcm,
                    b"hello".as_ptr(),
                    5,
                    tiny_info.as_ptr().cast_mut(),
                    core::ptr::null_mut(),
                    0,
                    gcm_ct.as_mut_ptr(),
                    5,
                    &mut cb_out,
                    0,
                ),
                0xC000_000D
            );
            assert_eq!(
                encrypt(
                    kh_gcm,
                    b"hello".as_ptr(),
                    5,
                    core::ptr::from_mut(&mut info).cast(),
                    core::ptr::null_mut(),
                    0,
                    gcm_ct.as_mut_ptr(),
                    5,
                    &mut cb_out,
                    0,
                ),
                0
            );
            assert_eq!(cb_out, 5);
            assert_eq!(tag, [0xCCu8; 16]);
            assert_eq!(destroy_key(kh_gcm), 0);
            assert_eq!(close_alg(aes_alg, 0), 0);
        }
    }
}
