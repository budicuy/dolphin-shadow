// Copyright (c) budicuy by dolphin developer 2026
//! Token proses sintetis (`OpenProcessToken`/`GetTokenInformation`) dan legacy CryptoAPI hash
//! (`CryptAcquireContext*`/`CryptCreateHash`/`CryptHashData`/`CryptGetHashParam`) di atas `CryptoProvider`.

extern crate alloc;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use portable_executable::VirtualAddress;
use windows_runtime::net_crypto::crypto_types::CryptoAlgorithm;

use crate::crypto_provider::compute_hash_oneshot;
use crate::runtime::sync_primitives::FutexLock;
use crate::win64_api::{set_last_error_code, trace_named_call};

const TOKEN_HANDLE_TAG: u64 = 0x544F_0000_0000_0000;
const CRYPTO_PROV_HANDLE_TAG: u64 = 0x4350_0000_0000_0000;
const CRYPTO_HASH_HANDLE_TAG: u64 = 0x4348_0000_0000_0000;
const HANDLE_TAG_MASK: u64 = 0xFFFF_0000_0000_0000;
const HANDLE_ID_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_MORE_DATA: u32 = 234;
const NTE_BAD_KEY: u32 = 0x8009_0003;
const NTE_BAD_ALGID: u32 = 0x8009_0008;
const NTE_BAD_TYPE: u32 = 0x8009_000A;
const NTE_FAIL: u32 = 0x8009_0020;

const TOKEN_USER_CLASS: u32 = 1;
const TOKEN_ELEVATION_CLASS: u32 = 20;

const CALG_MD5: u32 = 0x0000_8003;
const CALG_SHA1: u32 = 0x0000_8004;
const CALG_SHA_256: u32 = 0x0000_800C;
const CALG_SHA_384: u32 = 0x0000_800D;
const CALG_SHA_512: u32 = 0x0000_800E;

const HP_ALGID: u32 = 1;
const HP_HASHVAL: u32 = 2;
const HP_HASHSIZE: u32 = 4;

const MAX_DIGEST_LEN: usize = 64;
const SYNTHETIC_USER_RID: u32 = 1000;

struct LegacyHashRecord {
    handle: u64,
    alg_id: u32,
    algorithm: CryptoAlgorithm,
    data: Vec<u8>,
}

static NEXT_TOKEN_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_PROV_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_HASH_ID: AtomicU64 = AtomicU64::new(1);
static TOKEN_TABLE: FutexLock<Vec<u64>> = FutexLock::new(Vec::new());
static PROV_TABLE: FutexLock<Vec<u64>> = FutexLock::new(Vec::new());
static HASH_TABLE: FutexLock<Vec<LegacyHashRecord>> = FutexLock::new(Vec::new());

/// TokenUserLayout - Layout fixed-width Win64 `TOKEN_USER` (16 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TokenUserLayout {
    /// Pointer ke `SID` (`SyntheticSidLayout`) di dalam buffer output pemanggil.
    pub sid_ptr: u64,
    /// Atribut SID (`0` untuk pengguna standar).
    pub attributes: u32,
    /// Padding alignment x64 agar ukuran total tepat 16 byte.
    pub padding: u32,
}

const _: () = assert!(core::mem::size_of::<TokenUserLayout>() == 16);
const _: () = assert!(core::mem::offset_of!(TokenUserLayout, sid_ptr) == 0);
const _: () = assert!(core::mem::offset_of!(TokenUserLayout, attributes) == 8);

/// SyntheticSidLayout - Layout fixed-width Win32 `SID` dengan satu sub-authority (12 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SyntheticSidLayout {
    /// Versi revisi SID (`1` = `SID_REVISION`).
    pub revision: u8,
    /// Jumlah elemen `sub_authority` (`1`).
    pub sub_authority_count: u8,
    /// Otoritas pengenal (`SECURITY_NT_AUTHORITY` = `[0, 0, 0, 0, 0, 5]`).
    pub identifier_authority: [u8; 6],
    /// Sub-authority tunggal (RID pengguna lokal sintetis `1000`).
    pub sub_authority0: u32,
}

const _: () = assert!(core::mem::size_of::<SyntheticSidLayout>() == 12);
const _: () = assert!(core::mem::offset_of!(SyntheticSidLayout, revision) == 0);
const _: () = assert!(core::mem::offset_of!(SyntheticSidLayout, sub_authority_count) == 1);
const _: () = assert!(core::mem::offset_of!(SyntheticSidLayout, identifier_authority) == 2);
const _: () = assert!(core::mem::offset_of!(SyntheticSidLayout, sub_authority0) == 8);

fn alg_id_to_crypto(alg_id: u32) -> Option<CryptoAlgorithm> {
    match alg_id {
        CALG_MD5 => Some(CryptoAlgorithm::Md5),
        CALG_SHA1 => Some(CryptoAlgorithm::Sha1),
        CALG_SHA_256 => Some(CryptoAlgorithm::Sha256),
        CALG_SHA_384 => Some(CryptoAlgorithm::Sha384),
        CALG_SHA_512 => Some(CryptoAlgorithm::Sha512),
        _ => None,
    }
}

fn alloc_tagged_handle(tag: u64, counter: &AtomicU64) -> u64 {
    let raw = counter.fetch_add(1, Ordering::Relaxed) & HANDLE_ID_MASK;
    tag | if raw == 0 { 1 } else { raw }
}

fn write_fixed_param(
    bytes: &[u8],
    data_out: *mut u8,
    data_len_io: *mut u32,
) -> i32 {
    let Ok(needed) = u32::try_from(bytes.len()) else {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    };
    if data_out.is_null() {
        // SAFETY: `data_len_io` telah diverifikasi non-null oleh pemanggil.
        unsafe { data_len_io.write_unaligned(needed) };
        return 1;
    }
    // SAFETY: `data_len_io` telah diverifikasi non-null oleh pemanggil.
    let cap = unsafe { data_len_io.read_unaligned() };
    // SAFETY: `data_len_io` telah diverifikasi non-null oleh pemanggil.
    unsafe { data_len_io.write_unaligned(needed) };
    if cap < needed {
        set_last_error_code(ERROR_MORE_DATA);
        return 0;
    }
    // SAFETY: `data_out` non-null dan `cap >= bytes.len()`.
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), data_out, bytes.len()) };
    1
}

/// is_token_handle - Memeriksa apakah nilai handle memiliki tag token proses sintetis.
///
/// # Parameters
/// - `handle_raw`: Nilai mentah handle Win64.
///
/// # Returns
/// `true` bila bit tag atas cocok dengan `TOKEN_HANDLE_TAG`.
///
/// # Context
/// Dipanggil oleh `close_handle_inner` sebelum mencoba menghapus dari `HandleTable`.
pub fn is_token_handle(handle_raw: u64) -> bool {
    (handle_raw & HANDLE_TAG_MASK) == TOKEN_HANDLE_TAG
}

/// close_token_handle - Menutup handle token proses sintetis secara idempoten.
///
/// # Parameters
/// - `handle_raw`: Nilai handle token yang hendak ditutup.
///
/// # Returns
/// `true` bila handle aktif ditemukan dan dihapus, `false` bila tidak valid atau double-close.
///
/// # Context
/// Aman dipanggil dari `CloseHandle` lintas thread.
pub fn close_token_handle(handle_raw: u64) -> bool {
    if !is_token_handle(handle_raw) {
        return false;
    }
    let mut table = TOKEN_TABLE.lock();
    let Some(pos) = table.iter().position(|&h| h == handle_raw) else {
        return false;
    };
    table.swap_remove(pos);
    true
}

/// advapi32_open_process_token - Membuka token akses proses sintetis.
///
/// # Parameters
/// - `process_handle`: Handle proses (hanya handle non-nol seperti `GetCurrentProcess()` yang didukung).
/// - `desired_access`: Bitmask hak akses token.
/// - `token_handle_out`: Pointer output handle token 64-bit.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, `0` (`FALSE`) bila gagal (dengan `SetLastError`).
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!OpenProcessToken`.
extern "win64" fn advapi32_open_process_token(
    process_handle: u64,
    _desired_access: u32,
    token_handle_out: *mut u64,
) -> i32 {
    if token_handle_out.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if process_handle == 0 {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    }
    let handle = alloc_tagged_handle(TOKEN_HANDLE_TAG, &NEXT_TOKEN_ID);
    TOKEN_TABLE.lock().push(handle);
    // SAFETY: `token_handle_out` telah diverifikasi non-null dan writable 8 byte.
    unsafe { token_handle_out.write_unaligned(handle) };
    trace_named_call("advapi32.dll", "OpenProcessToken", 1);
    1
}

/// advapi32_get_token_information - Mengambil informasi `TokenUser` atau `TokenElevation` dari token sintetis.
///
/// # Parameters
/// - `token_handle`: Handle token yang dibuka lewat `OpenProcessToken`.
/// - `info_class`: Kelas informasi (`1` = `TokenUser`, `20` = `TokenElevation`).
/// - `info_buf`: Buffer output pemanggil (boleh null saat probe ukuran).
/// - `info_len`: Kapasitas buffer output dalam byte.
/// - `return_len_out`: Pointer output jumlah byte yang diperlukan/ditulis.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, `0` (`FALSE`) bila gagal (dengan `SetLastError`).
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!GetTokenInformation`.
extern "win64" fn advapi32_get_token_information(
    token_handle: u64,
    info_class: u32,
    info_buf: *mut u8,
    info_len: u32,
    return_len_out: *mut u32,
) -> i32 {
    if !is_token_handle(token_handle) || !TOKEN_TABLE.lock().contains(&token_handle) {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    }
    match info_class {
        TOKEN_ELEVATION_CLASS => {
            let needed = 4u32;
            if !return_len_out.is_null() {
                // SAFETY: `return_len_out` telah diverifikasi non-null.
                unsafe { return_len_out.write_unaligned(needed) };
            }
            if info_buf.is_null() || info_len < needed {
                set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
                return 0;
            }
            let zero = 0u32.to_le_bytes();
            // SAFETY: `info_buf` non-null dan `info_len >= 4`.
            unsafe { core::ptr::copy_nonoverlapping(zero.as_ptr(), info_buf, 4) };
            1
        }
        TOKEN_USER_CLASS => {
            let user_size = core::mem::size_of::<TokenUserLayout>();
            let sid_size = core::mem::size_of::<SyntheticSidLayout>();
            let Some(total_usize) = user_size.checked_add(sid_size) else {
                set_last_error_code(ERROR_INVALID_PARAMETER);
                return 0;
            };
            let Ok(needed) = u32::try_from(total_usize) else {
                set_last_error_code(ERROR_INVALID_PARAMETER);
                return 0;
            };
            if !return_len_out.is_null() {
                // SAFETY: `return_len_out` telah diverifikasi non-null.
                unsafe { return_len_out.write_unaligned(needed) };
            }
            if info_buf.is_null() || info_len < needed {
                set_last_error_code(ERROR_INSUFFICIENT_BUFFER);
                return 0;
            }
            // SAFETY: `info_buf` non-null dan `info_len >= user_size + sid_size` (28 byte).
            let sid_ptr_mut = unsafe { info_buf.byte_add(user_size) };
            let Ok(sid_addr) = u64::try_from(sid_ptr_mut.addr()) else {
                set_last_error_code(ERROR_INVALID_PARAMETER);
                return 0;
            };
            let token_user = TokenUserLayout {
                sid_ptr: sid_addr,
                attributes: 0,
                padding: 0,
            };
            let sid = SyntheticSidLayout {
                revision: 1,
                sub_authority_count: 1,
                identifier_authority: [0, 0, 0, 0, 0, 5],
                sub_authority0: SYNTHETIC_USER_RID,
            };
            // SAFETY: `info_buf` berkapasitas minimal 16 + 12 = 28 byte; `write_unaligned` tidak menuntut alignment.
            unsafe {
                info_buf.cast::<TokenUserLayout>().write_unaligned(token_user);
                sid_ptr_mut.cast::<SyntheticSidLayout>().write_unaligned(sid);
            }
            1
        }
        _ => {
            set_last_error_code(ERROR_INVALID_PARAMETER);
            0
        }
    }
}

fn acquire_context_common(ph_prov: *mut u64) -> i32 {
    if ph_prov.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let handle = alloc_tagged_handle(CRYPTO_PROV_HANDLE_TAG, &NEXT_PROV_ID);
    PROV_TABLE.lock().push(handle);
    // SAFETY: `ph_prov` telah diverifikasi non-null dan writable 8 byte.
    unsafe { ph_prov.write_unaligned(handle) };
    1
}

/// advapi32_crypt_acquire_context_a - Membuka konteks CryptoAPI legacy (ANSI).
///
/// # Parameters
/// - `ph_prov`: Pointer output handle `HCRYPTPROV`.
/// - `_container`: Nama kontainer ANSI (opsional).
/// - `_provider`: Nama CSP ANSI (opsional).
/// - `_prov_type`: Tipe CSP.
/// - `_flags`: Flag `CRYPT_VERIFYCONTEXT` dsb.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, `0` (`FALSE`) bila gagal.
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!CryptAcquireContextA`.
extern "win64" fn advapi32_crypt_acquire_context_a(
    ph_prov: *mut u64,
    _container: *const u8,
    _provider: *const u8,
    _prov_type: u32,
    _flags: u32,
) -> i32 {
    trace_named_call("advapi32.dll", "CryptAcquireContextA", 1);
    acquire_context_common(ph_prov)
}

/// advapi32_crypt_acquire_context_w - Membuka konteks CryptoAPI legacy (UTF-16LE).
///
/// # Parameters
/// - `ph_prov`: Pointer output handle `HCRYPTPROV`.
/// - `_container`: Nama kontainer UTF-16LE (opsional).
/// - `_provider`: Nama CSP UTF-16LE (opsional).
/// - `_prov_type`: Tipe CSP.
/// - `_flags`: Flag `CRYPT_VERIFYCONTEXT` dsb.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, `0` (`FALSE`) bila gagal.
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!CryptAcquireContextW`.
extern "win64" fn advapi32_crypt_acquire_context_w(
    ph_prov: *mut u64,
    _container: *const u16,
    _provider: *const u16,
    _prov_type: u32,
    _flags: u32,
) -> i32 {
    trace_named_call("advapi32.dll", "CryptAcquireContextW", 1);
    acquire_context_common(ph_prov)
}

/// advapi32_crypt_release_context - Melepas konteks `HCRYPTPROV` CryptoAPI legacy.
///
/// # Parameters
/// - `h_prov`: Handle provider aktif.
/// - `_flags`: Direservasi (`0`).
///
/// # Returns
/// `1` (`TRUE`) bila handle ditemukan dan dilepas, `0` (`FALSE`) bila tidak valid.
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!CryptReleaseContext`.
extern "win64" fn advapi32_crypt_release_context(h_prov: u64, _flags: u32) -> i32 {
    if (h_prov & HANDLE_TAG_MASK) != CRYPTO_PROV_HANDLE_TAG {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    }
    let mut table = PROV_TABLE.lock();
    let Some(pos) = table.iter().position(|&h| h == h_prov) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    table.swap_remove(pos);
    trace_named_call("advapi32.dll", "CryptReleaseContext", 1);
    1
}

/// advapi32_crypt_create_hash - Membuat objek hash legacy di atas `CryptoProvider`.
///
/// # Parameters
/// - `h_prov`: Handle provider aktif dari `CryptAcquireContext*`.
/// - `alg_id`: Pengenal `ALG_ID` (`CALG_MD5`, `CALG_SHA1`, `CALG_SHA_256`, `CALG_SHA_384`, `CALG_SHA_512`).
/// - `h_key`: Handle kunci untuk HMAC (harus `0`).
/// - `_flags`: Flag tambahan.
/// - `ph_hash`: Pointer output handle `HCRYPTHASH`.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, `0` (`FALSE`) bila gagal.
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!CryptCreateHash`.
extern "win64" fn advapi32_crypt_create_hash(
    h_prov: u64,
    alg_id: u32,
    h_key: u64,
    _flags: u32,
    ph_hash: *mut u64,
) -> i32 {
    if ph_hash.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (h_prov & HANDLE_TAG_MASK) != CRYPTO_PROV_HANDLE_TAG || !PROV_TABLE.lock().contains(&h_prov) {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    }
    if h_key != 0 {
        set_last_error_code(NTE_BAD_KEY);
        return 0;
    }
    let Some(algorithm) = alg_id_to_crypto(alg_id) else {
        set_last_error_code(NTE_BAD_ALGID);
        return 0;
    };
    let handle = alloc_tagged_handle(CRYPTO_HASH_HANDLE_TAG, &NEXT_HASH_ID);
    HASH_TABLE.lock().push(LegacyHashRecord {
        handle,
        alg_id,
        algorithm,
        data: Vec::new(),
    });
    // SAFETY: `ph_hash` telah diverifikasi non-null dan writable 8 byte.
    unsafe { ph_hash.write_unaligned(handle) };
    1
}

/// advapi32_crypt_hash_data - Menambahkan blok byte ke akumulator hash legacy.
///
/// # Parameters
/// - `h_hash`: Handle hash aktif.
/// - `data_ptr`: Pointer data input.
/// - `data_len`: Panjang data input dalam byte.
/// - `_flags`: Flag tambahan.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, `0` (`FALSE`) bila handle tidak valid atau hash telah ditutup.
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!CryptHashData`.
extern "win64" fn advapi32_crypt_hash_data(
    h_hash: u64,
    data_ptr: *const u8,
    data_len: u32,
    _flags: u32,
) -> i32 {
    if (h_hash & HANDLE_TAG_MASK) != CRYPTO_HASH_HANDLE_TAG {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    }
    let mut table = HASH_TABLE.lock();
    let Some(rec) = table.iter_mut().find(|r| r.handle == h_hash) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    if data_len == 0 {
        return 1;
    }
    if data_ptr.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let Ok(len) = usize::try_from(data_len) else {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    };
    // SAFETY: `data_ptr` non-null dan valid dibaca sepanjang `len` byte sesuai kontrak `CryptHashData`.
    let slice = unsafe { core::slice::from_raw_parts(data_ptr, len) };
    rec.data.extend_from_slice(slice);
    1
}

/// advapi32_crypt_get_hash_param - Membaca `HP_ALGID`, `HP_HASHVAL`, atau `HP_HASHSIZE` dari hash legacy.
///
/// # Parameters
/// - `h_hash`: Handle hash aktif.
/// - `param`: Parameter (`1`=`HP_ALGID`, `2`=`HP_HASHVAL`, `4`=`HP_HASHSIZE`).
/// - `data_out`: Buffer output (boleh null untuk probe ukuran).
/// - `data_len_io`: Pointer in/out kapasitas dan panjang byte yang diperlukan/ditulis.
/// - `_flags`: Flag tambahan.
///
/// # Returns
/// `1` (`TRUE`) bila berhasil, `0` (`FALSE`) bila gagal (termasuk `ERROR_MORE_DATA`).
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!CryptGetHashParam`.
extern "win64" fn advapi32_crypt_get_hash_param(
    h_hash: u64,
    param: u32,
    data_out: *mut u8,
    data_len_io: *mut u32,
    _flags: u32,
) -> i32 {
    if data_len_io.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (h_hash & HANDLE_TAG_MASK) != CRYPTO_HASH_HANDLE_TAG {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    }
    let snapshot = HASH_TABLE
        .lock()
        .iter()
        .find(|r| r.handle == h_hash)
        .map(|r| (r.alg_id, r.algorithm, r.data.clone()));
    let Some((alg_id, algorithm, data)) = snapshot else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    match param {
        HP_ALGID => write_fixed_param(&alg_id.to_le_bytes(), data_out, data_len_io),
        HP_HASHSIZE => {
            let Some(dlen) = algorithm.digest_len() else {
                set_last_error_code(NTE_BAD_ALGID);
                return 0;
            };
            write_fixed_param(&dlen.to_le_bytes(), data_out, data_len_io)
        }
        HP_HASHVAL => {
            let Some(dlen_u32) = algorithm.digest_len() else {
                set_last_error_code(NTE_BAD_ALGID);
                return 0;
            };
            let Ok(dlen) = usize::try_from(dlen_u32) else {
                set_last_error_code(NTE_FAIL);
                return 0;
            };
            if dlen > MAX_DIGEST_LEN {
                set_last_error_code(NTE_FAIL);
                return 0;
            }
            if data_out.is_null() {
                // SAFETY: `data_len_io` telah diverifikasi non-null.
                unsafe { data_len_io.write_unaligned(dlen_u32) };
                return 1;
            }
            // SAFETY: `data_len_io` telah diverifikasi non-null.
            let cap = unsafe { data_len_io.read_unaligned() };
            // SAFETY: `data_len_io` telah diverifikasi non-null.
            unsafe { data_len_io.write_unaligned(dlen_u32) };
            if cap < dlen_u32 {
                set_last_error_code(ERROR_MORE_DATA);
                return 0;
            }
            let mut digest = [0u8; MAX_DIGEST_LEN];
            let Some(written) = compute_hash_oneshot(algorithm, &data, &mut digest[..dlen]) else {
                set_last_error_code(NTE_FAIL);
                return 0;
            };
            if written > dlen {
                set_last_error_code(NTE_FAIL);
                return 0;
            }
            let Ok(written_u32) = u32::try_from(written) else {
                set_last_error_code(NTE_FAIL);
                return 0;
            };
            // SAFETY: `data_out` non-null dan `cap >= dlen_u32 >= written_u32`.
            unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), data_out, written) };
            // SAFETY: `data_len_io` telah diverifikasi non-null.
            unsafe { data_len_io.write_unaligned(written_u32) };
            1
        }
        _ => {
            set_last_error_code(NTE_BAD_TYPE);
            0
        }
    }
}

/// advapi32_crypt_destroy_hash - Menghancurkan objek hash legacy secara idempoten.
///
/// # Parameters
/// - `h_hash`: Handle hash aktif.
///
/// # Returns
/// `1` (`TRUE`) bila ditemukan dan dihapus, `0` (`FALSE`) bila tidak valid atau double-destroy.
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!CryptDestroyHash`.
extern "win64" fn advapi32_crypt_destroy_hash(h_hash: u64) -> i32 {
    if (h_hash & HANDLE_TAG_MASK) != CRYPTO_HASH_HANDLE_TAG {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    }
    let mut table = HASH_TABLE.lock();
    let Some(pos) = table.iter().position(|r| r.handle == h_hash) else {
        set_last_error_code(ERROR_INVALID_HANDLE);
        return 0;
    };
    table.swap_remove(pos);
    1
}

/// advapi32_impersonate_anonymous_token - Mengaktifkan impersonasi token anonim pada thread target.
///
/// # Parameters
/// - `thread_handle`: Handle thread (mis. pseudo-handle `GetCurrentThread()` = `-2`).
///
/// # Returns
/// `1` (`TRUE`) bila handle thread non-nol, atau `0` (`FALSE`) dengan `ERROR_INVALID_HANDLE`.
///
/// # Context
/// Dipakai oleh `ScopedClipboard::Release` Chromium sebelum `CloseClipboard` dan diikuti `RevertToSelf`.
extern "win64" fn advapi32_impersonate_anonymous_token(thread_handle: u64) -> i32 {
    if thread_handle == 0 {
        set_last_error_code(ERROR_INVALID_HANDLE);
        trace_named_call("advapi32.dll", "ImpersonateAnonymousToken", 0);
        return 0;
    }
    trace_named_call("advapi32.dll", "ImpersonateAnonymousToken", 1);
    1
}

/// advapi32_revert_to_self - Menghentikan impersonasi klien pada thread pemanggil.
///
/// # Returns
/// Selalu `1` (`TRUE`) karena sandbox host tidak mengubah kredensial kernel Linux.
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!RevertToSelf`.
extern "win64" fn advapi32_revert_to_self() -> i32 {
    trace_named_call("advapi32.dll", "RevertToSelf", 1);
    1
}

/// advapi32_set_thread_token - Menetapkan atau mencabut token impersonasi pada thread.
///
/// # Parameters
/// - `_thread`: Pointer opsional ke handle thread (`NULL` = thread saat ini).
/// - `_token`: Handle token impersonasi (`0` = cabut impersonasi).
///
/// # Returns
/// `1` (`TRUE`).
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!SetThreadToken`.
extern "win64" fn advapi32_set_thread_token(_thread: *const u64, _token: u64) -> i32 {
    trace_named_call("advapi32.dll", "SetThreadToken", 1);
    1
}

/// advapi32_impersonate_logged_on_user - Mengaktifkan impersonasi konteks keamanan token pengguna.
///
/// # Parameters
/// - `token_handle`: Handle token non-nol.
///
/// # Returns
/// `1` (`TRUE`) bila `token_handle != 0`, atau `0` (`FALSE`) dengan `ERROR_INVALID_HANDLE`.
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!ImpersonateLoggedOnUser`.
extern "win64" fn advapi32_impersonate_logged_on_user(token_handle: u64) -> i32 {
    if token_handle == 0 {
        set_last_error_code(ERROR_INVALID_HANDLE);
        trace_named_call("advapi32.dll", "ImpersonateLoggedOnUser", 0);
        return 0;
    }
    trace_named_call("advapi32.dll", "ImpersonateLoggedOnUser", 1);
    1
}

/// advapi32_impersonate_named_pipe_client - Mengaktifkan impersonasi klien named pipe.
///
/// # Parameters
/// - `pipe_handle`: Handle named pipe non-nol.
///
/// # Returns
/// `1` (`TRUE`) bila `pipe_handle != 0`, atau `0` (`FALSE`) dengan `ERROR_INVALID_HANDLE`.
///
/// # Context
/// ABI `extern "win64"` untuk `advapi32.dll!ImpersonateNamedPipeClient`.
extern "win64" fn advapi32_impersonate_named_pipe_client(pipe_handle: u64) -> i32 {
    if pipe_handle == 0 {
        set_last_error_code(ERROR_INVALID_HANDLE);
        trace_named_call("advapi32.dll", "ImpersonateNamedPipeClient", 0);
        return 0;
    }
    trace_named_call("advapi32.dll", "ImpersonateNamedPipeClient", 1);
    1
}

/// resolve_token_crypto_wave5c_symbol - Meresolusi simbol token, impersonasi, & legacy CryptoAPI Wave 5C.
///
/// # Parameters
/// - `name`: Nama ekspor `advapi32.dll`.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan salah satu simbol promosi Wave 5C.
///
/// # Context
/// Dipanggil dari `os_builtins_wave3a::resolve_advapi32_wave3a_symbol`.
pub fn resolve_token_crypto_wave5c_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "OpenProcessToken" => (advapi32_open_process_token as *const ()).addr(),
        "GetTokenInformation" => (advapi32_get_token_information as *const ()).addr(),
        "ImpersonateAnonymousToken" => (advapi32_impersonate_anonymous_token as *const ()).addr(),
        "RevertToSelf" => (advapi32_revert_to_self as *const ()).addr(),
        "SetThreadToken" => (advapi32_set_thread_token as *const ()).addr(),
        "ImpersonateLoggedOnUser" => (advapi32_impersonate_logged_on_user as *const ()).addr(),
        "ImpersonateNamedPipeClient" => {
            (advapi32_impersonate_named_pipe_client as *const ()).addr()
        }
        "CryptAcquireContextA" => (advapi32_crypt_acquire_context_a as *const ()).addr(),
        "CryptAcquireContextW" => (advapi32_crypt_acquire_context_w as *const ()).addr(),
        "CryptReleaseContext" => (advapi32_crypt_release_context as *const ()).addr(),
        "CryptCreateHash" => (advapi32_crypt_create_hash as *const ()).addr(),
        "CryptHashData" => (advapi32_crypt_hash_data as *const ()).addr(),
        "CryptGetHashParam" => (advapi32_crypt_get_hash_param as *const ()).addr(),
        "CryptDestroyHash" => (advapi32_crypt_destroy_hash as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto_provider::{
        CRYPTO_PROVIDER_TEST_LOCK, CryptoProvider, CryptoProviderError, set_crypto_provider,
    };
    use crate::runtime::thread::ThreadContext;
    use crate::win64_api::win64_get_last_error;
    use windows_runtime::net_crypto::crypto_types::{CipherChainingMode, CryptoAlgorithm};

    struct TestGsGuard(ThreadContext);

    impl TestGsGuard {
        fn install() -> Self {
            let ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
                Ok(c) => c,
                Err(err) => panic!("expected ThreadContext for test: {err:?}"),
            };
            let mut guard = Self(ctx);
            let self_ptr = core::ptr::from_mut(&mut guard.0);
            guard.0.set_host_context_ptr(self_ptr);
            assert_eq!(guard.0.install_gs(), Ok(()));
            guard
        }
    }

    impl Drop for TestGsGuard {
        fn drop(&mut self) {
            self.0.clear_host_context_ptr();
            self.0.reset_gs();
        }
    }

    struct MockWave5cCrypto;

    impl CryptoProvider for MockWave5cCrypto {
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
            let sum = data.iter().fold(0x11u8, |acc, &b| acc.wrapping_add(b));
            for (i, slot) in out.iter_mut().take(n).enumerate() {
                *slot = sum ^ u8::try_from(i).unwrap_or(0);
            }
            Ok(n)
        }

        fn hmac_oneshot(
            &self,
            _alg: CryptoAlgorithm,
            _key: &[u8],
            _data: &[u8],
            _out: &mut [u8],
        ) -> Result<usize, CryptoProviderError> {
            Err(CryptoProviderError::UnsupportedAlgorithm)
        }

        fn aes_encrypt(
            &self,
            _mode: CipherChainingMode,
            _key: &[u8],
            _iv: &[u8],
            _aad: &[u8],
            _plaintext: &[u8],
            _pkcs7_pad: bool,
            _out: &mut [u8],
            _tag_out: Option<&mut [u8]>,
        ) -> Result<usize, CryptoProviderError> {
            Err(CryptoProviderError::UnsupportedAlgorithm)
        }
    }

    static MOCK_WAVE5C: MockWave5cCrypto = MockWave5cCrypto;

    #[test]
    fn token_wave5c_open_get_elevation_user_sid_and_double_close_lifecycle() {
        let _gs = TestGsGuard::install();
        let mut tok = 0u64;
        assert_eq!(advapi32_open_process_token(u64::MAX, 0x0008, &mut tok), 1);
        assert!(is_token_handle(tok));

        // TokenElevation (20): buffer terlalu kecil -> ERROR_INSUFFICIENT_BUFFER (122)
        let mut ret_len = 0u32;
        let mut tiny = [0u8; 2];
        assert_eq!(
            advapi32_get_token_information(tok, 20, tiny.as_mut_ptr(), 2, &mut ret_len),
            0
        );
        assert_eq!(win64_get_last_error(), 122);
        assert_eq!(ret_len, 4);

        let mut elev_buf = [0xAAu8; 4];
        assert_eq!(
            advapi32_get_token_information(tok, 20, elev_buf.as_mut_ptr(), 4, &mut ret_len),
            1
        );
        assert_eq!(u32::from_le_bytes(elev_buf), 0);
        assert_eq!(ret_len, 4);

        // TokenUser (1): probe ukuran null buffer -> 28 byte
        assert_eq!(
            advapi32_get_token_information(tok, 1, core::ptr::null_mut(), 0, &mut ret_len),
            0
        );
        assert_eq!(win64_get_last_error(), 122);
        assert_eq!(ret_len, 28);

        let mut user_buf = [0u8; 28];
        assert_eq!(
            advapi32_get_token_information(tok, 1, user_buf.as_mut_ptr(), 28, &mut ret_len),
            1
        );
        assert_eq!(ret_len, 28);
        let sid_ptr = u64::from_le_bytes([
            user_buf[0], user_buf[1], user_buf[2], user_buf[3], user_buf[4], user_buf[5],
            user_buf[6], user_buf[7],
        ]);
        let expected_sid_addr = u64::try_from(user_buf.as_ptr().addr()).unwrap_or(0) + 16;
        assert_eq!(sid_ptr, expected_sid_addr);
        assert_eq!(user_buf[16], 1); // revision
        assert_eq!(user_buf[17], 1); // sub_authority_count
        assert_eq!(user_buf[23], 5); // SECURITY_NT_AUTHORITY

        // Double-close & use-after-close
        assert!(close_token_handle(tok));
        assert!(!close_token_handle(tok));
        assert_eq!(
            advapi32_get_token_information(tok, 20, elev_buf.as_mut_ptr(), 4, &mut ret_len),
            0
        );
        assert_eq!(win64_get_last_error(), 6); // ERROR_INVALID_HANDLE
    }

    #[test]
    fn legacy_crypto_wave5c_sha256_hash_round_trip_more_data_and_destroy_safety() {
        let _gs = TestGsGuard::install();
        let _crypto_guard = CRYPTO_PROVIDER_TEST_LOCK.lock();
        set_crypto_provider(Some(&MOCK_WAVE5C));

        let mut prov = 0u64;
        assert_eq!(
            advapi32_crypt_acquire_context_w(
                &mut prov,
                core::ptr::null(),
                core::ptr::null(),
                24, // PROV_RSA_AES
                0xF000_0000,
            ),
            1
        );
        assert_ne!(prov, 0);

        let mut hash = 0u64;
        assert_eq!(advapi32_crypt_create_hash(prov, 0x800C, 0, 0, &mut hash), 1);
        assert_eq!(advapi32_crypt_hash_data(hash, b"ab".as_ptr(), 2, 0), 1);
        assert_eq!(advapi32_crypt_hash_data(hash, b"cd".as_ptr(), 2, 0), 1);

        // HP_HASHSIZE (4) -> 32 byte
        let mut size_buf = [0u8; 4];
        let mut len_io = 4u32;
        assert_eq!(
            advapi32_crypt_get_hash_param(hash, 4, size_buf.as_mut_ptr(), &mut len_io, 0),
            1
        );
        assert_eq!(u32::from_le_bytes(size_buf), 32);

        // HP_HASHVAL (2): buffer terlalu kecil -> ERROR_MORE_DATA (234)
        let mut short_digest = [0u8; 8];
        len_io = 8;
        assert_eq!(
            advapi32_crypt_get_hash_param(hash, 2, short_digest.as_mut_ptr(), &mut len_io, 0),
            0
        );
        assert_eq!(win64_get_last_error(), 234);
        assert_eq!(len_io, 32);

        // HP_HASHVAL (2): buffer cukup -> digest cocok
        let mut digest = [0u8; 32];
        len_io = 32;
        assert_eq!(
            advapi32_crypt_get_hash_param(hash, 2, digest.as_mut_ptr(), &mut len_io, 0),
            1
        );
        let expected_sum = 0x11u8
            .wrapping_add(b'a')
            .wrapping_add(b'b')
            .wrapping_add(b'c')
            .wrapping_add(b'd');
        assert_eq!(digest[0], expected_sum);
        assert_eq!(digest[1], expected_sum ^ 1);

        // Mutasi setelah CryptDestroyHash harus gagal
        assert_eq!(advapi32_crypt_destroy_hash(hash), 1);
        assert_eq!(advapi32_crypt_destroy_hash(hash), 0);
        assert_eq!(advapi32_crypt_hash_data(hash, b"x".as_ptr(), 1, 0), 0);
        assert_eq!(win64_get_last_error(), 6);
        len_io = 32;
        assert_eq!(
            advapi32_crypt_get_hash_param(hash, 2, digest.as_mut_ptr(), &mut len_io, 0),
            0
        );

        assert_eq!(advapi32_crypt_release_context(prov, 0), 1);
        assert_eq!(advapi32_crypt_release_context(prov, 0), 0);
    }

    #[test]
    fn token_wave5c_impersonation_apis_resolve_and_validate_handles() {
        let _gs = TestGsGuard::install();
        use portable_executable::SymbolLookup;

        let Some(imp_anon_va) = crate::dxvk_support_api::resolve_advapi32_symbol(
            SymbolLookup::Name("ImpersonateAnonymousToken"),
        ) else {
            panic!("ImpersonateAnonymousToken must resolve via advapi32.dll");
        };
        let Some(revert_va) = crate::dxvk_support_api::resolve_advapi32_symbol(
            SymbolLookup::Name("RevertToSelf"),
        ) else {
            panic!("RevertToSelf must resolve via advapi32.dll");
        };
        let Some(set_tt_va) = crate::dxvk_support_api::resolve_advapi32_symbol(
            SymbolLookup::Name("SetThreadToken"),
        ) else {
            panic!("SetThreadToken must resolve via advapi32.dll");
        };
        let Some(imp_user_va) = crate::dxvk_support_api::resolve_advapi32_symbol(
            SymbolLookup::Name("ImpersonateLoggedOnUser"),
        ) else {
            panic!("ImpersonateLoggedOnUser must resolve via advapi32.dll");
        };
        let Some(imp_pipe_va) = crate::dxvk_support_api::resolve_advapi32_symbol(
            SymbolLookup::Name("ImpersonateNamedPipeClient"),
        ) else {
            panic!("ImpersonateNamedPipeClient must resolve via advapi32.dll");
        };

        // SAFETY: Seluruh alamat berasal dari resolver `advapi32.dll` ber-ABI `extern "win64"`.
        let (imp_anon, revert, set_tt, imp_user, imp_pipe) = unsafe {
            (
                core::mem::transmute::<*const (), extern "win64" fn(u64) -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(imp_anon_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn() -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(revert_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn(*const u64, u64) -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(set_tt_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn(u64) -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(imp_user_va.as_u64()).unwrap_or(0),
                    ),
                ),
                core::mem::transmute::<*const (), extern "win64" fn(u64) -> i32>(
                    core::ptr::with_exposed_provenance::<()>(
                        usize::try_from(imp_pipe_va.as_u64()).unwrap_or(0),
                    ),
                ),
            )
        };

        // Handle pseudo GetCurrentThread() = -2 (0xFFFF_FFFF_FFFF_FFFE)
        assert_eq!(imp_anon(u64::MAX - 1), 1);
        assert_eq!(revert(), 1);
        assert_eq!(imp_anon(0), 0);
        assert_eq!(win64_get_last_error(), ERROR_INVALID_HANDLE);

        assert_eq!(set_tt(core::ptr::null(), 0), 1);
        assert_eq!(imp_user(0), 0);
        assert_eq!(win64_get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(imp_user(0x100), 1);

        assert_eq!(imp_pipe(0), 0);
        assert_eq!(win64_get_last_error(), ERROR_INVALID_HANDLE);
        assert_eq!(imp_pipe(0x200), 1);
    }
}
