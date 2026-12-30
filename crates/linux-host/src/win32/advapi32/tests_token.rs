// Copyright (c) budicuy by dolphin developer 2026
//! Unit test token keamanan dan CryptoAPI warisan `advapi32.dll`.

use super::token_crypto::*;

const ERROR_INVALID_HANDLE: u32 = 6;

use crate::win32::crypt32::{
    CRYPTO_PROVIDER_TEST_LOCK, CryptoProvider, CryptoProviderError, set_crypto_provider,
};
use crate::runtime::thread::ThreadContext;
use crate::win32::kernel32::win64_get_last_error;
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

struct MockLegacyCrypto;

impl CryptoProvider for MockLegacyCrypto {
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

static MOCK_LEGACY_CRYPTO: MockLegacyCrypto = MockLegacyCrypto;

#[test]
fn token_lifecycle_open_get_elevation_user_sid_and_double_close_lifecycle() {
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
fn legacy_crypto_sha256_hash_round_trip_more_data_and_destroy_safety() {
    let _gs = TestGsGuard::install();
    let _crypto_guard = CRYPTO_PROVIDER_TEST_LOCK.lock();
    set_crypto_provider(Some(&MOCK_LEGACY_CRYPTO));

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
fn token_lifecycle_impersonation_apis_resolve_and_validate_handles() {
    let _gs = TestGsGuard::install();
    use portable_executable::SymbolLookup;

    let Some(imp_anon_va) = crate::win32::advapi32::dxvk_base::resolve_advapi32_symbol(
        SymbolLookup::Name("ImpersonateAnonymousToken"),
    ) else {
        panic!("ImpersonateAnonymousToken must resolve via advapi32.dll");
    };
    let Some(revert_va) = crate::win32::advapi32::dxvk_base::resolve_advapi32_symbol(
        SymbolLookup::Name("RevertToSelf"),
    ) else {
        panic!("RevertToSelf must resolve via advapi32.dll");
    };
    let Some(set_tt_va) = crate::win32::advapi32::dxvk_base::resolve_advapi32_symbol(
        SymbolLookup::Name("SetThreadToken"),
    ) else {
        panic!("SetThreadToken must resolve via advapi32.dll");
    };
    let Some(imp_user_va) = crate::win32::advapi32::dxvk_base::resolve_advapi32_symbol(
        SymbolLookup::Name("ImpersonateLoggedOnUser"),
    ) else {
        panic!("ImpersonateLoggedOnUser must resolve via advapi32.dll");
    };
    let Some(imp_pipe_va) = crate::win32::advapi32::dxvk_base::resolve_advapi32_symbol(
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
