// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `crypt32.dll`, `wintrust.dll`, dan `CryptoProvider`.

pub(crate) static CRYPTO_PROVIDER_TEST_LOCK: crate::runtime::sync_primitives::FutexLock<()> = crate::runtime::sync_primitives::FutexLock::new(());

mod provider_tests {
    use smallvec::SmallVec;
    use super::super::provider::*;
    use super::CRYPTO_PROVIDER_TEST_LOCK;
    use windows_runtime::net_crypto::crypto_types::*;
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
        let Some(va) = resolve_bcrypt_ext_symbol(name) else {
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

mod cert_wintrust_tests {
    extern crate alloc;
    use super::super::cert_chain::*;
    use super::super::cert_store::*;
    use super::super::wintrust::*;
    use portable_executable::SymbolLookup;
    use windows_runtime::symbols::SymbolRegistry;
    
    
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

    #[test]
    fn wintrust_acquire_context_creates_catroot_and_calc_hash_works_when_stub_disabled() {
        let mut thread_ctx = match crate::runtime::thread::ThreadContext::allocate(
            0x1_4000_0000,
            0x7FFF_1000,
            0x7FFF_0000,
        ) {
            Ok(c) => c,
            Err(err) => panic!("ThreadContext failed: {err:?}"),
        };
        let self_ptr = core::ptr::from_mut(&mut thread_ctx);
        thread_ctx.set_host_context_ptr(self_ptr);
        assert_eq!(thread_ctx.install_gs(), Ok(()));

        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _rt = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

        set_stub_wintrust_enabled(false);
        let mut h_admin = 0u64;
        assert_eq!(wintrust_acquire_context(&mut h_admin, 0, 0), 1);
        assert_ne!(h_admin, 0);

        // Pastikan folder catroot GUID tercipta di dalam prefix aktif.
        let catroot_exists = crate::win32::kernel32::with_active_runtime(|st| {
            let resolved = st.module_loader.filesystem().resolve_existing_path(
                r"C:\windows\system32\catroot\{127d0a1d-4ef2-11d1-8608-00c04fc295ee}",
            );
            resolved.is_ok_and(|nul| {
                crate::platform::syscall::sys_openat(
                    crate::platform::syscall::FileDescriptor::AT_FDCWD,
                    &nul,
                    crate::platform::syscall::O_RDONLY | crate::platform::syscall::O_CLOEXEC,
                    0,
                )
                .map(|fd| {
                    let _ = crate::platform::syscall::sys_close(fd);
                    true
                })
                .unwrap_or(false)
            })
        })
        .unwrap_or(false);
        assert!(catroot_exists, "CryptCATAdminAcquireContext must create catroot GUID directory");

        // Buat file PE sementara lalu hitung hash 2 tahap via handle Win32.
        let mut pe = alloc::vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
        let opt = 0x98usize;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        let sh = opt + 0xF0;
        pe[sh..sh + 5].copy_from_slice(b".text");
        pe[sh + 16..sh + 20].copy_from_slice(&0x200u32.to_le_bytes());
        pe[sh + 20..sh + 24].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x200] = 0xC3;

        let expected = windows_runtime::net_crypto::digest::compute_pe_authenticode_digest(&pe, false);
        let test_path_dos = r"C:\temp\wt_hash_test.exe";
        let _ = crate::win32::kernel32::with_active_runtime(|st| {
            let Some(c_map) = st
                .module_loader
                .filesystem()
                .drive_map()
                .find_drive(windows_runtime::core::path::DriveLetter::C)
            else {
                return;
            };
            let mut dir = smallvec::SmallVec::<[u8; 512]>::new();
            dir.extend_from_slice(c_map.host_root());
            if dir.last() != Some(&b'/') {
                dir.push(b'/');
            }
            dir.extend_from_slice(b"temp\0");
            let _ = crate::platform::syscall::sys_mkdirat(
                crate::platform::syscall::FileDescriptor::AT_FDCWD,
                &dir,
                0o755,
            );
            if let Ok(nul) = st.module_loader.filesystem().resolve_path_for_create(test_path_dos)
                && let Ok(fd) = crate::platform::syscall::sys_openat(
                    crate::platform::syscall::FileDescriptor::AT_FDCWD,
                    &nul,
                    crate::platform::syscall::O_WRONLY
                        | crate::platform::syscall::O_CREAT
                        | crate::platform::syscall::O_TRUNC
                        | crate::platform::syscall::O_CLOEXEC,
                    0o644,
                )
            {
                let _ = crate::platform::syscall::sys_write(fd, &pe);
                let _ = crate::platform::syscall::sys_close(fd);
            }
        });
        let wide_path = utf8_to_utf16le(test_path_dos);
        let mut wide_nul = alloc::vec::Vec::with_capacity(wide_path.len() + 1);
        wide_nul.extend_from_slice(&wide_path);
        wide_nul.push(0);
        let h_file = crate::win32::kernel32::win64_create_file_w(
            wide_nul.as_ptr(),
            0x8000_0000, // GENERIC_READ
            1,
            core::ptr::null_mut(),
            3, // OPEN_EXISTING
            0,
            0,
        );
        assert_ne!(h_file, windows_runtime::core::nt_types::Handle::INVALID_HANDLE_VALUE.0);

        let mut hash_len = 0u32;
        assert_eq!(wintrust_calc_hash(h_file, &mut hash_len, core::ptr::null_mut(), 0), 1);
        assert_eq!(hash_len, 20);
        let mut hash_buf = [0u8; 20];
        assert_eq!(wintrust_calc_hash(h_file, &mut hash_len, hash_buf.as_mut_ptr(), 0), 1);
        assert_eq!(&hash_buf[..], expected.as_bytes());

        // EnumCatalogFromHash pada catroot kosong wajib mengembalikan 0 dan ERROR_NOT_FOUND (1168).
        assert_eq!(
            wintrust_enum_catalog_from_hash(h_admin, hash_buf.as_ptr(), 20, 0, core::ptr::null_mut()),
            0
        );
        assert_eq!(crate::win32::kernel32::win64_get_last_error(), 1168);
        let _ = crate::win32::kernel32::win64_close_handle(h_file);
        assert_eq!(wintrust_release_context(h_admin, 0), 1);
        thread_ctx.clear_host_context_ptr();
        thread_ctx.reset_gs();
    }

    #[test]
    fn wintrust_win_verify_trust_populates_wthelper_state_and_rejects_unsigned_or_bad_digest() {
        let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
        let state = crate::win32::kernel32::tests::make_test_state_for_sibling();
        let lock = crate::runtime::sync_primitives::FutexLock::new(state);
        let _rt = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

        // Pastikan seluruh simbol WTHelper* & WinVerifyTrustEx / CryptCATAdmin*2 teresolusi.
        for sym in [
            "CryptCATAdminAcquireContext2",
            "CryptCATAdminCalcHashFromFileHandle2",
            "WinVerifyTrustEx",
            "WTHelperGetProvCertFromChain",
            "WTHelperGetProvSignerFromChain",
            "WTHelperProvDataFromStateData",
        ] {
            assert!(
                resolve_wintrust_symbol(SymbolLookup::Name(sym)).is_some(),
                "missing wintrust.dll!{sym}"
            );
        }

        // Bangun PE unsigned dan PE signed dengan digest cocok vs tidak cocok.
        let build_pe = |sig_digest_override: Option<[u8; 20]>| -> alloc::vec::Vec<u8> {
            let mut pe = alloc::vec![0u8; 0x400];
            pe[0..2].copy_from_slice(b"MZ");
            pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
            pe[0x80..0x84].copy_from_slice(b"PE\0\0");
            pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
            pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes());
            let opt = 0x98usize;
            pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
            pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
            let sh = opt + 0xF0;
            pe[sh..sh + 5].copy_from_slice(b".text");
            pe[sh + 16..sh + 20].copy_from_slice(&0x200u32.to_le_bytes());
            pe[sh + 20..sh + 24].copy_from_slice(&0x200u32.to_le_bytes());
            pe[0x200] = 0xC3;
            let Some(dig) = sig_digest_override else {
                return pe;
            };
            let cert = build_synthetic_x509_der(b"TestCodeSign", &[0x01]);
            // SpcIndirectDataContent { data, messageDigest: DigestInfo { sha1, dig } }
            let alg_sha1 = der_tlv(0x30, &der_tlv(0x06, &[0x2B, 0x0E, 0x03, 0x02, 0x1A]));
            let mut di_body = alloc::vec::Vec::new();
            di_body.extend_from_slice(&alg_sha1);
            di_body.extend_from_slice(&der_tlv(0x04, &dig));
            let mut spc_body = alloc::vec::Vec::new();
            spc_body.extend_from_slice(&der_tlv(0x30, &[]));
            spc_body.extend_from_slice(&der_tlv(0x30, &di_body));
            let spc = der_tlv(0x30, &spc_body);
            let mut eci_body = alloc::vec::Vec::new();
            eci_body.extend_from_slice(&der_tlv(0x06, &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04]));
            eci_body.extend_from_slice(&der_tlv(0xA0, &spc));
            let mut sd_body = alloc::vec::Vec::new();
            sd_body.extend_from_slice(&der_tlv(0x02, &[1]));
            sd_body.extend_from_slice(&der_tlv(0x31, &[]));
            sd_body.extend_from_slice(&der_tlv(0x30, &eci_body));
            sd_body.extend_from_slice(&der_tlv(0xA0, &cert));
            sd_body.extend_from_slice(&der_tlv(0x31, &[]));
            let ci = der_tlv(0x30, &[
                der_tlv(0x06, &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02]),
                der_tlv(0xA0, &der_tlv(0x30, &sd_body)),
            ].concat());
            let mut wc = alloc::vec::Vec::new();
            let dw_len = u32::try_from(8 + ci.len()).unwrap_or(8);
            wc.extend_from_slice(&dw_len.to_le_bytes());
            wc.extend_from_slice(&0x0200u16.to_le_bytes());
            wc.extend_from_slice(&0x0002u16.to_le_bytes()); // WIN_CERT_TYPE_PKCS_SIGNED_DATA
            wc.extend_from_slice(&ci);
            let cert_off = u32::try_from(pe.len()).unwrap_or(0);
            let cert_sz = u32::try_from(wc.len()).unwrap_or(0);
            pe[opt + 112 + 32..opt + 112 + 36].copy_from_slice(&cert_off.to_le_bytes());
            pe[opt + 112 + 36..opt + 112 + 40].copy_from_slice(&cert_sz.to_le_bytes());
            pe.extend_from_slice(&wc);
            pe
        };

        let write_temp = |dos: &str, bytes: &[u8]| {
            let _ = crate::win32::kernel32::with_active_runtime(|st| {
                let Some(c_map) = st
                    .module_loader
                    .filesystem()
                    .drive_map()
                    .find_drive(windows_runtime::core::path::DriveLetter::C)
                else {
                    return;
                };
                let mut dir = smallvec::SmallVec::<[u8; 512]>::new();
                dir.extend_from_slice(c_map.host_root());
                if dir.last() != Some(&b'/') {
                    dir.push(b'/');
                }
                dir.extend_from_slice(b"temp\0");
                let _ = crate::platform::syscall::sys_mkdirat(
                    crate::platform::syscall::FileDescriptor::AT_FDCWD,
                    &dir,
                    0o755,
                );
                if let Ok(nul) = st.module_loader.filesystem().resolve_path_for_create(dos)
                    && let Ok(fd) = crate::platform::syscall::sys_openat(
                        crate::platform::syscall::FileDescriptor::AT_FDCWD,
                        &nul,
                        crate::platform::syscall::O_WRONLY
                            | crate::platform::syscall::O_CREAT
                            | crate::platform::syscall::O_TRUNC
                            | crate::platform::syscall::O_CLOEXEC,
                        0o644,
                    )
                {
                    let _ = crate::platform::syscall::sys_write(fd, bytes);
                    let _ = crate::platform::syscall::sys_close(fd);
                }
            });
        };

        let unsigned = build_pe(None);
        let good_dig = match windows_runtime::net_crypto::digest::compute_pe_authenticode_digest(&unsigned, false) {
            windows_runtime::net_crypto::digest::AuthenticodeDigest::Sha1(d) => d,
            _ => [0u8; 20],
        };
        let bad_signed = build_pe(Some([0x55u8; 20]));
        let good_signed = build_pe(Some(good_dig));

        write_temp(r"C:\temp\wt_unsigned.exe", &unsigned);
        write_temp(r"C:\temp\wt_bad.exe", &bad_signed);
        write_temp(r"C:\temp\wt_good.exe", &good_signed);

        // 1. Unsigned -> TRUST_E_NOSIGNATURE (0x800B0100)
        set_stub_wintrust_enabled(false);
        let run_wvt = |dos: &str, action: u32, prev_state: u64| -> (u32, u64) {
            let w = utf8_to_utf16le(dos);
            let mut wn = alloc::vec::Vec::with_capacity(w.len() + 1);
            wn.extend_from_slice(&w);
            wn.push(0);
            let fi = super::super::authenticode::WinTrustFileInfoLayout {
                cb_struct: 32,
                padding0: 0,
                pcwsz_file_path: wn.as_ptr().addr() as u64,
                h_file: 0,
                pg_known_subject: 0,
            };
            let mut wd = super::super::authenticode::WinTrustDataLayout {
                cb_struct: 88,
                padding0: 0,
                p_policy_callback_data: 0,
                p_sip_client_data: 0,
                dw_ui_choice: 2,
                fdw_revocation_checks: 0,
                dw_union_choice: 1, // WTD_CHOICE_FILE
                padding1: 0,
                p_union: core::ptr::from_ref(&fi).addr() as u64,
                dw_state_action: action,
                padding2: 0,
                h_wvt_state_data: prev_state,
                pwsz_url_reference: 0,
                dw_prov_flags: 0,
                dw_ui_context: 0,
                p_signature_settings: 0,
            };
            let rc = wintrust_win_verify_trust(0, 0, core::ptr::from_mut(&mut wd).addr() as u64);
            (rc, wd.h_wvt_state_data)
        };

        let (rc_u, _) = run_wvt(r"C:\temp\wt_unsigned.exe", 0, 0);
        assert_eq!(rc_u, 0x800B_0100);
        let (rc_b, _) = run_wvt(r"C:\temp\wt_bad.exe", 0, 0);
        assert_eq!(rc_b, 0x8009_6010);

        for stub_mode in [false, true] {
            set_stub_wintrust_enabled(stub_mode);
            let (rc_g, st_h) = run_wvt(r"C:\temp\wt_good.exe", 1, 0);
            assert_eq!(rc_g, 0, "stub_mode={stub_mode}");
            assert_ne!(st_h, 0, "hWVTStateData must be non-null");
            let prov = wintrust_helper_prov_data_from_state_data(st_h);
            assert_ne!(prov, 0);
            let sgnr = wintrust_helper_get_prov_signer_from_chain(prov, 0, 0, 0);
            assert_ne!(sgnr, 0);
            let cert_entry = wintrust_helper_get_prov_cert_from_chain(sgnr, 0);
            assert_ne!(cert_entry, 0);
            // Verify Win64 CRYPT_PROVIDER_DATA offsets (csSigners@0x78, pasSigners@0x80) and non-null pCert.
            assert_eq!(
                core::mem::offset_of!(super::super::authenticode::CryptProviderDataLayout, cs_signers),
                0x78
            );
            assert_eq!(
                core::mem::offset_of!(super::super::authenticode::CryptProviderDataLayout, pas_signers),
                0x80
            );
            // SAFETY: `cert_entry` menunjuk `CryptProviderCertLayout` valid selama `st_h` belum ditutup.
            let p_cert = unsafe {
                core::ptr::with_exposed_provenance::<super::super::authenticode::CryptProviderCertLayout>(
                    usize::try_from(cert_entry).unwrap_or(0),
                )
                .read_unaligned()
                .p_cert
            };
            assert_ne!(p_cert, 0, "CRYPT_PROVIDER_CERT.pCert must be populated for signed PE");
            let (rc_c, cleared) = run_wvt(r"C:\temp\wt_good.exe", 2, st_h);
            assert_eq!(rc_c, 0);
            assert_eq!(cleared, 0);
            assert_eq!(wintrust_helper_prov_data_from_state_data(st_h), 0);
        }
        set_stub_wintrust_enabled(false);
    }
    
}
