// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `hooks.rs`.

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
