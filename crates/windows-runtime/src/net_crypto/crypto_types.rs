// Copyright (c) budicuy by dolphin developer 2026
//! Tipe domain, konstanta, dan layout ABI fixed-width untuk kriptografi BCrypt (`#![no_std]`).

/// Flag `BCRYPT_ALG_HANDLE_HMAC_FLAG` pada `BCryptOpenAlgorithmProvider`.
pub const BCRYPT_ALG_HANDLE_HMAC_FLAG: u32 = 0x0000_0008;

/// Flag `BCRYPT_BLOCK_PADDING` (PKCS#7) pada `BCryptEncrypt`.
pub const BCRYPT_BLOCK_PADDING: u32 = 0x0000_0001;

/// Tag bit-atas untuk mencegah tabrakan nilai handle BCrypt dengan `HandleTable` / SCM.
pub const BCRYPT_ALG_HANDLE_TAG: u64 = 0xBC01_0000_0000_0000;
/// Tag bit-atas untuk `BCryptHashHandle`.
pub const BCRYPT_HASH_HANDLE_TAG: u64 = 0xBC02_0000_0000_0000;
/// Tag bit-atas untuk `BCryptKeyHandle`.
pub const BCRYPT_KEY_HANDLE_TAG: u64 = 0xBC03_0000_0000_0000;

/// BCryptAlgHandle - Handle ter-tag untuk penyedia algoritma BCrypt.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BCryptAlgHandle(pub u64);

/// BCryptHashHandle - Handle ter-tag untuk objek hash/HMAC BCrypt.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BCryptHashHandle(pub u64);

/// BCryptKeyHandle - Handle ter-tag untuk kunci simetris BCrypt.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BCryptKeyHandle(pub u64);

/// CryptoAlgorithm - Algoritma kriptografi yang didukung `CryptoProvider`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CryptoAlgorithm {
    /// Digest SHA-256 (32 byte).
    Sha256,
    /// Digest SHA-384 (48 byte).
    Sha384,
    /// Digest SHA-512 (64 byte).
    Sha512,
    /// Digest SHA-1 (20 byte).
    Sha1,
    /// Digest MD5 (16 byte).
    Md5,
    /// Block cipher simetris AES (128/192/256-bit).
    Aes,
}

impl CryptoAlgorithm {
    /// digest_len - Mengembalikan panjang output digest dalam byte untuk algoritma hash.
    ///
    /// # Returns
    /// `Some(length)` untuk algoritma hash, atau `None` untuk cipher simetris (`Aes`).
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn digest_len(self) -> Option<u32> {
        match self {
            Self::Sha256 => Some(32),
            Self::Sha384 => Some(48),
            Self::Sha512 => Some(64),
            Self::Sha1 => Some(20),
            Self::Md5 => Some(16),
            Self::Aes => None,
        }
    }

    /// block_len - Mengembalikan ukuran blok dalam byte.
    ///
    /// # Returns
    /// Ukuran blok (16 untuk AES, 64/128 untuk keluarga SHA/MD5).
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn block_len(self) -> u32 {
        match self {
            Self::Aes => 16,
            Self::Sha256 | Self::Sha1 | Self::Md5 => 64,
            Self::Sha384 | Self::Sha512 => 128,
        }
    }
}

/// CipherChainingMode - Mode chaining untuk cipher blok simetris AES.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherChainingMode {
    /// Cipher Block Chaining (`ChainingModeCBC`).
    Cbc,
    /// Galois/Counter Mode (`ChainingModeGCM`).
    Gcm,
}

/// BCryptAuthCipherModeInfoLayout - Layout Win64 fixed-width untuk `BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO` (88 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BCryptAuthCipherModeInfoLayout {
    /// Ukuran struct (`88`).
    pub cb_size: u32,
    /// Versi struktur info (`1`).
    pub dw_info_version: u32,
    /// Pointer nonce/IV guest.
    pub pb_nonce: u64,
    /// Panjang nonce dalam byte.
    pub cb_nonce: u32,
    /// Padding alignment x64 sebelum pointer `pb_auth_data`.
    pub _pad0: u32,
    /// Pointer Additional Authenticated Data (AAD).
    pub pb_auth_data: u64,
    /// Panjang AAD dalam byte.
    pub cb_auth_data: u32,
    /// Padding alignment x64 sebelum pointer `pb_tag`.
    pub _pad1: u32,
    /// Pointer buffer authentication tag.
    pub pb_tag: u64,
    /// Panjang authentication tag dalam byte.
    pub cb_tag: u32,
    /// Padding alignment x64 sebelum pointer `pb_mac_context`.
    pub _pad2: u32,
    /// Pointer buffer konteks MAC (opsional).
    pub pb_mac_context: u64,
    /// Panjang buffer konteks MAC.
    pub cb_mac_context: u32,
    /// Panjang kumulatif AAD.
    pub cb_aad: u32,
    /// Panjang kumulatif data terenkripsi.
    pub cb_data: u64,
    /// Flag mode autentikasi.
    pub dw_flags: u32,
    /// Padding ekor struct hingga kelipatan 8 byte (`88`).
    pub _pad3: u32,
}

const _: () = assert!(core::mem::size_of::<BCryptAuthCipherModeInfoLayout>() == 88);
const _: () = assert!(core::mem::offset_of!(BCryptAuthCipherModeInfoLayout, pb_nonce) == 8);
const _: () = assert!(core::mem::offset_of!(BCryptAuthCipherModeInfoLayout, pb_auth_data) == 24);
const _: () = assert!(core::mem::offset_of!(BCryptAuthCipherModeInfoLayout, pb_tag) == 40);
const _: () = assert!(core::mem::offset_of!(BCryptAuthCipherModeInfoLayout, pb_mac_context) == 56);
const _: () = assert!(core::mem::offset_of!(BCryptAuthCipherModeInfoLayout, cb_data) == 72);
const _: () = assert!(core::mem::offset_of!(BCryptAuthCipherModeInfoLayout, dw_flags) == 80);

/// parse_bcrypt_algorithm - Mengurai nama algoritma BCrypt (UTF-8 ASCII) menjadi `CryptoAlgorithm`.
///
/// # Parameters
/// - `name`: Nama algoritma seperti `"SHA256"` atau `"AES"`.
///
/// # Returns
/// `Some(CryptoAlgorithm)` jika dikenal (case-insensitive ASCII), atau `None`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn parse_bcrypt_algorithm(name: &str) -> Option<CryptoAlgorithm> {
    if name.eq_ignore_ascii_case("SHA256") {
        Some(CryptoAlgorithm::Sha256)
    } else if name.eq_ignore_ascii_case("SHA384") {
        Some(CryptoAlgorithm::Sha384)
    } else if name.eq_ignore_ascii_case("SHA512") {
        Some(CryptoAlgorithm::Sha512)
    } else if name.eq_ignore_ascii_case("SHA1") {
        Some(CryptoAlgorithm::Sha1)
    } else if name.eq_ignore_ascii_case("MD5") {
        Some(CryptoAlgorithm::Md5)
    } else if name.eq_ignore_ascii_case("AES") {
        Some(CryptoAlgorithm::Aes)
    } else {
        None
    }
}

/// parse_bcrypt_chaining_mode - Mengurai nama mode chaining BCrypt menjadi `CipherChainingMode`.
///
/// # Parameters
/// - `name`: Nama mode seperti `"ChainingModeCBC"` atau `"ChainingModeGCM"`.
///
/// # Returns
/// `Some(CipherChainingMode)` jika dikenal (case-insensitive ASCII), atau `None`.
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap.
pub fn parse_bcrypt_chaining_mode(name: &str) -> Option<CipherChainingMode> {
    if name.eq_ignore_ascii_case("ChainingModeCBC") {
        Some(CipherChainingMode::Cbc)
    } else if name.eq_ignore_ascii_case("ChainingModeGCM") {
        Some(CipherChainingMode::Gcm)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_types_parses_algorithms_chaining_modes_and_digest_lengths() {
        assert_eq!(parse_bcrypt_algorithm("SHA256"), Some(CryptoAlgorithm::Sha256));
        assert_eq!(parse_bcrypt_algorithm("sha384"), Some(CryptoAlgorithm::Sha384));
        assert_eq!(parse_bcrypt_algorithm("SHA512"), Some(CryptoAlgorithm::Sha512));
        assert_eq!(parse_bcrypt_algorithm("SHA1"), Some(CryptoAlgorithm::Sha1));
        assert_eq!(parse_bcrypt_algorithm("MD5"), Some(CryptoAlgorithm::Md5));
        assert_eq!(parse_bcrypt_algorithm("AES"), Some(CryptoAlgorithm::Aes));
        assert_eq!(parse_bcrypt_algorithm("RC4"), None);
        assert_eq!(parse_bcrypt_algorithm(""), None);

        assert_eq!(CryptoAlgorithm::Sha256.digest_len(), Some(32));
        assert_eq!(CryptoAlgorithm::Sha384.digest_len(), Some(48));
        assert_eq!(CryptoAlgorithm::Sha512.digest_len(), Some(64));
        assert_eq!(CryptoAlgorithm::Sha1.digest_len(), Some(20));
        assert_eq!(CryptoAlgorithm::Md5.digest_len(), Some(16));
        assert_eq!(CryptoAlgorithm::Aes.digest_len(), None);

        assert_eq!(
            parse_bcrypt_chaining_mode("ChainingModeCBC"),
            Some(CipherChainingMode::Cbc)
        );
        assert_eq!(
            parse_bcrypt_chaining_mode("chainingmodegcm"),
            Some(CipherChainingMode::Gcm)
        );
        assert_eq!(parse_bcrypt_chaining_mode("ChainingModeECB"), None);
    }
}
