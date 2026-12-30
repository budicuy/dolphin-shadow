// Copyright (c) budicuy by dolphin developer 2026
//! Perhitungan digest SHA-1 / SHA-256 (FIPS 180-4) dan PE Authenticode murni `#![no_std]`.

/// AuthenticodeDigest - Hasil hash PE Authenticode (SHA-1 20 byte atau SHA-256 32 byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthenticodeDigest {
    /// Digest SHA-1 (20 byte).
    Sha1([u8; 20]),
    /// Digest SHA-256 (32 byte).
    Sha256([u8; 32]),
}

impl AuthenticodeDigest {
    /// as_bytes - Mengembalikan irisan byte digest mentah.
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Sha1(b) => b.as_slice(),
            Self::Sha256(b) => b.as_slice(),
        }
    }
}

/// sha1_digest - Menghitung digest SHA-1 FIPS 180-4 untuk `data`.
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut s = Sha1State::new();
    s.update(data);
    s.finalize()
}

/// sha256_digest - Menghitung digest SHA-256 FIPS 180-4 untuk `data`.
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    let mut s = Sha256State::new();
    s.update(data);
    s.finalize()
}

/// compute_pe_authenticode_digest - Menghitung digest PE Authenticode (skip `CheckSum` & `DataDirectory[SECURITY]`).
///
/// # Parameters
/// - `pe_bytes`: Isi mentah file PE atau file biner umum (fallback hash penuh bila bukan PE valid).
/// - `sha256`: `true` untuk SHA-256, `false` untuk SHA-1.
pub fn compute_pe_authenticode_digest(pe_bytes: &[u8], sha256: bool) -> AuthenticodeDigest {
    if sha256 {
        let mut s = Sha256State::new();
        feed_pe_authenticode(pe_bytes, &mut |chunk| s.update(chunk));
        AuthenticodeDigest::Sha256(s.finalize())
    } else {
        let mut s = Sha1State::new();
        feed_pe_authenticode(pe_bytes, &mut |chunk| s.update(chunk));
        AuthenticodeDigest::Sha1(s.finalize())
    }
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*data.get(off)?, *data.get(off + 1)?]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes([
        *data.get(off)?,
        *data.get(off + 1)?,
        *data.get(off + 2)?,
        *data.get(off + 3)?,
    ]))
}

fn feed_pe_authenticode(pe_bytes: &[u8], feed: &mut dyn FnMut(&[u8])) {
    let Some(parsed) = parse_pe_hash_layout(pe_bytes) else {
        feed(pe_bytes);
        return;
    };
    let checksum_end = parsed.checksum_off.saturating_add(4);
    let cert_dir_end = parsed.cert_dir_off.saturating_add(8);

    if let Some(s) = pe_bytes.get(..parsed.checksum_off) {
        feed(s);
    }
    if let Some(s) = pe_bytes.get(checksum_end..parsed.cert_dir_off) {
        feed(s);
    }
    if let Some(s) = pe_bytes.get(cert_dir_end..parsed.size_of_headers) {
        feed(s);
    }

    let mut sections = [(0usize, 0usize); 96];
    let mut sec_count = 0usize;
    for idx in 0..parsed.num_sections {
        if sec_count >= sections.len() {
            break;
        }
        let sh_off = parsed.sec_table_off.saturating_add(idx.saturating_mul(40));
        let Some(raw_size) = read_u32_le(pe_bytes, sh_off + 16).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        let Some(raw_ptr) = read_u32_le(pe_bytes, sh_off + 20).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        if raw_size == 0 {
            continue;
        }
        sections[sec_count] = (raw_ptr, raw_size);
        sec_count += 1;
    }
    // Insertion sort berdasarkan `PointerToRawData` (bebas alokasi heap).
    for i in 1..sec_count {
        let key = sections[i];
        let mut j = i;
        while j > 0 && sections[j - 1].0 > key.0 {
            sections[j] = sections[j - 1];
            j -= 1;
        }
        sections[j] = key;
    }

    let mut sum_hashed = parsed.size_of_headers.min(pe_bytes.len());
    for &(raw_ptr, raw_size) in &sections[..sec_count] {
        let end = raw_ptr.saturating_add(raw_size).min(pe_bytes.len());
        if raw_ptr < end {
            feed(&pe_bytes[raw_ptr..end]);
            sum_hashed = sum_hashed.saturating_add(end - raw_ptr);
        }
    }

    let tail_limit = if parsed.cert_table_size > 0 && parsed.cert_table_off >= sum_hashed {
        parsed.cert_table_off.min(pe_bytes.len())
    } else {
        pe_bytes.len()
    };
    if sum_hashed < tail_limit {
        feed(&pe_bytes[sum_hashed..tail_limit]);
    }
    if parsed.cert_table_size > 0 && parsed.cert_table_off >= sum_hashed {
        let after_cert = parsed.cert_table_off.saturating_add(parsed.cert_table_size);
        if after_cert < pe_bytes.len() {
            feed(&pe_bytes[after_cert..]);
        }
    }
}

struct PeHashLayout {
    checksum_off: usize,
    cert_dir_off: usize,
    size_of_headers: usize,
    num_sections: usize,
    sec_table_off: usize,
    cert_table_off: usize,
    cert_table_size: usize,
}

fn parse_pe_hash_layout(pe_bytes: &[u8]) -> Option<PeHashLayout> {
    if pe_bytes.len() < 0x40 || pe_bytes.get(0..2) != Some(b"MZ") {
        return None;
    }
    let pe_off = usize::try_from(read_u32_le(pe_bytes, 0x3C)?).ok()?;
    if pe_bytes.get(pe_off..pe_off.checked_add(4)?) != Some(b"PE\0\0") {
        return None;
    }
    let num_sections = usize::from(read_u16_le(pe_bytes, pe_off + 6)?);
    let size_of_opt = usize::from(read_u16_le(pe_bytes, pe_off + 20)?);
    let opt_off = pe_off.checked_add(24)?;
    let magic = read_u16_le(pe_bytes, opt_off)?;
    let dd_rel = match magic {
        0x010B => 96usize,
        0x020B => 112usize,
        _ => return None,
    };
    let checksum_off = opt_off.checked_add(64)?;
    let cert_dir_off = opt_off.checked_add(dd_rel + 4 * 8)?;
    let size_of_headers = usize::try_from(read_u32_le(pe_bytes, opt_off + 60)?).ok()?;
    if size_of_headers > pe_bytes.len() || cert_dir_off + 8 > size_of_headers {
        return None;
    }
    let cert_table_off = usize::try_from(read_u32_le(pe_bytes, cert_dir_off)?).ok()?;
    let cert_table_size = usize::try_from(read_u32_le(pe_bytes, cert_dir_off + 4)?).ok()?;
    let sec_table_off = opt_off.checked_add(size_of_opt)?;
    Some(PeHashLayout {
        checksum_off,
        cert_dir_off,
        size_of_headers,
        num_sections,
        sec_table_off,
        cert_table_off,
        cert_table_size,
    })
}

struct Sha1State {
    h: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha1State {
    const fn new() -> Self {
        Self {
            h: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(u64::try_from(data.len()).unwrap_or(0));
        let mut off = 0usize;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            off += take;
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while off + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[off..off + 64]);
            self.compress(&block);
            off += 64;
        }
        if off < data.len() {
            let rem = data.len() - off;
            self.buf[..rem].copy_from_slice(&data[off..]);
            self.buf_len = rem;
        }
    }

    fn finalize(mut self) -> [u8; 20] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf = [0; 64];
        } else {
            for b in &mut self.buf[self.buf_len..56] {
                *b = 0;
            }
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 20];
        for (i, &w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = self.h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
    }
}

const SHA256_K: [u32; 64] = [
    0x428A_2F98, 0x7137_4491, 0xB5C0_FBCF, 0xE9B5_DBA5, 0x3956_C25B, 0x59F1_11F1, 0x923F_82A4, 0xAB1C_5ED5,
    0xD807_AA98, 0x1283_5B01, 0x2431_85BE, 0x550C_7DC3, 0x72BE_5D74, 0x80DE_B1FE, 0x9BDC_06A7, 0xC19B_F174,
    0xE49B_69C1, 0xEFBE_4786, 0x0FC1_9DC6, 0x240C_A1CC, 0x2DE9_2C6F, 0x4A74_84AA, 0x5CB0_A9DC, 0x76F9_88DA,
    0x983E_5152, 0xA831_C66D, 0xB003_27C8, 0xBF59_7FC7, 0xC6E0_0BF3, 0xD5A7_9147, 0x06CA_6351, 0x1429_2967,
    0x27B7_0A85, 0x2E1B_2138, 0x4D2C_6DFC, 0x5338_0D13, 0x650A_7354, 0x766A_0ABB, 0x81C2_C92E, 0x9272_2C85,
    0xA2BF_E8A1, 0xA81A_664B, 0xC24B_8B70, 0xC76C_51A3, 0xD192_E819, 0xD699_0624, 0xF40E_3585, 0x106A_A070,
    0x19A4_C116, 0x1E37_6C08, 0x2748_774C, 0x34B0_BCB5, 0x391C_0CB3, 0x4ED8_AA4A, 0x5B9C_CA4F, 0x682E_6FF3,
    0x748F_82EE, 0x78A5_636F, 0x84C8_7814, 0x8CC7_0208, 0x90BE_FFFA, 0xA450_6CEB, 0xBEF9_A3F7, 0xC671_78F2,
];

struct Sha256State {
    h: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256State {
    const fn new() -> Self {
        Self {
            h: [
                0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
                0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(u64::try_from(data.len()).unwrap_or(0));
        let mut off = 0usize;
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            off += take;
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while off + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[off..off + 64]);
            self.compress(&block);
            off += 64;
        }
        if off < data.len() {
            let rem = data.len() - off;
            self.buf[..rem].copy_from_slice(&data[off..]);
            self.buf_len = rem;
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf = [0; 64];
        } else {
            for b in &mut self.buf[self.buf_len..56] {
                *b = 0;
            }
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = [0u8; 32];
        for (i, &w) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
        self.h[5] = self.h[5].wrapping_add(f);
        self.h[6] = self.h[6].wrapping_add(g);
        self.h[7] = self.h[7].wrapping_add(h);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_sha1_and_sha256_match_rfc_vectors_and_pe_authenticode_skips_checksum_and_security_dir() {
        assert_eq!(
            sha1_digest(b""),
            [
                0xDA, 0x39, 0xA3, 0xEE, 0x5E, 0x6B, 0x4B, 0x0D, 0x32, 0x55,
                0xBF, 0xEF, 0x95, 0x60, 0x18, 0x90, 0xAF, 0xD8, 0x07, 0x09,
            ]
        );
        assert_eq!(
            sha1_digest(b"abc"),
            [
                0xA9, 0x99, 0x3E, 0x36, 0x47, 0x06, 0x81, 0x6A, 0xBA, 0x3E,
                0x25, 0x71, 0x78, 0x50, 0xC2, 0x6C, 0x9C, 0xD0, 0xD8, 0x9D,
            ]
        );
        assert_eq!(
            sha256_digest(b""),
            [
                0xE3, 0xB0, 0xC4, 0x42, 0x98, 0xFC, 0x1C, 0x14, 0x9A, 0xFB, 0xF4, 0xC8, 0x99, 0x6F, 0xB9, 0x24,
                0x27, 0xAE, 0x41, 0xE4, 0x64, 0x9B, 0x93, 0x4C, 0xA4, 0x95, 0x99, 0x1B, 0x78, 0x52, 0xB8, 0x55,
            ]
        );
        assert_eq!(
            sha256_digest(b"abc"),
            [
                0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA, 0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23,
                0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C, 0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD,
            ]
        );

        let mut pe = [0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
        pe[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader = 0xF0 (PE32+)
        let opt = 0x98usize;
        pe[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        let sh = opt + 0xF0;
        pe[sh..sh + 5].copy_from_slice(b".text");
        pe[sh + 16..sh + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
        pe[sh + 20..sh + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
        pe[0x200] = 0xC3;

        let base_sha1 = compute_pe_authenticode_digest(&pe, false);
        let base_sha256 = compute_pe_authenticode_digest(&pe, true);

        // Mengubah CheckSum & DataDirectory[SECURITY] tidak boleh mengubah digest.
        let mut pe_hdr_mod = pe;
        pe_hdr_mod[opt + 64..opt + 68].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        pe_hdr_mod[opt + 112 + 32..opt + 112 + 40].copy_from_slice(&0x1234_5678_0000_0400u64.to_le_bytes());
        assert_eq!(compute_pe_authenticode_digest(&pe_hdr_mod, false), base_sha1);
        assert_eq!(compute_pe_authenticode_digest(&pe_hdr_mod, true), base_sha256);

        // Mengubah 1 byte di `.text` wajib mengubah digest.
        let mut pe_text_mod = pe;
        pe_text_mod[0x200] = 0x90;
        assert_ne!(compute_pe_authenticode_digest(&pe_text_mod, false), base_sha1);
        assert_ne!(compute_pe_authenticode_digest(&pe_text_mod, true), base_sha256);
    }
}
