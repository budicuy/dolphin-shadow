// Copyright (c) budicuy by dolphin developer 2026
//! Parser PEM `-----BEGIN CERTIFICATE-----` → DER dan dekoder Base64 ketat (Miri-verified).

extern crate alloc;

use alloc::vec::Vec;

const PEM_BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const PEM_END: &str = "-----END CERTIFICATE-----";

/// PemError - Kesalahan validasi format PEM atau karakter Base64.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PemError {
    /// Blok sertifikat tidak memiliki penutup `-----END CERTIFICATE-----`.
    Truncated,
    /// Isi Base64 mengandung karakter tidak valid atau padding rusak.
    InvalidBase64,
}

fn decode_b64_char(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_block(body: &str) -> Result<Vec<u8>, PemError> {
    let mut clean = Vec::with_capacity(body.len());
    for &b in body.as_bytes() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            continue;
        }
        clean.push(b);
    }
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return Err(PemError::InvalidBase64);
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    let mut i = 0usize;
    while i < clean.len() {
        let c0 = clean[i];
        let c1 = clean[i + 1];
        let c2 = clean[i + 2];
        let c3 = clean[i + 3];
        let v0 = decode_b64_char(c0).ok_or(PemError::InvalidBase64)?;
        let v1 = decode_b64_char(c1).ok_or(PemError::InvalidBase64)?;
        out.push((v0 << 2) | (v1 >> 4));
        if c2 == b'=' {
            if c3 != b'=' || i + 4 != clean.len() {
                return Err(PemError::InvalidBase64);
            }
        } else {
            let v2 = decode_b64_char(c2).ok_or(PemError::InvalidBase64)?;
            out.push((v1 << 4) | (v2 >> 2));
            if c3 == b'=' {
                if i + 4 != clean.len() {
                    return Err(PemError::InvalidBase64);
                }
            } else {
                let v3 = decode_b64_char(c3).ok_or(PemError::InvalidBase64)?;
                out.push((v2 << 6) | v3);
            }
        }
        i += 4;
    }
    Ok(out)
}

/// parse_pem_certificates - Mengekstrak seluruh sertifikat DER dari teks bundle PEM.
///
/// # Parameters
/// - `pem_text`: Isi teks berkas bundle CA (mis. `/etc/ssl/certs/ca-certificates.crt`).
///
/// # Returns
/// `Vec<Vec<u8>>` berisi byte DER setiap sertifikat berurutan.
///
/// # Errors
/// Mengembalikan `PemError::Truncated` atau `PemError::InvalidBase64` bila blok PEM rusak.
pub fn parse_pem_certificates(pem_text: &str) -> Result<Vec<Vec<u8>>, PemError> {
    let mut certs = Vec::new();
    let mut cursor = pem_text;
    while let Some(begin_pos) = cursor.find(PEM_BEGIN) {
        let after_begin = cursor
            .get(begin_pos + PEM_BEGIN.len()..)
            .ok_or(PemError::Truncated)?;
        let Some(end_pos) = after_begin.find(PEM_END) else {
            return Err(PemError::Truncated);
        };
        let body = after_begin.get(..end_pos).ok_or(PemError::Truncated)?;
        certs.push(decode_base64_block(body)?);
        cursor = after_begin
            .get(end_pos + PEM_END.len()..)
            .unwrap_or("");
    }
    Ok(certs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pem_certificates_decodes_valid_certs_and_rejects_truncated_or_bad_base64() {
        let valid = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n\
                     -----BEGIN CERTIFICATE-----\nBAUGBw==\n-----END CERTIFICATE-----\n";
        let certs = match parse_pem_certificates(valid) {
            Ok(c) => c,
            Err(err) => panic!("expected valid PEM decode: {err:?}"),
        };
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].as_slice(), &[1, 2, 3]);
        assert_eq!(certs[1].as_slice(), &[4, 5, 6, 7]);

        assert_eq!(parse_pem_certificates("no certs here"), Ok(Vec::new()));
        assert_eq!(
            parse_pem_certificates("-----BEGIN CERTIFICATE-----\nAQID\n"),
            Err(PemError::Truncated)
        );
        assert_eq!(
            parse_pem_certificates("-----BEGIN CERTIFICATE-----\n!@#$\n-----END CERTIFICATE-----"),
            Err(PemError::InvalidBase64)
        );
    }
}
