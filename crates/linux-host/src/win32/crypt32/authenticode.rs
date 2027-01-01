// Copyright (c) budicuy by dolphin developer 2026
//! Parser `SpcIndirectDataContent` PE Authenticode dan manajemen state `CRYPT_PROVIDER_DATA` untuk `WTHelper*`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use windows_runtime::net_crypto::digest::compute_pe_authenticode_digest;

use super::cert_store::{
    CRYPTO_VERIFIER, der_read_tlv, extract_pe_authenticode_pkcs7, extract_pkcs7_certificates,
};
use crate::runtime::sync_primitives::FutexLock;

/// Kode status `ERROR_SUCCESS` WinVerifyTrust.
pub(super) const WT_ERROR_SUCCESS: u32 = 0;
/// Kode status `TRUST_E_NOSIGNATURE`.
pub(super) const TRUST_E_NOSIGNATURE: u32 = 0x800B_0100;
/// Kode status `TRUST_E_BAD_DIGEST`.
pub(super) const TRUST_E_BAD_DIGEST: u32 = 0x8009_6010;
/// Kode status `CERT_E_UNTRUSTEDROOT`.
pub(super) const CERT_E_UNTRUSTEDROOT: u32 = 0x800B_0109;

/// WinTrustFileInfoLayout - Layout ABI `WINTRUST_FILE_INFO` Win64 (32 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct WinTrustFileInfoLayout {
    pub(super) cb_struct: u32,
    pub(super) padding0: u32,
    pub(super) pcwsz_file_path: u64,
    pub(super) h_file: u64,
    pub(super) pg_known_subject: u64,
}

const _: () = assert!(core::mem::size_of::<WinTrustFileInfoLayout>() == 32);
const _: () = assert!(core::mem::offset_of!(WinTrustFileInfoLayout, pcwsz_file_path) == 8);
const _: () = assert!(core::mem::offset_of!(WinTrustFileInfoLayout, h_file) == 16);

/// WinTrustCatalogInfoLayout - Layout ABI `WINTRUST_CATALOG_INFO` Win64 (40 byte pertama).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct WinTrustCatalogInfoLayout {
    pub(super) cb_struct: u32,
    pub(super) dw_catalog_version: u32,
    pub(super) pcwsz_catalog_file_path: u64,
    pub(super) pcwsz_member_tag: u64,
    pub(super) pcwsz_member_file_path: u64,
    pub(super) h_member_file: u64,
}

const _: () = assert!(core::mem::size_of::<WinTrustCatalogInfoLayout>() == 40);

/// WinTrustDataLayout - Layout ABI `WINTRUST_DATA` Win64 (88 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct WinTrustDataLayout {
    pub(super) cb_struct: u32,
    pub(super) padding0: u32,
    pub(super) p_policy_callback_data: u64,
    pub(super) p_sip_client_data: u64,
    pub(super) dw_ui_choice: u32,
    pub(super) fdw_revocation_checks: u32,
    pub(super) dw_union_choice: u32,
    pub(super) padding1: u32,
    pub(super) p_union: u64,
    pub(super) dw_state_action: u32,
    pub(super) padding2: u32,
    pub(super) h_wvt_state_data: u64,
    pub(super) pwsz_url_reference: u64,
    pub(super) dw_prov_flags: u32,
    pub(super) dw_ui_context: u32,
    pub(super) p_signature_settings: u64,
}

const _: () = assert!(core::mem::size_of::<WinTrustDataLayout>() == 88);
const _: () = assert!(core::mem::offset_of!(WinTrustDataLayout, dw_union_choice) == 32);
const _: () = assert!(core::mem::offset_of!(WinTrustDataLayout, p_union) == 40);
const _: () = assert!(core::mem::offset_of!(WinTrustDataLayout, dw_state_action) == 48);
const _: () = assert!(core::mem::offset_of!(WinTrustDataLayout, h_wvt_state_data) == 56);

/// CryptProviderCertLayout - Representasi stabil `CRYPT_PROVIDER_CERT` untuk `WTHelperGetProvCertFromChain`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct CryptProviderCertLayout {
    pub(super) cb_struct: u32,
    pub(super) padding0: u32,
    pub(super) p_cert: u64,
    pub(super) f_commercial: i32,
    pub(super) f_trusted_root: i32,
    pub(super) f_self_signed: i32,
    pub(super) f_test_cert: i32,
    pub(super) dw_revoked_reason: u32,
    pub(super) dw_confidence: u32,
    pub(super) dw_error: u32,
    pub(super) padding1: u32,
}

const _: () = assert!(core::mem::size_of::<CryptProviderCertLayout>() == 48);

/// CryptProviderSgnrLayout - Representasi stabil `CRYPT_PROVIDER_SGNR` untuk `WTHelperGetProvSignerFromChain`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct CryptProviderSgnrLayout {
    pub(super) cb_struct: u32,
    pub(super) padding0: u32,
    pub(super) sft_verify_as_of: u64,
    pub(super) cs_cert_chain: u32,
    pub(super) padding1: u32,
    pub(super) pas_cert_chain: u64,
    pub(super) dw_signer_type: u32,
    pub(super) padding2: u32,
    pub(super) ps_signer: u64,
    pub(super) dw_error: u32,
    pub(super) padding3: u32,
}

const _: () = assert!(core::mem::size_of::<CryptProviderSgnrLayout>() == 56);

/// CryptProviderDataLayout - Representasi stabil `CRYPT_PROVIDER_DATA` Win64 untuk `WTHelperProvDataFromStateData`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct CryptProviderDataLayout {
    pub(super) cb_struct: u32,
    pub(super) padding0: u32,
    pub(super) p_wintrust_data: u64,
    pub(super) f_opened_file: i32,
    pub(super) padding1: u32,
    pub(super) h_wnd_parent: u64,
    pub(super) pg_action_id: u64,
    pub(super) h_prov: u64,
    pub(super) dw_error: u32,
    pub(super) dw_reg_security_settings: u32,
    pub(super) dw_reg_policy_settings: u32,
    pub(super) padding2: u32,
    pub(super) ps_pfns: u64,
    pub(super) cdw_trust_step_errors: u32,
    pub(super) padding3: u32,
    pub(super) padw_trust_step_errors: u64,
    pub(super) ch_stores: u32,
    pub(super) padding4: u32,
    pub(super) pah_stores: u64,
    pub(super) dw_encoding: u32,
    pub(super) padding5: u32,
    pub(super) h_msg: u64,
    pub(super) cs_signers: u32,
    pub(super) padding6: u32,
    pub(super) pas_signers: u64,
    pub(super) cs_prov_priv_data: u32,
    pub(super) padding7: u32,
    pub(super) pas_prov_priv_data: u64,
}

const _: () = assert!(core::mem::size_of::<CryptProviderDataLayout>() == 152);
const _: () = assert!(core::mem::offset_of!(CryptProviderDataLayout, dw_error) == 0x30);
const _: () = assert!(core::mem::offset_of!(CryptProviderDataLayout, cs_signers) == 0x78);
const _: () = assert!(core::mem::offset_of!(CryptProviderDataLayout, pas_signers) == 0x80);

/// SpcIndirectData - Algoritma hash dan digest hasil ekstraksi dari `SpcIndirectDataContent`.
pub(super) struct SpcIndirectData {
    pub(super) sha256: bool,
    pub(super) digest: Vec<u8>,
}

/// parse_spc_indirect_data - Mengekstrak algoritma dan digest dari blob PKCS#7 Authenticode.
pub(super) fn parse_spc_indirect_data(pkcs7_der: &[u8]) -> Option<SpcIndirectData> {
    const OID_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A];
    const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

    let (0x30, ci_body, _) = der_read_tlv(pkcs7_der)? else {
        return None;
    };
    let (0x06, _ci_oid, after_oid) = der_read_tlv(ci_body)? else {
        return None;
    };
    let (0xA0, explicit_sd, _) = der_read_tlv(after_oid)? else {
        return None;
    };
    let (0x30, sd_body, _) = der_read_tlv(explicit_sd)? else {
        return None;
    };
    // SignedData: version (INT), digestAlgorithms (SET), encapContentInfo (SEQ).
    let (_, _, sd_after_ver) = der_read_tlv(sd_body)?;
    let (_, _, sd_after_algs) = der_read_tlv(sd_after_ver)?;
    let (0x30, eci_body, _) = der_read_tlv(sd_after_algs)? else {
        return None;
    };
    // encapContentInfo: eContentType (OID), [0] EXPLICIT eContent (SpcIndirectDataContent SEQ).
    let (0x06, _content_oid, after_ct) = der_read_tlv(eci_body)? else {
        return None;
    };
    let (0xA0, explicit_spc, _) = der_read_tlv(after_ct)? else {
        return None;
    };
    let (0x30, spc_body, _) = der_read_tlv(explicit_spc)? else {
        return None;
    };
    // SpcIndirectDataContent: data (SEQ), messageDigest (DigestInfo SEQ).
    let (_, _, after_data) = der_read_tlv(spc_body)?;
    let (0x30, digest_info_body, _) = der_read_tlv(after_data)? else {
        return None;
    };
    // DigestInfo: digestAlgorithm (AlgorithmIdentifier SEQ), digest (OCTET STRING).
    let (0x30, alg_body, after_alg) = der_read_tlv(digest_info_body)? else {
        return None;
    };
    let (0x06, alg_oid, _) = der_read_tlv(alg_body)? else {
        return None;
    };
    let sha256 = if alg_oid == OID_SHA256 {
        true
    } else if alg_oid == OID_SHA1 {
        false
    } else {
        return None;
    };
    let (0x04, digest_bytes, _) = der_read_tlv(after_alg)? else {
        return None;
    };
    Some(SpcIndirectData {
        sha256,
        digest: digest_bytes.to_vec(),
    })
}

/// verify_pe_authenticode_bytes - Memvalidasi digest Authenticode PE + rantai sertifikat permisif.
pub(super) fn verify_pe_authenticode_bytes(pe_bytes: &[u8]) -> Result<Vec<Vec<u8>>, u32> {
    let Some(pkcs7) = extract_pe_authenticode_pkcs7(pe_bytes) else {
        return Err(TRUST_E_NOSIGNATURE);
    };
    let Some(spc) = parse_spc_indirect_data(&pkcs7) else {
        return Err(TRUST_E_BAD_DIGEST);
    };
    let computed = compute_pe_authenticode_digest(pe_bytes, spc.sha256);
    if computed.as_bytes() != spc.digest.as_slice() {
        return Err(TRUST_E_BAD_DIGEST);
    }
    let certs = extract_pkcs7_certificates(&pkcs7);
    if !certs.is_empty()
        && let Some(verifier) = *CRYPTO_VERIFIER.lock()
    {
        let refs: Vec<&[u8]> = certs.iter().map(Vec::as_slice).collect();
        match verifier.verify_authenticode_chain(&refs) {
            Ok(true) => {}
            Ok(false) | Err(_) => return Err(CERT_E_UNTRUSTEDROOT),
        }
    }
    Ok(certs)
}

struct WvtStateEntry {
    handle: u64,
    prov_data: Box<CryptProviderDataLayout>,
    signers: Box<[CryptProviderSgnrLayout]>,
    certs: Box<[CryptProviderCertLayout]>,
    cert_contexts: Vec<*const super::cert_store::CertContextLayout>,
    _raw_certs: Vec<Vec<u8>>,
}

impl Drop for WvtStateEntry {
    fn drop(&mut self) {
        for &ctx_ptr in &self.cert_contexts {
            let _ = super::cert_store::crypt32_free_cert_ctx(ctx_ptr);
        }
    }
}

// SAFETY: Alamat `Box<CryptProviderDataLayout>`/`signers`/`certs`/`cert_contexts` heap-pinned stabil selama entry berada di tabel.
unsafe impl Send for WvtStateEntry {}

static NEXT_WVT_STATE: AtomicU64 = AtomicU64::new(0xB000_0001);
static WVT_STATES: FutexLock<Vec<WvtStateEntry>> = FutexLock::new(Vec::new());

/// store_wvt_state - Menyimpan state `CRYPT_PROVIDER_DATA` untuk `WTHelper*` dan mengembalikan `hWVTStateData`.
pub(super) fn store_wvt_state(
    wintrust_data_ptr: u64,
    raw_certs: Vec<Vec<u8>>,
    dw_error: u32,
) -> u64 {
    let handle = NEXT_WVT_STATE.fetch_add(1, Ordering::Relaxed);
    let mut cert_layouts = Vec::with_capacity(raw_certs.len().max(1));
    let mut cert_contexts: Vec<*const super::cert_store::CertContextLayout> =
        Vec::with_capacity(raw_certs.len());
    if raw_certs.is_empty() {
        // Jangan kembalikan CryptProviderCert dengan p_cert = NULL (mencegah null-deref di caller Windows).
    } else if false {
        cert_layouts.push(CryptProviderCertLayout {
            cb_struct: u32::try_from(core::mem::size_of::<CryptProviderCertLayout>()).unwrap_or(48),
            f_trusted_root: i32::from(dw_error == WT_ERROR_SUCCESS),
            dw_error,
            ..CryptProviderCertLayout::default()
        });
    } else {
        let last = raw_certs.len().saturating_sub(1);
        for (idx, der) in raw_certs.iter().enumerate() {
            let arc_der: alloc::sync::Arc<[u8]> = alloc::sync::Arc::from(der.as_slice());
            let ctx_ptr = super::cert_store::alloc_cert_context_from_arc(0, arc_der, idx);
            let p_cert = if !ctx_ptr.is_null() {
                cert_contexts.push(ctx_ptr);
                u64::try_from(ctx_ptr.addr()).unwrap_or(0)
            } else {
                0
            };
            cert_layouts.push(CryptProviderCertLayout {
                cb_struct: u32::try_from(core::mem::size_of::<CryptProviderCertLayout>()).unwrap_or(48),
                p_cert,
                f_trusted_root: i32::from(idx == last && dw_error == WT_ERROR_SUCCESS),
                dw_error,
                ..CryptProviderCertLayout::default()
            });
        }
    }
    let mut certs_box = cert_layouts.into_boxed_slice();
    let certs_ptr = u64::try_from(certs_box.as_mut_ptr().addr()).unwrap_or(0);
    let certs_cnt = u32::try_from(certs_box.len()).unwrap_or(0);

    let mut signers_box = alloc::vec![CryptProviderSgnrLayout {
        cb_struct: u32::try_from(core::mem::size_of::<CryptProviderSgnrLayout>()).unwrap_or(56),
        cs_cert_chain: certs_cnt,
        pas_cert_chain: certs_ptr,
        dw_error,
        ..CryptProviderSgnrLayout::default()
    }]
    .into_boxed_slice();
    let signers_ptr = u64::try_from(signers_box.as_mut_ptr().addr()).unwrap_or(0);

    let prov_data = Box::new(CryptProviderDataLayout {
        cb_struct: u32::try_from(core::mem::size_of::<CryptProviderDataLayout>()).unwrap_or(152),
        p_wintrust_data: wintrust_data_ptr,
        f_opened_file: 1,
        dw_error,
        cs_signers: 1,
        pas_signers: signers_ptr,
        ..CryptProviderDataLayout::default()
    });

    WVT_STATES.lock().push(WvtStateEntry {
        handle,
        prov_data,
        signers: signers_box,
        certs: certs_box,
        cert_contexts,
        _raw_certs: raw_certs,
    });
    handle
}

/// lookup_wvt_prov_data - Mencari pointer `CRYPT_PROVIDER_DATA` dari `hWVTStateData`.
pub(super) fn lookup_wvt_prov_data(state_handle: u64) -> u64 {
    let guard = WVT_STATES.lock();
    guard
        .iter()
        .find(|e| e.handle == state_handle)
        .map(|e| u64::try_from(core::ptr::from_ref(e.prov_data.as_ref()).addr()).unwrap_or(0))
        .unwrap_or(0)
}

/// lookup_wvt_signer - Mencari pointer `CRYPT_PROVIDER_SGNR` dari `pProvData`.
pub(super) fn lookup_wvt_signer(prov_data_ptr: u64, idx_signer: u32) -> u64 {
    let guard = WVT_STATES.lock();
    let Some(entry) = guard.iter().find(|e| {
        u64::try_from(core::ptr::from_ref(e.prov_data.as_ref()).addr()).unwrap_or(0)
            == prov_data_ptr
    }) else {
        return 0;
    };
    let idx = usize::try_from(idx_signer).unwrap_or(usize::MAX);
    entry
        .signers
        .get(idx)
        .map(|s| u64::try_from(core::ptr::from_ref(s).addr()).unwrap_or(0))
        .unwrap_or(0)
}

/// lookup_wvt_cert - Mencari pointer `CRYPT_PROVIDER_CERT` dari `pSgnr`.
pub(super) fn lookup_wvt_cert(sgnr_ptr: u64, idx_cert: u32) -> u64 {
    let guard = WVT_STATES.lock();
    let Some(entry) = guard.iter().find(|e| {
        e.signers
            .iter()
            .any(|s| u64::try_from(core::ptr::from_ref(s).addr()).unwrap_or(0) == sgnr_ptr)
    }) else {
        return 0;
    };
    let idx = usize::try_from(idx_cert).unwrap_or(usize::MAX);
    entry
        .certs
        .get(idx)
        .map(|c| u64::try_from(core::ptr::from_ref(c).addr()).unwrap_or(0))
        .unwrap_or(0)
}

/// close_wvt_state - Menghapus state `CRYPT_PROVIDER_DATA` terkait `hWVTStateData`.
pub(super) fn close_wvt_state(state_handle: u64) {
    WVT_STATES.lock().retain(|e| e.handle != state_handle);
}
