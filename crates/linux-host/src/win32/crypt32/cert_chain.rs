// Copyright (c) budicuy by dolphin developer 2026
//! Verifikasi rantai sertifikat, `CryptQueryObject`, `CryptMsg*`, dan resolver `crypt32.dll`.

extern crate alloc;

use super::cert_store::*;
use crate::define_traced_stub;

pub(super) extern "win64" fn crypt32_get_cert_chain(
    _engine: u64,
    ctx: *const CertContextLayout,
    _time: u64,
    additional: u64,
    _para: u64,
    _flags: u32,
    _res: u64,
    chain_out: *mut u64,
) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    let mut inter_arcs: Vec<Arc<[u8]>> = Vec::new();
    // SAFETY: `ctx` menunjuk `CertContextLayout` valid yang dihasilkan store.
    let (pb, cb, ctx_store) =
        unsafe { ((*ctx).pb_cert_encoded, (*ctx).cb_cert_encoded, (*ctx).h_cert_store) };
    let verified = if !pb.is_null() && cb > 0 {
        let len = usize::try_from(cb).unwrap_or(0);
        // SAFETY: `pb` valid sepanjang `len` byte.
        let leaf = unsafe { core::slice::from_raw_parts(pb, len) };
        {
            let stores = CERT_STORES.lock();
            for store_h in [additional, ctx_store] {
                if store_h == 0 {
                    continue;
                }
                if let Some(st) = stores.iter().find(|s| s.handle == store_h) {
                    for cert in &st.certs {
                        if cert.as_ref() != leaf
                            && !inter_arcs.iter().any(|c| c.as_ref() == cert.as_ref())
                        {
                            inter_arcs.push(Arc::clone(cert));
                        }
                    }
                }
            }
        }
        let verifier = *CRYPTO_VERIFIER.lock();
        if let Some(v) = verifier {
            let intermediates: Vec<Vec<u8>> = inter_arcs.iter().map(|a| a.to_vec()).collect();
            let roots: Vec<Vec<u8>> = cached_system_ca_arcs()
                .into_iter()
                .map(|arc| arc.to_vec())
                .collect();
            v.verify_der_chain_with_intermediates(leaf, &intermediates, &roots)
        } else {
            false
        }
    } else {
        false
    };

    if !chain_out.is_null() {
        let err_status = if verified { 0 } else { 0x0000_0020 }; // CERT_TRUST_IS_UNTRUSTED_ROOT
        let mut owned_certs: Vec<*const CertContextLayout> = Vec::new();
        let mut elements: Vec<CertChainElementLayout> = Vec::new();

        let leaf_dup = crypt32_dup_cert_ctx(ctx);
        let leaf_elem_ctx = if !leaf_dup.is_null() {
            owned_certs.push(leaf_dup);
            leaf_dup
        } else {
            ctx
        };
        elements.push(CertChainElementLayout {
            cb_size: u32::try_from(core::mem::size_of::<CertChainElementLayout>()).unwrap_or(56),
            padding0: 0,
            p_cert_context: leaf_elem_ctx,
            dw_error_status: err_status,
            dw_info_status: 0,
            p_revocation_info: core::ptr::null(),
            p_issuance_usage: core::ptr::null(),
            p_application_usage: core::ptr::null(),
            pwsz_extended_error_info: core::ptr::null(),
        });

        for (idx, arc) in inter_arcs.into_iter().enumerate() {
            let ic = alloc_cert_context_from_arc(0, arc, idx);
            if !ic.is_null() {
                owned_certs.push(ic);
                elements.push(CertChainElementLayout {
                    cb_size: u32::try_from(core::mem::size_of::<CertChainElementLayout>())
                        .unwrap_or(56),
                    padding0: 0,
                    p_cert_context: ic,
                    dw_error_status: err_status,
                    dw_info_status: 0,
                    p_revocation_info: core::ptr::null(),
                    p_issuance_usage: core::ptr::null(),
                    p_application_usage: core::ptr::null(),
                    pwsz_extended_error_info: core::ptr::null(),
                });
            }
        }

        let elements_len = elements.len();
        let elements_raw = alloc::boxed::Box::into_raw(elements.into_boxed_slice());
        let elem_base = elements_raw.cast::<CertChainElementLayout>();
        let mut element_ptrs_vec = Vec::with_capacity(elements_len);
        for idx in 0..elements_len {
            // SAFETY: `idx < elements_len` berada dalam batas slice `elements_raw`.
            element_ptrs_vec.push(unsafe { elem_base.add(idx).cast_const() });
        }
        let element_ptrs_raw = alloc::boxed::Box::into_raw(element_ptrs_vec.into_boxed_slice());
        let rgp_element_ptr = element_ptrs_raw.cast::<*const CertChainElementLayout>().cast_const();

        let simple_raw = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(CertSimpleChainLayout {
            cb_size: u32::try_from(core::mem::size_of::<CertSimpleChainLayout>()).unwrap_or(40),
            dw_error_status: err_status,
            dw_info_status: 0,
            c_element: u32::try_from(elements_len).unwrap_or(1),
            rgp_element: rgp_element_ptr,
            p_trust_list_info: core::ptr::null(),
            f_has_revocation_freshness_time: 0,
            dw_revocation_freshness_time: 0,
        }));
        let simple_ptrs_raw =
            alloc::boxed::Box::into_raw(alloc::boxed::Box::new([simple_raw.cast_const()]));
        let rgp_chain_ptr = simple_ptrs_raw.cast::<*const CertSimpleChainLayout>().cast_const();

        if let (Some(simple), Some(simple_ptrs), Some(elements), Some(element_ptrs)) = (
            core::ptr::NonNull::new(simple_raw),
            core::ptr::NonNull::new(simple_ptrs_raw),
            core::ptr::NonNull::new(elements_raw),
            core::ptr::NonNull::new(element_ptrs_raw),
        ) {
            let chain_ptr = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(CertChainAlloc {
                ctx: CertChainContextLayout {
                    cb_size: u32::try_from(core::mem::size_of::<CertChainContextLayout>())
                        .unwrap_or(56),
                    dw_error_status: err_status,
                    dw_info_status: 0,
                    c_chain: 1,
                    rgp_chain: rgp_chain_ptr,
                    c_lower_quality_chain_context: 0,
                    padding0: 0,
                    rgp_lower_quality_chain_context: core::ptr::null(),
                    f_has_revocation_freshness_time: 0,
                    dw_revocation_freshness_time: 0,
                    dw_create_flags: 0,
                    padding1: 0,
                },
                simple,
                simple_ptrs,
                elements,
                element_ptrs,
                owned_certs,
            }));
            if let Some(nn) = core::ptr::NonNull::new(chain_ptr) {
                CERT_CHAINS.lock().push(ChainContextPtr(nn));
                // SAFETY: `chain_out` non-null writable 8 byte; `write_out_u64` unaligned-safe.
                unsafe {
                    crate::win32::guest_mem::write_out_u64(
                        chain_out,
                        u64::try_from(chain_ptr.expose_provenance()).unwrap_or(0),
                    );
                }
            }
        }
    }
    1
}

pub(super) extern "win64" fn crypt32_free_cert_chain(chain_ctx: u64) {
    if chain_ctx == 0 {
        return;
    }
    let Ok(addr) = usize::try_from(chain_ctx) else {
        return;
    };
    let removed = {
        let mut chains = CERT_CHAINS.lock();
        chains
            .iter()
            .position(|c| c.0.as_ptr().addr() == addr)
            .map(|pos| chains.swap_remove(pos))
    };
    if let Some(removed) = removed {
        // SAFETY: `removed.0` berasal dari `Box::into_raw` dan dimiliki eksklusif.
        let alloc_box = unsafe { alloc::boxed::Box::from_raw(removed.0.as_ptr()) };
        for &cert_ptr in &alloc_box.owned_certs {
            let _ = crypt32_free_cert_ctx(cert_ptr);
        }
    }
}

pub(super) extern "win64" fn crypt32_verify_chain_policy(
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
                Some(unsafe { c.0.as_ref().ctx.dw_error_status == 0 })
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

pub(super) extern "win64" fn crypt32_query_object(
    obj_type: u32,
    obj_ptr: *const u8,
    _expected_content_type_flags: u32,
    _expected_format_type_flags: u32,
    _flags: u32,
    msg_and_cert_encoding_out: *mut u32,
    content_type_out: *mut u32,
    format_type_out: *mut u32,
    cert_store_out: *mut u64,
    msg_out: *mut u64,
    ctx_out: *mut *const u8,
) -> i32 {
    const CERT_QUERY_OBJECT_FILE: u32 = 1;
    const CERT_QUERY_OBJECT_BLOB: u32 = 2;
    const CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED: u32 = 10;
    const CERT_QUERY_FORMAT_BINARY: u32 = 1;
    if obj_ptr.is_null() {
        return 0;
    }
    let raw_bytes: Vec<u8> = match obj_type {
        CERT_QUERY_OBJECT_FILE => {
            let Some(path_utf8) = crate::win32::kernel32::read_wide_c_str(obj_ptr.cast::<u16>()) else {
                return 0;
            };
            let Ok(path_str) = core::str::from_utf8(&path_utf8) else {
                return 0;
            };
            let host_path = crate::win32::kernel32::with_active_runtime(|state| {
                state
                    .module_loader
                    .filesystem()
                    .resolve_existing_path(path_str)
                    .ok()
            })
            .flatten();
            let Some(resolved) = host_path else {
                return 0;
            };
            let mut nul = resolved;
            if nul.last() != Some(&0) {
                nul.push(0);
            }
            let Some(file_bytes) = read_file_raw(&nul) else {
                return 0;
            };
            extract_pe_authenticode_pkcs7(&file_bytes).unwrap_or(file_bytes)
        }
        CERT_QUERY_OBJECT_BLOB => {
            // SAFETY: `CRYPTOAPI_BLOB` Win64: `cbData: u32` @0, `pbData: *const u8` @8.
            let (cb, pb) = unsafe {
                (
                    obj_ptr.cast::<u32>().read_unaligned(),
                    obj_ptr.add(8).cast::<*const u8>().read_unaligned(),
                )
            };
            if pb.is_null() || cb == 0 {
                return 0;
            }
            let len = usize::try_from(cb).unwrap_or(0);
            // SAFETY: `pb` valid sepanjang `len` byte.
            unsafe { core::slice::from_raw_parts(pb, len) }.to_vec()
        }
        _ => return 0,
    };

    let mut extracted = extract_pkcs7_certificates(&raw_bytes);
    if extracted.is_empty() && raw_bytes.first() == Some(&0x30) {
        extracted.push(raw_bytes);
    }
    if extracted.is_empty() {
        return 0;
    }
    let cert_arcs: Vec<Arc<[u8]>> = extracted.into_iter().map(Arc::<[u8]>::from).collect();
    let (signer_issuer, signer_serial) = cert_arcs
        .first()
        .and_then(|c| extract_x509_issuer_and_serial(c))
        .unwrap_or_default();

    // SAFETY: Setiap pointer output diperiksa non-null sebelum ditulis.
    unsafe {
        if !msg_and_cert_encoding_out.is_null() {
            msg_and_cert_encoding_out.write_unaligned(0x0001_0001); // X509_ASN_ENCODING | PKCS_7_ASN_ENCODING
        }
        if !content_type_out.is_null() {
            content_type_out.write_unaligned(CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED);
        }
        if !format_type_out.is_null() {
            format_type_out.write_unaligned(CERT_QUERY_FORMAT_BINARY);
        }
        if !cert_store_out.is_null() {
            let store_h = NEXT_STORE_HANDLE.fetch_add(1, Ordering::Relaxed);
            CERT_STORES.lock().push(CertStoreState {
                handle: store_h,
                certs: cert_arcs.clone(),
                closed: false,
            });
            cert_store_out.write_unaligned(store_h);
        }
        if !msg_out.is_null() {
            let msg_h = NEXT_MSG_HANDLE.fetch_add(1, Ordering::Relaxed);
            CRYPT_MSGS.lock().push(CryptMsgState {
                handle: msg_h,
                certs: cert_arcs,
                signer_issuer,
                signer_serial,
            });
            msg_out.write_unaligned(msg_h);
        }
        if !ctx_out.is_null() {
            ctx_out.write_unaligned(core::ptr::null());
        }
    }
    1
}

pub(super) extern "win64" fn crypt32_msg_get_param(
    h_msg: u64,
    param_type: u32,
    _index: u32,
    data_out: *mut u8,
    data_len_out: *mut u32,
) -> i32 {
    const CMSG_SIGNER_COUNT_PARAM: u32 = 5;
    const CMSG_SIGNER_INFO_PARAM: u32 = 6;
    const CMSG_CERT_COUNT_PARAM: u32 = 11;
    const ERROR_MORE_DATA: u32 = 234;
    if data_len_out.is_null() {
        return 0;
    }
    let snapshot = {
        let msgs = CRYPT_MSGS.lock();
        msgs.iter()
            .find(|m| m.handle == h_msg)
            .map(|m| (m.certs.len(), m.signer_issuer.clone(), m.signer_serial.clone()))
    };
    let Some((cert_count, issuer, serial)) = snapshot else {
        return 0;
    };
    // SAFETY: `data_len_out` diverifikasi non-null dan readable 4 byte.
    let provided = unsafe { data_len_out.read_unaligned() };
    match param_type {
        CMSG_SIGNER_COUNT_PARAM | CMSG_CERT_COUNT_PARAM => {
            let needed = 4u32;
            // SAFETY: `data_len_out` writable 4 byte.
            unsafe { data_len_out.write_unaligned(needed) };
            if data_out.is_null() {
                return 1;
            }
            if provided < needed {
                crate::win32::kernel32::set_current_last_error(ERROR_MORE_DATA);
                return 0;
            }
            let val = if param_type == CMSG_SIGNER_COUNT_PARAM {
                1u32
            } else {
                u32::try_from(cert_count).unwrap_or(0)
            };
            // SAFETY: `provided >= 4`.
            unsafe { data_out.cast::<u32>().write_unaligned(val) };
            1
        }
        CMSG_SIGNER_INFO_PARAM => {
            // Layout ABI `CMSG_SIGNER_INFO` Windows x64 (120 byte header):
            // +0x00 dwVersion(4), +0x08 Issuer(CRYPTOAPI_BLOB: cb@8, pb@16),
            // +0x18 SerialNumber(CRYPTOAPI_BLOB: cb@24, pb@32).
            const SIGNER_INFO_HDR: usize = 120;
            let total = SIGNER_INFO_HDR
                .saturating_add(issuer.len())
                .saturating_add(serial.len());
            let needed = u32::try_from(total).unwrap_or(u32::MAX);
            // SAFETY: `data_len_out` writable 4 byte.
            unsafe { data_len_out.write_unaligned(needed) };
            if data_out.is_null() {
                return 1;
            }
            if provided < needed {
                crate::win32::kernel32::set_current_last_error(ERROR_MORE_DATA);
                return 0;
            }
            // SAFETY: `provided >= total` menjamin `data_out` writable sepanjang `total` byte.
            unsafe {
                core::ptr::write_bytes(data_out, 0, total);
                data_out.cast::<u32>().write_unaligned(1); // dwVersion = 1
                let issuer_dst = data_out.add(SIGNER_INFO_HDR);
                let serial_dst = issuer_dst.add(issuer.len());
                if !issuer.is_empty() {
                    core::ptr::copy_nonoverlapping(issuer.as_ptr(), issuer_dst, issuer.len());
                }
                if !serial.is_empty() {
                    core::ptr::copy_nonoverlapping(serial.as_ptr(), serial_dst, serial.len());
                }
                data_out
                    .add(8)
                    .cast::<u32>()
                    .write_unaligned(u32::try_from(issuer.len()).unwrap_or(0));
                data_out
                    .add(16)
                    .cast::<u64>()
                    .write_unaligned(u64::try_from(issuer_dst.addr()).unwrap_or(0));
                data_out
                    .add(24)
                    .cast::<u32>()
                    .write_unaligned(u32::try_from(serial.len()).unwrap_or(0));
                data_out
                    .add(32)
                    .cast::<u64>()
                    .write_unaligned(u64::try_from(serial_dst.addr()).unwrap_or(0));
            }
            1
        }
        _ => 0,
    }
}

pub(super) extern "win64" fn crypt32_msg_close(h_msg: u64) -> i32 {
    CRYPT_MSGS.lock().retain(|m| m.handle != h_msg);
    1
}

pub(super) extern "win64" fn crypt32_find_cert_in_store(
    store: u64,
    _encoding: u32,
    _find_flags: u32,
    find_type: u32,
    find_para: *const u8,
    prev_ctx: *const CertContextLayout,
) -> *const CertContextLayout {
    const CERT_FIND_ANY: u32 = 0;
    const CERT_FIND_SUBJECT_CERT: u32 = 0x000B_0000;
    let start_idx = if prev_ctx.is_null() {
        0usize
    } else {
        let mut next = 0usize;
        {
            let ctxs = CERT_CONTEXTS.lock();
            for slot in ctxs.iter() {
                // SAFETY: `slot.0` valid selama tersimpan di `CERT_CONTEXTS`.
                let entry = unsafe { slot.0.as_ref() };
                if core::ptr::addr_eq(&entry.ctx, prev_ctx) {
                    next = entry.index.saturating_add(1);
                    break;
                }
            }
        }
        let _ = crypt32_free_cert_ctx(prev_ctx);
        next
    };

    let certs_snapshot = {
        let stores = CERT_STORES.lock();
        stores
            .iter()
            .find(|s| s.handle == store)
            .map(|s| s.certs.clone())
    };
    let Some(certs) = certs_snapshot else {
        return core::ptr::null();
    };
    if start_idx >= certs.len() {
        return core::ptr::null();
    }

    if find_type == CERT_FIND_SUBJECT_CERT && !find_para.is_null() {
        // Kontrak ABI Windows x64 `CERT_FIND_SUBJECT_CERT`: `pvFindPara` selalu menunjuk `CERT_INFO`
        // dengan `SerialNumber` (CRYPT_INTEGER_BLOB) di offset `+8` dan `Issuer` (CERT_NAME_BLOB) di `+48`.
        // Offset `+24`/`+32` adalah `SignatureAlgorithm` dan TIDAK boleh di-dereference sebagai BLOB.
        let read_blob = |base: *const u8, off: usize| -> Option<&[u8]> {
            // SAFETY: Pemanggil menjamin `CERT_INFO` valid dibaca pada offset ABI `+8` dan `+48`.
            let (cb, pb) = unsafe {
                (
                    base.add(off).cast::<u32>().read_unaligned(),
                    base.add(off + 8).cast::<*const u8>().read_unaligned(),
                )
            };
            if pb.is_null() || cb == 0 {
                return None;
            }
            // SAFETY: `pb` valid sepanjang `cb` byte.
            Some(unsafe { core::slice::from_raw_parts(pb, usize::try_from(cb).unwrap_or(0)) })
        };
        let target_serial = read_blob(find_para, 8);
        let target_issuer = read_blob(find_para, 48);
        if target_serial.is_some() || target_issuer.is_some() {
            for (idx, cert) in certs.iter().enumerate().skip(start_idx) {
                if let Some((iss, ser)) = extract_x509_issuer_and_serial(cert) {
                    let serial_ok = target_serial.is_none_or(|s| s == ser.as_slice());
                    let issuer_ok = target_issuer.is_none_or(|i| i == iss.as_slice());
                    if serial_ok && issuer_ok {
                        return alloc_cert_context_from_arc(store, Arc::clone(cert), idx);
                    }
                }
            }
        }
        return core::ptr::null();
    }

    if find_type == CERT_FIND_ANY || find_para.is_null() {
        return alloc_cert_context_from_arc(store, Arc::clone(&certs[start_idx]), start_idx);
    }
    core::ptr::null()
}

pub(super) extern "win64" fn crypt32_get_name_string_w(
    ctx: *const CertContextLayout,
    _name_type: u32,
    _flags: u32,
    _type_para: u64,
    name_str: *mut u16,
    cch_name: u32,
) -> u32 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` menunjuk `CertContextLayout` valid.
    let (pb, cb) = unsafe { ((*ctx).pb_cert_encoded, (*ctx).cb_cert_encoded) };
    if pb.is_null() || cb == 0 {
        return 0;
    }
    // SAFETY: `pb` valid sepanjang `cb` byte.
    let der = unsafe { core::slice::from_raw_parts(pb, usize::try_from(cb).unwrap_or(0)) };
    let name_bytes = extract_x509_subject_cn_or_org(der).unwrap_or_default();
    let name_str_utf8 = core::str::from_utf8(&name_bytes).unwrap_or("");
    let wide = utf8_to_utf16le(name_str_utf8);
    let total_with_nul = u32::try_from(wide.len().saturating_add(1)).unwrap_or(1);
    if name_str.is_null() || cch_name == 0 {
        return total_with_nul;
    }
    let cap = usize::try_from(cch_name).unwrap_or(1);
    let copy_n = wide.len().min(cap.saturating_sub(1));
    // SAFETY: `name_str` writable minimal `cap` unit UTF-16.
    unsafe {
        if copy_n > 0 {
            core::ptr::copy_nonoverlapping(wide.as_ptr(), name_str, copy_n);
        }
        name_str.add(copy_n).write_unaligned(0);
    }
    u32::try_from(copy_n.saturating_add(1)).unwrap_or(1)
}

pub(super) extern "win64" fn crypt32_get_name_string_a(
    ctx: *const CertContextLayout,
    _name_type: u32,
    _flags: u32,
    _type_para: u64,
    name_str: *mut u8,
    cch_name: u32,
) -> u32 {
    if ctx.is_null() {
        return 0;
    }
    // SAFETY: `ctx` menunjuk `CertContextLayout` valid.
    let (pb, cb) = unsafe { ((*ctx).pb_cert_encoded, (*ctx).cb_cert_encoded) };
    if pb.is_null() || cb == 0 {
        return 0;
    }
    // SAFETY: `pb` valid sepanjang `cb` byte.
    let der = unsafe { core::slice::from_raw_parts(pb, usize::try_from(cb).unwrap_or(0)) };
    let name_bytes = extract_x509_subject_cn_or_org(der).unwrap_or_default();
    let total_with_nul = u32::try_from(name_bytes.len().saturating_add(1)).unwrap_or(1);
    if name_str.is_null() || cch_name == 0 {
        return total_with_nul;
    }
    let cap = usize::try_from(cch_name).unwrap_or(1);
    let copy_n = name_bytes.len().min(cap.saturating_sub(1));
    // SAFETY: `name_str` writable minimal `cap` byte.
    unsafe {
        if copy_n > 0 {
            core::ptr::copy_nonoverlapping(name_bytes.as_ptr(), name_str, copy_n);
        }
        name_str.add(copy_n).write(0);
    }
    u32::try_from(copy_n.saturating_add(1)).unwrap_or(1)
}

define_traced_stub!(c32_stub_prop, "crypt32.dll", "CertGetCertificateContextProperty", StubReturnKind::Zero);
define_traced_stub!(c32_stub_eku, "crypt32.dll", "CertGetEnhancedKeyUsage", StubReturnKind::Zero);
define_traced_stub!(c32_stub_iku, "crypt32.dll", "CertGetIntendedKeyUsage", StubReturnKind::Zero);
define_traced_stub!(c32_stub_subj, "crypt32.dll", "CertGetSubjectCertificateFromStore", StubReturnKind::Zero);
define_traced_stub!(c32_stub_name_str, "crypt32.dll", "CertNameToStrW", StubReturnKind::Zero);
define_traced_stub!(c32_stub_decode, "crypt32.dll", "CryptDecodeObject", StubReturnKind::Zero);
define_traced_stub!(c32_stub_unprot, "crypt32.dll", "CryptUnprotectMemory", StubReturnKind::Zero);
define_traced_stub!(c32_stub_msg_open_dec, "crypt32.dll", "CryptMsgOpenToDecode", StubReturnKind::Zero);
define_traced_stub!(c32_stub_msg_update, "crypt32.dll", "CryptMsgUpdate", StubReturnKind::Zero);

extern "win64" fn crypt32_ret_zero() -> u64 {
    0
}

/// resolve_crypt32_symbol - Resolver modul builtin `crypt32.dll`.
pub fn resolve_crypt32_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "CryptStringToBinaryA" | "PFXImportCertStore" => (crypt32_ret_zero as *const ()).addr(),
        "CertOpenSystemStoreW" => (crypt32_open_system_store_w as *const ()).addr(),
        "CertOpenSystemStoreA" => (crypt32_open_system_store_a as *const ()).addr(),
        "CertOpenStore" => (crypt32_open_store as *const ()).addr(),
        "CertCloseStore" => (crypt32_close_store as *const ()).addr(),
        "CertAddEncodedCertificateToStore" => (crypt32_add_encoded_cert as *const ()).addr(),
        "CertGetCertificateChain" => (crypt32_get_cert_chain as *const ()).addr(),
        "CertDuplicateCertificateContext" => (crypt32_dup_cert_ctx as *const ()).addr(),
        "CertEnumCertificatesInStore" => (crypt32_enum_certs_in_store as *const ()).addr(),
        "CertFindCertificateInStore" => (crypt32_find_cert_in_store as *const ()).addr(),
        "CertFreeCertificateChain" => (crypt32_free_cert_chain as *const ()).addr(),
        "CertFreeCertificateContext" => (crypt32_free_cert_ctx as *const ()).addr(),
        "CertGetCertificateContextProperty" => (c32_stub_prop as *const ()).addr(),
        "CertGetEnhancedKeyUsage" => (c32_stub_eku as *const ()).addr(),
        "CertGetIntendedKeyUsage" => (c32_stub_iku as *const ()).addr(),
        "CertGetNameStringA" => (crypt32_get_name_string_a as *const ()).addr(),
        "CertGetNameStringW" => (crypt32_get_name_string_w as *const ()).addr(),
        "CertGetSubjectCertificateFromStore" => (c32_stub_subj as *const ()).addr(),
        "CertNameToStrW" => (c32_stub_name_str as *const ()).addr(),
        "CertVerifyCertificateChainPolicy" => (crypt32_verify_chain_policy as *const ()).addr(),
        "CryptDecodeObject" => (c32_stub_decode as *const ()).addr(),
        "CryptMsgClose" => (crypt32_msg_close as *const ()).addr(),
        "CryptMsgGetParam" => (crypt32_msg_get_param as *const ()).addr(),
        "CryptQueryObject" => (crypt32_query_object as *const ()).addr(),
        "CryptUnprotectMemory" => (c32_stub_unprot as *const ()).addr(),
        "CryptMsgOpenToDecode" => (c32_stub_msg_open_dec as *const ()).addr(),
        "CryptMsgUpdate" => (c32_stub_msg_update as *const ()).addr(),
        _ => {
            return crate::win32::kernel32::ext_a::resolve_crypt32_compat_symbol(name)
                .or_else(|| resolve_crypt32_ext_symbol(name));
        }
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

// --- `wintrust.dll` (9 simbol + opt-in `STUB_WINTRUST=1`) ---



// --- `crypt32.dll` (+6 bernama, +0 ordinal) ---
define_traced_stub!(crypt32_ext_104, "crypt32.dll", "CertAddCertificateContextToStore", StubReturnKind::Zero);
define_traced_stub!(crypt32_ext_105, "crypt32.dll", "CertFindChainInStore", StubReturnKind::Zero);
define_traced_stub!(crypt32_ext_106, "crypt32.dll", "CertVerifyTimeValidity", StubReturnKind::Zero);
define_traced_stub!(crypt32_ext_107, "crypt32.dll", "CryptAcquireCertificatePrivateKey", StubReturnKind::Zero);
define_traced_stub!(crypt32_ext_108, "crypt32.dll", "CryptProtectData", StubReturnKind::Zero);
define_traced_stub!(crypt32_ext_109, "crypt32.dll", "CryptUnprotectData", StubReturnKind::Zero);
extern "win64" fn crypt32_protect_memory(_data: *mut u8, _len: u32, _flags: u32) -> i32 {
    1
}

/// resolve_crypt32_ext_symbol - Resolver perluasan `crypt32.dll` tambahan.
///
/// # Parameters
/// - `name`: Nama ekspor simbol.
///
/// # Returns
/// `Some(VirtualAddress)` jika cocok dengan perluasan tambahan.
///
/// # Context
/// Dipanggil dari fallback resolver `crypt32.dll`.
pub fn resolve_crypt32_ext_symbol(name: &str) -> Option<VirtualAddress> {
    let addr = match name {
        "CertAddCertificateContextToStore" => (crypt32_ext_104 as *const ()).addr(),
        "CertFindChainInStore" => (crypt32_ext_105 as *const ()).addr(),
        "CertVerifyTimeValidity" => (crypt32_ext_106 as *const ()).addr(),
        "CryptAcquireCertificatePrivateKey" => (crypt32_ext_107 as *const ()).addr(),
        "CryptProtectData" => (crypt32_ext_108 as *const ()).addr(),
        "CryptProtectMemory" => (crypt32_protect_memory as *const ()).addr(),
        "CryptUnprotectData" => (crypt32_ext_109 as *const ()).addr(),
        _ => return None,
    };
    Some(VirtualAddress::new(u64::try_from(addr).ok()?))
}

