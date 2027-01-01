// Copyright (c) budicuy by dolphin developer 2026
//! Pemetaan citra PE64 sintetis builtin di arena VA guest dengan `.hdisp` dan resolusi VA `.text` in-image.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::num::NonZeroUsize;
use core::sync::atomic::{AtomicBool, Ordering};

use portable_executable::{SymbolLookup, VirtualAddress};
use windows_runtime::core::module_table::BuiltinSymbolResolver;
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::core::pe_synth::{PeExportSpec, PeSynthConfig, synthesize_pe64_export_image};
use windows_runtime::symbols::SymbolRegistry;

use crate::platform::syscall::{PROT_EXEC, PROT_READ, PROT_WRITE, sys_mprotect, sys_munmap};
use crate::runtime::guest_va::mmap_in_guest_arena;
use crate::runtime::sync_primitives::FutexLock;
use crate::win32::export_tables::export_specs_for_builtin;

static COMPAT_BUILTIN_DOS_STUB: AtomicBool = AtomicBool::new(false);

/// set_compat_builtin_dos_stub - Mengatur flag eksperimen opt-in DOS stub pada DLL builtin sintetis.
pub fn set_compat_builtin_dos_stub(enabled: bool) {
    COMPAT_BUILTIN_DOS_STUB.store(enabled, Ordering::Release);
}

/// current_pe_synth_config - Mengembalikan `PeSynthConfig` aktif proses.
pub fn current_pe_synth_config() -> PeSynthConfig {
    PeSynthConfig {
        compat_builtin_dos_stub: COMPAT_BUILTIN_DOS_STUB.load(Ordering::Acquire),
    }
}

#[derive(Clone)]
struct CachedExportEntry {
    name: String,
    ordinal: Option<u16>,
    thunk_rva: u32,
}

/// MappedBuiltinPe64 - Metadata citra PE64 sintetis yang sudah dipetakan di arena VA guest.
#[derive(Clone)]
pub struct MappedBuiltinPe64 {
    /// Nama kanonis lowercase DLL (mis. `"ntdll.dll"`).
    pub dll_name: String,
    /// Handle modul (basis VA di dalam `[GUEST_VA_MIN, GUEST_VA_MAX)`).
    pub handle: ModuleHandle,
    /// Nilai `SizeOfImage` (kelipatan `0x1000`).
    pub image_size: u32,
    /// Byte citra bersih untuk ditulis ke disk (`.hdisp` nol, `.text` bit-identik dengan memori).
    pub disk_bytes: Vec<u8>,
    /// Nilai flag `compat_builtin_dos_stub` saat citra ini dibangun.
    pub compat_dos_stub: bool,
    entries: Vec<CachedExportEntry>,
}

static MAPPED_CACHE: FutexLock<Vec<MappedBuiltinPe64>> = FutexLock::new(Vec::new());

fn append_kernelbase_ntdll_idata(
    synth: &mut windows_runtime::core::pe_synth::SynthesizedPe64,
    ldr_load_dll_va: u64,
) -> Option<(u32, u32, u64)> {
    let idata_rva = synth.image_size;
    let idata_span: u32 = 0x1000;
    let new_image_size = idata_rva.checked_add(idata_span)?;
    let e_lfanew =
        usize::from(u32::from_le_bytes(synth.bytes.get(0x3C..0x40)?.try_into().ok()?) as u16);
    let num_sec_off = e_lfanew + 6;
    let n_sec = u16::from_le_bytes(
        synth
            .bytes
            .get(num_sec_off..num_sec_off + 2)?
            .try_into()
            .ok()?,
    );
    let opt = e_lfanew + 24;
    let opt_sz = usize::from(u16::from_le_bytes(
        synth
            .bytes
            .get(e_lfanew + 20..e_lfanew + 22)?
            .try_into()
            .ok()?,
    ));
    let sec_off = opt + opt_sz + usize::from(n_sec) * 40;
    if sec_off + 40 > 0x1000 {
        return None;
    }
    synth
        .bytes
        .resize(usize::try_from(new_image_size).ok()?, 0);
    // Update NumberOfSections, SizeOfImage, DataDirectory[1] (Import), DataDirectory[12] (IAT).
    synth.bytes[num_sec_off..num_sec_off + 2].copy_from_slice(&(n_sec + 1).to_le_bytes());
    synth.bytes[opt + 56..opt + 60].copy_from_slice(&new_image_size.to_le_bytes());
    let oft_rva = idata_rva + 0x40;
    let iat_rva = idata_rva + 0x60;
    let ibn_rva = idata_rva + 0x80;
    let dll_rva = idata_rva + 0xA0;
    synth.bytes[opt + 112 + 8..opt + 112 + 12].copy_from_slice(&idata_rva.to_le_bytes());
    synth.bytes[opt + 112 + 12..opt + 112 + 16].copy_from_slice(&40u32.to_le_bytes());
    synth.bytes[opt + 112 + 12 * 8..opt + 112 + 12 * 8 + 4]
        .copy_from_slice(&iat_rva.to_le_bytes());
    synth.bytes[opt + 112 + 12 * 8 + 4..opt + 112 + 12 * 8 + 8]
        .copy_from_slice(&16u32.to_le_bytes());
    synth.bytes[sec_off..sec_off + 8].copy_from_slice(b".idata\0\0");
    synth.bytes[sec_off + 8..sec_off + 12].copy_from_slice(&0x100u32.to_le_bytes());
    synth.bytes[sec_off + 12..sec_off + 16].copy_from_slice(&idata_rva.to_le_bytes());
    synth.bytes[sec_off + 16..sec_off + 20].copy_from_slice(&idata_span.to_le_bytes());
    synth.bytes[sec_off + 20..sec_off + 24].copy_from_slice(&idata_rva.to_le_bytes());
    synth.bytes[sec_off + 36..sec_off + 40].copy_from_slice(&0x4000_0040u32.to_le_bytes());
    let base = usize::try_from(idata_rva).ok()?;
    synth.bytes[base..base + 4].copy_from_slice(&oft_rva.to_le_bytes());
    synth.bytes[base + 12..base + 16].copy_from_slice(&dll_rva.to_le_bytes());
    synth.bytes[base + 16..base + 20].copy_from_slice(&iat_rva.to_le_bytes());
    synth.bytes[base + 0x40..base + 0x48].copy_from_slice(&u64::from(ibn_rva).to_le_bytes());
    let name = b"LdrLoadDll\0";
    synth.bytes[base + 0x82..base + 0x82 + name.len()].copy_from_slice(name);
    let dll_name = b"ntdll.dll\0";
    synth.bytes[base + 0xA0..base + 0xA0 + dll_name.len()].copy_from_slice(dll_name);
    synth.image_size = new_image_size;
    Some((idata_rva, idata_span, ldr_load_dll_va))
}

/// map_synthesized_builtin_image - Membangun dan memetakan citra PE64 sintetis builtin di arena VA guest.
///
/// # Parameters
/// - `dll_name`: Nama kanonis DLL.
/// - `resolver`: Resolver simbol host untuk mengisi `.hdisp`.
/// - `config`: Opsi DOS stub (`PeSynthConfig`).
///
/// # Returns
/// `Some(MappedBuiltinPe64)` berisi handle guest-VA, ukuran citra, dan `disk_bytes` untuk `ThinPrefix`.
pub(crate) fn map_synthesized_builtin_image(
    dll_name: &str,
    resolver: BuiltinSymbolResolver,
    config: PeSynthConfig,
) -> Option<MappedBuiltinPe64> {
    let pairs = export_specs_for_builtin(dll_name, resolver);
    if pairs.is_empty() {
        return None;
    }
    let specs: Vec<PeExportSpec<'static>> = pairs.iter().map(|(s, _)| *s).collect();
    let targets: Vec<VirtualAddress> = pairs.iter().map(|(_, va)| *va).collect();

    let mut synth = synthesize_pe64_export_image(dll_name, 0x1_8000_0000, &specs, config)?;
    let extra_idata = if dll_name.eq_ignore_ascii_case("kernelbase.dll") {
        let ldr_va = {
            let guard = MAPPED_CACHE.lock();
            guard
                .iter()
                .find(|m| m.dll_name == "ntdll.dll")
                .and_then(|m| {
                    m.entries
                        .iter()
                        .find(|e| e.name == "LdrLoadDll")
                        .map(|e| m.handle.0.saturating_add(u64::from(e.thunk_rva)))
                })
        };
        ldr_va.and_then(|va| append_kernelbase_ntdll_idata(&mut synth, va))
    } else {
        None
    };
    let image_len = NonZeroUsize::new(usize::try_from(synth.image_size).ok()?)?;

    let mapping = mmap_in_guest_arena(None, image_len, PROT_READ | PROT_WRITE, true).ok()?;
    let base_u64 = match u64::try_from(mapping.as_ptr().addr()) {
        Ok(v) => v,
        Err(_) => {
            let _ = sys_munmap(mapping, image_len);
            return None;
        }
    };

    // SAFETY: `mapping` berukuran tepat `synth.bytes.len()` dan writable `PROT_READ | PROT_WRITE`.
    unsafe {
        core::ptr::copy_nonoverlapping(synth.bytes.as_ptr(), mapping.as_ptr(), synth.bytes.len());
        // Isi tabel `.hdisp` di memori dengan alamat fungsi Rust host (disk_bytes tetap nol).
        let hdisp_ptr = mapping
            .as_ptr()
            .add(usize::try_from(synth.hdisp_rva).unwrap_or(0))
            .cast::<u64>();
        for slot in &synth.entries {
            if let Some(hidx) = slot.hdisp_index {
                let target_va = targets[slot.spec_index];
                hdisp_ptr
                    .add(usize::try_from(hidx).unwrap_or(0))
                    .write_unaligned(target_va.as_u64());
            }
        }
    }

    // Terapkan W^X: Header + .edata = RO, .text = RX, .hdisp = RO.
    let ro_head_len = NonZeroUsize::new(usize::try_from(synth.text_rva).ok()?);
    let rx_text_len = NonZeroUsize::new(usize::try_from(synth.text_span).ok()?);
    let ro_hdisp_len = NonZeroUsize::new(usize::try_from(synth.hdisp_span).ok()?);
    if let (Some(head_len), Some(text_len), Some(hdisp_len)) =
        (ro_head_len, rx_text_len, ro_hdisp_len)
    {
        if sys_mprotect(mapping, head_len, PROT_READ).is_err() {
            let _ = sys_munmap(mapping, image_len);
            return None;
        }
        // SAFETY: `text_rva` selaras halaman di dalam `mapping`.
        let text_ptr = unsafe {
            core::ptr::NonNull::new_unchecked(
                mapping.as_ptr().add(usize::try_from(synth.text_rva).unwrap_or(0)),
            )
        };
        if sys_mprotect(text_ptr, text_len, PROT_READ | PROT_EXEC).is_err() {
            let _ = sys_munmap(mapping, image_len);
            return None;
        }
        // SAFETY: `hdisp_rva` selaras halaman di dalam `mapping`.
        let hdisp_ptr = unsafe {
            core::ptr::NonNull::new_unchecked(
                mapping.as_ptr().add(usize::try_from(synth.hdisp_rva).unwrap_or(0)),
            )
        };
        if sys_mprotect(hdisp_ptr, hdisp_len, PROT_READ).is_err() {
            let _ = sys_munmap(mapping, image_len);
            return None;
        }
        if let Some((idata_rva, idata_span, ldr_va)) = extra_idata {
            // SAFETY: `.idata` berada di dalam `mapping` RW sebelum diproteksi RO.
            unsafe {
                let iat_ptr = mapping
                    .as_ptr()
                    .add(usize::try_from(idata_rva + 0x60).unwrap_or(0))
                    .cast::<u64>();
                iat_ptr.write_unaligned(ldr_va);
                let idata_ptr = core::ptr::NonNull::new_unchecked(
                    mapping
                        .as_ptr()
                        .add(usize::try_from(idata_rva).unwrap_or(0)),
                );
                if let Some(idata_len) =
                    NonZeroUsize::new(usize::try_from(idata_span).unwrap_or(0))
                {
                    let _ = sys_mprotect(idata_ptr, idata_len, PROT_READ);
                }
            }
        }
    }

    let entries: Vec<CachedExportEntry> = synth
        .entries
        .iter()
        .map(|slot| CachedExportEntry {
            name: String::from(specs[slot.spec_index].name),
            ordinal: specs[slot.spec_index].ordinal,
            thunk_rva: slot.thunk_rva,
        })
        .collect();

    Some(MappedBuiltinPe64 {
        dll_name: dll_name.to_ascii_lowercase(),
        handle: ModuleHandle(base_u64),
        image_size: synth.image_size,
        disk_bytes: synth.bytes,
        compat_dos_stub: config.compat_builtin_dos_stub,
        entries,
    })
}

/// cached_mapped_builtin_for - Mengembalikan (atau membangun & meng-cache) citra PE64 sintetis di arena guest VA.
pub fn cached_mapped_builtin_for(
    dll_name: &str,
    resolver: BuiltinSymbolResolver,
) -> Option<(ModuleHandle, u32, Vec<u8>)> {
    let config = current_pe_synth_config();
    let lower = dll_name.to_ascii_lowercase();
    {
        let guard = MAPPED_CACHE.lock();
        if let Some(existing) = guard
            .iter()
            .find(|item| item.dll_name == lower && item.compat_dos_stub == config.compat_builtin_dos_stub)
        {
            return Some((existing.handle, existing.image_size, existing.disk_bytes.clone()));
        }
    }
    let built = map_synthesized_builtin_image(&lower, resolver, config)?;
    let ret = (built.handle, built.image_size, built.disk_bytes.clone());
    let mut guard = MAPPED_CACHE.lock();
    if let Some(existing) = guard
        .iter()
        .find(|item| item.dll_name == lower && item.compat_dos_stub == config.compat_builtin_dos_stub)
    {
        // Lepas pemetaan duplikat milik thread yang kalah balapan agar tidak bocor.
        if let Some(base) = core::ptr::NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(
            usize::try_from(built.handle.0).unwrap_or(0),
        )) && let Some(len) = NonZeroUsize::new(usize::try_from(built.image_size).unwrap_or(0))
        {
            let _ = sys_munmap(base, len);
        }
        return Some((existing.handle, existing.image_size, existing.disk_bytes.clone()));
    }
    guard.push(built);
    Some(ret)
}

/// cached_export_handle_for - Mengembalikan handle PE64 sintetis di arena guest VA untuk DLL builtin.
pub(crate) fn cached_export_handle_for(
    dll_name: &str,
    resolver: BuiltinSymbolResolver,
) -> Option<ModuleHandle> {
    cached_mapped_builtin_for(dll_name, resolver).map(|(h, _, _)| h)
}

/// resolve_in_image_export - Me-resolve ekspor `handle` menjadi **VA stub `.text` in-image** (bukan alamat host mentah).
pub fn resolve_in_image_export(
    handle: ModuleHandle,
    lookup: SymbolLookup<'_>,
) -> Option<VirtualAddress> {
    let guard = MAPPED_CACHE.lock();
    let img = guard.iter().find(|item| item.handle == handle)?;
    let entry = match lookup {
        SymbolLookup::Name(target) => img.entries.iter().find(|e| e.name == target),
        SymbolLookup::Ordinal(ord) => img.entries.iter().find(|e| e.ordinal == Some(ord)),
    }?;
    Some(VirtualAddress::new(
        handle.0.saturating_add(u64::from(entry.thunk_rva)),
    ))
}

/// is_synthesized_builtin_handle - Mengecek apakah `handle` adalah citra PE64 sintetis yang sudah dipromosikan.
pub fn is_synthesized_builtin_handle(handle: ModuleHandle) -> bool {
    MAPPED_CACHE.lock().iter().any(|item| item.handle == handle)
}

/// build_pe64_export_image - Helper kompatibilitas untuk test yang membangun citra PE64 export dari slice `(nama, VA)`.
pub fn build_pe64_export_image(
    dll_name: &str,
    exports: &[(&str, VirtualAddress)],
) -> Option<ModuleHandle> {
    if exports.is_empty() {
        return None;
    }
    let specs: Vec<PeExportSpec<'_>> = exports
        .iter()
        .map(|&(name, _)| PeExportSpec {
            name,
            ordinal: None,
            stub_kind: windows_runtime::core::pe_synth::PeStubKind::IndirectHdisp,
        })
        .collect();
    let synth = synthesize_pe64_export_image(dll_name, 0x1_8000_0000, &specs, PeSynthConfig::default())?;
    let image_len = NonZeroUsize::new(usize::try_from(synth.image_size).ok()?)?;
    let mapping = mmap_in_guest_arena(None, image_len, PROT_READ | PROT_WRITE, true).ok()?;
    let base_u64 = u64::try_from(mapping.as_ptr().addr()).ok()?;
    // SAFETY: `mapping` baru dialokasikan unik dan writable.
    unsafe {
        core::ptr::copy_nonoverlapping(synth.bytes.as_ptr(), mapping.as_ptr(), synth.bytes.len());
        let hdisp_ptr = mapping
            .as_ptr()
            .add(usize::try_from(synth.hdisp_rva).unwrap_or(0))
            .cast::<u64>();
        for slot in &synth.entries {
            if let Some(hidx) = slot.hdisp_index {
                hdisp_ptr
                    .add(usize::try_from(hidx).unwrap_or(0))
                    .write_unaligned(exports[slot.spec_index].1.as_u64());
            }
        }
    }
    if let (Some(head_len), Some(text_len), Some(hdisp_len)) = (
        NonZeroUsize::new(usize::try_from(synth.text_rva).ok()?),
        NonZeroUsize::new(usize::try_from(synth.text_span).ok()?),
        NonZeroUsize::new(usize::try_from(synth.hdisp_span).ok()?),
    ) {
        let _ = sys_mprotect(mapping, head_len, PROT_READ);
        // SAFETY: `text_rva` dan `hdisp_rva` selaras halaman di dalam `mapping`.
        unsafe {
            let text_ptr = core::ptr::NonNull::new_unchecked(
                mapping.as_ptr().add(usize::try_from(synth.text_rva).unwrap_or(0)),
            );
            let _ = sys_mprotect(text_ptr, text_len, PROT_READ | PROT_EXEC);
            let hdisp_ptr = core::ptr::NonNull::new_unchecked(
                mapping.as_ptr().add(usize::try_from(synth.hdisp_rva).unwrap_or(0)),
            );
            let _ = sys_mprotect(hdisp_ptr, hdisp_len, PROT_READ);
        }
    }
    Some(ModuleHandle(base_u64))
}

/// build_builtin_export_handle - Helper kompatibilitas untuk membangun citra PE64 export dari `SymbolRegistry`.
pub fn build_builtin_export_handle(
    dll_name: &str,
    _registry: &SymbolRegistry,
    resolver: BuiltinSymbolResolver,
) -> Option<ModuleHandle> {
    cached_export_handle_for(dll_name, resolver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::guest_va::GUEST_VA_MAX;
    use portable_executable::PortableExecutable;

    extern "win64" fn sample_alpha(x: u64) -> u64 {
        x.wrapping_add(11)
    }

    #[test]
    fn pe_export_image_builds_valid_pe64_with_sorted_exports_and_working_thunks() {
        let alpha_va = VirtualAddress::new(u64::try_from((sample_alpha as *const ()).addr()).unwrap_or(0));
        let Some(handle) = build_pe64_export_image("sample.dll", &[("Zeta", alpha_va), ("Alpha", alpha_va)]) else {
            panic!("expected valid PE64 export image");
        };
        assert!(handle.0 < GUEST_VA_MAX);
        let base = core::ptr::with_exposed_provenance::<u8>(usize::try_from(handle.0).unwrap_or(0));
        // SAFETY: citra baru dipetakan selama proses test hidup.
        unsafe {
            assert_eq!(base.cast::<u16>().read_unaligned(), 0x5A4D);
            let e_lfanew = usize::try_from(base.add(0x3C).cast::<u32>().read_unaligned()).unwrap_or(0);
            assert_eq!(e_lfanew, 0x78);
            let size_of_image = usize::try_from(base.add(e_lfanew + 0x50).cast::<u32>().read_unaligned()).unwrap_or(0);
            let parsed = match PortableExecutable::parse(core::slice::from_raw_parts(base, size_of_image)) {
                Ok(p) => p,
                Err(err) => panic!("PE parse failed: {err:?}"),
            };
            let exports = match parsed.parse_exports() {
                Ok(e) => e,
                Err(err) => panic!("exports parse failed: {err:?}"),
            };
            assert_eq!(exports.symbols.len(), 2);
            let alpha_sym = match exports.symbols.iter().find(|s| s.name == Some("Alpha")) {
                Some(s) => s,
                None => panic!("missing Alpha export"),
            };
            let portable_executable::ExportTarget::Rva(rva) = alpha_sym.target else {
                panic!("expected RVA export");
            };
            let thunk_ptr = base.add(usize::try_from(rva.as_u32()).unwrap_or(0));
            let f: extern "win64" fn(u64) -> u64 = core::mem::transmute(thunk_ptr);
            assert_eq!(f(31), 42);
        }
    }

    #[test]
    fn pe_export_image_get_proc_address_returns_in_image_text_va_matching_export_dir() {
        let Some((ntdll_h, ntdll_sz, _)) = cached_mapped_builtin_for(
            "ntdll.dll",
            crate::win32::ntdll::resolve_ntdll_symbol,
        ) else {
            panic!("expected mapped ntdll");
        };
        assert!(ntdll_h.0 < GUEST_VA_MAX);
        let addr = match resolve_in_image_export(
            ntdll_h,
            SymbolLookup::Name("NtQuerySystemInformation"),
        ) {
            Some(a) => a.as_u64(),
            None => panic!("expected NtQuerySystemInformation in-image VA"),
        };
        assert!(addr >= ntdll_h.0 && addr < ntdll_h.0 + u64::from(ntdll_sz));

        // Verify byte at in-image VA starts with Win10 syscall stub `mov r10, rcx; mov eax, 0x36`.
        let ptr = core::ptr::with_exposed_provenance::<u8>(usize::try_from(addr).unwrap_or(0));
        // SAFETY: `addr` berada di `.text` citra `ntdll.dll` yang dipetakan RX.
        let head = unsafe { core::slice::from_raw_parts(ptr, 8) };
        assert_eq!(head, &[0x4C, 0x8B, 0xD1, 0xB8, 0x36, 0x00, 0x00, 0x00]);

        // Verify exported RVA in PE header matches `addr - ntdll_h.0`.
        let base = core::ptr::with_exposed_provenance::<u8>(usize::try_from(ntdll_h.0).unwrap_or(0));
        // SAFETY: `ntdll_h` menunjuk citra PE64 valid sepanjang `ntdll_sz`.
        let parsed_rva = unsafe {
            let parsed = match PortableExecutable::parse(core::slice::from_raw_parts(
                base,
                usize::try_from(ntdll_sz).unwrap_or(0),
            )) {
                Ok(p) => p,
                Err(err) => panic!("ntdll parse failed: {err:?}"),
            };
            let exports = match parsed.parse_exports() {
                Ok(e) => e,
                Err(err) => panic!("ntdll exports parse failed: {err:?}"),
            };
            let sym = match exports.symbols.iter().find(|s| s.name == Some("NtQuerySystemInformation")) {
                Some(s) => s,
                None => panic!("missing export"),
            };
            match sym.target {
                portable_executable::ExportTarget::Rva(r) => r.as_u32(),
                _ => panic!("expected RVA"),
            }
        };
        assert_eq!(addr, ntdll_h.0 + u64::from(parsed_rva));
    }
}
