// Copyright (c) budicuy by dolphin developer 2026
//! Proyeksi ABI Win32 non-grafis, peta tunggal slot `BUILTIN_*_HANDLE`, dan registrasi DLL inti.

pub mod advapi32;
pub mod crypt32;
pub mod dwrite;
pub mod export_tables;
pub mod handles;
pub mod kernel32;
pub mod misc;
pub mod msvcrt;
pub mod ntdll;
pub mod ntdll_syscalls;
pub mod ntoskrnl;
pub mod ole_tls;
pub mod pe_export_image;
pub mod shell;
pub mod ws2_32;

use windows_runtime::core::module_table::{BuiltinModuleRegistry, BuiltinPriority};
use windows_runtime::core::nt_types::ModuleHandle;

fn register_pe64(
    builtins: &mut BuiltinModuleRegistry,
    name: &'static str,
    slot: ModuleHandle,
    resolver: fn(portable_executable::SymbolLookup<'_>) -> Option<portable_executable::VirtualAddress>,
) {
    builtins.register(name, handles::pe64_module_handle_for(slot), resolver);
}

fn register_pe64_with_priority(
    builtins: &mut BuiltinModuleRegistry,
    name: &'static str,
    slot: ModuleHandle,
    resolver: fn(portable_executable::SymbolLookup<'_>) -> Option<portable_executable::VirtualAddress>,
    priority: BuiltinPriority,
) {
    builtins.register_with_priority(
        name,
        handles::pe64_module_handle_for(slot),
        resolver,
        priority,
    );
}

/// register_core_builtins - Mendaftarkan seluruh modul DLL Win32 non-grafis bawaan ke tabel loader.
pub fn register_core_builtins(builtins: &mut BuiltinModuleRegistry) {
    register_pe64(builtins, "kernel32.dll", handles::BUILTIN_KERNEL32_HANDLE, kernel32::resolve_kernel32_symbol);
    register_pe64(builtins, "kernelbase.dll", handles::BUILTIN_KERNELBASE_HANDLE, kernel32::resolve_kernel32_symbol);
    register_pe64(builtins, "msvcrt.dll", handles::BUILTIN_MSVCRT_HANDLE, msvcrt::resolve_msvcrt_symbol);
    register_pe64(builtins, "ucrtbase.dll", handles::BUILTIN_UCRTBASE_HANDLE, msvcrt::resolve_msvcrt_symbol);
    register_pe64(builtins, "advapi32.dll", handles::BUILTIN_ADVAPI32_HANDLE, advapi32::resolve_advapi32_symbol);
    register_pe64(builtins, "setupapi.dll", handles::BUILTIN_SETUPAPI_HANDLE, advapi32::resolve_setupapi_symbol);
    register_pe64(builtins, "version.dll", handles::BUILTIN_VERSION_HANDLE, advapi32::resolve_version_symbol);
    register_pe64(builtins, "ntdll.dll", handles::BUILTIN_NTDLL_HANDLE, ntdll::resolve_ntdll_symbol);
    register_pe64(builtins, "shell32.dll", handles::BUILTIN_SHELL32_HANDLE, shell::resolve_shell32_symbol);
    register_pe64(builtins, "shlwapi.dll", handles::BUILTIN_SHLWAPI_HANDLE, shell::resolve_shlwapi_symbol);
    register_pe64(builtins, "bcrypt.dll", handles::BUILTIN_BCRYPT_HANDLE, crypt32::resolve_bcrypt_symbol);
    register_pe64(builtins, "normaliz.dll", handles::BUILTIN_NORMALIZ_HANDLE, misc::os_support::resolve_normaliz_symbol);
    register_pe64(builtins, "wldap32.dll", handles::BUILTIN_WLDAP32_HANDLE, misc::os_support::resolve_wldap32_symbol);
    register_pe64(builtins, "dbghelp.dll", handles::BUILTIN_DBGHELP_HANDLE, misc::os_support::resolve_dbghelp_symbol);
    register_pe64(builtins, "powrprof.dll", handles::BUILTIN_POWRPROF_HANDLE, misc::os_support::resolve_powrprof_symbol);
    register_pe64(builtins, "wlanapi.dll", handles::BUILTIN_WLANAPI_HANDLE, misc::os_support::resolve_wlanapi_symbol);
    register_pe64(builtins, "iphlpapi.dll", handles::BUILTIN_IPHLPAPI_HANDLE, misc::os_support::resolve_iphlpapi_symbol);
    register_pe64(builtins, "ws2_32.dll", handles::BUILTIN_WS2_32_HANDLE, ws2_32::resolve_ws2_32_symbol);
    register_pe64(builtins, "crypt32.dll", handles::BUILTIN_CRYPT32_HANDLE, crypt32::resolve_crypt32_symbol);
    register_pe64(builtins, "wintrust.dll", handles::BUILTIN_WINTRUST_HANDLE, crypt32::resolve_wintrust_symbol);
    register_pe64(builtins, "winmm.dll", handles::BUILTIN_WINMM_HANDLE, misc::resolve_winmm_symbol);
    register_pe64(builtins, "hid.dll", handles::BUILTIN_HID_HANDLE, misc::resolve_hid_symbol);
    register_pe64(builtins, "imm32.dll", handles::BUILTIN_IMM32_HANDLE, misc::resolve_imm32_symbol);
    register_pe64(builtins, "opengl32.dll", handles::BUILTIN_OPENGL32_HANDLE, misc::resolve_opengl32_symbol);
    register_pe64(builtins, "avrt.dll", handles::BUILTIN_AVRT_HANDLE, misc::resolve_avrt_symbol);
    register_pe64(builtins, "psapi.dll", handles::BUILTIN_PSAPI_HANDLE, misc::resolve_psapi_symbol);
    register_pe64(builtins, "rpcrt4.dll", handles::BUILTIN_RPCRT4_HANDLE, misc::resolve_rpcrt4_symbol);
    register_pe64(builtins, "propsys.dll", handles::BUILTIN_PROPSYS_HANDLE, misc::resolve_propsys_symbol);
    register_pe64(builtins, "mfplat.dll", handles::BUILTIN_MFPLAT_HANDLE, misc::resolve_mfplat_symbol);
    register_pe64(builtins, "mfreadwrite.dll", handles::BUILTIN_MFREADWRITE_HANDLE, misc::resolve_mfreadwrite_symbol);
    register_pe64_with_priority(builtins, "vcruntime140.dll", handles::BUILTIN_VCRUNTIME140_HANDLE, msvcrt::resolve_vcruntime140_symbol, BuiltinPriority::FallbackAfterDisk);
    register_pe64_with_priority(builtins, "vcruntime140_1.dll", handles::BUILTIN_VCRUNTIME140_HANDLE, msvcrt::resolve_vcruntime140_symbol, BuiltinPriority::FallbackAfterDisk);
    register_pe64_with_priority(builtins, "msvcp140.dll", handles::BUILTIN_MSVCP140_HANDLE, msvcrt::resolve_msvcp140_symbol, BuiltinPriority::FallbackAfterDisk);
    register_pe64_with_priority(builtins, "msvcp140_1.dll", handles::BUILTIN_MSVCP140_HANDLE, msvcrt::resolve_msvcp140_symbol, BuiltinPriority::FallbackAfterDisk);
    register_pe64_with_priority(builtins, "msvcp140_2.dll", handles::BUILTIN_MSVCP140_HANDLE, msvcrt::resolve_msvcp140_symbol, BuiltinPriority::FallbackAfterDisk);
    register_pe64_with_priority(builtins, "concrt140.dll", handles::BUILTIN_CONCRT140_HANDLE, msvcrt::resolve_concrt140_symbol, BuiltinPriority::FallbackAfterDisk);
    register_pe64(builtins, "dinput8.dll", handles::BUILTIN_DINPUT8_HANDLE, misc::resolve_dinput8_symbol);
    register_pe64(builtins, "secur32.dll", handles::BUILTIN_SECUR32_HANDLE, misc::resolve_secur32_symbol);
    register_pe64(builtins, "security.dll", handles::BUILTIN_SECURITY_HANDLE, misc::resolve_secur32_symbol);
    register_pe64(builtins, "userenv.dll", handles::BUILTIN_USERENV_HANDLE, misc::resolve_userenv_symbol);
    register_pe64(builtins, "wininet.dll", handles::BUILTIN_WININET_HANDLE, misc::resolve_wininet_symbol);
    register_pe64(builtins, "cfgmgr32.dll", handles::BUILTIN_CFGMGR32_HANDLE, misc::resolve_cfgmgr32_symbol);
    register_pe64_with_priority(builtins, "comctl32.dll", handles::BUILTIN_COMCTL32_HANDLE, misc::resolve_comctl32_symbol, BuiltinPriority::FallbackAfterDisk);
    register_pe64(builtins, "comdlg32.dll", handles::BUILTIN_COMDLG32_HANDLE, misc::resolve_comdlg32_symbol);
    register_pe64(builtins, "credui.dll", handles::BUILTIN_CREDUI_HANDLE, misc::resolve_credui_symbol);
    register_pe64(builtins, "cryptui.dll", handles::BUILTIN_CRYPTUI_HANDLE, misc::resolve_cryptui_symbol);
    register_pe64_with_priority(builtins, "d3d9.dll", handles::BUILTIN_D3D9_HANDLE, misc::resolve_d3d9_symbol, BuiltinPriority::FallbackAfterDisk);
    register_pe64_with_priority(builtins, "d3dcompiler_47.dll", handles::BUILTIN_D3DCOMPILER47_HANDLE, resolve_d3dcompiler47_symbol, BuiltinPriority::FallbackAfterDisk);
    register_pe64(builtins, "dhcpcsvc.dll", handles::BUILTIN_DHCPCSVC_HANDLE, misc::resolve_dhcpcsvc_symbol);
    register_pe64(builtins, "dwmapi.dll", handles::BUILTIN_DWMAPI_HANDLE, misc::resolve_dwmapi_symbol);
    builtins.register("dwrite.dll", dwrite::dwrite_module_handle(), dwrite::resolve_dwrite_symbol);
    register_pe64(builtins, "dxva2.dll", handles::BUILTIN_DXVA2_HANDLE, misc::resolve_dxva2_symbol);
    register_pe64(builtins, "esent.dll", handles::BUILTIN_ESENT_HANDLE, misc::resolve_esent_symbol);
    register_pe64(builtins, "ncrypt.dll", handles::BUILTIN_NCRYPT_HANDLE, misc::resolve_ncrypt_symbol);
    register_pe64(builtins, "netapi32.dll", handles::BUILTIN_NETAPI32_HANDLE, misc::resolve_netapi32_symbol);
    register_pe64(builtins, "oleacc.dll", handles::BUILTIN_OLEACC_HANDLE, misc::resolve_oleacc_symbol);
    register_pe64(builtins, "uiautomationcore.dll", handles::BUILTIN_UIAUTOMATIONCORE_HANDLE, misc::resolve_uiautomationcore_symbol);
    register_pe64(builtins, "urlmon.dll", handles::BUILTIN_URLMON_HANDLE, misc::resolve_urlmon_symbol);
    register_pe64(builtins, "usp10.dll", handles::BUILTIN_USP10_HANDLE, misc::resolve_usp10_symbol);
    register_pe64(builtins, "uxtheme.dll", handles::BUILTIN_UXTHEME_HANDLE, misc::resolve_uxtheme_symbol);
    register_pe64(builtins, "wevtapi.dll", handles::BUILTIN_WEVTAPI_HANDLE, misc::resolve_wevtapi_symbol);
    register_pe64(builtins, "winspool.drv", handles::BUILTIN_WINSPOOL_HANDLE, misc::resolve_winspool_symbol);
    register_pe64(builtins, "wtsapi32.dll", handles::BUILTIN_WTSAPI32_HANDLE, misc::resolve_wtsapi32_symbol);
    register_pe64(builtins, "pdh.dll", handles::BUILTIN_PDH_HANDLE, misc::resolve_pdh_symbol);
    register_pe64(builtins, "mswsock.dll", handles::BUILTIN_MSWSOCK_HANDLE, ws2_32::resolve_mswsock_symbol);
    register_pe64(builtins, "x3daudio1_7.dll", handles::BUILTIN_X3DAUDIO1_7_HANDLE, misc::aux_dlls::resolve_x3daudio1_7_symbol);
    register_pe64(builtins, "xapofx1_5.dll", handles::BUILTIN_XAPOFX1_5_HANDLE, misc::aux_dlls::resolve_xapofx1_5_symbol);
    register_pe64(builtins, "bcryptprimitives.dll", handles::BUILTIN_BCRYPTPRIMITIVES_HANDLE, misc::aux_dlls::resolve_bcryptprimitives_symbol);
    register_pe64(builtins, "msimg32.dll", handles::BUILTIN_MSIMG32_HANDLE, misc::aux_dlls::resolve_msimg32_symbol);
    register_pe64(builtins, "shcore.dll", handles::BUILTIN_SHCORE_HANDLE, misc::aux_dlls::resolve_shcore_symbol);
    register_pe64(builtins, "mpr.dll", handles::BUILTIN_MPR_HANDLE, misc::aux_dlls::resolve_empty_stub_symbol);
    register_pe64(builtins, "msacm32.dll", handles::BUILTIN_MSACM32_HANDLE, misc::aux_dlls::resolve_empty_stub_symbol);
    register_pe64(builtins, "dnsapi.dll", handles::BUILTIN_DNSAPI_HANDLE, misc::aux_dlls::resolve_empty_stub_symbol);
    register_pe64(builtins, "dcomp.dll", handles::BUILTIN_DCOMP_HANDLE, misc::aux_dlls::resolve_dcomp_symbol);
    register_pe64(builtins, "rasapi32.dll", handles::BUILTIN_RASAPI32_HANDLE, misc::aux_dlls::resolve_rasapi32_symbol);
    register_pe64(builtins, "tbs.dll", handles::BUILTIN_TBS_HANDLE, misc::aux_dlls::resolve_tbs_symbol);
    register_pe64(builtins, "tdh.dll", handles::BUILTIN_TDH_HANDLE, misc::aux_dlls::resolve_tdh_symbol);
    register_pe64(builtins, "avicap32.dll", handles::BUILTIN_AVICAP32_HANDLE, misc::aux_dlls::resolve_avicap32_symbol);
    register_pe64_with_priority(builtins, "msftedit.dll", handles::BUILTIN_MSFTEDIT_HANDLE, misc::aux_dlls::resolve_empty_stub_symbol, BuiltinPriority::FallbackAfterDisk);
}

extern "win64" fn d3dcompiler_e_notimpl() -> i32 {
    i32::from_ne_bytes(0x8000_4001u32.to_ne_bytes())
}

extern "win64" fn d3dcompiler_debug_set_mute() -> i32 {
    0
}

fn resolve_d3dcompiler47_symbol(
    lookup: portable_executable::SymbolLookup<'_>,
) -> Option<portable_executable::VirtualAddress> {
    let portable_executable::SymbolLookup::Name(name) = lookup else {
        return None;
    };
    let addr = match name {
        "DebugSetMute" => (d3dcompiler_debug_set_mute as *const ()).addr(),
        "D3DAssemble"
        | "D3DCompile"
        | "D3DCompile2"
        | "D3DCompileFromFile"
        | "D3DCompressShaders"
        | "D3DCreateBlob"
        | "D3DCreateFunctionLinkingGraph"
        | "D3DCreateLinker"
        | "D3DDecompressShaders"
        | "D3DDisassemble"
        | "D3DDisassemble10Effect"
        | "D3DDisassemble11Trace"
        | "D3DDisassembleRegion"
        | "D3DGetBlobPart"
        | "D3DGetDebugInfo"
        | "D3DGetInputAndOutputSignatureBlob"
        | "D3DGetInputSignatureBlob"
        | "D3DGetOutputSignatureBlob"
        | "D3DGetTraceInstructionOffsets"
        | "D3DLoadModule"
        | "D3DPreprocess"
        | "D3DReadFileToBlob"
        | "D3DReflect"
        | "D3DReflectLibrary"
        | "D3DReturnFailure1"
        | "D3DSetBlobPart"
        | "D3DStripShader"
        | "D3DWriteBlobToFile" => (d3dcompiler_e_notimpl as *const ()).addr(),
        _ => return None,
    };
    Some(portable_executable::VirtualAddress::new(
        u64::try_from(addr).ok()?,
    ))
}
