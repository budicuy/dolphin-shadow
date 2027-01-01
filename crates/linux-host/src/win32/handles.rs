// Copyright (c) budicuy by dolphin developer 2026
//! Peta tunggal seluruh slot `BUILTIN_*_HANDLE` (`0x01..=0x3F`) lintas `linux-host` dan `wayland-runner`.

use windows_runtime::core::nt_types::ModuleHandle;

/// Slot `0x01`: `kernel32.dll`.
pub const BUILTIN_KERNEL32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0001);
/// Slot `0x02`: `msvcrt.dll`.
pub const BUILTIN_MSVCRT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0002);
/// Slot `0x03`: `advapi32.dll`.
pub const BUILTIN_ADVAPI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0003);
/// Slot `0x04`: `setupapi.dll`.
pub const BUILTIN_SETUPAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0004);
/// Slot `0x05`: `version.dll`.
pub const BUILTIN_VERSION_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0005);
/// Slot `0x06`: `user32.dll` (didaftarkan di `wayland-runner`).
pub const BUILTIN_USER32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0006);
/// Slot `0x07`: `gdi32.dll` (didaftarkan di `wayland-runner`).
pub const BUILTIN_GDI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0007);
/// Slot `0x08`: `vulkan-1.dll` (didaftarkan di `wayland-runner`).
pub const BUILTIN_VULKAN1_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0008);
/// Slot `0x09`: `ntdll.dll`.
pub const BUILTIN_NTDLL_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0009);
/// Slot `0x0A`: `ws2_32.dll`.
pub const BUILTIN_WS2_32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000A);
/// Slot `0x0B`: `crypt32.dll`.
pub const BUILTIN_CRYPT32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000B);
/// Slot `0x0C`: `wintrust.dll`.
pub const BUILTIN_WINTRUST_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000C);
/// Slot `0x0D`: `shell32.dll`.
pub const BUILTIN_SHELL32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000D);
/// Slot `0x0E`: `shlwapi.dll`.
pub const BUILTIN_SHLWAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000E);
/// Slot `0x0F`: `bcrypt.dll`.
pub const BUILTIN_BCRYPT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_000F);
/// Slot `0x10`: `winmm.dll`.
pub const BUILTIN_WINMM_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0010);
/// Slot `0x11`: `iphlpapi.dll`.
pub const BUILTIN_IPHLPAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0011);
/// Slot `0x12`: `wldap32.dll`.
pub const BUILTIN_WLDAP32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0012);
/// Slot `0x13`: `dbghelp.dll`.
pub const BUILTIN_DBGHELP_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0013);
/// Slot `0x14`: `powrprof.dll`.
pub const BUILTIN_POWRPROF_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0014);
/// Slot `0x15`: `normaliz.dll`.
pub const BUILTIN_NORMALIZ_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0015);
/// Slot `0x16`: `wlanapi.dll`.
pub const BUILTIN_WLANAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0016);
/// Slot `0x17`: `hid.dll`.
pub const BUILTIN_HID_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0017);
/// Slot `0x18`: `imm32.dll`.
pub const BUILTIN_IMM32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0018);
/// Slot `0x19`: `opengl32.dll`.
pub const BUILTIN_OPENGL32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0019);
/// Slot `0x1A`: `ole32.dll` (didaftarkan di `wayland-runner`).
pub const BUILTIN_OLE32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001A);
/// Slot `0x1B`: `oleaut32.dll` (didaftarkan di `wayland-runner`).
pub const BUILTIN_OLEAUT32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001B);
/// Slot `0x1C`: `winhttp.dll` (didaftarkan di `wayland-runner`).
pub const BUILTIN_WINHTTP_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001C);
/// Slot `0x1D`: `xinput*.dll` (didaftarkan di `wayland-runner`).
pub const BUILTIN_XINPUT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001D);
/// Slot `0x1E`: `avrt.dll`.
pub const BUILTIN_AVRT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001E);
/// Slot `0x1F`: `psapi.dll`.
pub const BUILTIN_PSAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_001F);
/// Slot `0x20`: `rpcrt4.dll`.
pub const BUILTIN_RPCRT4_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0020);
/// Slot `0x21`: `propsys.dll`.
pub const BUILTIN_PROPSYS_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0021);
/// Slot `0x22`: `mfplat.dll`.
pub const BUILTIN_MFPLAT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0022);
/// Slot `0x23`: `dinput8.dll`.
pub const BUILTIN_DINPUT8_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0023);
/// Slot `0x24`: `secur32.dll`.
pub const BUILTIN_SECUR32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0024);
/// Slot `0x25`: `userenv.dll`.
pub const BUILTIN_USERENV_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0025);
/// Slot `0x26`: `wininet.dll`.
pub const BUILTIN_WININET_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0026);
/// Slot `0x27`: `vcruntime140.dll`.
pub const BUILTIN_VCRUNTIME140_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0027);
/// Slot `0x28`: `msvcp140.dll`.
pub const BUILTIN_MSVCP140_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0028);
/// Slot `0x29`: `concrt140.dll`.
pub const BUILTIN_CONCRT140_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0029);
/// Slot `0x2A`: `cfgmgr32.dll`.
pub const BUILTIN_CFGMGR32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002A);
/// Slot `0x2B`: `comctl32.dll`.
pub const BUILTIN_COMCTL32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002B);
/// Slot `0x2C`: `comdlg32.dll`.
pub const BUILTIN_COMDLG32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002C);
/// Slot `0x2D`: `credui.dll`.
pub const BUILTIN_CREDUI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002D);
/// Slot `0x2E`: `cryptui.dll`.
pub const BUILTIN_CRYPTUI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002E);
/// Slot `0x2F`: `d3d9.dll`.
pub const BUILTIN_D3D9_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_002F);
/// Slot `0x30`: `dhcpcsvc.dll`.
pub const BUILTIN_DHCPCSVC_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0030);
/// Slot `0x31`: `dwmapi.dll`.
pub const BUILTIN_DWMAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0031);
/// Slot `0x32`: **Dicadangkan untuk `dwrite.dll`** (saat registrasi runtime memakai
/// `win32::dwrite::dwrite_module_handle()` berbasis PE64 stub 4 KiB valid untuk pemeriksaan
/// header oleh Chromium; jangan timpa slot ini untuk DLL lain).
pub const BUILTIN_DWRITE_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0032);
/// Slot `0x33`: `dxva2.dll`.
pub const BUILTIN_DXVA2_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0033);
/// Slot `0x34`: `esent.dll`.
pub const BUILTIN_ESENT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0034);
/// Slot `0x35`: `ncrypt.dll`.
pub const BUILTIN_NCRYPT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0035);
/// Slot `0x36`: `netapi32.dll`.
pub const BUILTIN_NETAPI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0036);
/// Slot `0x37`: `oleacc.dll`.
pub const BUILTIN_OLEACC_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0037);
/// Slot `0x38`: `uiautomationcore.dll`.
pub const BUILTIN_UIAUTOMATIONCORE_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0038);
/// Slot `0x39`: `urlmon.dll`.
pub const BUILTIN_URLMON_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0039);
/// Slot `0x3A`: `usp10.dll`.
pub const BUILTIN_USP10_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003A);
/// Slot `0x3B`: `uxtheme.dll`.
pub const BUILTIN_UXTHEME_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003B);
/// Slot `0x3C`: `wevtapi.dll`.
pub const BUILTIN_WEVTAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003C);
/// Slot `0x3D`: `winspool.drv`.
pub const BUILTIN_WINSPOOL_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003D);
/// Slot `0x3E`: `wtsapi32.dll`.
pub const BUILTIN_WTSAPI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003E);
/// Slot `0x3F`: `security.dll`.
pub const BUILTIN_SECURITY_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_003F);
/// Slot `0x40`: `pdh.dll`.
pub const BUILTIN_PDH_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0040);
/// Slot `0x41`: `kernelbase.dll`.
pub const BUILTIN_KERNELBASE_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0041);
/// Slot `0x42`: `ucrtbase.dll`.
pub const BUILTIN_UCRTBASE_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0042);
/// Slot `0x43`: `mswsock.dll`.
pub const BUILTIN_MSWSOCK_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0043);
/// Slot `0x44`: `x3daudio1_7.dll`.
pub const BUILTIN_X3DAUDIO1_7_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0044);
/// Slot `0x45`: `xapofx1_5.dll`.
pub const BUILTIN_XAPOFX1_5_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0045);
/// Slot `0x46`: `bcryptprimitives.dll`.
pub const BUILTIN_BCRYPTPRIMITIVES_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0046);
/// Slot `0x47`: `msimg32.dll`.
pub const BUILTIN_MSIMG32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0047);
/// Slot `0x48`: `shcore.dll`.
pub const BUILTIN_SHCORE_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0048);
/// Slot `0x49`: `mpr.dll`.
pub const BUILTIN_MPR_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0049);
/// Slot `0x4A`: `msacm32.dll`.
pub const BUILTIN_MSACM32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_004A);
/// Slot `0x4B`: `dnsapi.dll`.
pub const BUILTIN_DNSAPI_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_004B);
/// Slot `0x4C`: `gdiplus.dll`.
pub const BUILTIN_GDIPLUS_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_004C);
/// Slot `0x4D`: `dcomp.dll`.
pub const BUILTIN_DCOMP_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_004D);
/// Slot `0x4E`: `rasapi32.dll`.
pub const BUILTIN_RASAPI32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_004E);
/// Slot `0x4F`: `tbs.dll`.
pub const BUILTIN_TBS_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_004F);
/// Slot `0x50`: `avicap32.dll`.
pub const BUILTIN_AVICAP32_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0050);
/// Slot `0x51`: `msftedit.dll`.
pub const BUILTIN_MSFTEDIT_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0051);
/// Slot `0x52`: `ntoskrnl.exe` (host driver mode pengguna).
pub const BUILTIN_NTOSKRNL_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0052);
/// Slot `0x53`: `fltmgr.sys` (host driver mode pengguna).
pub const BUILTIN_FLTMGR_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0053);
/// Slot `0x54`: `hal.dll` (host driver mode pengguna).
pub const BUILTIN_HAL_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0054);
/// Slot `0x55`: `ndis.sys` (host driver mode pengguna).
pub const BUILTIN_NDIS_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0055);
/// Slot `0x56`: `hidparse.sys` (host driver mode pengguna).
pub const BUILTIN_HIDPARSE_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0056);
/// Slot `0x57`: `d3dcompiler_47.dll`.
pub const BUILTIN_D3DCOMPILER47_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0057);
/// Slot `0x58`: `mfreadwrite.dll`.
pub const BUILTIN_MFREADWRITE_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0058);
/// Slot `0x59`: `tdh.dll`.
pub const BUILTIN_TDH_HANDLE: ModuleHandle = ModuleHandle(0xFFFF_0000_0000_0059);

/// Seluruh 89 slot `BUILTIN_*_HANDLE` sintetis (`0x01..=0x59`) untuk verifikasi keunikan.
pub const ALL_BUILTIN_HANDLES: [(&str, ModuleHandle); 89] = [
    ("kernel32.dll", BUILTIN_KERNEL32_HANDLE),
    ("msvcrt.dll", BUILTIN_MSVCRT_HANDLE),
    ("advapi32.dll", BUILTIN_ADVAPI32_HANDLE),
    ("setupapi.dll", BUILTIN_SETUPAPI_HANDLE),
    ("version.dll", BUILTIN_VERSION_HANDLE),
    ("user32.dll", BUILTIN_USER32_HANDLE),
    ("gdi32.dll", BUILTIN_GDI32_HANDLE),
    ("vulkan-1.dll", BUILTIN_VULKAN1_HANDLE),
    ("ntdll.dll", BUILTIN_NTDLL_HANDLE),
    ("ws2_32.dll", BUILTIN_WS2_32_HANDLE),
    ("crypt32.dll", BUILTIN_CRYPT32_HANDLE),
    ("wintrust.dll", BUILTIN_WINTRUST_HANDLE),
    ("shell32.dll", BUILTIN_SHELL32_HANDLE),
    ("shlwapi.dll", BUILTIN_SHLWAPI_HANDLE),
    ("bcrypt.dll", BUILTIN_BCRYPT_HANDLE),
    ("winmm.dll", BUILTIN_WINMM_HANDLE),
    ("iphlpapi.dll", BUILTIN_IPHLPAPI_HANDLE),
    ("wldap32.dll", BUILTIN_WLDAP32_HANDLE),
    ("dbghelp.dll", BUILTIN_DBGHELP_HANDLE),
    ("powrprof.dll", BUILTIN_POWRPROF_HANDLE),
    ("normaliz.dll", BUILTIN_NORMALIZ_HANDLE),
    ("wlanapi.dll", BUILTIN_WLANAPI_HANDLE),
    ("hid.dll", BUILTIN_HID_HANDLE),
    ("imm32.dll", BUILTIN_IMM32_HANDLE),
    ("opengl32.dll", BUILTIN_OPENGL32_HANDLE),
    ("ole32.dll", BUILTIN_OLE32_HANDLE),
    ("oleaut32.dll", BUILTIN_OLEAUT32_HANDLE),
    ("winhttp.dll", BUILTIN_WINHTTP_HANDLE),
    ("xinput*.dll", BUILTIN_XINPUT_HANDLE),
    ("avrt.dll", BUILTIN_AVRT_HANDLE),
    ("psapi.dll", BUILTIN_PSAPI_HANDLE),
    ("rpcrt4.dll", BUILTIN_RPCRT4_HANDLE),
    ("propsys.dll", BUILTIN_PROPSYS_HANDLE),
    ("mfplat.dll", BUILTIN_MFPLAT_HANDLE),
    ("dinput8.dll", BUILTIN_DINPUT8_HANDLE),
    ("secur32.dll", BUILTIN_SECUR32_HANDLE),
    ("userenv.dll", BUILTIN_USERENV_HANDLE),
    ("wininet.dll", BUILTIN_WININET_HANDLE),
    ("vcruntime140.dll", BUILTIN_VCRUNTIME140_HANDLE),
    ("msvcp140.dll", BUILTIN_MSVCP140_HANDLE),
    ("concrt140.dll", BUILTIN_CONCRT140_HANDLE),
    ("cfgmgr32.dll", BUILTIN_CFGMGR32_HANDLE),
    ("comctl32.dll", BUILTIN_COMCTL32_HANDLE),
    ("comdlg32.dll", BUILTIN_COMDLG32_HANDLE),
    ("credui.dll", BUILTIN_CREDUI_HANDLE),
    ("cryptui.dll", BUILTIN_CRYPTUI_HANDLE),
    ("d3d9.dll", BUILTIN_D3D9_HANDLE),
    ("dhcpcsvc.dll", BUILTIN_DHCPCSVC_HANDLE),
    ("dwmapi.dll", BUILTIN_DWMAPI_HANDLE),
    ("dwrite.dll", BUILTIN_DWRITE_HANDLE),
    ("dxva2.dll", BUILTIN_DXVA2_HANDLE),
    ("esent.dll", BUILTIN_ESENT_HANDLE),
    ("ncrypt.dll", BUILTIN_NCRYPT_HANDLE),
    ("netapi32.dll", BUILTIN_NETAPI32_HANDLE),
    ("oleacc.dll", BUILTIN_OLEACC_HANDLE),
    ("uiautomationcore.dll", BUILTIN_UIAUTOMATIONCORE_HANDLE),
    ("urlmon.dll", BUILTIN_URLMON_HANDLE),
    ("usp10.dll", BUILTIN_USP10_HANDLE),
    ("uxtheme.dll", BUILTIN_UXTHEME_HANDLE),
    ("wevtapi.dll", BUILTIN_WEVTAPI_HANDLE),
    ("winspool.drv", BUILTIN_WINSPOOL_HANDLE),
    ("wtsapi32.dll", BUILTIN_WTSAPI32_HANDLE),
    ("security.dll", BUILTIN_SECURITY_HANDLE),
    ("pdh.dll", BUILTIN_PDH_HANDLE),
    ("kernelbase.dll", BUILTIN_KERNELBASE_HANDLE),
    ("ucrtbase.dll", BUILTIN_UCRTBASE_HANDLE),
    ("mswsock.dll", BUILTIN_MSWSOCK_HANDLE),
    ("x3daudio1_7.dll", BUILTIN_X3DAUDIO1_7_HANDLE),
    ("xapofx1_5.dll", BUILTIN_XAPOFX1_5_HANDLE),
    ("bcryptprimitives.dll", BUILTIN_BCRYPTPRIMITIVES_HANDLE),
    ("msimg32.dll", BUILTIN_MSIMG32_HANDLE),
    ("shcore.dll", BUILTIN_SHCORE_HANDLE),
    ("mpr.dll", BUILTIN_MPR_HANDLE),
    ("msacm32.dll", BUILTIN_MSACM32_HANDLE),
    ("dnsapi.dll", BUILTIN_DNSAPI_HANDLE),
    ("gdiplus.dll", BUILTIN_GDIPLUS_HANDLE),
    ("dcomp.dll", BUILTIN_DCOMP_HANDLE),
    ("rasapi32.dll", BUILTIN_RASAPI32_HANDLE),
    ("tbs.dll", BUILTIN_TBS_HANDLE),
    ("avicap32.dll", BUILTIN_AVICAP32_HANDLE),
    ("msftedit.dll", BUILTIN_MSFTEDIT_HANDLE),
    ("ntoskrnl.exe", BUILTIN_NTOSKRNL_HANDLE),
    ("fltmgr.sys", BUILTIN_FLTMGR_HANDLE),
    ("hal.dll", BUILTIN_HAL_HANDLE),
    ("ndis.sys", BUILTIN_NDIS_HANDLE),
    ("hidparse.sys", BUILTIN_HIDPARSE_HANDLE),
    ("d3dcompiler_47.dll", BUILTIN_D3DCOMPILER47_HANDLE),
    ("mfreadwrite.dll", BUILTIN_MFREADWRITE_HANDLE),
    ("tdh.dll", BUILTIN_TDH_HANDLE),
];

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct AlignedPeStub([u8; 4096]);

const fn build_minimal_pe64_stub() -> AlignedPeStub {
    let mut b = [0u8; 4096];
    // DOS header: "MZ" + e_lfanew = 0x40.
    b[0] = b'M';
    b[1] = b'Z';
    b[0x3C] = 0x40;
    // PE signature: "PE\0\0".
    b[0x40] = b'P';
    b[0x41] = b'E';
    // IMAGE_FILE_HEADER: AMD64, SizeOfOptionalHeader=0xF0, DLL.
    b[0x44] = 0x64;
    b[0x45] = 0x86;
    b[0x54] = 0xF0;
    b[0x56] = 0x22;
    b[0x57] = 0x20;
    // IMAGE_OPTIONAL_HEADER64: Magic=0x020B, SectionAlignment=0x1000, FileAlignment=0x200,
    // SizeOfImage=0x1000, SizeOfHeaders=0x200, NumberOfRvaAndSizes=16.
    b[0x58] = 0x0B;
    b[0x59] = 0x02;
    b[0x79] = 0x10;
    b[0x7D] = 0x02;
    b[0x91] = 0x10;
    b[0x95] = 0x02;
    b[0xC4] = 16;
    AlignedPeStub(b)
}

const BUILTIN_SLOT_BASE: u64 = 0xFFFF_0000_0000_0001;
const BUILTIN_SLOT_COUNT: usize = ALL_BUILTIN_HANDLES.len();

const fn build_all_pe64_stubs() -> [AlignedPeStub; BUILTIN_SLOT_COUNT] {
    [build_minimal_pe64_stub(); BUILTIN_SLOT_COUNT]
}

static BUILTIN_PE_STUBS: [AlignedPeStub; BUILTIN_SLOT_COUNT] = build_all_pe64_stubs();

/// pe64_module_handle_for - Memetakan slot `BUILTIN_*_HANDLE` (`0x01..=0x40`) ke halaman PE64 minimal valid.
///
/// # Parameters
/// - `slot`: Handle slot sintetis atau alamat handle modul nyata (mis. `dwrite_module_handle()`).
///
/// # Returns
/// Alamat halaman header PE64 4 KiB unik bila `slot` berada di `0x01..=0x40`, selain itu `slot` apa adanya.
pub fn pe64_module_handle_for(slot: ModuleHandle) -> ModuleHandle {
    let Some(offset) = slot.0.checked_sub(BUILTIN_SLOT_BASE) else {
        return slot;
    };
    let Ok(idx) = usize::try_from(offset) else {
        return slot;
    };
    if idx >= BUILTIN_SLOT_COUNT {
        return slot;
    }
    let addr = core::ptr::addr_of!(BUILTIN_PE_STUBS[idx].0).addr();
    ModuleHandle(u64::try_from(addr).unwrap_or(slot.0))
}

/// is_rodata_stub_handle - Mengecek apakah `handle` menunjuk array statis `.rodata` `BUILTIN_PE_STUBS`.
pub fn is_rodata_stub_handle(handle: ModuleHandle) -> bool {
    let start = core::ptr::addr_of!(BUILTIN_PE_STUBS).addr();
    let end = start.saturating_add(core::mem::size_of_val(&BUILTIN_PE_STUBS));
    let Ok(addr) = usize::try_from(handle.0) else {
        return false;
    };
    addr >= start && addr < end
}

/// kernel32_module_handle - Mengembalikan `HMODULE` `kernel32.dll` ber-header PE64 minimal valid.
pub fn kernel32_module_handle() -> ModuleHandle {
    pe64_module_handle_for(BUILTIN_KERNEL32_HANDLE)
}

/// ntdll_module_handle - Mengembalikan `HMODULE` `ntdll.dll` ber-header PE64 minimal valid.
pub fn ntdll_module_handle() -> ModuleHandle {
    pe64_module_handle_for(BUILTIN_NTDLL_HANDLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_handles_are_unique_contiguous_and_nonzero() {
        let count = ALL_BUILTIN_HANDLES.len();
        assert_eq!(count, 89);
        let mut seen = [0u64; 89];
        for (idx, &(name, handle)) in ALL_BUILTIN_HANDLES.iter().enumerate() {
            let raw = handle.0;
            assert!(
                (0xFFFF_0000_0000_0001..=0xFFFF_0000_0000_0059).contains(&raw),
                "out of range handle for {name}: {raw:#x}"
            );
            for prev in &seen[..idx] {
                assert_ne!(*prev, raw, "duplicate handle for {name}: {raw:#x}");
            }
            seen[idx] = raw;
        }
        assert_eq!(BUILTIN_DWRITE_HANDLE.0, 0xFFFF_0000_0000_0032);
        assert_eq!(BUILTIN_PDH_HANDLE.0, 0xFFFF_0000_0000_0040);
        assert_eq!(BUILTIN_KERNELBASE_HANDLE.0, 0xFFFF_0000_0000_0041);
        assert_eq!(BUILTIN_UCRTBASE_HANDLE.0, 0xFFFF_0000_0000_0042);
    }

    #[test]
    fn all_builtin_module_handles_point_to_distinct_minimal_pe64_headers() {
        let mut seen = [0u64; 89];
        for (idx, &(name, slot)) in ALL_BUILTIN_HANDLES.iter().enumerate() {
            let mapped = pe64_module_handle_for(slot);
            assert_ne!(mapped.0, slot.0, "slot {name} must map to PE64 stub");
            for prev in &seen[..idx] {
                assert_ne!(*prev, mapped.0, "duplicate PE64 stub for {name}");
            }
            seen[idx] = mapped.0;
            let ptr = core::ptr::with_exposed_provenance::<u8>(
                usize::try_from(mapped.0).unwrap_or(0),
            );
            // SAFETY: `pe64_module_handle_for` mengarah ke halaman stub PE64 4 KiB statis.
            unsafe {
                assert_eq!(ptr.cast::<u16>().read_unaligned(), 0x5A4D);
                let e_lfanew = usize::try_from(ptr.add(0x3C).cast::<u32>().read_unaligned())
                    .unwrap_or(0);
                assert_eq!(ptr.add(e_lfanew).cast::<u32>().read_unaligned(), 0x0000_4550);
                assert_eq!(
                    ptr.add(e_lfanew + 0x18).cast::<u16>().read_unaligned(),
                    0x020B
                );
                assert_eq!(
                    ptr.add(0x78).cast::<u32>().read_unaligned(),
                    0x1000,
                    "SectionAlignment must be 0x1000"
                );
                assert_eq!(
                    ptr.add(0x7C).cast::<u32>().read_unaligned(),
                    0x0200,
                    "FileAlignment must be 0x200"
                );
                assert_eq!(
                    ptr.add(e_lfanew + 0x88).cast::<u32>().read_unaligned(),
                    0
                );
            }
        }
        // Handle di luar rentang slot (mis. `dwrite_module_handle()`) tidak diubah.
        let custom = ModuleHandle(0x1234_5000);
        assert_eq!(pe64_module_handle_for(custom), custom);
    }
}
