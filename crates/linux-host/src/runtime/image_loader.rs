// Copyright (c) budicuy by dolphin developer 2026
//! Entry `inspect_executable` dan `load_and_run_executable` berbasis `ModuleLoader` multi-DLL.

use core::arch::asm;
use portable_executable::PortableExecutable;
use smallvec::SmallVec;
use windows_runtime::core::diagnostics::format_inspect_report;
use windows_runtime::core::module_table::BuiltinSymbolResolver;
use windows_runtime::core::nt_types::ModuleHandle;
use windows_runtime::symbols::SymbolRegistry;
use windows_runtime::core::trace_filter::TraceFilter;

use crate::HostError;
use crate::platform::crash_handler::install_crash_handlers;
use crate::dxvk_support_api::{
    BUILTIN_ADVAPI32_HANDLE, BUILTIN_NTDLL_HANDLE, BUILTIN_SETUPAPI_HANDLE, BUILTIN_VERSION_HANDLE,
    resolve_advapi32_symbol, resolve_ntdll_symbol, resolve_setupapi_symbol, resolve_version_symbol,
    set_process_shutdown_in_progress,
};
use crate::platform::filesystem::HostFilesystem;
use crate::runtime::module_loader::ModuleLoader;
use crate::msvcrt_api::resolve_msvcrt_symbol;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::{FileDescriptor, sys_write};
use crate::runtime::thread::ThreadContext;
use crate::platform::trap_thunk::TrapTable;
use crate::win64_api::{
    ActiveRuntimeGuard, BUILTIN_KERNEL32_HANDLE, BUILTIN_MSVCRT_HANDLE, RuntimeState,
    common_trap_stub_address, resolve_kernel32_symbol,
};

/// SymbolTraceMode - Pilihan pelacakan panggilan API Win64 (menggantikan parameter `bool`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolTraceMode {
    /// Tidak mencetak baris `[CALL]` saat API Win64 dipanggil.
    Disabled,
    /// Mencetak `[CALL] <dll>!<simbol> -> 0x<hasil>` ke `stderr`.
    Enabled,
}

struct ReportBuffer {
    bytes: SmallVec<[u8; 1024]>,
}

impl ReportBuffer {
    fn new() -> Self {
        Self {
            bytes: SmallVec::new(),
        }
    }
}

impl core::fmt::Write for ReportBuffer {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        self.bytes.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

/// BuiltinRegistration - Satu modul virtual host tambahan (mis. `user32.dll`, `gdi32.dll`, `vulkan-1.dll`).
#[derive(Clone, Copy)]
pub struct BuiltinRegistration {
    /// Nama kanonis DLL lowercase (`"user32.dll"`).
    pub name: &'static str,
    /// Handle sintetis unik modul builtin.
    pub handle: ModuleHandle,
    /// Fungsi resolver simbol builtin.
    pub resolver: BuiltinSymbolResolver,
}

/// RunnerOptions - Konfigurasi eksekusi PE32+ yang dapat dikustomisasi runner eksternal.
pub struct RunnerOptions<'a> {
    /// Kebijakan pelacakan `[CALL]` per modul.
    pub trace_filter: TraceFilter,
    /// Kebijakan pencatatan kegagalan `LoadLibrary*`/`GetProcAddress`.
    pub loader_trace: windows_runtime::core::trace_filter::LoaderTraceMode,
    /// Spawner thread OS kustom (`None` memakai raw `clone()` default).
    pub thread_spawner: Option<&'static dyn crate::runtime::thread::ThreadSpawner>,
    /// Spawner proses anak kustom untuk `CreateProcessW` (`None` bila belum diaktifkan).
    pub process_spawner: Option<&'static dyn crate::runtime::process_manager::ProcessSpawner>,
    /// Hook resolusi DNS host untuk `ws2_32!getaddrinfo` (`None` = hanya IPv4/IPv6 literal).
    pub dns_resolver: Option<&'static dyn crate::ws2_32_api::DnsResolver>,
    /// Hook verifikasi rantai sertifikat TLS untuk `crypt32.dll`.
    pub crypto_verifier: Option<&'static dyn crate::crypto_wintrust_api::CryptoVerifier>,
    /// Hook penyedia kriptografi hash/HMAC/AES untuk `bcrypt.dll` (`None` tanpa backend host).
    pub crypto_provider: Option<&'static dyn crate::crypto_provider::CryptoProvider>,
    /// Hook perangkat HID (`CreateFile`/`ReadFile`/`WriteFile`/`OVERLAPPED` pada path `\\?\hid#...`).
    pub hid_device_hook: Option<&'static dyn crate::runtime::hid_hook::HidDeviceHook>,
    /// Daftar modul builtin tambahan di luar builtin inti host.
    pub extra_builtins: &'a [BuiltinRegistration],
    /// Opsi kompatibilitas generik (mode prefix, parent opt-in, dll.).
    pub compat_options: windows_runtime::core::compat_config::CompatOptions,
    /// Peta drive DOS kustom (`None` = `FlatLegacy` di `prefix_dir`).
    pub drive_map: Option<windows_runtime::core::path::DriveMap>,
    /// Path host Linux executable utama (opsional, untuk path Windows asli `GetModuleFileNameW`).
    pub main_exe_host_path: Option<&'a [u8]>,
    /// Command line Windows penuh untuk `GetCommandLineA/W` (opsional, bit-exact dari `WIN64_GUEST_CMDLINE_UTF8`).
    pub guest_command_line: Option<&'a str>,
    /// Direktori akar namespace IPC lintas-proses (`.runtime-ipc` atau direktori sementara `FlatLegacy`).
    pub ipc_root_dir: Option<&'a [u8]>,
    /// File descriptor `/dev/ntsync` yang diwariskan dari proses induk (`WIN64_NTSYNC_DEVICE_FD`).
    pub inherited_ntsync_fd: Option<FileDescriptor>,
    /// Daftar handle yang diwariskan lintas `exec` (`WIN64_INHERITED_HANDLES`).
    pub inherited_handles: &'a [crate::ipc::handle_passing::InheritedHandleSpec],
}

impl Default for RunnerOptions<'_> {
    fn default() -> Self {
        Self {
            trace_filter: TraceFilter::Disabled,
            loader_trace: windows_runtime::core::trace_filter::LoaderTraceMode::Disabled,
            thread_spawner: None,
            process_spawner: None,
            dns_resolver: None,
            crypto_verifier: None,
            crypto_provider: None,
            hid_device_hook: None,
            extra_builtins: &[],
            compat_options: windows_runtime::core::compat_config::CompatOptions::default(),
            drive_map: None,
            main_exe_host_path: None,
            guest_command_line: None,
            ipc_root_dir: None,
            inherited_ntsync_fd: None,
            inherited_handles: &[],
        }
    }
}

/// inspect_executable - Mem-parse PE32+, mengaudit seluruh impor dengan registri Wave 2A, dan menulis ke `out_fd`.
///
/// # Parameters
/// - `pe_bytes`: Isi mentah berkas PE32+.
/// - `out_fd`: File descriptor tujuan laporan (umumnya `FileDescriptor::STANDARD_OUTPUT`).
///
/// # Returns
/// `Ok(())` bila inspeksi dan penulisan laporan berhasil.
///
/// # Errors
/// Mengembalikan `HostError::PortableExecutable` bila berkas bukan PE32+ valid,
/// atau `HostError::SyscallFailed` bila penulisan output gagal.
///
/// # Context
/// Operasi statis murni: tidak memetakan memori eksekusi dan tidak membuka `/dev/ntsync`.
pub fn inspect_executable(pe_bytes: &[u8], out_fd: FileDescriptor) -> Result<(), HostError> {
    inspect_executable_with_registry(pe_bytes, out_fd, &SymbolRegistry::dxvk_prep())
}

/// inspect_executable_with_registry - Mem-parse PE32+ dan mengaudit impor terhadap `registry`.
///
/// # Parameters
/// - `pe_bytes`: Isi mentah berkas PE32+.
/// - `out_fd`: File descriptor tujuan laporan.
/// - `registry`: Registri simbol target (mis. `SymbolRegistry::graphics_base()`).
///
/// # Returns
/// `Ok(())` bila inspeksi dan penulisan laporan berhasil.
///
/// # Errors
/// Mengembalikan `HostError` jika image tidak valid atau penulisan laporan gagal.
pub fn inspect_executable_with_registry(
    pe_bytes: &[u8],
    out_fd: FileDescriptor,
    registry: &SymbolRegistry,
) -> Result<(), HostError> {
    let executable = PortableExecutable::parse(pe_bytes)?;
    executable.validate_image_layout()?;
    let exports = executable.parse_exports()?;
    let tls_dir = executable.parse_tls_directory()?;
    let pdata_entries = executable.parse_exception_directory()?;
    let imports = executable.parse_imports()?;
    let report = registry.audit_imports(&imports);

    let mut buffer = ReportBuffer::new();
    format_inspect_report(&mut buffer, &executable, &report)
        .map_err(|_| HostError::IoError("failed to format inspect report"))?;
    let tls_label = if tls_dir.is_some() { "present" } else { "none" };
    core::fmt::Write::write_fmt(
        &mut buffer,
        format_args!(
            "Directories: exports={}, tls={}, pdata={}\n",
            exports.symbols.len(),
            tls_label,
            pdata_entries.len()
        ),
    )
    .map_err(|_| HostError::IoError("failed to format directory summary"))?;

    let mut offset = 0usize;
    while offset < buffer.bytes.len() {
        let tail = buffer
            .bytes
            .get(offset..)
            .ok_or(HostError::IoError("report buffer slice error"))?;
        let written = sys_write(out_fd, tail).map_err(HostError::SyscallFailed)?;
        if written == 0 {
            return Err(HostError::IoError("short write emitting inspect report"));
        }
        offset = offset
            .checked_add(written)
            .ok_or(HostError::IoError("report write offset overflow"))?;
    }
    Ok(())
}

/// load_and_run_executable - Memetakan `.exe`, memuat DLL dependensi, menjalankan TLS & entry point.
///
/// # Parameters
/// - `pe_bytes`: Isi mentah berkas PE32+.
/// - `prefix_dir`: Direktori root Linux untuk translasi path `C:\...` & pencarian `.dll`.
/// - `trace_mode`: Mengaktifkan atau menonaktifkan jejak `[CALL]` pada `stderr`.
///
/// # Returns
/// Exit code `i32` yang dikembalikan entry point (bila tidak memanggil `ExitProcess`).
///
/// # Errors
/// Mengembalikan `HostError::NtSyncUnavailable` bila `/dev/ntsync` tidak tersedia,
/// atau varian `HostError` lain bila pemetaan/validasi gagal.
///
/// # Context
/// Wajib berjalan pada Linux x86-64 dengan `/dev/ntsync` aktif; tidak ada fallback Fsync/Esync.
pub fn load_and_run_executable(
    pe_bytes: &[u8],
    prefix_dir: &[u8],
    trace_mode: SymbolTraceMode,
) -> Result<i32, HostError> {
    let filter = match trace_mode {
        SymbolTraceMode::Disabled => TraceFilter::Disabled,
        SymbolTraceMode::Enabled => TraceFilter::All,
    };
    load_and_run_executable_filtered(pe_bytes, prefix_dir, filter)
}

/// load_and_run_executable_filtered - Menjalankan PE32+ dengan `TraceFilter` per modul dan crash handler.
///
/// # Parameters
/// - `pe_bytes`: Isi mentah berkas PE32+.
/// - `prefix_dir`: Direktori root Linux untuk translasi path `C:\...` & pencarian `.dll`.
/// - `trace_filter`: Kebijakan pelacakan panggilan API (`Disabled`, `All`, atau `Modules`).
///
/// # Returns
/// Exit code `i32` yang dikembalikan entry point.
///
/// # Errors
/// Mengembalikan `HostError` jika `/dev/ntsync`, crash handler, pemetaan, atau TLS gagal.
///
/// # Context
/// Mendaftarkan modul builtin `kernel32.dll`, `msvcrt.dll`, `advapi32.dll`, `setupapi.dll`,
/// dan `version.dll` sebelum memuat executable.
pub fn load_and_run_executable_filtered(
    pe_bytes: &[u8],
    prefix_dir: &[u8],
    trace_filter: TraceFilter,
) -> Result<i32, HostError> {
    load_and_run_executable_with_options(
        pe_bytes,
        prefix_dir,
        RunnerOptions {
            trace_filter,
            ..RunnerOptions::default()
        },
    )
}

/// load_and_run_executable_with_options - Menjalankan PE32+ dengan `ThreadSpawner` & builtin kustom.
///
/// # Parameters
/// - `pe_bytes`: Isi mentah berkas PE32+.
/// - `prefix_dir`: Direktori root Linux untuk translasi path `C:\...` & pencarian `.dll`.
/// - `options`: Opsi filter trace, spawner thread OS, dan modul builtin tambahan.
///
/// # Returns
/// Exit code `i32` yang dikembalikan entry point.
///
/// # Errors
/// Mengembalikan `HostError` jika `/dev/ntsync`, crash handler, pemetaan, atau TLS gagal.
pub fn load_and_run_executable_with_options(
    pe_bytes: &[u8],
    prefix_dir: &[u8],
    options: RunnerOptions<'_>,
) -> Result<i32, HostError> {
    let _ = install_crash_handlers();
    let ntsync = match options.inherited_ntsync_fd {
        Some(fd) => LinuxNtSyncDevice::from_inherited_fd(fd),
        None => LinuxNtSyncDevice::open()?,
    };
    let common_trap = common_trap_stub_address();
    let trap_table = TrapTable::build(SmallVec::new(), common_trap)?;

    let filesystem = match options.drive_map.clone() {
        Some(map) => HostFilesystem::new_with_drives(map, options.compat_options.prefix_mode),
        None => HostFilesystem::new(prefix_dir),
    };
    let main_display_name = options
        .main_exe_host_path
        .and_then(|host_p| filesystem.host_path_to_windows_path(host_p))
        .unwrap_or_else(|| {
            let mut fallback = SmallVec::<[u8; 256]>::new();
            fallback.extend_from_slice(b"app.exe");
            fallback
        });
    let main_display_str = core::str::from_utf8(&main_display_name).unwrap_or("app.exe");
    let mut loader = ModuleLoader::new(filesystem, common_trap);
    if let Some(pos) = main_display_str.rfind(['\\', '/'])
        && let Some(dir) = main_display_str.get(..=pos)
    {
        loader.set_exe_directory(Some(dir));
        let cwd_trimmed = if dir.len() > 3 {
            dir.trim_end_matches(['\\', '/'])
        } else {
            dir
        };
        crate::kernel32_wave3a::set_initial_current_dir(cwd_trimmed);
    }
    if let Some(ipc_root) = options.ipc_root_dir {
        crate::ipc::namespace::set_active_ipc_root(ipc_root);
        let _ = crate::ipc::namespace::ensure_ipc_subdirs(ipc_root);
    }
    if let Some(raw_cmdline) = options.guest_command_line {
        crate::kernel32_wave3a::set_initial_command_line_raw(raw_cmdline);
    } else {
        crate::kernel32_wave3a::set_initial_command_line(main_display_str);
    }
    loader
        .builtins_mut()
        .register("kernel32.dll", BUILTIN_KERNEL32_HANDLE, resolve_kernel32_symbol);
    loader
        .builtins_mut()
        .register("msvcrt.dll", BUILTIN_MSVCRT_HANDLE, resolve_msvcrt_symbol);
    loader.builtins_mut().register(
        "advapi32.dll",
        BUILTIN_ADVAPI32_HANDLE,
        resolve_advapi32_symbol,
    );
    loader.builtins_mut().register(
        "setupapi.dll",
        BUILTIN_SETUPAPI_HANDLE,
        resolve_setupapi_symbol,
    );
    loader.builtins_mut().register(
        "version.dll",
        BUILTIN_VERSION_HANDLE,
        resolve_version_symbol,
    );
    loader
        .builtins_mut()
        .register("ntdll.dll", BUILTIN_NTDLL_HANDLE, resolve_ntdll_symbol);
    loader.builtins_mut().register(
        "shell32.dll",
        crate::os_builtins_wave3a::BUILTIN_SHELL32_HANDLE,
        crate::os_builtins_wave3a::resolve_shell32_symbol,
    );
    loader.builtins_mut().register(
        "shlwapi.dll",
        crate::os_builtins_wave3a::BUILTIN_SHLWAPI_HANDLE,
        crate::os_builtins_wave3a::resolve_shlwapi_symbol,
    );
    loader.builtins_mut().register(
        "bcrypt.dll",
        crate::os_builtins_wave3a::BUILTIN_BCRYPT_HANDLE,
        crate::os_builtins_wave3a::resolve_bcrypt_symbol,
    );
    loader.builtins_mut().register(
        "normaliz.dll",
        crate::os_builtins_wave3a::BUILTIN_NORMALIZ_HANDLE,
        crate::os_builtins_wave3a::resolve_normaliz_symbol,
    );
    loader.builtins_mut().register(
        "wldap32.dll",
        crate::os_builtins_wave3a::BUILTIN_WLDAP32_HANDLE,
        crate::os_builtins_wave3a::resolve_wldap32_symbol,
    );
    loader.builtins_mut().register(
        "dbghelp.dll",
        crate::os_builtins_wave3a::BUILTIN_DBGHELP_HANDLE,
        crate::os_builtins_wave3a::resolve_dbghelp_symbol,
    );
    loader.builtins_mut().register(
        "powrprof.dll",
        crate::os_builtins_wave3a::BUILTIN_POWRPROF_HANDLE,
        crate::os_builtins_wave3a::resolve_powrprof_symbol,
    );
    loader.builtins_mut().register(
        "wlanapi.dll",
        crate::os_builtins_wave3a::BUILTIN_WLANAPI_HANDLE,
        crate::os_builtins_wave3a::resolve_wlanapi_symbol,
    );
    loader.builtins_mut().register(
        "iphlpapi.dll",
        crate::os_builtins_wave3a::BUILTIN_IPHLPAPI_HANDLE,
        crate::os_builtins_wave3a::resolve_iphlpapi_symbol,
    );
    loader.builtins_mut().register(
        "ws2_32.dll",
        crate::ws2_32_api::BUILTIN_WS2_32_HANDLE,
        crate::ws2_32_api::resolve_ws2_32_symbol,
    );
    loader.builtins_mut().register(
        "crypt32.dll",
        crate::crypto_wintrust_api::BUILTIN_CRYPT32_HANDLE,
        crate::crypto_wintrust_api::resolve_crypt32_symbol,
    );
    loader.builtins_mut().register(
        "wintrust.dll",
        crate::crypto_wintrust_api::BUILTIN_WINTRUST_HANDLE,
        crate::crypto_wintrust_api::resolve_wintrust_symbol,
    );
    loader.builtins_mut().register(
        "winmm.dll",
        crate::media_stubs_wave3b::BUILTIN_WINMM_HANDLE,
        crate::media_stubs_wave3b::resolve_winmm_symbol,
    );
    loader.builtins_mut().register(
        "hid.dll",
        crate::media_stubs_wave3b::BUILTIN_HID_HANDLE,
        crate::media_stubs_wave3b::resolve_hid_symbol,
    );
    loader.builtins_mut().register(
        "imm32.dll",
        crate::media_stubs_wave3b::BUILTIN_IMM32_HANDLE,
        crate::media_stubs_wave3b::resolve_imm32_symbol,
    );
    loader.builtins_mut().register(
        "opengl32.dll",
        crate::media_stubs_wave3b::BUILTIN_OPENGL32_HANDLE,
        crate::media_stubs_wave3b::resolve_opengl32_symbol,
    );
    loader.builtins_mut().register(
        "avrt.dll",
        crate::thin_modules_wave4c::BUILTIN_AVRT_HANDLE,
        crate::thin_modules_wave4c::resolve_avrt_symbol,
    );
    loader.builtins_mut().register(
        "psapi.dll",
        crate::thin_modules_wave4c::BUILTIN_PSAPI_HANDLE,
        crate::thin_modules_wave4c::resolve_psapi_symbol,
    );
    loader.builtins_mut().register(
        "rpcrt4.dll",
        crate::thin_modules_wave4c::BUILTIN_RPCRT4_HANDLE,
        crate::thin_modules_wave4c::resolve_rpcrt4_symbol,
    );
    loader.builtins_mut().register(
        "propsys.dll",
        crate::thin_modules_wave4c::BUILTIN_PROPSYS_HANDLE,
        crate::thin_modules_wave4c::resolve_propsys_symbol,
    );
    loader.builtins_mut().register(
        "mfplat.dll",
        crate::thin_modules_wave4c::BUILTIN_MFPLAT_HANDLE,
        crate::thin_modules_wave4c::resolve_mfplat_symbol,
    );
    loader.builtins_mut().register_with_priority(
        "vcruntime140.dll",
        crate::crt_wave5a::BUILTIN_VCRUNTIME140_HANDLE,
        crate::crt_wave5a::resolve_vcruntime140_symbol,
        windows_runtime::core::module_table::BuiltinPriority::FallbackAfterDisk,
    );
    loader.builtins_mut().register_with_priority(
        "msvcp140.dll",
        crate::crt_wave5a::BUILTIN_MSVCP140_HANDLE,
        crate::crt_wave5a::resolve_msvcp140_symbol,
        windows_runtime::core::module_table::BuiltinPriority::FallbackAfterDisk,
    );
    loader.builtins_mut().register_with_priority(
        "concrt140.dll",
        crate::crt_wave5a::BUILTIN_CONCRT140_HANDLE,
        crate::crt_wave5a::resolve_concrt140_symbol,
        windows_runtime::core::module_table::BuiltinPriority::FallbackAfterDisk,
    );
    loader.builtins_mut().register(
        "dinput8.dll",
        crate::os_wave5a::BUILTIN_DINPUT8_HANDLE,
        crate::os_wave5a::resolve_dinput8_symbol,
    );
    loader.builtins_mut().register(
        "secur32.dll",
        crate::os_wave5a::BUILTIN_SECUR32_HANDLE,
        crate::os_wave5a::resolve_secur32_symbol,
    );
    loader.builtins_mut().register(
        "security.dll",
        crate::os_wave5a::BUILTIN_SECURITY_HANDLE,
        crate::os_wave5a::resolve_secur32_symbol,
    );
    loader.builtins_mut().register(
        "userenv.dll",
        crate::os_wave5a::BUILTIN_USERENV_HANDLE,
        crate::os_wave5a::resolve_userenv_symbol,
    );
    loader.builtins_mut().register(
        "wininet.dll",
        crate::os_wave5a::BUILTIN_WININET_HANDLE,
        crate::os_wave5a::resolve_wininet_symbol,
    );
    loader.builtins_mut().register(
        "cfgmgr32.dll",
        crate::os_wave5a::BUILTIN_CFGMGR32_HANDLE,
        crate::os_wave5a::resolve_cfgmgr32_symbol,
    );
    loader.builtins_mut().register(
        "comctl32.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_COMCTL32_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_comctl32_symbol,
    );
    loader.builtins_mut().register(
        "comdlg32.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_COMDLG32_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_comdlg32_symbol,
    );
    loader.builtins_mut().register(
        "credui.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_CREDUI_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_credui_symbol,
    );
    loader.builtins_mut().register(
        "cryptui.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_CRYPTUI_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_cryptui_symbol,
    );
    loader.builtins_mut().register(
        "d3d9.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_D3D9_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_d3d9_symbol,
    );
    loader.builtins_mut().register(
        "dhcpcsvc.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_DHCPCSVC_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_dhcpcsvc_symbol,
    );
    loader.builtins_mut().register(
        "dwmapi.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_DWMAPI_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_dwmapi_symbol,
    );
    loader.builtins_mut().register(
        "dwrite.dll",
        crate::cef_thin_modules_wave5b::dwrite_module_handle(),
        crate::cef_thin_modules_wave5b::resolve_dwrite_symbol,
    );
    loader.builtins_mut().register(
        "dxva2.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_DXVA2_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_dxva2_symbol,
    );
    loader.builtins_mut().register(
        "esent.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_ESENT_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_esent_symbol,
    );
    loader.builtins_mut().register(
        "ncrypt.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_NCRYPT_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_ncrypt_symbol,
    );
    loader.builtins_mut().register(
        "netapi32.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_NETAPI32_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_netapi32_symbol,
    );
    loader.builtins_mut().register(
        "oleacc.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_OLEACC_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_oleacc_symbol,
    );
    loader.builtins_mut().register(
        "uiautomationcore.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_UIAUTOMATIONCORE_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_uiautomationcore_symbol,
    );
    loader.builtins_mut().register(
        "urlmon.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_URLMON_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_urlmon_symbol,
    );
    loader.builtins_mut().register(
        "usp10.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_USP10_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_usp10_symbol,
    );
    loader.builtins_mut().register(
        "uxtheme.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_UXTHEME_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_uxtheme_symbol,
    );
    loader.builtins_mut().register(
        "wevtapi.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_WEVTAPI_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_wevtapi_symbol,
    );
    loader.builtins_mut().register(
        "winspool.drv",
        crate::cef_thin_modules_wave5b::BUILTIN_WINSPOOL_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_winspool_symbol,
    );
    loader.builtins_mut().register(
        "wtsapi32.dll",
        crate::cef_thin_modules_wave5b::BUILTIN_WTSAPI32_HANDLE,
        crate::cef_thin_modules_wave5b::resolve_wtsapi32_symbol,
    );
    crate::ws2_32_api::set_dns_resolver(options.dns_resolver);
    crate::ws2_32_api::set_block_first_req_enabled(options.compat_options.block_first_net_req);
    crate::crypto_wintrust_api::set_crypto_verifier(options.crypto_verifier);
    crate::crypto_provider::set_crypto_provider(options.crypto_provider);
    crate::runtime::hid_hook::set_active_hid_hook(options.hid_device_hook);
    crate::crypto_wintrust_api::set_stub_wintrust_enabled(options.compat_options.stub_wintrust);
    set_process_shutdown_in_progress(false);
    for extra in options.extra_builtins {
        loader
            .builtins_mut()
            .register(extra.name, extra.handle, extra.resolver);
    }

    let trace_mode = if matches!(options.trace_filter, TraceFilter::Disabled) {
        SymbolTraceMode::Disabled
    } else {
        SymbolTraceMode::Enabled
    };
    crate::win64_api::install_trace_filter(&options.trace_filter);
    crate::win64_api::install_loader_trace_mode(options.loader_trace);

    let _ = map_kuser_shared_data();
    let current_rsp: u64;
    // SAFETY: Membaca register `rsp` aktif tanpa efek samping untuk menginisialisasi `TEB.StackBase`.
    unsafe {
        asm!("mov {}, rsp", out(reg) current_rsp, options(nomem, nostack, preserves_flags));
    }
    let page_aligned_rsp = current_rsp & !0xFFF;
    let (stack_limit, stack_base) =
        if let Some(mbi) = crate::win64_api::query_proc_self_maps_region(page_aligned_rsp) {
            let vma_top = mbi.base_address.saturating_add(mbi.region_size);
            let low = mbi
                .allocation_base
                .min(current_rsp.saturating_sub(0x0010_0000));
            (low, vma_top.max(current_rsp))
        } else {
            (
                current_rsp.saturating_sub(0x0010_0000),
                current_rsp.saturating_add(0xFFF) & !0xFFF,
            )
        };
    let mut main_thread_context = ThreadContext::allocate(0, stack_base, stack_limit)?;
    let main_ctx_ptr = core::ptr::from_mut(&mut main_thread_context);
    main_thread_context.set_host_context_ptr(main_ctx_ptr);
    main_thread_context.install_gs()?;

    let mut state = RuntimeState::new(ntsync, trap_table, loader, trace_mode, 0);
    if let Ok(main_done_ev) = windows_runtime::sync::ntsync::NtSyncBackend::create_event(
        &mut state.ntsync,
        windows_runtime::sync::ntsync::EventResetMode::Manual,
        windows_runtime::sync::ntsync::InitialEventState::Nonsignaled,
    ) {
        let main_id = state.thread_manager.allocate_id();
        let main_tid = windows_runtime::core::nt_types::ThreadId(crate::platform::syscall::sys_gettid());
        if let Ok(main_cb) = crate::runtime::thread::ThreadControlBlock::new_for_main_thread(
            main_id,
            main_done_ev,
            main_tid,
            stack_limit,
            stack_base,
        ) {
            state.thread_manager.register(main_cb);
            main_thread_context.set_control_block_ptr(main_cb.cast::<u8>().as_ptr());
        } else {
            let _ = windows_runtime::sync::ntsync::NtSyncBackend::close_object(
                &mut state.ntsync,
                main_done_ev,
            );
        }
    }
    state.set_main_thread_tls_array_ptr(main_thread_context.static_tls_array_ptr());
    state.set_thread_spawner(options.thread_spawner);
    state.driver_mode = options.compat_options.driver_mode;
    state.process_manager = crate::runtime::process_manager::ProcessManager::new(options.compat_options);
    state.process_manager.set_spawner(options.process_spawner);
    let runtime_lock = FutexLock::new(state);
    let _runtime_guard = ActiveRuntimeGuard::install(&runtime_lock);

    for spec in options.inherited_handles {
        use crate::ipc::handle_passing::InheritedHandleKind;
        use windows_runtime::core::handle_table::HandleEntry;
        use windows_runtime::core::nt_types::{FileDescriptorRaw, FileMappingId, Handle};
        use windows_runtime::sync::ntsync::NtSyncObjectId;
        let entry = match spec.kind {
            InheritedHandleKind::File => {
                Some(HandleEntry::File(FileDescriptorRaw(spec.fd.as_raw())))
            }
            InheritedHandleKind::FileMapping => {
                let flag = crate::ipc::handle_passing::SHM_READONLY_META_FLAG;
                let writable = (spec.meta & flag) == 0;
                let sz = usize::try_from(spec.meta & !flag).unwrap_or(0);
                let mid = crate::kernel32_wave3a::register_inherited_file_mapping(
                    spec.fd, sz, writable,
                );
                Some(HandleEntry::FileMapping(FileMappingId(mid)))
            }
            InheritedHandleKind::NamedPipe => {
                let dev_fd = runtime_lock.lock().ntsync.device_fd().as_raw();
                crate::ipc::named_pipe::register_inherited_named_pipe(
                    spec.fd,
                    spec.meta != 0,
                    dev_fd,
                )
                .map(HandleEntry::NamedPipe)
            }
            InheritedHandleKind::NtSyncEvent => u32::try_from(spec.fd.as_raw())
                .ok()
                .map(|r| HandleEntry::NtSyncEvent(NtSyncObjectId(r))),
            InheritedHandleKind::NtSyncMutex => u32::try_from(spec.fd.as_raw())
                .ok()
                .map(|r| HandleEntry::NtSyncMutex(NtSyncObjectId(r))),
            InheritedHandleKind::NtSyncSemaphore => u32::try_from(spec.fd.as_raw())
                .ok()
                .map(|r| HandleEntry::NtSyncSemaphore(NtSyncObjectId(r))),
        };
        if let Some(ent) = entry {
            let inserted = runtime_lock
                .lock()
                .handles
                .insert_at(Handle(spec.win32_handle), ent, true);
            if !inserted {
                match ent {
                    HandleEntry::FileMapping(mid) => {
                        crate::kernel32_wave3a::release_file_mapping(mid.0);
                    }
                    HandleEntry::NamedPipe(pid) => {
                        crate::ipc::named_pipe::release_named_pipe(pid);
                    }
                    _ => {
                        let _ = crate::platform::syscall::sys_close(spec.fd);
                    }
                }
            }
        } else {
            let _ = crate::platform::syscall::sys_close(spec.fd);
        }
    }

    let (main_handle, entry_va, pending_callbacks) = {
        let mut guard = runtime_lock.lock();
        let loaded = guard.module_loader.load_executable_bytes(
            pe_bytes,
            main_display_str,
            &mut main_thread_context,
        )?;
        guard.set_main_module(loaded.0);
        guard.set_peb_image_base(loaded.0.0);
        main_thread_context.set_peb_image_base(loaded.0.0);
        loaded
    };
    let _ = main_handle;
    crate::runtime::module_loader::execute_pending_callbacks(&pending_callbacks);

    let entry_addr = usize::try_from(entry_va.as_u64())
        .map_err(|_| HostError::IoError("entry point exceeds address space"))?;
    let entry_ptr = core::ptr::with_exposed_provenance::<()>(entry_addr);
    // SAFETY: `entry_ptr` berada di `.text` berizin `PROT_EXEC`, `GS` sudah menunjuk `HostTebPage`,
    // `gs:[0x58]` sudah teralokasi, dan seluruh IAT telah ditambal.
    let entry_fn: extern "win64" fn() -> u32 = unsafe { core::mem::transmute(entry_ptr) };
    let exit_code = entry_fn();

    set_process_shutdown_in_progress(true);
    let detach_callbacks = runtime_lock.lock().module_loader.take_detach_callbacks();
    crate::runtime::module_loader::execute_pending_callbacks(&detach_callbacks);
    crate::win64_api::run_current_thread_fls_destructors(&mut main_thread_context);
    main_thread_context.clear_host_context_ptr();
    main_thread_context.reset_gs();
    Ok(i32::from_ne_bytes(exit_code.to_ne_bytes()))
}

/// map_kuser_shared_data - Memetakan halaman `KUSER_SHARED_DATA` Windows x64 di `0x7FFE_0000`.
///
/// # Returns
/// `Ok(())` bila halaman sudah dipetakan dan diinisialisasi.
///
/// # Errors
/// Mengembalikan `HostError::SyscallFailed` bila `mmap` gagal selain `EEXIST`.
///
/// # Context
/// Kode guest (seperti runtime anti-tamper / CRT) membaca field waktu, versi OS, dan fitur CPU
/// langsung dari alamat tetap `0x7FFE_0000`.
pub fn map_kuser_shared_data() -> Result<(), HostError> {
    const KUSER_ADDR: u64 = 0x7FFE_0000;
    const KUSER_SIZE: usize = 4096;
    let Some(len) = core::num::NonZeroUsize::new(KUSER_SIZE) else {
        return Err(HostError::IoError("invalid KUSER_SHARED_DATA size"));
    };
    let res = crate::platform::syscall::sys_mmap(
        Some(portable_executable::VirtualAddress::new(KUSER_ADDR)),
        len,
        crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
        crate::platform::syscall::MAP_PRIVATE
            | crate::platform::syscall::MAP_ANONYMOUS
            | crate::platform::syscall::MAP_FIXED_NOREPLACE,
        None,
        0,
    );
    let freshly_mapped = match res {
        Ok(ptr) => ptr.as_ptr().addr() == usize::try_from(KUSER_ADDR).unwrap_or(0),
        Err(crate::platform::syscall::Errno::EEXIST) => false,
        Err(err) => return Err(HostError::SyscallFailed(err)),
    };
    if freshly_mapped {
        let base = core::ptr::with_exposed_provenance_mut::<u8>(
            usize::try_from(KUSER_ADDR).unwrap_or(0),
        );
        // SAFETY: `sys_mmap(MAP_FIXED_NOREPLACE)` baru memetakan 4096 byte RW di `0x7FFE_0000`.
        unsafe {
            // `TickCountMultiplier = 1 << 24` agar `(TickCountQuad * TickCountMultiplier) >> 24 == tick_ms` tepat 1:1.
            base.add(0x004).cast::<u32>().write_unaligned(0x0100_0000); // TickCountMultiplier
            base.add(0x260).cast::<u32>().write_unaligned(19045); // NtBuildNumber (Windows 10 22H2)
            base.add(0x264).cast::<u32>().write_unaligned(1); // NtProductWinNt
            base.add(0x268).write(1); // ProductTypeIsValid
            base.add(0x26C).cast::<u32>().write_unaligned(10); // NtMajorVersion
            base.add(0x270).cast::<u32>().write_unaligned(0); // NtMinorVersion
            // ProcessorFeatures: SSE(6), SSE2(10), NX(12), SSE3(13), CMPXCHG16B(14), FASTFAIL(23).
            for feat in [6usize, 10, 12, 13, 14, 23] {
                base.add(0x274 + feat).write(1);
            }
            base.add(0x300).cast::<u64>().write_unaligned(1_000_000_000); // QpcFrequency
            base.add(0x3C0).cast::<u32>().write_unaligned(8); // ActiveProcessorCount
        }
    }
    crate::win64_api::mark_kuser_shared_data_mapped();
    crate::win64_api::refresh_kuser_shared_data();
    Ok(())
}
