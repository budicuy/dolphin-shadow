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
use crate::win32::ntdll::set_process_shutdown_in_progress;
use crate::platform::filesystem::HostFilesystem;
use crate::runtime::module_loader::ModuleLoader;
use crate::platform::ntsync_device::LinuxNtSyncDevice;
use crate::runtime::sync_primitives::FutexLock;
use crate::platform::syscall::{FileDescriptor, sys_write};
use crate::runtime::thread::ThreadContext;
use crate::platform::trap_thunk::TrapTable;
use crate::win32::kernel32::{
    ActiveRuntimeGuard, RuntimeState,
    common_trap_stub_address,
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
    pub dns_resolver: Option<&'static dyn crate::win32::ws2_32::DnsResolver>,
    /// Hook verifikasi rantai sertifikat TLS untuk `crypt32.dll`.
    pub crypto_verifier: Option<&'static dyn crate::win32::crypt32::CryptoVerifier>,
    /// Hook penyedia kriptografi hash/HMAC/AES untuk `bcrypt.dll` (`None` tanpa backend host).
    pub crypto_provider: Option<&'static dyn crate::win32::crypt32::CryptoProvider>,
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
    /// PID proses induk OS nyata (`WIN64_PARENT_PID`).
    pub real_parent_pid: Option<u32>,
    /// Nama service driver kernel jika menjalankan `.sys` dalam mode host (`--driver-service=<name>`).
    pub driver_service_name: Option<&'a str>,
    /// PID sesi akar untuk dipantau agar host driver otomatis berhenti saat sesi berakhir.
    pub driver_watch_pid: Option<u32>,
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
            real_parent_pid: None,
            driver_service_name: None,
            driver_watch_pid: None,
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

    let mut filesystem = match options.drive_map.clone() {
        Some(map) => HostFilesystem::new_with_drives(map, options.compat_options.prefix_mode),
        None => HostFilesystem::new(prefix_dir),
    };
    filesystem.set_virtual_files(&options.compat_options.virtual_files);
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
    loader.set_system32_override_dlls(&options.compat_options.system32_override_dlls);
    crate::win32::kernel32::set_disabled_exes(&options.compat_options.disabled_exes);
    if let Some(pos) = main_display_str.rfind(['\\', '/'])
        && let Some(dir) = main_display_str.get(..=pos)
    {
        loader.set_exe_directory(Some(dir));
        let cwd_trimmed = if dir.len() > 3 {
            dir.trim_end_matches(['\\', '/'])
        } else {
            dir
        };
        crate::win32::kernel32::set_initial_current_dir(cwd_trimmed);
    }
    if let Some(ipc_root) = options.ipc_root_dir {
        crate::ipc::namespace::set_active_ipc_root(ipc_root);
        let _ = crate::ipc::namespace::ensure_ipc_subdirs(ipc_root);
    }
    if let Some(raw_cmdline) = options.guest_command_line {
        crate::win32::kernel32::set_initial_command_line_raw(raw_cmdline);
    } else {
        crate::win32::kernel32::set_initial_command_line(main_display_str);
    }
    crate::win32::pe_export_image::set_compat_builtin_dos_stub(
        options.compat_options.compat_builtin_dos_stub,
    );
    crate::win32::advapi32::set_process_elevated(options.compat_options.elevated_token);
    let _ = crate::platform::prefix_materializer::materialize_thin_prefix_layout(loader.filesystem());
    crate::win32::register_core_builtins(loader.builtins_mut());
    if options.driver_service_name.is_some() {
        crate::win32::ntoskrnl::instr_emu::set_enabled(true);
        crate::win32::ntoskrnl::register_kernel_driver_builtins(loader.builtins_mut());
    }
    for (core_name, core_resolver) in [
        ("ntdll.dll", crate::win32::ntdll::resolve_ntdll_symbol
            as fn(portable_executable::SymbolLookup<'_>) -> Option<portable_executable::VirtualAddress>),
        ("kernel32.dll", crate::win32::kernel32::resolve_kernel32_symbol),
        ("kernelbase.dll", crate::win32::kernel32::resolve_kernel32_symbol),
        ("advapi32.dll", crate::win32::advapi32::resolve_advapi32_symbol),
        ("ws2_32.dll", crate::win32::ws2_32::resolve_ws2_32_symbol),
        ("wintrust.dll", crate::win32::crypt32::resolve_wintrust_symbol),
        ("crypt32.dll", crate::win32::crypt32::resolve_crypt32_symbol),
        ("msvcrt.dll", crate::win32::msvcrt::resolve_msvcrt_symbol),
        ("ucrtbase.dll", crate::win32::msvcrt::resolve_msvcrt_symbol),
    ] {
        if let Some((export_h, export_sz, disk_bytes)) =
            crate::win32::pe_export_image::cached_mapped_builtin_for(core_name, core_resolver)
        {
            let mut win_path = SmallVec::<[u8; 128]>::new();
            win_path.extend_from_slice(br"C:\windows\system32\");
            win_path.extend_from_slice(core_name.as_bytes());
            loader.builtins_mut().register_with_metadata(
                core_name,
                export_h,
                core_resolver,
                windows_runtime::core::module_table::BuiltinPriority::OverrideDisk,
                export_sz,
                0,
                &win_path,
            );
            let stamp = crate::platform::prefix_materializer::stamp_key_for_pe(
                core_name,
                &disk_bytes,
                options.compat_options.compat_builtin_dos_stub,
            );
            let _ = crate::platform::prefix_materializer::materialize_builtin_pe_on_disk(
                loader.filesystem(),
                core_name,
                &disk_bytes,
                stamp,
            );
        }
    }
    crate::win32::ws2_32::set_dns_resolver(options.dns_resolver);
    crate::win32::ws2_32::set_block_first_req_enabled(options.compat_options.block_first_net_req);
    crate::win32::crypt32::set_crypto_verifier(options.crypto_verifier);
    crate::win32::crypt32::set_crypto_provider(options.crypto_provider);
    crate::runtime::hid_hook::set_active_hid_hook(options.hid_device_hook);
    crate::win32::crypt32::set_stub_wintrust_enabled(options.compat_options.stub_wintrust);
    set_process_shutdown_in_progress(false);
    for extra in options.extra_builtins {
        if let Some((export_h, export_sz, disk_bytes)) =
            crate::win32::pe_export_image::cached_mapped_builtin_for(extra.name, extra.resolver)
        {
            let mut win_path = SmallVec::<[u8; 128]>::new();
            win_path.extend_from_slice(br"C:\windows\system32\");
            win_path.extend_from_slice(extra.name.as_bytes());
            loader.builtins_mut().register_with_metadata(
                extra.name,
                export_h,
                extra.resolver,
                windows_runtime::core::module_table::BuiltinPriority::OverrideDisk,
                export_sz,
                0,
                &win_path,
            );
            let stamp = crate::platform::prefix_materializer::stamp_key_for_pe(
                extra.name,
                &disk_bytes,
                options.compat_options.compat_builtin_dos_stub,
            );
            let _ = crate::platform::prefix_materializer::materialize_builtin_pe_on_disk(
                loader.filesystem(),
                extra.name,
                &disk_bytes,
                stamp,
            );
        } else {
            let handle = crate::win32::handles::pe64_module_handle_for(extra.handle);
            loader
                .builtins_mut()
                .register(extra.name, handle, extra.resolver);
        }
    }

    let trace_mode = if matches!(options.trace_filter, TraceFilter::Disabled) {
        SymbolTraceMode::Disabled
    } else {
        SymbolTraceMode::Enabled
    };
    crate::win32::kernel32::install_trace_filter(&options.trace_filter);
    crate::win32::kernel32::install_loader_trace_mode(options.loader_trace);

    let _ = map_kuser_shared_data();
    let current_rsp: u64;
    // SAFETY: Membaca register `rsp` aktif tanpa efek samping untuk menginisialisasi `TEB.StackBase`.
    unsafe {
        asm!("mov {}, rsp", out(reg) current_rsp, options(nomem, nostack, preserves_flags));
    }
    let _ = current_rsp;
    // Alokasikan stack guest terpisah (16 MiB + 4 KiB guard page) agar struktur runtime host
    // (`ThreadContext`, `RuntimeState`, `ProcessPeb`) dan frame Rust tidak pernah berada di
    // rentang `[TEB.StackLimit .. TEB.StackBase)` (sesuai kontrak stack thread Wine/Windows).
    const GUEST_STACK_GUARD: usize = 0x1000;
    const GUEST_STACK_USABLE: usize = 16 * 1024 * 1024;
    let total_guest_stack = GUEST_STACK_GUARD + GUEST_STACK_USABLE;
    let guest_stack_len = core::num::NonZeroUsize::new(total_guest_stack)
        .ok_or(HostError::IoError("invalid guest stack size"))?;
    let guest_stack_base_ptr = crate::platform::syscall::sys_mmap(
        None,
        guest_stack_len,
        crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
        crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
        None,
        0,
    ).map_err(HostError::SyscallFailed)?;
    if let Some(guard_len) = core::num::NonZeroUsize::new(GUEST_STACK_GUARD) {
        let _ = crate::platform::syscall::sys_mprotect(
            guest_stack_base_ptr,
            guard_len,
            crate::platform::syscall::PROT_NONE,
        );
    }
    let stack_limit = u64::try_from(guest_stack_base_ptr.as_ptr().addr().saturating_add(GUEST_STACK_GUARD))
        .map_err(|_| HostError::IoError("guest stack limit overflow"))?;
    let stack_base = u64::try_from(guest_stack_base_ptr.as_ptr().addr().saturating_add(total_guest_stack))
        .map_err(|_| HostError::IoError("guest stack base overflow"))?;
    let cpus = crate::platform::hw_info::logical_cpu_count();
    let process_peb = crate::runtime::thread::ProcessPeb::allocate(0, cpus)?;
    let _active_peb_guard = crate::runtime::thread::ActiveProcessPebGuard::install(&process_peb);
    let init_cwd = if let Some(pos) = main_display_str.rfind(['\\', '/'])
        && let Some(dir) = main_display_str.get(..=pos)
    {
        if dir.len() > 3 {
            dir.trim_end_matches(['\\', '/'])
        } else {
            dir
        }
    } else {
        r"C:\"
    };
    let cmdline_display = options.guest_command_line.unwrap_or(main_display_str);
    let env_empty = [0u16, 0u16];
    let stdio_handles = [
        windows_runtime::core::nt_types::Handle::STD_INPUT_HANDLE.0,
        windows_runtime::core::nt_types::Handle::STD_OUTPUT_HANDLE.0,
        windows_runtime::core::nt_types::Handle::STD_ERROR_HANDLE.0,
    ];
    process_peb.populate_process_parameters(
        main_display_str,
        cmdline_display,
        init_cwd,
        main_display_str,
        &env_empty,
        stdio_handles,
    );
    let mut main_thread_context =
        ThreadContext::allocate_with_shared_peb(process_peb.peb_addr(), stack_base, stack_limit)?;
    let main_ctx_ptr = core::ptr::from_mut(&mut main_thread_context);
    main_thread_context.set_host_context_ptr(main_ctx_ptr);
    main_thread_context.install_gs()?;
    let main_selector = main_thread_context.syscall_dispatch_selector_ptr();
    // SAFETY: `main_selector` hidup di `HostTebPage` milik main thread sampai keluar.
    let _ = unsafe {
        crate::platform::nt_syscall_trap::install_nt_syscall_trap_for_current_thread(main_selector)
    };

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
    let mut proc_reg_path = SmallVec::<[u8; 256]>::new();
    proc_reg_path.extend_from_slice(main_display_str.as_bytes());
    let _proc_reg_guard = options.ipc_root_dir.map(|ipc_root| {
        let now_ns = crate::platform::syscall::sys_clock_gettime_realtime_ns().unwrap_or(0);
        let ft = u64::try_from((now_ns / 100).saturating_add(116_444_736_000_000_000)).unwrap_or(0);
        let rec = crate::ipc::process_registry::ProcessMetaRecord {
            pid: crate::platform::syscall::sys_getpid(),
            ppid: options.real_parent_pid.unwrap_or(0),
            session_id: 1,
            creation_time_100ns: ft,
            windows_image_path: proc_reg_path,
        };
        crate::ipc::process_registry::ProcessRegistryGuard::register(ipc_root, &rec)
    });
    state.process_manager = crate::runtime::process_manager::ProcessManager::new(options.compat_options);
    state.process_manager.set_real_parent_pid(options.real_parent_pid);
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
                let mid = crate::win32::kernel32::register_inherited_file_mapping(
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
                        crate::win32::kernel32::release_file_mapping(mid.0);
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
        for core_dll in [
            "ntdll.dll",
            "kernel32.dll",
            "kernelbase.dll",
            "advapi32.dll",
            "ws2_32.dll",
            "wintrust.dll",
            "crypt32.dll",
            "msvcrt.dll",
            "ucrtbase.dll",
        ] {
            if let Some(entry) = guard.module_loader.builtins().find(core_dll) {
                let base_w = windows_runtime::core::unicode::utf8_to_utf16le(core_dll);
                process_peb.append_ldr_module(
                    entry.handle.0,
                    entry.entry_point,
                    entry.image_size,
                    &entry.full_path_utf16,
                    &base_w,
                    true,
                    0x0000_4000,
                );
                guard.module_loader.builtins_mut().mark_loaded_in_ldr(core_dll);
            }
        }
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
    struct GuestMainArgs {
        pending_ptr: *const crate::runtime::module_loader::PendingModuleCallback,
        pending_len: usize,
        entry_va: u64,
        main_handle: u64,
        driver_svc_ptr: *const u8,
        driver_svc_len: usize,
        driver_watch_pid: u32,
    }
    extern "C" fn guest_main_trampoline(raw: *mut u8) -> u32 {
        // SAFETY: `raw` menunjuk `GuestMainArgs` hidup di host stack selama panggilan ini.
        let args = unsafe { &*raw.cast::<GuestMainArgs>() };
        // SAFETY: `pending_ptr`/`pending_len` menunjuk slice `pending_callbacks` di host stack.
        let callbacks = if args.pending_len == 0 {
            &[]
        } else {
            // SAFETY: Caller guarantees pointer is valid and readable for the specified slice length.
            unsafe { core::slice::from_raw_parts(args.pending_ptr, args.pending_len) }
        };
        crate::runtime::module_loader::execute_pending_callbacks(callbacks);
        let Ok(entry_addr) = usize::try_from(args.entry_va) else {
            return 1;
        };
        let entry_ptr = core::ptr::with_exposed_provenance::<()>(entry_addr);
        if !args.driver_svc_ptr.is_null() && args.driver_svc_len > 0 {
            // SAFETY: `driver_svc_ptr`/`driver_svc_len` adalah UTF-8 valid dari `options.driver_service_name`.
            let svc_bytes = unsafe {
                core::slice::from_raw_parts(args.driver_svc_ptr, args.driver_svc_len)
            };
            let svc_name = core::str::from_utf8(svc_bytes).unwrap_or("driver");
            let mut reg_path_utf8 = SmallVec::<[u8; 256]>::new();
            reg_path_utf8
                .extend_from_slice(br"\Registry\Machine\System\CurrentControlSet\Services\");
            reg_path_utf8.extend_from_slice(svc_name.as_bytes());
            let reg_str = core::str::from_utf8(&reg_path_utf8).unwrap_or("");
            let mut reg_wide = windows_runtime::core::unicode::utf8_to_utf16le(reg_str);
            reg_wide.push(0);
            let reg_blen =
                u16::try_from(reg_wide.len().saturating_sub(1).saturating_mul(2)).unwrap_or(0);
            let mut reg_us = crate::win32::ntoskrnl::types::UnicodeString {
                length: reg_blen,
                maximum_length: reg_blen.saturating_add(2),
                _pad: 0,
                buffer: u64::try_from(reg_wide.as_ptr().addr()).unwrap_or(0),
            };
            let mut drv_name_utf8 = SmallVec::<[u8; 128]>::new();
            drv_name_utf8.extend_from_slice(br"\Driver\");
            drv_name_utf8.extend_from_slice(svc_name.as_bytes());
            let drv_name_str = core::str::from_utf8(&drv_name_utf8).unwrap_or(r"\Driver\driver");
            let mut drv_name_wide = windows_runtime::core::unicode::utf8_to_utf16le(drv_name_str);
            drv_name_wide.push(0);
            let drv_name_blen =
                u16::try_from(drv_name_wide.len().saturating_sub(1).saturating_mul(2)).unwrap_or(0);
            // Baca `SizeOfImage` dari header PE32+ image driver di memori (`main_handle`).
            let drv_size_of_image = if let Ok(base_addr) = usize::try_from(args.main_handle)
                && base_addr >= 0x1_0000
            {
                let base_ptr = core::ptr::with_exposed_provenance::<u8>(base_addr);
                // SAFETY: `main_handle` adalah basis PE32+ terpetakan valid.
                unsafe {
                    let e_lfanew = usize::try_from(base_ptr.add(0x3C).cast::<u32>().read_unaligned())
                        .unwrap_or(0);
                    if e_lfanew > 0 && e_lfanew < 0x1000 {
                        base_ptr.add(e_lfanew + 0x50).cast::<u32>().read_unaligned()
                    } else {
                        0
                    }
                }
            } else {
                0
            };
            let drv_ldr_section = {
                let peb_addr = crate::runtime::thread::active_peb_addr();
                if peb_addr >= 0x1_0000 {
                    let peb = core::ptr::with_exposed_provenance::<
                        crate::runtime::thread::ProcessEnvironmentBlock,
                    >(usize::try_from(peb_addr).unwrap_or(0));
                    // SAFETY: `peb_addr` adalah PEB aktif proses driver.
                    unsafe {
                        let ldr_addr = (*peb).loader_data;
                        if ldr_addr >= 0x1_0000 {
                            let ldr = core::ptr::with_exposed_provenance::<
                                crate::runtime::thread::PebLdrData,
                            >(usize::try_from(ldr_addr).unwrap_or(0));
                            let head = core::ptr::addr_of!((*ldr).in_load_order_module_list).addr() as u64;
                            let mut cur = (*ldr).in_load_order_module_list.flink;
                            let mut found = 0u64;
                            for _ in 0..64 {
                                if cur == 0 || cur == head {
                                    break;
                                }
                                let ent = core::ptr::with_exposed_provenance::<
                                    crate::runtime::thread::LdrDataTableEntry64,
                                >(usize::try_from(cur).unwrap_or(0));
                                if (*ent).dll_base == args.main_handle {
                                    found = cur;
                                    break;
                                }
                                cur = (*ent).in_load_order_links.flink;
                            }
                            found
                        } else {
                            0
                        }
                    }
                } else {
                    0
                }
            };
            let default_mj = u64::try_from(
                (crate::win32::ntoskrnl::ntos_unhandled_irp as *const ()).addr(),
            )
            .unwrap_or(0);
            let mut drv_obj = crate::win32::ntoskrnl::types::DriverObject {
                driver_start: args.main_handle,
                driver_size: drv_size_of_image,
                driver_section: drv_ldr_section,
                driver_name: crate::win32::ntoskrnl::types::UnicodeString {
                    length: drv_name_blen,
                    maximum_length: drv_name_blen.saturating_add(2),
                    _pad: 0,
                    buffer: u64::try_from(drv_name_wide.as_ptr().addr()).unwrap_or(0),
                },
                driver_init: args.entry_va,
                major_function: [default_mj; 28],
                ..crate::win32::ntoskrnl::types::DriverObject::default()
            };
            // SAFETY: `entry_ptr` adalah `DriverEntry(PDRIVER_OBJECT, PUNICODE_STRING) -> NTSTATUS`.
            let drv_entry: extern "win64" fn(
                *mut crate::win32::ntoskrnl::types::DriverObject,
                *mut crate::win32::ntoskrnl::types::UnicodeString,
            ) -> u32 = unsafe { core::mem::transmute(entry_ptr) };
            let status = drv_entry(&mut drv_obj, &mut reg_us);
            let dev_flags = if drv_obj.device_object >= 0x1_0000 {
                let dptr = core::ptr::with_exposed_provenance::<
                    crate::win32::ntoskrnl::types::DeviceObject,
                >(usize::try_from(drv_obj.device_object).unwrap_or(0));
                // SAFETY: `device_object` dibuat oleh `IoCreateDevice`.
                unsafe { (*dptr).flags }
            } else {
                0
            };
            let mut msg = crate::win32::kernel32::StackWriter::new();
            let _ = core::fmt::Write::write_fmt(
                &mut msg,
                format_args!(
                    "[DRV] DriverEntry(\"{svc_name}\") -> 0x{status:08X} sec=0x{drv_ldr_section:x} dev=0x{:x} dflags=0x{dev_flags:x} mj0=0x{:x} mj2=0x{:x} mj14=0x{:x}\n",
                    drv_obj.device_object,
                    drv_obj.major_function[0],
                    drv_obj.major_function[2],
                    drv_obj.major_function[14]
                ),
            );
            let _ = sys_write(FileDescriptor::STANDARD_ERROR, msg.as_bytes());
            if status == 0 {
                crate::ipc::driver_ipc::signal_driver_ready(svc_name);
                let watch = (args.driver_watch_pid != 0).then_some(args.driver_watch_pid);
                crate::ipc::driver_ipc::serve_driver_sockets_until_owner_exits(
                    crate::win32::ntoskrnl::snapshot_driver_listeners,
                    watch,
                    |dev_ptr, mj, ioctl, fkey, ctid, in_data, out_len| {
                        crate::win32::ntoskrnl::dispatch_driver_irp_for_device(
                            &drv_obj, dev_ptr, mj, ioctl, fkey, ctid, in_data, out_len,
                        )
                    },
                );
                if drv_obj.driver_unload != 0
                    && let Ok(uaddr) = usize::try_from(drv_obj.driver_unload)
                {
                    let ufn: extern "win64" fn(
                        *mut crate::win32::ntoskrnl::types::DriverObject,
                    // SAFETY: `drv_obj.driver_unload` diset oleh `DriverEntry` guest sesuai ABI WDM `DRIVER_UNLOAD`.
                    ) = unsafe {
                        core::mem::transmute(core::ptr::with_exposed_provenance::<()>(uaddr))
                    };
                    ufn(&mut drv_obj);
                }
                crate::win32::ntoskrnl::cleanup_driver_sockets();
                crate::ipc::driver_ipc::clear_driver_ready(svc_name);
            }
            return status;
        }
        // SAFETY: `entry_ptr` berada di `.text` berizin `PROT_EXEC`, `GS` sudah menunjuk `HostTebPage`.
        let entry_fn: extern "win64" fn() -> u32 = unsafe { core::mem::transmute(entry_ptr) };
        entry_fn()
    }
    let (drv_ptr, drv_len) = match options.driver_service_name {
        Some(s) => (s.as_ptr(), s.len()),
        None => (core::ptr::null(), 0),
    };
    let mut main_args = GuestMainArgs {
        pending_ptr: pending_callbacks.as_ptr(),
        pending_len: pending_callbacks.len(),
        entry_va: entry_va.as_u64(),
        main_handle: main_handle.0,
        driver_svc_ptr: drv_ptr,
        driver_svc_len: drv_len,
        driver_watch_pid: options.driver_watch_pid.unwrap_or(0),
    };
    let exit_code: u32;
    let guest_rsp = (stack_base.saturating_sub(0x28)) & !0xF;
    // SAFETY: `guest_rsp` berada di dalam pemetaan RW stack guest (terpisah total dari host stack);
    // `rbx` callee-saved menyimpan host `rsp` sehingga kembali dengan utuh.
    unsafe {
        asm!(
            "mov r12, rsp",
            "mov rsp, {guest_rsp}",
            "call {tramp}",
            "mov rsp, r12",
            guest_rsp = in(reg) guest_rsp,
            tramp = in(reg) guest_main_trampoline as *const (),
            in("rdi") core::ptr::from_mut(&mut main_args).cast::<u8>(),
            lateout("eax") exit_code,
            out("r12") _,
            clobber_abi("C"),
        );
    }

    set_process_shutdown_in_progress(true);
    let detach_callbacks = runtime_lock.lock().module_loader.take_detach_callbacks();
    crate::runtime::module_loader::execute_pending_callbacks(&detach_callbacks);
    crate::win32::kernel32::run_current_thread_fls_destructors(&mut main_thread_context);
    crate::platform::nt_syscall_trap::disable_nt_syscall_trap_for_current_thread();
    main_thread_context.clear_host_context_ptr();
    main_thread_context.reset_gs();
    let _ = crate::platform::syscall::sys_munmap(guest_stack_base_ptr, guest_stack_len);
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
            let cpus = crate::platform::hw_info::logical_cpu_count();
            base.add(0x300).cast::<u64>().write_unaligned(10_000_000); // QpcFrequency (10 MHz selaras Wine/Windows)
            base.add(0x330).cast::<u32>().write_unaligned(0x5EED_C001); // Cookie
            base.add(0x3C0).cast::<u32>().write_unaligned(cpus); // ActiveProcessorCount
        }
    }
    crate::win32::kernel32::mark_kuser_shared_data_mapped();
    crate::win32::kernel32::refresh_kuser_shared_data();
    Ok(())
}
