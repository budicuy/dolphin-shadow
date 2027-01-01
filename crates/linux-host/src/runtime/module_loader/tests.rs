// Copyright (c) budicuy by dolphin developer 2026
//! Unit test `ModuleLoader`: builtin override/fallback, forwarder, `.pdata`, dan query region.

use alloc::vec::Vec;
use windows_runtime::core::module_table::{ModuleEntry, ModuleInitState, ModuleOrigin};

use crate::platform::syscall::{MAP_ANONYMOUS, MAP_PRIVATE, sys_mmap};
use crate::runtime::thread::ThreadContext;
use super::*;

fn probe_resolver(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    match lookup {
        SymbolLookup::Name("ProbePing") => Some(VirtualAddress::new(0x0000_7777_0000_0042)),
        _ => None,
    }
}

#[test]
fn module_loader_resolves_builtin_virtual_module_without_disk_file() {
    let fs = HostFilesystem::new(b"/tmp");
    let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
    let handle = ModuleHandle(0xFFFF_0000_0000_00AA);
    loader
        .builtins_mut()
        .register("host_virtual_probe.dll", handle, probe_resolver);

    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(c) => c,
        Err(err) => panic!("expected ThreadContext: {err:?}"),
    };
    let loaded = loader.load_library("HOST_VIRTUAL_PROBE.DLL", &mut ctx);
    assert_eq!(loaded, Ok(handle));
    assert_eq!(
        loader.get_proc_address(handle, SymbolLookup::Name("ProbePing")),
        Some(VirtualAddress::new(0x0000_7777_0000_0042))
    );
    assert_eq!(
        loader.get_proc_address(handle, SymbolLookup::Name("MissingFn")),
        None
    );
}

#[test]
fn module_loader_rejects_forwarder_cycle_without_infinite_recursion() {
    let fs = HostFilesystem::new(b"/tmp");
    let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
    let page_len = match NonZeroUsize::new(4096) {
        Some(len) => len,
        None => panic!("constant page size"),
    };
    let dummy_base = match sys_mmap(
        None,
        page_len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        None,
        0,
    ) {
        Ok(ptr) => ptr,
        Err(err) => panic!("expected mmap: {err:?}"),
    };
    let handle = ModuleHandle(u64::try_from(dummy_base.as_ptr().addr()).unwrap_or(0));
    let mut sym_name = SmallVec::<[u8; 64]>::new();
    sym_name.extend_from_slice(b"Loop");
    let mut fwd = SmallVec::<[u8; 96]>::new();
    fwd.extend_from_slice(b"cycle.Loop");
    let mut exports = SmallVec::new();
    exports.push(CachedExport {
        ordinal: 1,
        name: Some(sym_name),
        rva: None,
        forwarder: Some(fwd),
    });
    loader.images.push(LoadedImageData {
        handle,
        base: dummy_base,
        mapped_len: page_len,
        image_size: 4096,
        entry_point_rva: RelativeVirtualAddress::new(0),
        is_dll: true,
        exports,
        tls_callbacks: SmallVec::new(),
        tls_slot: None,
        tls_template: Vec::new(),
        tls_zero_fill: 0,
        pdata_dir: None,
        rsrc_dir: None,
        readable_spans: SmallVec::new(),
    });
    loader.modules.insert(ModuleEntry {
        handle,
        canonical_name: normalize_ascii_lower("cycle.dll"),
        full_path_utf16: SmallVec::new(),
        image_size: 4096,
        ref_count: 1,
        tls_slot_index: None,
        origin: ModuleOrigin::MappedImage,
        state: ModuleInitState::Attached,
    });

    assert_eq!(
        loader.get_proc_address(handle, SymbolLookup::Name("Loop")),
        None
    );
}

#[test]
fn module_loader_lookup_runtime_function_rejects_non_readable_pdata() {
    let fs = HostFilesystem::new(b"/tmp");
    let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
    let page_len = match NonZeroUsize::new(4096) {
        Some(len) => len,
        None => panic!("constant page size"),
    };
    let dummy_base = match sys_mmap(
        None,
        page_len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        None,
        0,
    ) {
        Ok(ptr) => ptr,
        Err(err) => panic!("expected mmap: {err:?}"),
    };
    let handle = ModuleHandle(u64::try_from(dummy_base.as_ptr().addr()).unwrap_or(0));
    // Tulis satu entri RuntimeFunction di offset 0x400, tetapi readable_spans kosong!
    // SAFETY: `dummy_base` berukuran 4096 byte writable.
    unsafe {
        let p = dummy_base.byte_add(0x400).as_ptr();
        core::ptr::copy_nonoverlapping(0x100u32.to_le_bytes().as_ptr(), p, 4);
        core::ptr::copy_nonoverlapping(0x180u32.to_le_bytes().as_ptr(), p.add(4), 4);
        core::ptr::copy_nonoverlapping(0x200u32.to_le_bytes().as_ptr(), p.add(8), 4);
    }
    loader.images.push(LoadedImageData {
        handle,
        base: dummy_base,
        mapped_len: page_len,
        image_size: 4096,
        entry_point_rva: RelativeVirtualAddress::new(0),
        is_dll: false,
        exports: SmallVec::new(),
        tls_callbacks: SmallVec::new(),
        tls_slot: None,
        tls_template: Vec::new(),
        tls_zero_fill: 0,
        pdata_dir: Some((RelativeVirtualAddress::new(0x400), 1)),
        rsrc_dir: None,
        readable_spans: SmallVec::new(),
    });
    assert_eq!(
        loader.lookup_runtime_function_ptr(VirtualAddress::new(handle.0 + 0x110)),
        None
    );
}

fn probe_ordinal_builtin_resolver(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    match lookup {
        SymbolLookup::Ordinal(42) => Some(VirtualAddress::new(0x0000_7FFF_0000_0042)),
        _ => None,
    }
}

#[test]
fn module_loader_builtin_overrides_disk_dll_even_with_full_path_and_resolves_ordinal() {
    let pid = crate::platform::syscall::sys_getpid();
    let mut game_dir = SmallVec::<[u8; 96]>::new();
    game_dir.extend_from_slice(b"/tmp/win64_override_");
    let mut num_buf = [0u8; 16];
    let mut n = pid;
    let mut digits = 0usize;
    while n > 0 {
        num_buf[digits] = b'0' + u8::try_from(n % 10).unwrap_or(0);
        n /= 10;
        digits += 1;
    }
    for i in (0..digits).rev() {
        game_dir.push(num_buf[i]);
    }
    let mut dir_nul = game_dir.clone();
    dir_nul.push(0);
    let _ = crate::platform::syscall::sys_mkdirat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        &dir_nul,
        0o755,
    );
    let mut decoy_nul = game_dir.clone();
    decoy_nul.extend_from_slice(b"/probe_override.dll\0");
    if let Ok(fd) = sys_openat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        &decoy_nul,
        O_CLOEXEC | crate::platform::syscall::O_WRONLY | crate::platform::syscall::O_CREAT | crate::platform::syscall::O_TRUNC,
        0o644,
    ) {
        let _ = crate::platform::syscall::sys_write(fd, b"NOT_A_VALID_PE_DECOY");
        let _ = sys_close(fd);
    }

    let mut map = windows_runtime::core::path::DriveMap::flat_legacy(&game_dir);
    let Ok(drive_d) = windows_runtime::core::path::DriveLetter::new(b'D') else {
        panic!("expected drive D");
    };
    let _ = map.add_drive(drive_d, &game_dir);
    let fs = HostFilesystem::new_with_drives(
        map,
        windows_runtime::core::compat_config::PrefixMode::FlatLegacy,
    );
    let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x0000_7000_0000_0000));
    let builtin_handle = ModuleHandle(0xFFFF_0000_0000_00FE);
    loader.builtins_mut().register(
        "probe_override.dll",
        builtin_handle,
        probe_ordinal_builtin_resolver,
    );

    let mut thread_ctx = match ThreadContext::allocate(1, 0x7FFF_0000, 0x7FFE_0000) {
        Ok(ctx) => ctx,
        Err(err) => panic!("expected thread ctx: {err:?}"),
    };
    let loaded = loader.load_library(r"D:\probe_override.dll", &mut thread_ctx);
    assert_eq!(loaded, Ok(builtin_handle));
    assert_eq!(
        loader.get_proc_address(builtin_handle, SymbolLookup::Ordinal(42)),
        Some(VirtualAddress::new(0x0000_7FFF_0000_0042))
    );
}

#[test]
fn module_loader_searches_exe_directory_for_sibling_dll() {
    let mut pfx_dir = SmallVec::<[u8; 256]>::new();
    pfx_dir.extend_from_slice(b"/tmp/win64_exe_dir_pfx_");
    let mut pid = crate::platform::syscall::sys_getpid();
    let mut digits = [0u8; 16];
    let mut dlen = 0usize;
    if pid == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while pid > 0 && dlen < digits.len() {
            digits[dlen] = b'0' + u8::try_from(pid % 10).unwrap_or(0);
            pid /= 10;
            dlen += 1;
        }
    }
    for i in (0..dlen).rev() {
        pfx_dir.push(digits[i]);
    }
    let mut game_dir = SmallVec::<[u8; 256]>::new();
    game_dir.extend_from_slice(b"/tmp/win64_exe_dir_game_");
    for i in (0..dlen).rev() {
        game_dir.push(digits[i]);
    }
    let mut pfx_nul = pfx_dir.clone();
    pfx_nul.push(0);
    let mut game_nul = game_dir.clone();
    game_nul.push(0);
    let _ = crate::platform::syscall::sys_mkdirat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        &pfx_nul,
        0o755,
    );
    let _ = crate::platform::syscall::sys_mkdirat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        &game_nul,
        0o755,
    );
    let mut dll_nul = game_dir.clone();
    dll_nul.extend_from_slice(b"/sibling_probe.dll\0");
    if let Ok(fd) = sys_openat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        &dll_nul,
        O_CLOEXEC | crate::platform::syscall::O_WRONLY | crate::platform::syscall::O_CREAT | crate::platform::syscall::O_TRUNC,
        0o644,
    ) {
        let _ = crate::platform::syscall::sys_write(fd, b"DUMMY");
        let _ = sys_close(fd);
    }

    let mut map = windows_runtime::core::path::DriveMap::thin_prefix(&pfx_dir);
    let _ = map.add_drive(windows_runtime::core::path::DriveLetter::D, &game_dir);
    let fs = HostFilesystem::new_with_drives(
        map,
        windows_runtime::core::compat_config::PrefixMode::ThinPrefix,
    );
    let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x0000_7000_0000_0000));
    loader.set_exe_directory(Some(r"D:\"));
    let found = loader.resolve_dll_path_with_fallbacks("sibling_probe.dll", "sibling_probe.dll");
    assert!(found.is_ok(), "expected sibling_probe.dll found in D:\\");
}

#[test]
fn module_loader_forwards_kernelbase_and_api_set_to_canonical_builtins() {
    let fs = HostFilesystem::new(b"/tmp");
    let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
    let k32 = ModuleHandle(0xFFFF_0000_0000_0001);
    let adv = ModuleHandle(0xFFFF_0000_0000_0003);
    let u32_h = ModuleHandle(0xFFFF_0000_0000_0006);
    loader
        .builtins_mut()
        .register("kernel32.dll", k32, probe_ordinal_builtin_resolver);
    loader
        .builtins_mut()
        .register("advapi32.dll", adv, probe_ordinal_builtin_resolver);
    loader
        .builtins_mut()
        .register("user32.dll", u32_h, probe_ordinal_builtin_resolver);

    let mut ctx = match ThreadContext::allocate(2, 0x7FFF_0000, 0x7FFE_0000) {
        Ok(c) => c,
        Err(err) => panic!("thread ctx failed: {err:?}"),
    };
    let kbase = ModuleHandle(0xFFFF_0000_0000_0041);
    loader
        .builtins_mut()
        .register("kernelbase.dll", kbase, probe_ordinal_builtin_resolver);
    assert_eq!(loader.load_library("kernelbase.dll", &mut ctx), Ok(kbase));
    assert_eq!(
        loader.load_library("api-ms-win-core-fibers-l1-1-1.dll", &mut ctx),
        Ok(k32)
    );
    assert_eq!(
        loader.load_library("api-ms-win-security-base-l1-1-0.dll", &mut ctx),
        Ok(adv)
    );
    assert_eq!(
        loader.load_library("ext-ms-win-ntuser-dialogbox-l1-1-0.dll", &mut ctx),
        Ok(u32_h)
    );
    assert_eq!(loader.get_module_handle_by_name("kernelbase.dll"), Some(kbase));
    assert_eq!(
        loader.get_module_handle_by_name("ext-ms-win-ntuser-dialogbox-l1-1-0.dll"),
        Some(u32_h)
    );
    assert_eq!(loader.module_name_for_handle(k32), Some("kernel32.dll"));
}

#[test]
fn module_loader_lookup_runtime_function_uses_mapped_pdata_without_heap_copy() {
    let fs = HostFilesystem::new(b"/tmp");
    let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
    let page_len = match NonZeroUsize::new(4096) {
        Some(len) => len,
        None => panic!("constant page size"),
    };
    let dummy_base = match sys_mmap(
        None,
        page_len,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        None,
        0,
    ) {
        Ok(ptr) => ptr,
        Err(err) => panic!("expected mmap: {err:?}"),
    };
    let handle = ModuleHandle(u64::try_from(dummy_base.as_ptr().addr()).unwrap_or(0));
    // Tulis dua entri RuntimeFunction langsung di memori terpetakan pada offset 0x400.
    // SAFETY: `dummy_base` berukuran 4096 byte writable.
    unsafe {
        let p = dummy_base.byte_add(0x400).as_ptr();
        core::ptr::copy_nonoverlapping(0x100u32.to_le_bytes().as_ptr(), p, 4);
        core::ptr::copy_nonoverlapping(0x140u32.to_le_bytes().as_ptr(), p.add(4), 4);
        core::ptr::copy_nonoverlapping(0x200u32.to_le_bytes().as_ptr(), p.add(8), 4);
        core::ptr::copy_nonoverlapping(0x180u32.to_le_bytes().as_ptr(), p.add(12), 4);
        core::ptr::copy_nonoverlapping(0x1C0u32.to_le_bytes().as_ptr(), p.add(16), 4);
        core::ptr::copy_nonoverlapping(0x240u32.to_le_bytes().as_ptr(), p.add(20), 4);
    }
    let mut readable_spans = SmallVec::new();
    readable_spans.push((0x400u32, 0x800u32));
    loader.images.push(LoadedImageData {
        handle,
        base: dummy_base,
        mapped_len: page_len,
        image_size: 4096,
        entry_point_rva: RelativeVirtualAddress::new(0),
        is_dll: false,
        exports: SmallVec::new(),
        tls_callbacks: SmallVec::new(),
        tls_slot: None,
        tls_template: Vec::new(),
        tls_zero_fill: 0,
        pdata_dir: Some((RelativeVirtualAddress::new(0x400), 2)),
        rsrc_dir: None,
        readable_spans,
    });
    let found = loader.lookup_runtime_function_ptr(VirtualAddress::new(handle.0 + 0x190));
    let Some((rf_ptr, found_h)) = found else {
        panic!("expected RuntimeFunction in mapped .pdata");
    };
    assert_eq!(found_h, handle);
    // SAFETY: `rf_ptr` menunjuk entri kedua di `dummy_base + 0x400 + 12`.
    let rf = unsafe { rf_ptr.read_unaligned() };
    assert_eq!(rf.begin_address.as_u32(), 0x180);
    assert_eq!(rf.end_address.as_u32(), 0x1C0);
    assert_eq!(
        loader.lookup_runtime_function_ptr(VirtualAddress::new(handle.0 + 0x150)),
        None
    );
}

fn build_minimal_pe64_dll_bytes() -> SmallVec<[u8; 1024]> {
    let mut img = SmallVec::<[u8; 1024]>::new();
    img.resize(1024, 0);
    // DOS header: MZ + e_lfanew = 0x80
    img[0] = b'M';
    img[1] = b'Z';
    img[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    // PE signature
    img[0x80..0x84].copy_from_slice(b"PE\0\0");
    // COFF FileHeader (20 bytes @ 0x84)
    img[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // Machine = AMD64
    img[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections = 1
    img[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader = 240
    img[0x96..0x98].copy_from_slice(&0x2022u16.to_le_bytes()); // EXECUTABLE | LARGE_ADDR | DLL
    // OptionalHeader PE32+ (240 bytes @ 0x98)
    let opt = 0x98;
    img[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // Magic = PE32+
    img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
    img[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_8000_0000u64.to_le_bytes()); // ImageBase
    img[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
    img[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
    img[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
    img[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
    img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    // Section header `.text` (40 bytes @ 0x188)
    let sec = 0x188;
    img[sec..sec + 5].copy_from_slice(b".text");
    img[sec + 8..sec + 12].copy_from_slice(&0x100u32.to_le_bytes()); // VirtualSize
    img[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    img[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    img[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
    img[sec + 36..sec + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CODE|EXEC|READ
    // Entry point @ raw 0x200: `mov eax, 1; ret`
    img[0x200..0x206].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
    img
}

#[test]
fn module_loader_fallback_after_disk_loads_disk_dll_when_present_and_builtin_when_absent() {
    let mut dir = SmallVec::<[u8; 256]>::new();
    dir.extend_from_slice(b"/tmp/win64_fb_disk_");
    let mut pid = crate::platform::syscall::sys_getpid();
    let mut digits = [0u8; 16];
    let mut dlen = 0usize;
    if pid == 0 {
        digits[0] = b'0';
        dlen = 1;
    } else {
        while pid > 0 && dlen < digits.len() {
            digits[dlen] = b'0' + u8::try_from(pid % 10).unwrap_or(0);
            pid /= 10;
            dlen += 1;
        }
    }
    for i in (0..dlen).rev() {
        dir.push(digits[i]);
    }
    let mut dir_nul = dir.clone();
    dir_nul.push(0);
    let _ = crate::platform::syscall::sys_mkdirat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        &dir_nul,
        0o755,
    );

    let pe_bytes = build_minimal_pe64_dll_bytes();
    let mut fb_dll_nul = dir.clone();
    fb_dll_nul.extend_from_slice(b"/vcruntime140.dll\0");
    let mut ov_dll_nul = dir.clone();
    ov_dll_nul.extend_from_slice(b"/dinput8.dll\0");
    for path in [&fb_dll_nul, &ov_dll_nul] {
        if let Ok(fd) = sys_openat(
            crate::platform::syscall::FileDescriptor::AT_FDCWD,
            path,
            O_CLOEXEC | crate::platform::syscall::O_WRONLY | crate::platform::syscall::O_CREAT | crate::platform::syscall::O_TRUNC,
            0o644,
        ) {
            let _ = crate::platform::syscall::sys_write(fd, &pe_bytes);
            let _ = sys_close(fd);
        }
    }

    let fb_builtin = ModuleHandle(0xFFFF_0000_0000_0027);
    let ov_builtin = ModuleHandle(0xFFFF_0000_0000_0023);
    let crt_builtin = ModuleHandle(0xFFFF_0000_0000_0002);

    // Kasus 1: File disk ada -> FallbackAfterDisk memuat PE disk, OverrideDisk tetap builtin.
    let fs_with = HostFilesystem::new(&dir);
    let mut loader_with = ModuleLoader::new(fs_with, VirtualAddress::new(0x1000));
    loader_with.set_exe_directory(Some(r"C:\"));
    loader_with.builtins_mut().register_with_priority(
        "vcruntime140.dll",
        fb_builtin,
        probe_ordinal_builtin_resolver,
        windows_runtime::core::module_table::BuiltinPriority::FallbackAfterDisk,
    );
    loader_with.builtins_mut().register_with_priority(
        "dinput8.dll",
        ov_builtin,
        probe_ordinal_builtin_resolver,
        windows_runtime::core::module_table::BuiltinPriority::OverrideDisk,
    );
    loader_with
        .builtins_mut()
        .register("msvcrt.dll", crt_builtin, probe_ordinal_builtin_resolver);
    let mut ctx = match ThreadContext::allocate(3, 0x7FFF_0000, 0x7FFE_0000) {
        Ok(c) => c,
        Err(err) => panic!("thread ctx failed: {err:?}"),
    };
    // Sebelum `LoadLibraryW`, `GetModuleHandleW` tidak boleh mengembalikan handle builtin
    // bila berkas disk untuk modul `FallbackAfterDisk` tersedia.
    assert_eq!(loader_with.get_module_handle_by_name("vcruntime140.dll"), None);
    assert_eq!(
        loader_with.get_module_handle_by_name("dinput8.dll"),
        Some(ov_builtin)
    );
    let loaded_fb = loader_with.load_library("vcruntime140.dll", &mut ctx);
    let Ok(disk_handle) = loaded_fb else {
        panic!("expected disk vcruntime140.dll loaded: {loaded_fb:?}");
    };
    assert_ne!(disk_handle, fb_builtin);
    assert_eq!(
        loader_with.get_module_handle_by_name("vcruntime140.dll"),
        Some(disk_handle)
    );
    assert_eq!(loader_with.load_library("dinput8.dll", &mut ctx), Ok(ov_builtin));
    assert_eq!(
        loader_with.load_library("api-ms-win-crt-runtime-l1-1-0.dll", &mut ctx),
        Ok(crt_builtin)
    );

    // Bersihkan file disk sementara.
    let _ = crate::platform::syscall::sys_unlinkat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        &fb_dll_nul,
        0,
    );
    let _ = crate::platform::syscall::sys_unlinkat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        &ov_dll_nul,
        0,
    );

    // Kasus 2: File disk tidak ada -> FallbackAfterDisk jatuh ke builtin.
    let fs_without = HostFilesystem::new(&dir);
    let mut loader_without = ModuleLoader::new(fs_without, VirtualAddress::new(0x1000));
    loader_without.set_exe_directory(Some(r"C:\"));
    loader_without.builtins_mut().register_with_priority(
        "vcruntime140.dll",
        fb_builtin,
        probe_ordinal_builtin_resolver,
        windows_runtime::core::module_table::BuiltinPriority::FallbackAfterDisk,
    );
    assert_eq!(
        loader_without.load_library("vcruntime140.dll", &mut ctx),
        Ok(fb_builtin)
    );
    let _ = crate::platform::syscall::sys_unlinkat(
        crate::platform::syscall::FileDescriptor::AT_FDCWD,
        &dir_nul,
        0x200, // AT_REMOVEDIR
    );
}

#[test]
fn module_loader_preserves_drv_extension_for_winspool_builtin_and_ordinal_lookup() {
    let fs = HostFilesystem::new(b"/tmp");
    let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
    let spool_handle = ModuleHandle(0xFFFF_0000_0000_003D);
    loader.builtins_mut().register(
        "winspool.drv",
        spool_handle,
        crate::win32::misc::resolve_winspool_symbol,
    );
    assert_eq!(
        core::str::from_utf8(&ensure_dll_extension("WINSPOOL.DRV")).ok(),
        Some("winspool.drv")
    );
    assert_eq!(
        core::str::from_utf8(&ensure_dll_extension("driver.sys")).ok(),
        Some("driver.sys")
    );
    assert_eq!(
        core::str::from_utf8(&ensure_dll_extension("kernel32")).ok(),
        Some("kernel32.dll")
    );
    let mut ctx = match ThreadContext::allocate(4, 0x7FFF_0000, 0x7FFE_0000) {
        Ok(c) => c,
        Err(err) => panic!("thread ctx failed: {err:?}"),
    };
    assert_eq!(loader.load_library("WINSPOOL.DRV", &mut ctx), Ok(spool_handle));
    assert_eq!(
        loader.get_module_handle_by_name("winspool.drv"),
        Some(spool_handle)
    );
    assert!(
        loader
            .get_proc_address(spool_handle, SymbolLookup::Ordinal(203))
            .is_some()
    );
    assert!(
        loader
            .get_proc_address(spool_handle, SymbolLookup::Name("OpenPrinterW"))
            .is_some()
    );
}

#[test]
fn module_loader_query_module_region_returns_mem_image_and_section_protect() {
    let fs = HostFilesystem::new(b"/tmp");
    let mut loader = ModuleLoader::new(fs, VirtualAddress::new(0x1000));
    let Some(len) = core::num::NonZeroUsize::new(0x3000) else {
        panic!("constant size");
    };
    let Ok(base_ptr) = crate::platform::syscall::sys_mmap(
        None,
        len,
        crate::platform::syscall::PROT_READ | crate::platform::syscall::PROT_WRITE,
        crate::platform::syscall::MAP_PRIVATE | crate::platform::syscall::MAP_ANONYMOUS,
        None,
        0,
    ) else {
        panic!("mmap failed");
    };
    let base_addr = u64::try_from(base_ptr.as_ptr().addr()).unwrap_or(0);
    let handle = ModuleHandle(base_addr);
    loader.register_test_module_range(handle, VirtualAddress::new(base_addr), 0x3000);
    loader.insert_mapped_image_for_test(
        handle,
        base_ptr,
        len,
        portable_executable::RelativeVirtualAddress::new(0x1000),
        None,
        SmallVec::new(),
    );
    loader.set_module_page_protect(handle, base_addr + 0x1000, base_addr + 0x2000, 0x20);
    loader.set_module_page_protect(handle, base_addr + 0x2000, base_addr + 0x3000, 0x04);

    let hdr = match loader.query_module_region(base_addr) {
        Some(mbi) => mbi,
        None => panic!("expected header MBI"),
    };
    assert_eq!(hdr.base_address, base_addr);
    assert_eq!(hdr.allocation_base, base_addr);
    assert_eq!(hdr.region_size, 0x1000);
    assert_eq!(hdr.state, 0x1000);
    assert_eq!(hdr.protect, 0x02);
    assert_eq!(hdr.memory_type, 0x0100_0000);

    let text = match loader.query_module_region(base_addr + 0x1000) {
        Some(mbi) => mbi,
        None => panic!("expected .text MBI"),
    };
    assert_eq!(text.protect, 0x20);
    assert_eq!(text.region_size, 0x1000);

    assert!(loader.query_module_region(base_addr + 0x3000).is_none());
}

#[test]
fn enum_process_modules_and_get_module_file_name_never_leak_host_sentinels() {
    let _serial = crate::win32::kernel32::tests::ACTIVE_RUNTIME_TEST_LOCK.lock();
    let peb = match crate::runtime::thread::ProcessPeb::allocate(0x1_4000_0000, 8) {
        Ok(p) => p,
        Err(err) => panic!("expected ProcessPeb: {err:?}"),
    };
    let _peb_guard = crate::runtime::thread::ActiveProcessPebGuard::install(&peb);

    let mut state = crate::win32::kernel32::tests::make_test_state_for_sibling();
    // Daftarkan seluruh 66 builtin (40+ .rodata sentinels >= GUEST_VA_MAX) termasuk FallbackAfterDisk.
    crate::win32::register_core_builtins(state.module_loader.builtins_mut());
    // Simulasikan 1 extra_builtin yang sudah pre-mapped < GUEST_VA_MAX tetapi BELUM dimuat ke PEB->Ldr.
    let pre_mapped_unloaded = ModuleHandle(0x2_1234_0000);
    state.module_loader.builtins_mut().register_with_metadata(
        "winhttp.dll",
        pre_mapped_unloaded,
        probe_ordinal_builtin_resolver,
        windows_runtime::core::module_table::BuiltinPriority::OverrideDisk,
        0x4000,
        0,
        br"C:\windows\system32\winhttp.dll",
    );

    let mut ctx = match ThreadContext::allocate(0x1_4000_0000, 0x7FFF_1000, 0x7FFF_0000) {
        Ok(c) => c,
        Err(err) => panic!("ThreadContext failed: {err:?}"),
    };
    // Muat hanya ntdll.dll, kernel32.dll, dan 1 FallbackAfterDisk (vcruntime140.dll, absen di disk).
    let Ok(ntdll_h) = state.module_loader.load_library("ntdll.dll", &mut ctx) else {
        panic!("load ntdll failed");
    };
    let Ok(k32_h) = state.module_loader.load_library("kernel32.dll", &mut ctx) else {
        panic!("load kernel32 failed");
    };
    let Ok(vcrt_h) = state.module_loader.load_library("vcruntime140.dll", &mut ctx) else {
        panic!("load FallbackAfterDisk vcruntime140 failed");
    };

    assert!(ntdll_h.0 < crate::runtime::guest_va::GUEST_VA_MAX);
    assert!(k32_h.0 < crate::runtime::guest_va::GUEST_VA_MAX);
    assert!(
        vcrt_h.0 < crate::runtime::guest_va::GUEST_VA_MAX,
        "FallbackAfterDisk builtin must be promoted below GUEST_VA_MAX, got {:#x}",
        vcrt_h.0
    );

    let unloaded_sentinel = crate::win32::handles::pe64_module_handle_for(
        crate::win32::handles::BUILTIN_SHELL32_HANDLE,
    );
    assert!(
        state.module_loader.get_module_file_name_w(unloaded_sentinel).is_none(),
        "unloaded host sentinel must not return path"
    );
    assert!(
        state.module_loader.module_info_for_handle(unloaded_sentinel).is_none(),
        "unloaded host sentinel must not return module info"
    );
    assert!(
        state.module_loader.get_module_file_name_w(pre_mapped_unloaded).is_none(),
        "unloaded pre-mapped extra_builtin not in PEB->Ldr must not return path"
    );
    assert!(
        state.module_loader.module_info_for_handle(pre_mapped_unloaded).is_none(),
        "unloaded pre-mapped extra_builtin not in PEB->Ldr must not return module info"
    );

    let lock = crate::runtime::sync_primitives::FutexLock::new(state);
    let _rt_guard = crate::win32::kernel32::ActiveRuntimeGuard::install(&lock);

    // K32EnumProcessModules wajib hanya mengembalikan modul yang ada di PEB->Ldr (< GUEST_VA_MAX).
    let Some(enum_va) = crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
        "K32EnumProcessModules",
    )) else {
        panic!("missing K32EnumProcessModules");
    };
    let Some(gmh_va) = crate::win32::kernel32::resolve_kernel32_symbol(SymbolLookup::Name(
        "GetModuleHandleW",
    )) else {
        panic!("missing GetModuleHandleW");
    };
    // SAFETY: Signature fungsi cocok dengan ABI `extern "win64"`.
    unsafe {
        let enum_fn: extern "win64" fn(u64, *mut u64, u32, *mut u32) -> i32 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(enum_va.as_u64()).unwrap_or(0),
            ));
        let gmh_w: extern "win64" fn(*const u16) -> u64 =
            core::mem::transmute(core::ptr::with_exposed_provenance::<()>(
                usize::try_from(gmh_va.as_u64()).unwrap_or(0),
            ));
        let mut out = [0u64; 32];
        let mut needed = 0u32;
        assert_eq!(enum_fn(u64::MAX, out.as_mut_ptr(), 32 * 8, &mut needed), 1);
        let count = usize::try_from(needed / 8).unwrap_or(0);
        assert_eq!(count, 3, "expected exactly ntdll, kernel32, vcruntime140 in PEB->Ldr");
        for &h in &out[..count] {
            assert!(h < crate::runtime::guest_va::GUEST_VA_MAX, "leaked host addr: {h:#x}");
        }
        assert!(out[..count].contains(&ntdll_h.0));
        assert!(out[..count].contains(&k32_h.0));
        assert!(out[..count].contains(&vcrt_h.0));

        // GetModuleHandleW pada builtin belum dimuat wajib mengembalikan 0 (nol sentinel 0x55..).
        let mut shell32_w = windows_runtime::core::unicode::utf8_to_utf16le("shell32.dll");
        shell32_w.push(0);
        assert_eq!(gmh_w(shell32_w.as_ptr()), 0, "GetModuleHandleW leaked unloaded shell32 sentinel");
        let mut winhttp_w = windows_runtime::core::unicode::utf8_to_utf16le("winhttp.dll");
        winhttp_w.push(0);
        assert_eq!(gmh_w(winhttp_w.as_ptr()), 0, "GetModuleHandleW leaked unloaded winhttp");
        let mut ntdll_w = windows_runtime::core::unicode::utf8_to_utf16le("ntdll.dll");
        ntdll_w.push(0);
        assert_eq!(gmh_w(ntdll_w.as_ptr()), ntdll_h.0);
    }
}
