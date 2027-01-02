// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin `vulkan-1.dll` (`libvulkan.so.1` in-process + translasi `VK_KHR_win32_surface` -> `VK_KHR_wayland_surface`).

use core::ffi::{CStr, c_char, c_void};
use core::sync::atomic::{AtomicUsize, Ordering};
use std::ffi::CString;
use std::sync::{Mutex, OnceLock};

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::backend::process::ffi::DynamicLibrary;
use crate::backend::vulkan::dispatch::{InstanceProcs, instance_dispatch};
#[cfg(test)]
use crate::backend::vulkan::dispatch::InstanceDispatchTable;
use crate::backend::vulkan::thunks as vulkan_thunks;
use crate::win32::user32::{
    active_wayland_display_ptr, lookup_wayland_window_ptrs, pump_wayland_events,
};

/// Handle sintetis modul builtin `vulkan-1.dll`.
pub use linux_host::win32::handles::BUILTIN_VULKAN1_HANDLE;

/// `VK_SUCCESS`.
pub const VK_SUCCESS: i32 = 0;
/// `VK_INCOMPLETE`.
pub const VK_INCOMPLETE: i32 = 5;
/// `VK_ERROR_INITIALIZATION_FAILED`.
pub const VK_ERROR_INITIALIZATION_FAILED: i32 = -3;
/// `VK_ERROR_EXTENSION_NOT_PRESENT`.
pub const VK_ERROR_EXTENSION_NOT_PRESENT: i32 = -7;
/// `VK_ERROR_SURFACE_LOST_KHR`.
pub const VK_ERROR_SURFACE_LOST_KHR: i32 = -1_000_000_000;

/// `VK_STRUCTURE_TYPE_WAYLAND_SURFACE_CREATE_INFO_KHR`.
pub const VK_STRUCTURE_TYPE_WAYLAND_SURFACE_CREATE_INFO_KHR: u32 = 1_000_006_000;
/// `VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR`.
#[cfg(test)]
pub const VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR: u32 = 1_000_009_000;

const VK_KHR_WIN32_SURFACE_NAME: &[u8] = b"VK_KHR_win32_surface";
const VK_KHR_WAYLAND_SURFACE_NAME: &[u8] = b"VK_KHR_wayland_surface";
const VK_KHR_WAYLAND_SURFACE_SPEC_VERSION: u32 = 6;

/// VkExtensionProperties - Layout ABI `VkExtensionProperties` (260 byte).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct VkExtensionProperties {
    /// Nama ekstensi null-terminated.
    pub extension_name: [u8; 256],
    /// Versi spesifikasi ekstensi.
    pub spec_version: u32,
}

const _: () = assert!(core::mem::size_of::<VkExtensionProperties>() == 260);
const _: () = assert!(core::mem::offset_of!(VkExtensionProperties, spec_version) == 256);

impl VkExtensionProperties {
    /// zeroed - Membuat struct ekstensi kosong.
    pub const fn zeroed() -> Self {
        Self {
            extension_name: [0u8; 256],
            spec_version: 0,
        }
    }

    /// name_bytes - Mengambil irisan byte nama ekstensi tanpa null terminator.
    pub fn name_bytes(&self) -> &[u8] {
        let len = self
            .extension_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.extension_name.len());
        &self.extension_name[..len]
    }

    fn set_name(&mut self, name: &[u8]) {
        self.extension_name.fill(0);
        let n = name.len().min(self.extension_name.len().saturating_sub(1));
        self.extension_name[..n].copy_from_slice(&name[..n]);
    }
}

/// VkInstanceCreateInfo - Layout ABI `VkInstanceCreateInfo` x86-64 (64 byte).
#[repr(C)]
pub struct VkInstanceCreateInfo {
    /// Tipe struktur (`VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO = 1`).
    pub s_type: u32,
    /// Pointer rantai ekstensi `pNext`.
    pub p_next: *const u8,
    /// Flag pembuatan instance.
    pub flags: u32,
    /// Pointer `VkApplicationInfo`.
    pub p_application_info: *const u8,
    /// Jumlah layer yang diaktifkan.
    pub enabled_layer_count: u32,
    /// Array nama layer.
    pub pp_enabled_layer_names: *const *const u8,
    /// Jumlah ekstensi instance yang diaktifkan.
    pub enabled_extension_count: u32,
    /// Array nama ekstensi instance.
    pub pp_enabled_extension_names: *const *const u8,
}

const _: () = assert!(core::mem::size_of::<VkInstanceCreateInfo>() == 64);
const _: () = assert!(core::mem::offset_of!(VkInstanceCreateInfo, p_application_info) == 24);
const _: () = assert!(core::mem::offset_of!(VkInstanceCreateInfo, enabled_extension_count) == 48);
const _: () = assert!(core::mem::offset_of!(VkInstanceCreateInfo, pp_enabled_extension_names) == 56);

/// VkWin32SurfaceCreateInfoKhr - Layout ABI `VkWin32SurfaceCreateInfoKHR` x86-64 (40 byte).
#[repr(C)]
pub struct VkWin32SurfaceCreateInfoKhr {
    /// Tipe struktur (`1000009000`).
    pub s_type: u32,
    /// Pointer rantai ekstensi `pNext`.
    pub p_next: *const u8,
    /// Flag pembuatan surface.
    pub flags: u32,
    /// Handle `HINSTANCE`.
    pub hinstance: u64,
    /// Handle `HWND`.
    pub hwnd: u64,
}

const _: () = assert!(core::mem::size_of::<VkWin32SurfaceCreateInfoKhr>() == 40);
const _: () = assert!(core::mem::offset_of!(VkWin32SurfaceCreateInfoKhr, hinstance) == 24);
const _: () = assert!(core::mem::offset_of!(VkWin32SurfaceCreateInfoKhr, hwnd) == 32);

/// VkWaylandSurfaceCreateInfoKhr - Layout ABI `VkWaylandSurfaceCreateInfoKHR` x86-64 (40 byte).
#[repr(C)]
pub struct VkWaylandSurfaceCreateInfoKhr {
    /// Tipe struktur (`1000006000`).
    pub s_type: u32,
    /// Pointer rantai ekstensi `pNext`.
    pub p_next: *const u8,
    /// Flag pembuatan surface.
    pub flags: u32,
    /// Pointer `wl_display*` asli dari `libwayland-client.so.0`.
    pub display: *mut u8,
    /// Pointer `wl_surface*` asli dari `libwayland-client.so.0`.
    pub surface: *mut u8,
}

const _: () = assert!(core::mem::size_of::<VkWaylandSurfaceCreateInfoKhr>() == 40);
const _: () = assert!(core::mem::offset_of!(VkWaylandSurfaceCreateInfoKhr, display) == 24);
const _: () = assert!(core::mem::offset_of!(VkWaylandSurfaceCreateInfoKhr, surface) == 32);

type SysVkGetInstanceProcAddr = unsafe extern "C" fn(u64, *const c_char) -> *mut c_void;
type SysVkGetDeviceProcAddr = unsafe extern "C" fn(u64, *const c_char) -> *mut c_void;
type SysVkEnumInstanceExts =
    unsafe extern "C" fn(*const c_char, *mut u32, *mut VkExtensionProperties) -> i32;
type SysVkEnumInstanceLayers = unsafe extern "C" fn(*mut u32, *mut u8) -> i32;
type SysVkEnumInstanceVersion = unsafe extern "C" fn(*mut u32) -> i32;
type SysVkCreateInstance =
    unsafe extern "C" fn(*const VkInstanceCreateInfo, *const u8, *mut u64) -> i32;
type SysVkCreateWaylandSurface =
    unsafe extern "C" fn(u64, *const VkWaylandSurfaceCreateInfoKhr, *const u8, *mut u64) -> i32;
type SysVkWaylandPresentationSupport = unsafe extern "C" fn(u64, u32, *mut u8) -> u32;
type SysVkQueuePresent = unsafe extern "C" fn(u64, *const u8) -> i32;
type SysVkDestroyInstance = unsafe extern "C" fn(u64, *const u8);

/// vk_instance_proc - Mengambil dan men-transmute fungsi SysV instance dari loader Vulkan.
///
/// # Safety
/// Pemanggil harus memastikan `F` adalah function pointer C ABI yang sesuai dengan simbol `name`,
/// serta `instance` adalah handle `VkInstance` valid atau `0` untuk fungsi global.
pub(super) unsafe fn vk_instance_proc<F: Copy>(
    vk: &VulkanLibrary,
    instance: u64,
    name: &CStr,
) -> Option<F> {
    const {
        assert!(core::mem::size_of::<F>() == core::mem::size_of::<*mut c_void>());
    }
    // SAFETY: Kontrak keselamatan `instance` dan `name` dijamin oleh pemanggil.
    let raw = unsafe { (vk.get_instance_proc_addr)(instance, name.as_ptr()) };
    if raw.is_null() {
        return None;
    }
    // SAFETY: Ukuran `F` telah diverifikasi sama dengan `*mut c_void` saat kompilasi.
    Some(unsafe { core::mem::transmute_copy(&raw) })
}

pub(super) struct VulkanLibrary {
    _lib: DynamicLibrary,
    pub(super) get_instance_proc_addr: SysVkGetInstanceProcAddr,
    get_device_proc_addr: SysVkGetDeviceProcAddr,
    enum_instance_exts: SysVkEnumInstanceExts,
    enum_instance_layers: SysVkEnumInstanceLayers,
    pub(super) enum_instance_version: Option<SysVkEnumInstanceVersion>,
    pub(super) create_instance: SysVkCreateInstance,
}

pub(super) fn lock_loader() -> std::sync::MutexGuard<'static, ()> {
    VULKAN_LOADER_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// SAFETY: Handle `dlopen` `libvulkan.so.1` dan pointer fungsinya `'static` serta thread-safe.
unsafe impl Send for VulkanLibrary {}
// SAFETY: Handle `dlopen` `libvulkan.so.1` dan pointer fungsinya immutable pasca inisialisasi.
unsafe impl Sync for VulkanLibrary {}

static VULKAN_LIB: OnceLock<Result<&'static VulkanLibrary, String>> = OnceLock::new();
static VULKAN_LOADER_LOCK: Mutex<()> = Mutex::new(());
static RAW_INST_QUEUE_PRESENT: AtomicUsize = AtomicUsize::new(0);
static RAW_DEV_QUEUE_PRESENT: AtomicUsize = AtomicUsize::new(0);

const VK_FORMAT_R8G8B8A8_UNORM: u32 = 37;
const VK_FORMAT_R8G8B8A8_SRGB: u32 = 43;
const VK_FORMAT_B8G8R8A8_UNORM: u32 = 44;
const VK_FORMAT_B8G8R8A8_SRGB: u32 = 50;
const VK_COLOR_SPACE_SRGB_NONLINEAR_KHR: u32 = 0;

/// VkSurfaceFormatKhr - Layout ABI `VkSurfaceFormatKHR` (8 byte).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct VkSurfaceFormatKhr {
    pub(super) format: u32,
    pub(super) color_space: u32,
}

#[path = "surface_formats.rs"]
mod surface_formats;
use surface_formats::*;

impl VulkanLibrary {
    pub(super) fn get() -> Result<&'static Self, String> {
        match VULKAN_LIB.get_or_init(|| Self::load().map(|lib| -> &'static Self { Box::leak(Box::new(lib)) })) {
            Ok(lib) => Ok(*lib),
            Err(err) => Err(err.clone()),
        }
    }

    fn load() -> Result<Self, String> {
        let lib = DynamicLibrary::open("libvulkan.so.1")?;
        // SAFETY: Seluruh simbol sesuai ABI loader Vulkan 1.x Linux x86-64.
        unsafe {
            let get_instance_proc_addr: SysVkGetInstanceProcAddr =
                lib.symbol_as("vkGetInstanceProcAddr")?;
            let get_device_proc_addr: SysVkGetDeviceProcAddr =
                lib.symbol_as("vkGetDeviceProcAddr")?;
            let enum_instance_exts: SysVkEnumInstanceExts =
                lib.symbol_as("vkEnumerateInstanceExtensionProperties")?;
            let enum_instance_layers: SysVkEnumInstanceLayers =
                lib.symbol_as("vkEnumerateInstanceLayerProperties")?;
            let enum_instance_version: Option<SysVkEnumInstanceVersion> =
                lib.symbol_as("vkEnumerateInstanceVersion").ok();
            let create_instance: SysVkCreateInstance =
                lib.symbol_as("vkCreateInstance")?;
            Ok(Self {
                _lib: lib,
                get_instance_proc_addr,
                get_device_proc_addr,
                enum_instance_exts,
                enum_instance_layers,
                enum_instance_version,
                create_instance,
            })
        }
    }
}

extern "win64" fn vk_enumerate_instance_extension_properties(
    layer_name: *const u8,
    count_out: *mut u32,
    props_out: *mut VkExtensionProperties,
) -> i32 {
    if count_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let Ok(vk) = VulkanLibrary::get() else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let _loader_guard = lock_loader();
    let mut host_count: u32 = 0;
    // SAFETY: Pemanggil menyediakan pointer `layer_name` valid atau null.
    let rc0 = unsafe {
        (vk.enum_instance_exts)(
            layer_name.cast::<c_char>(),
            &mut host_count,
            core::ptr::null_mut(),
        )
    };
    if rc0 != VK_SUCCESS {
        return rc0;
    }
    let host_len = usize::try_from(host_count).unwrap_or(0);
    let mut host_props = vec![VkExtensionProperties::zeroed(); host_len];
    let mut actual_count = host_count;
    if host_len > 0 {
        // SAFETY: `host_props` berukuran `host_count`.
        let rc1 = unsafe {
            (vk.enum_instance_exts)(
                layer_name.cast::<c_char>(),
                &mut actual_count,
                host_props.as_mut_ptr(),
            )
        };
        if rc1 != VK_SUCCESS && rc1 != VK_INCOMPLETE {
            return rc1;
        }
        host_props.truncate(usize::try_from(actual_count).unwrap_or(host_len));
    }

    let mut translated = Vec::with_capacity(host_props.len().saturating_add(1));
    let mut has_wayland = false;
    for prop in host_props {
        if prop.name_bytes() == VK_KHR_WAYLAND_SURFACE_NAME {
            has_wayland = true;
            let mut win32 = VkExtensionProperties::zeroed();
            win32.set_name(VK_KHR_WIN32_SURFACE_NAME);
            win32.spec_version = prop.spec_version.max(VK_KHR_WAYLAND_SURFACE_SPEC_VERSION);
            translated.push(win32);
        } else {
            translated.push(prop);
        }
    }
    if !has_wayland {
        // Tetap hormati laporan host jika compositor tidak menyediakan Wayland surface.
        translated.shrink_to_fit();
    }

    let total = u32::try_from(translated.len()).unwrap_or(0);
    if props_out.is_null() {
        // SAFETY: `count_out` sudah diverifikasi non-null.
        unsafe { count_out.write(total) };
        linux_host::trace_named_call("vulkan-1.dll", "vkEnumerateInstanceExtensionProperties", 0);
        return VK_SUCCESS;
    }
    // SAFETY: `count_out` valid.
    let capacity = usize::try_from(unsafe { count_out.read() }).unwrap_or(0);
    let write_count = capacity.min(translated.len());
    if write_count > 0 {
        // SAFETY: Pemanggil menyediakan array minimal `capacity` elemen.
        unsafe {
            core::ptr::copy_nonoverlapping(translated.as_ptr(), props_out, write_count);
        }
    }
    // SAFETY: `count_out` valid.
    unsafe { count_out.write(u32::try_from(write_count).unwrap_or(0)) };
    let ret = if write_count < translated.len() {
        VK_INCOMPLETE
    } else {
        VK_SUCCESS
    };
    linux_host::trace_named_call(
        "vulkan-1.dll",
        "vkEnumerateInstanceExtensionProperties",
        u64::from(u32::from_ne_bytes(ret.to_ne_bytes())),
    );
    ret
}

extern "win64" fn vk_enumerate_instance_layer_properties(
    count_out: *mut u32,
    props_out: *mut u8,
) -> i32 {
    let Ok(vk) = VulkanLibrary::get() else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let _loader_guard = lock_loader();
    // SAFETY: Meneruskan pointer valid dari caller Win64 ke SysV `libvulkan.so.1`.
    let rc = unsafe { (vk.enum_instance_layers)(count_out, props_out) };
    linux_host::trace_named_call(
        "vulkan-1.dll",
        "vkEnumerateInstanceLayerProperties",
        u64::from(u32::from_ne_bytes(rc.to_ne_bytes())),
    );
    rc
}

extern "win64" fn vk_enumerate_instance_version(version_out: *mut u32) -> i32 {
    if version_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let Ok(vk) = VulkanLibrary::get() else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let rc = if let Some(f) = vk.enum_instance_version {
        // SAFETY: `version_out` non-null dan writable 4 byte.
        unsafe { f(version_out) }
    } else {
        // VK_API_VERSION_1_0 = (1 << 22).
        // SAFETY: `version_out` non-null dan writable 4 byte.
        unsafe { version_out.write(1u32 << 22) };
        VK_SUCCESS
    };
    linux_host::trace_named_call(
        "vulkan-1.dll",
        "vkEnumerateInstanceVersion",
        u64::from(u32::from_ne_bytes(rc.to_ne_bytes())),
    );
    rc
}

extern "win64" fn vk_create_instance(
    create_info_ptr: *const VkInstanceCreateInfo,
    allocator_ptr: *const u8,
    instance_out: *mut u64,
) -> i32 {
    if create_info_ptr.is_null() || instance_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let Ok(vk) = VulkanLibrary::get() else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let _loader_guard = lock_loader();
    // SAFETY: Pemanggil menyediakan `VkInstanceCreateInfo` valid.
    let src = unsafe { &*create_info_ptr };
    let ext_count = usize::try_from(src.enabled_extension_count).unwrap_or(0);
    let mut owned_names: Vec<CString> = Vec::with_capacity(ext_count);
    if ext_count > 0 && !src.pp_enabled_extension_names.is_null() {
        for idx in 0..ext_count {
            // SAFETY: Array pointer ekstensi berukuran `ext_count`.
            let raw_name = unsafe { src.pp_enabled_extension_names.add(idx).read() };
            if raw_name.is_null() {
                continue;
            }
            // SAFETY: Nama ekstensi Vulkan null-terminated.
            let bytes = unsafe { CStr::from_ptr(raw_name.cast::<c_char>()) }.to_bytes();
            let mapped = if bytes == VK_KHR_WIN32_SURFACE_NAME {
                VK_KHR_WAYLAND_SURFACE_NAME
            } else {
                bytes
            };
            if let Ok(cs) = CString::new(mapped) {
                owned_names.push(cs);
            }
        }
    }
    let name_ptrs: Vec<*const u8> = owned_names
        .iter()
        .map(|s| s.as_ptr().cast::<u8>())
        .collect();
    let patched_info = VkInstanceCreateInfo {
        s_type: src.s_type,
        p_next: src.p_next,
        flags: src.flags,
        p_application_info: src.p_application_info,
        enabled_layer_count: src.enabled_layer_count,
        pp_enabled_layer_names: src.pp_enabled_layer_names,
        enabled_extension_count: u32::try_from(name_ptrs.len()).unwrap_or(0),
        pp_enabled_extension_names: if name_ptrs.is_empty() {
            core::ptr::null()
        } else {
            name_ptrs.as_ptr()
        },
    };
    // SAFETY: `patched_info`, `name_ptrs`, dan `owned_names` tetap hidup selama panggilan.
    let rc = unsafe { (vk.create_instance)(&patched_info, allocator_ptr, instance_out) };
    if rc == VK_SUCCESS {
        // SAFETY: `instance_out` sudah diisi handle instance valid.
        let instance = unsafe { instance_out.read() };
        if instance != 0 {
            // SAFETY: Simpan alamat SysV asli per-`VkInstance` ke tabel dispatch.
            let patch = unsafe {
                InstanceProcs {
                    create_wayland_surface: (vk.get_instance_proc_addr)(
                        instance,
                        c"vkCreateWaylandSurfaceKHR".as_ptr(),
                    )
                    .addr(),
                    wayland_present_support: (vk.get_instance_proc_addr)(
                        instance,
                        c"vkGetPhysicalDeviceWaylandPresentationSupportKHR".as_ptr(),
                    )
                    .addr(),
                    get_surface_formats: (vk.get_instance_proc_addr)(
                        instance,
                        c"vkGetPhysicalDeviceSurfaceFormatsKHR".as_ptr(),
                    )
                    .addr(),
                    get_surface_formats2: (vk.get_instance_proc_addr)(
                        instance,
                        c"vkGetPhysicalDeviceSurfaceFormats2KHR".as_ptr(),
                    )
                    .addr(),
                    destroy_instance: (vk.get_instance_proc_addr)(
                        instance,
                        c"vkDestroyInstance".as_ptr(),
                    )
                    .addr(),
                }
            };
            instance_dispatch()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .replace_instance_procs(instance, patch);
        }
    }
    linux_host::trace_named_call(
        "vulkan-1.dll",
        "vkCreateInstance",
        u64::from(u32::from_ne_bytes(rc.to_ne_bytes())),
    );
    rc
}

extern "win64" fn vk_destroy_instance(instance: u64, allocator_ptr: *const u8) {
    if instance == 0 {
        return;
    }
    // Eviksi dan lepas lock sebelum memanggil host `vkDestroyInstance` agar tidak terjadi deadlock/re-entrancy.
    let evicted = instance_dispatch()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .evict_instance(instance);
    let raw_fn = evicted.destroy_instance;
    if raw_fn == 0
        && let Ok(vk) = VulkanLibrary::get()
        && let Some(destroy_fn) =
            // SAFETY: `instance` valid dan non-zero dari pemanggil Win64; signature `vkDestroyInstance` sesuai ABI C.
            unsafe { vk_instance_proc::<SysVkDestroyInstance>(vk, instance, c"vkDestroyInstance") }
    {
        // SAFETY: `instance` dan `allocator_ptr` diteruskan langsung sesuai kontrak Vulkan.
        unsafe { destroy_fn(instance, allocator_ptr) };
        linux_host::trace_named_call("vulkan-1.dll", "vkDestroyInstance", 0);
        return;
    }
    if raw_fn != 0 {
        // SAFETY: `raw_fn` adalah `vkDestroyInstance` SysV AMD64 dari loader Vulkan.
        let destroy_fn: SysVkDestroyInstance = unsafe { core::mem::transmute(raw_fn) };
        // SAFETY: `instance` dan `allocator_ptr` diteruskan langsung sesuai kontrak Vulkan.
        unsafe { destroy_fn(instance, allocator_ptr) };
    }
    linux_host::trace_named_call("vulkan-1.dll", "vkDestroyInstance", 0);
}

extern "win64" fn vk_create_win32_surface_khr(
    instance: u64,
    create_info_ptr: *const VkWin32SurfaceCreateInfoKhr,
    allocator_ptr: *const u8,
    surface_out: *mut u64,
) -> i32 {
    if create_info_ptr.is_null() || surface_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    // SAFETY: `create_info_ptr` diverifikasi non-null.
    let win32_info = unsafe { &*create_info_ptr };
    let Some((wl_display, wl_surface)) = lookup_wayland_window_ptrs(win32_info.hwnd) else {
        linux_host::trace_named_call(
            "vulkan-1.dll",
            "vkCreateWin32SurfaceKHR",
            u64::from(u32::from_ne_bytes(VK_ERROR_SURFACE_LOST_KHR.to_ne_bytes())),
        );
        return VK_ERROR_SURFACE_LOST_KHR;
    };
    let mut raw_fn = instance_dispatch()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .lookup_by_instance(instance)
        .create_wayland_surface;
    if raw_fn == 0
        && instance != 0
        && let Ok(vk) = VulkanLibrary::get()
    {
        // SAFETY: `instance` valid dari DXVK.
        let p = unsafe {
            (vk.get_instance_proc_addr)(instance, c"vkCreateWaylandSurfaceKHR".as_ptr())
        };
        if !p.is_null() {
            raw_fn = p.addr();
            instance_dispatch()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .merge_instance_procs(
                    instance,
                    InstanceProcs {
                        create_wayland_surface: raw_fn,
                        ..InstanceProcs::default()
                    },
                );
        }
    }
    if raw_fn == 0 {
        return VK_ERROR_EXTENSION_NOT_PRESENT;
    }
    let wayland_info = VkWaylandSurfaceCreateInfoKhr {
        s_type: VK_STRUCTURE_TYPE_WAYLAND_SURFACE_CREATE_INFO_KHR,
        p_next: core::ptr::null(),
        flags: 0,
        display: wl_display,
        surface: wl_surface,
    };
    // SAFETY: `raw_fn` adalah `vkCreateWaylandSurfaceKHR` SysV AMD64 dari loader Vulkan.
    let create_fn: SysVkCreateWaylandSurface = unsafe { core::mem::transmute(raw_fn) };
    // SAFETY: `wl_display` dan `wl_surface` adalah pointer asli `libwayland-client.so.0`.
    let rc = unsafe { create_fn(instance, &wayland_info, allocator_ptr, surface_out) };
    let surface_handle = if rc == VK_SUCCESS {
        crate::win32::user32::mark_hwnd_vulkan(win32_info.hwnd);
        // SAFETY: `surface_out` telah diverifikasi non-null di awal fungsi.
        unsafe { *surface_out }
    } else {
        0
    };
    debug_log!(
        "[VISUAL] vkCreateWaylandSurfaceKHR hwnd=0x{:x} surface=0x{:x} (rc={rc})",
        win32_info.hwnd, surface_handle
    );
    linux_host::trace_named_call(
        "vulkan-1.dll",
        "vkCreateWin32SurfaceKHR",
        u64::from(u32::from_ne_bytes(rc.to_ne_bytes())),
    );
    rc
}

extern "win64" fn vk_get_physical_device_win32_presentation_support_khr(
    physical_device: u64,
    queue_family_index: u32,
) -> u32 {
    let Some(wl_display) = active_wayland_display_ptr() else {
        return 0;
    };
    let raw_fn = instance_dispatch()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .lookup_by_physical_device(physical_device)
        .wayland_present_support;
    if raw_fn == 0 {
        return 0;
    }
    // SAFETY: `raw_fn` adalah `vkGetPhysicalDeviceWaylandPresentationSupportKHR` SysV AMD64.
    let f: SysVkWaylandPresentationSupport = unsafe { core::mem::transmute(raw_fn) };
    // SAFETY: `wl_display` asli berasal dari `libwayland-client.so.0`.
    let supported = unsafe { f(physical_device, queue_family_index, wl_display) };
    linux_host::trace_named_call(
        "vulkan-1.dll",
        "vkGetPhysicalDeviceWin32PresentationSupportKHR",
        u64::from(supported),
    );
    supported
}

static PRESENT_FRAME_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// should_log_present_frame - Menentukan apakah frame presentasi Vulkan perlu dicatat ke stderr.
///
/// # Parameters
/// - `frame`: Nomor urut frame berbasis 1.
/// - `rc`: Kode kembalian `vkQueuePresentKHR`.
///
/// # Returns
/// `true` untuk frame milestone (`1`, `10`, `60`, kelipatan `300`) atau saat terjadi error (`rc != 0`).
///
/// # Context
/// Mencegah spam log per-frame sambil tetap membuktikan progres visual DX11 Wayland.
fn should_log_present_frame(frame: u64, rc: i32) -> bool {
    rc != 0 || matches!(frame, 1 | 10 | 60) || (frame > 0 && frame.is_multiple_of(300))
}

fn vk_queue_present_via_slot(slot: &AtomicUsize, queue: u64, present_info: *const u8) -> i32 {
    let raw_fn = slot.load(Ordering::Acquire);
    if raw_fn == 0 {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    pump_wayland_events();
    // SAFETY: `raw_fn` adalah `vkQueuePresentKHR` SysV AMD64 dari loader/ICD Vulkan.
    let f: SysVkQueuePresent = unsafe { core::mem::transmute(raw_fn) };
    // SAFETY: `present_info` valid selama panggilan `vkQueuePresentKHR`.
    let rc = unsafe { f(queue, present_info) };
    pump_wayland_events();
    let frame = PRESENT_FRAME_COUNT.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    if should_log_present_frame(frame, rc) {
        debug_log!("[VISUAL] vkQueuePresentKHR frame=#{frame} (rc={rc})");
    }
    linux_host::trace_named_call(
        "vulkan-1.dll",
        "vkQueuePresentKHR",
        u64::from(u32::from_ne_bytes(rc.to_ne_bytes())),
    );
    rc
}

extern "win64" fn vk_inst_queue_present_khr(queue: u64, present_info: *const u8) -> i32 {
    vk_queue_present_via_slot(&RAW_INST_QUEUE_PRESENT, queue, present_info)
}

extern "win64" fn vk_dev_queue_present_khr(queue: u64, present_info: *const u8) -> i32 {
    vk_queue_present_via_slot(&RAW_DEV_QUEUE_PRESENT, queue, present_info)
}

extern "win64" fn vk_win32_ext_not_present() -> i32 {
    VK_ERROR_EXTENSION_NOT_PRESENT
}

type SysVkEnumPhysicalDevices = unsafe extern "C" fn(u64, *mut u32, *mut u64) -> i32;
type SysVkGetPhysicalDeviceProps =
    unsafe extern "C" fn(u64, *mut super::gpu_select::VkPhysicalDevicePropertiesHeader);

type RawPhysicalDeviceList = (
    Vec<u64>,
    Vec<super::gpu_select::VkPhysicalDevicePropertiesHeader>,
);

pub(super) fn enumerate_raw_physical_devices_with_props(
    vk: &VulkanLibrary,
    instance: u64,
) -> Result<Option<RawPhysicalDeviceList>, String> {
    // SAFETY: Query pointer `vkEnumeratePhysicalDevices` & `vkGetPhysicalDeviceProperties` dari `libvulkan.so.1`.
    let (enum_fn, props_fn) = unsafe {
        let Some(enum_fn) =
            vk_instance_proc::<SysVkEnumPhysicalDevices>(vk, instance, c"vkEnumeratePhysicalDevices")
        else {
            return Err("missing vkEnumeratePhysicalDevices or vkGetPhysicalDeviceProperties".to_string());
        };
        let Some(props_fn) = vk_instance_proc::<SysVkGetPhysicalDeviceProps>(
            vk,
            instance,
            c"vkGetPhysicalDeviceProperties",
        ) else {
            return Err("missing vkEnumeratePhysicalDevices or vkGetPhysicalDeviceProperties".to_string());
        };
        (enum_fn, props_fn)
    };

    let mut count: u32 = 0;
    // SAFETY: Query jumlah physical devices; output null diizinkan oleh spesifikasi Vulkan.
    let rc0 = unsafe { enum_fn(instance, &mut count, core::ptr::null_mut()) };
    if rc0 != VK_SUCCESS {
        return Err(format!("vkEnumeratePhysicalDevices count failed (rc={rc0})"));
    }
    let len = usize::try_from(count).unwrap_or(0);
    if len == 0 {
        return Ok(None);
    }
    let mut handles = vec![0u64; len];
    let mut actual_count = count;
    // SAFETY: `handles` berukuran tepat `count` elemen.
    let rc1 = unsafe { enum_fn(instance, &mut actual_count, handles.as_mut_ptr()) };
    if rc1 != VK_SUCCESS && rc1 != VK_INCOMPLETE {
        return Err(format!("vkEnumeratePhysicalDevices failed (rc={rc1})"));
    }
    handles.truncate(usize::try_from(actual_count).unwrap_or(len));
    let mut props_list = Vec::with_capacity(handles.len());
    for &dev in &handles {
        let mut props = super::gpu_select::VkPhysicalDevicePropertiesHeader::zeroed();
        // SAFETY: `dev` valid berasal dari `enum_fn`, `props` writable 824 byte.
        unsafe { props_fn(dev, &mut props) };
        props_list.push(props);
    }
    Ok(Some((handles, props_list)))
}

extern "win64" fn vk_enumerate_physical_devices(
    instance: u64,
    count_out: *mut u32,
    devices_out: *mut u64,
) -> i32 {
    if count_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let Ok(vk) = VulkanLibrary::get() else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let _loader_guard = lock_loader();
    let Ok(enumerated) = enumerate_raw_physical_devices_with_props(vk, instance) else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let Some((raw_handles, props_list)) = enumerated else {
        // SAFETY: `count_out` telah diverifikasi non-null.
        unsafe { count_out.write(0) };
        return VK_SUCCESS;
    };
    instance_dispatch()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .record_physical_devices(instance, &raw_handles);
    let descriptors: Vec<_> = props_list
        .iter()
        .map(super::gpu_select::descriptor_from_props)
        .collect();
    let selector = super::gpu_select::active_gpu_selector();
    let (ordered, fell_back) =
        super::gpu_select::resolve_ordered_gpu_indices(&descriptors, &selector);
    if fell_back {
        debug_log!("[GPU] warning: configured GPU selector matched 0 device(s); falling back to auto order");
    }
    // SAFETY: Pemanggil Win64 menjamin validitas `count_out` dan kapasitas `devices_out`.
    unsafe {
        super::gpu_select::write_selected_physical_devices(
            &raw_handles,
            &ordered,
            count_out,
            devices_out,
        )
    }
}

const VK_MAX_DEVICE_GROUP_SIZE: usize = 32;

/// VkPhysicalDeviceGroupProperties - Layout ABI Vulkan 1.1+ `VkPhysicalDeviceGroupProperties` (`288` byte).
#[repr(C)]
#[derive(Clone, Copy)]
struct VkPhysicalDeviceGroupProperties {
    s_type: u32,
    p_next: *mut c_void,
    physical_device_count: u32,
    physical_devices: [u64; VK_MAX_DEVICE_GROUP_SIZE],
    subset_allocation: u32,
}

const _: () = assert!(core::mem::size_of::<VkPhysicalDeviceGroupProperties>() == 288);
const _: () = assert!(
    core::mem::offset_of!(VkPhysicalDeviceGroupProperties, physical_device_count) == 16
);
const _: () = assert!(
    core::mem::offset_of!(VkPhysicalDeviceGroupProperties, physical_devices) == 24
);
const _: () = assert!(
    core::mem::offset_of!(VkPhysicalDeviceGroupProperties, subset_allocation) == 280
);

extern "win64" fn vk_enumerate_physical_device_groups(
    instance: u64,
    group_count_out: *mut u32,
    groups_out: *mut VkPhysicalDeviceGroupProperties,
) -> i32 {
    if instance == 0 || group_count_out.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let Ok(vk) = VulkanLibrary::get() else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    type EnumGroupsFn = unsafe extern "C" fn(
        u64,
        *mut u32,
        *mut VkPhysicalDeviceGroupProperties,
    ) -> i32;
    // SAFETY: `vkEnumeratePhysicalDeviceGroups{,KHR}` memiliki ABI SysV C persis seperti `EnumGroupsFn`.
    let func_opt = unsafe {
        vk_instance_proc::<EnumGroupsFn>(vk, instance, c"vkEnumeratePhysicalDeviceGroups")
            .or_else(|| {
                vk_instance_proc::<EnumGroupsFn>(vk, instance, c"vkEnumeratePhysicalDeviceGroupsKHR")
            })
    };
    let Some(func) = func_opt else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    // SAFETY: Pointer output divalidasi oleh kontrak pemanggil Vulkan.
    let rc = unsafe { func(instance, group_count_out, groups_out) };
    if (rc == VK_SUCCESS || rc == VK_INCOMPLETE) && !groups_out.is_null() {
        // SAFETY: `group_count_out` non-null dan baru diisi oleh host Vulkan.
        let group_count = usize::try_from(unsafe { group_count_out.read_unaligned() }).unwrap_or(0);
        let mut discovered = Vec::new();
        for idx in 0..group_count {
            // SAFETY: `idx < group_count` berada dalam array `groups_out` yang diisi host.
            let grp = unsafe { groups_out.add(idx).read_unaligned() };
            let dev_n = usize::try_from(grp.physical_device_count)
                .unwrap_or(0)
                .min(VK_MAX_DEVICE_GROUP_SIZE);
            discovered.extend_from_slice(&grp.physical_devices[..dev_n]);
        }
        if !discovered.is_empty() {
            instance_dispatch()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .record_physical_devices(instance, &discovered);
        }
    }
    rc
}

fn override_proc_addr(name: &str) -> Option<usize> {
    let addr = match name {
        "vkGetInstanceProcAddr" => (vk_get_instance_proc_addr as *const ()).addr(),
        "vkGetDeviceProcAddr" => (vk_get_device_proc_addr as *const ()).addr(),
        "vkEnumerateInstanceExtensionProperties" => {
            (vk_enumerate_instance_extension_properties as *const ()).addr()
        }
        "vkEnumerateInstanceLayerProperties" => {
            (vk_enumerate_instance_layer_properties as *const ()).addr()
        }
        "vkEnumerateInstanceVersion" => (vk_enumerate_instance_version as *const ()).addr(),
        "vkEnumeratePhysicalDevices" => (vk_enumerate_physical_devices as *const ()).addr(),
        "vkEnumeratePhysicalDeviceGroups" | "vkEnumeratePhysicalDeviceGroupsKHR" => {
            (vk_enumerate_physical_device_groups as *const ()).addr()
        }
        "vkCreateInstance" => (vk_create_instance as *const ()).addr(),
        "vkDestroyInstance" => (vk_destroy_instance as *const ()).addr(),
        "vkCreateWin32SurfaceKHR" => (vk_create_win32_surface_khr as *const ()).addr(),
        "vkGetPhysicalDeviceWin32PresentationSupportKHR" => {
            (vk_get_physical_device_win32_presentation_support_khr as *const ()).addr()
        }
        "vkGetMemoryWin32HandleKHR"
        | "vkGetMemoryWin32HandlePropertiesKHR"
        | "vkGetSemaphoreWin32HandleKHR"
        | "vkImportSemaphoreWin32HandleKHR"
        | "vkAcquireFullScreenExclusiveModeEXT"
        | "vkReleaseFullScreenExclusiveModeEXT" => {
            (vk_win32_ext_not_present as *const ()).addr()
        }
        _ => return None,
    };
    Some(addr)
}

extern "win64" fn vk_get_instance_proc_addr(instance: u64, name_ptr: *const u8) -> usize {
    if name_ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller menyediakan nama fungsi C null-terminated.
    let Ok(name) = unsafe { CStr::from_ptr(name_ptr.cast::<c_char>()) }.to_str() else {
        return 0;
    };
    if let Some(addr) = override_proc_addr(name) {
        return addr;
    }
    let Ok(vk) = VulkanLibrary::get() else {
        return 0;
    };
    if name == "vkQueuePresentKHR" {
        // SAFETY: Query pointer `vkQueuePresentKHR` asli dari `libvulkan.so.1`.
        let raw = unsafe { (vk.get_instance_proc_addr)(instance, name_ptr.cast::<c_char>()) };
        if raw.is_null() {
            return 0;
        }
        RAW_INST_QUEUE_PRESENT.store(raw.addr(), Ordering::Release);
        return (vk_inst_queue_present_khr as *const ()).addr();
    }
    if name == "vkGetPhysicalDeviceSurfaceFormatsKHR" {
        // SAFETY: Query pointer asli dari `libvulkan.so.1`.
        let raw = unsafe { (vk.get_instance_proc_addr)(instance, name_ptr.cast::<c_char>()) };
        if raw.is_null() {
            return 0;
        }
        instance_dispatch()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .merge_instance_procs(
                instance,
                InstanceProcs {
                    get_surface_formats: raw.addr(),
                    ..InstanceProcs::default()
                },
            );
        return (vk_get_physical_device_surface_formats_khr as *const ()).addr();
    }
    if name == "vkGetPhysicalDeviceSurfaceFormats2KHR" {
        // SAFETY: Query pointer asli dari `libvulkan.so.1`.
        let raw = unsafe { (vk.get_instance_proc_addr)(instance, name_ptr.cast::<c_char>()) };
        if raw.is_null() {
            return 0;
        }
        instance_dispatch()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .merge_instance_procs(
                instance,
                InstanceProcs {
                    get_surface_formats2: raw.addr(),
                    ..InstanceProcs::default()
                },
            );
        return (vk_get_physical_device_surface_formats2_khr as *const ()).addr();
    }
    // SAFETY: Query pointer SysV asli dari `libvulkan.so.1`; JANGAN pernah dikembalikan mentah!
    let raw = unsafe { (vk.get_instance_proc_addr)(instance, name_ptr.cast::<c_char>()) };
    if raw.is_null() {
        return 0;
    }
    match vulkan_thunks::resolve_instance_thunk(name, raw.addr()) {
        Some(thunk) => thunk,
        None => {
            debug_log!("[vulkan-1] unmapped instance proc: {name}");
            0
        }
    }
}

extern "win64" fn vk_get_device_proc_addr(device: u64, name_ptr: *const u8) -> usize {
    if name_ptr.is_null() {
        return 0;
    }
    // SAFETY: Caller menyediakan nama fungsi C null-terminated.
    let Ok(name) = unsafe { CStr::from_ptr(name_ptr.cast::<c_char>()) }.to_str() else {
        return 0;
    };
    if let Some(addr) = override_proc_addr(name) {
        return addr;
    }
    let Ok(vk) = VulkanLibrary::get() else {
        return 0;
    };
    if name == "vkQueuePresentKHR" {
        // SAFETY: Query pointer `vkQueuePresentKHR` device asli dari `libvulkan.so.1`.
        let raw = unsafe { (vk.get_device_proc_addr)(device, name_ptr.cast::<c_char>()) };
        if raw.is_null() {
            return 0;
        }
        RAW_DEV_QUEUE_PRESENT.store(raw.addr(), Ordering::Release);
        return (vk_dev_queue_present_khr as *const ()).addr();
    }
    // SAFETY: Query pointer SysV asli dari `libvulkan.so.1`; selalu dibungkus trampoline Win64.
    let raw = unsafe { (vk.get_device_proc_addr)(device, name_ptr.cast::<c_char>()) };
    if raw.is_null() {
        return 0;
    }
    match vulkan_thunks::resolve_device_thunk(name, raw.addr()) {
        Some(thunk) => thunk,
        None => {
            debug_log!("[vulkan-1] unmapped device proc: {name}");
            0
        }
    }
}

/// resolve_vulkan1_symbol - Resolver modul builtin `vulkan-1.dll`.
///
/// # Parameters
/// - `lookup`: Lookup nama atau ordinal simbol.
///
/// # Returns
/// `Some(VirtualAddress)` menunjuk trampoline `extern "win64"` aman ABI.
pub fn resolve_vulkan1_symbol(lookup: SymbolLookup<'_>) -> Option<VirtualAddress> {
    let SymbolLookup::Name(name) = lookup else {
        return None;
    };
    if let Some(addr) = override_proc_addr(name) {
        return Some(VirtualAddress::new(u64::try_from(addr).ok()?));
    }
    let addr = vk_get_instance_proc_addr(0, CString::new(name).ok()?.as_ptr().cast::<u8>());
    if addr == 0 {
        None
    } else {
        Some(VirtualAddress::new(u64::try_from(addr).ok()?))
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
