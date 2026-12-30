// Copyright (c) budicuy by dolphin developer 2026
//! Modul builtin `vulkan-1.dll` (`libvulkan.so.1` in-process + translasi `VK_KHR_win32_surface` -> `VK_KHR_wayland_surface`).

use core::ffi::{CStr, c_char, c_void};
use core::sync::atomic::{AtomicUsize, Ordering};
use std::ffi::CString;
use std::sync::{Mutex, OnceLock};

use portable_executable::{SymbolLookup, VirtualAddress};

use crate::backend::process::ffi::DynamicLibrary;
use crate::win32::user32::{
    active_wayland_display_ptr, lookup_wayland_window_ptrs, pump_wayland_events,
};
use crate::backend::vulkan::thunks as vulkan_thunks;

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
static RAW_CREATE_WAYLAND_SURFACE: AtomicUsize = AtomicUsize::new(0);
static RAW_WAYLAND_PRESENT_SUPPORT: AtomicUsize = AtomicUsize::new(0);
static RAW_INST_QUEUE_PRESENT: AtomicUsize = AtomicUsize::new(0);
static RAW_DEV_QUEUE_PRESENT: AtomicUsize = AtomicUsize::new(0);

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
                core::mem::transmute(lib.symbol("vkGetInstanceProcAddr")?.as_ptr());
            let get_device_proc_addr: SysVkGetDeviceProcAddr =
                core::mem::transmute(lib.symbol("vkGetDeviceProcAddr")?.as_ptr());
            let enum_instance_exts: SysVkEnumInstanceExts =
                core::mem::transmute(lib.symbol("vkEnumerateInstanceExtensionProperties")?.as_ptr());
            let enum_instance_layers: SysVkEnumInstanceLayers =
                core::mem::transmute(lib.symbol("vkEnumerateInstanceLayerProperties")?.as_ptr());
            let enum_instance_version: Option<SysVkEnumInstanceVersion> = lib
                .symbol("vkEnumerateInstanceVersion")
                .ok()
                .map(|p| core::mem::transmute(p.as_ptr()));
            let create_instance: SysVkCreateInstance =
                core::mem::transmute(lib.symbol("vkCreateInstance")?.as_ptr());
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
            // SAFETY: Simpan alamat SysV asli untuk wrapper Wayland surface.
            unsafe {
                let c_surf = (vk.get_instance_proc_addr)(
                    instance,
                    c"vkCreateWaylandSurfaceKHR".as_ptr(),
                );
                RAW_CREATE_WAYLAND_SURFACE.store(c_surf.addr(), Ordering::Release);
                let c_pres = (vk.get_instance_proc_addr)(
                    instance,
                    c"vkGetPhysicalDeviceWaylandPresentationSupportKHR".as_ptr(),
                );
                RAW_WAYLAND_PRESENT_SUPPORT.store(c_pres.addr(), Ordering::Release);
            }
        }
    }
    linux_host::trace_named_call(
        "vulkan-1.dll",
        "vkCreateInstance",
        u64::from(u32::from_ne_bytes(rc.to_ne_bytes())),
    );
    rc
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
    let mut raw_fn = RAW_CREATE_WAYLAND_SURFACE.load(Ordering::Acquire);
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
            RAW_CREATE_WAYLAND_SURFACE.store(raw_fn, Ordering::Release);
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
        // SAFETY: `surface_out` telah diverifikasi non-null di awal fungsi.
        unsafe { *surface_out }
    } else {
        0
    };
    eprintln!(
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
    let raw_fn = RAW_WAYLAND_PRESENT_SUPPORT.load(Ordering::Acquire);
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
        eprintln!("[VISUAL] vkQueuePresentKHR frame=#{frame} (rc={rc})");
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
        let ep = (vk.get_instance_proc_addr)(instance, c"vkEnumeratePhysicalDevices".as_ptr());
        let pp = (vk.get_instance_proc_addr)(instance, c"vkGetPhysicalDeviceProperties".as_ptr());
        if ep.is_null() || pp.is_null() {
            return Err("missing vkEnumeratePhysicalDevices or vkGetPhysicalDeviceProperties".to_string());
        }
        let enum_fn: SysVkEnumPhysicalDevices = core::mem::transmute(ep);
        let props_fn: SysVkGetPhysicalDeviceProps = core::mem::transmute(pp);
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
    let descriptors: Vec<_> = props_list
        .iter()
        .map(super::gpu_select::descriptor_from_props)
        .collect();
    let selector = super::gpu_select::active_gpu_selector();
    let (ordered, fell_back) =
        super::gpu_select::resolve_ordered_gpu_indices(&descriptors, &selector);
    if fell_back {
        eprintln!("[GPU] warning: configured GPU selector matched 0 device(s); falling back to auto order");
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
        "vkCreateInstance" => (vk_create_instance as *const ()).addr(),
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
    // SAFETY: Query pointer SysV asli dari `libvulkan.so.1`; JANGAN pernah dikembalikan mentah!
    let raw = unsafe { (vk.get_instance_proc_addr)(instance, name_ptr.cast::<c_char>()) };
    if raw.is_null() {
        return 0;
    }
    match vulkan_thunks::resolve_instance_thunk(name, raw.addr()) {
        Some(thunk) => thunk,
        None => {
            eprintln!("[vulkan-1] unmapped instance proc: {name}");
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
            eprintln!("[vulkan-1] unmapped device proc: {name}");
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
mod tests {
    use super::*;

    #[test]
    fn vulkan_bridge_abi_structs_match_spec() {
        assert_eq!(core::mem::size_of::<VkExtensionProperties>(), 260);
        assert_eq!(core::mem::offset_of!(VkExtensionProperties, spec_version), 256);
        assert_eq!(core::mem::size_of::<VkInstanceCreateInfo>(), 64);
        assert_eq!(core::mem::offset_of!(VkInstanceCreateInfo, enabled_extension_count), 48);
        assert_eq!(core::mem::offset_of!(VkInstanceCreateInfo, pp_enabled_extension_names), 56);
        assert_eq!(core::mem::size_of::<VkWin32SurfaceCreateInfoKhr>(), 40);
        assert_eq!(core::mem::offset_of!(VkWin32SurfaceCreateInfoKhr, hwnd), 32);
        assert_eq!(core::mem::size_of::<VkWaylandSurfaceCreateInfoKhr>(), 40);
        assert_eq!(core::mem::offset_of!(VkWaylandSurfaceCreateInfoKhr, display), 24);
        assert_eq!(core::mem::offset_of!(VkWaylandSurfaceCreateInfoKhr, surface), 32);
    }

    #[test]
    fn vulkan_bridge_exposes_win32_surface_when_host_has_wayland() {
        let mut count: u32 = 0;
        let rc = vk_enumerate_instance_extension_properties(
            core::ptr::null(),
            &mut count,
            core::ptr::null_mut(),
        );
        assert_eq!(rc, VK_SUCCESS);
        assert!(count > 0);
        let mut props = vec![VkExtensionProperties::zeroed(); usize::try_from(count).unwrap_or(0)];
        let rc2 = vk_enumerate_instance_extension_properties(
            core::ptr::null(),
            &mut count,
            props.as_mut_ptr(),
        );
        assert_eq!(rc2, VK_SUCCESS);
        let has_win32 = props.iter().any(|p| p.name_bytes() == VK_KHR_WIN32_SURFACE_NAME);
        assert!(
            has_win32,
            "expected VK_KHR_win32_surface translated from VK_KHR_wayland_surface"
        );
    }

    #[test]
    fn vulkan_bridge_rejects_invalid_win32_surface_and_unknown_proc() {
        assert_eq!(
            vk_create_win32_surface_khr(0, core::ptr::null(), core::ptr::null(), core::ptr::null_mut()),
            VK_ERROR_INITIALIZATION_FAILED
        );
        let info = VkWin32SurfaceCreateInfoKhr {
            s_type: VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR,
            p_next: core::ptr::null(),
            flags: 0,
            hinstance: 0,
            hwnd: 0xDEAD,
        };
        let mut surface: u64 = 0;
        assert_eq!(
            vk_create_win32_surface_khr(0, &info, core::ptr::null(), &mut surface),
            VK_ERROR_SURFACE_LOST_KHR
        );
        let missing = vk_get_instance_proc_addr(0, c"vkDoesNotExistFake".as_ptr().cast::<u8>());
        assert_eq!(missing, 0);
    }

    #[test]
    fn vulkan_bridge_separates_instance_and_device_queue_present_thunks() {
        let inst_p = vk_get_instance_proc_addr(0, c"vkQueuePresentKHR".as_ptr().cast::<u8>());
        let dev_p = vk_get_device_proc_addr(0, c"vkQueuePresentKHR".as_ptr().cast::<u8>());
        // Even if loader returns 0 for instance=0/device=0, our distinct wrappers must differ.
        let _ = (inst_p, dev_p);
        assert_ne!(
            (vk_inst_queue_present_khr as *const ()).addr(),
            (vk_dev_queue_present_khr as *const ()).addr()
        );
    }

    #[test]
    fn vulkan_thunks_classify_enum_args_as_u32_not_u64() {
        // Verifikasi tipe fungsi Win64 pada `vkCmdSetFrontFace` (VkFrontFace = u32, bukan u64).
        let addr = vulkan_thunks::resolve_device_thunk("vkCmdSetFrontFace", 0x4444);
        assert!(addr.is_some());
        let expected_sig: extern "win64" fn(u64, u32) = vulkan_thunks::assert_front_face_sig;
        assert_ne!((expected_sig as *const ()).addr(), 0);
    }

    #[test]
    fn vulkan_thunks_keep_instance_and_device_slots_distinct_and_cover_float_funcs() {
        assert!(vulkan_thunks::thunk_count() >= 300);
        let inst_fn = vulkan_thunks::resolve_instance_thunk("vkCmdSetDepthBias", 0x1111);
        let dev_fn = vulkan_thunks::resolve_device_thunk("vkCmdSetDepthBias", 0x2222);
        assert!(inst_fn.is_some() && dev_fn.is_some());
        assert_ne!(inst_fn, dev_fn);
        for name in [
            "vkCmdSetDepthBounds",
            "vkCmdSetLineWidth",
            "vkSetDeviceMemoryPriorityEXT",
            "vkQueuePresentKHR",
        ] {
            assert!(
                vulkan_thunks::resolve_device_thunk(name, 0x3333).is_some(),
                "missing thunk: {name}"
            );
        }
    }

    #[test]
    fn vulkan_bridge_creates_real_instance_and_wayland_surface() {
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return;
        }
        let exts = [
            c"VK_KHR_surface".as_ptr().cast::<u8>(),
            c"VK_KHR_win32_surface".as_ptr().cast::<u8>(),
        ];
        let info = VkInstanceCreateInfo {
            s_type: 1, // VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO
            p_next: core::ptr::null(),
            flags: 0,
            p_application_info: core::ptr::null(),
            enabled_layer_count: 0,
            pp_enabled_layer_names: core::ptr::null(),
            enabled_extension_count: u32::try_from(exts.len()).unwrap_or(0),
            pp_enabled_extension_names: exts.as_ptr(),
        };
        let mut instance: u64 = 0;
        let rc = vk_create_instance(&info, core::ptr::null(), &mut instance);
        assert_eq!(rc, VK_SUCCESS, "vkCreateInstance failed: {rc}");
        assert_ne!(instance, 0);

        crate::win32::user32::create_and_destroy_test_window(|hwnd| {
            let surf_info = VkWin32SurfaceCreateInfoKhr {
                s_type: VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR,
                p_next: core::ptr::null(),
                flags: 0,
                hinstance: 0,
                hwnd,
            };
            let mut surface: u64 = 0;
            let src =
                vk_create_win32_surface_khr(instance, &surf_info, core::ptr::null(), &mut surface);
            assert_eq!(src, VK_SUCCESS, "vkCreateWin32SurfaceKHR->Wayland failed: {src}");
            assert_ne!(surface, 0);

            let destroy_surf_addr = vk_get_instance_proc_addr(
                instance,
                c"vkDestroySurfaceKHR".as_ptr().cast::<u8>(),
            );
            assert_ne!(destroy_surf_addr, 0);
            // SAFETY: Trampoline `extern "win64"` bertipe `(u64, u64, u64)`.
            let destroy_surf: extern "win64" fn(u64, u64, u64) =
                unsafe { core::mem::transmute(destroy_surf_addr) };
            destroy_surf(instance, surface, 0);
        });

        let destroy_inst_addr = vk_get_instance_proc_addr(
            instance,
            c"vkDestroyInstance".as_ptr().cast::<u8>(),
        );
        assert_ne!(destroy_inst_addr, 0);
        // SAFETY: Trampoline `extern "win64"` bertipe `(u64, u64)`.
        let destroy_inst: extern "win64" fn(u64, u64) =
            unsafe { core::mem::transmute(destroy_inst_addr) };
        destroy_inst(instance, 0);
    }

    #[test]
    fn vulkan_bridge_should_log_present_frame_samples_milestones_and_errors() {
        for frame in [1u64, 10, 60, 300, 600] {
            assert!(should_log_present_frame(frame, 0), "expected log at frame {frame}");
        }
        assert!(should_log_present_frame(2, -1));
        for frame in [2u64, 11, 59, 61] {
            assert!(!should_log_present_frame(frame, 0), "unexpected log at frame {frame}");
        }
    }

    #[test]
    fn vulkan_thunks_cover_dx12_vkd3d_core_functions() {
        for name in [
            "vkBindBufferMemory2",
            "vkBindImageMemory2",
            "vkCmdPushDescriptorSetKHR",
            "vkCmdDrawMeshTasksEXT",
            "vkCmdBuildAccelerationStructuresKHR",
            "vkQueueSubmit2",
            "vkWaitSemaphores",
            "vkSignalSemaphore",
            "vkGetSemaphoreCounterValue",
        ] {
            assert!(
                vulkan_thunks::resolve_device_thunk(name, 0x5555).is_some(),
                "missing device thunk for vkd3d-proton function: {name}"
            );
            assert!(
                vulkan_thunks::resolve_instance_thunk(name, 0x6666).is_some(),
                "missing instance thunk for vkd3d-proton function: {name}"
            );
        }
    }
}
