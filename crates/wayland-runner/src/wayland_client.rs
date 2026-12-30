// Copyright (c) budicuy by dolphin developer 2026
//! Klien Wayland tipis via `dlopen("libwayland-client.so.0")` dengan pointer `wl_display*`/`wl_surface*` asli.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, Ordering};
use std::ffi::CString;
use std::sync::OnceLock;

use crate::backend::process::ffi::DynamicLibrary;
use crate::backend::input::xkb::{ModifierFlags, XkbKeyText, XkbKeymapState};
use crate::wayland_protocol::{
    CursorShapeInterfaces, ScalingInterfaces, ToplevelIconInterfaces, UnstablePointerInterfaces,
    WL_BUFFER_DESTROY, WL_COMPOSITOR_CREATE_SURFACE, WL_DATA_DEVICE_MGR_GET_DATA_DEVICE,
    WL_DATA_DEVICE_MGR_MAX_VERSION, WL_DATA_DEVICE_RELEASE, WL_DATA_OFFER_DESTROY,
    WL_DATA_OFFER_RECEIVE, WL_DISPLAY_GET_REGISTRY, WL_KEYBOARD_RELEASE, WL_MARSHAL_FLAG_DESTROY,
    WL_POINTER_RELEASE, WL_POINTER_SET_CURSOR, WL_REGISTRY_BIND, WL_SEAT_CAPABILITY_KEYBOARD,
    WL_SEAT_CAPABILITY_POINTER, WL_SEAT_GET_KEYBOARD, WL_SEAT_GET_POINTER, WL_SEAT_MAX_VERSION,
    WL_SHM_CREATE_POOL, WL_SHM_POOL_CREATE_BUFFER, WL_SHM_POOL_DESTROY, WL_SHM_RELEASE,
    WL_SURFACE_ATTACH, WL_SURFACE_COMMIT, WL_SURFACE_DAMAGE, WL_SURFACE_DAMAGE_BUFFER,
    WL_SURFACE_DESTROY, WL_SURFACE_SET_BUFFER_SCALE, WP_CURSOR_SHAPE_DEFAULT,
    WP_CURSOR_SHAPE_DEV_DESTROY, WP_CURSOR_SHAPE_DEV_SET_SHAPE, WP_CURSOR_SHAPE_MGR_DESTROY,
    WP_CURSOR_SHAPE_MGR_GET_POINTER, WP_FRACTIONAL_SCALE_DESTROY, WP_FRACTIONAL_SCALE_MGR_DESTROY,
    WP_FRACTIONAL_SCALE_MGR_GET, WP_VIEWPORT_DESTROY, WP_VIEWPORT_SET_DESTINATION,
    WP_VIEWPORTER_DESTROY, WP_VIEWPORTER_GET_VIEWPORT, WlArgument, WlArray, WlBufferListener,
    WlDataDeviceListener, WlDataOfferListener, WlInterface, WlKeyboardListener, WlOutputListener,
    WlPointerListener, WlRegistryListener, WlSeatListener, WpFractionalScaleListener,
    XDG_SHELL_VERSION, XDG_SURFACE_ACK_CONFIGURE, XDG_SURFACE_DESTROY, XDG_SURFACE_GET_TOPLEVEL,
    XDG_SURFACE_SET_WINDOW_GEOMETRY, XDG_TOPLEVEL_DESTROY, XDG_TOPLEVEL_ICON_ADD_BUFFER,
    XDG_TOPLEVEL_ICON_DESTROY, XDG_TOPLEVEL_ICON_MGR_CREATE_ICON,
    XDG_TOPLEVEL_ICON_MGR_DESTROY, XDG_TOPLEVEL_ICON_MGR_SET_ICON, XDG_TOPLEVEL_SET_APP_ID,
    XDG_TOPLEVEL_SET_FULLSCREEN, XDG_TOPLEVEL_SET_TITLE, XDG_TOPLEVEL_STATE_FULLSCREEN,
    XDG_TOPLEVEL_UNSET_FULLSCREEN, XDG_WM_BASE_DESTROY, XDG_WM_BASE_GET_XDG_SURFACE,
    XDG_WM_BASE_PONG, XdgShellInterfaces, XdgSurfaceListener, XdgToplevelIconManagerListener,
    XdgToplevelListener, XdgWmBaseListener, ZWP_CONFINED_PTR_DESTROY, ZWP_LOCKED_PTR_DESTROY,
    ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT, ZWP_PTR_CONSTRAINTS_CONFINE_POINTER,
    ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT, ZWP_PTR_CONSTRAINTS_LOCK_POINTER, ZWP_REL_PTR_DESTROY,
    ZWP_REL_PTR_MGR_GET_RELATIVE_POINTER, ZwpConfinedPointerListener, ZwpLockedPointerListener,
    ZwpRelativePointerListener,
};
use linux_host::FileDescriptor;
use linux_host::platform::syscall::{
    MAP_SHARED, MFD_CLOEXEC, PROT_READ, PROT_WRITE, sys_close, sys_ftruncate, sys_memfd_create,
    sys_mmap, sys_munmap,
};
use windows_runtime::input::cursor_bitmap::{
    MAX_CURSOR_DIM, WL_SHM_FORMAT_ARGB8888, compute_cursor_logical_size,
};
use windows_runtime::input::input_fabric::{
    PointerConstraintMode, ScrollAxisInput, resolve_scroll_delta_120,
};

/// FractionalScale120 - Faktor skala permukaan Wayland sebagai pembilang atas penyebut tetap 120.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FractionalScale120(u32);

const _: () = assert!(core::mem::size_of::<FractionalScale120>() == 4);

impl FractionalScale120 {
    /// Skala 1:1 (100% = 120/120).
    pub const UNITY: Self = Self(120);

    /// from_raw_or_unity - Membungkus nilai `preferred_scale` dari compositor (nilai `0` fallback ke `UNITY`).
    pub const fn from_raw_or_unity(raw: u32) -> Self {
        if raw == 0 {
            Self::UNITY
        } else {
            Self(raw)
        }
    }

    /// from_integer_scale - Mengonversi `wl_output.scale` integer menjadi `FractionalScale120`.
    pub fn from_integer_scale(factor: i32) -> Self {
        if factor <= 0 {
            return Self::UNITY;
        }
        match u32::try_from(factor)
            .ok()
            .and_then(|v| v.checked_mul(120))
        {
            Some(raw) => Self(raw),
            None => Self::UNITY,
        }
    }

    /// raw - Mengembalikan pembilang skala mentah (penyebut selalu 120).
    pub const fn raw(self) -> u32 {
        self.0
    }
}

/// physical_to_logical_dim - Mengonversi dimensi piksel fisik ke ukuran logis Wayland (pembulatan setengah ke atas, minimal `1`).
///
/// # Parameters
/// - `phys`: Dimensi piksel fisik buffer guest.
/// - `scale`: Faktor skala permukaan (`scale.raw() / 120`).
///
/// # Returns
/// Dimensi logis dalam koordinat lokal permukaan (selalu `>= 1`).
pub fn physical_to_logical_dim(phys: i32, scale: FractionalScale120) -> i32 {
    if phys <= 0 {
        return 1;
    }
    let s = i64::from(scale.raw());
    let rounded = i64::from(phys)
        .checked_mul(120)
        .and_then(|v| v.checked_add(s / 2))
        .map_or_else(|| i64::from(phys), |v| v / s);
    i32::try_from(rounded.max(1)).unwrap_or(i32::MAX)
}

/// logical_coord_to_physical - Mengonversi koordinat pointer logis Wayland ke piksel fisik guest.
///
/// # Parameters
/// - `coord`: Koordinat lokal permukaan dari `wl_pointer` (satuan logis).
/// - `scale`: Faktor skala permukaan (`scale.raw() / 120`).
///
/// # Returns
/// Koordinat piksel fisik terdekat yang aman di dalam rentang `i32`.
pub fn logical_coord_to_physical(coord: f64, scale: FractionalScale120) -> i32 {
    if !coord.is_finite() {
        return 0;
    }
    let scaled = (coord * f64::from(scale.raw()) / 120.0).round();
    if scaled >= f64::from(i32::MAX) {
        i32::MAX
    } else if scaled <= f64::from(i32::MIN) {
        i32::MIN
    } else {
        scaled as i32
    }
}

/// effective_scale_120 - Mengembalikan skala efektif permukaan (`UNITY` bila `wp_viewport` tidak tersedia).
fn effective_scale_120(scale: FractionalScale120, viewport: *mut c_void) -> FractionalScale120 {
    if viewport.is_null() {
        FractionalScale120::UNITY
    } else {
        scale
    }
}

/// parse_toplevel_fullscreen_state - Membaca apakah `XDG_TOPLEVEL_STATE_FULLSCREEN` ada di `wl_array`.
fn parse_toplevel_fullscreen_state(states: *mut c_void) -> Option<bool> {
    if states.is_null() {
        return None;
    }
    // SAFETY: `states` dikirim oleh `libwayland-client` sebagai pointer `struct wl_array` valid.
    let arr = unsafe { &*states.cast::<WlArray>() };
    let size = usize::try_from(arr.size).ok()?;
    if size == 0 {
        return Some(false);
    }
    if arr.data.is_null() || size % core::mem::size_of::<u32>() != 0 {
        return None;
    }
    let count = size / core::mem::size_of::<u32>();
    // SAFETY: `arr.data` non-null dan memuat `count` elemen `u32` (4 byte, align 4 dari alokasi `wl_array`).
    let slice = unsafe { core::slice::from_raw_parts(arr.data.cast::<u32>(), count) };
    Some(slice.contains(&XDG_TOPLEVEL_STATE_FULLSCREEN))
}

fn should_be_fullscreen(phys_w: i32, phys_h: i32, out_w: i32, out_h: i32) -> bool {
    phys_w > 0 && phys_h > 0 && out_w > 0 && out_h > 0 && phys_w >= out_w && phys_h >= out_h
}

unsafe extern "C" {
    fn close(fd: c_int) -> c_int;
    fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    fn poll(fds: *mut linux_host::platform::syscall::PollFdLayout, nfds: usize, timeout: c_int) -> c_int;
}

/// WaylandInputEvent - Event input mentah dari `wl_keyboard` / `wl_pointer` versi <= 5.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum WaylandInputEvent {
    /// Penekanan atau pelepasan tombol keyboard evdev beserta hasil dekode UTF-32 XKB.
    Key {
        key: u32,
        pressed: bool,
        time_ms: u32,
        key_text: XkbKeyText,
    },
    /// Perubahan status modifier efektif dari `wl_keyboard.modifiers`.
    Modifiers {
        mods: ModifierFlags,
    },
    /// Gerakan pointer absolut dalam koordinat permukaan Wayland.
    PointerMotion {
        x: f64,
        y: f64,
        time_ms: u32,
    },
    /// Penekanan atau pelepasan tombol mouse evdev (`0x110` = BTN_LEFT, `0x111` = BTN_RIGHT).
    PointerButton {
        button: u32,
        pressed: bool,
        time_ms: u32,
    },
    /// Gulir sumbu vertikal/horizontal roda mouse (unit `WHEEL_DELTA = 120` per notch).
    PointerAxis {
        vertical_delta_120: i16,
        horizontal_delta_120: i16,
        time_ms: u32,
    },
    /// Delta gerak relatif tanpa akselerasi dari `zwp_relative_pointer_v1`.
    RelativeMotion {
        dx_unaccel: f64,
        dy_unaccel: f64,
        time_ms: u32,
    },
    /// Fokus keyboard meninggalkan permukaan (`wl_keyboard.leave`).
    FocusLost,
    /// Fokus keyboard kembali memasuki permukaan (`wl_keyboard.enter`).
    FocusGained,
    /// Pointer meninggalkan permukaan (`wl_pointer.leave`, tidak mereset tombol keyboard).
    PointerLeave,
}

type WlDisplayConnectFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
type WlDisplayDisconnectFn = unsafe extern "C" fn(*mut c_void);
type WlDisplayRoundtripFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type WlDisplayDispatchFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type WlDisplayDispatchPendingFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type WlDisplayFlushFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type WlDisplayGetFdFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type WlProxyMarshalArrayFlagsFn = unsafe extern "C" fn(
    *mut c_void,
    u32,
    *const WlInterface,
    u32,
    u32,
    *mut WlArgument,
) -> *mut c_void;
type WlProxyAddListenerFn =
    unsafe extern "C" fn(*mut c_void, *const *const c_void, *mut c_void) -> c_int;
type WlProxyDestroyFn = unsafe extern "C" fn(*mut c_void);
type WlProxyGetVersionFn = unsafe extern "C" fn(*mut c_void) -> u32;

struct WaylandLibrary {
    _lib: DynamicLibrary,
    display_connect: WlDisplayConnectFn,
    display_disconnect: WlDisplayDisconnectFn,
    display_roundtrip: WlDisplayRoundtripFn,
    display_dispatch: WlDisplayDispatchFn,
    display_dispatch_pending: WlDisplayDispatchPendingFn,
    display_flush: WlDisplayFlushFn,
    display_get_fd: WlDisplayGetFdFn,
    proxy_marshal_array_flags: WlProxyMarshalArrayFlagsFn,
    proxy_add_listener: WlProxyAddListenerFn,
    proxy_destroy: WlProxyDestroyFn,
    proxy_get_version: WlProxyGetVersionFn,
    registry_iface: *const WlInterface,
    compositor_iface: *const WlInterface,
    surface_iface: *const WlInterface,
    seat_iface: *const WlInterface,
    pointer_iface: *const WlInterface,
    keyboard_iface: *const WlInterface,
    output_iface: *const WlInterface,
    shm_iface: *const WlInterface,
    shm_pool_iface: *const WlInterface,
    buffer_iface: *const WlInterface,
    data_device_mgr_iface: *const WlInterface,
    data_device_iface: *const WlInterface,
    xdg: XdgShellInterfaces,
    unstable_ptr: UnstablePointerInterfaces,
    scaling: ScalingInterfaces,
    cursor_shape: CursorShapeInterfaces,
    toplevel_icon: ToplevelIconInterfaces,
}

// SAFETY: Seluruh pointer fungsi/interface berasal dari `libwayland-client.so.0` yang hidup `'static`.
unsafe impl Send for WaylandLibrary {}
// SAFETY: Seluruh pointer fungsi/interface bersifat immutable setelah `dlopen`.
unsafe impl Sync for WaylandLibrary {}

static WAYLAND_LIB: OnceLock<Result<&'static WaylandLibrary, String>> = OnceLock::new();

impl WaylandLibrary {
    fn get() -> Result<&'static Self, String> {
        match WAYLAND_LIB.get_or_init(|| Self::load().map(|lib| -> &'static Self { Box::leak(Box::new(lib)) })) {
            Ok(lib) => Ok(*lib),
            Err(err) => Err(err.clone()),
        }
    }

    fn load() -> Result<Self, String> {
        let lib = DynamicLibrary::open("libwayland-client.so.0")?;
        // SAFETY: Setiap simbol dicocokkan langsung dengan ABI `libwayland-client.so.0` x86-64.
        unsafe {
            let display_connect: WlDisplayConnectFn =
                core::mem::transmute(lib.symbol("wl_display_connect")?.as_ptr());
            let display_disconnect: WlDisplayDisconnectFn =
                core::mem::transmute(lib.symbol("wl_display_disconnect")?.as_ptr());
            let display_roundtrip: WlDisplayRoundtripFn =
                core::mem::transmute(lib.symbol("wl_display_roundtrip")?.as_ptr());
            let display_dispatch: WlDisplayDispatchFn =
                core::mem::transmute(lib.symbol("wl_display_dispatch")?.as_ptr());
            let display_dispatch_pending: WlDisplayDispatchPendingFn =
                core::mem::transmute(lib.symbol("wl_display_dispatch_pending")?.as_ptr());
            let display_flush: WlDisplayFlushFn =
                core::mem::transmute(lib.symbol("wl_display_flush")?.as_ptr());
            let display_get_fd: WlDisplayGetFdFn =
                core::mem::transmute(lib.symbol("wl_display_get_fd")?.as_ptr());
            let proxy_marshal_array_flags: WlProxyMarshalArrayFlagsFn =
                core::mem::transmute(lib.symbol("wl_proxy_marshal_array_flags")?.as_ptr());
            let proxy_add_listener: WlProxyAddListenerFn =
                core::mem::transmute(lib.symbol("wl_proxy_add_listener")?.as_ptr());
            let proxy_destroy: WlProxyDestroyFn =
                core::mem::transmute(lib.symbol("wl_proxy_destroy")?.as_ptr());
            let proxy_get_version: WlProxyGetVersionFn =
                core::mem::transmute(lib.symbol("wl_proxy_get_version")?.as_ptr());

            let registry_iface = lib.symbol("wl_registry_interface")?.as_ptr().cast();
            let compositor_iface = lib.symbol("wl_compositor_interface")?.as_ptr().cast();
            let surface_iface = lib.symbol("wl_surface_interface")?.as_ptr().cast();
            let seat_iface = lib.symbol("wl_seat_interface")?.as_ptr().cast();
            let pointer_iface = lib.symbol("wl_pointer_interface")?.as_ptr().cast();
            let keyboard_iface = lib.symbol("wl_keyboard_interface")?.as_ptr().cast();
            let output_iface = lib.symbol("wl_output_interface")?.as_ptr().cast();
            let shm_iface = lib
                .symbol("wl_shm_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let shm_pool_iface = lib
                .symbol("wl_shm_pool_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let buffer_iface = lib
                .symbol("wl_buffer_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let data_device_mgr_iface = lib
                .symbol("wl_data_device_manager_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let data_device_iface = lib
                .symbol("wl_data_device_interface")
                .map_or(core::ptr::null(), |s| s.as_ptr().cast());
            let xdg = XdgShellInterfaces::init(surface_iface, seat_iface, output_iface);
            let unstable_ptr = UnstablePointerInterfaces::init(surface_iface, pointer_iface);
            let scaling = ScalingInterfaces::init(surface_iface);
            let cursor_shape = CursorShapeInterfaces::init(pointer_iface);
            let toplevel_icon = ToplevelIconInterfaces::init(xdg.toplevel, buffer_iface);

            Ok(Self {
                _lib: lib,
                display_connect,
                display_disconnect,
                display_roundtrip,
                display_dispatch,
                display_dispatch_pending,
                display_flush,
                display_get_fd,
                proxy_marshal_array_flags,
                proxy_add_listener,
                proxy_destroy,
                proxy_get_version,
                registry_iface,
                compositor_iface,
                surface_iface,
                seat_iface,
                pointer_iface,
                keyboard_iface,
                output_iface,
                shm_iface,
                shm_pool_iface,
                buffer_iface,
                data_device_mgr_iface,
                data_device_iface,
                xdg,
                unstable_ptr,
                scaling,
                cursor_shape,
                toplevel_icon,
            })
        }
    }
}

#[derive(Clone, Copy)]
struct PendingDataOffer {
    offer: *mut c_void,
    mime_rank: u8,
    mime: Option<&'static CStr>,
}

/// Kapasitas maksimum cache kursor hardware `wl_shm` (16-slot LRU berbasis hash FNV-1a).
pub const CURSOR_CACHE_CAPACITY: usize = 16;

struct CursorLruEntry<T> {
    hash: u64,
    width: u32,
    height: u32,
    last_used_seq: u64,
    payload: T,
}

struct CursorLruTable<T> {
    capacity: usize,
    seq: u64,
    entries: Vec<CursorLruEntry<T>>,
}

impl<T> CursorLruTable<T> {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            seq: 0,
            entries: Vec::with_capacity(capacity.max(1)),
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    fn get_hit_mut(&mut self, hash: u64, width: u32, height: u32) -> Option<&mut T> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.hash == hash && e.width == width && e.height == height)?;
        let seq = self.next_seq();
        let entry = self.entries.get_mut(pos)?;
        entry.last_used_seq = seq;
        Some(&mut entry.payload)
    }

    fn insert(
        &mut self,
        hash: u64,
        width: u32,
        height: u32,
        payload: T,
        is_in_use: impl Fn(&T) -> bool,
    ) -> Option<T> {
        let mut evicted = None;
        if self.entries.len() >= self.capacity {
            // Utamakan eviksi entri yang tidak lagi dipegang compositor (`!in_use`).
            let victim = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !is_in_use(&e.payload))
                .min_by_key(|(_, e)| e.last_used_seq)
                .map(|(i, _)| i)
                .or_else(|| {
                    self.entries
                        .iter()
                        .enumerate()
                        .min_by_key(|(_, e)| e.last_used_seq)
                        .map(|(i, _)| i)
                });
            if let Some(idx) = victim {
                evicted = Some(self.entries.swap_remove(idx).payload);
            }
        }
        let seq = self.next_seq();
        self.entries.push(CursorLruEntry {
            hash,
            width,
            height,
            last_used_seq: seq,
            payload,
        });
        evicted
    }

    fn drain_all(&mut self) -> Vec<T> {
        self.entries.drain(..).map(|e| e.payload).collect()
    }
}

struct CursorShmBacking {
    fd: FileDescriptor,
    mmap_ptr: NonNull<u8>,
    mmap_len: NonZeroUsize,
}

impl CursorShmBacking {
    fn create(pixels_argb8888: &[u8]) -> Option<Self> {
        let len = NonZeroUsize::new(pixels_argb8888.len())?;
        let fd = sys_memfd_create(b"cursor-shm\0", MFD_CLOEXEC).ok()?;
        let len_i64 = match i64::try_from(len.get()) {
            Ok(n) => n,
            Err(_) => {
                let _ = sys_close(fd);
                return None;
            }
        };
        if sys_ftruncate(fd, len_i64).is_err() {
            let _ = sys_close(fd);
            return None;
        }
        let ptr = match sys_mmap(None, len, PROT_READ | PROT_WRITE, MAP_SHARED, Some(fd), 0) {
            Ok(p) => p,
            Err(_) => {
                let _ = sys_close(fd);
                return None;
            }
        };
        // SAFETY: `ptr` adalah pemetaan `MAP_SHARED` writable sebesar `len.get() == pixels_argb8888.len()`.
        unsafe {
            core::ptr::copy_nonoverlapping(pixels_argb8888.as_ptr(), ptr.as_ptr(), len.get());
        }
        Some(Self {
            fd,
            mmap_ptr: ptr,
            mmap_len: len,
        })
    }
}

impl Drop for CursorShmBacking {
    fn drop(&mut self) {
        let _ = sys_munmap(self.mmap_ptr, self.mmap_len);
        let _ = sys_close(self.fd);
    }
}

struct CursorShmEntry {
    _backing: CursorShmBacking,
    pool: *mut c_void,
    buffer: *mut c_void,
    in_use: Box<AtomicBool>,
}

unsafe extern "C" fn on_cursor_buffer_release(data: *mut c_void, _buf: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<AtomicBool>` milik `CursorShmEntry` yang hidup selama `wl_buffer` aktif.
        let flag = unsafe { &*data.cast::<AtomicBool>() };
        flag.store(false, Ordering::Release);
    }
}

static CURSOR_BUFFER_LISTENER: WlBufferListener = WlBufferListener {
    release: on_cursor_buffer_release,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CursorCommitPlan {
    logical_w: i32,
    logical_h: i32,
    hotspot_x: i32,
    hotspot_y: i32,
    use_viewporter: bool,
    buffer_scale: i32,
}

fn plan_cursor_commit(
    phys_w: u32,
    phys_h: u32,
    hx: u32,
    hy: u32,
    scale_120: u32,
    has_viewporter: bool,
) -> CursorCommitPlan {
    if has_viewporter {
        let (lw, lh, lhx, lhy) = compute_cursor_logical_size(phys_w, phys_h, hx, hy, scale_120);
        CursorCommitPlan {
            logical_w: lw,
            logical_h: lh,
            hotspot_x: lhx,
            hotspot_y: lhy,
            use_viewporter: true,
            buffer_scale: 1,
        }
    } else {
        CursorCommitPlan {
            logical_w: i32::try_from(phys_w.max(1)).unwrap_or(1),
            logical_h: i32::try_from(phys_h.max(1)).unwrap_or(1),
            hotspot_x: i32::try_from(hx.min(phys_w.saturating_sub(1))).unwrap_or(0),
            hotspot_y: i32::try_from(hy.min(phys_h.saturating_sub(1))).unwrap_or(0),
            use_viewporter: false,
            buffer_scale: 1,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct ActiveCustomCursorState {
    buffer: *mut c_void,
    phys_w: u32,
    phys_h: u32,
    hotspot_x: u32,
    hotspot_y: u32,
    scale_120: u32,
}

struct RegistryGlobals {
    proxy_marshal_array_flags: WlProxyMarshalArrayFlagsFn,
    proxy_add_listener: WlProxyAddListenerFn,
    proxy_get_version: WlProxyGetVersionFn,
    compositor_iface: *const WlInterface,
    seat_iface: *const WlInterface,
    pointer_iface: *const WlInterface,
    keyboard_iface: *const WlInterface,
    output_iface: *const WlInterface,
    shm_iface: *const WlInterface,
    shm_pool_iface: *const WlInterface,
    buffer_iface: *const WlInterface,
    data_device_mgr_iface: *const WlInterface,
    data_device_iface: *const WlInterface,
    xdg_wm_base_iface: *const WlInterface,
    rel_ptr_mgr_iface: *const WlInterface,
    ptr_constraints_iface: *const WlInterface,
    viewporter_iface: *const WlInterface,
    fractional_scale_mgr_iface: *const WlInterface,
    cursor_shape_mgr_iface: *const WlInterface,
    cursor_shape_dev_iface: *const WlInterface,
    toplevel_icon_mgr_iface: *const WlInterface,
    compositor: *mut c_void,
    shm: *mut c_void,
    wm_base: *mut c_void,
    seat: *mut c_void,
    pointer: *mut c_void,
    keyboard: *mut c_void,
    output: *mut c_void,
    cursor_surface: *mut c_void,
    cursor_viewport: *mut c_void,
    cursor_cache: CursorLruTable<CursorShmEntry>,
    active_custom_cursor: Option<ActiveCustomCursorState>,
    active_cursor_shape: u32,
    last_attached_was_custom: bool,
    data_device_manager: *mut c_void,
    data_device: *mut c_void,
    pending_offers: Vec<PendingDataOffer>,
    selection_offer: *mut c_void,
    selection_mime: Option<&'static CStr>,
    selection_dirty: bool,
    relative_pointer_manager: *mut c_void,
    pointer_constraints: *mut c_void,
    viewporter: *mut c_void,
    fractional_scale_manager: *mut c_void,
    cursor_shape_manager: *mut c_void,
    cursor_shape_device: *mut c_void,
    toplevel_icon_manager: *mut c_void,
    relative_pointer: *mut c_void,
    locked_pointer: *mut c_void,
    locked_surface: *mut c_void,
    confined_pointer: *mut c_void,
    confined_surface: *mut c_void,
    pointer_version: u32,
    pending_frame: PendingPointerFrame,
    pointer_locked: bool,
    pointer_confined: bool,
    pointer_inside: bool,
    pointer_enter_serial: u32,
    cursor_hidden: bool,
    output_width: i32,
    output_height: i32,
    output_scale: i32,
    seat_capabilities: u32,
    xkb: XkbKeymapState,
    input_events: Vec<WaylandInputEvent>,
    last_motion_time: u32,
    disconnected: bool,
}

unsafe extern "C" fn on_output_geometry(
    _data: *mut c_void,
    _output: *mut c_void,
    _x: i32,
    _y: i32,
    _phys_w: i32,
    _phys_h: i32,
    _subpixel: i32,
    _make: *const c_char,
    _model: *const c_char,
    _transform: i32,
) {
}

unsafe extern "C" fn on_output_mode(
    data: *mut c_void,
    _output: *mut c_void,
    flags: u32,
    width: i32,
    height: i32,
    _refresh: i32,
) {
    // WL_OUTPUT_MODE_CURRENT = 1.
    if (flags & 1) != 0 && !data.is_null() && width > 0 && height > 0 {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` yang tetap hidup selama `WaylandConnection`.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.output_width = width;
        globals.output_height = height;
    }
}

unsafe extern "C" fn on_output_done(_data: *mut c_void, _output: *mut c_void) {}
unsafe extern "C" fn on_output_scale(data: *mut c_void, _output: *mut c_void, factor: i32) {
    if !data.is_null() && factor > 0 {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` yang tetap hidup selama `WaylandConnection`.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.output_scale = factor;
    }
}
unsafe extern "C" fn on_output_name(
    _data: *mut c_void,
    _output: *mut c_void,
    _name: *const c_char,
) {
}
unsafe extern "C" fn on_output_description(
    _data: *mut c_void,
    _output: *mut c_void,
    _desc: *const c_char,
) {
}

static OUTPUT_LISTENER: WlOutputListener = WlOutputListener {
    geometry: on_output_geometry,
    mode: on_output_mode,
    done: on_output_done,
    scale: on_output_scale,
    name: on_output_name,
    description: on_output_description,
};

fn ensure_cursor_shape_device(globals: &mut RegistryGlobals) {
    if !globals.cursor_shape_device.is_null()
        || globals.cursor_shape_manager.is_null()
        || globals.pointer.is_null()
        || globals.cursor_shape_dev_iface.is_null()
    {
        return;
    }
    let mut args = [
        WlArgument {
            o: core::ptr::null_mut(),
        },
        WlArgument { o: globals.pointer },
    ];
    // SAFETY: `wp_cursor_shape_manager_v1.get_pointer` signature `"no"` (opcode 1).
    let dev = unsafe {
        (globals.proxy_marshal_array_flags)(
            globals.cursor_shape_manager,
            WP_CURSOR_SHAPE_MGR_GET_POINTER,
            globals.cursor_shape_dev_iface,
            1,
            0,
            args.as_mut_ptr(),
        )
    };
    if !dev.is_null() {
        globals.cursor_shape_device = dev;
    }
}

fn destroy_cursor_shm_entry(globals: &RegistryGlobals, entry: CursorShmEntry) {
    // SAFETY: `wl_buffer.destroy` dihancurkan sebelum `wl_shm_pool.destroy` dan sebelum
    // `Box<AtomicBool>` serta `CursorShmBacking` (`munmap` + `close`) di-drop.
    unsafe {
        if !entry.buffer.is_null() {
            let _ = (globals.proxy_marshal_array_flags)(
                entry.buffer,
                WL_BUFFER_DESTROY,
                core::ptr::null(),
                1,
                WL_MARSHAL_FLAG_DESTROY,
                core::ptr::null_mut(),
            );
        }
        if !entry.pool.is_null() {
            let _ = (globals.proxy_marshal_array_flags)(
                entry.pool,
                WL_SHM_POOL_DESTROY,
                core::ptr::null(),
                1,
                WL_MARSHAL_FLAG_DESTROY,
                core::ptr::null_mut(),
            );
        }
    }
    drop(entry);
}

fn ensure_cursor_surface_with_iface(
    globals: &mut RegistryGlobals,
    surface_iface: *const WlInterface,
) {
    if globals.cursor_surface.is_null()
        && !globals.compositor.is_null()
        && !surface_iface.is_null()
    {
        let mut args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `wl_compositor.create_surface` opcode 0 signature `"n"`.
        let surf = unsafe {
            let comp_ver = (globals.proxy_get_version)(globals.compositor);
            (globals.proxy_marshal_array_flags)(
                globals.compositor,
                WL_COMPOSITOR_CREATE_SURFACE,
                surface_iface,
                comp_ver,
                0,
                args.as_mut_ptr(),
            )
        };
        if !surf.is_null() {
            globals.cursor_surface = surf;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum VisibleCursorAction {
    AttachCustom,
    SetSystemShape,
    ClearToNull,
    NoOp,
}

fn plan_visible_cursor_action(
    has_custom: bool,
    has_cursor_shape_dev: bool,
    last_attached_was_custom: bool,
) -> VisibleCursorAction {
    if has_custom {
        VisibleCursorAction::AttachCustom
    } else if has_cursor_shape_dev {
        VisibleCursorAction::SetSystemShape
    } else if last_attached_was_custom {
        VisibleCursorAction::ClearToNull
    } else {
        VisibleCursorAction::NoOp
    }
}

fn apply_active_custom_cursor(globals: &RegistryGlobals, active: ActiveCustomCursorState) -> bool {
    if globals.pointer.is_null()
        || !globals.pointer_inside
        || globals.cursor_surface.is_null()
        || active.buffer.is_null()
    {
        return false;
    }
    let has_vp = !globals.cursor_viewport.is_null();
    let plan = plan_cursor_commit(
        active.phys_w,
        active.phys_h,
        active.hotspot_x,
        active.hotspot_y,
        active.scale_120,
        has_vp,
    );
    // SAFETY: Seluruh proxy (`cursor_surface`, `active.buffer`, `pointer`) telah dicek non-null.
    unsafe {
        let surf_ver = (globals.proxy_get_version)(globals.cursor_surface);
        let mut attach_args = [
            WlArgument { o: active.buffer },
            WlArgument { i: 0 },
            WlArgument { i: 0 },
        ];
        let _ = (globals.proxy_marshal_array_flags)(
            globals.cursor_surface,
            WL_SURFACE_ATTACH,
            core::ptr::null(),
            surf_ver,
            0,
            attach_args.as_mut_ptr(),
        );
        if surf_ver >= 4 {
            let mut dmg_args = [
                WlArgument { i: 0 },
                WlArgument { i: 0 },
                WlArgument {
                    i: i32::try_from(active.phys_w).unwrap_or(1),
                },
                WlArgument {
                    i: i32::try_from(active.phys_h).unwrap_or(1),
                },
            ];
            let _ = (globals.proxy_marshal_array_flags)(
                globals.cursor_surface,
                WL_SURFACE_DAMAGE_BUFFER,
                core::ptr::null(),
                surf_ver,
                0,
                dmg_args.as_mut_ptr(),
            );
        } else {
            let mut dmg_args = [
                WlArgument { i: 0 },
                WlArgument { i: 0 },
                WlArgument { i: plan.logical_w },
                WlArgument { i: plan.logical_h },
            ];
            let _ = (globals.proxy_marshal_array_flags)(
                globals.cursor_surface,
                WL_SURFACE_DAMAGE,
                core::ptr::null(),
                surf_ver,
                0,
                dmg_args.as_mut_ptr(),
            );
        }
        if plan.use_viewporter {
            let mut dst_args = [
                WlArgument { i: plan.logical_w },
                WlArgument { i: plan.logical_h },
            ];
            let _ = (globals.proxy_marshal_array_flags)(
                globals.cursor_viewport,
                WP_VIEWPORT_SET_DESTINATION,
                core::ptr::null(),
                1,
                0,
                dst_args.as_mut_ptr(),
            );
        } else if surf_ver >= 3 {
            let mut scale_args = [WlArgument {
                i: plan.buffer_scale,
            }];
            let _ = (globals.proxy_marshal_array_flags)(
                globals.cursor_surface,
                WL_SURFACE_SET_BUFFER_SCALE,
                core::ptr::null(),
                surf_ver,
                0,
                scale_args.as_mut_ptr(),
            );
        }
        let _ = (globals.proxy_marshal_array_flags)(
            globals.cursor_surface,
            WL_SURFACE_COMMIT,
            core::ptr::null(),
            surf_ver,
            0,
            core::ptr::null_mut(),
        );
        let ptr_ver = (globals.proxy_get_version)(globals.pointer);
        let mut cursor_args = [
            WlArgument {
                u: globals.pointer_enter_serial,
            },
            WlArgument {
                o: globals.cursor_surface,
            },
            WlArgument { i: plan.hotspot_x },
            WlArgument { i: plan.hotspot_y },
        ];
        let _ = (globals.proxy_marshal_array_flags)(
            globals.pointer,
            WL_POINTER_SET_CURSOR,
            core::ptr::null(),
            ptr_ver,
            0,
            cursor_args.as_mut_ptr(),
        );
    }
    true
}

fn apply_wayland_cursor_visibility(globals: &mut RegistryGlobals) {
    if globals.pointer.is_null() || !globals.pointer_inside {
        return;
    }
    let send_null_cursor = |g: &RegistryGlobals| {
        let mut args = [
            WlArgument {
                u: g.pointer_enter_serial,
            },
            WlArgument {
                o: core::ptr::null_mut(),
            },
            WlArgument { i: 0 },
            WlArgument { i: 0 },
        ];
        // SAFETY: `wl_pointer.set_cursor(serial, NULL, 0, 0)` sesuai `wayland.xml`.
        unsafe {
            let ptr_ver = (g.proxy_get_version)(g.pointer);
            let _ = (g.proxy_marshal_array_flags)(
                g.pointer,
                WL_POINTER_SET_CURSOR,
                core::ptr::null(),
                ptr_ver,
                0,
                args.as_mut_ptr(),
            );
        }
    };
    if globals.cursor_hidden {
        send_null_cursor(globals);
        globals.last_attached_was_custom = false;
        return;
    }
    match plan_visible_cursor_action(
        globals.active_custom_cursor.is_some(),
        !globals.cursor_shape_device.is_null(),
        globals.last_attached_was_custom,
    ) {
        VisibleCursorAction::AttachCustom => {
            if let Some(active) = globals.active_custom_cursor
                && apply_active_custom_cursor(globals, active)
            {
                globals.last_attached_was_custom = true;
                for entry in &globals.cursor_cache.entries {
                    if entry.payload.buffer == active.buffer {
                        entry.payload.in_use.store(true, Ordering::Release);
                        break;
                    }
                }
            }
        }
        VisibleCursorAction::SetSystemShape => {
            let shape = if globals.active_cursor_shape == 0 {
                WP_CURSOR_SHAPE_DEFAULT
            } else {
                globals.active_cursor_shape
            };
            let mut args = [
                WlArgument {
                    u: globals.pointer_enter_serial,
                },
                WlArgument { u: shape },
            ];
            // SAFETY: `wp_cursor_shape_device_v1.set_shape(serial, shape)` memulihkan kursor sistem aktif.
            unsafe {
                let _ = (globals.proxy_marshal_array_flags)(
                    globals.cursor_shape_device,
                    WP_CURSOR_SHAPE_DEV_SET_SHAPE,
                    core::ptr::null(),
                    1,
                    0,
                    args.as_mut_ptr(),
                );
            }
            globals.last_attached_was_custom = false;
        }
        VisibleCursorAction::ClearToNull => {
            send_null_cursor(globals);
            globals.last_attached_was_custom = false;
        }
        VisibleCursorAction::NoOp => {}
    }
}

unsafe extern "C" fn on_ptr_enter(
    data: *mut c_void,
    _ptr: *mut c_void,
    serial: u32,
    _surf: *mut c_void,
    sx: i32,
    sy: i32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_enter_serial = serial;
        globals.pointer_inside = true;
        apply_wayland_cursor_visibility(globals);
        let ev = WaylandInputEvent::PointerMotion {
            x: f64::from(sx) / 256.0,
            y: f64::from(sy) / 256.0,
            time_ms: globals.last_motion_time,
        };
        globals
            .pending_frame
            .push_event(ev, globals.pointer_version, &mut globals.input_events);
    }
}
unsafe extern "C" fn on_ptr_leave(
    data: *mut c_void,
    _ptr: *mut c_void,
    _serial: u32,
    _surf: *mut c_void,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_inside = false;
        globals.pending_frame.push_event(
            WaylandInputEvent::PointerLeave,
            globals.pointer_version,
            &mut globals.input_events,
        );
    }
}
unsafe extern "C" fn on_ptr_motion(
    data: *mut c_void,
    _ptr: *mut c_void,
    time_ms: u32,
    sx: i32,
    sy: i32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.last_motion_time = time_ms;
        let ev = WaylandInputEvent::PointerMotion {
            x: f64::from(sx) / 256.0,
            y: f64::from(sy) / 256.0,
            time_ms,
        };
        globals
            .pending_frame
            .push_event(ev, globals.pointer_version, &mut globals.input_events);
    }
}
unsafe extern "C" fn on_ptr_button(
    data: *mut c_void,
    _ptr: *mut c_void,
    _serial: u32,
    time_ms: u32,
    button: u32,
    state: u32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        let ev = WaylandInputEvent::PointerButton {
            button,
            pressed: state != 0,
            time_ms,
        };
        globals
            .pending_frame
            .push_event(ev, globals.pointer_version, &mut globals.input_events);
    }
}
#[derive(Clone, Copy, Debug)]
enum PendingPointerItem {
    Event(WaylandInputEvent),
    AxisMarker,
}

#[derive(Clone, Debug, Default)]
struct PendingPointerFrame {
    has_axis: bool,
    axis_time_ms: u32,
    vertical: ScrollAxisInput,
    horizontal: ScrollAxisInput,
    ordered: Vec<PendingPointerItem>,
}

impl PendingPointerFrame {
    fn mark_axis(&mut self) {
        if !self.has_axis {
            self.has_axis = true;
            self.ordered.push(PendingPointerItem::AxisMarker);
        }
    }

    fn push_event(
        &mut self,
        ev: WaylandInputEvent,
        pointer_version: u32,
        out: &mut Vec<WaylandInputEvent>,
    ) {
        if pointer_version < 5 {
            out.push(ev);
        } else {
            self.ordered.push(PendingPointerItem::Event(ev));
        }
    }

    fn flush_into(&mut self, events: &mut Vec<WaylandInputEvent>) {
        if self.ordered.is_empty() && !self.has_axis {
            return;
        }
        let v120 = resolve_scroll_delta_120(self.vertical, true);
        let h120 = resolve_scroll_delta_120(self.horizontal, false);
        let time_ms = self.axis_time_ms;
        let ordered = core::mem::take(&mut self.ordered);
        self.has_axis = false;
        self.axis_time_ms = 0;
        self.vertical = ScrollAxisInput::default();
        self.horizontal = ScrollAxisInput::default();
        for item in ordered {
            match item {
                PendingPointerItem::Event(ev) => events.push(ev),
                PendingPointerItem::AxisMarker => {
                    if v120 != 0 || h120 != 0 {
                        events.push(WaylandInputEvent::PointerAxis {
                            vertical_delta_120: v120,
                            horizontal_delta_120: h120,
                            time_ms,
                        });
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActiveConstraint {
    None,
    Confined(*mut c_void),
    Locked(*mut c_void),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ConstraintTransitionPlan {
    destroy_existing: bool,
    send_position_hint: bool,
    create_new: bool,
}

fn plan_constraint_transition(
    current: ActiveConstraint,
    desired: ActiveConstraint,
) -> ConstraintTransitionPlan {
    if current == desired {
        return ConstraintTransitionPlan {
            destroy_existing: false,
            send_position_hint: false,
            create_new: false,
        };
    }
    ConstraintTransitionPlan {
        destroy_existing: !matches!(current, ActiveConstraint::None),
        send_position_hint: matches!(current, ActiveConstraint::Locked(_)),
        create_new: !matches!(desired, ActiveConstraint::None),
    }
}

fn double_to_wl_fixed(val: f64) -> i32 {
    if !val.is_finite() {
        return 0;
    }
    (val * 256.0).round() as i32
}

unsafe extern "C" fn on_ptr_axis(
    data: *mut c_void,
    _ptr: *mut c_void,
    time_ms: u32,
    axis: u32,
    value: i32,
) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    let delta = f64::from(value) / 256.0;
    globals.pending_frame.mark_axis();
    globals.pending_frame.axis_time_ms = time_ms;
    match axis {
        0 => globals.pending_frame.vertical.continuous = Some(delta),
        1 => globals.pending_frame.horizontal.continuous = Some(delta),
        _ => return,
    }
    if globals.pointer_version < 5 {
        globals.pending_frame.flush_into(&mut globals.input_events);
    }
}
unsafe extern "C" fn on_ptr_frame(data: *mut c_void, _ptr: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pending_frame.flush_into(&mut globals.input_events);
    }
}
unsafe extern "C" fn on_ptr_axis_source(_data: *mut c_void, _ptr: *mut c_void, _src: u32) {}
unsafe extern "C" fn on_ptr_axis_stop(_data: *mut c_void, _ptr: *mut c_void, _t: u32, _a: u32) {}
unsafe extern "C" fn on_ptr_axis_discrete(
    data: *mut c_void,
    _ptr: *mut c_void,
    axis: u32,
    discrete: i32,
) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    globals.pending_frame.mark_axis();
    match axis {
        0 => globals.pending_frame.vertical.discrete = Some(discrete),
        1 => globals.pending_frame.horizontal.discrete = Some(discrete),
        _ => {}
    }
}
unsafe extern "C" fn on_ptr_axis_value120(
    data: *mut c_void,
    _ptr: *mut c_void,
    axis: u32,
    value120: i32,
) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    globals.pending_frame.mark_axis();
    match axis {
        0 => globals.pending_frame.vertical.value120 = Some(value120),
        1 => globals.pending_frame.horizontal.value120 = Some(value120),
        _ => {}
    }
}

static POINTER_LISTENER: WlPointerListener = WlPointerListener {
    enter: on_ptr_enter,
    leave: on_ptr_leave,
    motion: on_ptr_motion,
    button: on_ptr_button,
    axis: on_ptr_axis,
    frame: on_ptr_frame,
    axis_source: on_ptr_axis_source,
    axis_stop: on_ptr_axis_stop,
    axis_discrete: on_ptr_axis_discrete,
    axis_value120: on_ptr_axis_value120,
};

unsafe extern "C" fn on_kbd_keymap(
    data: *mut c_void,
    _kbd: *mut c_void,
    format: u32,
    fd: c_int,
    size: u32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif;
        // `load_keymap_from_fd` selalu menutup `fd >= 0` pada semua jalur.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        let _ = globals.xkb.load_keymap_from_fd(format, fd, size);
    } else if fd >= 0 {
        // SAFETY: Compositor menyerahkan kepemilikan `fd` keymap ke klien untuk ditutup.
        let _ = unsafe { close(fd) };
    }
}
unsafe extern "C" fn on_kbd_enter(
    data: *mut c_void,
    _kbd: *mut c_void,
    _serial: u32,
    _surf: *mut c_void,
    _keys: *mut c_void,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.input_events.push(WaylandInputEvent::FocusGained);
    }
}
unsafe extern "C" fn on_kbd_leave(
    data: *mut c_void,
    _kbd: *mut c_void,
    _serial: u32,
    _surf: *mut c_void,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.input_events.push(WaylandInputEvent::FocusLost);
    }
}
unsafe extern "C" fn on_kbd_key(
    data: *mut c_void,
    _kbd: *mut c_void,
    _serial: u32,
    time_ms: u32,
    key: u32,
    state: u32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        let pressed = state != 0;
        let key_text = if pressed {
            globals.xkb.translate_key_text(key)
        } else {
            XkbKeyText::NoChar
        };
        globals.input_events.push(WaylandInputEvent::Key {
            key,
            pressed,
            time_ms,
            key_text,
        });
    }
}
unsafe extern "C" fn on_kbd_modifiers(
    data: *mut c_void,
    _kbd: *mut c_void,
    _serial: u32,
    depressed: u32,
    latched: u32,
    locked: u32,
    group: u32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        let mods = globals.xkb.update_modifiers(depressed, latched, locked, group);
        globals
            .input_events
            .push(WaylandInputEvent::Modifiers { mods });
    }
}
unsafe extern "C" fn on_kbd_repeat_info(_data: *mut c_void, _kbd: *mut c_void, _rate: i32, _delay: i32) {}

static KEYBOARD_LISTENER: WlKeyboardListener = WlKeyboardListener {
    keymap: on_kbd_keymap,
    enter: on_kbd_enter,
    leave: on_kbd_leave,
    key: on_kbd_key,
    modifiers: on_kbd_modifiers,
    repeat_info: on_kbd_repeat_info,
};

unsafe extern "C" fn on_seat_capabilities(data: *mut c_void, seat: *mut c_void, caps: u32) {
    if data.is_null() || seat.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    globals.seat_capabilities = caps;
    // SAFETY: `seat` valid dan versi telah di-clamp <= `WL_SEAT_MAX_VERSION`.
    let seat_ver = unsafe { (globals.proxy_get_version)(seat) }.min(WL_SEAT_MAX_VERSION);
    if (caps & WL_SEAT_CAPABILITY_POINTER) != 0 && globals.pointer.is_null() {
        let mut args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `wl_seat.get_pointer` signature `"n"` (opcode 0).
        let ptr = unsafe {
            (globals.proxy_marshal_array_flags)(
                seat,
                WL_SEAT_GET_POINTER,
                globals.pointer_iface,
                seat_ver,
                0,
                args.as_mut_ptr(),
            )
        };
        if !ptr.is_null() {
            // SAFETY: `POINTER_LISTENER` statis dan cocok dengan versi <= 8.
            let _ = unsafe {
                (globals.proxy_add_listener)(
                    ptr,
                    core::ptr::from_ref(&POINTER_LISTENER).cast(),
                    data,
                )
            };
            globals.pointer = ptr;
            globals.pointer_version = seat_ver;
            ensure_cursor_shape_device(globals);
        }
    }
    if (caps & WL_SEAT_CAPABILITY_KEYBOARD) != 0 && globals.keyboard.is_null() {
        let mut args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `wl_seat.get_keyboard` signature `"n"` (opcode 1).
        let kbd = unsafe {
            (globals.proxy_marshal_array_flags)(
                seat,
                WL_SEAT_GET_KEYBOARD,
                globals.keyboard_iface,
                seat_ver,
                0,
                args.as_mut_ptr(),
            )
        };
        if !kbd.is_null() {
            // SAFETY: `KEYBOARD_LISTENER` statis dan cocok dengan versi <= 5.
            let _ = unsafe {
                (globals.proxy_add_listener)(
                    kbd,
                    core::ptr::from_ref(&KEYBOARD_LISTENER).cast(),
                    data,
                )
            };
            globals.keyboard = kbd;
        }
    }
}

unsafe extern "C" fn on_seat_name(_data: *mut c_void, _seat: *mut c_void, _name: *const c_char) {}

static SEAT_LISTENER: WlSeatListener = WlSeatListener {
    capabilities: on_seat_capabilities,
    name: on_seat_name,
};

unsafe extern "C" fn on_wm_base_ping(data: *mut c_void, wm_base: *mut c_void, serial: u32) {
    if data.is_null() || wm_base.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &*data.cast::<RegistryGlobals>() };
    let mut args = [WlArgument { u: serial }];
    // SAFETY: `xdg_wm_base.pong` memiliki signature `"u"` (opcode 3).
    let version = unsafe { (globals.proxy_get_version)(wm_base) };
    // SAFETY: `args` berisi tepat satu `u32` sesuai XML `xdg_wm_base.pong`.
    let _ = unsafe {
        (globals.proxy_marshal_array_flags)(
            wm_base,
            XDG_WM_BASE_PONG,
            core::ptr::null(),
            version,
            0,
            args.as_mut_ptr(),
        )
    };
}

static WM_BASE_LISTENER: XdgWmBaseListener = XdgWmBaseListener {
    ping: on_wm_base_ping,
};

unsafe extern "C" fn on_relative_motion(
    data: *mut c_void,
    _rel_ptr: *mut c_void,
    _utime_hi: u32,
    utime_lo: u32,
    _dx: i32,
    _dy: i32,
    dx_unaccel: i32,
    dy_unaccel: i32,
) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.input_events.push(WaylandInputEvent::RelativeMotion {
            dx_unaccel: f64::from(dx_unaccel) / 256.0,
            dy_unaccel: f64::from(dy_unaccel) / 256.0,
            time_ms: utime_lo / 1000,
        });
    }
}

static RELATIVE_POINTER_LISTENER: ZwpRelativePointerListener = ZwpRelativePointerListener {
    relative_motion: on_relative_motion,
};

unsafe extern "C" fn on_locked_pointer_locked(data: *mut c_void, _lp: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_locked = true;
        apply_wayland_cursor_visibility(globals);
    }
}

unsafe extern "C" fn on_locked_pointer_unlocked(data: *mut c_void, _lp: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_locked = false;
    }
}

static LOCKED_POINTER_LISTENER: ZwpLockedPointerListener = ZwpLockedPointerListener {
    locked: on_locked_pointer_locked,
    unlocked: on_locked_pointer_unlocked,
};

unsafe extern "C" fn on_confined_pointer_confined(data: *mut c_void, _cp: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_confined = true;
    }
}

unsafe extern "C" fn on_confined_pointer_unconfined(data: *mut c_void, _cp: *mut c_void) {
    if !data.is_null() {
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
        let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
        globals.pointer_confined = false;
    }
}

static CONFINED_POINTER_LISTENER: ZwpConfinedPointerListener = ZwpConfinedPointerListener {
    confined: on_confined_pointer_confined,
    unconfined: on_confined_pointer_unconfined,
};

fn destroy_data_offer(globals: &RegistryGlobals, offer: *mut c_void) {
    if offer.is_null() {
        return;
    }
    // SAFETY: `offer` adalah proxy `wl_data_offer` valid milik klien ini.
    unsafe {
        let ver = (globals.proxy_get_version)(offer);
        let _ = (globals.proxy_marshal_array_flags)(
            offer,
            WL_DATA_OFFER_DESTROY,
            core::ptr::null(),
            ver,
            WL_MARSHAL_FLAG_DESTROY,
            core::ptr::null_mut(),
        );
    }
}

unsafe extern "C" fn on_data_offer_mime(
    data: *mut c_void,
    offer: *mut c_void,
    mime_type: *const c_char,
) {
    if data.is_null() || offer.is_null() || mime_type.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` dan `mime_type` C-string dari `libwayland-client`.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    // SAFETY: `mime_type` dijamin null-terminated oleh `libwayland-client`.
    let bytes = unsafe { CStr::from_ptr(mime_type) }.to_bytes();
    let candidate: Option<(u8, &'static CStr)> = match bytes {
        b"text/plain;charset=utf-8" => Some((3, c"text/plain;charset=utf-8")),
        b"UTF8_STRING" => Some((2, c"UTF8_STRING")),
        b"text/plain" => Some((1, c"text/plain")),
        _ => None,
    };
    let Some((rank, chosen)) = candidate else {
        return;
    };
    if let Some(slot) = globals.pending_offers.iter_mut().find(|p| p.offer == offer)
        && rank > slot.mime_rank
    {
        slot.mime_rank = rank;
        slot.mime = Some(chosen);
    }
}

unsafe extern "C" fn on_data_offer_source_actions(
    _data: *mut c_void,
    _offer: *mut c_void,
    _actions: u32,
) {
}

unsafe extern "C" fn on_data_offer_action(
    _data: *mut c_void,
    _offer: *mut c_void,
    _action: u32,
) {
}

static DATA_OFFER_LISTENER: WlDataOfferListener = WlDataOfferListener {
    offer: on_data_offer_mime,
    source_actions: on_data_offer_source_actions,
    action: on_data_offer_action,
};

unsafe extern "C" fn on_data_device_offer(
    data: *mut c_void,
    _dev: *mut c_void,
    offer: *mut c_void,
) {
    if data.is_null() || offer.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    // SAFETY: `DATA_OFFER_LISTENER` hidup `'static` dengan ABI v1..=v3.
    let _ = unsafe {
        (globals.proxy_add_listener)(
            offer,
            core::ptr::from_ref(&DATA_OFFER_LISTENER).cast(),
            data,
        )
    };
    globals.pending_offers.push(PendingDataOffer {
        offer,
        mime_rank: 0,
        mime: None,
    });
}

unsafe extern "C" fn on_data_device_enter(
    data: *mut c_void,
    _dev: *mut c_void,
    _serial: u32,
    _surface: *mut c_void,
    _x: i32,
    _y: i32,
    offer: *mut c_void,
) {
    if data.is_null() || offer.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    if let Some(pos) = globals.pending_offers.iter().position(|p| p.offer == offer) {
        globals.pending_offers.swap_remove(pos);
    }
    if offer != globals.selection_offer {
        destroy_data_offer(globals, offer);
    }
}

unsafe extern "C" fn on_data_device_leave(_data: *mut c_void, _dev: *mut c_void) {}
unsafe extern "C" fn on_data_device_motion(
    _data: *mut c_void,
    _dev: *mut c_void,
    _time: u32,
    _x: i32,
    _y: i32,
) {
}
unsafe extern "C" fn on_data_device_drop(_data: *mut c_void, _dev: *mut c_void) {}

unsafe extern "C" fn on_data_device_selection(
    data: *mut c_void,
    _dev: *mut c_void,
    offer: *mut c_void,
) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` milik koneksi aktif.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    if !globals.selection_offer.is_null() && globals.selection_offer != offer {
        destroy_data_offer(globals, globals.selection_offer);
    }
    if offer.is_null() {
        globals.selection_offer = core::ptr::null_mut();
        globals.selection_mime = None;
        globals.selection_dirty = false;
        return;
    }
    let mime = globals
        .pending_offers
        .iter()
        .position(|p| p.offer == offer)
        .and_then(|pos| globals.pending_offers.swap_remove(pos).mime);
    globals.selection_offer = offer;
    globals.selection_mime = mime;
    globals.selection_dirty = mime.is_some();
    // Bersihkan offer tertinggal yang tak dipakai agar tidak menumpuk.
    while globals.pending_offers.len() > 8 {
        if let Some(old) = globals.pending_offers.first().copied() {
            globals.pending_offers.remove(0);
            if old.offer != globals.selection_offer {
                destroy_data_offer(globals, old.offer);
            }
        }
    }
}

static DATA_DEVICE_LISTENER: WlDataDeviceListener = WlDataDeviceListener {
    data_offer: on_data_device_offer,
    enter: on_data_device_enter,
    leave: on_data_device_leave,
    motion: on_data_device_motion,
    drop_ev: on_data_device_drop,
    selection: on_data_device_selection,
};

fn ensure_data_device(globals: &mut RegistryGlobals, data_ptr: *mut c_void) {
    if !globals.data_device.is_null()
        || globals.data_device_manager.is_null()
        || globals.seat.is_null()
        || globals.data_device_iface.is_null()
    {
        return;
    }
    let mut args = [
        WlArgument {
            o: core::ptr::null_mut(),
        },
        WlArgument { o: globals.seat },
    ];
    // SAFETY: `wl_data_device_manager.get_data_device` signature `"no"` (opcode 1).
    let dev = unsafe {
        let ver = (globals.proxy_get_version)(globals.data_device_manager)
            .min(WL_DATA_DEVICE_MGR_MAX_VERSION);
        (globals.proxy_marshal_array_flags)(
            globals.data_device_manager,
            WL_DATA_DEVICE_MGR_GET_DATA_DEVICE,
            globals.data_device_iface,
            ver,
            0,
            args.as_mut_ptr(),
        )
    };
    if !dev.is_null() {
        // SAFETY: `DATA_DEVICE_LISTENER` hidup `'static` dengan ABI v1.
        let _ = unsafe {
            (globals.proxy_add_listener)(
                dev,
                core::ptr::from_ref(&DATA_DEVICE_LISTENER).cast(),
                data_ptr,
            )
        };
        globals.data_device = dev;
    }
}

unsafe extern "C" fn on_registry_global(
    data: *mut c_void,
    registry: *mut c_void,
    name: u32,
    interface: *const c_char,
    version: u32,
) {
    if data.is_null() || registry.is_null() || interface.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<RegistryGlobals>` hidup selama `WaylandConnection`.
    let globals = unsafe { &mut *data.cast::<RegistryGlobals>() };
    // SAFETY: `interface` diberikan `libwayland-client` dan null-terminated.
    let iface_bytes = unsafe { CStr::from_ptr(interface) }.to_bytes();
    let bind_global = |iface: *const WlInterface, target_ver: u32| -> *mut c_void {
        let mut args = [
            WlArgument { u: name },
            WlArgument { s: interface },
            WlArgument { u: target_ver },
            WlArgument { o: core::ptr::null_mut() },
        ];
        // SAFETY: `wl_registry.bind` memiliki signature `"usun"` (opcode 0).
        unsafe {
            (globals.proxy_marshal_array_flags)(
                registry,
                WL_REGISTRY_BIND,
                iface,
                target_ver,
                0,
                args.as_mut_ptr(),
            )
        }
    };
    match iface_bytes {
        b"wl_compositor" if globals.compositor.is_null() => {
            globals.compositor = bind_global(globals.compositor_iface, version.min(4));
        }
        b"xdg_wm_base" if globals.wm_base.is_null() => {
            let wm = bind_global(globals.xdg_wm_base_iface, version.min(XDG_SHELL_VERSION));
            if !wm.is_null() {
                // SAFETY: `WM_BASE_LISTENER` hidup `'static` dengan pointer callback valid.
                let _ = unsafe {
                    (globals.proxy_add_listener)(
                        wm,
                        core::ptr::from_ref(&WM_BASE_LISTENER).cast(),
                        data,
                    )
                };
                globals.wm_base = wm;
            }
        }
        b"wl_seat" if globals.seat.is_null() => {
            let seat = bind_global(globals.seat_iface, version.min(WL_SEAT_MAX_VERSION));
            if !seat.is_null() {
                // SAFETY: `SEAT_LISTENER` hidup `'static` dengan pointer callback valid.
                let _ = unsafe {
                    (globals.proxy_add_listener)(
                        seat,
                        core::ptr::from_ref(&SEAT_LISTENER).cast(),
                        data,
                    )
                };
                globals.seat = seat;
                ensure_data_device(globals, data);
            }
        }
        b"wl_data_device_manager"
            if globals.data_device_manager.is_null() && !globals.data_device_mgr_iface.is_null() =>
        {
            let mgr = bind_global(
                globals.data_device_mgr_iface,
                version.min(WL_DATA_DEVICE_MGR_MAX_VERSION),
            );
            if !mgr.is_null() {
                globals.data_device_manager = mgr;
                ensure_data_device(globals, data);
            }
        }
        b"wl_output" if globals.output.is_null() => {
            let output = bind_global(globals.output_iface, version.min(4));
            if !output.is_null() {
                // SAFETY: `OUTPUT_LISTENER` hidup `'static` dengan pointer callback valid.
                let _ = unsafe {
                    (globals.proxy_add_listener)(
                        output,
                        core::ptr::from_ref(&OUTPUT_LISTENER).cast(),
                        data,
                    )
                };
                globals.output = output;
            }
        }
        b"wl_shm" if globals.shm.is_null() && !globals.shm_iface.is_null() => {
            globals.shm = bind_global(globals.shm_iface, version.min(2));
        }
        b"zwp_relative_pointer_manager_v1" if globals.relative_pointer_manager.is_null() => {
            globals.relative_pointer_manager = bind_global(globals.rel_ptr_mgr_iface, 1);
        }
        b"zwp_pointer_constraints_v1" if globals.pointer_constraints.is_null() => {
            globals.pointer_constraints = bind_global(globals.ptr_constraints_iface, 1);
        }
        b"wp_viewporter" if globals.viewporter.is_null() => {
            globals.viewporter = bind_global(globals.viewporter_iface, 1);
        }
        b"wp_fractional_scale_manager_v1" if globals.fractional_scale_manager.is_null() => {
            globals.fractional_scale_manager =
                bind_global(globals.fractional_scale_mgr_iface, 1);
        }
        b"wp_cursor_shape_manager_v1" if globals.cursor_shape_manager.is_null() => {
            let mgr = bind_global(globals.cursor_shape_mgr_iface, 1);
            if !mgr.is_null() {
                globals.cursor_shape_manager = mgr;
                ensure_cursor_shape_device(globals);
            }
        }
        b"xdg_toplevel_icon_manager_v1" if globals.toplevel_icon_manager.is_null() => {
            let mgr = bind_global(globals.toplevel_icon_mgr_iface, 1);
            if !mgr.is_null() {
                // SAFETY: `XDG_TOPLEVEL_ICON_MGR_LISTENER` statis dan handler no-op aman.
                let _ = unsafe {
                    (globals.proxy_add_listener)(
                        mgr,
                        core::ptr::from_ref(&XDG_TOPLEVEL_ICON_MGR_LISTENER).cast(),
                        core::ptr::null_mut(),
                    )
                };
                globals.toplevel_icon_manager = mgr;
            }
        }
        _ => {}
    }
}

unsafe extern "C" fn on_registry_global_remove(
    _data: *mut c_void,
    _registry: *mut c_void,
    _name: u32,
) {
}

static REGISTRY_LISTENER: WlRegistryListener = WlRegistryListener {
    global: on_registry_global,
    global_remove: on_registry_global_remove,
};

struct WindowCallbackCtx {
    proxy_marshal_array_flags: WlProxyMarshalArrayFlagsFn,
    proxy_get_version: WlProxyGetVersionFn,
    display_flush: WlDisplayFlushFn,
    display: *mut c_void,
    wl_surface: *mut c_void,
    phys_width: i32,
    phys_height: i32,
    logical_width: i32,
    logical_height: i32,
    configured_max_width: i32,
    configured_max_height: i32,
    scale_120: FractionalScale120,
    fullscreen: bool,
    configured: bool,
    closed: bool,
    viewport: *mut c_void,
    xdg_surface: *mut c_void,
}

fn apply_surface_geometry(ctx: &mut WindowCallbackCtx) {
    let eff_scale = effective_scale_120(ctx.scale_120, ctx.viewport);
    let lw = physical_to_logical_dim(ctx.phys_width, eff_scale);
    let lh = physical_to_logical_dim(ctx.phys_height, eff_scale);
    ctx.logical_width = lw;
    ctx.logical_height = lh;
    if !ctx.viewport.is_null() {
        let mut dst_args = [WlArgument { i: lw }, WlArgument { i: lh }];
        // SAFETY: `ctx.viewport` adalah proxy `wp_viewport` valid milik jendela aktif.
        unsafe {
            let vp_ver = (ctx.proxy_get_version)(ctx.viewport);
            let _ = (ctx.proxy_marshal_array_flags)(
                ctx.viewport,
                WP_VIEWPORT_SET_DESTINATION,
                core::ptr::null(),
                vp_ver,
                0,
                dst_args.as_mut_ptr(),
            );
        }
    }
    if !ctx.xdg_surface.is_null() {
        // Saat fullscreen, `xdg-shell.xml` melarang window geometry melebihi batas configure.
        let geom_w = if ctx.fullscreen && ctx.configured_max_width > 0 {
            lw.min(ctx.configured_max_width)
        } else {
            lw
        };
        let geom_h = if ctx.fullscreen && ctx.configured_max_height > 0 {
            lh.min(ctx.configured_max_height)
        } else {
            lh
        };
        let mut geom_args = [
            WlArgument { i: 0 },
            WlArgument { i: 0 },
            WlArgument { i: geom_w },
            WlArgument { i: geom_h },
        ];
        // SAFETY: `ctx.xdg_surface` adalah proxy `xdg_surface` valid milik jendela aktif.
        unsafe {
            let xdg_ver = (ctx.proxy_get_version)(ctx.xdg_surface);
            let _ = (ctx.proxy_marshal_array_flags)(
                ctx.xdg_surface,
                XDG_SURFACE_SET_WINDOW_GEOMETRY,
                core::ptr::null(),
                xdg_ver,
                0,
                geom_args.as_mut_ptr(),
            );
        }
    }
}

unsafe extern "C" fn on_preferred_scale(data: *mut c_void, _fs: *mut c_void, scale: u32) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<WindowCallbackCtx>` hidup hingga `destroy_window`.
    let ctx = unsafe { &mut *data.cast::<WindowCallbackCtx>() };
    ctx.scale_120 = FractionalScale120::from_raw_or_unity(scale);
    apply_surface_geometry(ctx);
    // Commit & flush segera bila jendela sudah ter-configure agar skala dinamis berlaku
    // meski tidak ada frame Vulkan baru pada jendela statis/idle.
    if ctx.configured && !ctx.wl_surface.is_null() {
        // SAFETY: `ctx.wl_surface` dan `ctx.display` valid selama jendela hidup.
        unsafe {
            let surf_ver = (ctx.proxy_get_version)(ctx.wl_surface);
            let _ = (ctx.proxy_marshal_array_flags)(
                ctx.wl_surface,
                WL_SURFACE_COMMIT,
                core::ptr::null(),
                surf_ver,
                0,
                core::ptr::null_mut(),
            );
            if !ctx.display.is_null() {
                let _ = (ctx.display_flush)(ctx.display);
            }
        }
    }
}

static FRACTIONAL_SCALE_LISTENER: WpFractionalScaleListener = WpFractionalScaleListener {
    preferred_scale: on_preferred_scale,
};

unsafe extern "C" fn on_xdg_surface_configure(
    data: *mut c_void,
    xdg_surface: *mut c_void,
    serial: u32,
) {
    if data.is_null() || xdg_surface.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<WindowCallbackCtx>` hidup hingga `destroy_window`.
    let ctx = unsafe { &mut *data.cast::<WindowCallbackCtx>() };
    let mut args = [WlArgument { u: serial }];
    // SAFETY: Mengambil versi proxy `xdg_surface` yang valid.
    let version = unsafe { (ctx.proxy_get_version)(xdg_surface) };
    // SAFETY: `xdg_surface.ack_configure` memiliki signature `"u"` (opcode 4).
    let _ = unsafe {
        (ctx.proxy_marshal_array_flags)(
            xdg_surface,
            XDG_SURFACE_ACK_CONFIGURE,
            core::ptr::null(),
            version,
            0,
            args.as_mut_ptr(),
        )
    };
    ctx.configured = true;
}

static XDG_SURFACE_LISTENER: XdgSurfaceListener = XdgSurfaceListener {
    configure: on_xdg_surface_configure,
};

unsafe extern "C" fn on_xdg_toplevel_configure(
    data: *mut c_void,
    _toplevel: *mut c_void,
    width: i32,
    height: i32,
    states: *mut c_void,
) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<WindowCallbackCtx>` hidup hingga `destroy_window`.
    let ctx = unsafe { &mut *data.cast::<WindowCallbackCtx>() };
    if width > 0 && height > 0 {
        ctx.logical_width = width;
        ctx.logical_height = height;
        ctx.configured_max_width = width;
        ctx.configured_max_height = height;
    } else {
        ctx.configured_max_width = 0;
        ctx.configured_max_height = 0;
    }
    if let Some(is_fs) = parse_toplevel_fullscreen_state(states) {
        ctx.fullscreen = is_fs;
    }
}

unsafe extern "C" fn on_xdg_toplevel_close(data: *mut c_void, _toplevel: *mut c_void) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<WindowCallbackCtx>` hidup hingga `destroy_window`.
    let ctx = unsafe { &mut *data.cast::<WindowCallbackCtx>() };
    ctx.closed = true;
}

unsafe extern "C" fn on_xdg_toplevel_configure_bounds(
    _data: *mut c_void,
    _toplevel: *mut c_void,
    _width: i32,
    _height: i32,
) {
}

unsafe extern "C" fn on_xdg_toplevel_wm_capabilities(
    _data: *mut c_void,
    _toplevel: *mut c_void,
    _caps: *mut c_void,
) {
}

unsafe extern "C" fn on_xdg_toplevel_icon_size(
    _data: *mut c_void,
    _mgr: *mut c_void,
    _size: i32,
) {
}

unsafe extern "C" fn on_xdg_toplevel_icon_done(_data: *mut c_void, _mgr: *mut c_void) {}

static XDG_TOPLEVEL_ICON_MGR_LISTENER: XdgToplevelIconManagerListener =
    XdgToplevelIconManagerListener {
        icon_size: on_xdg_toplevel_icon_size,
        done: on_xdg_toplevel_icon_done,
    };

static XDG_TOPLEVEL_LISTENER: XdgToplevelListener = XdgToplevelListener {
    configure: on_xdg_toplevel_configure,
    close: on_xdg_toplevel_close,
    configure_bounds: on_xdg_toplevel_configure_bounds,
    wm_capabilities: on_xdg_toplevel_wm_capabilities,
};

/// WaylandWindowHandle - Kepemilikan satu jendela `wl_surface` + `xdg_toplevel` aktif.
pub struct WaylandWindowHandle {
    /// Pointer `wl_display*` asli dari `libwayland-client.so.0`.
    pub display: *mut u8,
    /// Pointer `wl_surface*` asli dari `libwayland-client.so.0`.
    pub surface: *mut u8,
    /// Pointer `xdg_surface*` aktif.
    pub xdg_surface: *mut u8,
    /// Pointer `xdg_toplevel*` aktif.
    pub xdg_toplevel: *mut u8,
    /// Pointer `wp_viewport*` opsional untuk pemetaan 1:1 piksel fisik.
    viewport: *mut u8,
    /// Pointer `wp_fractional_scale_v1*` opsional untuk menerima skala fraksional.
    fractional_scale: *mut u8,
    icon_buffer: *mut c_void,
    _icon_backing: Option<CursorShmBacking>,
    callback_ctx: Box<WindowCallbackCtx>,
}

impl WaylandWindowHandle {
    /// width - Membaca lebar logis terbaru yang diterima dari compositor/viewport.
    pub fn width(&self) -> i32 {
        self.callback_ctx.logical_width
    }

    /// height - Membaca tinggi logis terbaru yang diterima dari compositor/viewport.
    pub fn height(&self) -> i32 {
        self.callback_ctx.logical_height
    }

    /// physical_dimensions - Mengembalikan dimensi piksel fisik buffer guest.
    pub fn physical_dimensions(&self) -> (i32, i32) {
        (self.callback_ctx.phys_width, self.callback_ctx.phys_height)
    }

    /// scale_120 - Mengembalikan faktor skala efektif permukaan (`UNITY` bila `wp_viewport` tidak tersedia).
    pub fn scale_120(&self) -> FractionalScale120 {
        effective_scale_120(self.callback_ctx.scale_120, self.viewport.cast::<c_void>())
    }

    /// is_fullscreen - Mengembalikan `true` bila `xdg_toplevel` sedang dalam mode fullscreen.
    pub fn is_fullscreen(&self) -> bool {
        self.callback_ctx.fullscreen
    }

    /// configured - Mengembalikan `true` setelah `xdg_surface.configure` pertama di-ack.
    pub fn configured(&self) -> bool {
        self.callback_ctx.configured
    }

    /// closed - Mengembalikan `true` setelah compositor mengirim `xdg_toplevel.close`.
    pub fn closed(&self) -> bool {
        self.callback_ctx.closed
    }
}

// SAFETY: Seluruh operasi Wayland dijalankan di bawah `Mutex` koneksi.
unsafe impl Send for WaylandWindowHandle {}

/// WaylandConnection - Koneksi aktif ke compositor Wayland melalui `libwayland-client.so.0`.
pub struct WaylandConnection {
    lib: &'static WaylandLibrary,
    display: *mut c_void,
    registry: *mut c_void,
    globals: Box<RegistryGlobals>,
}

// SAFETY: Koneksi diakses secara eksklusif melalui `&mut self` atau `std::sync::Mutex`.
unsafe impl Send for WaylandConnection {}

fn destroy_window_proxies(
    lib: &WaylandLibrary,
    display: *mut c_void,
    fractional_scale: *mut c_void,
    viewport: *mut c_void,
    xdg_toplevel: *mut c_void,
    xdg_surface: *mut c_void,
    wl_surface: *mut c_void,
) {
    // SAFETY: Menghancurkan child terlebih dahulu (`fractional_scale`/`viewport` -> `toplevel` ->
    // `xdg_surface` -> `wl_surface`) sehingga tidak ada listener dengan pointer context dangling.
    unsafe {
        if !fractional_scale.is_null() {
            let _ = (lib.proxy_marshal_array_flags)(
                fractional_scale,
                WP_FRACTIONAL_SCALE_DESTROY,
                core::ptr::null(),
                1,
                WL_MARSHAL_FLAG_DESTROY,
                core::ptr::null_mut(),
            );
        }
        if !viewport.is_null() {
            let _ = (lib.proxy_marshal_array_flags)(
                viewport,
                WP_VIEWPORT_DESTROY,
                core::ptr::null(),
                1,
                WL_MARSHAL_FLAG_DESTROY,
                core::ptr::null_mut(),
            );
        }
        if !xdg_toplevel.is_null() {
            let ver = (lib.proxy_get_version)(xdg_toplevel);
            let _ = (lib.proxy_marshal_array_flags)(
                xdg_toplevel,
                XDG_TOPLEVEL_DESTROY,
                core::ptr::null(),
                ver,
                WL_MARSHAL_FLAG_DESTROY,
                core::ptr::null_mut(),
            );
        }
        if !xdg_surface.is_null() {
            let ver = (lib.proxy_get_version)(xdg_surface);
            let _ = (lib.proxy_marshal_array_flags)(
                xdg_surface,
                XDG_SURFACE_DESTROY,
                core::ptr::null(),
                ver,
                WL_MARSHAL_FLAG_DESTROY,
                core::ptr::null_mut(),
            );
        }
        if !wl_surface.is_null() {
            let ver = (lib.proxy_get_version)(wl_surface);
            let _ = (lib.proxy_marshal_array_flags)(
                wl_surface,
                WL_SURFACE_DESTROY,
                core::ptr::null(),
                ver,
                WL_MARSHAL_FLAG_DESTROY,
                core::ptr::null_mut(),
            );
        }
        if !display.is_null() {
            let _ = (lib.display_flush)(display);
        }
    }
}

fn should_unlock_on_destroy(locked_surface: *mut c_void, destroyed_surface: *mut c_void) -> bool {
    !locked_surface.is_null() && locked_surface == destroyed_surface
}

#[cfg(test)]
fn needs_relock(
    locked_pointer: *mut c_void,
    locked_surface: *mut c_void,
    target_surface: *mut c_void,
) -> bool {
    !locked_pointer.is_null() && locked_surface != target_surface
}

impl WaylandConnection {
    /// connect - Menghubungkan ke `WAYLAND_DISPLAY` bawaan lingkungan proses.
    ///
    /// # Returns
    /// `Ok(WaylandConnection)` siap membuat `wl_surface`.
    ///
    /// # Errors
    /// Mengembalikan pesan error bila `libwayland-client.so.0`, compositor, `wl_compositor`,
    /// atau `xdg_wm_base` tidak tersedia.
    pub fn connect() -> Result<Self, String> {
        Self::connect_to(None)
    }

    /// connect_to - Menghubungkan ke nama socket Wayland spesifik (atau default bila `None`).
    ///
    /// # Parameters
    /// - `display_name`: Nama socket (mis. `Some("wayland-1")`) atau `None`.
    ///
    /// # Returns
    /// `Ok(WaylandConnection)` jika handshake dan bind global berhasil.
    ///
    /// # Errors
    /// Mengembalikan pesan error bila koneksi atau global wajib tidak ditemukan.
    pub fn connect_to(display_name: Option<&str>) -> Result<Self, String> {
        let lib = WaylandLibrary::get()?;
        let c_name = match display_name {
            Some(s) => Some(CString::new(s).map_err(|_| format!("invalid WAYLAND_DISPLAY: {s}"))?),
            None => None,
        };
        let name_ptr = c_name.as_ref().map_or(core::ptr::null(), |s| s.as_ptr());
        // SAFETY: `name_ptr` null atau string C valid.
        let display = unsafe { (lib.display_connect)(name_ptr) };
        if display.is_null() {
            return Err("wl_display_connect failed (is WAYLAND_DISPLAY running?)".to_string());
        }

        let mut globals = Box::new(RegistryGlobals {
            proxy_marshal_array_flags: lib.proxy_marshal_array_flags,
            proxy_add_listener: lib.proxy_add_listener,
            proxy_get_version: lib.proxy_get_version,
            compositor_iface: lib.compositor_iface,
            seat_iface: lib.seat_iface,
            pointer_iface: lib.pointer_iface,
            keyboard_iface: lib.keyboard_iface,
            output_iface: lib.output_iface,
            shm_iface: lib.shm_iface,
            shm_pool_iface: lib.shm_pool_iface,
            buffer_iface: lib.buffer_iface,
            data_device_mgr_iface: lib.data_device_mgr_iface,
            data_device_iface: lib.data_device_iface,
            xdg_wm_base_iface: lib.xdg.wm_base,
            rel_ptr_mgr_iface: lib.unstable_ptr.relative_pointer_manager,
            ptr_constraints_iface: lib.unstable_ptr.pointer_constraints,
            viewporter_iface: lib.scaling.viewporter,
            fractional_scale_mgr_iface: lib.scaling.fractional_scale_manager,
            cursor_shape_mgr_iface: lib.cursor_shape.manager,
            cursor_shape_dev_iface: lib.cursor_shape.device,
            toplevel_icon_mgr_iface: lib.toplevel_icon.manager,
            compositor: core::ptr::null_mut(),
            shm: core::ptr::null_mut(),
            wm_base: core::ptr::null_mut(),
            seat: core::ptr::null_mut(),
            pointer: core::ptr::null_mut(),
            keyboard: core::ptr::null_mut(),
            output: core::ptr::null_mut(),
            cursor_surface: core::ptr::null_mut(),
            cursor_viewport: core::ptr::null_mut(),
            cursor_cache: CursorLruTable::new(CURSOR_CACHE_CAPACITY),
            active_custom_cursor: None,
            active_cursor_shape: WP_CURSOR_SHAPE_DEFAULT,
            last_attached_was_custom: false,
            data_device_manager: core::ptr::null_mut(),
            data_device: core::ptr::null_mut(),
            pending_offers: Vec::new(),
            selection_offer: core::ptr::null_mut(),
            selection_mime: None,
            selection_dirty: false,
            relative_pointer_manager: core::ptr::null_mut(),
            pointer_constraints: core::ptr::null_mut(),
            viewporter: core::ptr::null_mut(),
            fractional_scale_manager: core::ptr::null_mut(),
            cursor_shape_manager: core::ptr::null_mut(),
            cursor_shape_device: core::ptr::null_mut(),
            toplevel_icon_manager: core::ptr::null_mut(),
            relative_pointer: core::ptr::null_mut(),
            locked_pointer: core::ptr::null_mut(),
            locked_surface: core::ptr::null_mut(),
            confined_pointer: core::ptr::null_mut(),
            confined_surface: core::ptr::null_mut(),
            pointer_version: 0,
            pending_frame: PendingPointerFrame::default(),
            pointer_locked: false,
            pointer_confined: false,
            pointer_inside: false,
            pointer_enter_serial: 0,
            cursor_hidden: false,
            output_width: 1920,
            output_height: 1080,
            output_scale: 1,
            seat_capabilities: 0,
            xkb: XkbKeymapState::new(),
            input_events: Vec::new(),
            last_motion_time: 0,
            disconnected: false,
        });

        let mut args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `wl_display.get_registry` memiliki signature `"n"` (opcode 1).
        let version = unsafe { (lib.proxy_get_version)(display) };
        // SAFETY: `display` valid dari `wl_display_connect`.
        let registry = unsafe {
            (lib.proxy_marshal_array_flags)(
                display,
                WL_DISPLAY_GET_REGISTRY,
                lib.registry_iface,
                version,
                0,
                args.as_mut_ptr(),
            )
        };
        if registry.is_null() {
            // SAFETY: Menutup display yang baru terhubung pada jalur gagal.
            unsafe { (lib.display_disconnect)(display) };
            return Err("failed to obtain wl_registry".to_string());
        }

        let globals_ptr = core::ptr::from_mut(globals.as_mut()).cast::<c_void>();
        // SAFETY: `REGISTRY_LISTENER` statis dan `globals` tetap di heap hingga `Drop`.
        let _ = unsafe {
            (lib.proxy_add_listener)(
                registry,
                core::ptr::from_ref(&REGISTRY_LISTENER).cast(),
                globals_ptr,
            )
        };

        // Roundtrip pertama mengikat global; kedua mengumpulkan event `wl_output.mode`.
        // SAFETY: `display` valid.
        let rc1 = unsafe { (lib.display_roundtrip)(display) };
        // SAFETY: `display` valid.
        let rc2 = unsafe { (lib.display_roundtrip)(display) };
        if rc1 < 0 || rc2 < 0 {
            // SAFETY: Bersihkan registry & display pada jalur error.
            unsafe {
                (lib.proxy_destroy)(registry);
                (lib.display_disconnect)(display);
            }
            return Err("wl_display_roundtrip failed during Wayland setup".to_string());
        }
        if globals.compositor.is_null() || globals.wm_base.is_null() {
            // SAFETY: Bersihkan proxy sebelum return error.
            unsafe {
                if !globals.fractional_scale_manager.is_null() {
                    let _ = (lib.proxy_marshal_array_flags)(
                        globals.fractional_scale_manager,
                        WP_FRACTIONAL_SCALE_MGR_DESTROY,
                        core::ptr::null(),
                        1,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                }
                if !globals.viewporter.is_null() {
                    let _ = (lib.proxy_marshal_array_flags)(
                        globals.viewporter,
                        WP_VIEWPORTER_DESTROY,
                        core::ptr::null(),
                        1,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                }
                if !globals.output.is_null() {
                    (lib.proxy_destroy)(globals.output);
                }
                if !globals.seat.is_null() {
                    (lib.proxy_destroy)(globals.seat);
                }
                if !globals.wm_base.is_null() {
                    (lib.proxy_destroy)(globals.wm_base);
                }
                if !globals.compositor.is_null() {
                    (lib.proxy_destroy)(globals.compositor);
                }
                (lib.proxy_destroy)(registry);
                (lib.display_disconnect)(display);
            }
            return Err("compositor lacks wl_compositor or xdg_wm_base".to_string());
        }

        Ok(Self {
            lib,
            display,
            registry,
            globals,
        })
    }

    /// display_ptr - Mengembalikan pointer `wl_display*` asli untuk ICD Vulkan.
    pub fn display_ptr(&self) -> *mut u8 {
        self.display.cast::<u8>()
    }

    /// output_dimensions - Mengembalikan resolusi `wl_output` aktif (fallback `1920x1080`).
    pub fn output_dimensions(&self) -> (i32, i32) {
        (self.globals.output_width, self.globals.output_height)
    }

    /// create_window - Membuat `wl_surface` + `xdg_surface` + `xdg_toplevel` dan menunggu configure awal.
    ///
    /// # Parameters
    /// - `title`: Judul jendela UTF-8.
    /// - `width`, `height`: Ukuran logis awal (minimal `1x1`).
    ///
    /// # Returns
    /// `Ok(Box<WaylandWindowHandle>)` ter-configure dan siap diserahkan ke `vkCreateWaylandSurfaceKHR`.
    ///
    /// # Errors
    /// Mengembalikan pesan error jika pembuatan proxy atau `roundtrip` gagal.
    pub fn create_window(
        &mut self,
        title: &str,
        width: i32,
        height: i32,
    ) -> Result<Box<WaylandWindowHandle>, String> {
        let w = width.max(1);
        let h = height.max(1);
        let mut comp_args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `self.globals.compositor` terjamin non-null setelah `connect_to`.
        let comp_ver = unsafe { (self.lib.proxy_get_version)(self.globals.compositor) };
        // SAFETY: `wl_compositor.create_surface` signature `"n"` (opcode 0).
        let wl_surface = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                self.globals.compositor,
                WL_COMPOSITOR_CREATE_SURFACE,
                self.lib.surface_iface,
                comp_ver,
                0,
                comp_args.as_mut_ptr(),
            )
        };
        if wl_surface.is_null() {
            return Err("wl_compositor.create_surface failed".to_string());
        }

        let mut wm_args = [
            WlArgument {
                o: core::ptr::null_mut(),
            },
            WlArgument { o: wl_surface },
        ];
        // SAFETY: `self.globals.wm_base` valid dan non-null.
        let wm_ver = unsafe { (self.lib.proxy_get_version)(self.globals.wm_base) };
        // SAFETY: `xdg_wm_base.get_xdg_surface` signature `"no"` (opcode 2).
        let xdg_surface = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                self.globals.wm_base,
                XDG_WM_BASE_GET_XDG_SURFACE,
                self.lib.xdg.surface,
                wm_ver,
                0,
                wm_args.as_mut_ptr(),
            )
        };
        if xdg_surface.is_null() {
            // SAFETY: Bersihkan `wl_surface` yang baru dibuat.
            unsafe {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    wl_surface,
                    WL_SURFACE_DESTROY,
                    core::ptr::null(),
                    comp_ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            return Err("xdg_wm_base.get_xdg_surface failed".to_string());
        }

        let initial_scale = FractionalScale120::from_integer_scale(self.globals.output_scale);
        let initial_lw = physical_to_logical_dim(w, initial_scale);
        let initial_lh = physical_to_logical_dim(h, initial_scale);
        let mut callback_ctx = Box::new(WindowCallbackCtx {
            proxy_marshal_array_flags: self.lib.proxy_marshal_array_flags,
            proxy_get_version: self.lib.proxy_get_version,
            display_flush: self.lib.display_flush,
            display: self.display,
            wl_surface,
            phys_width: w,
            phys_height: h,
            logical_width: initial_lw,
            logical_height: initial_lh,
            configured_max_width: 0,
            configured_max_height: 0,
            scale_120: initial_scale,
            fullscreen: false,
            configured: false,
            closed: false,
            viewport: core::ptr::null_mut(),
            xdg_surface,
        });
        let ctx_ptr = core::ptr::from_mut(callback_ctx.as_mut()).cast::<c_void>();
        // SAFETY: `XDG_SURFACE_LISTENER` statis dan `callback_ctx` tetap di heap hingga `destroy_window`.
        let _ = unsafe {
            (self.lib.proxy_add_listener)(
                xdg_surface,
                core::ptr::from_ref(&XDG_SURFACE_LISTENER).cast(),
                ctx_ptr,
            )
        };

        let mut surf_args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `xdg_surface` valid.
        let xdg_surf_ver = unsafe { (self.lib.proxy_get_version)(xdg_surface) };
        // SAFETY: `xdg_surface.get_toplevel` signature `"n"` (opcode 1).
        let xdg_toplevel = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                xdg_surface,
                XDG_SURFACE_GET_TOPLEVEL,
                self.lib.xdg.toplevel,
                xdg_surf_ver,
                0,
                surf_args.as_mut_ptr(),
            )
        };
        if xdg_toplevel.is_null() {
            // SAFETY: Bersihkan `xdg_surface` dan `wl_surface` yang baru dibuat.
            unsafe {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    xdg_surface,
                    XDG_SURFACE_DESTROY,
                    core::ptr::null(),
                    xdg_surf_ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
                let _ = (self.lib.proxy_marshal_array_flags)(
                    wl_surface,
                    WL_SURFACE_DESTROY,
                    core::ptr::null(),
                    comp_ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            return Err("xdg_surface.get_toplevel failed".to_string());
        }

        // SAFETY: `XDG_TOPLEVEL_LISTENER` statis dan `callback_ctx` tetap di heap hingga `destroy_window`.
        let _ = unsafe {
            (self.lib.proxy_add_listener)(
                xdg_toplevel,
                core::ptr::from_ref(&XDG_TOPLEVEL_LISTENER).cast(),
                ctx_ptr,
            )
        };

        let c_title = CString::new(title).unwrap_or_else(|_| CString::from(c"win64"));
        let mut title_args = [WlArgument {
            s: c_title.as_ptr(),
        }];
        // SAFETY: `xdg_toplevel` valid.
        let tl_ver = unsafe { (self.lib.proxy_get_version)(xdg_toplevel) };
        // SAFETY: `xdg_toplevel.set_title` signature `"s"` (opcode 2).
        let _ = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                xdg_toplevel,
                XDG_TOPLEVEL_SET_TITLE,
                core::ptr::null(),
                tl_ver,
                0,
                title_args.as_mut_ptr(),
            )
        };
        let app_id = crate::backend::process::exe_icon::process_app_id();
        let mut app_id_args = [WlArgument {
            s: app_id.as_ptr(),
        }];
        // SAFETY: `xdg_toplevel.set_app_id` signature `"s"` (opcode 3).
        let _ = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                xdg_toplevel,
                XDG_TOPLEVEL_SET_APP_ID,
                core::ptr::null(),
                tl_ver,
                0,
                app_id_args.as_mut_ptr(),
            )
        };
        let (icon_buffer, icon_backing) = self.attach_process_icon(xdg_toplevel);
        let (out_w, out_h) = self.output_dimensions();
        if should_be_fullscreen(w, h, out_w, out_h) {
            let mut fs_args = [WlArgument {
                o: self.globals.output,
            }];
            // SAFETY: `xdg_toplevel.set_fullscreen` signature `"?o"` (opcode 11); `self.globals.output` null atau valid.
            let _ = unsafe {
                (self.lib.proxy_marshal_array_flags)(
                    xdg_toplevel,
                    XDG_TOPLEVEL_SET_FULLSCREEN,
                    core::ptr::null(),
                    tl_ver,
                    0,
                    fs_args.as_mut_ptr(),
                )
            };
            callback_ctx.fullscreen = true;
        }

        let viewport = if !self.globals.viewporter.is_null() {
            let mut vp_args = [
                WlArgument {
                    o: core::ptr::null_mut(),
                },
                WlArgument { o: wl_surface },
            ];
            // SAFETY: `wp_viewporter.get_viewport` signature `"no"` (opcode 1).
            unsafe {
                (self.lib.proxy_marshal_array_flags)(
                    self.globals.viewporter,
                    WP_VIEWPORTER_GET_VIEWPORT,
                    self.lib.scaling.viewport,
                    1,
                    0,
                    vp_args.as_mut_ptr(),
                )
            }
        } else {
            core::ptr::null_mut()
        };
        callback_ctx.viewport = viewport;

        let fractional_scale = if !self.globals.fractional_scale_manager.is_null() {
            let mut fs_args = [
                WlArgument {
                    o: core::ptr::null_mut(),
                },
                WlArgument { o: wl_surface },
            ];
            // SAFETY: `wp_fractional_scale_manager_v1.get_fractional_scale` signature `"no"` (opcode 1).
            let fs = unsafe {
                (self.lib.proxy_marshal_array_flags)(
                    self.globals.fractional_scale_manager,
                    WP_FRACTIONAL_SCALE_MGR_GET,
                    self.lib.scaling.fractional_scale,
                    1,
                    0,
                    fs_args.as_mut_ptr(),
                )
            };
            if !fs.is_null() {
                // SAFETY: `FRACTIONAL_SCALE_LISTENER` hidup `'static` dan `ctx_ptr` valid hingga `destroy_window`.
                let _ = unsafe {
                    (self.lib.proxy_add_listener)(
                        fs,
                        core::ptr::from_ref(&FRACTIONAL_SCALE_LISTENER).cast(),
                        ctx_ptr,
                    )
                };
            }
            fs
        } else {
            core::ptr::null_mut()
        };

        apply_surface_geometry(callback_ctx.as_mut());
        // SAFETY: Commit awal memicu event `xdg_surface.configure` dan `preferred_scale` dari compositor.
        let _ = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                wl_surface,
                WL_SURFACE_COMMIT,
                core::ptr::null(),
                comp_ver,
                0,
                core::ptr::null_mut(),
            )
        };

        for _ in 0..4 {
            if let Err(err) = self.roundtrip() {
                destroy_window_proxies(
                    self.lib,
                    self.display,
                    fractional_scale,
                    viewport,
                    xdg_toplevel,
                    xdg_surface,
                    wl_surface,
                );
                return Err(err);
            }
            if callback_ctx.configured {
                break;
            }
        }

        // Terapkan ulang viewport + geometri memakai `preferred_scale` terbaru yang diterima selama roundtrip.
        apply_surface_geometry(callback_ctx.as_mut());
        // SAFETY: Proxy `wl_surface` valid dan commit mengirimkan state viewport final sebelum swapchain dibuat.
        unsafe {
            let _ = (self.lib.proxy_marshal_array_flags)(
                wl_surface,
                WL_SURFACE_COMMIT,
                core::ptr::null(),
                comp_ver,
                0,
                core::ptr::null_mut(),
            );
            let _ = (self.lib.display_flush)(self.display);
        }

        Ok(Box::new(WaylandWindowHandle {
            display: self.display.cast::<u8>(),
            surface: wl_surface.cast::<u8>(),
            xdg_surface: xdg_surface.cast::<u8>(),
            xdg_toplevel: xdg_toplevel.cast::<u8>(),
            viewport: viewport.cast::<u8>(),
            fractional_scale: fractional_scale.cast::<u8>(),
            icon_buffer,
            _icon_backing: icon_backing,
            callback_ctx,
        }))
    }

    fn attach_process_icon(
        &self,
        xdg_toplevel: *mut c_void,
    ) -> (*mut c_void, Option<CursorShmBacking>) {
        if self.globals.toplevel_icon_manager.is_null() || self.globals.shm.is_null() {
            return (core::ptr::null_mut(), None);
        }
        let Some(icon_data) = crate::backend::process::exe_icon::process_icon() else {
            return (core::ptr::null_mut(), None);
        };
        let Some(backing) = CursorShmBacking::create(&icon_data.argb8888) else {
            return (core::ptr::null_mut(), None);
        };
        let byte_len = i32::try_from(icon_data.argb8888.len()).unwrap_or(0);
        let stride = icon_data.width.saturating_mul(4);
        if byte_len <= 0 || stride <= 0 {
            return (core::ptr::null_mut(), None);
        }
        let mut pool_args = [
            WlArgument {
                o: core::ptr::null_mut(),
            },
            WlArgument {
                h: backing.fd.as_raw(),
            },
            WlArgument { i: byte_len },
        ];
        // SAFETY: `wl_shm.create_pool` signature `"nhi"` (opcode 0).
        let pool = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                self.globals.shm,
                WL_SHM_CREATE_POOL,
                self.lib.shm_pool_iface,
                1,
                0,
                pool_args.as_mut_ptr(),
            )
        };
        if pool.is_null() {
            return (core::ptr::null_mut(), None);
        }
        let mut buf_args = [
            WlArgument {
                o: core::ptr::null_mut(),
            },
            WlArgument { i: 0 },
            WlArgument { i: icon_data.width },
            WlArgument {
                i: icon_data.height,
            },
            WlArgument { i: stride },
            WlArgument {
                u: WL_SHM_FORMAT_ARGB8888,
            },
        ];
        // SAFETY: `wl_shm_pool.create_buffer` signature `"niiiiu"` (opcode 0).
        let wl_buf = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                pool,
                WL_SHM_POOL_CREATE_BUFFER,
                self.lib.buffer_iface,
                1,
                0,
                buf_args.as_mut_ptr(),
            )
        };
        // SAFETY: Pool sementara dihancurkan segera setelah buffer dibuat.
        unsafe {
            let _ = (self.lib.proxy_marshal_array_flags)(
                pool,
                WL_SHM_POOL_DESTROY,
                core::ptr::null(),
                1,
                WL_MARSHAL_FLAG_DESTROY,
                core::ptr::null_mut(),
            );
        }
        if wl_buf.is_null() {
            return (core::ptr::null_mut(), None);
        }
        let mut create_icon_args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `xdg_toplevel_icon_manager_v1.create_icon` signature `"n"` (opcode 1).
        let xdg_icon = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                self.globals.toplevel_icon_manager,
                XDG_TOPLEVEL_ICON_MGR_CREATE_ICON,
                self.lib.toplevel_icon.icon,
                1,
                0,
                create_icon_args.as_mut_ptr(),
            )
        };
        if xdg_icon.is_null() {
            // SAFETY: Hancurkan `wl_buf` yang tidak terpakai.
            unsafe {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    wl_buf,
                    WL_BUFFER_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            return (core::ptr::null_mut(), None);
        }
        let mut add_buf_args = [WlArgument { o: wl_buf }, WlArgument { i: 1 }];
        // SAFETY: `xdg_toplevel_icon_v1.add_buffer` signature `"oi"` (opcode 2).
        let _ = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                xdg_icon,
                XDG_TOPLEVEL_ICON_ADD_BUFFER,
                core::ptr::null(),
                1,
                0,
                add_buf_args.as_mut_ptr(),
            )
        };
        let mut set_icon_args = [
            WlArgument { o: xdg_toplevel },
            WlArgument { o: xdg_icon },
        ];
        // SAFETY: `xdg_toplevel_icon_manager_v1.set_icon` signature `"o?o"` (opcode 2).
        let _ = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                self.globals.toplevel_icon_manager,
                XDG_TOPLEVEL_ICON_MGR_SET_ICON,
                core::ptr::null(),
                1,
                0,
                set_icon_args.as_mut_ptr(),
            )
        };
        // SAFETY: `xdg_toplevel_icon_v1` aman dihancurkan setelah `set_icon` sesuai spesifikasi XML v1.
        unsafe {
            let _ = (self.lib.proxy_marshal_array_flags)(
                xdg_icon,
                XDG_TOPLEVEL_ICON_DESTROY,
                core::ptr::null(),
                1,
                WL_MARSHAL_FLAG_DESTROY,
                core::ptr::null_mut(),
            );
        }
        (wl_buf, Some(backing))
    }

    /// resize_window - Memperbarui dimensi fisik, status fullscreen, dan viewport lalu melakukan commit.
    pub fn resize_window(&self, window: &mut WaylandWindowHandle, width: i32, height: i32) {
        let w = width.max(1);
        let h = height.max(1);
        window.callback_ctx.phys_width = w;
        window.callback_ctx.phys_height = h;
        let (out_w, out_h) = self.output_dimensions();
        let want_fs = should_be_fullscreen(w, h, out_w, out_h);
        let fs_changed = want_fs != window.callback_ctx.fullscreen;
        if fs_changed && !window.xdg_toplevel.is_null() {
            let tl = window.xdg_toplevel.cast::<c_void>();
            // SAFETY: Proxy `xdg_toplevel` dimiliki oleh `window` yang masih hidup.
            unsafe {
                let tl_ver = (self.lib.proxy_get_version)(tl);
                if want_fs {
                    let mut fs_args = [WlArgument {
                        o: self.globals.output,
                    }];
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        tl,
                        XDG_TOPLEVEL_SET_FULLSCREEN,
                        core::ptr::null(),
                        tl_ver,
                        0,
                        fs_args.as_mut_ptr(),
                    );
                } else {
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        tl,
                        XDG_TOPLEVEL_UNSET_FULLSCREEN,
                        core::ptr::null(),
                        tl_ver,
                        0,
                        core::ptr::null_mut(),
                    );
                }
            }
            window.callback_ctx.fullscreen = want_fs;
        }
        apply_surface_geometry(window.callback_ctx.as_mut());
        let wl_surface = window.surface.cast::<c_void>();
        // SAFETY: Proxy `wl_surface` dimiliki oleh `window` yang masih hidup.
        unsafe {
            let surf_ver = (self.lib.proxy_get_version)(wl_surface);
            let _ = (self.lib.proxy_marshal_array_flags)(
                wl_surface,
                WL_SURFACE_COMMIT,
                core::ptr::null(),
                surf_ver,
                0,
                core::ptr::null_mut(),
            );
            let _ = (self.lib.display_flush)(self.display);
        }
        if fs_changed {
            let _ = self.roundtrip();
        }
    }

    fn current_constraint(&self) -> ActiveConstraint {
        if !self.globals.locked_pointer.is_null() {
            ActiveConstraint::Locked(self.globals.locked_surface)
        } else if !self.globals.confined_pointer.is_null() {
            ActiveConstraint::Confined(self.globals.confined_surface)
        } else {
            ActiveConstraint::None
        }
    }

    fn emit_locked_pointer_teardown(
        locked_ptr: *mut c_void,
        locked_surface: *mut c_void,
        hint_logical_pos: Option<(f64, f64)>,
        mut marshal: impl FnMut(*mut c_void, u32, u32, *mut WlArgument),
    ) {
        if let Some((hx, hy)) = hint_logical_pos {
            let mut hint_args = [
                WlArgument {
                    i: double_to_wl_fixed(hx),
                },
                WlArgument {
                    i: double_to_wl_fixed(hy),
                },
            ];
            marshal(
                locked_ptr,
                ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT,
                0,
                hint_args.as_mut_ptr(),
            );
            if !locked_surface.is_null() {
                // `set_cursor_position_hint` bersifat double-buffered; wajib commit surface
                // sebelum proxy `zwp_locked_pointer_v1` dihancurkan agar compositor melakukan warp.
                marshal(locked_surface, WL_SURFACE_COMMIT, 0, core::ptr::null_mut());
            }
        }
        marshal(
            locked_ptr,
            ZWP_LOCKED_PTR_DESTROY,
            WL_MARSHAL_FLAG_DESTROY,
            core::ptr::null_mut(),
        );
    }

    fn destroy_active_constraint(&mut self, hint_logical_pos: Option<(f64, f64)>) {
        // SAFETY: Menghancurkan proxy child sebelum constraint baru dibuat atau permukaan dilepas.
        unsafe {
            if !self.globals.locked_pointer.is_null() {
                let p = self.globals.locked_pointer;
                let surf = self.globals.locked_surface;
                Self::emit_locked_pointer_teardown(
                    p,
                    surf,
                    hint_logical_pos,
                    |proxy, op, flags, args| {
                        let _ = (self.lib.proxy_marshal_array_flags)(
                            proxy,
                            op,
                            core::ptr::null(),
                            1,
                            flags,
                            args,
                        );
                    },
                );
                self.globals.locked_pointer = core::ptr::null_mut();
            }
            if !self.globals.confined_pointer.is_null() {
                let p = self.globals.confined_pointer;
                let _ = (self.lib.proxy_marshal_array_flags)(
                    p,
                    ZWP_CONFINED_PTR_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
                self.globals.confined_pointer = core::ptr::null_mut();
            }
            if !self.globals.relative_pointer.is_null() {
                let p = self.globals.relative_pointer;
                let _ = (self.lib.proxy_marshal_array_flags)(
                    p,
                    ZWP_REL_PTR_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
                self.globals.relative_pointer = core::ptr::null_mut();
            }
            if !self.display.is_null() {
                let _ = (self.lib.display_flush)(self.display);
            }
        }
        self.globals.locked_surface = core::ptr::null_mut();
        self.globals.confined_surface = core::ptr::null_mut();
        self.globals.pointer_locked = false;
        self.globals.pointer_confined = false;
    }

    /// apply_pointer_constraint - Menerapkan mode `Free`/`Confined`/`Locked` dengan destruksi
    /// constraint lama sebelum membuat constraint baru dan mengirim posisi hint saat melepas `Locked`.
    pub fn apply_pointer_constraint(
        &mut self,
        window: &WaylandWindowHandle,
        mode: PointerConstraintMode,
        hint_logical_pos: Option<(f64, f64)>,
    ) -> bool {
        let target_surface = window.surface.cast::<c_void>();
        let desired = match mode {
            PointerConstraintMode::Free => ActiveConstraint::None,
            PointerConstraintMode::Confined(_) => ActiveConstraint::Confined(target_surface),
            PointerConstraintMode::Locked(_) => ActiveConstraint::Locked(target_surface),
        };
        let plan = plan_constraint_transition(self.current_constraint(), desired);
        if !plan.destroy_existing && !plan.create_new {
            return !matches!(desired, ActiveConstraint::None);
        }
        if plan.destroy_existing {
            self.destroy_active_constraint(if plan.send_position_hint {
                hint_logical_pos
            } else {
                None
            });
        }
        if !plan.create_new {
            return false;
        }
        if self.globals.pointer.is_null()
            || self.globals.pointer_constraints.is_null()
            || window.surface.is_null()
        {
            return false;
        }
        let globals_ptr = core::ptr::from_mut(self.globals.as_mut()).cast::<c_void>();
        match desired {
            ActiveConstraint::None => false,
            ActiveConstraint::Confined(_) => {
                let mut confine_args = [
                    WlArgument {
                        o: core::ptr::null_mut(),
                    },
                    WlArgument {
                        o: target_surface,
                    },
                    WlArgument {
                        o: self.globals.pointer,
                    },
                    WlArgument {
                        o: core::ptr::null_mut(),
                    },
                    WlArgument {
                        u: ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT,
                    },
                ];
                // SAFETY: `pointer_constraints`, `target_surface`, dan `pointer` valid;
                // constraint lama sudah dihancurkan di atas.
                unsafe {
                    let confined = (self.lib.proxy_marshal_array_flags)(
                        self.globals.pointer_constraints,
                        ZWP_PTR_CONSTRAINTS_CONFINE_POINTER,
                        self.lib.unstable_ptr.confined_pointer,
                        1,
                        0,
                        confine_args.as_mut_ptr(),
                    );
                    if confined.is_null() {
                        return false;
                    }
                    let _ = (self.lib.proxy_add_listener)(
                        confined,
                        core::ptr::from_ref(&CONFINED_POINTER_LISTENER).cast(),
                        globals_ptr,
                    );
                    self.globals.confined_pointer = confined;
                    self.globals.confined_surface = target_surface;
                    self.globals.pointer_confined = true;
                    let _ = (self.lib.display_flush)(self.display);
                }
                true
            }
            ActiveConstraint::Locked(_) => {
                if self.globals.relative_pointer_manager.is_null() {
                    return false;
                }
                let created_rel_ptr = self.globals.relative_pointer.is_null();
                // SAFETY: `relative_pointer_manager`, `pointer_constraints`, `pointer`, dan `wl_surface` valid.
                unsafe {
                    if created_rel_ptr {
                        let mut rel_args = [
                            WlArgument {
                                o: core::ptr::null_mut(),
                            },
                            WlArgument {
                                o: self.globals.pointer,
                            },
                        ];
                        let rel_ptr = (self.lib.proxy_marshal_array_flags)(
                            self.globals.relative_pointer_manager,
                            ZWP_REL_PTR_MGR_GET_RELATIVE_POINTER,
                            self.lib.unstable_ptr.relative_pointer,
                            1,
                            0,
                            rel_args.as_mut_ptr(),
                        );
                        if !rel_ptr.is_null() {
                            let _ = (self.lib.proxy_add_listener)(
                                rel_ptr,
                                core::ptr::from_ref(&RELATIVE_POINTER_LISTENER).cast(),
                                globals_ptr,
                            );
                            self.globals.relative_pointer = rel_ptr;
                        }
                    }
                    let mut lock_args = [
                        WlArgument {
                            o: core::ptr::null_mut(),
                        },
                        WlArgument {
                            o: target_surface,
                        },
                        WlArgument {
                            o: self.globals.pointer,
                        },
                        WlArgument {
                            o: core::ptr::null_mut(),
                        },
                        WlArgument {
                            u: ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT,
                        },
                    ];
                    let locked = (self.lib.proxy_marshal_array_flags)(
                        self.globals.pointer_constraints,
                        ZWP_PTR_CONSTRAINTS_LOCK_POINTER,
                        self.lib.unstable_ptr.locked_pointer,
                        1,
                        0,
                        lock_args.as_mut_ptr(),
                    );
                    if locked.is_null() {
                        if created_rel_ptr && !self.globals.relative_pointer.is_null() {
                            let p = self.globals.relative_pointer;
                            let _ = (self.lib.proxy_marshal_array_flags)(
                                p,
                                ZWP_REL_PTR_DESTROY,
                                core::ptr::null(),
                                1,
                                WL_MARSHAL_FLAG_DESTROY,
                                core::ptr::null_mut(),
                            );
                            self.globals.relative_pointer = core::ptr::null_mut();
                        }
                        return false;
                    }
                    let _ = (self.lib.proxy_add_listener)(
                        locked,
                        core::ptr::from_ref(&LOCKED_POINTER_LISTENER).cast(),
                        globals_ptr,
                    );
                    self.globals.locked_pointer = locked;
                    self.globals.locked_surface = target_surface;
                    self.globals.pointer_locked = true;
                    let _ = (self.lib.display_flush)(self.display);
                }
                true
            }
        }
    }

    /// lock_pointer - Mengunci pointer pada `window` melalui unstable pointer v1 bila didukung compositor.
    #[cfg(test)]
    pub fn lock_pointer(&mut self, window: &WaylandWindowHandle) -> bool {
        self.apply_pointer_constraint(
            window,
            PointerConstraintMode::Locked(windows_runtime::input::input_fabric::PointerLockReason::ClipPoint),
            None,
        )
    }

    /// set_custom_cursor_argb8888 - Mengunggah/menggunakan kembali kursor premultiplied `ARGB8888` di `wl_shm` LRU cache.
    pub fn set_custom_cursor_argb8888(
        &mut self,
        hash: u64,
        width: u32,
        height: u32,
        hotspot_x: u32,
        hotspot_y: u32,
        pixels_argb8888: &[u8],
        active_scale_120: u32,
    ) {
        if self.globals.shm.is_null()
            || self.globals.shm_pool_iface.is_null()
            || self.globals.buffer_iface.is_null()
            || width == 0
            || height == 0
            || width > MAX_CURSOR_DIM
            || height > MAX_CURSOR_DIM
        {
            return;
        }
        let Ok(expected) = usize::try_from(width)
            .ok()
            .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
            .and_then(|px| px.checked_mul(4))
            .ok_or(())
        else {
            return;
        };
        let Ok(size_i32) = i32::try_from(expected) else {
            return;
        };
        let Some(stride_u32) = width.checked_mul(4) else {
            return;
        };
        let Ok(stride_i32) = i32::try_from(stride_u32) else {
            return;
        };
        if pixels_argb8888.len() != expected {
            return;
        }
        ensure_cursor_surface_with_iface(&mut self.globals, self.lib.surface_iface);
        if self.globals.cursor_viewport.is_null()
            && !self.globals.cursor_surface.is_null()
            && !self.globals.viewporter.is_null()
            && !self.lib.scaling.viewport.is_null()
        {
            let mut vp_args = [
                WlArgument {
                    o: core::ptr::null_mut(),
                },
                WlArgument {
                    o: self.globals.cursor_surface,
                },
            ];
            // SAFETY: `wp_viewporter.get_viewport` opcode 1 signature `"no"`.
            let vp = unsafe {
                (self.lib.proxy_marshal_array_flags)(
                    self.globals.viewporter,
                    WP_VIEWPORTER_GET_VIEWPORT,
                    self.lib.scaling.viewport,
                    1,
                    0,
                    vp_args.as_mut_ptr(),
                )
            };
            if !vp.is_null() {
                self.globals.cursor_viewport = vp;
            }
        }
        let buffer = if let Some(hit) = self.globals.cursor_cache.get_hit_mut(hash, width, height) {
            hit.buffer
        } else {
            let Some(backing) = CursorShmBacking::create(pixels_argb8888) else {
                return;
            };
            let mut pool_args = [
                WlArgument {
                    o: core::ptr::null_mut(),
                },
                WlArgument {
                    h: backing.fd.as_raw(),
                },
                WlArgument { i: size_i32 },
            ];
            // SAFETY: `wl_shm.create_pool` opcode 0 signature `"nhi"`.
            let pool = unsafe {
                (self.lib.proxy_marshal_array_flags)(
                    self.globals.shm,
                    WL_SHM_CREATE_POOL,
                    self.globals.shm_pool_iface,
                    1,
                    0,
                    pool_args.as_mut_ptr(),
                )
            };
            if pool.is_null() {
                return;
            }
            let mut buf_args = [
                WlArgument {
                    o: core::ptr::null_mut(),
                },
                WlArgument { i: 0 },
                WlArgument {
                    i: i32::try_from(width).unwrap_or(1),
                },
                WlArgument {
                    i: i32::try_from(height).unwrap_or(1),
                },
                WlArgument { i: stride_i32 },
                WlArgument {
                    u: WL_SHM_FORMAT_ARGB8888,
                },
            ];
            // SAFETY: `wl_shm_pool.create_buffer` opcode 0 signature `"niiiiu"`.
            let buf = unsafe {
                (self.lib.proxy_marshal_array_flags)(
                    pool,
                    WL_SHM_POOL_CREATE_BUFFER,
                    self.globals.buffer_iface,
                    1,
                    0,
                    buf_args.as_mut_ptr(),
                )
            };
            if buf.is_null() {
                // SAFETY: Menghancurkan pool bila pembuatan buffer gagal.
                unsafe {
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        pool,
                        WL_SHM_POOL_DESTROY,
                        core::ptr::null(),
                        1,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                }
                return;
            }
            let mut in_use = Box::new(AtomicBool::new(false));
            let in_use_ptr = core::ptr::from_mut(in_use.as_mut()).cast::<c_void>();
            // SAFETY: `CURSOR_BUFFER_LISTENER` hidup `'static`; `in_use` baru di-drop setelah `wl_buffer.destroy`.
            let _ = unsafe {
                (self.lib.proxy_add_listener)(
                    buf,
                    core::ptr::from_ref(&CURSOR_BUFFER_LISTENER).cast(),
                    in_use_ptr,
                )
            };
            let entry = CursorShmEntry {
                _backing: backing,
                pool,
                buffer: buf,
                in_use,
            };
            let evicted = self
                .globals
                .cursor_cache
                .insert(hash, width, height, entry, |e| e.in_use.load(Ordering::Acquire));
            if let Some(old) = evicted {
                destroy_cursor_shm_entry(&self.globals, old);
            }
            buf
        };
        self.globals.cursor_hidden = false;
        self.globals.active_custom_cursor = Some(ActiveCustomCursorState {
            buffer,
            phys_w: width,
            phys_h: height,
            hotspot_x,
            hotspot_y,
            scale_120: active_scale_120,
        });
        apply_wayland_cursor_visibility(&mut self.globals);
        if !self.display.is_null() {
            // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
            unsafe {
                let _ = (self.lib.display_flush)(self.display);
            }
        }
    }

    /// set_system_cursor_shape - Mengaktifkan kursor sistem standar melalui `wp_cursor_shape_device_v1`.
    pub fn set_system_cursor_shape(&mut self, shape: u32) {
        self.globals.cursor_hidden = false;
        self.globals.active_custom_cursor = None;
        self.globals.active_cursor_shape = if shape == 0 {
            WP_CURSOR_SHAPE_DEFAULT
        } else {
            shape
        };
        apply_wayland_cursor_visibility(&mut self.globals);
        if !self.display.is_null() {
            // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
            unsafe {
                let _ = (self.lib.display_flush)(self.display);
            }
        }
    }

    /// set_cursor_hidden - Menyembunyikan atau memulihkan kursor sistem Wayland pada jendela aktif.
    pub fn set_cursor_hidden(&mut self, hidden: bool) {
        self.globals.cursor_hidden = hidden;
        apply_wayland_cursor_visibility(&mut self.globals);
        if !self.display.is_null() {
            // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
            unsafe {
                let _ = (self.lib.display_flush)(self.display);
            }
        }
    }

    /// unlock_pointer - Menghancurkan proxy `zwp_locked_pointer_v1`, `zwp_confined_pointer_v1`, dan `zwp_relative_pointer_v1`.
    pub fn unlock_pointer(&mut self) {
        self.destroy_active_constraint(None);
    }

    /// destroy_window - Menghancurkan `xdg_toplevel`, `xdg_surface`, dan `wl_surface` berurutan.
    pub fn destroy_window(&mut self, window: Box<WaylandWindowHandle>) {
        let surf = window.surface.cast::<c_void>();
        if should_unlock_on_destroy(self.globals.locked_surface, surf)
            || should_unlock_on_destroy(self.globals.confined_surface, surf)
        {
            self.unlock_pointer();
        }
        destroy_window_proxies(
            self.lib,
            self.display,
            window.fractional_scale.cast::<c_void>(),
            window.viewport.cast::<c_void>(),
            window.xdg_toplevel.cast::<c_void>(),
            window.xdg_surface.cast::<c_void>(),
            window.surface.cast::<c_void>(),
        );
        if !window.icon_buffer.is_null() {
            // SAFETY: `icon_buffer` adalah `wl_buffer*` milik jendela ini.
            unsafe {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    window.icon_buffer,
                    WL_BUFFER_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
        }
        drop(window);
    }

    /// roundtrip - Menjalankan `wl_display_roundtrip` sinkron.
    pub fn roundtrip(&self) -> Result<(), String> {
        // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
        let rc = unsafe { (self.lib.display_roundtrip)(self.display) };
        if rc < 0 {
            Err("wl_display_roundtrip failed".to_string())
        } else {
            Ok(())
        }
    }

    /// dispatch_pending - Memproses antrean event Wayland yang sudah masuk tanpa memblokir.
    pub fn dispatch_pending(&self) -> Result<(), String> {
        // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
        let rc = unsafe { (self.lib.display_dispatch_pending)(self.display) };
        // SAFETY: Flush permintaan tertunda (mis. `pong`/`ack_configure`).
        let _ = unsafe { (self.lib.display_flush)(self.display) };
        if rc < 0 {
            Err("wl_display_dispatch_pending failed".to_string())
        } else {
            Ok(())
        }
    }

    fn sync_pending_clipboard_selection(&mut self) {
        if !self.globals.selection_dirty {
            return;
        }
        self.globals.selection_dirty = false;
        let offer = self.globals.selection_offer;
        let Some(mime) = self.globals.selection_mime else {
            return;
        };
        if offer.is_null() {
            return;
        }
        const O_CLOEXEC: c_int = 0x8_0000;
        const O_NONBLOCK: c_int = 0x800;
        const MAX_CLIPBOARD_BYTES: usize = 256 * 1024;
        let mut fds = [-1 as c_int; 2];
        // SAFETY: `fds` writable array 2 elemen `c_int`.
        if unsafe { pipe2(fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) } != 0 {
            return;
        }
        let read_fd = fds[0];
        let write_fd = fds[1];
        let mut args = [
            WlArgument { s: mime.as_ptr() },
            WlArgument { h: write_fd },
        ];
        // SAFETY: `wl_data_offer.receive` signature `"sh"` (opcode 1); `write_fd` ditutup segera sesudah dikirim.
        unsafe {
            let ver = (self.lib.proxy_get_version)(offer);
            let _ = (self.lib.proxy_marshal_array_flags)(
                offer,
                WL_DATA_OFFER_RECEIVE,
                core::ptr::null(),
                ver,
                0,
                args.as_mut_ptr(),
            );
            let _ = close(write_fd);
            let _ = (self.lib.display_flush)(self.display);
        }
        let mut collected = Vec::new();
        let mut buf = [0u8; 4096];
        let start = std::time::Instant::now();
        while collected.len() < MAX_CLIPBOARD_BYTES
            && start.elapsed() < std::time::Duration::from_millis(120)
        {
            let mut pfd = linux_host::platform::syscall::PollFdLayout {
                fd: read_fd,
                events: 1, // POLLIN
                revents: 0,
            };
            // SAFETY: `pfd` valid selama panggilan `poll`.
            let ready = unsafe { poll(&mut pfd, 1, 25) };
            if ready <= 0 {
                if ready == 0 && !collected.is_empty() {
                    break;
                }
                if ready < 0 {
                    break;
                }
                continue;
            }
            let room = MAX_CLIPBOARD_BYTES.saturating_sub(collected.len()).min(buf.len());
            // SAFETY: `read_fd` valid dan `buf` writable sepanjang `room` byte.
            let n = unsafe { read(read_fd, buf.as_mut_ptr().cast::<c_void>(), room) };
            if n > 0 {
                let Ok(count) = usize::try_from(n) else {
                    break;
                };
                collected.extend_from_slice(&buf[..count]);
            } else if n == 0 || (pfd.revents & (0x0008 | 0x0010)) != 0 {
                break;
            }
        }
        // SAFETY: Menutup ujung baca pipe clipboard.
        let _ = unsafe { close(read_fd) };
        if !collected.is_empty() {
            let text = String::from_utf8_lossy(&collected);
            crate::user32_api::store_shared_clipboard_utf8(&text);
        }
    }

    /// is_disconnected - `true` jika socket compositor Wayland telah tertutup atau gagal dispatch.
    pub fn is_disconnected(&self) -> bool {
        self.globals.disconnected
    }

    /// pump_events - Melakukan `poll` pada `wl_display_get_fd` hingga `timeout_ms` lalu menguras event input.
    pub fn pump_events(&mut self, timeout_ms: i32) -> Vec<WaylandInputEvent> {
        // SAFETY: `self.display` valid selama `WaylandConnection` hidup.
        unsafe {
            let _ = (self.lib.display_flush)(self.display);
            let _ = (self.lib.display_dispatch_pending)(self.display);
            let fd = (self.lib.display_get_fd)(self.display);
            if fd >= 0 {
                let mut pfd = linux_host::platform::syscall::PollFdLayout {
                    fd,
                    events: 1, // POLLIN
                    revents: 0,
                };
                let ready = poll(&mut pfd, 1, timeout_ms.max(0));
                if ready > 0 && (pfd.revents & (0x0008 | 0x0010)) != 0 {
                    // Compositor menutup socket (POLLERR | POLLHUP); hentikan dispatch.
                    self.globals.disconnected = true;
                    return core::mem::take(&mut self.globals.input_events);
                }
                if ready > 0 && (pfd.revents & 1) != 0 {
                    if (self.lib.display_dispatch)(self.display) < 0 {
                        self.globals.disconnected = true;
                    }
                    let _ = (self.lib.display_flush)(self.display);
                }
            }
        }
        self.sync_pending_clipboard_selection();
        core::mem::take(&mut self.globals.input_events)
    }
}

impl Drop for WaylandConnection {
    fn drop(&mut self) {
        self.unlock_pointer();
        let cached = self.globals.cursor_cache.drain_all();
        for entry in cached {
            destroy_cursor_shm_entry(&self.globals, entry);
        }
        // SAFETY: Menutup seluruh proxy global lalu memutus `wl_display` tepat sekali saat `Drop`.
        unsafe {
            if !self.globals.toplevel_icon_manager.is_null() {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    self.globals.toplevel_icon_manager,
                    XDG_TOPLEVEL_ICON_MGR_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
                self.globals.toplevel_icon_manager = core::ptr::null_mut();
            }
            if !self.globals.cursor_viewport.is_null() {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    self.globals.cursor_viewport,
                    WP_VIEWPORT_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
                self.globals.cursor_viewport = core::ptr::null_mut();
            }
            if !self.globals.cursor_surface.is_null() {
                let ver = (self.lib.proxy_get_version)(self.globals.cursor_surface);
                let _ = (self.lib.proxy_marshal_array_flags)(
                    self.globals.cursor_surface,
                    WL_SURFACE_DESTROY,
                    core::ptr::null(),
                    ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
                self.globals.cursor_surface = core::ptr::null_mut();
            }
            if !self.globals.shm.is_null() {
                let ver = (self.lib.proxy_get_version)(self.globals.shm);
                if ver >= 2 {
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        self.globals.shm,
                        WL_SHM_RELEASE,
                        core::ptr::null(),
                        ver,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                } else {
                    (self.lib.proxy_destroy)(self.globals.shm);
                }
                self.globals.shm = core::ptr::null_mut();
            }
            if !self.globals.selection_offer.is_null() {
                destroy_data_offer(&self.globals, self.globals.selection_offer);
                self.globals.selection_offer = core::ptr::null_mut();
            }
            for item in core::mem::take(&mut self.globals.pending_offers) {
                destroy_data_offer(&self.globals, item.offer);
            }
            if !self.globals.data_device.is_null() {
                let ver = (self.lib.proxy_get_version)(self.globals.data_device);
                if ver >= 2 {
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        self.globals.data_device,
                        WL_DATA_DEVICE_RELEASE,
                        core::ptr::null(),
                        ver,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                } else {
                    (self.lib.proxy_destroy)(self.globals.data_device);
                }
            }
            if !self.globals.data_device_manager.is_null() {
                (self.lib.proxy_destroy)(self.globals.data_device_manager);
            }
            if !self.globals.fractional_scale_manager.is_null() {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    self.globals.fractional_scale_manager,
                    WP_FRACTIONAL_SCALE_MGR_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            if !self.globals.viewporter.is_null() {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    self.globals.viewporter,
                    WP_VIEWPORTER_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            if !self.globals.cursor_shape_device.is_null() {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    self.globals.cursor_shape_device,
                    WP_CURSOR_SHAPE_DEV_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            if !self.globals.cursor_shape_manager.is_null() {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    self.globals.cursor_shape_manager,
                    WP_CURSOR_SHAPE_MGR_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            if !self.globals.pointer_constraints.is_null() {
                (self.lib.proxy_destroy)(self.globals.pointer_constraints);
            }
            if !self.globals.relative_pointer_manager.is_null() {
                (self.lib.proxy_destroy)(self.globals.relative_pointer_manager);
            }
            if !self.globals.pointer.is_null() {
                let ver = (self.lib.proxy_get_version)(self.globals.pointer);
                if ver >= 3 {
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        self.globals.pointer,
                        WL_POINTER_RELEASE,
                        core::ptr::null(),
                        ver,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                } else {
                    (self.lib.proxy_destroy)(self.globals.pointer);
                }
            }
            if !self.globals.keyboard.is_null() {
                let ver = (self.lib.proxy_get_version)(self.globals.keyboard);
                if ver >= 3 {
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        self.globals.keyboard,
                        WL_KEYBOARD_RELEASE,
                        core::ptr::null(),
                        ver,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                } else {
                    (self.lib.proxy_destroy)(self.globals.keyboard);
                }
            }
            if !self.globals.output.is_null() {
                (self.lib.proxy_destroy)(self.globals.output);
            }
            if !self.globals.seat.is_null() {
                (self.lib.proxy_destroy)(self.globals.seat);
            }
            if !self.globals.wm_base.is_null() {
                let ver = (self.lib.proxy_get_version)(self.globals.wm_base);
                let _ = (self.lib.proxy_marshal_array_flags)(
                    self.globals.wm_base,
                    XDG_WM_BASE_DESTROY,
                    core::ptr::null(),
                    ver,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            if !self.globals.compositor.is_null() {
                (self.lib.proxy_destroy)(self.globals.compositor);
            }
            if !self.registry.is_null() {
                (self.lib.proxy_destroy)(self.registry);
            }
            if !self.display.is_null() {
                (self.lib.display_disconnect)(self.display);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wayland_client_opens_configures_and_destroys_real_window() {
        let missing = WaylandConnection::connect_to(Some("nonexistent-test-socket-999"));
        assert!(missing.is_err());

        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return;
        }
        let mut conn = match WaylandConnection::connect() {
            Ok(c) => c,
            Err(err) => panic!("expected live Wayland display: {err}"),
        };
        assert!(!conn.display_ptr().is_null());
        let win = match conn.create_window("win64-test", 320, 240) {
            Ok(w) => w,
            Err(err) => panic!("create_window failed: {err}"),
        };
        assert!(!win.display.is_null());
        assert!(!win.surface.is_null());
        assert!(win.configured());
        assert!(!win.closed());
        assert!(win.width() > 0 && win.height() > 0);
        assert!(conn.roundtrip().is_ok());
        conn.destroy_window(win);
    }

    #[test]
    fn wayland_library_stays_resident_across_failed_connects() {
        let first = WaylandLibrary::get();
        assert!(first.is_ok());
        let missing = WaylandConnection::connect_to(Some("nonexistent-test-socket-999"));
        assert!(missing.is_err());
        let second = WaylandLibrary::get();
        assert!(second.is_ok());
        if let (Ok(a), Ok(b)) = (first, second) {
            assert_eq!(core::ptr::from_ref(a), core::ptr::from_ref(b));
        }
    }

    #[test]
    fn wayland_pointer_lock_guards_target_surface_and_destroy_matching() {
        let surf_a = core::ptr::without_provenance_mut::<c_void>(0x1000);
        let surf_b = core::ptr::without_provenance_mut::<c_void>(0x2000);
        let lp_fake = core::ptr::without_provenance_mut::<c_void>(0x3000);

        assert!(!should_unlock_on_destroy(core::ptr::null_mut(), surf_a));
        assert!(!should_unlock_on_destroy(surf_a, surf_b));
        assert!(should_unlock_on_destroy(surf_a, surf_a));

        assert!(!needs_relock(lp_fake, surf_a, surf_a));
        assert!(needs_relock(lp_fake, surf_a, surf_b));
        assert!(!needs_relock(core::ptr::null_mut(), core::ptr::null_mut(), surf_a));

        if std::env::var_os("WAYLAND_DISPLAY").is_some()
            && let Ok(mut conn) = WaylandConnection::connect()
            && let (Ok(win_a), Ok(win_b)) = (
                conn.create_window("lock-a", 64, 64),
                conn.create_window("lock-b", 64, 64),
            )
        {
            let locked_a = conn.lock_pointer(&win_a);
            let surf_a_ptr = win_a.surface.cast::<c_void>();
            conn.destroy_window(win_b);
            if locked_a {
                assert_eq!(conn.globals.locked_surface, surf_a_ptr);
                assert!(!conn.globals.locked_pointer.is_null());
            }
            conn.destroy_window(win_a);
            assert!(conn.globals.locked_surface.is_null());
            assert!(conn.globals.locked_pointer.is_null());
        }
    }

    #[test]
    fn wayland_fractional_scale_math_handles_all_scales_and_bounds() {
        assert_eq!(FractionalScale120::from_raw_or_unity(0), FractionalScale120::UNITY);
        assert_eq!(FractionalScale120::UNITY.raw(), 120);
        assert_eq!(FractionalScale120::from_integer_scale(0).raw(), 120);
        assert_eq!(FractionalScale120::from_integer_scale(-2).raw(), 120);
        assert_eq!(FractionalScale120::from_integer_scale(2).raw(), 240);

        let scale_100 = FractionalScale120::from_raw_or_unity(120);
        let scale_125 = FractionalScale120::from_raw_or_unity(150);
        let scale_150 = FractionalScale120::from_raw_or_unity(180);
        let scale_175 = FractionalScale120::from_raw_or_unity(210);
        let scale_200 = FractionalScale120::from_raw_or_unity(240);

        assert_eq!(physical_to_logical_dim(1920, scale_100), 1920);
        assert_eq!(physical_to_logical_dim(1920, scale_125), 1536);
        assert_eq!(physical_to_logical_dim(1080, scale_125), 864);
        assert_eq!(physical_to_logical_dim(1920, scale_150), 1280);
        assert_eq!(physical_to_logical_dim(1080, scale_150), 720);
        assert_eq!(physical_to_logical_dim(1920, scale_175), 1097);
        assert_eq!(physical_to_logical_dim(1080, scale_175), 617);
        assert_eq!(physical_to_logical_dim(1920, scale_200), 960);
        assert_eq!(physical_to_logical_dim(0, scale_125), 1);
        assert_eq!(physical_to_logical_dim(-50, scale_125), 1);

        assert_eq!(logical_coord_to_physical(0.0, scale_125), 0);
        assert_eq!(logical_coord_to_physical(768.0, scale_125), 960);
        assert_eq!(logical_coord_to_physical(1536.0, scale_125), 1920);
        assert_eq!(logical_coord_to_physical(432.0, scale_125), 540);
        assert_eq!(logical_coord_to_physical(864.0, scale_125), 1080);
        assert_eq!(logical_coord_to_physical(-4.0, scale_125), -5);
        assert_eq!(logical_coord_to_physical(f64::NAN, scale_125), 0);

        assert!(should_be_fullscreen(1920, 1080, 1920, 1080));
        assert!(!should_be_fullscreen(1280, 720, 1920, 1080));
        assert!(!should_be_fullscreen(320, 240, 1920, 1080));
        assert!(!should_be_fullscreen(0, 1080, 1920, 1080));

        // Simulasi `on_preferred_scale` dinamis dengan proxy null: tidak boleh deref null
        // dan tidak boleh menimpa ukuran fisik guest.
        let lib = match WaylandLibrary::get() {
            Ok(l) => l,
            Err(err) => panic!("expected libwayland-client.so.0: {err}"),
        };
        let mut ctx = WindowCallbackCtx {
            proxy_marshal_array_flags: lib.proxy_marshal_array_flags,
            proxy_get_version: lib.proxy_get_version,
            display_flush: lib.display_flush,
            display: core::ptr::null_mut(),
            wl_surface: core::ptr::null_mut(),
            phys_width: 1920,
            phys_height: 1080,
            logical_width: 1920,
            logical_height: 1080,
            configured_max_width: 0,
            configured_max_height: 0,
            scale_120: FractionalScale120::UNITY,
            fullscreen: false,
            configured: false,
            closed: false,
            viewport: core::ptr::null_mut(),
            xdg_surface: core::ptr::null_mut(),
        };
        let ctx_ptr = core::ptr::from_mut(&mut ctx).cast::<c_void>();
        // SAFETY: `ctx_ptr` menunjuk `WindowCallbackCtx` lokal yang valid dan seluruh proxy null.
        unsafe {
            on_preferred_scale(ctx_ptr, core::ptr::null_mut(), 180);
        }
        assert_eq!(ctx.scale_120.raw(), 180);
        assert_eq!(ctx.phys_width, 1920);
        assert_eq!(ctx.phys_height, 1080);
        // Tanpa `wp_viewport`, `logical_width`/`logical_height` tetap ukuran fisik agar tidak terpotong.
        assert_eq!(ctx.logical_width, 1920);
        assert_eq!(ctx.logical_height, 1080);
        // Dengan `wp_viewport`, `effective_scale_120` memakai `ctx.scale_120` (180 -> 1280x720).
        let eff_with_vp = effective_scale_120(
            ctx.scale_120,
            core::ptr::without_provenance_mut::<c_void>(0x4000),
        );
        assert_eq!(physical_to_logical_dim(ctx.phys_width, eff_with_vp), 1280);
        assert_eq!(physical_to_logical_dim(ctx.phys_height, eff_with_vp), 720);

        // `preferred_scale(0)` wajib fallback ke 120 (1.0x), bukan divide-by-zero.
        // SAFETY: `ctx_ptr` valid dan seluruh proxy null.
        unsafe {
            on_preferred_scale(ctx_ptr, core::ptr::null_mut(), 0);
        }
        assert_eq!(ctx.scale_120, FractionalScale120::UNITY);
        assert_eq!(ctx.logical_width, 1920);
        assert_eq!(ctx.logical_height, 1080);
    }

    #[test]
    fn wayland_review_fixes_no_viewporter_fallback_and_fullscreen_state_parsing() {
        // Important #3: tanpa `wp_viewporter`, skala efektif adalah `UNITY` (tidak mengecilkan geometry).
        let scale_150 = FractionalScale120::from_raw_or_unity(180);
        assert_eq!(
            effective_scale_120(scale_150, core::ptr::null_mut()),
            FractionalScale120::UNITY
        );
        let fake_vp = core::ptr::without_provenance_mut::<c_void>(0x4000);
        assert_eq!(effective_scale_120(scale_150, fake_vp), scale_150);

        let lib = match WaylandLibrary::get() {
            Ok(l) => l,
            Err(err) => panic!("expected libwayland-client.so.0: {err}"),
        };
        let mut ctx_no_vp = WindowCallbackCtx {
            proxy_marshal_array_flags: lib.proxy_marshal_array_flags,
            proxy_get_version: lib.proxy_get_version,
            display_flush: lib.display_flush,
            display: core::ptr::null_mut(),
            wl_surface: core::ptr::null_mut(),
            phys_width: 1920,
            phys_height: 1080,
            logical_width: 1920,
            logical_height: 1080,
            configured_max_width: 0,
            configured_max_height: 0,
            scale_120: scale_150,
            fullscreen: false,
            configured: false,
            closed: false,
            viewport: core::ptr::null_mut(),
            xdg_surface: core::ptr::null_mut(),
        };
        apply_surface_geometry(&mut ctx_no_vp);
        // Karena `viewport` null, ukuran logis tetap ukuran buffer fisik (1920x1080), bukan 1280x720.
        assert_eq!(ctx_no_vp.logical_width, 1920);
        assert_eq!(ctx_no_vp.logical_height, 1080);

        // Important #5: `parse_toplevel_fullscreen_state` membaca `wl_array` dan tidak panik pada null.
        assert_eq!(parse_toplevel_fullscreen_state(core::ptr::null_mut()), None);
        let states_fs: [u32; 2] = [4, XDG_TOPLEVEL_STATE_FULLSCREEN];
        let arr_fs = WlArray {
            size: u64::try_from(core::mem::size_of_val(&states_fs)).unwrap_or(0),
            alloc: u64::try_from(core::mem::size_of_val(&states_fs)).unwrap_or(0),
            data: states_fs.as_ptr().cast_mut().cast::<c_void>(),
        };
        assert_eq!(
            parse_toplevel_fullscreen_state(core::ptr::from_ref(&arr_fs).cast_mut().cast()),
            Some(true)
        );
        let states_win: [u32; 1] = [4];
        let arr_win = WlArray {
            size: u64::try_from(core::mem::size_of_val(&states_win)).unwrap_or(0),
            alloc: u64::try_from(core::mem::size_of_val(&states_win)).unwrap_or(0),
            data: states_win.as_ptr().cast_mut().cast::<c_void>(),
        };
        assert_eq!(
            parse_toplevel_fullscreen_state(core::ptr::from_ref(&arr_win).cast_mut().cast()),
            Some(false)
        );
        // `on_xdg_toplevel_configure` tidak menimpa `phys_width`/`phys_height` dan memperbarui `fullscreen`.
        let ctx_ptr = core::ptr::from_mut(&mut ctx_no_vp).cast::<c_void>();
        // SAFETY: `ctx_ptr` dan `arr_fs` valid sepanjang panggilan.
        unsafe {
            on_xdg_toplevel_configure(
                ctx_ptr,
                core::ptr::null_mut(),
                1536,
                864,
                core::ptr::from_ref(&arr_fs).cast_mut().cast(),
            );
        }
        assert_eq!(ctx_no_vp.phys_width, 1920);
        assert_eq!(ctx_no_vp.phys_height, 1080);
        assert!(ctx_no_vp.fullscreen);
        assert_eq!(ctx_no_vp.configured_max_width, 1536);
        assert_eq!(ctx_no_vp.configured_max_height, 864);
    }

    #[test]
    fn wayland_live_window_applies_fractional_scale_viewport_and_fullscreen_transition() {
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            return;
        }
        let mut conn = match WaylandConnection::connect() {
            Ok(c) => c,
            Err(err) => panic!("expected live Wayland display: {err}"),
        };
        let (out_w, out_h) = conn.output_dimensions();
        let mut win = match conn.create_window("win64-scale-test", 320, 240) {
            Ok(w) => w,
            Err(err) => panic!("create_window failed: {err}"),
        };
        assert_eq!(win.physical_dimensions(), (320, 240));
        assert!(!win.is_fullscreen());
        assert!(win.scale_120().raw() >= 120);
        assert!(conn.roundtrip().is_ok());

        conn.resize_window(&mut win, out_w, out_h);
        assert!(win.is_fullscreen());
        assert_eq!(win.physical_dimensions(), (out_w, out_h));
        assert!(conn.roundtrip().is_ok());

        conn.resize_window(&mut win, 640, 360);
        assert!(!win.is_fullscreen());
        assert_eq!(win.physical_dimensions(), (640, 360));
        assert!(conn.roundtrip().is_ok());

        conn.destroy_window(win);
    }

    fn make_test_globals(lib: &'static WaylandLibrary) -> RegistryGlobals {
        RegistryGlobals {
            proxy_marshal_array_flags: lib.proxy_marshal_array_flags,
            proxy_add_listener: lib.proxy_add_listener,
            proxy_get_version: lib.proxy_get_version,
            compositor_iface: lib.compositor_iface,
            seat_iface: lib.seat_iface,
            pointer_iface: lib.pointer_iface,
            keyboard_iface: lib.keyboard_iface,
            output_iface: lib.output_iface,
            shm_iface: lib.shm_iface,
            shm_pool_iface: lib.shm_pool_iface,
            buffer_iface: lib.buffer_iface,
            data_device_mgr_iface: lib.data_device_mgr_iface,
            data_device_iface: lib.data_device_iface,
            xdg_wm_base_iface: lib.xdg.wm_base,
            rel_ptr_mgr_iface: lib.unstable_ptr.relative_pointer_manager,
            ptr_constraints_iface: lib.unstable_ptr.pointer_constraints,
            viewporter_iface: lib.scaling.viewporter,
            fractional_scale_mgr_iface: lib.scaling.fractional_scale_manager,
            cursor_shape_mgr_iface: lib.cursor_shape.manager,
            cursor_shape_dev_iface: lib.cursor_shape.device,
            toplevel_icon_mgr_iface: lib.toplevel_icon.manager,
            compositor: core::ptr::null_mut(),
            shm: core::ptr::null_mut(),
            wm_base: core::ptr::null_mut(),
            seat: core::ptr::null_mut(),
            pointer: core::ptr::null_mut(),
            keyboard: core::ptr::null_mut(),
            output: core::ptr::null_mut(),
            cursor_surface: core::ptr::null_mut(),
            cursor_viewport: core::ptr::null_mut(),
            cursor_cache: CursorLruTable::new(CURSOR_CACHE_CAPACITY),
            active_custom_cursor: None,
            active_cursor_shape: WP_CURSOR_SHAPE_DEFAULT,
            last_attached_was_custom: false,
            data_device_manager: core::ptr::null_mut(),
            data_device: core::ptr::null_mut(),
            pending_offers: Vec::new(),
            selection_offer: core::ptr::null_mut(),
            selection_mime: None,
            selection_dirty: false,
            relative_pointer_manager: core::ptr::null_mut(),
            pointer_constraints: core::ptr::null_mut(),
            viewporter: core::ptr::null_mut(),
            fractional_scale_manager: core::ptr::null_mut(),
            cursor_shape_manager: core::ptr::null_mut(),
            cursor_shape_device: core::ptr::null_mut(),
            toplevel_icon_manager: core::ptr::null_mut(),
            relative_pointer: core::ptr::null_mut(),
            locked_pointer: core::ptr::null_mut(),
            locked_surface: core::ptr::null_mut(),
            confined_pointer: core::ptr::null_mut(),
            confined_surface: core::ptr::null_mut(),
            pointer_version: 0,
            pending_frame: PendingPointerFrame::default(),
            pointer_locked: false,
            pointer_confined: false,
            pointer_inside: false,
            pointer_enter_serial: 0,
            cursor_hidden: false,
            output_width: 1920,
            output_height: 1080,
            output_scale: 1,
            seat_capabilities: 0,
            xkb: XkbKeymapState::new(),
            input_events: Vec::new(),
            last_motion_time: 0,
            disconnected: false,
        }
    }

    #[test]
    fn wayland_client_keyboard_event_carries_xkb_utf32_and_modifiers() {
        let lib = match WaylandLibrary::get() {
            Ok(l) => l,
            Err(err) => panic!("expected libwayland-client.so.0: {err}"),
        };
        let mut globals = Box::new(make_test_globals(lib));
        let data = core::ptr::from_mut(globals.as_mut()).cast::<c_void>();
        let bytes = crate::backend::input::xkb::tests::MINIMAL_US_KEYMAP.as_bytes();
        let fd = crate::backend::input::xkb::tests::write_pipe_fd(bytes);
        let len = u32::try_from(bytes.len()).unwrap_or(0);
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` lokal yang valid.
        unsafe {
            on_kbd_keymap(data, core::ptr::null_mut(), 1, fd, len);
            on_kbd_modifiers(data, core::ptr::null_mut(), 1, 1, 0, 0, 0);
            on_kbd_key(data, core::ptr::null_mut(), 2, 100, 3, 1);
            on_kbd_key(data, core::ptr::null_mut(), 3, 110, 3, 0);
        }
        assert_eq!(globals.input_events.len(), 3);
        match globals.input_events[0] {
            WaylandInputEvent::Modifiers { mods } => assert!(mods.shift),
            other => panic!("expected Modifiers event, got {other:?}"),
        }
        match globals.input_events[1] {
            WaylandInputEvent::Key {
                key,
                pressed,
                time_ms,
                key_text,
            } => {
                assert_eq!(key, 3);
                assert!(pressed);
                assert_eq!(time_ms, 100);
                assert_eq!(key_text, XkbKeyText::Char(u32::from(b'@')));
            }
            other => panic!("expected Key press event, got {other:?}"),
        }
        match globals.input_events[2] {
            WaylandInputEvent::Key {
                key,
                pressed,
                key_text,
                ..
            } => {
                assert_eq!(key, 3);
                assert!(!pressed);
                assert_eq!(key_text, XkbKeyText::NoChar);
            }
            other => panic!("expected Key release event, got {other:?}"),
        }
    }

    #[test]
    fn wayland_client_pointer_frame_batches_axis_value120_and_falls_back_below_v5() {
        let lib = match WaylandLibrary::get() {
            Ok(l) => l,
            Err(err) => panic!("expected libwayland-client.so.0: {err}"),
        };
        let mut globals = Box::new(make_test_globals(lib));
        let data = core::ptr::from_mut(globals.as_mut()).cast::<c_void>();
        globals.pointer_version = 8;
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` lokal yang valid.
        unsafe {
            on_ptr_axis_value120(data, core::ptr::null_mut(), 0, 120);
            on_ptr_axis(data, core::ptr::null_mut(), 77, 0, 15 * 256);
            on_ptr_axis_value120(data, core::ptr::null_mut(), 1, -120);
            assert!(globals.input_events.is_empty());
            on_ptr_frame(data, core::ptr::null_mut());
        }
        assert_eq!(globals.input_events.len(), 1);
        match globals.input_events[0] {
            WaylandInputEvent::PointerAxis {
                vertical_delta_120,
                horizontal_delta_120,
                time_ms,
            } => {
                assert_eq!(vertical_delta_120, -120);
                assert_eq!(horizontal_delta_120, -120);
                assert_eq!(time_ms, 77);
            }
            other => panic!("expected PointerAxis event, got {other:?}"),
        }

        // Fallback v1..v4: tanpa `wl_pointer.frame`, event `axis` dipancarkan langsung.
        globals.input_events.clear();
        globals.pointer_version = 4;
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` lokal yang valid.
        unsafe {
            on_ptr_axis(data, core::ptr::null_mut(), 88, 0, 15 * 256);
        }
        assert_eq!(globals.input_events.len(), 1);
        match globals.input_events[0] {
            WaylandInputEvent::PointerAxis {
                vertical_delta_120,
                horizontal_delta_120,
                time_ms,
            } => {
                assert_eq!(vertical_delta_120, -120);
                assert_eq!(horizontal_delta_120, 0);
                assert_eq!(time_ms, 88);
            }
            other => panic!("expected PointerAxis fallback event, got {other:?}"),
        }
    }

    #[test]
    fn wayland_client_constraint_transition_destroys_previous_before_creating_new() {
        let surf_a = core::ptr::without_provenance_mut::<c_void>(0x1000);
        let surf_b = core::ptr::without_provenance_mut::<c_void>(0x2000);
        let cur_locked_a = ActiveConstraint::Locked(surf_a);
        let cur_confined_a = ActiveConstraint::Confined(surf_a);

        let same_locked = plan_constraint_transition(cur_locked_a, ActiveConstraint::Locked(surf_a));
        assert!(!same_locked.destroy_existing);
        assert!(!same_locked.create_new);
        assert!(!same_locked.send_position_hint);

        let lock_to_confine =
            plan_constraint_transition(cur_locked_a, ActiveConstraint::Confined(surf_a));
        assert!(lock_to_confine.destroy_existing);
        assert!(lock_to_confine.send_position_hint);
        assert!(lock_to_confine.create_new);

        let confine_to_lock =
            plan_constraint_transition(cur_confined_a, ActiveConstraint::Locked(surf_a));
        assert!(confine_to_lock.destroy_existing);
        assert!(!confine_to_lock.send_position_hint);
        assert!(confine_to_lock.create_new);

        let switch_surf =
            plan_constraint_transition(cur_locked_a, ActiveConstraint::Locked(surf_b));
        assert!(switch_surf.destroy_existing);
        assert!(switch_surf.send_position_hint);
        assert!(switch_surf.create_new);

        let unlock = plan_constraint_transition(cur_locked_a, ActiveConstraint::None);
        assert!(unlock.destroy_existing);
        assert!(unlock.send_position_hint);
        assert!(!unlock.create_new);
    }

    #[test]
    fn wayland_client_pointer_frame_preserves_order_of_axis_button_and_motion() {
        let lib = match WaylandLibrary::get() {
            Ok(l) => l,
            Err(err) => panic!("expected libwayland-client.so.0: {err}"),
        };
        let mut globals = Box::new(make_test_globals(lib));
        let data = core::ptr::from_mut(globals.as_mut()).cast::<c_void>();
        globals.pointer_version = 8;
        // SAFETY: `data` menunjuk `Box<RegistryGlobals>` lokal yang valid.
        unsafe {
            on_ptr_axis_value120(data, core::ptr::null_mut(), 0, -120);
            on_ptr_axis(data, core::ptr::null_mut(), 91, 0, -15 * 256);
            on_ptr_button(data, core::ptr::null_mut(), 1, 92, 0x110, 1);
            on_ptr_motion(data, core::ptr::null_mut(), 93, 42 * 256, 84 * 256);
            assert!(
                globals.input_events.is_empty(),
                "seluruh event pointer v5+ harus menunggu wl_pointer.frame"
            );
            on_ptr_frame(data, core::ptr::null_mut());
        }
        assert_eq!(globals.input_events.len(), 3);
        assert!(matches!(
            globals.input_events[0],
            WaylandInputEvent::PointerAxis {
                vertical_delta_120: 120,
                horizontal_delta_120: 0,
                time_ms: 91
            }
        ));
        assert!(matches!(
            globals.input_events[1],
            WaylandInputEvent::PointerButton {
                button: 0x110,
                pressed: true,
                time_ms: 92
            }
        ));
        assert!(matches!(
            globals.input_events[2],
            WaylandInputEvent::PointerMotion { time_ms: 93, .. }
        ));
    }

    #[test]
    fn wayland_client_locked_pointer_teardown_commits_surface_after_hint() {
        let locked_ptr = core::ptr::without_provenance_mut::<c_void>(0x3000);
        let locked_surf = core::ptr::without_provenance_mut::<c_void>(0x4000);
        let mut calls = Vec::new();
        WaylandConnection::emit_locked_pointer_teardown(
            locked_ptr,
            locked_surf,
            Some((120.5, 240.0)),
            |proxy, op, flags, _args| {
                calls.push((proxy, op, flags));
            },
        );
        assert_eq!(
            calls,
            vec![
                (locked_ptr, ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT, 0),
                (locked_surf, WL_SURFACE_COMMIT, 0),
                (locked_ptr, ZWP_LOCKED_PTR_DESTROY, WL_MARSHAL_FLAG_DESTROY),
            ]
        );
    }

    #[test]
    fn wayland_client_cursor_lru_hit_and_eviction_prefers_released_slots() {
        struct DummyEntry {
            id: u64,
            in_use: bool,
        }
        let mut cache = CursorLruTable::new(CURSOR_CACHE_CAPACITY);
        for i in 0..16u64 {
            let evicted = cache.insert(i, 32, 32, DummyEntry { id: i, in_use: i == 0 }, |e| e.in_use);
            assert!(evicted.is_none());
        }
        // Hit pada id=2 memindahkan MRU tanpa eviksi.
        assert_eq!(cache.get_hit_mut(2, 32, 32).map(|e| e.id), Some(2));
        // Saat slot #17 masuk, #0 masih `in_use = true`, maka #1 harus dieviksi.
        let evicted = cache.insert(
            99,
            32,
            32,
            DummyEntry { id: 99, in_use: false },
            |e| e.in_use,
        );
        assert_eq!(evicted.map(|e| e.id), Some(1));
        assert!(cache.get_hit_mut(0, 32, 32).is_some());
        assert!(cache.get_hit_mut(1, 32, 32).is_none());
        assert_eq!(cache.drain_all().len(), 16);
    }

    #[test]
    fn wayland_client_cursor_commit_plan_handles_viewporter_and_fallback() {
        let vp = plan_cursor_commit(32, 32, 4, 8, 150, true);
        assert!(vp.use_viewporter);
        assert_eq!((vp.logical_w, vp.logical_h, vp.hotspot_x, vp.hotspot_y), (26, 26, 3, 6));

        let no_vp = plan_cursor_commit(32, 32, 4, 8, 150, false);
        assert!(!no_vp.use_viewporter);
        assert_eq!((no_vp.logical_w, no_vp.logical_h, no_vp.hotspot_x, no_vp.hotspot_y), (32, 32, 4, 8));
        assert_eq!(no_vp.buffer_scale, 1);
    }

    #[test]
    fn wayland_client_shm_cursor_pool_round_trip_no_fd_leak() {
        let pixels = [0x12u8, 0x34, 0x56, 0xFF, 0xAA, 0xBB, 0xCC, 0xFF];
        let Some(backing) = CursorShmBacking::create(&pixels) else {
            panic!("CursorShmBacking::create failed");
        };
        assert_eq!(backing.mmap_len.get(), pixels.len());
        // SAFETY: `backing.mmap_ptr` valid sepanjang `backing.mmap_len`.
        let slice = unsafe {
            core::slice::from_raw_parts(backing.mmap_ptr.as_ptr(), backing.mmap_len.get())
        };
        assert_eq!(slice, &pixels);
        drop(backing);
    }

    #[test]
    fn wayland_client_visible_cursor_action_clears_custom_without_cursor_shape() {
        assert_eq!(
            plan_visible_cursor_action(true, false, false),
            VisibleCursorAction::AttachCustom
        );
        assert_eq!(
            plan_visible_cursor_action(false, true, true),
            VisibleCursorAction::SetSystemShape
        );
        assert_eq!(
            plan_visible_cursor_action(false, false, true),
            VisibleCursorAction::ClearToNull
        );
        assert_eq!(
            plan_visible_cursor_action(false, false, false),
            VisibleCursorAction::NoOp
        );
    }
}
