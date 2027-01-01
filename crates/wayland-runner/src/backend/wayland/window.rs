// Copyright (c) budicuy by dolphin developer 2026
//! `WaylandWindowHandle`, geometri permukaan, listener `xdg_surface`/`xdg_toplevel`, dan penghancuran proxy.

use super::*;
use core::ffi::c_void;

use crate::backend::wayland::protocol::{
    WL_MARSHAL_FLAG_DESTROY, WL_SURFACE_COMMIT,
    WL_SURFACE_DESTROY, WP_FRACTIONAL_SCALE_DESTROY, WP_VIEWPORT_DESTROY, WP_VIEWPORT_SET_DESTINATION, WlArgument, WpFractionalScaleListener, XDG_SURFACE_ACK_CONFIGURE, XDG_SURFACE_DESTROY,
    XDG_SURFACE_SET_WINDOW_GEOMETRY, XDG_TOPLEVEL_DESTROY, XdgSurfaceListener, XdgToplevelIconManagerListener,
    XdgToplevelListener,
};


pub(super) struct WindowCallbackCtx {
    pub(super) proxy_marshal_array_flags: WlProxyMarshalArrayFlagsFn,
    pub(super) proxy_get_version: WlProxyGetVersionFn,
    pub(super) display_flush: WlDisplayFlushFn,
    pub(super) display: *mut c_void,
    pub(super) wl_surface: *mut c_void,
    pub(super) phys_width: i32,
    pub(super) phys_height: i32,
    pub(super) logical_width: i32,
    pub(super) logical_height: i32,
    pub(super) configured_max_width: i32,
    pub(super) configured_max_height: i32,
    pub(super) scale_120: FractionalScale120,
    pub(super) fullscreen: bool,
    pub(super) configured: bool,
    pub(super) needs_expose: bool,
    pub(super) closed: bool,
    pub(super) viewport: *mut c_void,
    pub(super) xdg_surface: *mut c_void,
}

pub(super) fn apply_surface_geometry(ctx: &mut WindowCallbackCtx) {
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

pub(super) unsafe extern "C" fn on_preferred_scale(data: *mut c_void, _fs: *mut c_void, scale: u32) {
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

pub(super) static FRACTIONAL_SCALE_LISTENER: WpFractionalScaleListener = WpFractionalScaleListener {
    preferred_scale: on_preferred_scale,
};

pub(super) unsafe extern "C" fn on_xdg_surface_configure(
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
    ctx.needs_expose = true;
}

pub(super) static XDG_SURFACE_LISTENER: XdgSurfaceListener = XdgSurfaceListener {
    configure: on_xdg_surface_configure,
};

pub(super) unsafe extern "C" fn on_xdg_toplevel_configure(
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

pub(super) unsafe extern "C" fn on_xdg_toplevel_close(data: *mut c_void, _toplevel: *mut c_void) {
    if data.is_null() {
        return;
    }
    // SAFETY: `data` menunjuk `Box<WindowCallbackCtx>` hidup hingga `destroy_window`.
    let ctx = unsafe { &mut *data.cast::<WindowCallbackCtx>() };
    ctx.closed = true;
}

pub(super) unsafe extern "C" fn on_xdg_toplevel_configure_bounds(
    _data: *mut c_void,
    _toplevel: *mut c_void,
    _width: i32,
    _height: i32,
) {
}

pub(super) unsafe extern "C" fn on_xdg_toplevel_wm_capabilities(
    _data: *mut c_void,
    _toplevel: *mut c_void,
    _caps: *mut c_void,
) {
}

pub(super) unsafe extern "C" fn on_xdg_toplevel_icon_size(
    _data: *mut c_void,
    _mgr: *mut c_void,
    _size: i32,
) {
}

pub(super) unsafe extern "C" fn on_xdg_toplevel_icon_done(_data: *mut c_void, _mgr: *mut c_void) {}

pub(super) static XDG_TOPLEVEL_ICON_MGR_LISTENER: XdgToplevelIconManagerListener =
    XdgToplevelIconManagerListener {
        icon_size: on_xdg_toplevel_icon_size,
        done: on_xdg_toplevel_icon_done,
    };

pub(super) static XDG_TOPLEVEL_LISTENER: XdgToplevelListener = XdgToplevelListener {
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
    /// Pointer `wl_subsurface*` aktif bila jendela berupa subsurface dialog.
    pub subsurface: *mut u8,
    /// Pointer `wl_surface*` milik jendela induk bila jendela berupa subsurface.
    pub parent_surface: *mut u8,
    /// Pointer `wp_viewport*` opsional untuk pemetaan 1:1 piksel fisik.
    pub(super) viewport: *mut u8,
    /// Pointer `wp_fractional_scale_v1*` opsional untuk menerima skala fraksional.
    pub(super) fractional_scale: *mut u8,
    pub(super) icon_buffer: *mut c_void,
    pub(super) _icon_backing: Option<CursorShmBacking>,
    pub(super) shm_slots: [Option<(*mut c_void, CursorShmBacking)>; 2],
    pub(super) shm_slot_idx: usize,
    pub(super) shm_w: i32,
    pub(super) shm_h: i32,
    pub(super) callback_ctx: Box<WindowCallbackCtx>,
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

    /// take_needs_expose - Mengambil dan mereset flag expose pasca-`xdg_surface.configure`.
    pub fn take_needs_expose(&mut self) -> bool {
        core::mem::replace(&mut self.callback_ctx.needs_expose, false)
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
    pub(super) lib: &'static WaylandLibrary,
    pub(super) display: *mut c_void,
    pub(super) registry: *mut c_void,
    pub(super) globals: Box<RegistryGlobals>,
}

// SAFETY: Koneksi diakses secara eksklusif melalui `&mut self` atau `std::sync::Mutex`.
unsafe impl Send for WaylandConnection {}

pub(super) fn destroy_window_proxies(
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

pub(super) fn should_unlock_on_destroy(locked_surface: *mut c_void, destroyed_surface: *mut c_void) -> bool {
    !locked_surface.is_null() && locked_surface == destroyed_surface
}

#[cfg(test)]
pub(super) fn needs_relock(
    locked_pointer: *mut c_void,
    locked_surface: *mut c_void,
    target_surface: *mut c_void,
) -> bool {
    !locked_pointer.is_null() && locked_surface != target_surface
}

