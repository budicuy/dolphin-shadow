// Copyright (c) budicuy by dolphin developer 2026
//! Penghancuran jendela, roundtrip/dispatch event Wayland, clipboard sync, `DisplayPumpOps`, dan `Drop` koneksi.

use super::*;
use core::ffi::{c_int, c_void};

use crate::backend::wayland::protocol::{
    WL_BUFFER_DESTROY, WL_DATA_DEVICE_RELEASE, WL_DATA_OFFER_RECEIVE, WL_KEYBOARD_RELEASE,
    WL_MARSHAL_FLAG_DESTROY, WL_POINTER_RELEASE, WL_SHM_RELEASE, WL_SUBCOMPOSITOR_DESTROY,
    WL_SUBSURFACE_DESTROY, WL_SURFACE_DESTROY, WP_CURSOR_SHAPE_DEV_DESTROY,
    WP_CURSOR_SHAPE_MGR_DESTROY, WP_FRACTIONAL_SCALE_MGR_DESTROY, WP_VIEWPORT_DESTROY,
    WP_VIEWPORTER_DESTROY, WlArgument, XDG_TOPLEVEL_ICON_MGR_DESTROY, XDG_WM_BASE_DESTROY,
};

impl WaylandConnection {
    /// destroy_window - Menghancurkan `xdg_toplevel`, `xdg_surface`, dan `wl_surface` berurutan.
    pub fn destroy_window(&mut self, mut window: Box<WaylandWindowHandle>) {
        let surf = window.surface.cast::<c_void>();
        if self.globals.pointer_surface == surf {
            self.globals.pointer_surface = core::ptr::null_mut();
        }
        if self.globals.keyboard_surface == surf {
            self.globals.keyboard_surface = core::ptr::null_mut();
        }
        if should_unlock_on_destroy(self.globals.locked_surface, surf)
            || should_unlock_on_destroy(self.globals.confined_surface, surf)
        {
            self.unlock_pointer();
        }
        if !window.subsurface.is_null() {
            // SAFETY: Hancurkan `wl_subsurface` sebelum `wl_surface` sesuai spesifikasi Wayland.
            unsafe {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    window.subsurface.cast::<c_void>(),
                    WL_SUBSURFACE_DESTROY,
                    core::ptr::null(),
                    1,
                    WL_MARSHAL_FLAG_DESTROY,
                    core::ptr::null_mut(),
                );
            }
            window.subsurface = core::ptr::null_mut();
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
        for slot in &mut window.shm_slots {
            if let Some((buf, _backing)) = slot.take()
                && !buf.is_null()
            {
                // SAFETY: `buf` adalah `wl_buffer*` milik jendela ini.
                unsafe {
                    let _ = (self.lib.proxy_marshal_array_flags)(
                        buf,
                        WL_BUFFER_DESTROY,
                        core::ptr::null(),
                        1,
                        WL_MARSHAL_FLAG_DESTROY,
                        core::ptr::null_mut(),
                    );
                }
            }
        }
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
            crate::win32::user32::store_shared_clipboard_utf8(&text);
        }
    }

    /// is_disconnected - `true` jika socket compositor Wayland telah tertutup atau gagal dispatch.
    pub fn is_disconnected(&self) -> bool {
        self.globals.disconnected
    }

    /// pump_events - Melakukan `prepare_read` + `poll` non-blocking yang aman multi-thread
    /// terhadap Vulkan WSI (DXVK) yang berbagi `wl_display*` yang sama.
    pub fn pump_events(&mut self, timeout_ms: i32) -> Vec<WaylandInputEvent> {
        let lib = self.lib;
        let display = self.display;
        let ok = pump_display_step(
            DisplayPumpOps {
                // SAFETY: `display` dan seluruh fungsi `lib` valid selama `WaylandConnection` hidup.
                prepare_read: || unsafe { (lib.display_prepare_read)(display) },
                // SAFETY: `display` valid selama `WaylandConnection` hidup.
                dispatch_pending: || unsafe { (lib.display_dispatch_pending)(display) },
                // SAFETY: `display` valid selama `WaylandConnection` hidup.
                flush: || unsafe { (lib.display_flush)(display) },
                // SAFETY: `display` valid selama `WaylandConnection` hidup.
                get_fd: || unsafe { (lib.display_get_fd)(display) },
                poll_fd: |fd, timeout| {
                    let mut pfd = linux_host::platform::syscall::PollFdLayout {
                        fd,
                        events: 1, // POLLIN
                        revents: 0,
                    };
                    // SAFETY: `pfd` valid selama panggilan `poll`.
                    let ready = unsafe { poll(&mut pfd, 1, timeout) };
                    (ready, pfd.revents)
                },
                // SAFETY: `display` valid selama `WaylandConnection` hidup dan `prepare_read` sukses.
                read_events: || unsafe { (lib.display_read_events)(display) },
                // SAFETY: `display` valid selama `WaylandConnection` hidup dan `prepare_read` sukses.
                cancel_read: || unsafe { (lib.display_cancel_read)(display) },
            },
            timeout_ms.max(0),
        );
        if !ok {
            self.globals.disconnected = true;
        }
        self.sync_pending_clipboard_selection();
        core::mem::take(&mut self.globals.input_events)
    }
}

/// DisplayPumpOps - Kumpulan callback protokol baca Wayland multi-thread untuk `pump_display_step`.
pub(super) struct DisplayPumpOps<P, D, F, G, O, R, C> {
    pub(super) prepare_read: P,
    pub(super) dispatch_pending: D,
    pub(super) flush: F,
    pub(super) get_fd: G,
    pub(super) poll_fd: O,
    pub(super) read_events: R,
    pub(super) cancel_read: C,
}

/// pump_display_step - Protokol baca Wayland multi-thread (`prepare_read` -> `flush` -> `poll` -> `read_events`/`cancel_read` -> `dispatch_pending`).
///
/// Mengembalikan `true` bila koneksi masih sehat, atau `false` bila terjadi error/disconnect.
pub(super) fn pump_display_step<P, D, F, G, O, R, C>(
    mut ops: DisplayPumpOps<P, D, F, G, O, R, C>,
    timeout_ms: c_int,
) -> bool
where
    P: FnMut() -> c_int,
    D: FnMut() -> c_int,
    F: FnMut() -> c_int,
    G: FnMut() -> c_int,
    O: FnMut(c_int, c_int) -> (c_int, i16),
    R: FnMut() -> c_int,
    C: FnMut(),
{
    const POLLIN: i16 = 0x0001;
    const POLLERR_HUP: i16 = 0x0008 | 0x0010;

    let mut prepared = false;
    for _ in 0..8 {
        if (ops.prepare_read)() == 0 {
            prepared = true;
            break;
        }
        if (ops.dispatch_pending)() < 0 {
            return false;
        }
    }
    if !prepared {
        let _ = (ops.flush)();
        return true;
    }

    let _ = (ops.flush)();
    let fd = (ops.get_fd)();
    if fd < 0 {
        (ops.cancel_read)();
        return true;
    }
    let (ready, revents) = (ops.poll_fd)(fd, timeout_ms.max(0));
    if ready > 0 && (revents & POLLERR_HUP) != 0 {
        (ops.cancel_read)();
        return false;
    }
    let mut ok = true;
    if ready > 0 && (revents & POLLIN) != 0 {
        if (ops.read_events)() < 0 || (ops.dispatch_pending)() < 0 {
            ok = false;
        }
    } else {
        (ops.cancel_read)();
    }
    let _ = (ops.flush)();
    ok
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
            if !self.globals.subcompositor.is_null() {
                let _ = (self.lib.proxy_marshal_array_flags)(
                    self.globals.subcompositor,
                    WL_SUBCOMPOSITOR_DESTROY,
                    core::ptr::null(),
                    1,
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
