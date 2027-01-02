// Copyright (c) budicuy by dolphin developer 2026
//! Constraint pointer, kursor kustom ARGB8888, roundtrip, event pump, dan `Drop` koneksi Wayland.

use super::*;
use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicBool, Ordering};

use crate::backend::wayland::protocol::{
    WL_BUFFER_DESTROY, WL_DATA_DEVICE_RELEASE,
    WL_DATA_OFFER_RECEIVE, WL_KEYBOARD_RELEASE, WL_MARSHAL_FLAG_DESTROY,
    WL_POINTER_RELEASE,
    WL_SHM_CREATE_POOL, WL_SHM_POOL_CREATE_BUFFER, WL_SHM_POOL_DESTROY, WL_SHM_RELEASE,
    WL_SUBCOMPOSITOR_DESTROY, WL_SUBSURFACE_DESTROY, WL_SURFACE_COMMIT,
    WL_SURFACE_DESTROY, WP_CURSOR_SHAPE_DEFAULT,
    WP_CURSOR_SHAPE_DEV_DESTROY, WP_CURSOR_SHAPE_MGR_DESTROY, WP_FRACTIONAL_SCALE_MGR_DESTROY, WP_VIEWPORT_DESTROY,
    WP_VIEWPORTER_DESTROY, WP_VIEWPORTER_GET_VIEWPORT, WlArgument,
    XDG_TOPLEVEL_ICON_MGR_DESTROY, XDG_WM_BASE_DESTROY, ZWP_CONFINED_PTR_DESTROY, ZWP_LOCKED_PTR_DESTROY,
    ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT, ZWP_PTR_CONSTRAINTS_CONFINE_POINTER,
    ZWP_PTR_CONSTRAINTS_LIFETIME_PERSISTENT, ZWP_PTR_CONSTRAINTS_LOCK_POINTER, ZWP_REL_PTR_DESTROY,
    ZWP_REL_PTR_MGR_GET_RELATIVE_POINTER,
};
use windows_runtime::input::cursor_bitmap::{
    MAX_CURSOR_DIM, WL_SHM_FORMAT_ARGB8888,
};
use windows_runtime::input::input_fabric::PointerConstraintMode;


impl WaylandConnection {
    fn current_constraint(&self) -> ActiveConstraint {
        if !self.globals.locked_pointer.is_null() {
            ActiveConstraint::Locked(self.globals.locked_surface)
        } else if !self.globals.confined_pointer.is_null() {
            ActiveConstraint::Confined(self.globals.confined_surface)
        } else {
            ActiveConstraint::None
        }
    }

    pub(super) fn emit_locked_pointer_teardown(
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

