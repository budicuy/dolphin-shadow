// Copyright (c) budicuy by dolphin developer 2026
//! Manajemen `wl_subsurface`, parent `xdg_toplevel`, dan presentasi framebuffer software `wl_shm`.

use core::ffi::c_void;

use windows_runtime::input::cursor_bitmap::WL_SHM_FORMAT_ARGB8888;

use crate::backend::wayland::protocol::{
    WL_BUFFER_DESTROY, WL_COMPOSITOR_CREATE_SURFACE, WL_MARSHAL_FLAG_DESTROY, WL_SHM_CREATE_POOL,
    WL_SHM_POOL_CREATE_BUFFER, WL_SHM_POOL_DESTROY, WL_SUBCOMPOSITOR_GET_SUBSURFACE,
    WL_SUBSURFACE_PLACE_ABOVE, WL_SUBSURFACE_SET_DESYNC, WL_SUBSURFACE_SET_POSITION,
    WL_SURFACE_ATTACH, WL_SURFACE_COMMIT, WL_SURFACE_DAMAGE, WL_SURFACE_DAMAGE_BUFFER,
    WL_SURFACE_DESTROY, WP_VIEWPORTER_GET_VIEWPORT, WlArgument, XDG_TOPLEVEL_SET_PARENT,
};

use super::*;

impl WaylandConnection {
    /// create_subsurface_window - Membuat `wl_surface` + `wl_subsurface` terikat ke permukaan induk (satu jendela di Alt+Tab).
    pub fn create_subsurface_window(
        &mut self,
        parent_surface: *mut u8,
        parent_scale_120: FractionalScale120,
        rel_x: i32,
        rel_y: i32,
        width: i32,
        height: i32,
        commit_parent: bool,
    ) -> Result<Box<WaylandWindowHandle>, String> {
        if self.globals.subcompositor.is_null()
            || self.lib.subsurface_iface.is_null()
            || parent_surface.is_null()
        {
            return Err("wl_subcompositor or parent_surface unavailable".to_string());
        }
        let w = width.max(1);
        let h = height.max(1);
        let mut surf_args = [WlArgument {
            o: core::ptr::null_mut(),
        }];
        // SAFETY: `wl_compositor.create_surface` signature `"n"` (opcode 0).
        let (wl_surface, comp_ver) = unsafe {
            let ver = (self.lib.proxy_get_version)(self.globals.compositor);
            let s = (self.lib.proxy_marshal_array_flags)(
                self.globals.compositor,
                WL_COMPOSITOR_CREATE_SURFACE,
                self.lib.surface_iface,
                ver,
                0,
                surf_args.as_mut_ptr(),
            );
            (s, ver)
        };
        if wl_surface.is_null() {
            return Err("wl_compositor.create_surface failed for subsurface".to_string());
        }
        let mut sub_args = [
            WlArgument {
                o: core::ptr::null_mut(),
            },
            WlArgument { o: wl_surface },
            WlArgument {
                o: parent_surface.cast::<c_void>(),
            },
        ];
        // SAFETY: `wl_subcompositor.get_subsurface` signature `"noo"` (opcode 1).
        let wl_subsurface = unsafe {
            (self.lib.proxy_marshal_array_flags)(
                self.globals.subcompositor,
                WL_SUBCOMPOSITOR_GET_SUBSURFACE,
                self.lib.subsurface_iface,
                1,
                0,
                sub_args.as_mut_ptr(),
            )
        };
        if wl_subsurface.is_null() {
            // SAFETY: Bersihkan `wl_surface` yang baru dibuat bila `get_subsurface` gagal.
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
            return Err("wl_subcompositor.get_subsurface failed".to_string());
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
        let mut callback_ctx = Box::new(WindowCallbackCtx {
            proxy_marshal_array_flags: self.lib.proxy_marshal_array_flags,
            proxy_get_version: self.lib.proxy_get_version,
            display_flush: self.lib.display_flush,
            display: self.display,
            wl_surface,
            phys_width: w,
            phys_height: h,
            logical_width: w,
            logical_height: h,
            configured_max_width: 0,
            configured_max_height: 0,
            scale_120: parent_scale_120,
            fullscreen: false,
            configured: true,
            needs_expose: true,
            closed: false,
            viewport,
            xdg_surface: core::ptr::null_mut(),
        });
        apply_surface_geometry(callback_ctx.as_mut());
        let eff_scale = effective_scale_120(callback_ctx.scale_120, viewport);
        let lx = ((i64::from(rel_x) * 120) / i64::from(eff_scale.raw().max(1))) as i32;
        let ly = ((i64::from(rel_y) * 120) / i64::from(eff_scale.raw().max(1))) as i32;
        let mut pos_args = [WlArgument { i: lx }, WlArgument { i: ly }];
        let mut above_args = [WlArgument {
            o: parent_surface.cast::<c_void>(),
        }];
        // SAFETY: `wl_subsurface` valid; `set_desync` (op 5), `set_position` (op 1), `place_above` (op 2).
        unsafe {
            let _ = (self.lib.proxy_marshal_array_flags)(
                wl_subsurface,
                WL_SUBSURFACE_SET_DESYNC,
                core::ptr::null(),
                1,
                0,
                core::ptr::null_mut(),
            );
            let _ = (self.lib.proxy_marshal_array_flags)(
                wl_subsurface,
                WL_SUBSURFACE_SET_POSITION,
                core::ptr::null(),
                1,
                0,
                pos_args.as_mut_ptr(),
            );
            let _ = (self.lib.proxy_marshal_array_flags)(
                wl_subsurface,
                WL_SUBSURFACE_PLACE_ABOVE,
                core::ptr::null(),
                1,
                0,
                above_args.as_mut_ptr(),
            );
            let _ = (self.lib.proxy_marshal_array_flags)(
                wl_surface,
                WL_SURFACE_COMMIT,
                core::ptr::null(),
                comp_ver,
                0,
                core::ptr::null_mut(),
            );
            if commit_parent {
                let pver = (self.lib.proxy_get_version)(parent_surface.cast::<c_void>());
                let _ = (self.lib.proxy_marshal_array_flags)(
                    parent_surface.cast::<c_void>(),
                    WL_SURFACE_COMMIT,
                    core::ptr::null(),
                    pver,
                    0,
                    core::ptr::null_mut(),
                );
            }
            let _ = (self.lib.display_flush)(self.display);
        }
        Ok(Box::new(WaylandWindowHandle {
            display: self.display.cast::<u8>(),
            surface: wl_surface.cast::<u8>(),
            xdg_surface: core::ptr::null_mut(),
            xdg_toplevel: core::ptr::null_mut(),
            subsurface: wl_subsurface.cast::<u8>(),
            parent_surface,
            viewport: viewport.cast::<u8>(),
            fractional_scale: core::ptr::null_mut(),
            icon_buffer: core::ptr::null_mut(),
            _icon_backing: None,
            shm_slots: [None, None],
            shm_slot_idx: 0,
            shm_w: 0,
            shm_h: 0,
            callback_ctx,
        }))
    }

    /// set_subsurface_position - Memperbarui posisi logis subsurface relatif ke permukaan induk.
    pub fn set_subsurface_position(
        &self,
        window: &WaylandWindowHandle,
        rel_x: i32,
        rel_y: i32,
        commit_parent: bool,
    ) {
        if window.subsurface.is_null() {
            return;
        }
        let eff_scale = effective_scale_120(
            window.callback_ctx.scale_120,
            window.viewport.cast::<c_void>(),
        );
        let lx = ((i64::from(rel_x) * 120) / i64::from(eff_scale.raw().max(1))) as i32;
        let ly = ((i64::from(rel_y) * 120) / i64::from(eff_scale.raw().max(1))) as i32;
        let mut pos_args = [WlArgument { i: lx }, WlArgument { i: ly }];
        // SAFETY: `window.subsurface` adalah proxy `wl_subsurface` aktif.
        unsafe {
            let _ = (self.lib.proxy_marshal_array_flags)(
                window.subsurface.cast::<c_void>(),
                WL_SUBSURFACE_SET_POSITION,
                core::ptr::null(),
                1,
                0,
                pos_args.as_mut_ptr(),
            );
            if commit_parent && !window.parent_surface.is_null() {
                let ps = window.parent_surface.cast::<c_void>();
                let pver = (self.lib.proxy_get_version)(ps);
                let _ = (self.lib.proxy_marshal_array_flags)(
                    ps,
                    WL_SURFACE_COMMIT,
                    core::ptr::null(),
                    pver,
                    0,
                    core::ptr::null_mut(),
                );
            }
            let _ = (self.lib.display_flush)(self.display);
        }
    }

    /// place_subsurface_above - Memastikan subsurface ditumpuk di atas `sibling_or_parent`.
    pub fn place_subsurface_above(
        &self,
        window: &WaylandWindowHandle,
        sibling_or_parent: *mut u8,
        commit_parent: bool,
    ) {
        if window.subsurface.is_null() || sibling_or_parent.is_null() {
            return;
        }
        let mut args = [WlArgument {
            o: sibling_or_parent.cast::<c_void>(),
        }];
        // SAFETY: `wl_subsurface.place_above` signature `"o"` (opcode 2).
        unsafe {
            let _ = (self.lib.proxy_marshal_array_flags)(
                window.subsurface.cast::<c_void>(),
                WL_SUBSURFACE_PLACE_ABOVE,
                core::ptr::null(),
                1,
                0,
                args.as_mut_ptr(),
            );
            if commit_parent && !window.parent_surface.is_null() {
                let ps = window.parent_surface.cast::<c_void>();
                let pver = (self.lib.proxy_get_version)(ps);
                let _ = (self.lib.proxy_marshal_array_flags)(
                    ps,
                    WL_SURFACE_COMMIT,
                    core::ptr::null(),
                    pver,
                    0,
                    core::ptr::null_mut(),
                );
            }
            let _ = (self.lib.display_flush)(self.display);
        }
    }

    /// set_window_parent - Mengaitkan `xdg_toplevel` dialog agar mengambang di atas jendela induk.
    pub fn set_window_parent(&self, window: &WaylandWindowHandle, parent_toplevel: *mut u8) {
        if window.xdg_toplevel.is_null() {
            return;
        }
        let tl = window.xdg_toplevel.cast::<c_void>();
        let mut args = [WlArgument {
            o: parent_toplevel.cast::<c_void>(),
        }];
        // SAFETY: `xdg_toplevel.set_parent` signature `"?o"` (opcode 1).
        unsafe {
            let ver = (self.lib.proxy_get_version)(tl);
            let _ = (self.lib.proxy_marshal_array_flags)(
                tl,
                XDG_TOPLEVEL_SET_PARENT,
                core::ptr::null(),
                ver,
                0,
                args.as_mut_ptr(),
            );
            let _ = (self.lib.display_flush)(self.display);
        }
    }

    /// unmap_window_shm - Melepas buffer `wl_shm` jendela tersembunyi (`ShowWindow(SW_HIDE)`).
    pub fn unmap_window_shm(&self, window: &mut WaylandWindowHandle, commit_parent: bool) {
        if window.surface.is_null() {
            return;
        }
        let wl_surface = window.surface.cast::<c_void>();
        let mut attach_args = [
            WlArgument {
                o: core::ptr::null_mut(),
            },
            WlArgument { i: 0 },
            WlArgument { i: 0 },
        ];
        // SAFETY: `wl_surface.attach(null, 0, 0)` + `commit` valid untuk unmap permukaan.
        unsafe {
            let surf_ver = (self.lib.proxy_get_version)(wl_surface);
            let _ = (self.lib.proxy_marshal_array_flags)(
                wl_surface,
                WL_SURFACE_ATTACH,
                core::ptr::null(),
                surf_ver,
                0,
                attach_args.as_mut_ptr(),
            );
            let _ = (self.lib.proxy_marshal_array_flags)(
                wl_surface,
                WL_SURFACE_COMMIT,
                core::ptr::null(),
                surf_ver,
                0,
                core::ptr::null_mut(),
            );
            if commit_parent && !window.parent_surface.is_null() {
                let ps = window.parent_surface.cast::<c_void>();
                let pver = (self.lib.proxy_get_version)(ps);
                let _ = (self.lib.proxy_marshal_array_flags)(
                    ps,
                    WL_SURFACE_COMMIT,
                    core::ptr::null(),
                    pver,
                    0,
                    core::ptr::null_mut(),
                );
            }
            let _ = (self.lib.display_flush)(self.display);
        }
    }

    /// present_window_shm - Mempresentasikan framebuffer software `ARGB8888`/`BGRA` ke `wl_surface` via `wl_shm`.
    pub fn present_window_shm(
        &self,
        window: &mut WaylandWindowHandle,
        width: i32,
        height: i32,
        pixels_argb8888: &[u8],
    ) -> bool {
        if self.globals.shm.is_null() || window.surface.is_null() || width <= 0 || height <= 0 {
            return false;
        }
        let stride = width.saturating_mul(4);
        let expected = usize::try_from(stride)
            .unwrap_or(0)
            .saturating_mul(usize::try_from(height).unwrap_or(0));
        if expected == 0 || pixels_argb8888.len() != expected {
            return false;
        }
        if window.shm_w != width || window.shm_h != height {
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
            window.shm_w = width;
            window.shm_h = height;
            window.shm_slot_idx = 0;
        }
        let idx = window.shm_slot_idx & 1;
        window.shm_slot_idx = (idx + 1) & 1;
        let wl_buf = if let Some((buf, backing)) = window.shm_slots[idx].as_mut() {
            if !backing.write_pixels(pixels_argb8888) {
                return false;
            }
            *buf
        } else {
            let Some(backing) = CursorShmBacking::create(pixels_argb8888) else {
                return false;
            };
            let byte_len = i32::try_from(pixels_argb8888.len()).unwrap_or(0);
            if byte_len <= 0 {
                return false;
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
                return false;
            }
            let mut buf_args = [
                WlArgument {
                    o: core::ptr::null_mut(),
                },
                WlArgument { i: 0 },
                WlArgument { i: width },
                WlArgument { i: height },
                WlArgument { i: stride },
                WlArgument {
                    u: WL_SHM_FORMAT_ARGB8888,
                },
            ];
            // SAFETY: `wl_shm_pool.create_buffer` signature `"niiiiu"` (opcode 0).
            let buf = unsafe {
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
            if buf.is_null() {
                return false;
            }
            window.shm_slots[idx] = Some((buf, backing));
            buf
        };
        let wl_surface = window.surface.cast::<c_void>();
        let mut attach_args = [
            WlArgument { o: wl_buf },
            WlArgument { i: 0 },
            WlArgument { i: 0 },
        ];
        let mut dmg_args = [
            WlArgument { i: 0 },
            WlArgument { i: 0 },
            WlArgument { i: width },
            WlArgument { i: height },
        ];
        // SAFETY: `wl_surface` dan `wl_buf` valid dan aktif.
        unsafe {
            let surf_ver = (self.lib.proxy_get_version)(wl_surface);
            let _ = (self.lib.proxy_marshal_array_flags)(
                wl_surface,
                WL_SURFACE_ATTACH,
                core::ptr::null(),
                surf_ver,
                0,
                attach_args.as_mut_ptr(),
            );
            let dmg_op = if surf_ver >= 4 {
                WL_SURFACE_DAMAGE_BUFFER
            } else {
                WL_SURFACE_DAMAGE
            };
            let _ = (self.lib.proxy_marshal_array_flags)(
                wl_surface,
                dmg_op,
                core::ptr::null(),
                surf_ver,
                0,
                dmg_args.as_mut_ptr(),
            );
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
        true
    }
}
