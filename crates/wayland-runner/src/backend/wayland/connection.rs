// Copyright (c) budicuy by dolphin developer 2026
//! Koneksi Wayland, pembuatan jendela, penyematan ikon aplikasi, dan resize.

use super::*;
use core::ffi::c_void;
use std::ffi::CString;

use crate::backend::input::xkb::XkbKeymapState;
use crate::backend::wayland::protocol::{
    WL_BUFFER_DESTROY, WL_COMPOSITOR_CREATE_SURFACE, WL_DISPLAY_GET_REGISTRY, WL_MARSHAL_FLAG_DESTROY,
    WL_SHM_CREATE_POOL, WL_SHM_POOL_CREATE_BUFFER, WL_SHM_POOL_DESTROY,
    WL_SURFACE_COMMIT, WL_SURFACE_DESTROY, WP_CURSOR_SHAPE_DEFAULT, WP_FRACTIONAL_SCALE_MGR_DESTROY,
    WP_FRACTIONAL_SCALE_MGR_GET,
    WP_VIEWPORTER_DESTROY, WP_VIEWPORTER_GET_VIEWPORT, WlArgument, XDG_SURFACE_DESTROY, XDG_SURFACE_GET_TOPLEVEL, XDG_TOPLEVEL_ICON_ADD_BUFFER,
    XDG_TOPLEVEL_ICON_DESTROY, XDG_TOPLEVEL_ICON_MGR_CREATE_ICON, XDG_TOPLEVEL_ICON_MGR_SET_ICON, XDG_TOPLEVEL_SET_APP_ID,
    XDG_TOPLEVEL_SET_FULLSCREEN, XDG_TOPLEVEL_SET_TITLE,
    XDG_TOPLEVEL_UNSET_FULLSCREEN, XDG_WM_BASE_GET_XDG_SURFACE,
};
use windows_runtime::input::cursor_bitmap::WL_SHM_FORMAT_ARGB8888;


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
            subcompositor_iface: lib.subcompositor_iface,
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
            subcompositor: core::ptr::null_mut(),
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
            pointer_surface: core::ptr::null_mut(),
            keyboard_surface: core::ptr::null_mut(),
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
            needs_expose: false,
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
            subsurface: core::ptr::null_mut(),
            parent_surface: core::ptr::null_mut(),
            viewport: viewport.cast::<u8>(),
            fractional_scale: fractional_scale.cast::<u8>(),
            icon_buffer,
            _icon_backing: icon_backing,
            shm_slots: [None, None],
            shm_slot_idx: 0,
            shm_w: 0,
            shm_h: 0,
            callback_ctx,
        }))
    }

    /// pointer_surface - Mengembalikan `wl_surface*` tempat kursor saat ini berada (atau null).
    pub fn pointer_surface(&self) -> *mut u8 {
        self.globals.pointer_surface.cast::<u8>()
    }

    /// keyboard_surface - Mengembalikan `wl_surface*` yang sedang memegang fokus keyboard (atau null).
    pub fn keyboard_surface(&self) -> *mut u8 {
        self.globals.keyboard_surface.cast::<u8>()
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

}
