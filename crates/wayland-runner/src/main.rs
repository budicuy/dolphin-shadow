// Copyright (c) budicuy by dolphin developer 2026
//! Binary grafis Wayland-only `win64-wayland-runner` (kerangka Task 3; CLI penuh di Task 4).

mod ffi;
mod posix_spawner;
mod wayland_client;
mod wayland_protocol;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() == 2 && args[1] == "--wayland-check" {
        if let Ok(mut conn) = wayland_client::WaylandConnection::connect() {
            let (w, h) = conn.output_dimensions();
            if let Ok(mut win) = conn.create_window("win64-wayland-check", 64, 64) {
                conn.resize_window(&mut win, 64, 64);
                let _ = conn.dispatch_pending();
                println!(
                    "wayland ok: display={:?}/{:?} surface={:?} output={}x{} configured={} closed={}",
                    conn.display_ptr(),
                    win.display,
                    win.surface,
                    w,
                    h,
                    win.configured,
                    win.closed
                );
                conn.destroy_window(win);
            }
        }
        let _ = posix_spawner::POSIX_THREAD_SPAWNER;
        // SAFETY: Cek referensi simbol pthread untuk kerangka Task 3.
        let _ = unsafe { ffi::pthread_self_raw() };
    }
}
