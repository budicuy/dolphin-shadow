// Copyright (c) budicuy by dolphin developer 2026
//! Publikasi dan kueri geometri jendela lintas proses melalui `<ipc_root>/windows/<pid>.tsv`.

use std::path::{Path, PathBuf};

use windows_runtime::input::window_types::{RectLayout, WindowHandle};

use super::state::User32State;

const HWND_BASE_DEFAULT: u64 = 0x0001_0010;
const HWND_BANK_STRIDE: u64 = 0x0010_0000;
const WS_VISIBLE: u32 = 0x1000_0000;

/// Metadata jendela milik proses lain di namespace IPC yang sama.
#[derive(Clone, Copy, Debug)]
pub(super) struct RemoteWindowInfo {
    pub(super) window_rect: RectLayout,
    pub(super) client_rect: RectLayout,
    pub(super) visible: bool,
    pub(super) tid: u32,
    pub(super) pid: u32,
}

fn ipc_root_path() -> Option<PathBuf> {
    let root = linux_host::ipc::namespace::active_ipc_root();
    if root.is_empty() {
        return None;
    }
    let s = core::str::from_utf8(&root).ok()?;
    if s.is_empty() {
        return None;
    }
    Some(PathBuf::from(s))
}

fn windows_dir() -> Option<PathBuf> {
    Some(ipc_root_path()?.join("windows"))
}

/// allocate_process_hwnd_base - Mengalokasikan bank `HWND` unik per proses agar tidak bentrok lintas proses.
///
/// # Returns
/// Alamat awal `HWND` (`0x10010` untuk proses pertama, `+0x10_0000` tiap proses berikutnya).
pub(super) fn allocate_process_hwnd_base() -> u64 {
    let Some(root) = ipc_root_path() else {
        return HWND_BASE_DEFAULT;
    };
    let _ = std::fs::create_dir_all(&root);
    let seq_path = root.join("hwnd_bank.seq");
    let lock_path = root.join("hwnd_bank.lock");
    let mut locked = false;
    for _ in 0..64 {
        if std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .is_ok()
        {
            locked = true;
            break;
        }
        std::thread::yield_now();
    }
    let cur = std::fs::read_to_string(&seq_path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let next = cur.saturating_add(1);
    let tmp = root.join("hwnd_bank.seq.tmp");
    if std::fs::write(&tmp, next.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, &seq_path);
    } else {
        let _ = std::fs::write(&seq_path, next.to_string());
    }
    if locked {
        let _ = std::fs::remove_file(&lock_path);
    }
    HWND_BASE_DEFAULT.saturating_add(cur.saturating_mul(HWND_BANK_STRIDE))
}

/// publish_windows_snapshot - Menyimpan daftar jendela aktif proses ini ke `<ipc_root>/windows/<pid>.tsv`.
pub(super) fn publish_windows_snapshot(state: &User32State) {
    let Some(dir) = windows_dir() else {
        return;
    };
    let _ = std::fs::create_dir_all(&dir);
    let pid = linux_host::platform::syscall::sys_getpid();
    let path = dir.join(format!("{pid}.tsv"));
    let mut out = String::new();
    for &(hwnd, _) in &state.hwnd_owner_tids {
        let Some(rec) = state.registry.get(WindowHandle(hwnd)) else {
            continue;
        };
        let (sx, sy) = super::window_screen_origin(state, hwnd);
        let w = rec.window_rect.right.saturating_sub(rec.window_rect.left);
        let h = rec.window_rect.bottom.saturating_sub(rec.window_rect.top);
        let wr = RectLayout {
            left: sx,
            top: sy,
            right: sx.saturating_add(w),
            bottom: sy.saturating_add(h),
        };
        let cr = rec.client_rect;
        let vis = u8::from((rec.style & WS_VISIBLE) != 0);
        let tid = state
            .owner_tid_for_hwnd(hwnd)
            .unwrap_or_else(linux_host::platform::syscall::sys_gettid);
        use core::fmt::Write as _;
        let _ = writeln!(
            out,
            "{hwnd}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{vis}\t{tid}\t{pid}",
            wr.left, wr.top, wr.right, wr.bottom, cr.left, cr.top, cr.right, cr.bottom
        );
    }
    if out.is_empty() {
        let _ = std::fs::remove_file(&path);
        return;
    }
    let tmp = dir.join(format!("{pid}.tsv.tmp"));
    if std::fs::write(&tmp, out.as_bytes()).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    } else {
        let _ = std::fs::write(&path, out.as_bytes());
    }
}

fn process_alive(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// query_remote_window - Mencari metadata jendela milik proses lain berdasarkan `hwnd`.
pub(super) fn query_remote_window(target_hwnd: u64) -> Option<RemoteWindowInfo> {
    if target_hwnd == 0 {
        return None;
    }
    let dir = windows_dir()?;
    let self_pid = linux_host::platform::syscall::sys_getpid();
    let entries = std::fs::read_dir(&dir).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("tsv") {
            continue;
        }
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let Ok(file_pid) = stem.parse::<u32>() else {
            continue;
        };
        if file_pid == self_pid {
            continue;
        }
        if !process_alive(file_pid) {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for line in text.lines() {
            let mut it = line.split('\t');
            let Some(hwnd) = it.next().and_then(|v| v.parse::<u64>().ok()) else {
                continue;
            };
            if hwnd != target_hwnd {
                continue;
            }
            let (Some(wl), Some(wt), Some(wr), Some(wb)) = (
                it.next().and_then(|v| v.parse::<i32>().ok()),
                it.next().and_then(|v| v.parse::<i32>().ok()),
                it.next().and_then(|v| v.parse::<i32>().ok()),
                it.next().and_then(|v| v.parse::<i32>().ok()),
            ) else {
                continue;
            };
            let (Some(cl), Some(ct), Some(cr), Some(cb)) = (
                it.next().and_then(|v| v.parse::<i32>().ok()),
                it.next().and_then(|v| v.parse::<i32>().ok()),
                it.next().and_then(|v| v.parse::<i32>().ok()),
                it.next().and_then(|v| v.parse::<i32>().ok()),
            ) else {
                continue;
            };
            let vis = it.next().and_then(|v| v.parse::<u8>().ok()).unwrap_or(0) != 0;
            let tid = it.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(file_pid);
            let pid = it.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(file_pid);
            return Some(RemoteWindowInfo {
                window_rect: RectLayout {
                    left: wl,
                    top: wt,
                    right: wr,
                    bottom: wb,
                },
                client_rect: RectLayout {
                    left: cl,
                    top: ct,
                    right: cr,
                    bottom: cb,
                },
                visible: vis,
                tid,
                pid,
            });
        }
    }
    None
}
