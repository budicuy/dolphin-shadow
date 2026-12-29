// Copyright (c) budicuy by dolphin developer 2026
//! Unit test tipe windowing, antrean pesan, dan registri jendela.

use smallvec::SmallVec;

use super::*;

#[test]
fn rect_layout_set_offset_and_adjust_saturate_without_overflow() {
    let mut rect = RectLayout::default();
    rect.set_rect(-10, -20, 310, 220);
    assert_eq!(rect.left, -10);
    assert_eq!(rect.top, -20);
    assert_eq!(rect.right, 310);
    assert_eq!(rect.bottom, 220);

    rect.offset_rect(i32::MAX, i32::MIN);
    assert_eq!(rect.left, i32::MAX - 10);
    assert_eq!(rect.top, i32::MIN);
    assert_eq!(rect.right, i32::MAX);
    assert_eq!(rect.bottom, i32::MIN + 220);

    let mut framed = RectLayout {
        left: 0,
        top: 0,
        right: 1280,
        bottom: 720,
    };
    framed.adjust_for_style(WS_CAPTION | WS_THICKFRAME, 0, false);
    assert!(framed.left < 0 && framed.top < 0 && framed.right > 1280 && framed.bottom > 720);

    let mut popup = RectLayout {
        left: 0,
        top: 0,
        right: 1280,
        bottom: 720,
    };
    popup.adjust_for_style(WS_POPUP, 0, false);
    assert_eq!(
        popup,
        RectLayout {
            left: 0,
            top: 0,
            right: 1280,
            bottom: 720,
        }
    );
}

#[test]
fn window_registry_rejects_unregistered_class_invalid_and_destroyed_hwnd() {
    let mut registry = WindowRegistry::new();
    let class_name: [u16; 4] = [b'T' as u16, b'e' as u16, b's' as u16, b't' as u16];
    let title: [u16; 2] = [b'H' as u16, b'i' as u16];
    assert!(
        registry
            .create_window(
                &class_name,
                &title,
                WS_POPUP,
                0,
                RectLayout {
                    left: 0,
                    top: 0,
                    right: 640,
                    bottom: 480,
                },
                RectLayout {
                    left: 0,
                    top: 0,
                    right: 640,
                    bottom: 480,
                },
                0x1000,
                0xDEAD,
            )
            .is_none()
    );
    assert!(!registry.is_window(WindowHandle(0)));
    assert_eq!(registry.destroy_window(WindowHandle(0xDEAD)), None);

    registry.register_class(WindowClassRecord {
        class_name: SmallVec::from_slice(&class_name),
        window_proc: 0x5000,
        instance: 0x1000,
        style: 0,
        cls_extra: 0,
        wnd_extra: 0,
    });
    let hwnd = registry.create_window(
        &class_name,
        &title,
        WS_CAPTION,
        0x20,
        RectLayout {
            left: 10,
            top: 20,
            right: 650,
            bottom: 500,
        },
        RectLayout {
            left: 0,
            top: 0,
            right: 640,
            bottom: 480,
        },
        0x1000,
        0xBEEF,
    );
    let Some(hwnd) = hwnd else {
        panic!("expected valid hwnd");
    };
    assert!(registry.is_window(hwnd));
    assert_eq!(registry.foreground_window(), Some(hwnd));
    assert_eq!(
        registry.get_window_long(hwnd, GWL_STYLE),
        Some(u64::from(WS_CAPTION))
    );
    assert_eq!(registry.get_window_long(hwnd, GWL_EXSTYLE), Some(0x20));
    assert_eq!(registry.get_window_long(hwnd, GWLP_WNDPROC), Some(0x5000));
    assert_eq!(registry.get_window_long(hwnd, GWLP_HINSTANCE), Some(0x1000));
    assert_eq!(registry.get_window_long(hwnd, GWLP_USERDATA), Some(0));
    assert_eq!(
        registry.set_window_long(hwnd, GWLP_USERDATA, 0xCAFE),
        Some(0)
    );
    assert_eq!(registry.get_window_long(hwnd, GWLP_USERDATA), Some(0xCAFE));

    assert_eq!(registry.destroy_window(hwnd), Some(0xBEEF));
    assert!(!registry.is_window(hwnd));
    assert_eq!(registry.destroy_window(hwnd), None);
    assert_eq!(registry.foreground_window(), None);
}

#[test]
fn window_registry_find_class_by_atom_matches_registered_class() {
    let mut registry = WindowRegistry::new();
    let class_name: [u16; 4] = [b'A' as u16, b't' as u16, b'o' as u16, b'm' as u16];
    let atom = registry.register_class(WindowClassRecord {
        class_name: SmallVec::from_slice(&class_name),
        window_proc: 0x7000,
        instance: 0x2000,
        style: 0,
        cls_extra: 0,
        wnd_extra: 0,
    });
    assert_ne!(atom, 0);
    assert_eq!(
        registry.find_class_by_atom(atom).map(|c| c.window_proc),
        Some(0x7000)
    );
    assert!(registry.find_class_by_atom(0).is_none());
    assert!(registry.find_class_by_atom(99).is_none());
}

#[test]
fn message_queue_fifo_peek_remove_quit_and_key_state_round_trip() {
    assert_eq!(core::mem::size_of::<MsgLayout>(), 48);
    assert_eq!(core::mem::offset_of!(MsgLayout, message), 8);
    let mut q = MessageQueue::new();
    assert!(q.peek(0, 0, 0, PM_NOREMOVE).is_none());
    q.push(MsgLayout {
        hwnd: 10,
        message: WM_KEYDOWN,
        w_param: 0x41,
        ..MsgLayout::default()
    });
    q.push(MsgLayout {
        hwnd: 10,
        message: WM_QUIT,
        w_param: 7,
        ..MsgLayout::default()
    });
    assert_eq!(q.peek(0, 0, 0, PM_NOREMOVE).map(|m| m.message), Some(WM_KEYDOWN));
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.w_param), Some(0x41));
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.w_param)), Some((WM_QUIT, 7)));
    assert!(q.peek(0, 0, 0, PM_REMOVE).is_none());

    for i in 0..80u64 {
        q.push(MsgLayout {
            hwnd: 1,
            message: WM_KEYDOWN,
            w_param: i,
            ..MsgLayout::default()
        });
    }
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.w_param), Some(0));

    let mut keys = KeyStateTable::new();
    keys.set_key(0x41, true);
    assert_eq!(keys.async_key_state(0x41), -32767);
    keys.set_key(0x41, false);
    assert_eq!(keys.async_key_state(0x41), 0);
    assert_eq!(keys.key_state(0x41), 1);
}

#[test]
fn raw_mouse_queue_records_relative_deltas_and_clamps_overflow() {
    let mut q = RawMouseQueue::new();
    assert!(q.pop_front().is_none());
    q.push(RawMouseEvent {
        dx: 12,
        dy: -7,
        time_ms: 100,
    });
    q.push(RawMouseEvent {
        dx: -4,
        dy: 9,
        time_ms: 101,
    });
    assert_eq!(q.drain_accumulated(), Some((8, 2)));
    assert!(q.is_empty());

    for i in 0..80i32 {
        q.push(RawMouseEvent {
            dx: i,
            dy: -i,
            time_ms: 200,
        });
    }
    assert_eq!(q.pop_front().map(|e| e.dx), Some(0));
    assert_eq!(q.pop_front().map(|e| e.dx), Some(1));

    let mut sat = RawMouseQueue::new();
    sat.push(RawMouseEvent {
        dx: i32::MAX,
        dy: i32::MIN,
        time_ms: 1,
    });
    sat.push(RawMouseEvent {
        dx: 50,
        dy: -50,
        time_ms: 2,
    });
    assert_eq!(sat.drain_accumulated(), Some((i32::MAX, i32::MIN)));
}

#[test]
fn window_types_coalesce_mousemove_merges_same_wparam_only_and_respects_button_boundary() {
    let mut q = MessageQueue::new();
    let m1 = MsgLayout {
        hwnd: 1,
        message: WM_MOUSEMOVE,
        w_param: 1,
        l_param: 10,
        time: 1,
        pt: PointLayout { x: 10, y: 0 },
        padding0: 0,
        padding1: 0,
    };
    let m2 = MsgLayout {
        hwnd: 1,
        message: WM_MOUSEMOVE,
        w_param: 1,
        l_param: 20,
        time: 2,
        pt: PointLayout { x: 20, y: 0 },
        padding0: 0,
        padding1: 0,
    };
    q.push_or_coalesce_mousemove(m1);
    q.push_or_coalesce_mousemove(m2);
    assert_eq!(q.len(), 1);
    let btn_up = MsgLayout {
        hwnd: 1,
        message: WM_LBUTTONUP,
        w_param: 0,
        l_param: 20,
        time: 3,
        pt: PointLayout { x: 20, y: 0 },
        padding0: 0,
        padding1: 0,
    };
    q.push(btn_up);
    let m3 = MsgLayout {
        hwnd: 1,
        message: WM_MOUSEMOVE,
        w_param: 0,
        l_param: 30,
        time: 4,
        pt: PointLayout { x: 30, y: 0 },
        padding0: 0,
        padding1: 0,
    };
    q.push_or_coalesce_mousemove(m3);
    assert_eq!(q.len(), 3);
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.pt.x), Some(20));
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.message), Some(WM_LBUTTONUP));
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.pt.x), Some(30));
}

#[test]
fn message_queue_coalesces_mousemove_across_interleaved_wm_input_only() {
    let mut q = MessageQueue::new();
    let mk = |message: u32, w_param: u64, x: i32, time: u32| MsgLayout {
        hwnd: 7,
        message,
        w_param,
        l_param: i64::from(x),
        time,
        pt: PointLayout { x, y: 5 },
        padding0: 0,
        padding1: 0,
    };
    q.push_or_coalesce_mousemove(mk(WM_MOUSEMOVE, 1, 10, 1));
    q.push(mk(WM_INPUT, 0, 100, 2));
    q.push_or_coalesce_mousemove(mk(WM_MOUSEMOVE, 1, 20, 3));
    q.push(mk(WM_INPUT, 0, 200, 4));
    q.push_or_coalesce_mousemove(mk(WM_MOUSEMOVE, 1, 30, 5));
    q.push(mk(WM_LBUTTONUP, 0, 30, 6));
    q.push_or_coalesce_mousemove(mk(WM_MOUSEMOVE, 1, 40, 7));

    assert_eq!(q.len(), 5);
    assert_eq!(
        q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.pt.x)),
        Some((WM_MOUSEMOVE, 30))
    );
    assert_eq!(
        q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.pt.x)),
        Some((WM_INPUT, 100))
    );
    assert_eq!(
        q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.pt.x)),
        Some((WM_INPUT, 200))
    );
    assert_eq!(
        q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.pt.x)),
        Some((WM_LBUTTONUP, 30))
    );
    assert_eq!(
        q.peek(0, 0, 0, PM_REMOVE).map(|m| (m.message, m.pt.x)),
        Some((WM_MOUSEMOVE, 40))
    );
}
