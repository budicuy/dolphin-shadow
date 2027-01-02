// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `input_fabric.rs`.

use super::*;
use crate::input::window_types::RectLayout;

#[test]
fn input_fabric_confined_large_rect_stays_confined_even_when_cursor_hidden() {
    let mut fsm = PointerModeMachine::new();
    assert_eq!(fsm.mode(), PointerConstraintMode::Free);
    assert!(!fsm.should_hide_os_cursor());

    let full = RectLayout {
        left: 0,
        top: 0,
        right: 1920,
        bottom: 1080,
    };
    fsm.set_clip_cursor(Some(full));
    assert_eq!(fsm.mode(), PointerConstraintMode::Confined(full));
    assert_eq!(fsm.active_clip_rect(), Some(full));
    assert!(!fsm.should_hide_os_cursor());

    // UI *software cursor*: kursor OS disembunyikan tetapi clip besar tetap `Confined`.
    assert_eq!(fsm.show_cursor(false), -1);
    assert!(fsm.should_hide_os_cursor());
    assert_eq!(fsm.mode(), PointerConstraintMode::Confined(full));

    // Clip titik (0x0 / 1x1 / <=2px) naik ke `Locked(ClipPoint)`.
    let point = RectLayout {
        left: 960,
        top: 540,
        right: 960,
        bottom: 540,
    };
    fsm.set_clip_cursor(Some(point));
    assert_eq!(
        fsm.mode(),
        PointerConstraintMode::Locked(PointerLockReason::ClipPoint)
    );

    fsm.set_clip_cursor(None);
    assert_eq!(fsm.mode(), PointerConstraintMode::Free);
    assert_eq!(fsm.active_clip_rect(), None);
    assert!(fsm.should_hide_os_cursor());
}

#[test]
fn input_fabric_warp_detection_promotes_only_when_hidden_with_motion() {
    let mut fsm = PointerModeMachine::new();
    let full = RectLayout {
        left: 0,
        top: 0,
        right: 1920,
        bottom: 1080,
    };
    fsm.set_clip_cursor(Some(full));
    assert_eq!(fsm.show_cursor(false), -1);

    // Tanpa gerak mouse di antara warp -> tidak boleh promosi.
    fsm.on_set_cursor_pos(960, 540, 100);
    fsm.on_set_cursor_pos(960, 540, 120);
    fsm.on_set_cursor_pos(960, 540, 140);
    assert_eq!(fsm.mode(), PointerConstraintMode::Confined(full));

    // Jeda > 250 ms -> counter reset, tidak boleh promosi.
    fsm.note_pointer_motion();
    fsm.on_set_cursor_pos(960, 540, 500);
    fsm.note_pointer_motion();
    fsm.on_set_cursor_pos(960, 540, 800);
    assert_eq!(fsm.mode(), PointerConstraintMode::Confined(full));

    // 3x gerak + warp dalam jendela 250 ms saat kursor tersembunyi -> promosi `CursorWarp`.
    fsm.note_pointer_motion();
    fsm.on_set_cursor_pos(960, 540, 1000);
    fsm.note_pointer_motion();
    fsm.on_set_cursor_pos(961, 541, 1050);
    fsm.note_pointer_motion();
    fsm.on_set_cursor_pos(959, 539, 1120);
    assert_eq!(
        fsm.mode(),
        PointerConstraintMode::Locked(PointerLockReason::CursorWarp)
    );

    // Memunculkan kursor kembali menurunkan `CursorWarp` ke `Confined(full)`.
    assert_eq!(fsm.show_cursor(true), 0);
    assert_eq!(fsm.mode(), PointerConstraintMode::Confined(full));
}

#[test]
fn input_fabric_focus_lost_and_directinput_exclusive_and_scroll_priority() {
    let mut fsm = PointerModeMachine::new();
    fsm.set_directinput_exclusive(true);
    assert_eq!(
        fsm.mode(),
        PointerConstraintMode::Locked(PointerLockReason::DirectInputExclusive)
    );
    assert!(fsm.should_hide_os_cursor());

    fsm.on_focus_lost();
    assert_eq!(fsm.mode(), PointerConstraintMode::Free);
    assert_eq!(fsm.active_clip_rect(), None);

    // Prioritas scroll: value120 (v8) -> discrete (v5) -> continuous (v1).
    let v8 = ScrollAxisInput {
        value120: Some(120),
        discrete: Some(2),
        continuous: Some(15.0),
    };
    assert_eq!(resolve_scroll_delta_120(v8, true), -120);
    assert_eq!(resolve_scroll_delta_120(v8, false), 120);

    let v5 = ScrollAxisInput {
        value120: None,
        discrete: Some(-1),
        continuous: Some(-15.0),
    };
    assert_eq!(resolve_scroll_delta_120(v5, true), 120);
    assert_eq!(resolve_scroll_delta_120(v5, false), -120);

    let v1 = ScrollAxisInput {
        value120: None,
        discrete: None,
        continuous: Some(15.0),
    };
    assert_eq!(resolve_scroll_delta_120(v1, true), -120);
    assert_eq!(resolve_scroll_delta_120(v1, false), 120);

    let tiny = ScrollAxisInput {
        value120: None,
        discrete: None,
        continuous: Some(0.05),
    };
    assert_eq!(resolve_scroll_delta_120(tiny, true), -1);
    assert_eq!(resolve_scroll_delta_120(tiny, false), 1);

    // Akumulator fraksional mempertahankan sisa sub-pixel tanpa kehilangan delta.
    let mut acc = FractionalAccumulator::new();
    assert_eq!(acc.accumulate(0.6, -0.6), (0, 0));
    assert_eq!(acc.accumulate(0.6, -0.6), (1, -1));
    acc.reset();
    assert_eq!(acc.accumulate(0.5, 0.5), (0, 0));

    // RawInputRegFlags.
    let mut reg = RawInputRegFlags::default();
    assert!(!reg.is_registered());
    reg.apply_flags(RawInputRegFlags::RIDEV_NOLEGACY | RawInputRegFlags::RIDEV_INPUTSINK);
    assert!(reg.is_registered());
    assert!(reg.suppress_legacy());
    assert!(reg.wants_inputsink());
    reg.apply_flags(RawInputRegFlags::RIDEV_REMOVE);
    assert!(!reg.is_registered());
    assert!(!reg.suppress_legacy());
    assert!(!reg.wants_inputsink());
}
