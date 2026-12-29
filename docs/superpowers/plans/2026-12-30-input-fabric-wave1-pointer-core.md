# Zero-IPC Unified Input Fabric — Wave 1 (Pointer Core, Confined/Locked FSM, Scroll v8, & Drag) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build Wave 1 of the 100% clean-room Zero-IPC Unified Input Fabric: `#![no_std]` Miri-verified `PointerModeMachine` (`Free`/`Confined`/`Locked`) and `DualChannelCoalescer`, Wayland `wl_pointer` v8 (`wl_pointer.frame`, `axis_value120`, `confine_pointer`, `set_cursor_position_hint`), dedicated `input_hub.rs` with lock-free `AtomicKeyBitmap` + discriminated RawInput (`Mouse`/`Keyboard`/`HID`), and verified end-to-end click-hold-drag, 3D locked camera, and scroll wheel in `StarRail.exe`. (Waves 2 and 3 from the same spec will each get their own follow-up plan once Wave 1 is live-verified.)

**Architecture:** All deterministic state machines (`PointerModeMachine`, `DualChannelCoalescer`, `RawInputFlags`) live in `#![no_std]` `crates/windows-runtime/src/input_fabric.rs` and are verified under Miri. In `crates/wayland-runner`, `wayland_protocol.rs` and `wayland_client.rs` upgrade to `wl_pointer` v8 transactional frames and mutual-exclusion `confine_pointer`/`lock_pointer`, while a new `input_hub.rs` owns pointer/keyboard/raw-input state and projects into `user32_api.rs` with zero extra IPC hops and lock-free `AtomicU8[256]` hot-path reads.

**Tech Stack:** Rust 2024 (`#![no_std]` in `windows-runtime`, `std` + `dlopen` `libwayland-client.so.0` + `libxkbcommon.so.0` in `wayland-runner`), Miri (`cargo +nightly miri test`), `cargo clippy -- -D warnings`.

**Spec:** [docs/superpowers/specs/2026-12-30-universal-input-fabric-design.md](file:///home/budicuy/Dokumen/PROJEK/PROJEK/Dolphin-Shadow/docs/superpowers/specs/2026-12-30-universal-input-fabric-design.md) (`b7e6557`)

## Global Constraints

- 4 core crates (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`) MUST remain 100% `#![no_std]`, zero `std`, zero `libc`, zero new external dependencies, zero `.unwrap()`/`.expect()`.
- Every Rust source file MUST start with line 1: `// Copyright (c) budicuy by dolphin developer 2026`, and MUST NOT contain forbidden brand identifiers outside line 1 or any external compatibility-layer references in docs/comments.
- Zero `#[allow(...)]` or `#![allow(...)]` anywhere; `dead_code = "deny"`; `cargo clippy --workspace --all-targets -- -D warnings` must pass.
- Every ABI struct MUST be `#[repr(C)]` fixed-width with `const _: () = assert!(core::mem::size_of::<...>() == ...)` (and `offset_of!` where applicable); every `unsafe` block MUST carry `// SAFETY:`.
- Lock ordering invariant: `USER32_STATE` -> `GDI_BITMAP_TABLE` -> `EVDEV_HUB`, and NEVER hold any mutex while invoking guest `WndProc` or blocking Wayland syscalls.
- Zero game-specific hardcoding; never touch `dolphin-proton` or `/mnt/SSD_Data/GAME/HSR`; never push to remote.

## Review Focus

1. **Software-cursor UI with `ClipCursor(&full_window_rect)` + `ShowCursor(FALSE)`:** Must remain `Confined` (never promoted to `Locked`) so `wl_pointer.motion` keeps updating `cursor_pos` and drag stays alive -> pinned in Task 1 (`input_fabric_confined_large_rect_stays_confined_even_when_cursor_hidden`).
2. **8000Hz drag crossing a button transition:** `WM_MOUSEMOVE` coalescing MUST overwrite only an adjacent tail `WM_MOUSEMOVE` with identical `(hwnd, w_param)` and MUST NOT merge across `WM_LBUTTONDOWN`/`WM_LBUTTONUP` -> pinned in Task 1 (`window_types_coalesce_mousemove_merges_same_wparam_only_and_respects_button_boundary`).
3. **Transient `wl_pointer.leave` while dragging near a window edge:** Must NOT clear `capture_hwnd` or `clip_rect` (only `FocusLost` / `WindowDestroyed` clears them) -> pinned in Task 1 & Task 4 (`user32_surface_leave_preserves_capture_and_clip_while_focus_lost_clears`).
4. **Constraint transitions `Confined <-> Locked` on the same `(wl_surface, wl_pointer)`:** Must destroy the active constraint proxy (sending `zwp_locked_pointer_v1.set_cursor_position_hint` before unlocking) BEFORE creating the new constraint -> pinned in Task 2 (`wayland_client_constraint_transition_destroys_previous_before_creating_new`).
5. **Variable-size `GetRawInputBuffer` mixing `RIM_TYPEMOUSE` (48B) + `RIM_TYPEKEYBOARD` (40B) and `RIDEV_NOLEGACY` / `RIDEV_REMOVE`:** Must write 8-byte-aligned structs, return struct count, report `ERROR_INSUFFICIENT_BUFFER (122)` when buffer is smaller than next entry, and suppress legacy `WM_*` when `RIDEV_NOLEGACY` is active -> pinned in Task 3 (`input_hub_raw_input_buffer_variable_stride_and_ridev_flags`).

---

## File Structure

- Create: `crates/windows-runtime/src/input_fabric.rs` — Pure `#![no_std]` Miri-verified `PointerModeMachine`, `PointerConstraintMode`, `PointerLockReason`, `PointerWarpTracker`, `RawInputRegFlags`, `RawDeviceKind`, `FractionalAccumulator`, and `scroll_delta_120_from_wayland`.
- Modify: `crates/windows-runtime/src/window_types.rs` — Add `WM_MOUSEHWHEEL` (`0x020E`), `RIM_TYPEKEYBOARD` (`1`), `RIM_TYPEHID` (`2`), `MessageQueue::push_or_coalesce_mousemove`.
- Modify: `crates/windows-runtime/src/lib.rs` — Export `pub mod input_fabric;` and new `window_types` constants.
- Modify: `crates/wayland-runner/src/wayland_protocol.rs` — Raise `WL_SEAT_MAX_VERSION = 8`, expand `WlPointerListener` to 10 callbacks (80 bytes, adding `axis_value120`), add `ZWP_PTR_CONSTRAINTS_CONFINE_POINTER = 2`, `ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT = 1`, `ZWP_CONFINED_PTR_DESTROY = 0`, `ZWP_CONFINED_PTR_SET_REGION = 1`, `ZwpConfinedPointerListener` (16 bytes), and `confined_pointer` interface in `UnstablePointerInterfaces`.
- Modify: `crates/wayland-runner/src/wayland_client.rs` — Add `PendingPointerFrame` (`wl_pointer.frame` batching with `< v5` immediate fallback), `on_ptr_axis_value120`/`on_ptr_axis_discrete` scroll priority (vertical + horizontal), `WaylandInputEvent::PointerFrame`, `apply_pointer_constraint` (`Free`/`Confined`/`Locked` mutual-exclusion + `set_cursor_position_hint`), and clean `Drop` destruction of `confined_pointer`.
- Create: `crates/wayland-runner/src/input_hub.rs` — Dedicated host input state module: lock-free `AtomicKeyBitmap` (`[AtomicU8; 256]`), `PointerModeMachine` wrapper, discriminated `RawInputPacket` (`Mouse` 48B / `Keyboard` 40B / `Hid` 48B), non-destructive 2048-entry `HRAWINPUT` store, 512-entry `GetRawInputBuffer` queue, `RegisterRawInputDevices` (`RIDEV_NOLEGACY`/`RIDEV_REMOVE`/`RIDEV_INPUTSINK`), `GetRawInputDeviceList` / `GetRawInputDeviceInfoW` (`RIDI_DEVICENAME`/`RIDI_DEVICEINFO`/`RIDI_PREPARSEDDATA`), `GetClipCursor`, `DragDetect`, and `SwapMouseButton`.
- Modify: `crates/wayland-runner/src/user32_api.rs` & `crates/wayland-runner/src/main.rs` — Register `mod input_hub;`, delegate mouse/keyboard/pointer/raw-input state & Win32 entrypoints to `input_hub`, handle `WaylandInputEvent::PointerFrame` with coalesced `WM_MOUSEMOVE` + `WM_MOUSEHWHEEL`, and verify `SurfaceLeave` vs `FocusLost` capture semantics.

---

### Task 1: `#![no_std]` `PointerModeMachine`, `MessageQueue` Coalescing, & Scroll/Warp Core

**Files:**
- Create: `crates/windows-runtime/src/input_fabric.rs`
- Modify: `crates/windows-runtime/src/window_types.rs`
- Modify: `crates/windows-runtime/src/lib.rs`

**Interfaces:**
- Consumes: `crate::window_types::{MsgLayout, PointLayout, RectLayout, WM_MOUSEMOVE}`
- Produces:
  - `windows_runtime::window_types::{WM_MOUSEHWHEEL, RIM_TYPEKEYBOARD, RIM_TYPEHID}`
  - `MessageQueue::push_or_coalesce_mousemove(&mut self, msg: MsgLayout)`
  - `windows_runtime::input_fabric::{PointerLockReason, PointerConstraintMode, PointerModeMachine, RawInputRegFlags, FractionalAccumulator, ScrollAxisInput, resolve_scroll_delta_120}`
  - `PointerModeMachine`: `new()`, `mode() -> PointerConstraintMode`, `active_clip_rect() -> Option<RectLayout>`, `should_hide_os_cursor() -> bool`, `cursor_display_count() -> i32`, `current_cursor() -> u64`, `set_clip_cursor(rect: Option<RectLayout>)`, `show_cursor(show: bool) -> i32`, `set_cursor(hcursor: u64) -> u64`, `set_directinput_exclusive(active: bool)`, `note_pointer_motion()`, `on_set_cursor_pos(x: i32, y: i32, now_ms: u32)`, `on_focus_lost()`, `on_window_destroyed()`
  - `RawInputRegFlags`: `RIDEV_REMOVE = 0x0000_0001`, `RIDEV_NOLEGACY = 0x0000_0030`, `RIDEV_INPUTSINK = 0x0000_0100`, plus `register_flags`, `is_registered()`, `suppress_legacy()`, `wants_inputsink()`
  - `FractionalAccumulator::accumulate(&mut self, dx: f64, dy: f64) -> (i32, i32)` and `reset(&mut self)`
  - `resolve_scroll_delta_120(input: ScrollAxisInput, invert_for_win32: bool) -> i16`

- [ ] **Step 1: Write failing unit tests in `crates/windows-runtime/src/window_types.rs` and `crates/windows-runtime/src/input_fabric.rs`**

In `crates/windows-runtime/src/window_types.rs` tests, add:
```rust
#[test]
fn window_types_coalesce_mousemove_merges_same_wparam_only_and_respects_button_boundary() {
    let mut q = MessageQueue::new();
    let m1 = MsgLayout { hwnd: 1, message: WM_MOUSEMOVE, w_param: 1, l_param: 10, time: 1, pt: PointLayout { x: 10, y: 0 }, padding0: 0, padding1: 0 };
    let m2 = MsgLayout { hwnd: 1, message: WM_MOUSEMOVE, w_param: 1, l_param: 20, time: 2, pt: PointLayout { x: 20, y: 0 }, padding0: 0, padding1: 0 };
    q.push_or_coalesce_mousemove(m1);
    q.push_or_coalesce_mousemove(m2);
    assert_eq!(q.len(), 1);
    let btn_up = MsgLayout { hwnd: 1, message: WM_LBUTTONUP, w_param: 0, l_param: 20, time: 3, pt: PointLayout { x: 20, y: 0 }, padding0: 0, padding1: 0 };
    q.push(btn_up);
    let m3 = MsgLayout { hwnd: 1, message: WM_MOUSEMOVE, w_param: 0, l_param: 30, time: 4, pt: PointLayout { x: 30, y: 0 }, padding0: 0, padding1: 0 };
    q.push_or_coalesce_mousemove(m3);
    assert_eq!(q.len(), 3);
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.pt.x), Some(20));
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.message), Some(WM_LBUTTONUP));
    assert_eq!(q.peek(0, 0, 0, PM_REMOVE).map(|m| m.pt.x), Some(30));
}
```
In `crates/windows-runtime/src/input_fabric.rs` tests, add tests asserting:
1. `input_fabric_confined_large_rect_stays_confined_even_when_cursor_hidden`: `ClipCursor(Some(0,0,1920,1080))` -> `Confined`; `show_cursor(false)` (`count == -1`, `should_hide_os_cursor() == true`) STILL keeps `mode() == Confined` (protects software-cursor UIs!); `ClipCursor(Some(960,540,960,540))` -> `Locked(ClipPoint)`; `ClipCursor(None)` -> `Free`.
2. `input_fabric_warp_detection_promotes_only_when_hidden_with_motion`: 3× `(note_pointer_motion() + on_set_cursor_pos(960, 540, t))` within 250ms while hidden -> `Locked(CursorWarp)`; `show_cursor(true)` drops back to `Confined(clip)` or `Free`; calling `on_set_cursor_pos` without motion or >250ms apart does NOT promote.
3. `input_fabric_focus_lost_and_directinput_exclusive_and_scroll_priority`: `on_focus_lost()` resets `Locked`/`Confined` to `Free`; `set_directinput_exclusive(true)` locks with `DirectInputExclusive`; `resolve_scroll_delta_120` prefers `value120` (v8) -> `discrete * 120` (v5) -> `continuous * 8.0` (v1), negating vertical (`invert_for_win32 = true`) and preserving sign for horizontal (`invert_for_win32 = false`).

- [ ] **Step 2: Run tests to verify RED failure**

Run: `cargo test -p windows-runtime input_fabric`
Expected: FAIL (module/functions not yet implemented).

- [ ] **Step 3: Implement `input_fabric.rs`, `window_types.rs` coalescer + constants, and `lib.rs` exports**

- Add `WM_MOUSEHWHEEL = 0x020E`, `RIM_TYPEKEYBOARD = 1`, `RIM_TYPEHID = 2`, and `MessageQueue::push_or_coalesce_mousemove` (overwrites `self.items.last_mut()` only when `last.message == WM_MOUSEMOVE && last.hwnd == msg.hwnd && last.w_param == msg.w_param`).
- Implement `crates/windows-runtime/src/input_fabric.rs` (`#![no_std]` safe Rust, zero `unsafe`, checked/saturating arithmetic, exact spec §6.1.1 transition rules).
- Export `pub mod input_fabric;` in `crates/windows-runtime/src/lib.rs`.

- [ ] **Step 4: Run unit tests, Miri, and clippy to verify GREEN**

Run: `cargo test -p windows-runtime --quiet && cargo clippy -p windows-runtime --all-targets -- -D warnings && cargo +nightly miri test -p windows-runtime input_fabric`
Expected: PASS, 0 warnings, 0 Miri UB.

- [ ] **Step 5: Commit**

```bash
git add crates/windows-runtime/src/input_fabric.rs crates/windows-runtime/src/window_types.rs crates/windows-runtime/src/lib.rs
git commit -m "feat(windows-runtime): add #![no_std] PointerModeMachine, WM_MOUSEMOVE coalescing, and scroll v8 resolver"
```

---

### Task 2: Wayland `wl_pointer` v8 (`wl_pointer.frame` + `axis_value120`) & `confine_pointer` / `set_cursor_position_hint`

**Files:**
- Modify: `crates/wayland-runner/src/wayland_protocol.rs`
- Modify: `crates/wayland-runner/src/wayland_client.rs`

**Interfaces:**
- Consumes: `windows_runtime::input_fabric::{PointerConstraintMode, ScrollAxisInput, resolve_scroll_delta_120}`
- Produces:
  - `wayland_protocol`: `WL_SEAT_MAX_VERSION = 8`, `WlPointerListener` (10 callbacks, 80 bytes), `ZWP_PTR_CONSTRAINTS_CONFINE_POINTER = 2`, `ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT = 1`, `ZWP_CONFINED_PTR_DESTROY = 0`, `ZWP_CONFINED_PTR_SET_REGION = 1`, `ZwpConfinedPointerListener` (16 bytes), `UnstablePointerInterfaces.confined_pointer`
  - `wayland_client::WaylandInputEvent::PointerAxis { vertical_delta_120: i16, horizontal_delta_120: i16, time_ms: u32 }` (or batched `PointerFrame` carrying optional motion, buttons, vertical/horizontal scroll120)
  - `WaylandConnection::apply_pointer_constraint(&mut self, window: &WaylandWindowHandle, mode: PointerConstraintMode, hint_logical_pos: Option<(f64, f64)>) -> bool`
  - `WaylandConnection::unlock_pointer(&mut self)` (delegates to destroying both `locked_pointer` and `confined_pointer` cleanly)

- [ ] **Step 1: Write failing protocol & constraint-transition tests**

- In `wayland_protocol.rs` tests, update/add assertions:
  - `WL_SEAT_MAX_VERSION == 8`, `size_of::<WlPointerListener>() == 80`, `size_of::<ZwpConfinedPointerListener>() == 16`, `ZWP_PTR_CONSTRAINTS_CONFINE_POINTER == 2`, `ZWP_LOCKED_PTR_SET_CURSOR_POSITION_HINT == 1`.
  - Verify `UnstablePointerInterfaces::build` sets `pointer_constraints.method_count == 3` with REQ[2] `confine_pointer` signature `"noo?ou"`, `locked_pointer.method_count == 3` with REQ[1] `set_cursor_position_hint` signature `"ff"`, and `confined_pointer` (`version == 1`, `method_count == 2`, `event_count == 2`).
- In `wayland_client.rs` tests, add:
  - `wayland_client_pointer_frame_batches_axis_value120_and_falls_back_below_v5`: feeds `on_ptr_axis_value120(axis=0, 120)` + `on_ptr_axis(axis=0, 15*256)` + `on_ptr_frame` -> emits exactly one scroll event with `vertical_delta_120 == -120` (no duplicate!), and verifies `axis=1` horizontal scroll works.
  - `wayland_client_constraint_transition_destroys_previous_before_creating_new`: verifies pure transition planner helper `plan_constraint_transition(current, desired)` always yields `destroy_existing = true` whenever switching `Locked <-> Confined` or changing target surface, and `send_position_hint = true` when leaving `Locked`.

- [ ] **Step 2: Run tests to verify RED failure**

Run: `cargo test -p wayland-runner wayland_protocol:: wayland_client::`
Expected: FAIL (old v5/72-byte listener & missing `confined_pointer` / `plan_constraint_transition`).

- [ ] **Step 3: Implement `wayland_protocol.rs` v8 + `confined_pointer` and `wayland_client.rs` frame batching + `apply_pointer_constraint`**

- Update `WL_SEAT_MAX_VERSION = 8`, `WlPointerListener` (adding `axis_value120`), `ZwpConfinedPointerListener`, and `UnstablePointerInterfaces::build` (exact XML signatures verified from `/usr/share/wayland/wayland.xml` and `/usr/share/wayland-protocols/unstable/pointer-constraints/pointer-constraints-unstable-v1.xml`).
- In `wayland_client.rs`, add `PendingPointerFrame` in `RegistryGlobals` (flushed on `on_ptr_frame`, or immediately when `pointer_version < 5`), wire `on_ptr_axis_discrete` & `on_ptr_axis_value120`, add `confined_pointer` proxy + `CONFINED_POINTER_LISTENER`, implement `apply_pointer_constraint` (sending `set_cursor_position_hint` before destroying `locked_pointer` when leaving `Locked`, always destroying existing `locked_pointer`/`confined_pointer` before creating the new constraint, and cleanly destroying `confined_pointer` in `Drop`).
- Update `user32_api.rs` minimally if `WaylandInputEvent::PointerAxis` fields changed so `wayland-runner` compiles cleanly.

- [ ] **Step 4: Run tests and clippy to verify GREEN**

Run: `cargo test -p wayland-runner wayland_protocol:: wayland_client:: --quiet && cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/wayland_protocol.rs crates/wayland-runner/src/wayland_client.rs crates/wayland-runner/src/user32_api.rs
git commit -m "feat(wayland): upgrade wl_pointer to v8 frame/axis_value120 and add confine_pointer + cursor hint"
```

---

### Task 3: Dedicated `crates/wayland-runner/src/input_hub.rs` — Lock-Free `AtomicKeyBitmap`, Discriminated RawInput, & Device Enumeration

**Files:**
- Create: `crates/wayland-runner/src/input_hub.rs`
- Modify: `crates/wayland-runner/src/main.rs` (`mod input_hub;`)

**Interfaces:**
- Consumes: `windows_runtime::input_fabric::{PointerModeMachine, PointerConstraintMode, RawInputRegFlags, FractionalAccumulator}`, `windows_runtime::window_types::{PointLayout, RectLayout, RIM_TYPEMOUSE, RIM_TYPEKEYBOARD, RIM_TYPEHID, MOUSE_MOVE_RELATIVE}`
- Produces:
  - `AtomicKeyBitmap` (`set_vk(vk: u8, pressed: bool)`, `is_down(vk: u8) -> bool`, `get_async_key_state(vk: u8) -> i16`, `get_key_state(vk: u8) -> i16`, `copy_to_256(&self, dst: &mut [u8; 256])`, `clear_non_locks()`)
  - `RawKeyboardLayout` (`16 byte`, `#[repr(C)]`), `RawInputKeyboardLayout` (`40 byte`), `RawInputHidLayout` (`48 byte`), `RawDeviceListEntryLayout` (`16 byte`), `RidDeviceInfoLayout` (`32 byte`) — all with `size_of` / `offset_of!` compile-time asserts
  - `RawInputPacket` enum (`Mouse`, `Keyboard`, `Hid`) with `byte_size() -> u32` (8-byte aligned: `48`, `40`, `48`) and `write_to(dst: *mut u8)`
  - `InputHub`: owns `pointer_fsm: PointerModeMachine`, `rel_acc: FractionalAccumulator`, `mouse_reg: RawInputRegFlags`, `kbd_reg: RawInputRegFlags`, `hid_reg: RawInputRegFlags`, `raw_input_store: VecDeque<(u64, RawInputPacket)>` (cap 2048), `raw_buffer_queue: VecDeque<RawInputPacket>` (cap 512), `swap_mouse_buttons: bool`
  - Methods: `register_raw_devices`, `push_raw_packet` (gated by registration + `RIDEV_INPUTSINK` focus check -> returns `Option<u64>` `hraw`), `read_raw_input_data(hraw, cmd, data, size)`, `drain_raw_input_buffer(data, size, hdr)`, `enumerate_raw_devices(list, count, cb_size)`, `get_raw_device_info_w(hdevice, cmd, data, size)`

- [ ] **Step 1: Write failing unit tests in `crates/wayland-runner/src/input_hub.rs`**

Add tests:
1. `input_hub_atomic_key_bitmap_lockfree_press_toggle_and_clear`: tests `set_vk(0x41, true)` -> `get_async_key_state` has `0x8001` (`-32767`), `VK_CAPITAL (0x14)` toggles bit 0 on down, `clear_non_locks()` preserves Caps/Num lock bits while clearing `0x41` and `VK_LBUTTON (0x01)`.
2. `input_hub_raw_input_buffer_variable_stride_and_ridev_flags`:
   - Registers Mouse + Keyboard with `RIDEV_NOLEGACY` (`0x30`) -> verifies `mouse_reg.suppress_legacy() == true`.
   - Pushes `RawInputPacket::Mouse` (48B) + `RawInputPacket::Keyboard` (40B) -> `drain_raw_input_buffer` writes `48 + 40 = 88` bytes at 8-byte aligned offsets (`0` and `48`), returns struct count **`2`**, verifies `dwType` (`0` then `1`) and `dwSize` (`48` then `40`).
   - Boundary: buffer size `32` returns `u32::MAX` and writes required size `48` with `ERROR_INSUFFICIENT_BUFFER (122)`.
   - `RIDEV_REMOVE` unregisters mouse -> subsequent mouse packets are NOT queued into `raw_buffer_queue`.
3. `input_hub_raw_device_list_and_info_expose_mouse_and_keyboard`:
   - `GetRawInputDeviceList(NULL, &count, 16)` writes `count >= 2` (Mouse `hDevice=1`, Keyboard `hDevice=2`), returns `0`.
   - `GetRawInputDeviceInfoW(1, RIDI_DEVICEINFO, ...)` returns `32` with `dwType == RIM_TYPEMOUSE`; `RIDI_DEVICENAME` returns non-empty UTF-16 path.

- [ ] **Step 2: Run tests to verify RED failure**

Run: `cargo test -p wayland-runner input_hub::`
Expected: FAIL (`input_hub` module does not exist).

- [ ] **Step 3: Implement `crates/wayland-runner/src/input_hub.rs` and register `mod input_hub;` in `main.rs`**

- Keep every ABI struct `#[repr(C)]` with `const _: () = assert!(size_of::<...>() == ...)`.
- Implement `AtomicKeyBitmap` with `Relaxed`/`Acquire`/`Release` atomic operations (zero mutex on `GetAsyncKeyState`/`GetKeyState`).
- Implement `InputHub` methods cleanly; accept an optional slice of active HID gamepad descriptors (`&[(u64, u16, u16)]`, empty in Wave 1, populated by `evdev_hub` in Wave 3) so Wave 3 plugs in without breaking `input_hub` signatures.

- [ ] **Step 4: Run tests and clippy to verify GREEN**

Run: `cargo test -p wayland-runner input_hub:: --quiet && cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/input_hub.rs crates/wayland-runner/src/main.rs
git commit -m "feat(wayland-runner): add InputHub with lock-free AtomicKeyBitmap, variable-stride RawInput, and RIDEV flags"
```

---

### Task 4: Wire `InputHub` into `user32_api.rs` — `Confined`/`Locked` `ClipCursor`, `GetClipCursor`, `DragDetect`, `SwapMouseButton`, & Coalesced Drag Pipeline

**Files:**
- Modify: `crates/wayland-runner/src/user32_api.rs`

**Interfaces:**
- Consumes: `crate::input_hub::{AtomicKeyBitmap, InputHub, RawInputPacket, RawMousePacket, RawKeyboardPacket}`, `crate::wayland_client::WaylandConnection::apply_pointer_constraint`, `windows_runtime::window_types::{WM_MOUSEHWHEEL, MessageQueue::push_or_coalesce_mousemove}`
- Produces:
  - Exported Win32 symbols in `resolve_user32_wave3b`: `"GetClipCursor"`, `"DragDetect"`, `"SwapMouseButton"`, `"GetRawInputDeviceList"`, `"GetRawInputDeviceInfoW"`, `"GetRawInputBuffer"`, `"GetRawInputData"`, `"RegisterRawInputDevices"`, `"ClipCursor"`, `"ShowCursor"`, `"SetCursor"`, `"GetCursor"`, `"GetAsyncKeyState"`, `"GetKeyState"`.

- [ ] **Step 1: Write failing integration tests in `crates/wayland-runner/src/user32_api.rs`**

Add tests:
1. `user32_surface_leave_preserves_capture_and_clip_while_focus_lost_clears`:
   - Sets `capture_hwnd = hwnd` and calls `ClipCursor(&full_rect)` (`1920×1080` -> `Confined`).
   - Dispatches `WaylandInputEvent::PointerLeave` -> asserts `capture_hwnd == hwnd` AND `pointer_fsm.mode() == Confined(full_rect)` (NOT cleared!).
   - Dispatches `WaylandInputEvent::FocusLost` -> asserts `capture_hwnd == 0`, `pointer_fsm.mode() == Free`, and `WM_LBUTTONUP` synthesized if left mouse button was held!
2. `user32_confined_clip_cursor_allows_drag_motion_and_get_clip_cursor_returns_rect`:
   - Calls `ClipCursor(&full_rect)` -> `GetClipCursor(&out)` returns `1` with `out == full_rect`.
   - `PointerButton(0x110, true)` + 3× `PointerMotion` -> coalesces to single `WM_MOUSEMOVE` with `MK_LBUTTON` set and final coordinates, while `GetAsyncKeyState(0x01)` reads `< 0` lock-free!
3. `user32_horizontal_scroll_emits_wm_mousehwheel_and_ri_mouse_hwheel`:
   - Feeds `PointerAxis { vertical_delta_120: 0, horizontal_delta_120: 120, time_ms: 50 }` -> emits `WM_MOUSEHWHEEL (0x020E)` with `l_param = pack_point_lparam(cursor_pos)` and `RawInputPacket::Mouse` with `RI_MOUSE_HWHEEL (0x0800)`.

- [ ] **Step 2: Run tests to verify RED failure**

Run: `cargo test -p wayland-runner user32_surface_leave_preserves_capture user32_confined_clip_cursor_allows_drag user32_horizontal_scroll_emits`
Expected: FAIL (`PointerLeave` currently clears lock/state, `GetClipCursor` not exported, `WM_MOUSEHWHEEL` missing).

- [ ] **Step 3: Refactor `user32_api.rs` to delegate input state to `InputHub` + `AtomicKeyBitmap`**

- Replace duplicated raw-input queues, `pointer_locked`, `cursor_display_count`, `current_cursor`, `rel_rem_x/y`, and `kbd_bytes` fields in `User32State` with `hub: InputHub` + static `GLOBAL_KEY_BITMAP: AtomicKeyBitmap`.
- Route `user32_get_async_key_state` and `user32_get_key_state` directly to `GLOBAL_KEY_BITMAP` (zero mutex!).
- Wire `user32_clip_cursor` -> `hub.pointer_fsm.set_clip_cursor(...)` -> `conn.apply_pointer_constraint(wl_win, mode, hint_pos)` + `sync_wayland_cursor_visibility`.
- Wire `user32_set_cursor_pos` -> `hub.pointer_fsm.on_set_cursor_pos(x, y, now_ms)` (triggers `Locked(CursorWarp)` + `apply_pointer_constraint` when FPS warp heuristic fires!).
- Wire `PointerMotion` -> `push_or_coalesce_mousemove` (honoring `hub.mouse_reg.suppress_legacy()`); wire `Key` -> `RawInputPacket::Keyboard` when `kbd_reg.is_registered()`; wire `PointerAxis` vertical + horizontal (`WM_MOUSEWHEEL` + `WM_MOUSEHWHEEL` + `RI_MOUSE_WHEEL` + `RI_MOUSE_HWHEEL`); wire `FocusLost` to synthesize `WM_*BUTTONUP` for held mouse buttons as well as `WM_KEYUP` for held keys.
- Wire `PointerLeave` to NOT call `unlock_pointer_state` and NOT clear `capture_hwnd` / `clip_rect` (update existing `user32_focus_loss_and_destroy_window_release_pointer_lock` / `PointerLeave` test if it asserted the old behavior, documenting the spec §6.1.1 rule).
- Implement & export `user32_get_clip_cursor`, `user32_drag_detect`, `user32_swap_mouse_button`, and delegate `GetRawInputDeviceList`/`GetRawInputDeviceInfoW`/`GetRawInputBuffer`/`GetRawInputData`/`RegisterRawInputDevices` to `hub`.

- [ ] **Step 4: Run tests and clippy to verify GREEN**

Run: `cargo test -p wayland-runner user32_api:: input_hub:: --quiet && cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings`
Expected: PASS, 0 warnings.

- [ ] **Step 5: Commit**

```bash
git add crates/wayland-runner/src/user32_api.rs
git commit -m "refactor(user32): route mouse, keyboard, ClipCursor, and RawInput through unified InputHub"
```

---

### Task 5: Live End-to-End Verification (`StarRail.exe` Drag-and-Drop, 3D Camera, Scroll) & Wave 1 Quality Gates

**Files:**
- Verify: `crates/windows-runtime`, `crates/wayland-runner` (plus any empirically diagnosed drag fix locked via TDD if live test surfaces an additional Win32 detail)

**Interfaces:**
- Consumes: Release binary `target/release/win64-wayland-runner`

- [ ] **Step 1: Build release binary and run full Wave 1 automated gates**

Run:
```bash
RUSTFLAGS="-C link-arg=-fuse-ld=mold" cargo build --release -p wayland-runner
cargo test -p portable-executable -p windows-runtime --quiet
cargo +nightly miri test -p portable-executable -p windows-runtime input_fabric
cargo clippy -p windows-runtime --all-targets -- -D warnings
cargo clippy -p wayland-runner --no-deps --bin win64-wayland-runner -- -D warnings
```
Expected: All PASS with 0 warnings and 0 Miri errors.

- [ ] **Step 2: Launch `StarRail.exe` live with `DXVK_HUD` and user-verify Wave 1 acceptance criteria**

Run `win64-wayland-runner` preserving `/tmp/hsr_live` (`user_registry.bin` intact) with `DXVK_HUD` and confirm:
1. 0 `<RI> Failed to get input data` errors and 0 crashes.
2. User tests **klik-tahan-drag kartu hero di Perang Mata Uang (`GridFight`)**, **kamera 3D terkunci (`Locked`)**, **scroll wheel**, dan **Alt / Alt+Tab**.
3. If click-hold-drag still fails in a specific scenario, capture exact runtime evidence (e.g., logging `ClipCursor`/`SetCapture`/`DragDetect`/`WM_LBUTTONDOWN` coordinates or `llvm-objdump` per `AGENTS.md` §9), lock the fix with a RED->GREEN TDD unit test, commit, and re-verify live before closing Wave 1.
