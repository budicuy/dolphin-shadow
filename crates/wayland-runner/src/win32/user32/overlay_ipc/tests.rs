// Copyright (c) budicuy by dolphin developer 2026
//! Unit test overlay IPC seqlock & datagram.

use super::consumer::*;
use super::*;

    #[test]
    fn overlay_ipc_seqlock_publish_read_resize_hide_and_dgram_roundtrip() {
        let tmp_root = format!(
            "/tmp/ds_ovl_test_long_prefix_path_exceeding_unix_sun_len_limit_aaaaaaaaaaaaaaaaaaaa_{}",
            linux_host::platform::syscall::sys_getpid()
        );
        let _ = std::fs::remove_dir_all(&tmp_root);
        let _ = std::fs::create_dir_all(&tmp_root);
        let mut root_nul = tmp_root.as_bytes().to_vec();
        root_nul.push(0);
        linux_host::ipc::namespace::set_active_ipc_root(&root_nul);

        let mut state = User32State::new_empty();
        let owner = 0x75D1_0060u64;
        let child = 0x75F1_0090u64;
        let px_4x4: Vec<u8> = vec![0xAA; 4 * 4 * 4];
        assert!(publish_overlay_frame(
            &mut state, child, owner, 1, 10, 20, 4, 4, &px_4x4, true
        ));

        let Some(dir) = overlays_dir() else { panic!("overlays dir missing"); };
        let (shm_path, evt_path) = overlay_paths(&dir, owner, child);
        assert!(shm_path.exists());
        assert!(evt_path.exists());

        let Some((ro_ptr, ro_len, ino1)) = mmap_ro_file(&shm_path) else { panic!("mmap ro failed"); };
        let Some(snap1) = read_header_snapshot(ro_ptr) else { panic!("header snap1 missing"); };
        assert_eq!(snap1.2, owner);
        assert_eq!(snap1.3, child);
        assert!(snap1.5, "overlay must be visible");
        assert_eq!((snap1.6, snap1.7, snap1.8, snap1.9, snap1.10), (10, 20, 4, 4, 1));
        assert_eq!(ro_len.get(), OVERLAY_HEADER_SIZE + 4 * 4 * 4);

        // Hit-test langsung pada piksel mapped (alpha = 0xAA > 0)
        state.overlay_ipc.consumed.insert(
            (owner, child),
            ConsumerOverlay {
                owner_hwnd: owner,
                child_hwnd: child,
                shm_path: shm_path.clone(),
                evt_path: evt_path.clone(),
                mapping: ro_ptr,
                mapped_len: ro_len,
                inode: ino1,
                last_seq: snap1.0,
                last_gen: snap1.1,
                x: 10,
                y: 20,
                width: 4,
                height: 4,
                z_depth: 1,
                child_pid: linux_host::platform::syscall::sys_getpid(),
                visible: true,
                native_win: None,
                parent_surface: core::ptr::null_mut(),
            },
        );
        assert_eq!(hit_test_consumed_overlay(&state, owner, 12, 22), Some((owner, child)));
        assert_eq!(hit_test_consumed_overlay(&state, owner, 5, 5), None);

        // Resize memicu `gen` bump + file inode baru (tanpa truncate/SIGBUS!)
        let px_8x8: Vec<u8> = vec![0xFF; 8 * 8 * 4];
        assert!(publish_overlay_frame(
            &mut state, child, owner, 1, 0, 0, 8, 8, &px_8x8, true
        ));
        let Some(old_snap_after_resize) = read_header_snapshot(ro_ptr) else { panic!("old hdr unreadable"); };
        assert!(old_snap_after_resize.1 > snap1.1, "old mapping gen must bump");
        let Some((ro2_ptr, ro2_len, ino2)) = mmap_ro_file(&shm_path) else { panic!("mmap ro2 failed"); };
        assert_ne!(ino1, ino2);
        let Some(snap2) = read_header_snapshot(ro2_ptr) else { panic!("snap2 missing"); };
        assert_eq!((snap2.8, snap2.9), (8, 8));
        unmap_region(ro2_ptr, ro2_len);

        // Hide memperbarui flag `visible=0`
        set_publisher_visible(&mut state, child, false);
        let Some((ro3_ptr, ro3_len, _)) = mmap_ro_file(&shm_path) else { panic!("mmap ro3 failed"); };
        let Some(snap3) = read_header_snapshot(ro3_ptr) else { panic!("snap3 missing"); };
        assert!(!snap3.5);
        unmap_region(ro3_ptr, ro3_len);

        // Round-trip `OverlayInputEvent` via `AF_UNIX` `SOCK_DGRAM`
        let sent_ev = OverlayInputEvent {
            kind: OVL_EVT_BUTTON,
            pressed: 1,
            mods: MOD_SHIFT | MOD_CTRL,
            text_len: 0,
            key_or_btn: 0x110,
            x: 100,
            y: 200,
            v_delta_120: 0,
            h_delta_120: 0,
            time_ms: 42,
            owner_hwnd: owner,
            child_hwnd: child,
            text: [0; 8],
        };
        let Ok(client_sock) = UnixDatagram::unbound() else { panic!("unbound sock failed"); };
        if client_sock.send_to(&sent_ev.to_bytes(), &evt_path).is_err() { panic!("send dgram failed"); }
        let mut rbuf = [0u8; 64];
        let Some(pub_sock) = state
            .overlay_ipc
            .published
            .get(&child)
            .and_then(|p| p.socket.as_ref())
        else {
            panic!("pub sock missing");
        };
        let Ok(n) = pub_sock.recv(&mut rbuf) else {
            panic!("recv dgram failed");
        };
        assert_eq!(OverlayInputEvent::from_bytes(&rbuf[..n]), Some(sent_ev));

        // Cleanup saat `remove_publisher_overlay`
        state.overlay_ipc.consumed.clear();
        remove_publisher_overlay(&mut state, child);
        assert!(!shm_path.exists());
        assert!(!evt_path.exists());
        let _ = std::fs::remove_dir_all(&tmp_root);
    }

    #[test]
    fn overlay_input_event_le_serialization_roundtrips_negative_coords_and_rejects_bad_len() {
        let ev = OverlayInputEvent {
            kind: OVL_EVT_AXIS,
            pressed: 1,
            mods: MOD_SHIFT | MOD_CTRL,
            text_len: 3,
            key_or_btn: 0x1234_5678,
            x: -320,
            y: -180,
            v_delta_120: -120,
            h_delta_120: 240,
            time_ms: 0xDEAD_BEEF,
            owner_hwnd: 0x0010_0001_0002_0003,
            child_hwnd: 0x0020_0004_0005_0006,
            text: *b"abc\0\0\0\0\0",
        };
        let bytes = ev.to_bytes();
        assert_eq!(bytes.len(), 48);
        assert_eq!(&bytes[8..12], &(-320i32).to_le_bytes());
        assert_eq!(&bytes[12..16], &(-180i32).to_le_bytes());
        assert_eq!(&bytes[16..18], &(-120i16).to_le_bytes());
        assert_eq!(OverlayInputEvent::from_bytes(&bytes), Some(ev));
        assert_eq!(OverlayInputEvent::from_bytes(&bytes[..47]), None);
        assert_eq!(OverlayInputEvent::from_bytes(&[0u8; 49]), None);
    }
