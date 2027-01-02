// Copyright (c) budicuy by dolphin developer 2026
//! Unit test untuk `fallback.rs`.

use std::sync::atomic::AtomicBool;
use std::time::Instant;

use super::{ALSA_EPIPE, write_alsa_frames_with};
use crate::backend::audio::pipewire::{
    AudioBackendMode, AudioBackendPreference, PipeWireSink,
};

#[test]
fn audio_backend_preference_parses_all_modes_and_defaults_to_auto() {
    assert_eq!(AudioBackendPreference::parse(None), AudioBackendPreference::Auto);
    assert_eq!(
        AudioBackendPreference::parse(Some("auto")),
        AudioBackendPreference::Auto
    );
    assert_eq!(
        AudioBackendPreference::parse(Some("unknown")),
        AudioBackendPreference::Auto
    );
    assert_eq!(
        AudioBackendPreference::parse(Some("PipeWire")),
        AudioBackendPreference::PipeWire
    );
    assert_eq!(
        AudioBackendPreference::parse(Some("pulse")),
        AudioBackendPreference::PulseAudio
    );
    assert_eq!(
        AudioBackendPreference::parse(Some("pulseaudio")),
        AudioBackendPreference::PulseAudio
    );
    assert_eq!(
        AudioBackendPreference::parse(Some("ALSA")),
        AudioBackendPreference::Alsa
    );
    assert_eq!(
        AudioBackendPreference::parse(Some("silent")),
        AudioBackendPreference::Silent
    );
    assert_eq!(AudioBackendMode::PipeWire.label(), "PipeWire");
    assert_eq!(AudioBackendMode::PulseAudio.label(), "PulseAudio");
    assert_eq!(AudioBackendMode::Alsa.label(), "ALSA");
    assert_eq!(AudioBackendMode::SilentTimer.label(), "SilentTimer");
}

#[test]
fn audio_fallback_silent_and_live_open_drop_cleanly_without_hanging() {
    let silent =
        PipeWireSink::open_with_preference(48_000, 2, AudioBackendPreference::Silent);
    assert_eq!(silent.mode(), AudioBackendMode::SilentTimer);

    for pref in [
        AudioBackendPreference::PulseAudio,
        AudioBackendPreference::Alsa,
    ] {
        let start = Instant::now();
        let sink = PipeWireSink::open_with_preference(48_000, 2, pref);
        assert!(matches!(
            sink.mode(),
            AudioBackendMode::PulseAudio
                | AudioBackendMode::Alsa
                | AudioBackendMode::SilentTimer
        ));
        sink.start();
        let _ = sink.write_frames(&[0.0f32; 480 * 2]);
        sink.stop();
        drop(sink);
        assert!(
            start.elapsed().as_millis() < 2_000,
            "fallback {pref:?} took too long to open/drop"
        );
    }
}

#[test]
fn review_fix_alsa_write_loop_retries_partial_eagain_epipe_and_estrpipe() {
    let stop = AtomicBool::new(false);
    let buf = [1.0f32, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0];
    let mut step = 0usize;
    let mut prepares = 0usize;
    let mut resumes = 0usize;
    let mut sleeps = 0usize;

    let ok = write_alsa_frames_with(
        &stop,
        &buf,
        2,
        4,
        |ptr, remaining| {
            step += 1;
            match step {
                1 => {
                    assert_eq!(remaining, 4);
                    2 // short write: 2 of 4 frames written
                }
                2 => {
                    assert_eq!(remaining, 2);
                    // SAFETY: `ptr` berasal dari `buf` di offset 2 frame (4 sampel).
                    let first = unsafe { ptr.cast::<f32>().read() };
                    assert_eq!(first, 5.0);
                    -11 // -EAGAIN
                }
                3 => ALSA_EPIPE, // -32
                4 => -86,        // -ESTRPIPE
                5 => {
                    assert_eq!(remaining, 2);
                    2
                }
                _ => -19, // -ENODEV
            }
        },
        || {
            prepares += 1;
            0
        },
        || {
            resumes += 1;
            -11 // resume returns error -> fallback to prepare
        },
        || {
            sleeps += 1;
        },
    );
    assert!(ok);
    assert_eq!(step, 5);
    assert_eq!(resumes, 1);
    assert_eq!(prepares, 2);
    assert_eq!(sleeps, 1);

    let fatal = write_alsa_frames_with(
        &stop,
        &buf,
        2,
        4,
        |_, _| -19,
        || 0,
        || 0,
        || {},
    );
    assert!(!fatal);
}
