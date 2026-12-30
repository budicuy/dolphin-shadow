// Copyright (c) budicuy by dolphin developer 2026
//! Backend fallback audio runtime via `dlopen`: PulseAudio Simple (`libpulse-simple.so.0`) dan ALSA (`libasound.so.2`).

use core::ffi::{c_char, c_int, c_uint, c_void};
use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::backend::process::ffi::DynamicLibrary;

use super::pipewire::SpscAudioRing;

const PA_STREAM_PLAYBACK: c_int = 1;
const PA_SAMPLE_FLOAT32LE: c_int = 5;

const SND_PCM_STREAM_PLAYBACK: c_int = 0;
const SND_PCM_FORMAT_FLOAT_LE: c_int = 14;
const SND_PCM_ACCESS_RW_INTERLEAVED: c_int = 3;
const ALSA_EAGAIN: isize = -11;
const ALSA_EPIPE: isize = -32;
const ALSA_ESTRPIPE: isize = -86;

/// PaSampleSpec - Layout ABI `pa_sample_spec` PulseAudio (12 byte fixed-width).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct PaSampleSpec {
    format: c_int,
    rate: u32,
    channels: u8,
    pad: [u8; 3],
}

const _: () = assert!(core::mem::size_of::<PaSampleSpec>() == 12);
const _: () = assert!(core::mem::offset_of!(PaSampleSpec, rate) == 4);
const _: () = assert!(core::mem::offset_of!(PaSampleSpec, channels) == 8);

type FnPaSimpleNew = unsafe extern "C" fn(
    *const c_char,
    *const c_char,
    c_int,
    *const c_char,
    *const c_char,
    *const PaSampleSpec,
    *const c_void,
    *const c_void,
    *mut c_int,
) -> *mut c_void;
type FnPaSimpleWrite =
    unsafe extern "C" fn(*mut c_void, *const c_void, usize, *mut c_int) -> c_int;
type FnPaSimpleFree = unsafe extern "C" fn(*mut c_void);

type FnSndPcmOpen = unsafe extern "C" fn(*mut *mut c_void, *const c_char, c_int, c_int) -> c_int;
type FnSndPcmSetParams =
    unsafe extern "C" fn(*mut c_void, c_int, c_int, c_uint, c_uint, c_int, c_uint) -> c_int;
type FnSndPcmWritei = unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> isize;
type FnSndPcmPrepare = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnSndPcmResume = unsafe extern "C" fn(*mut c_void) -> c_int;
type FnSndPcmClose = unsafe extern "C" fn(*mut c_void) -> c_int;

/// FallbackAudioLive - Handle thread worker aktif untuk PulseAudio Simple atau ALSA PCM.
pub struct FallbackAudioLive {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl Drop for FallbackAudioLive {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

/// SendHandle - Pembungkus aman memindahkan handle C audio ke worker thread eksklusif.
struct SendHandle(*mut c_void);
// SAFETY: Handle audio `pa_simple*` / `snd_pcm_t*` hanya diakses eksklusif oleh satu worker thread.
unsafe impl Send for SendHandle {}

/// try_open_pulse - Mencoba membuka stream playback PulseAudio Simple (`libpulse-simple.so.0`).
///
/// # Parameters
/// - `rate`: sample rate Hz (`>= 8_000`).
/// - `ch`: jumlah channel (`1..=8`).
/// - `ring`: ring buffer SPSC bersama dari `PipeWireSink`.
/// - `running`: flag aktif playback (`start`/`stop`).
///
/// # Returns
/// `Some(FallbackAudioLive)` bila daemon PulseAudio / `pipewire-pulse` menerima stream.
pub fn try_open_pulse(
    rate: u32,
    ch: u32,
    ring: Arc<SpscAudioRing>,
    running: Arc<AtomicBool>,
) -> Option<FallbackAudioLive> {
    let lib = DynamicLibrary::open("libpulse-simple.so.0").ok()?;
    // SAFETY: Seluruh simbol cocok dengan ABI publik `libpulse-simple.so.0`.
    let (pa_new, pa_write, pa_free): (FnPaSimpleNew, FnPaSimpleWrite, FnPaSimpleFree) = unsafe {
        (
            core::mem::transmute::<*mut c_void, FnPaSimpleNew>(
                lib.symbol("pa_simple_new").ok()?.as_ptr(),
            ),
            core::mem::transmute::<*mut c_void, FnPaSimpleWrite>(
                lib.symbol("pa_simple_write").ok()?.as_ptr(),
            ),
            core::mem::transmute::<*mut c_void, FnPaSimpleFree>(
                lib.symbol("pa_simple_free").ok()?.as_ptr(),
            ),
        )
    };
    let spec = PaSampleSpec {
        format: PA_SAMPLE_FLOAT32LE,
        rate,
        channels: u8::try_from(ch).unwrap_or(2),
        pad: [0; 3],
    };
    let mut err: c_int = 0;
    // SAFETY: String C static null-terminated dan `spec` + `err` valid di stack.
    let handle = unsafe {
        pa_new(
            core::ptr::null(),
            c"win64-audio".as_ptr(),
            PA_STREAM_PLAYBACK,
            core::ptr::null(),
            c"game-audio".as_ptr(),
            &spec,
            core::ptr::null(),
            core::ptr::null(),
            &mut err,
        )
    };
    if handle.is_null() {
        return None;
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop);
    let send_handle = SendHandle(handle);
    let ch_usize = usize::try_from(ch).unwrap_or(2).max(1);
    let chunk_frames = usize::try_from(rate / 100).unwrap_or(480).clamp(64, 2048);
    let chunk_samples = chunk_frames.saturating_mul(ch_usize);

    let worker = thread::Builder::new()
        .name("win64-pulse-audio".to_string())
        .spawn(move || {
            let _keep_lib = lib;
            let raw = send_handle;
            let mut buf = vec![0.0f32; chunk_samples];
            while !stop_worker.load(Ordering::Acquire) {
                if !running.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                let popped = ring.pop_aligned(&mut buf, ch_usize);
                if popped == 0 {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                let byte_len = popped.saturating_mul(core::mem::size_of::<f32>());
                let mut write_err: c_int = 0;
                // SAFETY: `raw.0` dimiliki eksklusif thread ini dan `buf[..popped]` valid terbaca.
                let rc = unsafe {
                    pa_write(
                        raw.0,
                        buf.as_ptr().cast::<c_void>(),
                        byte_len,
                        &mut write_err,
                    )
                };
                if rc < 0 {
                    break;
                }
            }
            // SAFETY: Bebaskan handle sebelum `_keep_lib` dijatuhkan.
            unsafe { pa_free(raw.0) };
        })
        .ok();

    let Some(worker) = worker else {
        // SAFETY: Worker gagal dibuat, bebaskan handle langsung.
        unsafe { pa_free(handle) };
        return None;
    };

    Some(FallbackAudioLive {
        stop,
        worker: Some(worker),
    })
}

/// try_open_alsa - Mencoba membuka perangkat ALSA PCM `"default"` (`libasound.so.2`).
///
/// # Parameters
/// - `rate`: sample rate Hz (`>= 8_000`).
/// - `ch`: jumlah channel (`1..=8`).
/// - `ring`: ring buffer SPSC bersama dari `PipeWireSink`.
/// - `running`: flag aktif playback (`start`/`stop`).
///
/// # Returns
/// `Some(FallbackAudioLive)` bila perangkat ALSA playback berhasil dikonfigurasi.
pub fn try_open_alsa(
    rate: u32,
    ch: u32,
    ring: Arc<SpscAudioRing>,
    running: Arc<AtomicBool>,
) -> Option<FallbackAudioLive> {
    let lib = DynamicLibrary::open("libasound.so.2").ok()?;
    // SAFETY: Seluruh simbol cocok dengan ABI publik `libasound.so.2`.
    let (pcm_open, pcm_set_params, pcm_writei, pcm_prepare, pcm_close): (
        FnSndPcmOpen,
        FnSndPcmSetParams,
        FnSndPcmWritei,
        FnSndPcmPrepare,
        FnSndPcmClose,
    ) = unsafe {
        (
            core::mem::transmute::<*mut c_void, FnSndPcmOpen>(
                lib.symbol("snd_pcm_open").ok()?.as_ptr(),
            ),
            core::mem::transmute::<*mut c_void, FnSndPcmSetParams>(
                lib.symbol("snd_pcm_set_params").ok()?.as_ptr(),
            ),
            core::mem::transmute::<*mut c_void, FnSndPcmWritei>(
                lib.symbol("snd_pcm_writei").ok()?.as_ptr(),
            ),
            core::mem::transmute::<*mut c_void, FnSndPcmPrepare>(
                lib.symbol("snd_pcm_prepare").ok()?.as_ptr(),
            ),
            core::mem::transmute::<*mut c_void, FnSndPcmClose>(
                lib.symbol("snd_pcm_close").ok()?.as_ptr(),
            ),
        )
    };
    // SAFETY: `snd_pcm_resume` bersifat opsional; signature cocok dengan ABI `libasound.so.2`.
    let pcm_resume: Option<FnSndPcmResume> = lib
        .symbol("snd_pcm_resume")
        .ok()
        .map(|sym| unsafe { core::mem::transmute::<*mut c_void, FnSndPcmResume>(sym.as_ptr()) });

    let mut pcm: *mut c_void = core::ptr::null_mut();
    // SAFETY: `"default"` static null-terminated dan `pcm` writable pada stack.
    let rc_open = unsafe {
        pcm_open(
            &mut pcm,
            c"default".as_ptr(),
            SND_PCM_STREAM_PLAYBACK,
            0,
        )
    };
    if rc_open < 0 || pcm.is_null() {
        return None;
    }

    // SAFETY: `pcm` valid; latency target 50 ms dengan resampling lunak aktif (`1`).
    let rc_params = unsafe {
        pcm_set_params(
            pcm,
            SND_PCM_FORMAT_FLOAT_LE,
            SND_PCM_ACCESS_RW_INTERLEAVED,
            ch,
            rate,
            1,
            50_000,
        )
    };
    if rc_params < 0 {
        // SAFETY: Tutup handle sebelum keluar.
        unsafe {
            let _ = pcm_close(pcm);
        }
        return None;
    }

    let stop = Arc::new(AtomicBool::new(false));
    let stop_worker = Arc::clone(&stop);
    let send_handle = SendHandle(pcm);
    let ch_usize = usize::try_from(ch).unwrap_or(2).max(1);
    let chunk_frames = usize::try_from(rate / 100).unwrap_or(480).clamp(64, 2048);
    let chunk_samples = chunk_frames.saturating_mul(ch_usize);

    let worker = thread::Builder::new()
        .name("win64-alsa-audio".to_string())
        .spawn(move || {
            let _keep_lib = lib;
            let raw = send_handle;
            let mut buf = vec![0.0f32; chunk_samples];
            while !stop_worker.load(Ordering::Acquire) {
                if !running.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                let popped = ring.pop_aligned(&mut buf, ch_usize);
                let frames = popped / ch_usize;
                if frames == 0 {
                    thread::sleep(Duration::from_millis(10));
                    continue;
                }
                if !write_alsa_frames_with(
                    &stop_worker,
                    &buf,
                    ch_usize,
                    frames,
                    // SAFETY: `raw.0` dimiliki eksklusif thread ini; pointer `buf` valid `rem * ch_usize` sampel.
                    |ptr, rem| unsafe { pcm_writei(raw.0, ptr, rem) },
                    // SAFETY: Pulihkan underrun buffer ALSA.
                    || unsafe { pcm_prepare(raw.0) },
                    || match pcm_resume {
                        // SAFETY: `raw.0` valid dan dimiliki eksklusif worker thread ini.
                        Some(resume) => unsafe { resume(raw.0) },
                        None => -1,
                    },
                    || thread::sleep(Duration::from_millis(2)),
                ) {
                    break;
                }
            }
            // SAFETY: Tutup handle PCM sebelum `_keep_lib` dijatuhkan.
            unsafe {
                let _ = pcm_close(raw.0);
            }
        })
        .ok();

    let Some(worker) = worker else {
        // SAFETY: Worker gagal dibuat, tutup handle langsung.
        unsafe {
            let _ = pcm_close(pcm);
        }
        return None;
    };

    Some(FallbackAudioLive {
        stop,
        worker: Some(worker),
    })
}

/// write_alsa_frames_with - Menulis seluruh frame ALSA menangani short write, `-EAGAIN`, `-EPIPE`, dan `-ESTRPIPE`.
fn write_alsa_frames_with<W, P, R, S>(
    stop: &AtomicBool,
    buf: &[f32],
    ch: usize,
    frames: usize,
    mut write_fn: W,
    mut prepare_fn: P,
    mut resume_fn: R,
    mut sleep_fn: S,
) -> bool
where
    W: FnMut(*const c_void, usize) -> isize,
    P: FnMut() -> c_int,
    R: FnMut() -> c_int,
    S: FnMut(),
{
    let mut offset_frames = 0usize;
    while offset_frames < frames && !stop.load(Ordering::Acquire) {
        let remaining = frames - offset_frames;
        let sample_off = offset_frames.saturating_mul(ch);
        let Some(slice) = buf.get(sample_off..) else {
            return false;
        };
        let written = write_fn(slice.as_ptr().cast::<c_void>(), remaining);
        if written > 0 {
            let adv = usize::try_from(written).unwrap_or(remaining).min(remaining);
            offset_frames = offset_frames.saturating_add(adv);
        } else if written == 0 || written == ALSA_EAGAIN {
            sleep_fn();
        } else if written == ALSA_EPIPE {
            if prepare_fn() < 0 {
                return false;
            }
        } else if written == ALSA_ESTRPIPE {
            if resume_fn() < 0 && prepare_fn() < 0 {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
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
}
