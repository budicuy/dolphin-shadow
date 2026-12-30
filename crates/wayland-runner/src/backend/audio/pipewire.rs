// Copyright (c) budicuy by dolphin developer 2026
//! Sink audio PipeWire (`libpipewire-0.3.so.0` + `SpscAudioRing` lock-free) dengan fallback `SilentTimer`.

use core::ffi::{c_char, c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::ffi::CString;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use crate::backend::process::ffi::DynamicLibrary;

const PW_VERSION_STREAM_EVENTS: u32 = 2;
const PW_DIRECTION_OUTPUT: c_int = 1;
const PW_STREAM_FLAG_AUTOCONNECT: u32 = 0x1;
const PW_STREAM_FLAG_MAP_BUFFERS: u32 = 0x4;
const PW_STREAM_FLAG_RT_PROCESS: u32 = 0x10;

const SPA_PARAM_ENUM_FORMAT: u32 = 3;
const SPA_AUDIO_FORMAT_F32: u32 = 283;
const SPA_DATA_MEM_PTR: u32 = 1;
const SPA_TYPE_ID: u32 = 3;
const SPA_TYPE_INT: u32 = 4;
const SPA_TYPE_OBJECT: u32 = 15;
const SPA_TYPE_OBJECT_FORMAT: u32 = 262_147;
const SPA_FORMAT_MEDIA_TYPE: u32 = 1;
const SPA_FORMAT_MEDIA_SUBTYPE: u32 = 2;
const SPA_MEDIA_TYPE_AUDIO: u32 = 1;
const SPA_MEDIA_SUBTYPE_RAW: u32 = 1;
const SPA_FORMAT_AUDIO_FORMAT: u32 = 65_537;
const SPA_FORMAT_AUDIO_RATE: u32 = 65_539;
const SPA_FORMAT_AUDIO_CHANNELS: u32 = 65_540;

/// SpaChunk - Layout ABI `struct spa_chunk` (16 byte, terverifikasi `cc`).
#[repr(C)]
struct SpaChunk {
    offset: u32,
    size: u32,
    stride: i32,
    flags: i32,
}

const _: () = assert!(core::mem::size_of::<SpaChunk>() == 16);
const _: () = assert!(core::mem::offset_of!(SpaChunk, size) == 4);
const _: () = assert!(core::mem::offset_of!(SpaChunk, stride) == 8);

/// SpaData - Layout ABI `struct spa_data` (40 byte, terverifikasi `cc`).
#[repr(C)]
struct SpaData {
    data_type: u32,
    flags: u32,
    fd: i64,
    mapoffset: u32,
    maxsize: u32,
    data: *mut u8,
    chunk: *mut SpaChunk,
}

const _: () = assert!(core::mem::size_of::<SpaData>() == 40);
const _: () = assert!(core::mem::offset_of!(SpaData, maxsize) == 20);
const _: () = assert!(core::mem::offset_of!(SpaData, data) == 24);
const _: () = assert!(core::mem::offset_of!(SpaData, chunk) == 32);

/// SpaBuffer - Layout ABI `struct spa_buffer` (24 byte, terverifikasi `cc`).
#[repr(C)]
struct SpaBuffer {
    n_metas: u32,
    n_datas: u32,
    metas: *mut c_void,
    datas: *mut SpaData,
}

const _: () = assert!(core::mem::size_of::<SpaBuffer>() == 24);
const _: () = assert!(core::mem::offset_of!(SpaBuffer, n_datas) == 4);
const _: () = assert!(core::mem::offset_of!(SpaBuffer, datas) == 16);

/// PwBuffer - Layout ABI `struct pw_buffer` (40 byte, terverifikasi `cc`).
#[repr(C)]
struct PwBuffer {
    buffer: *mut SpaBuffer,
    user_data: *mut c_void,
    size: u64,
    requested: u64,
    time: u64,
}

const _: () = assert!(core::mem::size_of::<PwBuffer>() == 40);
const _: () = assert!(core::mem::offset_of!(PwBuffer, requested) == 24);

/// PwStreamEvents - Layout ABI `struct pw_stream_events` (96 byte, terverifikasi `cc`).
#[repr(C)]
struct PwStreamEvents {
    version: u32,
    padding0: u32,
    destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    state_changed: Option<unsafe extern "C" fn(*mut c_void, c_int, c_int, *const c_char)>,
    control_info: *const c_void,
    io_changed: *const c_void,
    param_changed: *const c_void,
    add_buffer: *const c_void,
    remove_buffer: *const c_void,
    process: Option<unsafe extern "C" fn(*mut c_void)>,
    drained: *const c_void,
    command: *const c_void,
    trigger_done: *const c_void,
}

const _: () = assert!(core::mem::size_of::<PwStreamEvents>() == 96);
const _: () = assert!(core::mem::offset_of!(PwStreamEvents, state_changed) == 16);
const _: () = assert!(core::mem::offset_of!(PwStreamEvents, process) == 64);

type PwInitFn = unsafe extern "C" fn(*mut c_int, *mut *mut *mut c_char);
type PwThreadLoopNewFn = unsafe extern "C" fn(*const c_char, *const c_void) -> *mut c_void;
type PwThreadLoopDestroyFn = unsafe extern "C" fn(*mut c_void);
type PwThreadLoopStartFn = unsafe extern "C" fn(*mut c_void) -> c_int;
type PwThreadLoopStopFn = unsafe extern "C" fn(*mut c_void);
type PwThreadLoopLockFn = unsafe extern "C" fn(*mut c_void);
type PwThreadLoopUnlockFn = unsafe extern "C" fn(*mut c_void);
type PwThreadLoopGetLoopFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type PwPropertiesNewStringFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
type PwStreamNewSimpleFn = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *mut c_void,
    *const PwStreamEvents,
    *mut c_void,
) -> *mut c_void;
type PwStreamDestroyFn = unsafe extern "C" fn(*mut c_void);
type PwStreamConnectFn = unsafe extern "C" fn(
    *mut c_void,
    c_int,
    u32,
    u32,
    *mut *const u8,
    u32,
) -> c_int;
type PwStreamDequeueBufferFn = unsafe extern "C" fn(*mut c_void) -> *mut PwBuffer;
type PwStreamQueueBufferFn = unsafe extern "C" fn(*mut c_void, *mut PwBuffer) -> c_int;

struct PipeWireApi {
    _lib: &'static DynamicLibrary,
    pw_init: PwInitFn,
    thread_loop_new: PwThreadLoopNewFn,
    thread_loop_destroy: PwThreadLoopDestroyFn,
    thread_loop_start: PwThreadLoopStartFn,
    thread_loop_stop: PwThreadLoopStopFn,
    thread_loop_lock: PwThreadLoopLockFn,
    thread_loop_unlock: PwThreadLoopUnlockFn,
    thread_loop_get_loop: PwThreadLoopGetLoopFn,
    properties_new_string: PwPropertiesNewStringFn,
    stream_new_simple: PwStreamNewSimpleFn,
    stream_destroy: PwStreamDestroyFn,
    stream_connect: PwStreamConnectFn,
    stream_dequeue_buffer: PwStreamDequeueBufferFn,
    stream_queue_buffer: PwStreamQueueBufferFn,
}

// SAFETY: Seluruh pointer fungsi berasal dari `libpipewire-0.3.so.0` yang residen seumur proses.
unsafe impl Send for PipeWireApi {}
// SAFETY: Fungsi PipeWire dipanggil terkoordinasi dengan `pw_thread_loop_lock`.
unsafe impl Sync for PipeWireApi {}

static PIPEWIRE_API: OnceLock<Result<PipeWireApi, String>> = OnceLock::new();
static PIPEWIRE_OPEN_LOCK: Mutex<()> = Mutex::new(());

fn load_pipewire_api() -> Result<&'static PipeWireApi, &'static str> {
    let res = PIPEWIRE_API.get_or_init(|| {
        let lib = DynamicLibrary::open("libpipewire-0.3.so.0")?;
        let leaked: &'static DynamicLibrary = Box::leak(Box::new(lib));
        let pw_init_p = leaked.symbol("pw_init")?;
        let loop_new_p = leaked.symbol("pw_thread_loop_new")?;
        let loop_destroy_p = leaked.symbol("pw_thread_loop_destroy")?;
        let loop_start_p = leaked.symbol("pw_thread_loop_start")?;
        let loop_stop_p = leaked.symbol("pw_thread_loop_stop")?;
        let loop_lock_p = leaked.symbol("pw_thread_loop_lock")?;
        let loop_unlock_p = leaked.symbol("pw_thread_loop_unlock")?;
        let loop_get_p = leaked.symbol("pw_thread_loop_get_loop")?;
        let props_p = leaked.symbol("pw_properties_new_string")?;
        let st_new_p = leaked.symbol("pw_stream_new_simple")?;
        let st_destroy_p = leaked.symbol("pw_stream_destroy")?;
        let st_conn_p = leaked.symbol("pw_stream_connect")?;
        let st_deq_p = leaked.symbol("pw_stream_dequeue_buffer")?;
        let st_q_p = leaked.symbol("pw_stream_queue_buffer")?;
        // SAFETY: Seluruh simbol cocok dengan ABI C `libpipewire-0.3.so.0`.
        unsafe {
            Ok(PipeWireApi {
                _lib: leaked,
                pw_init: core::mem::transmute::<*mut c_void, PwInitFn>(pw_init_p.as_ptr()),
                thread_loop_new: core::mem::transmute::<*mut c_void, PwThreadLoopNewFn>(loop_new_p.as_ptr()),
                thread_loop_destroy: core::mem::transmute::<*mut c_void, PwThreadLoopDestroyFn>(loop_destroy_p.as_ptr()),
                thread_loop_start: core::mem::transmute::<*mut c_void, PwThreadLoopStartFn>(loop_start_p.as_ptr()),
                thread_loop_stop: core::mem::transmute::<*mut c_void, PwThreadLoopStopFn>(loop_stop_p.as_ptr()),
                thread_loop_lock: core::mem::transmute::<*mut c_void, PwThreadLoopLockFn>(loop_lock_p.as_ptr()),
                thread_loop_unlock: core::mem::transmute::<*mut c_void, PwThreadLoopUnlockFn>(loop_unlock_p.as_ptr()),
                thread_loop_get_loop: core::mem::transmute::<*mut c_void, PwThreadLoopGetLoopFn>(loop_get_p.as_ptr()),
                properties_new_string: core::mem::transmute::<*mut c_void, PwPropertiesNewStringFn>(props_p.as_ptr()),
                stream_new_simple: core::mem::transmute::<*mut c_void, PwStreamNewSimpleFn>(st_new_p.as_ptr()),
                stream_destroy: core::mem::transmute::<*mut c_void, PwStreamDestroyFn>(st_destroy_p.as_ptr()),
                stream_connect: core::mem::transmute::<*mut c_void, PwStreamConnectFn>(st_conn_p.as_ptr()),
                stream_dequeue_buffer: core::mem::transmute::<*mut c_void, PwStreamDequeueBufferFn>(st_deq_p.as_ptr()),
                stream_queue_buffer: core::mem::transmute::<*mut c_void, PwStreamQueueBufferFn>(st_q_p.as_ptr()),
            })
        }
    });
    match res {
        Ok(api) => Ok(api),
        Err(_) => Err("libpipewire unavailable"),
    }
}

/// encode_audio_format_pod - Membangun SPA Pod `EnumFormat` audio `F32` interleaved di stack.
fn encode_audio_format_pod(rate: u32, channels: u32) -> [u8; 136] {
    // Header spa_pod_object (16B) + 5 spa_pod_prop * (16B header + 8B padded scalar) = 16 + 120 = 136B
    let mut pod = [0u8; 136];
    let mut off = 0usize;
    let write_u32 = |buf: &mut [u8; 136], o: &mut usize, val: u32| {
        buf[*o..*o + 4].copy_from_slice(&val.to_le_bytes());
        *o += 4;
    };
    // spa_pod_object: body.size = 128 (8B type/id + 5*24B props)
    write_u32(&mut pod, &mut off, 128);
    write_u32(&mut pod, &mut off, SPA_TYPE_OBJECT);
    write_u32(&mut pod, &mut off, SPA_TYPE_OBJECT_FORMAT);
    write_u32(&mut pod, &mut off, SPA_PARAM_ENUM_FORMAT);
    let write_prop = |buf: &mut [u8; 136], o: &mut usize, key: u32, val_type: u32, val: u32| {
        write_u32(buf, o, key);
        write_u32(buf, o, 0); // flags
        write_u32(buf, o, 4); // value.size
        write_u32(buf, o, val_type);
        write_u32(buf, o, val);
        write_u32(buf, o, 0); // 8-byte alignment padding
    };
    write_prop(&mut pod, &mut off, SPA_FORMAT_MEDIA_TYPE, SPA_TYPE_ID, SPA_MEDIA_TYPE_AUDIO);
    write_prop(&mut pod, &mut off, SPA_FORMAT_MEDIA_SUBTYPE, SPA_TYPE_ID, SPA_MEDIA_SUBTYPE_RAW);
    write_prop(&mut pod, &mut off, SPA_FORMAT_AUDIO_FORMAT, SPA_TYPE_ID, SPA_AUDIO_FORMAT_F32);
    write_prop(&mut pod, &mut off, SPA_FORMAT_AUDIO_RATE, SPA_TYPE_INT, rate);
    write_prop(&mut pod, &mut off, SPA_FORMAT_AUDIO_CHANNELS, SPA_TYPE_INT, channels);
    pod
}

/// AudioBackendMode - Mode backend audio aktif untuk `PipeWireSink`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioBackendMode {
    /// Terhubung ke daemon PipeWire nyata melalui `libpipewire-0.3.so.0`.
    PipeWire,
    /// Terhubung ke PulseAudio / `pipewire-pulse` melalui `libpulse-simple.so.0`.
    PulseAudio,
    /// Terhubung langsung ke ALSA PCM melalui `libasound.so.2`.
    Alsa,
    /// Fallback senyap berbasis waktu monotonik (`Instant::now()`).
    SilentTimer,
}

impl AudioBackendMode {
    /// label - Mengembalikan nama manusiawi backend audio aktif.
    pub fn label(&self) -> &'static str {
        match self {
            Self::PipeWire => "PipeWire",
            Self::PulseAudio => "PulseAudio",
            Self::Alsa => "ALSA",
            Self::SilentTimer => "SilentTimer",
        }
    }
}

/// AudioBackendPreference - Preferensi pemilihan backend dari `WIN64_AUDIO_BACKEND`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AudioBackendPreference {
    /// Coba `PipeWire -> PulseAudio -> ALSA -> SilentTimer`.
    Auto,
    /// Hanya coba PipeWire lalu jatuh ke `SilentTimer`.
    PipeWire,
    /// Hanya coba PulseAudio Simple lalu jatuh ke `SilentTimer`.
    PulseAudio,
    /// Hanya coba ALSA PCM lalu jatuh ke `SilentTimer`.
    Alsa,
    /// Paksa mode senyap (`SilentTimer`).
    Silent,
}

impl AudioBackendPreference {
    /// parse - Mengurai nilai env `WIN64_AUDIO_BACKEND` secara case-insensitive.
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            Some(s) if s.eq_ignore_ascii_case("pipewire") => Self::PipeWire,
            Some(s) if s.eq_ignore_ascii_case("pulse") || s.eq_ignore_ascii_case("pulseaudio") => {
                Self::PulseAudio
            }
            Some(s) if s.eq_ignore_ascii_case("alsa") => Self::Alsa,
            Some(s) if s.eq_ignore_ascii_case("silent") => Self::Silent,
            _ => Self::Auto,
        }
    }
}

/// SpscAudioRing - Ring buffer stereo `f32` single-producer single-consumer bebas lock.
pub struct SpscAudioRing {
    buffer: Box<[AtomicU32]>,
    capacity: usize,
    read_pos: AtomicU64,
    write_pos: AtomicU64,
}

impl SpscAudioRing {
    /// new - Mengalokasikan ring buffer kosong dengan kapasitas `capacity_samples` slot (1 slot sentinel).
    pub fn new(capacity_samples: usize) -> Self {
        let cap = capacity_samples.max(2);
        let mut storage = Vec::with_capacity(cap);
        for _ in 0..cap {
            storage.push(AtomicU32::new(0));
        }
        Self {
            buffer: storage.into_boxed_slice(),
            capacity: cap,
            read_pos: AtomicU64::new(0),
            write_pos: AtomicU64::new(0),
        }
    }

    /// push - Menulis sampel ke ring buffer (mengembalikan jumlah sampel tertulis tanpa lock).
    pub fn push(&self, samples: &[f32]) -> usize {
        let cap_u64 = u64::try_from(self.capacity).unwrap_or(2);
        let usable = cap_u64.saturating_sub(1);
        let read = self.read_pos.load(Ordering::Acquire);
        let write = self.write_pos.load(Ordering::Relaxed);
        let used = write.saturating_sub(read).min(usable);
        let free = usize::try_from(usable.saturating_sub(used)).unwrap_or(0);
        let count = samples.len().min(free);
        for (offset, &sample) in samples[..count].iter().enumerate() {
            let slot = usize::try_from(write.wrapping_add(u64::try_from(offset).unwrap_or(0)) % cap_u64)
                .unwrap_or(0);
            self.buffer[slot].store(sample.to_bits(), Ordering::Relaxed);
        }
        self.write_pos
            .store(write.wrapping_add(u64::try_from(count).unwrap_or(0)), Ordering::Release);
        count
    }

    /// pop_aligned - Membaca sampel dalam kelipatan tepat `channels` agar batas frame tidak pernah terpotong.
    pub fn pop_aligned(&self, out: &mut [f32], channels: usize) -> usize {
        let ch = channels.max(1);
        let avail = self.available();
        let max_samples = out.len().min(avail);
        let aligned = max_samples - (max_samples % ch);
        if aligned == 0 {
            return 0;
        }
        self.pop(&mut out[..aligned])
    }

    /// pop - Membaca sampel ke `out` dan mengisi sisa ruang dengan nol jika ring kosong.
    pub fn pop(&self, out: &mut [f32]) -> usize {
        let cap_u64 = u64::try_from(self.capacity).unwrap_or(2);
        let write = self.write_pos.load(Ordering::Acquire);
        let read = self.read_pos.load(Ordering::Relaxed);
        let avail = usize::try_from(write.saturating_sub(read)).unwrap_or(0);
        let count = out.len().min(avail);
        for (offset, slot_out) in out[..count].iter_mut().enumerate() {
            let slot = usize::try_from(read.wrapping_add(u64::try_from(offset).unwrap_or(0)) % cap_u64)
                .unwrap_or(0);
            *slot_out = f32::from_bits(self.buffer[slot].load(Ordering::Relaxed));
        }
        out[count..].fill(0.0);
        self.read_pos
            .store(read.wrapping_add(u64::try_from(count).unwrap_or(0)), Ordering::Release);
        count
    }

    /// available - Jumlah sampel yang belum dikonsumsi (indeks monotonik bebas torn-wrap).
    pub fn available(&self) -> usize {
        let cap_u64 = u64::try_from(self.capacity).unwrap_or(2);
        let usable = cap_u64.saturating_sub(1);
        let read = self.read_pos.load(Ordering::Acquire);
        let write = self.write_pos.load(Ordering::Acquire);
        usize::try_from(write.saturating_sub(read).min(usable)).unwrap_or(0)
    }
}

struct RtProcessContext {
    api: &'static PipeWireApi,
    stream: AtomicUsize,
    ring: Arc<SpscAudioRing>,
    channels: u32,
    running: AtomicBool,
}

unsafe extern "C" fn on_stream_process(userdata: *mut c_void) {
    if userdata.is_null() {
        return;
    }
    // SAFETY: `userdata` menunjuk `RtProcessContext` milik `PipeWireLive` yang hidup lebih lama dari stream.
    let ctx = unsafe { &*userdata.cast::<RtProcessContext>() };
    let stream_addr = ctx.stream.load(Ordering::Acquire);
    if stream_addr == 0 {
        return;
    }
    let stream_ptr = core::ptr::with_exposed_provenance_mut::<c_void>(stream_addr);
    // SAFETY: `stream_ptr` valid selama callback `process` berjalan.
    let pw_buf = unsafe { (ctx.api.stream_dequeue_buffer)(stream_ptr) };
    if pw_buf.is_null() {
        return;
    }
    // SAFETY: `pw_buf` non-null dari `pw_stream_dequeue_buffer`.
    let spa_buf = unsafe { (*pw_buf).buffer };
    if !spa_buf.is_null() {
        // SAFETY: `spa_buf` valid non-null.
        let n_datas = unsafe { (*spa_buf).n_datas };
        // SAFETY: `spa_buf` valid non-null.
        let datas = unsafe { (*spa_buf).datas };
        if n_datas > 0 && !datas.is_null() {
            // SAFETY: Elemen pertama `datas[0]` valid ketika `n_datas > 0`.
            let data = unsafe { &mut *datas };
            if data.data_type == SPA_DATA_MEM_PTR && !data.data.is_null() && !data.chunk.is_null() {
                let stride = i32::try_from(ctx.channels.saturating_mul(4)).unwrap_or(8);
                let max_frames = usize::try_from(data.maxsize).unwrap_or(0) / usize::try_from(stride.max(1)).unwrap_or(8);
                // SAFETY: `pw_buf` telah diperiksa non-null dari `pw_stream_dequeue_buffer`.
                let requested = usize::try_from(unsafe { (*pw_buf).requested }).unwrap_or(0);
                let n_frames = if requested > 0 {
                    requested.min(max_frames)
                } else {
                    max_frames.min(1024)
                };
                let n_samples = n_frames.saturating_mul(usize::try_from(ctx.channels).unwrap_or(2));
                if n_samples > 0 {
                    // SAFETY: `data.data` writable sepanjang `n_samples * 4` byte (dibatasi `maxsize`).
                    let dst = unsafe {
                        core::slice::from_raw_parts_mut(data.data.cast::<f32>(), n_samples)
                    };
                    if ctx.running.load(Ordering::Acquire) {
                        let _ = ctx.ring.pop(dst);
                    } else {
                        dst.fill(0.0);
                    }
                    // SAFETY: `data.chunk` valid non-null.
                    unsafe {
                        (*data.chunk).offset = 0;
                        (*data.chunk).stride = stride;
                        (*data.chunk).size = u32::try_from(n_samples.saturating_mul(4)).unwrap_or(0);
                    }
                }
            }
        }
    }
    // SAFETY: `pw_buf` wajib dikembalikan ke PipeWire setelah dequeue.
    let _ = unsafe { (ctx.api.stream_queue_buffer)(stream_ptr, pw_buf) };
}

struct PipeWireLive {
    api: &'static PipeWireApi,
    thread_loop: *mut c_void,
    stream: *mut c_void,
    ctx: Box<RtProcessContext>,
    _events: Box<PwStreamEvents>,
}

// SAFETY: Akses `thread_loop` dan `stream` dijaga oleh `pw_thread_loop_lock` dan `Drop`.
unsafe impl Send for PipeWireLive {}

impl Drop for PipeWireLive {
    fn drop(&mut self) {
        self.ctx.running.store(false, Ordering::Release);
        // SAFETY: Urutan shutdown resmi PipeWire: lock → destroy stream → unlock → stop → destroy loop.
        unsafe {
            (self.api.thread_loop_lock)(self.thread_loop);
            if !self.stream.is_null() {
                (self.api.stream_destroy)(self.stream);
                self.stream = core::ptr::null_mut();
            }
            self.ctx.stream.store(0, Ordering::Release);
            (self.api.thread_loop_unlock)(self.thread_loop);
            (self.api.thread_loop_stop)(self.thread_loop);
            (self.api.thread_loop_destroy)(self.thread_loop);
        }
    }
}

enum LiveAudioBackend {
    PipeWire(PipeWireLive),
    Fallback { _live: super::fallback::FallbackAudioLive },
}

/// PipeWireSink - Sink output audio stereo 48 kHz `f32` dengan rantai fallback PipeWire/PulseAudio/ALSA/`SilentTimer`.
pub struct PipeWireSink {
    mode: AudioBackendMode,
    ring: Arc<SpscAudioRing>,
    sample_rate: u32,
    channels: u32,
    running: Arc<AtomicBool>,
    live: Option<LiveAudioBackend>,
    last_drain: Mutex<Instant>,
}

impl PipeWireSink {
    /// open - Membuka backend audio sesuai `WIN64_AUDIO_BACKEND` (default `auto`).
    pub fn open(sample_rate: u32, channels: u32) -> Self {
        let env_val = std::env::var("WIN64_AUDIO_BACKEND").ok();
        let pref = AudioBackendPreference::parse(env_val.as_deref());
        Self::open_with_preference(sample_rate, channels, pref)
    }

    /// open_with_preference - Membuka stream audio mengikuti `AudioBackendPreference`.
    pub fn open_with_preference(
        sample_rate: u32,
        channels: u32,
        pref: AudioBackendPreference,
    ) -> Self {
        let rate = sample_rate.max(8_000);
        let ch = channels.clamp(1, 8);
        let ch_usize = usize::try_from(ch).unwrap_or(2).max(1);
        let frames_cap = usize::try_from(rate / 2)
            .unwrap_or(24_000)
            .max(8192usize.div_ceil(ch_usize));
        // Tambah 1 slot sentinel agar kapasitas usable (`ring_cap - 1`) selalu kelipatan tepat `ch`.
        let ring_cap = frames_cap.saturating_mul(ch_usize).saturating_add(1);
        let ring = Arc::new(SpscAudioRing::new(ring_cap));
        let running = Arc::new(AtomicBool::new(false));

        let (mode, live) = match pref {
            AudioBackendPreference::Silent => (AudioBackendMode::SilentTimer, None),
            AudioBackendPreference::PipeWire => {
                if let Some(pw) = Self::try_open_pipewire(rate, ch, Arc::clone(&ring)) {
                    (AudioBackendMode::PipeWire, Some(LiveAudioBackend::PipeWire(pw)))
                } else {
                    (AudioBackendMode::SilentTimer, None)
                }
            }
            AudioBackendPreference::PulseAudio => {
                if let Some(pa) = super::fallback::try_open_pulse(
                    rate,
                    ch,
                    Arc::clone(&ring),
                    Arc::clone(&running),
                ) {
                    (
                        AudioBackendMode::PulseAudio,
                        Some(LiveAudioBackend::Fallback { _live: pa }),
                    )
                } else {
                    (AudioBackendMode::SilentTimer, None)
                }
            }
            AudioBackendPreference::Alsa => {
                if let Some(alsa) = super::fallback::try_open_alsa(
                    rate,
                    ch,
                    Arc::clone(&ring),
                    Arc::clone(&running),
                ) {
                    (
                        AudioBackendMode::Alsa,
                        Some(LiveAudioBackend::Fallback { _live: alsa }),
                    )
                } else {
                    (AudioBackendMode::SilentTimer, None)
                }
            }
            AudioBackendPreference::Auto => {
                if let Some(pw) = Self::try_open_pipewire(rate, ch, Arc::clone(&ring)) {
                    (AudioBackendMode::PipeWire, Some(LiveAudioBackend::PipeWire(pw)))
                } else if let Some(pa) = super::fallback::try_open_pulse(
                    rate,
                    ch,
                    Arc::clone(&ring),
                    Arc::clone(&running),
                ) {
                    (
                        AudioBackendMode::PulseAudio,
                        Some(LiveAudioBackend::Fallback { _live: pa }),
                    )
                } else if let Some(alsa) = super::fallback::try_open_alsa(
                    rate,
                    ch,
                    Arc::clone(&ring),
                    Arc::clone(&running),
                ) {
                    (
                        AudioBackendMode::Alsa,
                        Some(LiveAudioBackend::Fallback { _live: alsa }),
                    )
                } else {
                    (AudioBackendMode::SilentTimer, None)
                }
            }
        };
        Self {
            mode,
            ring,
            sample_rate: rate,
            channels: ch,
            running,
            live,
            last_drain: Mutex::new(Instant::now()),
        }
    }

    fn try_open_pipewire(rate: u32, ch: u32, ring: Arc<SpscAudioRing>) -> Option<PipeWireLive> {
        let api = load_pipewire_api().ok()?;
        let _open_guard = PIPEWIRE_OPEN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        static PW_INIT_ONCE: OnceLock<()> = OnceLock::new();
        PW_INIT_ONCE.get_or_init(|| {
            // SAFETY: `pw_init(NULL, NULL)` hanya dipanggil sekali di bawah `OnceLock` & `PIPEWIRE_OPEN_LOCK`.
            unsafe { (api.pw_init)(core::ptr::null_mut(), core::ptr::null_mut()) };
        });
        let loop_name = CString::new("win64-audio").ok()?;
        // SAFETY: `loop_name` null-terminated valid.
        let thread_loop = unsafe { (api.thread_loop_new)(loop_name.as_ptr(), core::ptr::null()) };
        if thread_loop.is_null() {
            return None;
        }
        // SAFETY: `thread_loop` valid non-null.
        if unsafe { (api.thread_loop_start)(thread_loop) } < 0 {
            // SAFETY: `thread_loop` valid dan dibersihkan.
            unsafe { (api.thread_loop_destroy)(thread_loop) };
            return None;
        }
        let ctx = Box::new(RtProcessContext {
            api,
            stream: AtomicUsize::new(0),
            ring,
            channels: ch,
            running: AtomicBool::new(false),
        });
        let events = Box::new(PwStreamEvents {
            version: PW_VERSION_STREAM_EVENTS,
            padding0: 0,
            destroy: None,
            state_changed: None,
            control_info: core::ptr::null(),
            io_changed: core::ptr::null(),
            param_changed: core::ptr::null(),
            add_buffer: core::ptr::null(),
            remove_buffer: core::ptr::null(),
            process: Some(on_stream_process),
            drained: core::ptr::null(),
            command: core::ptr::null(),
            trigger_done: core::ptr::null(),
        });
        let props_str = CString::new("media.type=Audio media.category=Playback media.role=Game").ok()?;
        let st_name = CString::new("win64-audio-out").ok()?;
        // SAFETY: `thread_loop` aktif dan dikunci saat membuat & menghubungkan stream.
        let stream = unsafe {
            (api.thread_loop_lock)(thread_loop);
            let pw_loop = (api.thread_loop_get_loop)(thread_loop);
            let props = (api.properties_new_string)(props_str.as_ptr());
            let st = (api.stream_new_simple)(
                pw_loop,
                st_name.as_ptr(),
                props,
                &*events,
                core::ptr::from_ref(&*ctx).cast_mut().cast::<c_void>(),
            );
            if st.is_null() {
                (api.thread_loop_unlock)(thread_loop);
                (api.thread_loop_stop)(thread_loop);
                (api.thread_loop_destroy)(thread_loop);
                return None;
            }
            ctx.stream.store(st.expose_provenance(), Ordering::Release);
            let pod = encode_audio_format_pod(rate, ch);
            let params: [*const u8; 1] = [pod.as_ptr()];
            let rc = (api.stream_connect)(
                st,
                PW_DIRECTION_OUTPUT,
                u32::MAX,
                PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_MAP_BUFFERS | PW_STREAM_FLAG_RT_PROCESS,
                params.as_ptr().cast_mut(),
                1,
            );
            (api.thread_loop_unlock)(thread_loop);
            if rc < 0 {
                (api.thread_loop_lock)(thread_loop);
                (api.stream_destroy)(st);
                (api.thread_loop_unlock)(thread_loop);
                (api.thread_loop_stop)(thread_loop);
                (api.thread_loop_destroy)(thread_loop);
                return None;
            }
            st
        };
        Some(PipeWireLive {
            api,
            thread_loop,
            stream,
            ctx,
            _events: events,
        })
    }

    fn drain_silent_if_needed(&self) {
        if self.mode != AudioBackendMode::SilentTimer || !self.running.load(Ordering::Acquire) {
            return;
        }
        let Ok(mut last) = self.last_drain.lock() else {
            return;
        };
        let elapsed = last.elapsed();
        let frames_due = (elapsed.as_secs_f64() * f64::from(self.sample_rate)) as usize;
        if frames_due == 0 {
            return;
        }
        *last = Instant::now();
        let ch = usize::try_from(self.channels).unwrap_or(2);
        let to_drop = frames_due.saturating_mul(ch).min(self.ring.available());
        if to_drop > 0 {
            let mut scratch = vec![0.0f32; to_drop.min(4096)];
            let mut rem = to_drop;
            while rem > 0 {
                let n = rem.min(scratch.len());
                let _ = self.ring.pop(&mut scratch[..n]);
                rem -= n;
            }
        }
    }

    /// mode - Mengembalikan backend audio yang aktif.
    pub fn mode(&self) -> AudioBackendMode {
        self.mode
    }

    /// write_frames - Menulis frame interleaved `f32` ke sink (mengembalikan jumlah frame tertulis).
    pub fn write_frames(&self, frames_interleaved: &[f32]) -> usize {
        self.drain_silent_if_needed();
        let ch = usize::try_from(self.channels).unwrap_or(2).max(1);
        let aligned_len = frames_interleaved.len() - (frames_interleaved.len() % ch);
        let written_samples = self.ring.push(&frames_interleaved[..aligned_len]);
        written_samples / ch
    }

    /// padding_frames - Perkiraan jumlah frame yang masih mengantre di sink.
    pub fn padding_frames(&self) -> u32 {
        self.drain_silent_if_needed();
        let ch = usize::try_from(self.channels).unwrap_or(2).max(1);
        u32::try_from(self.ring.available() / ch).unwrap_or(u32::MAX)
    }

    /// buffer_capacity_frames - Kapasitas maksimum frame di ring buffer sink.
    pub fn buffer_capacity_frames(&self) -> u32 {
        let ch = usize::try_from(self.channels).unwrap_or(2).max(1);
        u32::try_from(self.ring.capacity.saturating_sub(1) / ch).unwrap_or(0)
    }

    /// start - Memulai konsumsi audio.
    pub fn start(&self) {
        self.running.store(true, Ordering::Release);
        if let Some(LiveAudioBackend::PipeWire(live)) = self.live.as_ref() {
            live.ctx.running.store(true, Ordering::Release);
        }
        if let Ok(mut last) = self.last_drain.lock() {
            *last = Instant::now();
        }
    }

    /// stop - Menghentikan konsumsi audio.
    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
        if let Some(LiveAudioBackend::PipeWire(live)) = self.live.as_ref() {
            live.ctx.running.store(false, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spsc_audio_ring_wraps_cleanly_without_losing_samples() {
        let ring = SpscAudioRing::new(8);
        assert_eq!(ring.push(&[1.0, 2.0, 3.0, 4.0, 5.0]), 5);
        assert_eq!(ring.available(), 5);
        let mut out = [0.0f32; 3];
        assert_eq!(ring.pop(&mut out), 3);
        assert_eq!(out, [1.0, 2.0, 3.0]);
        assert_eq!(ring.push(&[6.0, 7.0, 8.0, 9.0, 10.0, 11.0]), 5);
        let mut all = [0.0f32; 8];
        assert_eq!(ring.pop(&mut all), 7);
        assert_eq!(&all[..7], &[4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0]);
        assert_eq!(all[7], 0.0);
    }

    #[test]
    fn pipewire_sink_opens_or_falls_back_to_silent_timer_cleanly() {
        let sink = PipeWireSink::open(48_000, 2);
        assert!(matches!(
            sink.mode(),
            AudioBackendMode::PipeWire
                | AudioBackendMode::PulseAudio
                | AudioBackendMode::Alsa
                | AudioBackendMode::SilentTimer
        ));
        sink.start();
        let samples = vec![0.1f32; 2048 * 2];
        assert_eq!(sink.write_frames(&samples), 2048);
        let _pad = sink.padding_frames();
        sink.stop();
    }

    #[test]
    fn review_fix_audio_ring_preserves_frame_alignment_when_full() {
        let ch = 2usize;
        let sink = PipeWireSink::open_with_preference(48_000, 2, AudioBackendPreference::Silent);
        // Kapasitas usable (`ring.capacity - 1`) wajib kelipatan tepat jumlah channel.
        assert_eq!((sink.ring.capacity - 1) % ch, 0);

        let frames_cap = usize::try_from(sink.buffer_capacity_frames()).unwrap_or(0);
        let oversize = vec![0.25f32; (frames_cap + 16) * ch];
        let written_frames = sink.write_frames(&oversize);
        assert_eq!(written_frames, frames_cap);

        let mut out = vec![0.0f32; (frames_cap + 16) * ch];
        let popped = sink.ring.pop(&mut out);
        assert_eq!(popped % ch, 0);
        assert_eq!(popped, frames_cap * ch);
    }
}
