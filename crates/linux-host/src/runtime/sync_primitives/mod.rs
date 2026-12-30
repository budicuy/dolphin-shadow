// Copyright (c) budicuy by dolphin developer 2026
//! Primitif sinkronisasi user-space Linux berbasis raw `futex` (`#![no_std]`, nol `libc`).

use core::cell::UnsafeCell;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use windows_runtime::INFINITE;

use crate::platform::syscall::{Errno, sys_clock_gettime_monotonic_ns, sys_futex_wait, sys_futex_wake};
use crate::runtime::thread::ThreadContext;

const CS_UNLOCKED: u32 = u32::MAX;
const CS_LOCKED_UNCONTENDED: u32 = 0;
const CS_LOCKED_CONTENDED: u32 = 1;

const SRW_EXCLUSIVE_BIT: u32 = 0x8000_0000;
const SRW_WAITING_BIT: u32 = 0x4000_0000;
const SRW_READER_MASK: u32 = 0x3FFF_FFFF;

/// FutexLock - Mutex user-space 3-state berbasis `futex` untuk melindungi state shared runtime.
pub struct FutexLock<T> {
    state: AtomicU32,
    value: UnsafeCell<T>,
}

// SAFETY: `FutexLock<T>` menjamin akses eksklusif terhadap `T` lintas thread.
unsafe impl<T: Send> Send for FutexLock<T> {}
// SAFETY: `FutexLock<T>` menyinkronkan seluruh akses `&mut T` melalui atomic `futex`.
unsafe impl<T: Send> Sync for FutexLock<T> {}

/// FutexLockGuard - Guard RAII yang melepaskan `FutexLock` saat di-drop.
pub struct FutexLockGuard<'a, T> {
    lock: &'a FutexLock<T>,
}

impl<T> Deref for FutexLockGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        // SAFETY: Guard memegang kepemilikan eksklusif atas `self.lock`.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for FutexLockGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Guard memegang kepemilikan eksklusif atas `self.lock`.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for FutexLockGuard<'_, T> {
    fn drop(&mut self) {
        self.lock.unlock();
    }
}

impl<T> FutexLock<T> {
    /// new - Membuat `FutexLock` dalam keadaan tidak terkunci.
    ///
    /// # Parameters
    /// - `value`: Nilai yang akan dilindungi.
    ///
    /// # Returns
    /// Instance `FutexLock<T>`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn new(value: T) -> Self {
        Self {
            state: AtomicU32::new(0),
            value: UnsafeCell::new(value),
        }
    }

    /// lock - Mengunci secara eksklusif (memakai `futex` saat terjadi kontensi).
    ///
    /// # Returns
    /// `FutexLockGuard<'_, T>` yang membuka kunci otomatis saat di-drop.
    ///
    /// # Context
    /// Hindari memegang guard ketika memanggil syscall blocking panjang atau kode guest.
    pub fn lock(&self) -> FutexLockGuard<'_, T> {
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            let mut acquired = false;
            for _ in 0..64 {
                if self.state.load(Ordering::Relaxed) == 0
                    && self
                        .state
                        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
                        .is_ok()
                {
                    acquired = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !acquired {
                while self.state.swap(2, Ordering::Acquire) != 0 {
                    let _ = sys_futex_wait(&self.state, 2, None);
                }
            }
        }
        FutexLockGuard { lock: self }
    }

    fn unlock(&self) {
        if self.state.swap(0, Ordering::Release) == 2 {
            let _ = sys_futex_wake(&self.state, 1);
        }
    }
}

/// LockMode - Mode penguncian `SRWLOCK` untuk `SleepConditionVariableSRW`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockMode {
    /// Mode eksklusif (writer).
    Exclusive,
    /// Mode bersama (reader).
    Shared,
}

/// CriticalSectionLayout - Layout ABI `RTL_CRITICAL_SECTION` Win64 (40 byte).
#[repr(C)]
pub struct CriticalSectionLayout {
    /// Pointer debug info opsional (`0` di host).
    pub debug_info: u64,
    /// Status kunci (`u32::MAX` == `-1` unlocked, `0` locked, `1` contended).
    pub lock_count: AtomicU32,
    /// Jumlah masuk rekursif oleh thread pemilik.
    pub recursion_count: AtomicU32,
    /// Thread ID pemilik aktif (`0` saat bebas).
    pub owning_thread: AtomicU64,
    /// Slot event opsional (`0` karena memakai `futex`).
    pub lock_semaphore: u64,
    /// Nilai spin count opsional.
    pub spin_count: u64,
}

const _: () = assert!(core::mem::size_of::<CriticalSectionLayout>() == 40);
const _: () = assert!(core::mem::offset_of!(CriticalSectionLayout, lock_count) == 0x08);
const _: () = assert!(core::mem::offset_of!(CriticalSectionLayout, recursion_count) == 0x0C);
const _: () = assert!(core::mem::offset_of!(CriticalSectionLayout, owning_thread) == 0x10);

impl CriticalSectionLayout {
    /// initialize - Menginisialisasi `CRITICAL_SECTION` dalam kondisi bebas.
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid 40 byte ke `CriticalSectionLayout`.
    ///
    /// # Safety
    /// Pemanggil menjamin `ptr` null atau menunjuk memori writable sepanjang 40 byte tanpa aliasing.
    ///
    /// # Context
    /// Mengikuti nilai awal `lock_count = -1` (`u32::MAX`) ABI Windows.
    pub unsafe fn initialize(ptr: *mut Self) {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Kontrak fungsi menjamin `ptr` valid dan writable sepanjang 40 byte.
        unsafe {
            (*ptr).debug_info = 0;
            (*ptr).lock_count.store(CS_UNLOCKED, Ordering::Release);
            (*ptr).recursion_count.store(0, Ordering::Release);
            (*ptr).owning_thread.store(0, Ordering::Release);
            (*ptr).lock_semaphore = 0;
            (*ptr).spin_count = 0;
        }
    }

    /// enter - Memasuki `CRITICAL_SECTION` (mendukung rekursi per thread).
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid ke `CriticalSectionLayout` terinisialisasi.
    ///
    /// # Safety
    /// Pemanggil menjamin `ptr` null atau menunjuk `CriticalSectionLayout` terinisialisasi yang hidup.
    ///
    /// # Context
    /// Memakai `sys_futex_wait` saat terjadi kontensi antar-thread.
    pub unsafe fn enter(ptr: *mut Self) {
        if ptr.is_null() {
            return;
        }
        let tid = u64::from(ThreadContext::fast_current_tid());
        // SAFETY: Kontrak fungsi menjamin `ptr` menunjuk `CRITICAL_SECTION` aktif; shared ref mencegah UB aliasing.
        let cs = unsafe { &*ptr };
        if cs.owning_thread.load(Ordering::Relaxed) == tid {
            let next = cs.recursion_count.load(Ordering::Relaxed).saturating_add(1);
            cs.recursion_count.store(next, Ordering::Relaxed);
            return;
        }
        if cs
            .lock_count
            .compare_exchange(
                CS_UNLOCKED,
                CS_LOCKED_UNCONTENDED,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            let mut acquired = false;
            for _ in 0..64 {
                if cs.lock_count.load(Ordering::Relaxed) == CS_UNLOCKED
                    && cs
                        .lock_count
                        .compare_exchange_weak(
                            CS_UNLOCKED,
                            CS_LOCKED_UNCONTENDED,
                            Ordering::Acquire,
                            Ordering::Relaxed,
                        )
                        .is_ok()
                {
                    acquired = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !acquired {
                while cs.lock_count.swap(CS_LOCKED_CONTENDED, Ordering::Acquire) != CS_UNLOCKED {
                    let _ = sys_futex_wait(&cs.lock_count, CS_LOCKED_CONTENDED, None);
                }
            }
        }
        cs.owning_thread.store(tid, Ordering::Relaxed);
        cs.recursion_count.store(1, Ordering::Relaxed);
    }

    /// try_enter - Mencoba memasuki `CRITICAL_SECTION` tanpa memblokir.
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid ke `CriticalSectionLayout` terinisialisasi.
    ///
    /// # Returns
    /// `true` jika berhasil mengambil kunci (atau rekursif), `false` bila sedang dipegang thread lain.
    ///
    /// # Safety
    /// Pemanggil menjamin `ptr` null atau menunjuk `CriticalSectionLayout` aktif.
    pub unsafe fn try_enter(ptr: *mut Self) -> bool {
        if ptr.is_null() {
            return false;
        }
        let tid = u64::from(ThreadContext::fast_current_tid());
        // SAFETY: Kontrak fungsi menjamin `ptr` menunjuk `CRITICAL_SECTION` aktif.
        let cs = unsafe { &*ptr };
        if cs.owning_thread.load(Ordering::Relaxed) == tid {
            let next = cs.recursion_count.load(Ordering::Relaxed).saturating_add(1);
            cs.recursion_count.store(next, Ordering::Relaxed);
            return true;
        }
        if cs
            .lock_count
            .compare_exchange(
                CS_UNLOCKED,
                CS_LOCKED_UNCONTENDED,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            cs.owning_thread.store(tid, Ordering::Relaxed);
            cs.recursion_count.store(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// leave - Keluar satu tingkat dari `CRITICAL_SECTION`.
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid ke `CriticalSectionLayout` yang sedang dimiliki thread aktif.
    ///
    /// # Safety
    /// Pemanggil menjamin `ptr` null atau menunjuk `CriticalSectionLayout` terinisialisasi yang hidup.
    ///
    /// # Context
    /// Membangunkan satu waiter `futex` saat `recursion_count` mencapai nol dan ada kontensi.
    pub unsafe fn leave(ptr: *mut Self) {
        if ptr.is_null() {
            return;
        }
        let tid = u64::from(ThreadContext::fast_current_tid());
        // SAFETY: Kontrak fungsi menjamin `ptr` menunjuk `CRITICAL_SECTION` aktif; shared ref mencegah UB aliasing.
        let cs = unsafe { &*ptr };
        if cs.owning_thread.load(Ordering::Relaxed) != tid {
            return;
        }
        let depth = cs.recursion_count.load(Ordering::Relaxed);
        if depth > 1 {
            cs.recursion_count.store(depth.saturating_sub(1), Ordering::Relaxed);
            return;
        }
        cs.recursion_count.store(0, Ordering::Relaxed);
        cs.owning_thread.store(0, Ordering::Release);
        if cs.lock_count.swap(CS_UNLOCKED, Ordering::Release) == CS_LOCKED_CONTENDED {
            let _ = sys_futex_wake(&cs.lock_count, 1);
        }
    }

    /// delete - Mereset metadata `CRITICAL_SECTION` sebelum memorinya dilepas.
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid ke `CriticalSectionLayout`.
    ///
    /// # Safety
    /// Pemanggil menjamin tidak ada thread lain yang mengakses `ptr` saat `delete` dipanggil.
    ///
    /// # Context
    /// Tidak melakukan alokasi/syscall karena sinkronisasi murni berbasis `futex`.
    pub unsafe fn delete(ptr: *mut Self) {
        // SAFETY: Diteruskan ke `initialize` dengan kontrak eksklusif yang sama.
        unsafe { Self::initialize(ptr) };
    }
}

/// SrwLockLayout - Layout ABI `SRWLOCK` Win64 (8 byte).
#[repr(C)]
pub struct SrwLockLayout {
    /// Word rendah: bit eksklusif, bit waiter, dan jumlah reader.
    pub state: AtomicU32,
    /// Word tinggi: padding penyelarasan 8-byte ABI Windows.
    pub reserved: AtomicU32,
}

const _: () = assert!(core::mem::size_of::<SrwLockLayout>() == 8);

impl SrwLockLayout {
    /// initialize - Menginisialisasi `SRWLOCK` ke kondisi tidak terkunci.
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid 8 byte ke `SrwLockLayout`.
    ///
    /// # Safety
    /// Pemanggil menjamin `ptr` null atau menunjuk memori writable 8 byte tanpa aliasing.
    ///
    /// # Context
    /// Operasi atomik ringan tanpa syscall.
    pub unsafe fn initialize(ptr: *mut Self) {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Kontrak fungsi menjamin `ptr` valid dan writable sepanjang 8 byte.
        unsafe {
            (*ptr).state.store(0, Ordering::Release);
            (*ptr).reserved.store(0, Ordering::Release);
        }
    }

    /// acquire_exclusive - Mengunci `SRWLOCK` dalam mode writer eksklusif.
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid ke `SrwLockLayout`.
    ///
    /// # Safety
    /// Pemanggil menjamin `ptr` null atau menunjuk `SrwLockLayout` hidup selama penguncian.
    ///
    /// # Context
    /// Menunggu melalui `sys_futex_wait` bila masih ada writer atau reader aktif.
    pub unsafe fn acquire_exclusive(ptr: *mut Self) {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Kontrak fungsi menjamin `ptr` menunjuk `SRWLOCK` aktif.
        let srw = unsafe { &*ptr };
        loop {
            let cur = srw.state.load(Ordering::Relaxed);
            if (cur & (SRW_EXCLUSIVE_BIT | SRW_READER_MASK)) == 0 {
                if srw
                    .state
                    .compare_exchange_weak(
                        cur,
                        cur | SRW_EXCLUSIVE_BIT,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            let waiting = cur | SRW_WAITING_BIT;
            if cur != waiting
                && srw
                    .state
                    .compare_exchange_weak(cur, waiting, Ordering::Relaxed, Ordering::Relaxed)
                    .is_err()
            {
                continue;
            }
            let _ = sys_futex_wait(&srw.state, waiting, None);
        }
    }

    /// release_exclusive - Membuka kunci writer eksklusif `SRWLOCK`.
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid ke `SrwLockLayout`.
    ///
    /// # Safety
    /// Pemanggil menjamin `ptr` null atau menunjuk `SRWLOCK` yang sedang dikunci eksklusif.
    ///
    /// # Context
    /// Membangunkan waiter bila bit `WAITING` aktif.
    pub unsafe fn release_exclusive(ptr: *mut Self) {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Kontrak fungsi menjamin `ptr` menunjuk `SRWLOCK` aktif.
        let srw = unsafe { &*ptr };
        let prev = srw
            .state
            .fetch_and(!(SRW_EXCLUSIVE_BIT | SRW_WAITING_BIT), Ordering::Release);
        if (prev & SRW_WAITING_BIT) != 0 {
            let _ = sys_futex_wake(&srw.state, i32::MAX);
        }
    }

    /// try_acquire_shared - Mencoba mengunci `SRWLOCK` secara bersama tanpa memblokir.
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid ke `SrwLockLayout`.
    ///
    /// # Returns
    /// `true` bila kunci bersama berhasil diperoleh; `false` bila `ptr` null atau terkunci eksklusif.
    ///
    /// # Safety
    /// Pemanggil menjamin `ptr` null atau menunjuk `SrwLockLayout` hidup selama pemanggilan.
    ///
    /// # Context
    /// Operasi CAS lock-free tanpa syscall.
    pub unsafe fn try_acquire_shared(ptr: *mut Self) -> bool {
        if ptr.is_null() {
            return false;
        }
        // SAFETY: Kontrak fungsi menjamin `ptr` menunjuk `SRWLOCK` aktif.
        let srw = unsafe { &*ptr };
        let mut current = srw.state.load(Ordering::Acquire);
        loop {
            if (current & SRW_EXCLUSIVE_BIT) != 0 {
                return false;
            }
            let readers = current & SRW_READER_MASK;
            if readers == SRW_READER_MASK {
                return false;
            }
            let next = (current & SRW_WAITING_BIT) | (readers + 1);
            match srw.state.compare_exchange_weak(
                current,
                next,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    /// acquire_shared - Mengunci `SRWLOCK` dalam mode reader bersama.
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid ke `SrwLockLayout`.
    ///
    /// # Safety
    /// Pemanggil menjamin `ptr` null atau menunjuk `SrwLockLayout` hidup selama penguncian.
    ///
    /// # Context
    /// Banyak reader dapat memegang kunci secara bersamaan selama tidak ada writer.
    pub unsafe fn acquire_shared(ptr: *mut Self) {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Kontrak fungsi menjamin `ptr` menunjuk `SRWLOCK` aktif.
        let srw = unsafe { &*ptr };
        loop {
            let cur = srw.state.load(Ordering::Relaxed);
            if (cur & SRW_EXCLUSIVE_BIT) == 0 && (cur & SRW_READER_MASK) < SRW_READER_MASK {
                if srw
                    .state
                    .compare_exchange_weak(cur, cur + 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            let waiting = cur | SRW_WAITING_BIT;
            if cur != waiting
                && srw
                    .state
                    .compare_exchange_weak(cur, waiting, Ordering::Relaxed, Ordering::Relaxed)
                    .is_err()
            {
                continue;
            }
            let _ = sys_futex_wait(&srw.state, waiting, None);
        }
    }

    /// release_shared - Membuka satu kunci reader `SRWLOCK`.
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid ke `SrwLockLayout`.
    ///
    /// # Safety
    /// Pemanggil menjamin `ptr` null atau menunjuk `SRWLOCK` yang sedang dikunci shared.
    ///
    /// # Context
    /// Membangunkan waiter bila reader terakhir keluar saat bit `WAITING` aktif.
    pub unsafe fn release_shared(ptr: *mut Self) {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Kontrak fungsi menjamin `ptr` menunjuk `SRWLOCK` aktif.
        let srw = unsafe { &*ptr };
        loop {
            let cur = srw.state.load(Ordering::Relaxed);
            let readers = cur & SRW_READER_MASK;
            if readers == 0 {
                return;
            }
            let (next, wake) = if readers == 1 {
                (
                    cur & !(SRW_READER_MASK | SRW_WAITING_BIT),
                    (cur & SRW_WAITING_BIT) != 0,
                )
            } else {
                (cur - 1, false)
            };
            if srw
                .state
                .compare_exchange_weak(cur, next, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                if wake {
                    let _ = sys_futex_wake(&srw.state, i32::MAX);
                }
                return;
            }
        }
    }
}

/// ConditionVariableLayout - Layout ABI `CONDITION_VARIABLE` Win64 (8 byte).
#[repr(C)]
pub struct ConditionVariableLayout {
    /// Sequence counter yang dinaikkan setiap `wake_one`/`wake_all`.
    pub sequence: AtomicU32,
    /// Jumlah thread yang sedang tidur menunggu kondisi.
    pub waiters: AtomicU32,
}

const _: () = assert!(core::mem::size_of::<ConditionVariableLayout>() == 8);

impl ConditionVariableLayout {
    /// initialize - Menginisialisasi `CONDITION_VARIABLE` ke nol.
    ///
    /// # Parameters
    /// - `ptr`: Pointer valid 8 byte ke `ConditionVariableLayout`.
    ///
    /// # Safety
    /// Pemanggil menjamin `ptr` null atau menunjuk memori writable 8 byte tanpa aliasing.
    ///
    /// # Context
    /// Operasi atomik ringan tanpa syscall.
    pub unsafe fn initialize(ptr: *mut Self) {
        if ptr.is_null() {
            return;
        }
        // SAFETY: Kontrak fungsi menjamin `ptr` valid dan writable sepanjang 8 byte.
        unsafe {
            (*ptr).sequence.store(0, Ordering::Release);
            (*ptr).waiters.store(0, Ordering::Release);
        }
    }

    /// sleep_srw - Melepas `SRWLOCK`, menunggu wake atau timeout, lalu mengunci kembali `SRWLOCK`.
    ///
    /// # Parameters
    /// - `cv`: Pointer valid ke `ConditionVariableLayout`.
    /// - `srw`: Pointer valid ke `SrwLockLayout` yang sedang dipegang.
    /// - `timeout_ms`: Batas waktu milidetik (`INFINITE` untuk tak terhingga).
    /// - `mode`: Mode penguncian `SRWLOCK` (`Exclusive` atau `Shared`).
    ///
    /// # Returns
    /// `true` jika dibangunkan sebelum timeout, `false` jika kehabisan waktu.
    ///
    /// # Safety
    /// Pemanggil menjamin `cv` dan `srw` valid dan hidup sepanjang durasi tidur serta `srw` sedang dipegang sesuai `mode`.
    ///
    /// # Context
    /// Memakai `Ordering::SeqCst` pada `waiters` dan `sequence` untuk mencegah lost wakeup.
    pub unsafe fn sleep_srw(
        cv: *mut Self,
        srw: *mut SrwLockLayout,
        timeout_ms: u32,
        mode: LockMode,
    ) -> bool {
        if cv.is_null() || srw.is_null() {
            return false;
        }
        // SAFETY: Kontrak fungsi menjamin `cv` valid sepanjang durasi sleep.
        let cond = unsafe { &*cv };
        let seq = cond.sequence.load(Ordering::SeqCst);
        cond.waiters.fetch_add(1, Ordering::SeqCst);

        // SAFETY: Kontrak fungsi menjamin `srw` sedang dipegang sesuai `mode`.
        unsafe {
            match mode {
                LockMode::Exclusive => SrwLockLayout::release_exclusive(srw),
                LockMode::Shared => SrwLockLayout::release_shared(srw),
            }
        }

        let deadline_ns = if timeout_ms == INFINITE {
            None
        } else {
            sys_clock_gettime_monotonic_ns()
                .ok()
                .map(|now| now.saturating_add(u64::from(timeout_ms).saturating_mul(1_000_000)))
        };

        let woken = if timeout_ms == 0 {
            false
        } else {
            loop {
                let remaining = match deadline_ns {
                    None => None,
                    Some(deadline) => {
                        let Ok(now) = sys_clock_gettime_monotonic_ns() else {
                            break false;
                        };
                        if now >= deadline {
                            break false;
                        }
                        Some(deadline.saturating_sub(now))
                    }
                };
                match sys_futex_wait(&cond.sequence, seq, remaining) {
                    Ok(()) | Err(Errno::EAGAIN) => break true,
                    Err(Errno::ETIMEDOUT) => break false,
                    Err(_) => continue,
                }
            }
        };

        cond.waiters.fetch_sub(1, Ordering::Release);
        // SAFETY: Kontrak fungsi menjamin `srw` tetap hidup dan harus dikunci kembali sesuai `mode`.
        unsafe {
            match mode {
                LockMode::Exclusive => SrwLockLayout::acquire_exclusive(srw),
                LockMode::Shared => SrwLockLayout::acquire_shared(srw),
            }
        }
        woken
    }

    /// sleep_cs - Melepas `CRITICAL_SECTION`, menunggu wake atau timeout, lalu mengunci kembali.
    ///
    /// # Parameters
    /// - `cv`: Pointer valid ke `ConditionVariableLayout`.
    /// - `cs`: Pointer valid ke `CriticalSectionLayout` yang sedang dipegang.
    /// - `timeout_ms`: Batas waktu milidetik (`INFINITE` untuk tak terhingga).
    ///
    /// # Returns
    /// `true` jika dibangunkan sebelum timeout, `false` jika kehabisan waktu.
    ///
    /// # Safety
    /// Pemanggil menjamin `cv` dan `cs` valid serta `cs` sedang dipegang thread aktif.
    pub unsafe fn sleep_cs(
        cv: *mut Self,
        cs: *mut CriticalSectionLayout,
        timeout_ms: u32,
    ) -> bool {
        if cv.is_null() || cs.is_null() {
            return false;
        }
        // SAFETY: Kontrak fungsi menjamin `cv` valid sepanjang sleep.
        let cond = unsafe { &*cv };
        let seq = cond.sequence.load(Ordering::SeqCst);
        cond.waiters.fetch_add(1, Ordering::SeqCst);
        // SAFETY: `cs` sedang dipegang thread aktif sesuai kontrak.
        unsafe { CriticalSectionLayout::leave(cs) };

        let deadline_ns = if timeout_ms == INFINITE {
            None
        } else {
            sys_clock_gettime_monotonic_ns()
                .ok()
                .map(|now| now.saturating_add(u64::from(timeout_ms).saturating_mul(1_000_000)))
        };
        let woken = if timeout_ms == 0 {
            false
        } else {
            loop {
                let remaining = match deadline_ns {
                    None => None,
                    Some(deadline) => {
                        let Ok(now) = sys_clock_gettime_monotonic_ns() else {
                            break false;
                        };
                        if now >= deadline {
                            break false;
                        }
                        Some(deadline.saturating_sub(now))
                    }
                };
                match sys_futex_wait(&cond.sequence, seq, remaining) {
                    Ok(()) | Err(Errno::EAGAIN) => break true,
                    Err(Errno::ETIMEDOUT) => break false,
                    Err(_) => continue,
                }
            }
        };
        cond.waiters.fetch_sub(1, Ordering::Release);
        // SAFETY: `cs` valid sesuai kontrak.
        unsafe { CriticalSectionLayout::enter(cs) };
        woken
    }

    /// wake_one - Membangunkan satu waiter pada `CONDITION_VARIABLE`.
    ///
    /// # Parameters
    /// - `cv`: Pointer valid ke `ConditionVariableLayout`.
    ///
    /// # Safety
    /// Pemanggil menjamin `cv` null atau menunjuk `CONDITION_VARIABLE` aktif.
    ///
    /// # Context
    /// Aman dipanggil dengan maupun tanpa memegang `SRWLOCK`.
    pub unsafe fn wake_one(cv: *mut Self) {
        if cv.is_null() {
            return;
        }
        // SAFETY: Kontrak fungsi menjamin `cv` aktif.
        let cond = unsafe { &*cv };
        cond.sequence.fetch_add(1, Ordering::SeqCst);
        if cond.waiters.load(Ordering::SeqCst) > 0 {
            let _ = sys_futex_wake(&cond.sequence, 1);
        }
    }

    /// wake_all - Membangunkan seluruh waiter pada `CONDITION_VARIABLE`.
    ///
    /// # Parameters
    /// - `cv`: Pointer valid ke `ConditionVariableLayout`.
    ///
    /// # Safety
    /// Pemanggil menjamin `cv` null atau menunjuk `CONDITION_VARIABLE` aktif.
    ///
    /// # Context
    /// Aman dipanggil dengan maupun tanpa memegang `SRWLOCK`.
    pub unsafe fn wake_all(cv: *mut Self) {
        if cv.is_null() {
            return;
        }
        // SAFETY: Kontrak fungsi menjamin `cv` aktif.
        let cond = unsafe { &*cv };
        cond.sequence.fetch_add(1, Ordering::SeqCst);
        if cond.waiters.load(Ordering::SeqCst) > 0 {
            let _ = sys_futex_wake(&cond.sequence, i32::MAX);
        }
    }
}


#[cfg(test)]
mod tests;
