// Copyright (c) budicuy by dolphin developer 2026
//! Registri simbol host (`kernel32.dll` & `msvcrt.dll`), forwarding `api-ms-win-core-*`, dan audit impor PE32+.

use portable_executable::{ImportTable, RelativeVirtualAddress, SymbolLookup};
use smallvec::SmallVec;

/// SymbolId - Identifikator unik untuk seluruh simbol host Win64 (Milestone 0 + Wave 1A).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SymbolId {
    /// Mengambil pseudo-handle konsol standar (`stdin`/`stdout`/`stderr`).
    GetStdHandle,
    /// Menulis byte mentah ke aliran output atau file.
    WriteFile,
    /// Menulis string UTF-16LE ke konsol.
    WriteConsoleW,
    /// Mengembalikan jenis berkas/handle.
    GetFileType,
    /// Mengakhiri proses dengan exit code.
    ExitProcess,
    /// Mengembalikan ID proses saat ini.
    GetCurrentProcessId,
    /// Mengembalikan ID thread saat ini.
    GetCurrentThreadId,
    /// Membaca nilai last-error thread dari TEB.
    GetLastError,
    /// Menetapkan nilai last-error thread di TEB.
    SetLastError,
    /// Mengembalikan handle heap proses default.
    GetProcessHeap,
    /// Mengalokasikan blok memori dari heap proses.
    HeapAlloc,
    /// Mengubah ukuran blok memori pada heap proses.
    HeapReAlloc,
    /// Membebaskan blok memori dari heap proses.
    HeapFree,
    /// Mengalokasikan region memori virtual.
    VirtualAlloc,
    /// Membebaskan region memori virtual.
    VirtualFree,
    /// Mengalokasikan slot Thread-Local Storage (TLS).
    TlsAlloc,
    /// Membaca nilai slot TLS milik thread aktif.
    TlsGetValue,
    /// Menyimpan nilai slot TLS milik thread aktif.
    TlsSetValue,
    /// Membebaskan slot TLS.
    TlsFree,
    /// Membuat objek event sinkronisasi berbasis `/dev/ntsync`.
    CreateEventW,
    /// Menjadikan event NTSync signaled.
    SetEvent,
    /// Menjadikan event NTSync nonsignaled.
    ResetEvent,
    /// Menunggu satu objek sinkronisasi NTSync.
    WaitForSingleObject,
    /// Menutup handle kernel atau mengabaikan pseudo-handle konsol.
    CloseHandle,

    // --- Wave 1A: Modul & DLL ---
    /// Memuat DLL berdasarkan nama ANSI.
    LoadLibraryA,
    /// Memuat DLL berdasarkan nama UTF-16LE.
    LoadLibraryW,
    /// Mengurangi refcount atau melepas DLL.
    FreeLibrary,
    /// Mengambil handle modul termuat (ANSI).
    GetModuleHandleA,
    /// Mengambil handle modul termuat (UTF-16LE).
    GetModuleHandleW,
    /// Mengambil handle modul termuat berdasarkan nama atau alamat (ANSI).
    GetModuleHandleExA,
    /// Mengambil handle modul termuat berdasarkan nama atau alamat (UTF-16LE).
    GetModuleHandleExW,
    /// Mencari alamat ekspor atau forwarder dari modul.
    GetProcAddress,
    /// Mengembalikan path lengkap modul dalam UTF-16LE.
    GetModuleFileNameW,

    // --- Wave 1A: FLS ---
    /// Mengalokasikan slot Fiber-Local Storage (dengan callback opsional).
    FlsAlloc,
    /// Membaca nilai slot FLS.
    FlsGetValue,
    /// Menulis nilai slot FLS.
    FlsSetValue,
    /// Membebaskan slot FLS dan memanggil destructor bila terpasang.
    FlsFree,

    // --- Wave 1A: Waktu, ANSI & Env ---
    /// Membaca counter waktu presisi tinggi.
    QueryPerformanceCounter,
    /// Membaca frekuensi counter waktu presisi tinggi.
    QueryPerformanceFrequency,
    /// Menidurkan thread selama sejumlah milidetik.
    Sleep,
    /// Mengembalikan waktu aktif monotonik dalam milidetik.
    GetTickCount64,
    /// Membaca variabel lingkungan UTF-16LE.
    GetEnvironmentVariableW,
    /// Mengonversi string ANSI/UTF-8 ke UTF-16LE.
    MultiByteToWideChar,

    // --- Wave 1A: Filesystem minimal ---
    /// Membuka atau membuat berkas (ANSI).
    CreateFileA,
    /// Membuka atau membuat berkas (UTF-16LE).
    CreateFileW,
    /// Membaca byte dari berkas terbuka.
    ReadFile,
    /// Menggeser posisi baca/tulis 64-bit berkas.
    SetFilePointerEx,
    /// Mengambil ukuran 64-bit berkas terbuka.
    GetFileSizeEx,
    /// Membuat direktori di dalam prefix Windows.
    CreateDirectoryW,
    /// Memaksa flush buffer berkas.
    FlushFileBuffers,

    // --- Wave 1A: Subset `msvcrt.dll` ---
    /// Mengalokasikan memori heap (`msvcrt.dll!malloc`).
    MsvcrtMalloc,
    /// Mengalokasikan array ter-zero (`msvcrt.dll!calloc`).
    MsvcrtCalloc,
    /// Mengubah ukuran alokasi (`msvcrt.dll!realloc`).
    MsvcrtRealloc,
    /// Membebaskan memori (`msvcrt.dll!free`).
    MsvcrtFree,
    /// Mengalokasikan memori dengan alignment kustom (`msvcrt.dll!_aligned_malloc`).
    MsvcrtAlignedMalloc,
    /// Membebaskan memori dari `_aligned_malloc`.
    MsvcrtAlignedFree,
    /// Membuka stream berkas ANSI (`msvcrt.dll!fopen`).
    MsvcrtFopen,
    /// Membuka stream berkas UTF-16LE (`msvcrt.dll!_wfopen`).
    MsvcrtWfopen,
    /// Membaca elemen dari stream berkas (`msvcrt.dll!fread`).
    MsvcrtFread,
    /// Menulis elemen ke stream berkas (`msvcrt.dll!fwrite`).
    MsvcrtFwrite,
    /// Flush stream berkas (`msvcrt.dll!fflush`).
    MsvcrtFflush,
    /// Menutup stream berkas (`msvcrt.dll!fclose`).
    MsvcrtFclose,
    /// Mengambil metadata 64-bit berkas dari fd CRT (`msvcrt.dll!_fstat64`).
    MsvcrtFstat64,
    /// Menjalankan array inisialisasi CRT (`msvcrt.dll!_initterm`).
    MsvcrtInitterm,
    /// Mengunci mutex internal CRT (`msvcrt.dll!_lock`).
    MsvcrtLock,
    /// Membuka kunci mutex internal CRT (`msvcrt.dll!_unlock`).
    MsvcrtUnlock,
    /// Mengembalikan pointer ke variabel `errno` CRT (`msvcrt.dll!_errno`).
    MsvcrtErrno,
    /// Membandingkan string UTF-16LE case-insensitive (`msvcrt.dll!_wcsicmp`).
    MsvcrtWcsicmp,
    /// Mengakhiri proses secara paksa (`msvcrt.dll!abort`).
    MsvcrtAbort,

    // --- Wave 1B: Threading & Process ---
    /// Membuat thread Windows baru berbasis `clone`.
    CreateThread,
    /// Mengakhiri thread aktif dengan exit code.
    ExitThread,
    /// Membaca exit code thread (atau `STILL_ACTIVE`).
    GetExitCodeThread,
    /// Mengembalikan thread ID dari handle thread.
    GetThreadId,
    /// Mengembalikan pseudo-handle thread aktif.
    GetCurrentThread,
    /// Mengembalikan pseudo-handle proses aktif.
    GetCurrentProcess,
    /// Menduplikasi handle OS/thread secara independen.
    DuplicateHandle,

    // --- Wave 1B: NTSync Lengkap & ANSI ---
    /// Membuat event NTSync (nama ANSI).
    CreateEventA,
    /// Membuat mutex NTSync.
    CreateMutexW,
    /// Melepaskan kepemilikan mutex NTSync.
    ReleaseMutex,
    /// Membuat semaphore NTSync (nama ANSI).
    CreateSemaphoreA,
    /// Membuat semaphore NTSync (nama UTF-16LE).
    CreateSemaphoreW,
    /// Menaikkan count semaphore NTSync.
    ReleaseSemaphore,
    /// Menunggu beberapa objek sinkronisasi (`WAIT_ANY`/`WAIT_ALL`).
    WaitForMultipleObjects,

    // --- Wave 1B: User-Space Futex Primitives ---
    /// Menginisialisasi `CRITICAL_SECTION`.
    InitializeCriticalSection,
    /// Memasuki `CRITICAL_SECTION` (rekursif per thread).
    EnterCriticalSection,
    /// Keluar dari `CRITICAL_SECTION`.
    LeaveCriticalSection,
    /// Membersihkan `CRITICAL_SECTION`.
    DeleteCriticalSection,
    /// Menginisialisasi `SRWLOCK`.
    InitializeSRWLock,
    /// Mengunci `SRWLOCK` secara eksklusif.
    AcquireSRWLockExclusive,
    /// Membuka kunci eksklusif `SRWLOCK`.
    ReleaseSRWLockExclusive,
    /// Mengunci `SRWLOCK` secara bersama (reader).
    AcquireSRWLockShared,
    /// Membuka kunci bersama `SRWLOCK`.
    ReleaseSRWLockShared,
    /// Menginisialisasi `CONDITION_VARIABLE`.
    InitializeConditionVariable,
    /// Menunggu `CONDITION_VARIABLE` dengan melepas `SRWLOCK`.
    SleepConditionVariableSRW,
    /// Membangunkan satu waiter `CONDITION_VARIABLE`.
    WakeConditionVariable,
    /// Membangunkan seluruh waiter `CONDITION_VARIABLE`.
    WakeAllConditionVariable,

    // --- Wave 1B: Virtual Memory ---
    /// Mengubah proteksi halaman memori virtual.
    VirtualProtect,
    /// Mengambil `MEMORY_BASIC_INFORMATION` untuk satu alamat virtual.
    VirtualQuery,

    // --- Wave 1C: SEH / Unwind x64 Ramping ---
    /// Mencari entri `RUNTIME_FUNCTION` dari tabel `.pdata` modul.
    RtlLookupFunctionEntry,
    /// Membuka satu frame stack berdasarkan `UNWIND_INFO`.
    RtlVirtualUnwind,
    /// Menangkap snapshot register CPU saat ini ke `X64ContextSubset`.
    RtlCaptureContext,
    /// Mendaftarkan Vectored Exception Handler (VEH).
    AddVectoredExceptionHandler,
    /// Menghapus Vectored Exception Handler (VEH) yang terdaftar.
    RemoveVectoredExceptionHandler,
    /// Membangkitkan software exception dan menjalankan rantai VEH.
    RaiseException,

    // --- Wave 2A: Penuntasan Impor DXVK Non-Grafis (91 simbol baru) ---
    // KERNEL32.dll (21)
    /// Menghapus berkas dari prefix Windows.
    DeleteFileW,
    /// Operasi I/O kontrol perangkat.
    DeviceIoControl,
    /// Memformat pesan error sistem ANSI.
    FormatMessageA,
    /// Mengembalikan path modul dalam ANSI.
    GetModuleFileNameA,
    /// Mengembalikan path direktori sistem Windows dalam ANSI.
    GetSystemDirectoryA,
    /// Mengisi struktur `SYSTEM_INFO`.
    GetSystemInfo,
    /// Membaca waktu sistem dalam format Windows `FILETIME`.
    GetSystemTimeAsFileTime,
    /// Membuat nama berkas sementara UTF-16LE.
    GetTempFileNameW,
    /// Mengembalikan direktori sementara UTF-16LE.
    GetTempPathW,
    /// Mengembalikan informasi zona waktu UTC.
    GetTimeZoneInformation,
    /// Memeriksa byte awal DBCS.
    IsDBCSLeadByteEx,
    /// Membebaskan memori alokasi lokal (`LocalFree`).
    LocalFree,
    /// Mengambil session ID dari process ID.
    ProcessIdToSessionId,
    /// Melanjutkan eksekusi thread yang disuspensi.
    ResumeThread,
    /// Unwind frame SEH x64 dan transfer non-lokal ke `TargetIp`.
    RtlUnwindEx,
    /// Mengatur prioritas thread (no-op aman).
    SetThreadPriority,
    /// Menunggu `CONDITION_VARIABLE` dengan melepas `CRITICAL_SECTION`.
    SleepConditionVariableCS,
    /// Menyerahkan sisa jatah waktu CPU thread (`sched_yield`).
    SwitchToThread,
    /// Mencoba masuk `CRITICAL_SECTION` tanpa memblokir.
    TryEnterCriticalSection,
    /// Menunggu satu objek NTSync dengan flag alertable.
    WaitForSingleObjectEx,
    /// Mengonversi string UTF-16LE ke multibyte/UTF-8.
    WideCharToMultiByte,

    // msvcrt.dll (57)
    /// Mengembalikan codepage locale aktif (`___lc_codepage_func`).
    MsvcrtLcCodepageFunc,
    /// Mengembalikan panjang maksimum karakter multibyte (`___mb_cur_max_func`).
    MsvcrtMbCurMaxFunc,
    /// Mengembalikan pointer array stream standar (`__iob_func`).
    MsvcrtIobFunc,
    /// Mendaftarkan handler error math (`__setusermatherr`).
    MsvcrtSetusermatherr,
    /// Mengakhiri proses dengan pesan CRT (`_amsg_exit`).
    MsvcrtAmsgExit,
    /// Membungkus fd CRT menjadi `FILE*` (`_fdopen`).
    MsvcrtFdopen,
    /// Mengembalikan panjang berkas 64-bit dari fd CRT (`_filelengthi64`).
    MsvcrtFilelengthi64,
    /// Mengembalikan fd integer dari `FILE*` (`_fileno`).
    MsvcrtFileno,
    /// Mengembalikan OS `HANDLE` dari fd CRT (`_get_osfhandle`).
    MsvcrtGetOsfhandle,
    /// Menggeser posisi berkas 64-bit dari fd CRT (`_lseeki64`).
    MsvcrtLseeki64,
    /// Membaca byte mentah dari fd CRT (`_read`).
    MsvcrtRead,
    /// Mengurai integer 64-bit tak bertanda (`_strtoui64`).
    MsvcrtStrtoui64,
    /// Membuka stream berkas UTF-16LE aman (`_wfopen_s`).
    MsvcrtWfopenS,
    /// Menulis byte mentah ke fd CRT (`_write`).
    MsvcrtWrite,
    /// Mengambil posisi stream berkas (`fgetpos`).
    MsvcrtFgetpos,
    /// Menulis satu byte ke stream (`fputc`).
    MsvcrtFputc,
    /// Menulis string C ke stream (`fputs`).
    MsvcrtFputs,
    /// Menulis satu wide char ke stream (`fputwc`).
    MsvcrtFputwc,
    /// Menggeser posisi stream berkas (`fseek`).
    MsvcrtFseek,
    /// Menetapkan posisi stream berkas (`fsetpos`).
    MsvcrtFsetpos,
    /// Mengembalikan posisi stream berkas (`ftell`).
    MsvcrtFtell,
    /// Menulis string terformat wide ke stream (`fwprintf`).
    MsvcrtFwprintf,
    /// Membaca satu byte dari stream (`getc`).
    MsvcrtGetc,
    /// Membaca variabel lingkungan ANSI (`getenv`).
    MsvcrtGetenv,
    /// Membaca satu wide char dari stream (`getwc`).
    MsvcrtGetwc,
    /// Memeriksa kategori wide char (`iswctype`).
    MsvcrtIswctype,
    /// Menghitung `value * 2^exp` (`ldexp`).
    MsvcrtLdexp,
    /// Mengembalikan struct `lconv` locale `"C"` (`localeconv`).
    MsvcrtLocaleconv,
    /// Mencari byte dalam blok memori (`memchr`).
    MsvcrtMemchr,
    /// Membandingkan blok memori (`memcmp`).
    MsvcrtMemcmp,
    /// Menyalin blok memori tidak overlap (`memcpy`).
    MsvcrtMemcpy,
    /// Menyalin blok memori aman overlap (`memmove`).
    MsvcrtMemmove,
    /// Mengisi blok memori dengan byte (`memset`).
    MsvcrtMemset,
    /// Menulis satu byte ke stream (`putc`).
    MsvcrtPutc,
    /// Menulis satu wide char ke stream (`putwc`).
    MsvcrtPutwc,
    /// Mengatur locale `"C"` (`setlocale`).
    MsvcrtSetlocale,
    /// Mengatur mode buffering stream (`setvbuf`).
    MsvcrtSetvbuf,
    /// Mencari karakter di string C (`strchr`).
    MsvcrtStrchr,
    /// Membandingkan string C (`strcmp`).
    MsvcrtStrcmp,
    /// Membandingkan string C sesuai locale (`strcoll`).
    MsvcrtStrcoll,
    /// Mengembalikan string error errno (`strerror`).
    MsvcrtStrerror,
    /// Memformat waktu ANSI (`strftime`).
    MsvcrtStrftime,
    /// Menghitung panjang string C (`strlen`).
    MsvcrtStrlen,
    /// Membandingkan hingga N byte string C (`strncmp`).
    MsvcrtStrncmp,
    /// Menyalin hingga N byte string C (`strncpy`).
    MsvcrtStrncpy,
    /// Mengurai integer tak bertanda (`strtoul`).
    MsvcrtStrtoul,
    /// Transformasi kolasi string (`strxfrm`).
    MsvcrtStrxfrm,
    /// Mengonversi wide char ke huruf kecil (`towlower`).
    MsvcrtTowlower,
    /// Mengonversi wide char ke huruf besar (`towupper`).
    MsvcrtTowupper,
    /// Mengembalikan satu byte ke stream (`ungetc`).
    MsvcrtUngetc,
    /// Mengembalikan satu wide char ke stream (`ungetwc`).
    MsvcrtUngetwc,
    /// Menulis format variadik ke stream (`vfprintf`).
    MsvcrtVfprintf,
    /// Membandingkan wide string (`wcscmp`).
    MsvcrtWcscmp,
    /// Membandingkan wide string sesuai locale (`wcscoll`).
    MsvcrtWcscoll,
    /// Memformat waktu wide string (`wcsftime`).
    MsvcrtWcsftime,
    /// Menghitung panjang wide string (`wcslen`).
    MsvcrtWcslen,
    /// Transformasi kolasi wide string (`wcsxfrm`).
    MsvcrtWcsxfrm,

    // ADVAPI32.dll (6)
    /// Menghasilkan `LUID` unik lokal.
    AllocateLocallyUniqueId,
    /// Menutup handle kunci registry.
    RegCloseKey,
    /// Notifikasi perubahan kunci registry.
    RegNotifyChangeKeyValue,
    /// Membuka kunci registry ANSI.
    RegOpenKeyExA,
    /// Membaca nilai registry ANSI.
    RegQueryValueExA,
    /// Membaca nilai registry UTF-16LE.
    RegQueryValueExW,

    // SETUPAPI.dll (4)
    /// Enumerasi interface perangkat.
    SetupDiEnumDeviceInterfaces,
    /// Mengambil himpunan informasi perangkat.
    SetupDiGetClassDevsW,
    /// Mengambil detail path interface perangkat.
    SetupDiGetDeviceInterfaceDetailW,
    /// Membuka kunci registry perangkat.
    SetupDiOpenDevRegKey,

    // VERSION.dll (3)
    /// Membaca info versi berkas ANSI.
    GetFileVersionInfoA,
    /// Mengambil ukuran info versi berkas ANSI.
    GetFileVersionInfoSizeA,
    /// Menanyakan nilai dari blok info versi.
    VerQueryValueA,

    // --- Wave 2B: Modul Grafis DXVK (`USER32.dll` 25 + `GDI32.dll` 21) ---
    // USER32.dll (25)
    /// Memperluas client rect sesuai style jendela.
    AdjustWindowRectEx,
    /// Mengubah pengaturan display.
    ChangeDisplaySettingsExW,
    /// Membuat jendela Win32 / Wayland.
    CreateWindowExW,
    /// Prosedur pesan jendela default.
    DefWindowProcW,
    /// Menghancurkan jendela Win32 / Wayland.
    DestroyWindow,
    /// Membaca info perangkat konfigurasi display.
    DisplayConfigGetDeviceInfo,
    /// Enumerasi monitor display.
    EnumDisplayMonitors,
    /// Membaca mode display.
    EnumDisplaySettingsW,
    /// Membaca client rect jendela.
    GetClientRect,
    /// Menghitung ukuran buffer konfigurasi display.
    GetDisplayConfigBufferSizes,
    /// Mengembalikan jendela foreground aktif.
    GetForegroundWindow,
    /// Mengembalikan menu jendela.
    GetMenu,
    /// Membaca metadata monitor.
    GetMonitorInfoW,
    /// Membaca properti pointer jendela (ANSI).
    GetWindowLongPtrA,
    /// Membaca properti 32-bit jendela (UTF-16LE).
    GetWindowLongW,
    /// Membaca window rect jendela.
    GetWindowRect,
    /// Memeriksa validitas handle `HWND`.
    IsWindow,
    /// Mencari monitor dari titik layar.
    MonitorFromPoint,
    /// Memindahkan dan mengubah ukuran jendela.
    MoveWindow,
    /// Menggeser persegi panjang `RECT`.
    OffsetRect,
    /// Membaca konfigurasi display aktif.
    QueryDisplayConfig,
    /// Mendaftarkan kelas jendela (`WNDCLASSEXW`).
    RegisterClassExW,
    /// Menetapkan nilai keempat sisi `RECT`.
    SetRect,
    /// Mengubah properti 32-bit jendela (UTF-16LE).
    SetWindowLongW,
    /// Mengubah posisi dan ukuran jendela.
    SetWindowPos,

    // GDI32.dll (21)
    /// Membuat memory device context kompatibel.
    CreateCompatibleDC,
    /// Menutup adapter `D3DKMT`.
    D3DKMTCloseAdapter,
    /// Membuat DC dari memori (`D3DKMT`).
    D3DKMTCreateDCFromMemory,
    /// Membuat device `D3DKMT`.
    D3DKMTCreateDevice,
    /// Membuat keyed mutex 2 `D3DKMT`.
    D3DKMTCreateKeyedMutex2,
    /// Menghancurkan alokasi `D3DKMT`.
    D3DKMTDestroyAllocation,
    /// Menghancurkan DC memori `D3DKMT`.
    D3DKMTDestroyDCFromMemory,
    /// Menghancurkan device `D3DKMT`.
    D3DKMTDestroyDevice,
    /// Menghancurkan keyed mutex `D3DKMT`.
    D3DKMTDestroyKeyedMutex,
    /// Menghancurkan objek sinkronisasi `D3DKMT`.
    D3DKMTDestroySynchronizationObject,
    /// Operasi escape driver `D3DKMT`.
    D3DKMTEscape,
    /// Membuka adapter berdasarkan LUID `D3DKMT`.
    D3DKMTOpenAdapterFromLuid,
    /// Membuka keyed mutex `D3DKMT`.
    D3DKMTOpenKeyedMutex,
    /// Membuka resource 2 `D3DKMT`.
    D3DKMTOpenResource2,
    /// Membuka resource dari NT handle `D3DKMT`.
    D3DKMTOpenResourceFromNtHandle,
    /// Membuka objek sinkronisasi dari NT handle `D3DKMT`.
    D3DKMTOpenSyncObjectFromNtHandle,
    /// Membuka objek sinkronisasi `D3DKMT`.
    D3DKMTOpenSynchronizationObject,
    /// Menanyakan info resource `D3DKMT`.
    D3DKMTQueryResourceInfo,
    /// Menanyakan info resource dari NT handle `D3DKMT`.
    D3DKMTQueryResourceInfoFromNtHandle,
    /// Berbagi objek `D3DKMT`.
    D3DKMTShareObjects,
    /// Menghapus device context GDI.
    DeleteDC,
    /// Simbol bernama tambahan Milestone 3 Wave 3A (berindeks ke `WAVE_THREE_A_EXTRA_SYMBOLS`).
    WaveThreeA(u16),
    /// Simbol ordinal tambahan Milestone 3 Wave 3A (berindeks ke `WAVE_THREE_A_ORDINALS`).
    WaveThreeAOrdinal(u16),
    /// Simbol bernama tambahan Milestone 3 Wave 3B (berindeks ke `WAVE_THREE_B_EXTRA_SYMBOLS`).
    WaveThreeB(u16),
    /// Simbol ordinal tambahan Milestone 3 Wave 3B (berindeks ke `WAVE_THREE_B_ORDINALS`).
    WaveThreeBOrdinal(u16),
    /// Simbol bernama tambahan Milestone 3 Wave 3C (berindeks ke `WAVE_THREE_C_EXTRA_SYMBOLS`).
    WaveThreeC(u16),
    /// Simbol ordinal tambahan Milestone 3 Wave 3C (berindeks ke `WAVE_THREE_C_ORDINALS`).
    WaveThreeCOrdinal(u16),
    /// Simbol bernama tambahan Milestone 4 Wave 4A (berindeks ke `WAVE_FOUR_A_EXTRA_SYMBOLS`).
    WaveFourA(u16),
    /// Simbol bernama tambahan Milestone 4 Wave 4C (berindeks ke `WAVE_FOUR_C_EXTRA_SYMBOLS`).
    WaveFourC(u16),
    /// Simbol ordinal tambahan Milestone 4 Wave 4C (berindeks ke `WAVE_FOUR_C_ORDINALS`).
    WaveFourCOrdinal(u16),
    /// Simbol bernama tambahan Milestone 5 Wave 5A (berindeks ke `WAVE_FIVE_A_EXTRA_SYMBOLS`).
    WaveFiveA(u16),
    /// Simbol bernama tambahan Milestone 5 Wave 5B (berindeks ke `WAVE_FIVE_B_EXTRA_SYMBOLS`).
    WaveFiveB(u16),
    /// Simbol ordinal tambahan Milestone 5 Wave 5B (berindeks ke `WAVE_FIVE_B_ORDINALS`).
    WaveFiveBOrdinal(u16),
}

/// OrdinalSymbolEntry - Satu entri tabel simbol yang diimpor berdasarkan ordinal 16-bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OrdinalSymbolEntry {
    /// Identifikator enumerasi simbol.
    pub id: SymbolId,
    /// Nama pustaka kanonis lowercase (mis. `"wldap32.dll"`).
    pub library: &'static str,
    /// Nomor ordinal 16-bit sesuai tabel ekspor Windows.
    pub ordinal: u16,
    /// Nama kanonis deskriptif untuk log diagnostik.
    pub canonical_name: &'static str,
}

/// SymbolEntry - Satu entri tabel simbol yang sudah tersedia pada runtime host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymbolEntry {
    /// Identifikator enumerasi simbol.
    pub id: SymbolId,
    /// Nama pustaka kanonis lowercase (`"kernel32.dll"` atau `"msvcrt.dll"`).
    pub library: &'static str,
    /// Nama simbol case-sensitive sesuai ekspor Windows.
    pub name: &'static str,
}

/// SymbolStatus - Status ketersediaan simbol hasil audit statis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolStatus {
    /// Simbol tersedia di host Rust dan dipetakan ke `SymbolId`.
    Ready(SymbolId),
    /// Simbol belum tersedia dan akan diarahkan ke trap thunk `RX`.
    Missing,
}

/// AuditedSymbol - Hasil audit satu simbol impor dari berkas PE32+.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditedSymbol<'a> {
    /// Nama asli pustaka sebagaimana tertulis di berkas PE32+.
    pub library_name: &'a str,
    /// Nama pustaka kanonis setelah lowercase dan forwarding API-set.
    pub canonical_library: SmallVec<[u8; 32]>,
    /// Lookup simbol (nama atau ordinal).
    pub lookup: SymbolLookup<'a>,
    /// Alamat relatif slot IAT 8-byte yang akan ditambal saat loading.
    pub iat_slot_rva: RelativeVirtualAddress,
    /// Status ketersediaan simbol (`Ready` atau `Missing`).
    pub status: SymbolStatus,
}

/// ImportAuditReport - Ringkasan audit seluruh impor PE32+.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportAuditReport<'a> {
    /// Daftar seluruh simbol impor hasil audit (inline hingga 64 entri).
    pub entries: SmallVec<[AuditedSymbol<'a>; 64]>,
    /// Jumlah simbol berstatus `Ready`.
    pub ready_count: usize,
    /// Jumlah simbol berstatus `Missing`.
    pub missing_count: usize,
}

/// MILESTONE_ZERO_SYMBOLS - Daftar statis 24 simbol dasar Milestone 0.
pub const MILESTONE_ZERO_SYMBOLS: [SymbolEntry; 24] = [
    SymbolEntry { id: SymbolId::GetStdHandle, library: "kernel32.dll", name: "GetStdHandle" },
    SymbolEntry { id: SymbolId::WriteFile, library: "kernel32.dll", name: "WriteFile" },
    SymbolEntry { id: SymbolId::WriteConsoleW, library: "kernel32.dll", name: "WriteConsoleW" },
    SymbolEntry { id: SymbolId::GetFileType, library: "kernel32.dll", name: "GetFileType" },
    SymbolEntry { id: SymbolId::ExitProcess, library: "kernel32.dll", name: "ExitProcess" },
    SymbolEntry { id: SymbolId::GetCurrentProcessId, library: "kernel32.dll", name: "GetCurrentProcessId" },
    SymbolEntry { id: SymbolId::GetCurrentThreadId, library: "kernel32.dll", name: "GetCurrentThreadId" },
    SymbolEntry { id: SymbolId::GetLastError, library: "kernel32.dll", name: "GetLastError" },
    SymbolEntry { id: SymbolId::SetLastError, library: "kernel32.dll", name: "SetLastError" },
    SymbolEntry { id: SymbolId::GetProcessHeap, library: "kernel32.dll", name: "GetProcessHeap" },
    SymbolEntry { id: SymbolId::HeapAlloc, library: "kernel32.dll", name: "HeapAlloc" },
    SymbolEntry { id: SymbolId::HeapReAlloc, library: "kernel32.dll", name: "HeapReAlloc" },
    SymbolEntry { id: SymbolId::HeapFree, library: "kernel32.dll", name: "HeapFree" },
    SymbolEntry { id: SymbolId::VirtualAlloc, library: "kernel32.dll", name: "VirtualAlloc" },
    SymbolEntry { id: SymbolId::VirtualFree, library: "kernel32.dll", name: "VirtualFree" },
    SymbolEntry { id: SymbolId::TlsAlloc, library: "kernel32.dll", name: "TlsAlloc" },
    SymbolEntry { id: SymbolId::TlsGetValue, library: "kernel32.dll", name: "TlsGetValue" },
    SymbolEntry { id: SymbolId::TlsSetValue, library: "kernel32.dll", name: "TlsSetValue" },
    SymbolEntry { id: SymbolId::TlsFree, library: "kernel32.dll", name: "TlsFree" },
    SymbolEntry { id: SymbolId::CreateEventW, library: "kernel32.dll", name: "CreateEventW" },
    SymbolEntry { id: SymbolId::SetEvent, library: "kernel32.dll", name: "SetEvent" },
    SymbolEntry { id: SymbolId::ResetEvent, library: "kernel32.dll", name: "ResetEvent" },
    SymbolEntry { id: SymbolId::WaitForSingleObject, library: "kernel32.dll", name: "WaitForSingleObject" },
    SymbolEntry { id: SymbolId::CloseHandle, library: "kernel32.dll", name: "CloseHandle" },
];

/// WAVE_ONE_A_SYMBOLS - Daftar statis seluruh 69 simbol Milestone 0 + Wave 1A (`kernel32.dll` + `msvcrt.dll`).
pub const WAVE_ONE_A_SYMBOLS: [SymbolEntry; 69] = [
    SymbolEntry { id: SymbolId::GetStdHandle, library: "kernel32.dll", name: "GetStdHandle" },
    SymbolEntry { id: SymbolId::WriteFile, library: "kernel32.dll", name: "WriteFile" },
    SymbolEntry { id: SymbolId::WriteConsoleW, library: "kernel32.dll", name: "WriteConsoleW" },
    SymbolEntry { id: SymbolId::GetFileType, library: "kernel32.dll", name: "GetFileType" },
    SymbolEntry { id: SymbolId::ExitProcess, library: "kernel32.dll", name: "ExitProcess" },
    SymbolEntry { id: SymbolId::GetCurrentProcessId, library: "kernel32.dll", name: "GetCurrentProcessId" },
    SymbolEntry { id: SymbolId::GetCurrentThreadId, library: "kernel32.dll", name: "GetCurrentThreadId" },
    SymbolEntry { id: SymbolId::GetLastError, library: "kernel32.dll", name: "GetLastError" },
    SymbolEntry { id: SymbolId::SetLastError, library: "kernel32.dll", name: "SetLastError" },
    SymbolEntry { id: SymbolId::GetProcessHeap, library: "kernel32.dll", name: "GetProcessHeap" },
    SymbolEntry { id: SymbolId::HeapAlloc, library: "kernel32.dll", name: "HeapAlloc" },
    SymbolEntry { id: SymbolId::HeapReAlloc, library: "kernel32.dll", name: "HeapReAlloc" },
    SymbolEntry { id: SymbolId::HeapFree, library: "kernel32.dll", name: "HeapFree" },
    SymbolEntry { id: SymbolId::VirtualAlloc, library: "kernel32.dll", name: "VirtualAlloc" },
    SymbolEntry { id: SymbolId::VirtualFree, library: "kernel32.dll", name: "VirtualFree" },
    SymbolEntry { id: SymbolId::TlsAlloc, library: "kernel32.dll", name: "TlsAlloc" },
    SymbolEntry { id: SymbolId::TlsGetValue, library: "kernel32.dll", name: "TlsGetValue" },
    SymbolEntry { id: SymbolId::TlsSetValue, library: "kernel32.dll", name: "TlsSetValue" },
    SymbolEntry { id: SymbolId::TlsFree, library: "kernel32.dll", name: "TlsFree" },
    SymbolEntry { id: SymbolId::CreateEventW, library: "kernel32.dll", name: "CreateEventW" },
    SymbolEntry { id: SymbolId::SetEvent, library: "kernel32.dll", name: "SetEvent" },
    SymbolEntry { id: SymbolId::ResetEvent, library: "kernel32.dll", name: "ResetEvent" },
    SymbolEntry { id: SymbolId::WaitForSingleObject, library: "kernel32.dll", name: "WaitForSingleObject" },
    SymbolEntry { id: SymbolId::CloseHandle, library: "kernel32.dll", name: "CloseHandle" },
    SymbolEntry { id: SymbolId::LoadLibraryA, library: "kernel32.dll", name: "LoadLibraryA" },
    SymbolEntry { id: SymbolId::LoadLibraryW, library: "kernel32.dll", name: "LoadLibraryW" },
    SymbolEntry { id: SymbolId::FreeLibrary, library: "kernel32.dll", name: "FreeLibrary" },
    SymbolEntry { id: SymbolId::GetModuleHandleA, library: "kernel32.dll", name: "GetModuleHandleA" },
    SymbolEntry { id: SymbolId::GetModuleHandleW, library: "kernel32.dll", name: "GetModuleHandleW" },
    SymbolEntry { id: SymbolId::GetModuleHandleExA, library: "kernel32.dll", name: "GetModuleHandleExA" },
    SymbolEntry { id: SymbolId::GetModuleHandleExW, library: "kernel32.dll", name: "GetModuleHandleExW" },
    SymbolEntry { id: SymbolId::GetProcAddress, library: "kernel32.dll", name: "GetProcAddress" },
    SymbolEntry { id: SymbolId::GetModuleFileNameW, library: "kernel32.dll", name: "GetModuleFileNameW" },
    SymbolEntry { id: SymbolId::FlsAlloc, library: "kernel32.dll", name: "FlsAlloc" },
    SymbolEntry { id: SymbolId::FlsGetValue, library: "kernel32.dll", name: "FlsGetValue" },
    SymbolEntry { id: SymbolId::FlsSetValue, library: "kernel32.dll", name: "FlsSetValue" },
    SymbolEntry { id: SymbolId::FlsFree, library: "kernel32.dll", name: "FlsFree" },
    SymbolEntry { id: SymbolId::QueryPerformanceCounter, library: "kernel32.dll", name: "QueryPerformanceCounter" },
    SymbolEntry { id: SymbolId::QueryPerformanceFrequency, library: "kernel32.dll", name: "QueryPerformanceFrequency" },
    SymbolEntry { id: SymbolId::Sleep, library: "kernel32.dll", name: "Sleep" },
    SymbolEntry { id: SymbolId::GetTickCount64, library: "kernel32.dll", name: "GetTickCount64" },
    SymbolEntry { id: SymbolId::GetEnvironmentVariableW, library: "kernel32.dll", name: "GetEnvironmentVariableW" },
    SymbolEntry { id: SymbolId::MultiByteToWideChar, library: "kernel32.dll", name: "MultiByteToWideChar" },
    SymbolEntry { id: SymbolId::CreateFileA, library: "kernel32.dll", name: "CreateFileA" },
    SymbolEntry { id: SymbolId::CreateFileW, library: "kernel32.dll", name: "CreateFileW" },
    SymbolEntry { id: SymbolId::ReadFile, library: "kernel32.dll", name: "ReadFile" },
    SymbolEntry { id: SymbolId::SetFilePointerEx, library: "kernel32.dll", name: "SetFilePointerEx" },
    SymbolEntry { id: SymbolId::GetFileSizeEx, library: "kernel32.dll", name: "GetFileSizeEx" },
    SymbolEntry { id: SymbolId::CreateDirectoryW, library: "kernel32.dll", name: "CreateDirectoryW" },
    SymbolEntry { id: SymbolId::FlushFileBuffers, library: "kernel32.dll", name: "FlushFileBuffers" },
    SymbolEntry { id: SymbolId::MsvcrtMalloc, library: "msvcrt.dll", name: "malloc" },
    SymbolEntry { id: SymbolId::MsvcrtCalloc, library: "msvcrt.dll", name: "calloc" },
    SymbolEntry { id: SymbolId::MsvcrtRealloc, library: "msvcrt.dll", name: "realloc" },
    SymbolEntry { id: SymbolId::MsvcrtFree, library: "msvcrt.dll", name: "free" },
    SymbolEntry { id: SymbolId::MsvcrtAlignedMalloc, library: "msvcrt.dll", name: "_aligned_malloc" },
    SymbolEntry { id: SymbolId::MsvcrtAlignedFree, library: "msvcrt.dll", name: "_aligned_free" },
    SymbolEntry { id: SymbolId::MsvcrtFopen, library: "msvcrt.dll", name: "fopen" },
    SymbolEntry { id: SymbolId::MsvcrtWfopen, library: "msvcrt.dll", name: "_wfopen" },
    SymbolEntry { id: SymbolId::MsvcrtFread, library: "msvcrt.dll", name: "fread" },
    SymbolEntry { id: SymbolId::MsvcrtFwrite, library: "msvcrt.dll", name: "fwrite" },
    SymbolEntry { id: SymbolId::MsvcrtFflush, library: "msvcrt.dll", name: "fflush" },
    SymbolEntry { id: SymbolId::MsvcrtFclose, library: "msvcrt.dll", name: "fclose" },
    SymbolEntry { id: SymbolId::MsvcrtFstat64, library: "msvcrt.dll", name: "_fstat64" },
    SymbolEntry { id: SymbolId::MsvcrtInitterm, library: "msvcrt.dll", name: "_initterm" },
    SymbolEntry { id: SymbolId::MsvcrtLock, library: "msvcrt.dll", name: "_lock" },
    SymbolEntry { id: SymbolId::MsvcrtUnlock, library: "msvcrt.dll", name: "_unlock" },
    SymbolEntry { id: SymbolId::MsvcrtErrno, library: "msvcrt.dll", name: "_errno" },
    SymbolEntry { id: SymbolId::MsvcrtWcsicmp, library: "msvcrt.dll", name: "_wcsicmp" },
    SymbolEntry { id: SymbolId::MsvcrtAbort, library: "msvcrt.dll", name: "abort" },
];

/// WAVE_ONE_B_SYMBOLS - Daftar statis seluruh 98 simbol Milestone 0 + Wave 1A + Wave 1B.
pub const WAVE_ONE_B_SYMBOLS: [SymbolEntry; 98] = [
    SymbolEntry { id: SymbolId::GetStdHandle, library: "kernel32.dll", name: "GetStdHandle" },
    SymbolEntry { id: SymbolId::WriteFile, library: "kernel32.dll", name: "WriteFile" },
    SymbolEntry { id: SymbolId::WriteConsoleW, library: "kernel32.dll", name: "WriteConsoleW" },
    SymbolEntry { id: SymbolId::GetFileType, library: "kernel32.dll", name: "GetFileType" },
    SymbolEntry { id: SymbolId::ExitProcess, library: "kernel32.dll", name: "ExitProcess" },
    SymbolEntry { id: SymbolId::GetCurrentProcessId, library: "kernel32.dll", name: "GetCurrentProcessId" },
    SymbolEntry { id: SymbolId::GetCurrentThreadId, library: "kernel32.dll", name: "GetCurrentThreadId" },
    SymbolEntry { id: SymbolId::GetLastError, library: "kernel32.dll", name: "GetLastError" },
    SymbolEntry { id: SymbolId::SetLastError, library: "kernel32.dll", name: "SetLastError" },
    SymbolEntry { id: SymbolId::GetProcessHeap, library: "kernel32.dll", name: "GetProcessHeap" },
    SymbolEntry { id: SymbolId::HeapAlloc, library: "kernel32.dll", name: "HeapAlloc" },
    SymbolEntry { id: SymbolId::HeapReAlloc, library: "kernel32.dll", name: "HeapReAlloc" },
    SymbolEntry { id: SymbolId::HeapFree, library: "kernel32.dll", name: "HeapFree" },
    SymbolEntry { id: SymbolId::VirtualAlloc, library: "kernel32.dll", name: "VirtualAlloc" },
    SymbolEntry { id: SymbolId::VirtualFree, library: "kernel32.dll", name: "VirtualFree" },
    SymbolEntry { id: SymbolId::TlsAlloc, library: "kernel32.dll", name: "TlsAlloc" },
    SymbolEntry { id: SymbolId::TlsGetValue, library: "kernel32.dll", name: "TlsGetValue" },
    SymbolEntry { id: SymbolId::TlsSetValue, library: "kernel32.dll", name: "TlsSetValue" },
    SymbolEntry { id: SymbolId::TlsFree, library: "kernel32.dll", name: "TlsFree" },
    SymbolEntry { id: SymbolId::CreateEventW, library: "kernel32.dll", name: "CreateEventW" },
    SymbolEntry { id: SymbolId::SetEvent, library: "kernel32.dll", name: "SetEvent" },
    SymbolEntry { id: SymbolId::ResetEvent, library: "kernel32.dll", name: "ResetEvent" },
    SymbolEntry { id: SymbolId::WaitForSingleObject, library: "kernel32.dll", name: "WaitForSingleObject" },
    SymbolEntry { id: SymbolId::CloseHandle, library: "kernel32.dll", name: "CloseHandle" },
    SymbolEntry { id: SymbolId::LoadLibraryA, library: "kernel32.dll", name: "LoadLibraryA" },
    SymbolEntry { id: SymbolId::LoadLibraryW, library: "kernel32.dll", name: "LoadLibraryW" },
    SymbolEntry { id: SymbolId::FreeLibrary, library: "kernel32.dll", name: "FreeLibrary" },
    SymbolEntry { id: SymbolId::GetModuleHandleA, library: "kernel32.dll", name: "GetModuleHandleA" },
    SymbolEntry { id: SymbolId::GetModuleHandleW, library: "kernel32.dll", name: "GetModuleHandleW" },
    SymbolEntry { id: SymbolId::GetModuleHandleExA, library: "kernel32.dll", name: "GetModuleHandleExA" },
    SymbolEntry { id: SymbolId::GetModuleHandleExW, library: "kernel32.dll", name: "GetModuleHandleExW" },
    SymbolEntry { id: SymbolId::GetProcAddress, library: "kernel32.dll", name: "GetProcAddress" },
    SymbolEntry { id: SymbolId::GetModuleFileNameW, library: "kernel32.dll", name: "GetModuleFileNameW" },
    SymbolEntry { id: SymbolId::FlsAlloc, library: "kernel32.dll", name: "FlsAlloc" },
    SymbolEntry { id: SymbolId::FlsGetValue, library: "kernel32.dll", name: "FlsGetValue" },
    SymbolEntry { id: SymbolId::FlsSetValue, library: "kernel32.dll", name: "FlsSetValue" },
    SymbolEntry { id: SymbolId::FlsFree, library: "kernel32.dll", name: "FlsFree" },
    SymbolEntry { id: SymbolId::QueryPerformanceCounter, library: "kernel32.dll", name: "QueryPerformanceCounter" },
    SymbolEntry { id: SymbolId::QueryPerformanceFrequency, library: "kernel32.dll", name: "QueryPerformanceFrequency" },
    SymbolEntry { id: SymbolId::Sleep, library: "kernel32.dll", name: "Sleep" },
    SymbolEntry { id: SymbolId::GetTickCount64, library: "kernel32.dll", name: "GetTickCount64" },
    SymbolEntry { id: SymbolId::GetEnvironmentVariableW, library: "kernel32.dll", name: "GetEnvironmentVariableW" },
    SymbolEntry { id: SymbolId::MultiByteToWideChar, library: "kernel32.dll", name: "MultiByteToWideChar" },
    SymbolEntry { id: SymbolId::CreateFileA, library: "kernel32.dll", name: "CreateFileA" },
    SymbolEntry { id: SymbolId::CreateFileW, library: "kernel32.dll", name: "CreateFileW" },
    SymbolEntry { id: SymbolId::ReadFile, library: "kernel32.dll", name: "ReadFile" },
    SymbolEntry { id: SymbolId::SetFilePointerEx, library: "kernel32.dll", name: "SetFilePointerEx" },
    SymbolEntry { id: SymbolId::GetFileSizeEx, library: "kernel32.dll", name: "GetFileSizeEx" },
    SymbolEntry { id: SymbolId::CreateDirectoryW, library: "kernel32.dll", name: "CreateDirectoryW" },
    SymbolEntry { id: SymbolId::FlushFileBuffers, library: "kernel32.dll", name: "FlushFileBuffers" },
    SymbolEntry { id: SymbolId::MsvcrtMalloc, library: "msvcrt.dll", name: "malloc" },
    SymbolEntry { id: SymbolId::MsvcrtCalloc, library: "msvcrt.dll", name: "calloc" },
    SymbolEntry { id: SymbolId::MsvcrtRealloc, library: "msvcrt.dll", name: "realloc" },
    SymbolEntry { id: SymbolId::MsvcrtFree, library: "msvcrt.dll", name: "free" },
    SymbolEntry { id: SymbolId::MsvcrtAlignedMalloc, library: "msvcrt.dll", name: "_aligned_malloc" },
    SymbolEntry { id: SymbolId::MsvcrtAlignedFree, library: "msvcrt.dll", name: "_aligned_free" },
    SymbolEntry { id: SymbolId::MsvcrtFopen, library: "msvcrt.dll", name: "fopen" },
    SymbolEntry { id: SymbolId::MsvcrtWfopen, library: "msvcrt.dll", name: "_wfopen" },
    SymbolEntry { id: SymbolId::MsvcrtFread, library: "msvcrt.dll", name: "fread" },
    SymbolEntry { id: SymbolId::MsvcrtFwrite, library: "msvcrt.dll", name: "fwrite" },
    SymbolEntry { id: SymbolId::MsvcrtFflush, library: "msvcrt.dll", name: "fflush" },
    SymbolEntry { id: SymbolId::MsvcrtFclose, library: "msvcrt.dll", name: "fclose" },
    SymbolEntry { id: SymbolId::MsvcrtFstat64, library: "msvcrt.dll", name: "_fstat64" },
    SymbolEntry { id: SymbolId::MsvcrtInitterm, library: "msvcrt.dll", name: "_initterm" },
    SymbolEntry { id: SymbolId::MsvcrtLock, library: "msvcrt.dll", name: "_lock" },
    SymbolEntry { id: SymbolId::MsvcrtUnlock, library: "msvcrt.dll", name: "_unlock" },
    SymbolEntry { id: SymbolId::MsvcrtErrno, library: "msvcrt.dll", name: "_errno" },
    SymbolEntry { id: SymbolId::MsvcrtWcsicmp, library: "msvcrt.dll", name: "_wcsicmp" },
    SymbolEntry { id: SymbolId::MsvcrtAbort, library: "msvcrt.dll", name: "abort" },
    SymbolEntry { id: SymbolId::CreateThread, library: "kernel32.dll", name: "CreateThread" },
    SymbolEntry { id: SymbolId::ExitThread, library: "kernel32.dll", name: "ExitThread" },
    SymbolEntry { id: SymbolId::GetExitCodeThread, library: "kernel32.dll", name: "GetExitCodeThread" },
    SymbolEntry { id: SymbolId::GetThreadId, library: "kernel32.dll", name: "GetThreadId" },
    SymbolEntry { id: SymbolId::GetCurrentThread, library: "kernel32.dll", name: "GetCurrentThread" },
    SymbolEntry { id: SymbolId::GetCurrentProcess, library: "kernel32.dll", name: "GetCurrentProcess" },
    SymbolEntry { id: SymbolId::DuplicateHandle, library: "kernel32.dll", name: "DuplicateHandle" },
    SymbolEntry { id: SymbolId::CreateEventA, library: "kernel32.dll", name: "CreateEventA" },
    SymbolEntry { id: SymbolId::CreateMutexW, library: "kernel32.dll", name: "CreateMutexW" },
    SymbolEntry { id: SymbolId::ReleaseMutex, library: "kernel32.dll", name: "ReleaseMutex" },
    SymbolEntry { id: SymbolId::CreateSemaphoreA, library: "kernel32.dll", name: "CreateSemaphoreA" },
    SymbolEntry { id: SymbolId::CreateSemaphoreW, library: "kernel32.dll", name: "CreateSemaphoreW" },
    SymbolEntry { id: SymbolId::ReleaseSemaphore, library: "kernel32.dll", name: "ReleaseSemaphore" },
    SymbolEntry { id: SymbolId::WaitForMultipleObjects, library: "kernel32.dll", name: "WaitForMultipleObjects" },
    SymbolEntry { id: SymbolId::InitializeCriticalSection, library: "kernel32.dll", name: "InitializeCriticalSection" },
    SymbolEntry { id: SymbolId::EnterCriticalSection, library: "kernel32.dll", name: "EnterCriticalSection" },
    SymbolEntry { id: SymbolId::LeaveCriticalSection, library: "kernel32.dll", name: "LeaveCriticalSection" },
    SymbolEntry { id: SymbolId::DeleteCriticalSection, library: "kernel32.dll", name: "DeleteCriticalSection" },
    SymbolEntry { id: SymbolId::InitializeSRWLock, library: "kernel32.dll", name: "InitializeSRWLock" },
    SymbolEntry { id: SymbolId::AcquireSRWLockExclusive, library: "kernel32.dll", name: "AcquireSRWLockExclusive" },
    SymbolEntry { id: SymbolId::ReleaseSRWLockExclusive, library: "kernel32.dll", name: "ReleaseSRWLockExclusive" },
    SymbolEntry { id: SymbolId::AcquireSRWLockShared, library: "kernel32.dll", name: "AcquireSRWLockShared" },
    SymbolEntry { id: SymbolId::ReleaseSRWLockShared, library: "kernel32.dll", name: "ReleaseSRWLockShared" },
    SymbolEntry { id: SymbolId::InitializeConditionVariable, library: "kernel32.dll", name: "InitializeConditionVariable" },
    SymbolEntry { id: SymbolId::SleepConditionVariableSRW, library: "kernel32.dll", name: "SleepConditionVariableSRW" },
    SymbolEntry { id: SymbolId::WakeConditionVariable, library: "kernel32.dll", name: "WakeConditionVariable" },
    SymbolEntry { id: SymbolId::WakeAllConditionVariable, library: "kernel32.dll", name: "WakeAllConditionVariable" },
    SymbolEntry { id: SymbolId::VirtualProtect, library: "kernel32.dll", name: "VirtualProtect" },
    SymbolEntry { id: SymbolId::VirtualQuery, library: "kernel32.dll", name: "VirtualQuery" },
];

/// WAVE_ONE_C_SYMBOLS - Daftar statis seluruh 104 simbol Milestone 0 + Wave 1A + Wave 1B + Wave 1C.
pub const WAVE_ONE_C_SYMBOLS: [SymbolEntry; 104] = [
    SymbolEntry { id: SymbolId::GetStdHandle, library: "kernel32.dll", name: "GetStdHandle" },
    SymbolEntry { id: SymbolId::WriteFile, library: "kernel32.dll", name: "WriteFile" },
    SymbolEntry { id: SymbolId::WriteConsoleW, library: "kernel32.dll", name: "WriteConsoleW" },
    SymbolEntry { id: SymbolId::GetFileType, library: "kernel32.dll", name: "GetFileType" },
    SymbolEntry { id: SymbolId::ExitProcess, library: "kernel32.dll", name: "ExitProcess" },
    SymbolEntry { id: SymbolId::GetCurrentProcessId, library: "kernel32.dll", name: "GetCurrentProcessId" },
    SymbolEntry { id: SymbolId::GetCurrentThreadId, library: "kernel32.dll", name: "GetCurrentThreadId" },
    SymbolEntry { id: SymbolId::GetLastError, library: "kernel32.dll", name: "GetLastError" },
    SymbolEntry { id: SymbolId::SetLastError, library: "kernel32.dll", name: "SetLastError" },
    SymbolEntry { id: SymbolId::GetProcessHeap, library: "kernel32.dll", name: "GetProcessHeap" },
    SymbolEntry { id: SymbolId::HeapAlloc, library: "kernel32.dll", name: "HeapAlloc" },
    SymbolEntry { id: SymbolId::HeapReAlloc, library: "kernel32.dll", name: "HeapReAlloc" },
    SymbolEntry { id: SymbolId::HeapFree, library: "kernel32.dll", name: "HeapFree" },
    SymbolEntry { id: SymbolId::VirtualAlloc, library: "kernel32.dll", name: "VirtualAlloc" },
    SymbolEntry { id: SymbolId::VirtualFree, library: "kernel32.dll", name: "VirtualFree" },
    SymbolEntry { id: SymbolId::TlsAlloc, library: "kernel32.dll", name: "TlsAlloc" },
    SymbolEntry { id: SymbolId::TlsGetValue, library: "kernel32.dll", name: "TlsGetValue" },
    SymbolEntry { id: SymbolId::TlsSetValue, library: "kernel32.dll", name: "TlsSetValue" },
    SymbolEntry { id: SymbolId::TlsFree, library: "kernel32.dll", name: "TlsFree" },
    SymbolEntry { id: SymbolId::CreateEventW, library: "kernel32.dll", name: "CreateEventW" },
    SymbolEntry { id: SymbolId::SetEvent, library: "kernel32.dll", name: "SetEvent" },
    SymbolEntry { id: SymbolId::ResetEvent, library: "kernel32.dll", name: "ResetEvent" },
    SymbolEntry { id: SymbolId::WaitForSingleObject, library: "kernel32.dll", name: "WaitForSingleObject" },
    SymbolEntry { id: SymbolId::CloseHandle, library: "kernel32.dll", name: "CloseHandle" },
    SymbolEntry { id: SymbolId::LoadLibraryA, library: "kernel32.dll", name: "LoadLibraryA" },
    SymbolEntry { id: SymbolId::LoadLibraryW, library: "kernel32.dll", name: "LoadLibraryW" },
    SymbolEntry { id: SymbolId::FreeLibrary, library: "kernel32.dll", name: "FreeLibrary" },
    SymbolEntry { id: SymbolId::GetModuleHandleA, library: "kernel32.dll", name: "GetModuleHandleA" },
    SymbolEntry { id: SymbolId::GetModuleHandleW, library: "kernel32.dll", name: "GetModuleHandleW" },
    SymbolEntry { id: SymbolId::GetModuleHandleExA, library: "kernel32.dll", name: "GetModuleHandleExA" },
    SymbolEntry { id: SymbolId::GetModuleHandleExW, library: "kernel32.dll", name: "GetModuleHandleExW" },
    SymbolEntry { id: SymbolId::GetProcAddress, library: "kernel32.dll", name: "GetProcAddress" },
    SymbolEntry { id: SymbolId::GetModuleFileNameW, library: "kernel32.dll", name: "GetModuleFileNameW" },
    SymbolEntry { id: SymbolId::FlsAlloc, library: "kernel32.dll", name: "FlsAlloc" },
    SymbolEntry { id: SymbolId::FlsGetValue, library: "kernel32.dll", name: "FlsGetValue" },
    SymbolEntry { id: SymbolId::FlsSetValue, library: "kernel32.dll", name: "FlsSetValue" },
    SymbolEntry { id: SymbolId::FlsFree, library: "kernel32.dll", name: "FlsFree" },
    SymbolEntry { id: SymbolId::QueryPerformanceCounter, library: "kernel32.dll", name: "QueryPerformanceCounter" },
    SymbolEntry { id: SymbolId::QueryPerformanceFrequency, library: "kernel32.dll", name: "QueryPerformanceFrequency" },
    SymbolEntry { id: SymbolId::Sleep, library: "kernel32.dll", name: "Sleep" },
    SymbolEntry { id: SymbolId::GetTickCount64, library: "kernel32.dll", name: "GetTickCount64" },
    SymbolEntry { id: SymbolId::GetEnvironmentVariableW, library: "kernel32.dll", name: "GetEnvironmentVariableW" },
    SymbolEntry { id: SymbolId::MultiByteToWideChar, library: "kernel32.dll", name: "MultiByteToWideChar" },
    SymbolEntry { id: SymbolId::CreateFileA, library: "kernel32.dll", name: "CreateFileA" },
    SymbolEntry { id: SymbolId::CreateFileW, library: "kernel32.dll", name: "CreateFileW" },
    SymbolEntry { id: SymbolId::ReadFile, library: "kernel32.dll", name: "ReadFile" },
    SymbolEntry { id: SymbolId::SetFilePointerEx, library: "kernel32.dll", name: "SetFilePointerEx" },
    SymbolEntry { id: SymbolId::GetFileSizeEx, library: "kernel32.dll", name: "GetFileSizeEx" },
    SymbolEntry { id: SymbolId::CreateDirectoryW, library: "kernel32.dll", name: "CreateDirectoryW" },
    SymbolEntry { id: SymbolId::FlushFileBuffers, library: "kernel32.dll", name: "FlushFileBuffers" },
    SymbolEntry { id: SymbolId::MsvcrtMalloc, library: "msvcrt.dll", name: "malloc" },
    SymbolEntry { id: SymbolId::MsvcrtCalloc, library: "msvcrt.dll", name: "calloc" },
    SymbolEntry { id: SymbolId::MsvcrtRealloc, library: "msvcrt.dll", name: "realloc" },
    SymbolEntry { id: SymbolId::MsvcrtFree, library: "msvcrt.dll", name: "free" },
    SymbolEntry { id: SymbolId::MsvcrtAlignedMalloc, library: "msvcrt.dll", name: "_aligned_malloc" },
    SymbolEntry { id: SymbolId::MsvcrtAlignedFree, library: "msvcrt.dll", name: "_aligned_free" },
    SymbolEntry { id: SymbolId::MsvcrtFopen, library: "msvcrt.dll", name: "fopen" },
    SymbolEntry { id: SymbolId::MsvcrtWfopen, library: "msvcrt.dll", name: "_wfopen" },
    SymbolEntry { id: SymbolId::MsvcrtFread, library: "msvcrt.dll", name: "fread" },
    SymbolEntry { id: SymbolId::MsvcrtFwrite, library: "msvcrt.dll", name: "fwrite" },
    SymbolEntry { id: SymbolId::MsvcrtFflush, library: "msvcrt.dll", name: "fflush" },
    SymbolEntry { id: SymbolId::MsvcrtFclose, library: "msvcrt.dll", name: "fclose" },
    SymbolEntry { id: SymbolId::MsvcrtFstat64, library: "msvcrt.dll", name: "_fstat64" },
    SymbolEntry { id: SymbolId::MsvcrtInitterm, library: "msvcrt.dll", name: "_initterm" },
    SymbolEntry { id: SymbolId::MsvcrtLock, library: "msvcrt.dll", name: "_lock" },
    SymbolEntry { id: SymbolId::MsvcrtUnlock, library: "msvcrt.dll", name: "_unlock" },
    SymbolEntry { id: SymbolId::MsvcrtErrno, library: "msvcrt.dll", name: "_errno" },
    SymbolEntry { id: SymbolId::MsvcrtWcsicmp, library: "msvcrt.dll", name: "_wcsicmp" },
    SymbolEntry { id: SymbolId::MsvcrtAbort, library: "msvcrt.dll", name: "abort" },
    SymbolEntry { id: SymbolId::CreateThread, library: "kernel32.dll", name: "CreateThread" },
    SymbolEntry { id: SymbolId::ExitThread, library: "kernel32.dll", name: "ExitThread" },
    SymbolEntry { id: SymbolId::GetExitCodeThread, library: "kernel32.dll", name: "GetExitCodeThread" },
    SymbolEntry { id: SymbolId::GetThreadId, library: "kernel32.dll", name: "GetThreadId" },
    SymbolEntry { id: SymbolId::GetCurrentThread, library: "kernel32.dll", name: "GetCurrentThread" },
    SymbolEntry { id: SymbolId::GetCurrentProcess, library: "kernel32.dll", name: "GetCurrentProcess" },
    SymbolEntry { id: SymbolId::DuplicateHandle, library: "kernel32.dll", name: "DuplicateHandle" },
    SymbolEntry { id: SymbolId::CreateEventA, library: "kernel32.dll", name: "CreateEventA" },
    SymbolEntry { id: SymbolId::CreateMutexW, library: "kernel32.dll", name: "CreateMutexW" },
    SymbolEntry { id: SymbolId::ReleaseMutex, library: "kernel32.dll", name: "ReleaseMutex" },
    SymbolEntry { id: SymbolId::CreateSemaphoreA, library: "kernel32.dll", name: "CreateSemaphoreA" },
    SymbolEntry { id: SymbolId::CreateSemaphoreW, library: "kernel32.dll", name: "CreateSemaphoreW" },
    SymbolEntry { id: SymbolId::ReleaseSemaphore, library: "kernel32.dll", name: "ReleaseSemaphore" },
    SymbolEntry { id: SymbolId::WaitForMultipleObjects, library: "kernel32.dll", name: "WaitForMultipleObjects" },
    SymbolEntry { id: SymbolId::InitializeCriticalSection, library: "kernel32.dll", name: "InitializeCriticalSection" },
    SymbolEntry { id: SymbolId::EnterCriticalSection, library: "kernel32.dll", name: "EnterCriticalSection" },
    SymbolEntry { id: SymbolId::LeaveCriticalSection, library: "kernel32.dll", name: "LeaveCriticalSection" },
    SymbolEntry { id: SymbolId::DeleteCriticalSection, library: "kernel32.dll", name: "DeleteCriticalSection" },
    SymbolEntry { id: SymbolId::InitializeSRWLock, library: "kernel32.dll", name: "InitializeSRWLock" },
    SymbolEntry { id: SymbolId::AcquireSRWLockExclusive, library: "kernel32.dll", name: "AcquireSRWLockExclusive" },
    SymbolEntry { id: SymbolId::ReleaseSRWLockExclusive, library: "kernel32.dll", name: "ReleaseSRWLockExclusive" },
    SymbolEntry { id: SymbolId::AcquireSRWLockShared, library: "kernel32.dll", name: "AcquireSRWLockShared" },
    SymbolEntry { id: SymbolId::ReleaseSRWLockShared, library: "kernel32.dll", name: "ReleaseSRWLockShared" },
    SymbolEntry { id: SymbolId::InitializeConditionVariable, library: "kernel32.dll", name: "InitializeConditionVariable" },
    SymbolEntry { id: SymbolId::SleepConditionVariableSRW, library: "kernel32.dll", name: "SleepConditionVariableSRW" },
    SymbolEntry { id: SymbolId::WakeConditionVariable, library: "kernel32.dll", name: "WakeConditionVariable" },
    SymbolEntry { id: SymbolId::WakeAllConditionVariable, library: "kernel32.dll", name: "WakeAllConditionVariable" },
    SymbolEntry { id: SymbolId::VirtualProtect, library: "kernel32.dll", name: "VirtualProtect" },
    SymbolEntry { id: SymbolId::VirtualQuery, library: "kernel32.dll", name: "VirtualQuery" },
    SymbolEntry { id: SymbolId::RtlLookupFunctionEntry, library: "kernel32.dll", name: "RtlLookupFunctionEntry" },
    SymbolEntry { id: SymbolId::RtlVirtualUnwind, library: "kernel32.dll", name: "RtlVirtualUnwind" },
    SymbolEntry { id: SymbolId::RtlCaptureContext, library: "kernel32.dll", name: "RtlCaptureContext" },
    SymbolEntry { id: SymbolId::AddVectoredExceptionHandler, library: "kernel32.dll", name: "AddVectoredExceptionHandler" },
    SymbolEntry { id: SymbolId::RemoveVectoredExceptionHandler, library: "kernel32.dll", name: "RemoveVectoredExceptionHandler" },
    SymbolEntry { id: SymbolId::RaiseException, library: "kernel32.dll", name: "RaiseException" },
];

/// WAVE_TWO_A_SYMBOLS - Daftar statis seluruh 195 simbol Milestone 0 + Wave 1 + Wave 2A.
pub const WAVE_TWO_A_SYMBOLS: [SymbolEntry; 195] = [
    SymbolEntry { id: SymbolId::GetStdHandle, library: "kernel32.dll", name: "GetStdHandle" },
    SymbolEntry { id: SymbolId::WriteFile, library: "kernel32.dll", name: "WriteFile" },
    SymbolEntry { id: SymbolId::WriteConsoleW, library: "kernel32.dll", name: "WriteConsoleW" },
    SymbolEntry { id: SymbolId::GetFileType, library: "kernel32.dll", name: "GetFileType" },
    SymbolEntry { id: SymbolId::ExitProcess, library: "kernel32.dll", name: "ExitProcess" },
    SymbolEntry { id: SymbolId::GetCurrentProcessId, library: "kernel32.dll", name: "GetCurrentProcessId" },
    SymbolEntry { id: SymbolId::GetCurrentThreadId, library: "kernel32.dll", name: "GetCurrentThreadId" },
    SymbolEntry { id: SymbolId::GetLastError, library: "kernel32.dll", name: "GetLastError" },
    SymbolEntry { id: SymbolId::SetLastError, library: "kernel32.dll", name: "SetLastError" },
    SymbolEntry { id: SymbolId::GetProcessHeap, library: "kernel32.dll", name: "GetProcessHeap" },
    SymbolEntry { id: SymbolId::HeapAlloc, library: "kernel32.dll", name: "HeapAlloc" },
    SymbolEntry { id: SymbolId::HeapReAlloc, library: "kernel32.dll", name: "HeapReAlloc" },
    SymbolEntry { id: SymbolId::HeapFree, library: "kernel32.dll", name: "HeapFree" },
    SymbolEntry { id: SymbolId::VirtualAlloc, library: "kernel32.dll", name: "VirtualAlloc" },
    SymbolEntry { id: SymbolId::VirtualFree, library: "kernel32.dll", name: "VirtualFree" },
    SymbolEntry { id: SymbolId::TlsAlloc, library: "kernel32.dll", name: "TlsAlloc" },
    SymbolEntry { id: SymbolId::TlsGetValue, library: "kernel32.dll", name: "TlsGetValue" },
    SymbolEntry { id: SymbolId::TlsSetValue, library: "kernel32.dll", name: "TlsSetValue" },
    SymbolEntry { id: SymbolId::TlsFree, library: "kernel32.dll", name: "TlsFree" },
    SymbolEntry { id: SymbolId::CreateEventW, library: "kernel32.dll", name: "CreateEventW" },
    SymbolEntry { id: SymbolId::SetEvent, library: "kernel32.dll", name: "SetEvent" },
    SymbolEntry { id: SymbolId::ResetEvent, library: "kernel32.dll", name: "ResetEvent" },
    SymbolEntry { id: SymbolId::WaitForSingleObject, library: "kernel32.dll", name: "WaitForSingleObject" },
    SymbolEntry { id: SymbolId::CloseHandle, library: "kernel32.dll", name: "CloseHandle" },
    SymbolEntry { id: SymbolId::LoadLibraryA, library: "kernel32.dll", name: "LoadLibraryA" },
    SymbolEntry { id: SymbolId::LoadLibraryW, library: "kernel32.dll", name: "LoadLibraryW" },
    SymbolEntry { id: SymbolId::FreeLibrary, library: "kernel32.dll", name: "FreeLibrary" },
    SymbolEntry { id: SymbolId::GetModuleHandleA, library: "kernel32.dll", name: "GetModuleHandleA" },
    SymbolEntry { id: SymbolId::GetModuleHandleW, library: "kernel32.dll", name: "GetModuleHandleW" },
    SymbolEntry { id: SymbolId::GetModuleHandleExA, library: "kernel32.dll", name: "GetModuleHandleExA" },
    SymbolEntry { id: SymbolId::GetModuleHandleExW, library: "kernel32.dll", name: "GetModuleHandleExW" },
    SymbolEntry { id: SymbolId::GetProcAddress, library: "kernel32.dll", name: "GetProcAddress" },
    SymbolEntry { id: SymbolId::GetModuleFileNameW, library: "kernel32.dll", name: "GetModuleFileNameW" },
    SymbolEntry { id: SymbolId::FlsAlloc, library: "kernel32.dll", name: "FlsAlloc" },
    SymbolEntry { id: SymbolId::FlsGetValue, library: "kernel32.dll", name: "FlsGetValue" },
    SymbolEntry { id: SymbolId::FlsSetValue, library: "kernel32.dll", name: "FlsSetValue" },
    SymbolEntry { id: SymbolId::FlsFree, library: "kernel32.dll", name: "FlsFree" },
    SymbolEntry { id: SymbolId::QueryPerformanceCounter, library: "kernel32.dll", name: "QueryPerformanceCounter" },
    SymbolEntry { id: SymbolId::QueryPerformanceFrequency, library: "kernel32.dll", name: "QueryPerformanceFrequency" },
    SymbolEntry { id: SymbolId::Sleep, library: "kernel32.dll", name: "Sleep" },
    SymbolEntry { id: SymbolId::GetTickCount64, library: "kernel32.dll", name: "GetTickCount64" },
    SymbolEntry { id: SymbolId::GetEnvironmentVariableW, library: "kernel32.dll", name: "GetEnvironmentVariableW" },
    SymbolEntry { id: SymbolId::MultiByteToWideChar, library: "kernel32.dll", name: "MultiByteToWideChar" },
    SymbolEntry { id: SymbolId::CreateFileA, library: "kernel32.dll", name: "CreateFileA" },
    SymbolEntry { id: SymbolId::CreateFileW, library: "kernel32.dll", name: "CreateFileW" },
    SymbolEntry { id: SymbolId::ReadFile, library: "kernel32.dll", name: "ReadFile" },
    SymbolEntry { id: SymbolId::SetFilePointerEx, library: "kernel32.dll", name: "SetFilePointerEx" },
    SymbolEntry { id: SymbolId::GetFileSizeEx, library: "kernel32.dll", name: "GetFileSizeEx" },
    SymbolEntry { id: SymbolId::CreateDirectoryW, library: "kernel32.dll", name: "CreateDirectoryW" },
    SymbolEntry { id: SymbolId::FlushFileBuffers, library: "kernel32.dll", name: "FlushFileBuffers" },
    SymbolEntry { id: SymbolId::MsvcrtMalloc, library: "msvcrt.dll", name: "malloc" },
    SymbolEntry { id: SymbolId::MsvcrtCalloc, library: "msvcrt.dll", name: "calloc" },
    SymbolEntry { id: SymbolId::MsvcrtRealloc, library: "msvcrt.dll", name: "realloc" },
    SymbolEntry { id: SymbolId::MsvcrtFree, library: "msvcrt.dll", name: "free" },
    SymbolEntry { id: SymbolId::MsvcrtAlignedMalloc, library: "msvcrt.dll", name: "_aligned_malloc" },
    SymbolEntry { id: SymbolId::MsvcrtAlignedFree, library: "msvcrt.dll", name: "_aligned_free" },
    SymbolEntry { id: SymbolId::MsvcrtFopen, library: "msvcrt.dll", name: "fopen" },
    SymbolEntry { id: SymbolId::MsvcrtWfopen, library: "msvcrt.dll", name: "_wfopen" },
    SymbolEntry { id: SymbolId::MsvcrtFread, library: "msvcrt.dll", name: "fread" },
    SymbolEntry { id: SymbolId::MsvcrtFwrite, library: "msvcrt.dll", name: "fwrite" },
    SymbolEntry { id: SymbolId::MsvcrtFflush, library: "msvcrt.dll", name: "fflush" },
    SymbolEntry { id: SymbolId::MsvcrtFclose, library: "msvcrt.dll", name: "fclose" },
    SymbolEntry { id: SymbolId::MsvcrtFstat64, library: "msvcrt.dll", name: "_fstat64" },
    SymbolEntry { id: SymbolId::MsvcrtInitterm, library: "msvcrt.dll", name: "_initterm" },
    SymbolEntry { id: SymbolId::MsvcrtLock, library: "msvcrt.dll", name: "_lock" },
    SymbolEntry { id: SymbolId::MsvcrtUnlock, library: "msvcrt.dll", name: "_unlock" },
    SymbolEntry { id: SymbolId::MsvcrtErrno, library: "msvcrt.dll", name: "_errno" },
    SymbolEntry { id: SymbolId::MsvcrtWcsicmp, library: "msvcrt.dll", name: "_wcsicmp" },
    SymbolEntry { id: SymbolId::MsvcrtAbort, library: "msvcrt.dll", name: "abort" },
    SymbolEntry { id: SymbolId::CreateThread, library: "kernel32.dll", name: "CreateThread" },
    SymbolEntry { id: SymbolId::ExitThread, library: "kernel32.dll", name: "ExitThread" },
    SymbolEntry { id: SymbolId::GetExitCodeThread, library: "kernel32.dll", name: "GetExitCodeThread" },
    SymbolEntry { id: SymbolId::GetThreadId, library: "kernel32.dll", name: "GetThreadId" },
    SymbolEntry { id: SymbolId::GetCurrentThread, library: "kernel32.dll", name: "GetCurrentThread" },
    SymbolEntry { id: SymbolId::GetCurrentProcess, library: "kernel32.dll", name: "GetCurrentProcess" },
    SymbolEntry { id: SymbolId::DuplicateHandle, library: "kernel32.dll", name: "DuplicateHandle" },
    SymbolEntry { id: SymbolId::CreateEventA, library: "kernel32.dll", name: "CreateEventA" },
    SymbolEntry { id: SymbolId::CreateMutexW, library: "kernel32.dll", name: "CreateMutexW" },
    SymbolEntry { id: SymbolId::ReleaseMutex, library: "kernel32.dll", name: "ReleaseMutex" },
    SymbolEntry { id: SymbolId::CreateSemaphoreA, library: "kernel32.dll", name: "CreateSemaphoreA" },
    SymbolEntry { id: SymbolId::CreateSemaphoreW, library: "kernel32.dll", name: "CreateSemaphoreW" },
    SymbolEntry { id: SymbolId::ReleaseSemaphore, library: "kernel32.dll", name: "ReleaseSemaphore" },
    SymbolEntry { id: SymbolId::WaitForMultipleObjects, library: "kernel32.dll", name: "WaitForMultipleObjects" },
    SymbolEntry { id: SymbolId::InitializeCriticalSection, library: "kernel32.dll", name: "InitializeCriticalSection" },
    SymbolEntry { id: SymbolId::EnterCriticalSection, library: "kernel32.dll", name: "EnterCriticalSection" },
    SymbolEntry { id: SymbolId::LeaveCriticalSection, library: "kernel32.dll", name: "LeaveCriticalSection" },
    SymbolEntry { id: SymbolId::DeleteCriticalSection, library: "kernel32.dll", name: "DeleteCriticalSection" },
    SymbolEntry { id: SymbolId::InitializeSRWLock, library: "kernel32.dll", name: "InitializeSRWLock" },
    SymbolEntry { id: SymbolId::AcquireSRWLockExclusive, library: "kernel32.dll", name: "AcquireSRWLockExclusive" },
    SymbolEntry { id: SymbolId::ReleaseSRWLockExclusive, library: "kernel32.dll", name: "ReleaseSRWLockExclusive" },
    SymbolEntry { id: SymbolId::AcquireSRWLockShared, library: "kernel32.dll", name: "AcquireSRWLockShared" },
    SymbolEntry { id: SymbolId::ReleaseSRWLockShared, library: "kernel32.dll", name: "ReleaseSRWLockShared" },
    SymbolEntry { id: SymbolId::InitializeConditionVariable, library: "kernel32.dll", name: "InitializeConditionVariable" },
    SymbolEntry { id: SymbolId::SleepConditionVariableSRW, library: "kernel32.dll", name: "SleepConditionVariableSRW" },
    SymbolEntry { id: SymbolId::WakeConditionVariable, library: "kernel32.dll", name: "WakeConditionVariable" },
    SymbolEntry { id: SymbolId::WakeAllConditionVariable, library: "kernel32.dll", name: "WakeAllConditionVariable" },
    SymbolEntry { id: SymbolId::VirtualProtect, library: "kernel32.dll", name: "VirtualProtect" },
    SymbolEntry { id: SymbolId::VirtualQuery, library: "kernel32.dll", name: "VirtualQuery" },
    SymbolEntry { id: SymbolId::RtlLookupFunctionEntry, library: "kernel32.dll", name: "RtlLookupFunctionEntry" },
    SymbolEntry { id: SymbolId::RtlVirtualUnwind, library: "kernel32.dll", name: "RtlVirtualUnwind" },
    SymbolEntry { id: SymbolId::RtlCaptureContext, library: "kernel32.dll", name: "RtlCaptureContext" },
    SymbolEntry { id: SymbolId::AddVectoredExceptionHandler, library: "kernel32.dll", name: "AddVectoredExceptionHandler" },
    SymbolEntry { id: SymbolId::RemoveVectoredExceptionHandler, library: "kernel32.dll", name: "RemoveVectoredExceptionHandler" },
    SymbolEntry { id: SymbolId::RaiseException, library: "kernel32.dll", name: "RaiseException" },
    // Wave 2A: KERNEL32.dll (21)
    SymbolEntry { id: SymbolId::DeleteFileW, library: "kernel32.dll", name: "DeleteFileW" },
    SymbolEntry { id: SymbolId::DeviceIoControl, library: "kernel32.dll", name: "DeviceIoControl" },
    SymbolEntry { id: SymbolId::FormatMessageA, library: "kernel32.dll", name: "FormatMessageA" },
    SymbolEntry { id: SymbolId::GetModuleFileNameA, library: "kernel32.dll", name: "GetModuleFileNameA" },
    SymbolEntry { id: SymbolId::GetSystemDirectoryA, library: "kernel32.dll", name: "GetSystemDirectoryA" },
    SymbolEntry { id: SymbolId::GetSystemInfo, library: "kernel32.dll", name: "GetSystemInfo" },
    SymbolEntry { id: SymbolId::GetSystemTimeAsFileTime, library: "kernel32.dll", name: "GetSystemTimeAsFileTime" },
    SymbolEntry { id: SymbolId::GetTempFileNameW, library: "kernel32.dll", name: "GetTempFileNameW" },
    SymbolEntry { id: SymbolId::GetTempPathW, library: "kernel32.dll", name: "GetTempPathW" },
    SymbolEntry { id: SymbolId::GetTimeZoneInformation, library: "kernel32.dll", name: "GetTimeZoneInformation" },
    SymbolEntry { id: SymbolId::IsDBCSLeadByteEx, library: "kernel32.dll", name: "IsDBCSLeadByteEx" },
    SymbolEntry { id: SymbolId::LocalFree, library: "kernel32.dll", name: "LocalFree" },
    SymbolEntry { id: SymbolId::ProcessIdToSessionId, library: "kernel32.dll", name: "ProcessIdToSessionId" },
    SymbolEntry { id: SymbolId::ResumeThread, library: "kernel32.dll", name: "ResumeThread" },
    SymbolEntry { id: SymbolId::RtlUnwindEx, library: "kernel32.dll", name: "RtlUnwindEx" },
    SymbolEntry { id: SymbolId::SetThreadPriority, library: "kernel32.dll", name: "SetThreadPriority" },
    SymbolEntry { id: SymbolId::SleepConditionVariableCS, library: "kernel32.dll", name: "SleepConditionVariableCS" },
    SymbolEntry { id: SymbolId::SwitchToThread, library: "kernel32.dll", name: "SwitchToThread" },
    SymbolEntry { id: SymbolId::TryEnterCriticalSection, library: "kernel32.dll", name: "TryEnterCriticalSection" },
    SymbolEntry { id: SymbolId::WaitForSingleObjectEx, library: "kernel32.dll", name: "WaitForSingleObjectEx" },
    SymbolEntry { id: SymbolId::WideCharToMultiByte, library: "kernel32.dll", name: "WideCharToMultiByte" },
    // Wave 2A: msvcrt.dll (57)
    SymbolEntry { id: SymbolId::MsvcrtLcCodepageFunc, library: "msvcrt.dll", name: "___lc_codepage_func" },
    SymbolEntry { id: SymbolId::MsvcrtMbCurMaxFunc, library: "msvcrt.dll", name: "___mb_cur_max_func" },
    SymbolEntry { id: SymbolId::MsvcrtIobFunc, library: "msvcrt.dll", name: "__iob_func" },
    SymbolEntry { id: SymbolId::MsvcrtSetusermatherr, library: "msvcrt.dll", name: "__setusermatherr" },
    SymbolEntry { id: SymbolId::MsvcrtAmsgExit, library: "msvcrt.dll", name: "_amsg_exit" },
    SymbolEntry { id: SymbolId::MsvcrtFdopen, library: "msvcrt.dll", name: "_fdopen" },
    SymbolEntry { id: SymbolId::MsvcrtFilelengthi64, library: "msvcrt.dll", name: "_filelengthi64" },
    SymbolEntry { id: SymbolId::MsvcrtFileno, library: "msvcrt.dll", name: "_fileno" },
    SymbolEntry { id: SymbolId::MsvcrtGetOsfhandle, library: "msvcrt.dll", name: "_get_osfhandle" },
    SymbolEntry { id: SymbolId::MsvcrtLseeki64, library: "msvcrt.dll", name: "_lseeki64" },
    SymbolEntry { id: SymbolId::MsvcrtRead, library: "msvcrt.dll", name: "_read" },
    SymbolEntry { id: SymbolId::MsvcrtStrtoui64, library: "msvcrt.dll", name: "_strtoui64" },
    SymbolEntry { id: SymbolId::MsvcrtWfopenS, library: "msvcrt.dll", name: "_wfopen_s" },
    SymbolEntry { id: SymbolId::MsvcrtWrite, library: "msvcrt.dll", name: "_write" },
    SymbolEntry { id: SymbolId::MsvcrtFgetpos, library: "msvcrt.dll", name: "fgetpos" },
    SymbolEntry { id: SymbolId::MsvcrtFputc, library: "msvcrt.dll", name: "fputc" },
    SymbolEntry { id: SymbolId::MsvcrtFputs, library: "msvcrt.dll", name: "fputs" },
    SymbolEntry { id: SymbolId::MsvcrtFputwc, library: "msvcrt.dll", name: "fputwc" },
    SymbolEntry { id: SymbolId::MsvcrtFseek, library: "msvcrt.dll", name: "fseek" },
    SymbolEntry { id: SymbolId::MsvcrtFsetpos, library: "msvcrt.dll", name: "fsetpos" },
    SymbolEntry { id: SymbolId::MsvcrtFtell, library: "msvcrt.dll", name: "ftell" },
    SymbolEntry { id: SymbolId::MsvcrtFwprintf, library: "msvcrt.dll", name: "fwprintf" },
    SymbolEntry { id: SymbolId::MsvcrtGetc, library: "msvcrt.dll", name: "getc" },
    SymbolEntry { id: SymbolId::MsvcrtGetenv, library: "msvcrt.dll", name: "getenv" },
    SymbolEntry { id: SymbolId::MsvcrtGetwc, library: "msvcrt.dll", name: "getwc" },
    SymbolEntry { id: SymbolId::MsvcrtIswctype, library: "msvcrt.dll", name: "iswctype" },
    SymbolEntry { id: SymbolId::MsvcrtLdexp, library: "msvcrt.dll", name: "ldexp" },
    SymbolEntry { id: SymbolId::MsvcrtLocaleconv, library: "msvcrt.dll", name: "localeconv" },
    SymbolEntry { id: SymbolId::MsvcrtMemchr, library: "msvcrt.dll", name: "memchr" },
    SymbolEntry { id: SymbolId::MsvcrtMemcmp, library: "msvcrt.dll", name: "memcmp" },
    SymbolEntry { id: SymbolId::MsvcrtMemcpy, library: "msvcrt.dll", name: "memcpy" },
    SymbolEntry { id: SymbolId::MsvcrtMemmove, library: "msvcrt.dll", name: "memmove" },
    SymbolEntry { id: SymbolId::MsvcrtMemset, library: "msvcrt.dll", name: "memset" },
    SymbolEntry { id: SymbolId::MsvcrtPutc, library: "msvcrt.dll", name: "putc" },
    SymbolEntry { id: SymbolId::MsvcrtPutwc, library: "msvcrt.dll", name: "putwc" },
    SymbolEntry { id: SymbolId::MsvcrtSetlocale, library: "msvcrt.dll", name: "setlocale" },
    SymbolEntry { id: SymbolId::MsvcrtSetvbuf, library: "msvcrt.dll", name: "setvbuf" },
    SymbolEntry { id: SymbolId::MsvcrtStrchr, library: "msvcrt.dll", name: "strchr" },
    SymbolEntry { id: SymbolId::MsvcrtStrcmp, library: "msvcrt.dll", name: "strcmp" },
    SymbolEntry { id: SymbolId::MsvcrtStrcoll, library: "msvcrt.dll", name: "strcoll" },
    SymbolEntry { id: SymbolId::MsvcrtStrerror, library: "msvcrt.dll", name: "strerror" },
    SymbolEntry { id: SymbolId::MsvcrtStrftime, library: "msvcrt.dll", name: "strftime" },
    SymbolEntry { id: SymbolId::MsvcrtStrlen, library: "msvcrt.dll", name: "strlen" },
    SymbolEntry { id: SymbolId::MsvcrtStrncmp, library: "msvcrt.dll", name: "strncmp" },
    SymbolEntry { id: SymbolId::MsvcrtStrncpy, library: "msvcrt.dll", name: "strncpy" },
    SymbolEntry { id: SymbolId::MsvcrtStrtoul, library: "msvcrt.dll", name: "strtoul" },
    SymbolEntry { id: SymbolId::MsvcrtStrxfrm, library: "msvcrt.dll", name: "strxfrm" },
    SymbolEntry { id: SymbolId::MsvcrtTowlower, library: "msvcrt.dll", name: "towlower" },
    SymbolEntry { id: SymbolId::MsvcrtTowupper, library: "msvcrt.dll", name: "towupper" },
    SymbolEntry { id: SymbolId::MsvcrtUngetc, library: "msvcrt.dll", name: "ungetc" },
    SymbolEntry { id: SymbolId::MsvcrtUngetwc, library: "msvcrt.dll", name: "ungetwc" },
    SymbolEntry { id: SymbolId::MsvcrtVfprintf, library: "msvcrt.dll", name: "vfprintf" },
    SymbolEntry { id: SymbolId::MsvcrtWcscmp, library: "msvcrt.dll", name: "wcscmp" },
    SymbolEntry { id: SymbolId::MsvcrtWcscoll, library: "msvcrt.dll", name: "wcscoll" },
    SymbolEntry { id: SymbolId::MsvcrtWcsftime, library: "msvcrt.dll", name: "wcsftime" },
    SymbolEntry { id: SymbolId::MsvcrtWcslen, library: "msvcrt.dll", name: "wcslen" },
    SymbolEntry { id: SymbolId::MsvcrtWcsxfrm, library: "msvcrt.dll", name: "wcsxfrm" },
    // Wave 2A: ADVAPI32.dll (6)
    SymbolEntry { id: SymbolId::AllocateLocallyUniqueId, library: "advapi32.dll", name: "AllocateLocallyUniqueId" },
    SymbolEntry { id: SymbolId::RegCloseKey, library: "advapi32.dll", name: "RegCloseKey" },
    SymbolEntry { id: SymbolId::RegNotifyChangeKeyValue, library: "advapi32.dll", name: "RegNotifyChangeKeyValue" },
    SymbolEntry { id: SymbolId::RegOpenKeyExA, library: "advapi32.dll", name: "RegOpenKeyExA" },
    SymbolEntry { id: SymbolId::RegQueryValueExA, library: "advapi32.dll", name: "RegQueryValueExA" },
    SymbolEntry { id: SymbolId::RegQueryValueExW, library: "advapi32.dll", name: "RegQueryValueExW" },
    // Wave 2A: SETUPAPI.dll (4)
    SymbolEntry { id: SymbolId::SetupDiEnumDeviceInterfaces, library: "setupapi.dll", name: "SetupDiEnumDeviceInterfaces" },
    SymbolEntry { id: SymbolId::SetupDiGetClassDevsW, library: "setupapi.dll", name: "SetupDiGetClassDevsW" },
    SymbolEntry { id: SymbolId::SetupDiGetDeviceInterfaceDetailW, library: "setupapi.dll", name: "SetupDiGetDeviceInterfaceDetailW" },
    SymbolEntry { id: SymbolId::SetupDiOpenDevRegKey, library: "setupapi.dll", name: "SetupDiOpenDevRegKey" },
    // Wave 2A: VERSION.dll (3)
    SymbolEntry { id: SymbolId::GetFileVersionInfoA, library: "version.dll", name: "GetFileVersionInfoA" },
    SymbolEntry { id: SymbolId::GetFileVersionInfoSizeA, library: "version.dll", name: "GetFileVersionInfoSizeA" },
    SymbolEntry { id: SymbolId::VerQueryValueA, library: "version.dll", name: "VerQueryValueA" },
];

const WAVE_TWO_B_GRAPHICS_SYMBOLS: [SymbolEntry; 46] = [
    // USER32.dll (25)
    SymbolEntry { id: SymbolId::AdjustWindowRectEx, library: "user32.dll", name: "AdjustWindowRectEx" },
    SymbolEntry { id: SymbolId::ChangeDisplaySettingsExW, library: "user32.dll", name: "ChangeDisplaySettingsExW" },
    SymbolEntry { id: SymbolId::CreateWindowExW, library: "user32.dll", name: "CreateWindowExW" },
    SymbolEntry { id: SymbolId::DefWindowProcW, library: "user32.dll", name: "DefWindowProcW" },
    SymbolEntry { id: SymbolId::DestroyWindow, library: "user32.dll", name: "DestroyWindow" },
    SymbolEntry { id: SymbolId::DisplayConfigGetDeviceInfo, library: "user32.dll", name: "DisplayConfigGetDeviceInfo" },
    SymbolEntry { id: SymbolId::EnumDisplayMonitors, library: "user32.dll", name: "EnumDisplayMonitors" },
    SymbolEntry { id: SymbolId::EnumDisplaySettingsW, library: "user32.dll", name: "EnumDisplaySettingsW" },
    SymbolEntry { id: SymbolId::GetClientRect, library: "user32.dll", name: "GetClientRect" },
    SymbolEntry { id: SymbolId::GetDisplayConfigBufferSizes, library: "user32.dll", name: "GetDisplayConfigBufferSizes" },
    SymbolEntry { id: SymbolId::GetForegroundWindow, library: "user32.dll", name: "GetForegroundWindow" },
    SymbolEntry { id: SymbolId::GetMenu, library: "user32.dll", name: "GetMenu" },
    SymbolEntry { id: SymbolId::GetMonitorInfoW, library: "user32.dll", name: "GetMonitorInfoW" },
    SymbolEntry { id: SymbolId::GetWindowLongPtrA, library: "user32.dll", name: "GetWindowLongPtrA" },
    SymbolEntry { id: SymbolId::GetWindowLongW, library: "user32.dll", name: "GetWindowLongW" },
    SymbolEntry { id: SymbolId::GetWindowRect, library: "user32.dll", name: "GetWindowRect" },
    SymbolEntry { id: SymbolId::IsWindow, library: "user32.dll", name: "IsWindow" },
    SymbolEntry { id: SymbolId::MonitorFromPoint, library: "user32.dll", name: "MonitorFromPoint" },
    SymbolEntry { id: SymbolId::MoveWindow, library: "user32.dll", name: "MoveWindow" },
    SymbolEntry { id: SymbolId::OffsetRect, library: "user32.dll", name: "OffsetRect" },
    SymbolEntry { id: SymbolId::QueryDisplayConfig, library: "user32.dll", name: "QueryDisplayConfig" },
    SymbolEntry { id: SymbolId::RegisterClassExW, library: "user32.dll", name: "RegisterClassExW" },
    SymbolEntry { id: SymbolId::SetRect, library: "user32.dll", name: "SetRect" },
    SymbolEntry { id: SymbolId::SetWindowLongW, library: "user32.dll", name: "SetWindowLongW" },
    SymbolEntry { id: SymbolId::SetWindowPos, library: "user32.dll", name: "SetWindowPos" },
    // GDI32.dll (21)
    SymbolEntry { id: SymbolId::CreateCompatibleDC, library: "gdi32.dll", name: "CreateCompatibleDC" },
    SymbolEntry { id: SymbolId::D3DKMTCloseAdapter, library: "gdi32.dll", name: "D3DKMTCloseAdapter" },
    SymbolEntry { id: SymbolId::D3DKMTCreateDCFromMemory, library: "gdi32.dll", name: "D3DKMTCreateDCFromMemory" },
    SymbolEntry { id: SymbolId::D3DKMTCreateDevice, library: "gdi32.dll", name: "D3DKMTCreateDevice" },
    SymbolEntry { id: SymbolId::D3DKMTCreateKeyedMutex2, library: "gdi32.dll", name: "D3DKMTCreateKeyedMutex2" },
    SymbolEntry { id: SymbolId::D3DKMTDestroyAllocation, library: "gdi32.dll", name: "D3DKMTDestroyAllocation" },
    SymbolEntry { id: SymbolId::D3DKMTDestroyDCFromMemory, library: "gdi32.dll", name: "D3DKMTDestroyDCFromMemory" },
    SymbolEntry { id: SymbolId::D3DKMTDestroyDevice, library: "gdi32.dll", name: "D3DKMTDestroyDevice" },
    SymbolEntry { id: SymbolId::D3DKMTDestroyKeyedMutex, library: "gdi32.dll", name: "D3DKMTDestroyKeyedMutex" },
    SymbolEntry { id: SymbolId::D3DKMTDestroySynchronizationObject, library: "gdi32.dll", name: "D3DKMTDestroySynchronizationObject" },
    SymbolEntry { id: SymbolId::D3DKMTEscape, library: "gdi32.dll", name: "D3DKMTEscape" },
    SymbolEntry { id: SymbolId::D3DKMTOpenAdapterFromLuid, library: "gdi32.dll", name: "D3DKMTOpenAdapterFromLuid" },
    SymbolEntry { id: SymbolId::D3DKMTOpenKeyedMutex, library: "gdi32.dll", name: "D3DKMTOpenKeyedMutex" },
    SymbolEntry { id: SymbolId::D3DKMTOpenResource2, library: "gdi32.dll", name: "D3DKMTOpenResource2" },
    SymbolEntry { id: SymbolId::D3DKMTOpenResourceFromNtHandle, library: "gdi32.dll", name: "D3DKMTOpenResourceFromNtHandle" },
    SymbolEntry { id: SymbolId::D3DKMTOpenSyncObjectFromNtHandle, library: "gdi32.dll", name: "D3DKMTOpenSyncObjectFromNtHandle" },
    SymbolEntry { id: SymbolId::D3DKMTOpenSynchronizationObject, library: "gdi32.dll", name: "D3DKMTOpenSynchronizationObject" },
    SymbolEntry { id: SymbolId::D3DKMTQueryResourceInfo, library: "gdi32.dll", name: "D3DKMTQueryResourceInfo" },
    SymbolEntry { id: SymbolId::D3DKMTQueryResourceInfoFromNtHandle, library: "gdi32.dll", name: "D3DKMTQueryResourceInfoFromNtHandle" },
    SymbolEntry { id: SymbolId::D3DKMTShareObjects, library: "gdi32.dll", name: "D3DKMTShareObjects" },
    SymbolEntry { id: SymbolId::DeleteDC, library: "gdi32.dll", name: "DeleteDC" },
];

const fn build_wave_two_b_symbols() -> [SymbolEntry; 241] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; 241];
    let mut idx = 0usize;
    while idx < WAVE_TWO_A_SYMBOLS.len() {
        out[idx] = WAVE_TWO_A_SYMBOLS[idx];
        idx += 1;
    }
    let mut extra = 0usize;
    while extra < WAVE_TWO_B_GRAPHICS_SYMBOLS.len() {
        out[WAVE_TWO_A_SYMBOLS.len() + extra] = WAVE_TWO_B_GRAPHICS_SYMBOLS[extra];
        extra += 1;
    }
    out
}

/// WAVE_TWO_B_SYMBOLS - Daftar statis seluruh 241 simbol Milestone 0 + Wave 1 + Wave 2A + Wave 2B.
pub const WAVE_TWO_B_SYMBOLS: [SymbolEntry; 241] = build_wave_two_b_symbols();

const WAVE_THREE_A_TOTAL_NAMED: usize =
    WAVE_TWO_B_SYMBOLS.len() + crate::wave3a_symbols::WAVE_THREE_A_EXTRA_COUNT;

const fn build_wave_three_a_symbols() -> [SymbolEntry; WAVE_THREE_A_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; WAVE_THREE_A_TOTAL_NAMED];
    let mut idx = 0usize;
    while idx < WAVE_TWO_B_SYMBOLS.len() {
        out[idx] = WAVE_TWO_B_SYMBOLS[idx];
        idx += 1;
    }
    let mut extra = 0usize;
    while extra < crate::wave3a_symbols::WAVE_THREE_A_EXTRA_SYMBOLS.len() {
        out[WAVE_TWO_B_SYMBOLS.len() + extra] =
            crate::wave3a_symbols::WAVE_THREE_A_EXTRA_SYMBOLS[extra];
        extra += 1;
    }
    out
}

/// WAVE_THREE_A_SYMBOLS - Daftar statis seluruh 602 simbol bernama M0 + M1 + M2 + Wave 3A.
pub static WAVE_THREE_A_SYMBOLS: [SymbolEntry; WAVE_THREE_A_TOTAL_NAMED] =
    build_wave_three_a_symbols();

const WAVE_THREE_B_TOTAL_NAMED: usize =
    WAVE_THREE_A_TOTAL_NAMED + crate::wave3b_symbols::WAVE_THREE_B_EXTRA_COUNT;
const WAVE_THREE_B_TOTAL_ORDINALS: usize =
    crate::wave3a_symbols::WAVE_THREE_A_ORDINAL_COUNT
        + crate::wave3b_symbols::WAVE_THREE_B_ORDINAL_COUNT;

const fn build_wave_three_b_symbols() -> [SymbolEntry; WAVE_THREE_B_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; WAVE_THREE_B_TOTAL_NAMED];
    let mut idx = 0usize;
    while idx < WAVE_TWO_B_SYMBOLS.len() {
        out[idx] = WAVE_TWO_B_SYMBOLS[idx];
        idx += 1;
    }
    let mut extra_a = 0usize;
    while extra_a < crate::wave3a_symbols::WAVE_THREE_A_EXTRA_SYMBOLS.len() {
        out[WAVE_TWO_B_SYMBOLS.len() + extra_a] =
            crate::wave3a_symbols::WAVE_THREE_A_EXTRA_SYMBOLS[extra_a];
        extra_a += 1;
    }
    let base_b = WAVE_TWO_B_SYMBOLS.len() + crate::wave3a_symbols::WAVE_THREE_A_EXTRA_SYMBOLS.len();
    let mut extra_b = 0usize;
    while extra_b < crate::wave3b_symbols::WAVE_THREE_B_EXTRA_SYMBOLS.len() {
        out[base_b + extra_b] = crate::wave3b_symbols::WAVE_THREE_B_EXTRA_SYMBOLS[extra_b];
        extra_b += 1;
    }
    out
}

const fn build_wave_three_b_ordinals() -> [OrdinalSymbolEntry; WAVE_THREE_B_TOTAL_ORDINALS] {
    let mut out = [OrdinalSymbolEntry {
        id: SymbolId::WaveThreeAOrdinal(0),
        library: "wldap32.dll",
        ordinal: 0,
        canonical_name: "",
    }; WAVE_THREE_B_TOTAL_ORDINALS];
    let mut i = 0usize;
    while i < crate::wave3a_symbols::WAVE_THREE_A_ORDINALS.len() {
        out[i] = crate::wave3a_symbols::WAVE_THREE_A_ORDINALS[i];
        i += 1;
    }
    let base = crate::wave3a_symbols::WAVE_THREE_A_ORDINALS.len();
    let mut j = 0usize;
    while j < crate::wave3b_symbols::WAVE_THREE_B_ORDINALS.len() {
        out[base + j] = crate::wave3b_symbols::WAVE_THREE_B_ORDINALS[j];
        j += 1;
    }
    out
}

/// WAVE_THREE_B_SYMBOLS - Daftar statis seluruh 861 simbol bernama M0–M2 + Wave 3A + Wave 3B.
pub static WAVE_THREE_B_SYMBOLS: [SymbolEntry; WAVE_THREE_B_TOTAL_NAMED] =
    build_wave_three_b_symbols();

/// WAVE_THREE_B_ALL_ORDINALS - Daftar statis seluruh 60 entri ordinal (`wldap32`, `ws2_32`, `oleaut32`).
pub static WAVE_THREE_B_ALL_ORDINALS: [OrdinalSymbolEntry; WAVE_THREE_B_TOTAL_ORDINALS] =
    build_wave_three_b_ordinals();

const WAVE_THREE_C_TOTAL_NAMED: usize =
    WAVE_THREE_B_TOTAL_NAMED + crate::wave3c_symbols::WAVE_THREE_C_EXTRA_COUNT;
const WAVE_THREE_C_TOTAL_ORDINALS: usize =
    WAVE_THREE_B_TOTAL_ORDINALS + crate::wave3c_symbols::WAVE_THREE_C_ORDINAL_COUNT;

const fn build_wave_three_c_symbols() -> [SymbolEntry; WAVE_THREE_C_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; WAVE_THREE_C_TOTAL_NAMED];
    let mut i = 0usize;
    while i < WAVE_TWO_B_SYMBOLS.len() {
        out[i] = WAVE_TWO_B_SYMBOLS[i];
        i += 1;
    }
    let base_a = WAVE_TWO_B_SYMBOLS.len();
    let mut j = 0usize;
    while j < crate::wave3a_symbols::WAVE_THREE_A_EXTRA_SYMBOLS.len() {
        out[base_a + j] = crate::wave3a_symbols::WAVE_THREE_A_EXTRA_SYMBOLS[j];
        j += 1;
    }
    let base_b = base_a + crate::wave3a_symbols::WAVE_THREE_A_EXTRA_SYMBOLS.len();
    let mut k = 0usize;
    while k < crate::wave3b_symbols::WAVE_THREE_B_EXTRA_SYMBOLS.len() {
        out[base_b + k] = crate::wave3b_symbols::WAVE_THREE_B_EXTRA_SYMBOLS[k];
        k += 1;
    }
    let base_c = base_b + crate::wave3b_symbols::WAVE_THREE_B_EXTRA_SYMBOLS.len();
    let mut m = 0usize;
    while m < crate::wave3c_symbols::WAVE_THREE_C_EXTRA_SYMBOLS.len() {
        out[base_c + m] = crate::wave3c_symbols::WAVE_THREE_C_EXTRA_SYMBOLS[m];
        m += 1;
    }
    out
}

const fn build_wave_three_c_ordinals() -> [OrdinalSymbolEntry; WAVE_THREE_C_TOTAL_ORDINALS] {
    let mut out = [OrdinalSymbolEntry {
        id: SymbolId::WaveThreeAOrdinal(0),
        library: "wldap32.dll",
        ordinal: 0,
        canonical_name: "",
    }; WAVE_THREE_C_TOTAL_ORDINALS];
    let mut i = 0usize;
    while i < crate::wave3a_symbols::WAVE_THREE_A_ORDINALS.len() {
        out[i] = crate::wave3a_symbols::WAVE_THREE_A_ORDINALS[i];
        i += 1;
    }
    let base_b = crate::wave3a_symbols::WAVE_THREE_A_ORDINALS.len();
    let mut j = 0usize;
    while j < crate::wave3b_symbols::WAVE_THREE_B_ORDINALS.len() {
        out[base_b + j] = crate::wave3b_symbols::WAVE_THREE_B_ORDINALS[j];
        j += 1;
    }
    let base_c = base_b + crate::wave3b_symbols::WAVE_THREE_B_ORDINALS.len();
    let mut k = 0usize;
    while k < crate::wave3c_symbols::WAVE_THREE_C_ORDINALS.len() {
        out[base_c + k] = crate::wave3c_symbols::WAVE_THREE_C_ORDINALS[k];
        k += 1;
    }
    out
}

/// WAVE_THREE_C_SYMBOLS - Daftar statis seluruh 888 simbol bernama M0–M2 + Wave 3A/3B/3C.
pub static WAVE_THREE_C_SYMBOLS: [SymbolEntry; WAVE_THREE_C_TOTAL_NAMED] =
    build_wave_three_c_symbols();

/// WAVE_THREE_C_ALL_ORDINALS - Daftar statis seluruh 78 entri ordinal (`wldap32`, `ws2_32`, `oleaut32`, `xinput*`).
pub static WAVE_THREE_C_ALL_ORDINALS: [OrdinalSymbolEntry; WAVE_THREE_C_TOTAL_ORDINALS] =
    build_wave_three_c_ordinals();

const WAVE_FOUR_A_TOTAL_NAMED: usize =
    WAVE_THREE_C_TOTAL_NAMED + crate::wave4a_symbols::WAVE_FOUR_A_EXTRA_COUNT;

const fn build_wave_four_a_symbols() -> [SymbolEntry; WAVE_FOUR_A_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; WAVE_FOUR_A_TOTAL_NAMED];
    let mut i = 0usize;
    while i < WAVE_TWO_B_SYMBOLS.len() {
        out[i] = WAVE_TWO_B_SYMBOLS[i];
        i += 1;
    }
    let base_a = WAVE_TWO_B_SYMBOLS.len();
    let mut j = 0usize;
    while j < crate::wave3a_symbols::WAVE_THREE_A_EXTRA_SYMBOLS.len() {
        out[base_a + j] = crate::wave3a_symbols::WAVE_THREE_A_EXTRA_SYMBOLS[j];
        j += 1;
    }
    let base_b = base_a + crate::wave3a_symbols::WAVE_THREE_A_EXTRA_SYMBOLS.len();
    let mut k = 0usize;
    while k < crate::wave3b_symbols::WAVE_THREE_B_EXTRA_SYMBOLS.len() {
        out[base_b + k] = crate::wave3b_symbols::WAVE_THREE_B_EXTRA_SYMBOLS[k];
        k += 1;
    }
    let base_c = base_b + crate::wave3b_symbols::WAVE_THREE_B_EXTRA_SYMBOLS.len();
    let mut m = 0usize;
    while m < crate::wave3c_symbols::WAVE_THREE_C_EXTRA_SYMBOLS.len() {
        out[base_c + m] = crate::wave3c_symbols::WAVE_THREE_C_EXTRA_SYMBOLS[m];
        m += 1;
    }
    let base_4a = base_c + crate::wave3c_symbols::WAVE_THREE_C_EXTRA_SYMBOLS.len();
    let mut n = 0usize;
    while n < crate::wave4a_symbols::WAVE_FOUR_A_EXTRA_SYMBOLS.len() {
        out[base_4a + n] = crate::wave4a_symbols::WAVE_FOUR_A_EXTRA_SYMBOLS[n];
        n += 1;
    }
    out
}

/// WAVE_FOUR_A_SYMBOLS - Daftar statis seluruh 890 simbol bernama M0–M3 + Wave 4A.
pub static WAVE_FOUR_A_SYMBOLS: [SymbolEntry; WAVE_FOUR_A_TOTAL_NAMED] =
    build_wave_four_a_symbols();

const WAVE_FOUR_C_TOTAL_NAMED: usize =
    WAVE_FOUR_A_TOTAL_NAMED + crate::wave4c_symbols::WAVE_FOUR_C_EXTRA_COUNT;
const WAVE_FOUR_C_TOTAL_ORDINALS: usize =
    WAVE_THREE_C_TOTAL_ORDINALS + crate::wave4c_symbols::WAVE_FOUR_C_ORDINAL_COUNT;

const fn build_wave_four_c_symbols() -> [SymbolEntry; WAVE_FOUR_C_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; WAVE_FOUR_C_TOTAL_NAMED];
    let mut i = 0usize;
    while i < WAVE_FOUR_A_TOTAL_NAMED {
        out[i] = WAVE_FOUR_A_SYMBOLS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < crate::wave4c_symbols::WAVE_FOUR_C_EXTRA_SYMBOLS.len() {
        out[WAVE_FOUR_A_TOTAL_NAMED + j] = crate::wave4c_symbols::WAVE_FOUR_C_EXTRA_SYMBOLS[j];
        j += 1;
    }
    out
}

const fn build_wave_four_c_ordinals() -> [OrdinalSymbolEntry; WAVE_FOUR_C_TOTAL_ORDINALS] {
    let mut out = [OrdinalSymbolEntry {
        id: SymbolId::WaveThreeAOrdinal(0),
        library: "wldap32.dll",
        ordinal: 0,
        canonical_name: "",
    }; WAVE_FOUR_C_TOTAL_ORDINALS];
    let mut i = 0usize;
    while i < WAVE_THREE_C_TOTAL_ORDINALS {
        out[i] = WAVE_THREE_C_ALL_ORDINALS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < crate::wave4c_symbols::WAVE_FOUR_C_ORDINALS.len() {
        out[WAVE_THREE_C_TOTAL_ORDINALS + j] = crate::wave4c_symbols::WAVE_FOUR_C_ORDINALS[j];
        j += 1;
    }
    out
}

/// WAVE_FOUR_C_SYMBOLS - Daftar statis seluruh 977 simbol bernama M0–M4 Wave 4C.
pub static WAVE_FOUR_C_SYMBOLS: [SymbolEntry; WAVE_FOUR_C_TOTAL_NAMED] =
    build_wave_four_c_symbols();

/// WAVE_FOUR_C_ALL_ORDINALS - Daftar statis seluruh 90 entri ordinal (`wldap32`, `ws2_32`, `oleaut32`, `xinput*`).
pub static WAVE_FOUR_C_ALL_ORDINALS: [OrdinalSymbolEntry; WAVE_FOUR_C_TOTAL_ORDINALS] =
    build_wave_four_c_ordinals();

const WAVE_FIVE_A_TOTAL_NAMED: usize =
    WAVE_FOUR_C_TOTAL_NAMED + crate::wave5a_symbols::WAVE_FIVE_A_EXTRA_COUNT;

const fn build_wave_five_a_symbols() -> [SymbolEntry; WAVE_FIVE_A_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; WAVE_FIVE_A_TOTAL_NAMED];
    let mut i = 0usize;
    while i < WAVE_FOUR_C_TOTAL_NAMED {
        out[i] = WAVE_FOUR_C_SYMBOLS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < crate::wave5a_symbols::WAVE_FIVE_A_EXTRA_SYMBOLS.len() {
        out[WAVE_FOUR_C_TOTAL_NAMED + j] = crate::wave5a_symbols::WAVE_FIVE_A_EXTRA_SYMBOLS[j];
        j += 1;
    }
    out
}

/// WAVE_FIVE_A_SYMBOLS - Daftar statis seluruh 1.249 simbol bernama M0–M5 Wave 5A.
pub static WAVE_FIVE_A_SYMBOLS: [SymbolEntry; WAVE_FIVE_A_TOTAL_NAMED] =
    build_wave_five_a_symbols();

const WAVE_FIVE_B_TOTAL_NAMED: usize =
    WAVE_FIVE_A_TOTAL_NAMED + crate::wave5b_symbols::WAVE_FIVE_B_EXTRA_COUNT;
const WAVE_FIVE_B_TOTAL_ORDINALS: usize =
    WAVE_FOUR_C_TOTAL_ORDINALS + crate::wave5b_symbols::WAVE_FIVE_B_ORDINAL_COUNT;

const fn build_wave_five_b_symbols() -> [SymbolEntry; WAVE_FIVE_B_TOTAL_NAMED] {
    let mut out = [SymbolEntry {
        id: SymbolId::GetStdHandle,
        library: "kernel32.dll",
        name: "GetStdHandle",
    }; WAVE_FIVE_B_TOTAL_NAMED];
    let mut i = 0usize;
    while i < WAVE_FIVE_A_TOTAL_NAMED {
        out[i] = WAVE_FIVE_A_SYMBOLS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < crate::wave5b_symbols::WAVE_FIVE_B_EXTRA_SYMBOLS.len() {
        out[WAVE_FIVE_A_TOTAL_NAMED + j] = crate::wave5b_symbols::WAVE_FIVE_B_EXTRA_SYMBOLS[j];
        j += 1;
    }
    out
}

const fn build_wave_five_b_ordinals() -> [OrdinalSymbolEntry; WAVE_FIVE_B_TOTAL_ORDINALS] {
    let mut out = [OrdinalSymbolEntry {
        id: SymbolId::WaveThreeAOrdinal(0),
        library: "wldap32.dll",
        ordinal: 0,
        canonical_name: "",
    }; WAVE_FIVE_B_TOTAL_ORDINALS];
    let mut i = 0usize;
    while i < WAVE_FOUR_C_TOTAL_ORDINALS {
        out[i] = WAVE_FOUR_C_ALL_ORDINALS[i];
        i += 1;
    }
    let mut j = 0usize;
    while j < crate::wave5b_symbols::WAVE_FIVE_B_ORDINALS.len() {
        out[WAVE_FOUR_C_TOTAL_ORDINALS + j] = crate::wave5b_symbols::WAVE_FIVE_B_ORDINALS[j];
        j += 1;
    }
    out
}

/// WAVE_FIVE_B_SYMBOLS - Daftar statis seluruh 1.713 simbol bernama M0–M5 Wave 5B.
pub static WAVE_FIVE_B_SYMBOLS: [SymbolEntry; WAVE_FIVE_B_TOTAL_NAMED] =
    build_wave_five_b_symbols();

/// WAVE_FIVE_B_ALL_ORDINALS - Daftar statis seluruh 110 entri ordinal M0–M5 Wave 5B.
pub static WAVE_FIVE_B_ALL_ORDINALS: [OrdinalSymbolEntry; WAVE_FIVE_B_TOTAL_ORDINALS] =
    build_wave_five_b_ordinals();

/// SymbolRegistry - Tabel resolusi simbol host dan auditor impor PE32+.
#[derive(Clone, Copy, Debug)]
pub struct SymbolRegistry {
    entries: &'static [SymbolEntry],
    ordinal_entries: &'static [OrdinalSymbolEntry],
}

impl SymbolRegistry {
    /// milestone_zero - Membuat registri berisi 24 simbol Milestone 0.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `MILESTONE_ZERO_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn milestone_zero() -> Self {
        Self {
            entries: &MILESTONE_ZERO_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_one_a - Membuat registri berisi seluruh 69 simbol Milestone 0 + Wave 1A.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `WAVE_ONE_A_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn wave_one_a() -> Self {
        Self {
            entries: &WAVE_ONE_A_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_one_b - Membuat registri berisi seluruh 98 simbol Milestone 0 + Wave 1A + Wave 1B.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `WAVE_ONE_B_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn wave_one_b() -> Self {
        Self {
            entries: &WAVE_ONE_B_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_one_c - Membuat registri berisi seluruh 104 simbol Milestone 0 + Wave 1A + 1B + 1C.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `WAVE_ONE_C_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn wave_one_c() -> Self {
        Self {
            entries: &WAVE_ONE_C_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_two_a - Membuat registri berisi seluruh 195 simbol M0 + Wave 1 + Wave 2A.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `WAVE_TWO_A_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn wave_two_a() -> Self {
        Self {
            entries: &WAVE_TWO_A_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_two_b - Membuat registri berisi seluruh 241 simbol M0 + Wave 1 + Wave 2A + Wave 2B.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `WAVE_TWO_B_SYMBOLS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn wave_two_b() -> Self {
        Self {
            entries: &WAVE_TWO_B_SYMBOLS,
            ordinal_entries: &[],
        }
    }

    /// wave_three_a - Membuat registri seluruh simbol M0–M2 + Wave 3A termasuk entri ordinal.
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `WAVE_THREE_A_SYMBOLS` dan `WAVE_THREE_A_ORDINALS`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub fn wave_three_a() -> Self {
        Self {
            entries: &WAVE_THREE_A_SYMBOLS,
            ordinal_entries: &crate::wave3a_symbols::WAVE_THREE_A_ORDINALS,
        }
    }

    /// wave_three_b - Membuat registri seluruh simbol M0–M2 + Wave 3A + Wave 3B (861 nama + 60 ordinal).
    pub fn wave_three_b() -> Self {
        Self {
            entries: &WAVE_THREE_B_SYMBOLS,
            ordinal_entries: &WAVE_THREE_B_ALL_ORDINALS,
        }
    }

    /// wave_three_c - Membuat registri seluruh simbol M0–M2 + Wave 3A/3B/3C (888 nama + 78 ordinal).
    pub fn wave_three_c() -> Self {
        Self {
            entries: &WAVE_THREE_C_SYMBOLS,
            ordinal_entries: &WAVE_THREE_C_ALL_ORDINALS,
        }
    }

    /// wave_four_a - Membuat registri seluruh simbol M0–M3 + Wave 4A (890 nama + 78 ordinal).
    pub fn wave_four_a() -> Self {
        Self {
            entries: &WAVE_FOUR_A_SYMBOLS,
            ordinal_entries: &WAVE_THREE_C_ALL_ORDINALS,
        }
    }

    /// wave_four_c - Membuat registri seluruh simbol M0–M4 Wave 4C (977 nama + 90 ordinal).
    pub fn wave_four_c() -> Self {
        Self {
            entries: &WAVE_FOUR_C_SYMBOLS,
            ordinal_entries: &WAVE_FOUR_C_ALL_ORDINALS,
        }
    }

    /// wave_five_a - Membuat registri seluruh simbol M0–M5 Wave 5A (1.249 nama + 90 ordinal).
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `WAVE_FIVE_A_SYMBOLS` dan `WAVE_FOUR_C_ALL_ORDINALS`.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn wave_five_a() -> Self {
        Self {
            entries: &WAVE_FIVE_A_SYMBOLS,
            ordinal_entries: &WAVE_FOUR_C_ALL_ORDINALS,
        }
    }

    /// wave_five_b - Membuat registri seluruh simbol M0–M5 Wave 5B (1.713 nama + 110 ordinal).
    ///
    /// # Returns
    /// `SymbolRegistry` yang merujuk pada `WAVE_FIVE_B_SYMBOLS` dan `WAVE_FIVE_B_ALL_ORDINALS`.
    ///
    /// # Context
    /// Fungsi `no_std` tanpa alokasi heap.
    pub fn wave_five_b() -> Self {
        Self {
            entries: &WAVE_FIVE_B_SYMBOLS,
            ordinal_entries: &WAVE_FIVE_B_ALL_ORDINALS,
        }
    }

    /// entries - Mengembalikan irisan seluruh entri simbol terdaftar.
    ///
    /// # Returns
    /// Slice statis `&'static [SymbolEntry]`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn entries(&self) -> &'static [SymbolEntry] {
        self.entries
    }

    /// ordinal_entries - Mengembalikan irisan seluruh entri simbol ordinal terdaftar.
    ///
    /// # Returns
    /// Slice statis `&'static [OrdinalSymbolEntry]`.
    ///
    /// # Context
    /// Fungsi `const` murni tanpa alokasi heap.
    pub const fn ordinal_entries(&self) -> &'static [OrdinalSymbolEntry] {
        self.ordinal_entries
    }

    /// canonicalize_library_name - Menerapkan forwarding `kernelbase.dll`, `api-ms-win-*`, dan `ext-ms-win-*`.
    ///
    /// # Parameters
    /// - `lowercase_library`: Nama DLL yang sudah dinormalisasi lowercase ASCII.
    ///
    /// # Returns
    /// Nama pustaka kanonis host (`"kernel32.dll"`, `"advapi32.dll"`, `"user32.dll"`), atau input asli.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn canonicalize_library_name(lowercase_library: &str) -> &str {
        if lowercase_library == "kernelbase.dll"
            || lowercase_library.starts_with("api-ms-win-core-")
            || lowercase_library.starts_with("api-ms-win-appmodel-runtime-")
            || lowercase_library.starts_with("ext-ms-win-kernel32-package-current-")
        {
            "kernel32.dll"
        } else if lowercase_library.starts_with("api-ms-win-crt-") {
            "msvcrt.dll"
        } else if lowercase_library.starts_with("api-ms-win-security-") {
            "advapi32.dll"
        } else if lowercase_library.starts_with("api-ms-win-downlevel-shell32-") {
            "shell32.dll"
        } else if lowercase_library == "combase.dll" {
            "ole32.dll"
        } else if lowercase_library.starts_with("ext-ms-win-ntuser-") {
            "user32.dll"
        } else {
            lowercase_library
        }
    }

    /// resolve - Mencari `SymbolId` berdasarkan pasangan `(library_lowercase, symbol_name)`.
    ///
    /// # Parameters
    /// - `lowercase_library`: Nama DLL lowercase ASCII.
    /// - `symbol_name`: Nama fungsi ekspor Windows.
    ///
    /// # Returns
    /// `Some(SymbolId)` jika tersedia pada host, atau `None` bila belum diimplementasikan.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn resolve(&self, lowercase_library: &str, symbol_name: &str) -> Option<SymbolId> {
        let canonical = Self::canonicalize_library_name(lowercase_library);
        for entry in self.entries {
            if entry.library == canonical && entry.name == symbol_name {
                return Some(entry.id);
            }
        }
        None
    }

    /// resolve_ordinal - Mencari `SymbolId` berdasarkan pasangan `(library_lowercase, ordinal)`.
    ///
    /// # Parameters
    /// - `lowercase_library`: Nama DLL lowercase ASCII.
    /// - `ordinal`: Nomor ordinal 16-bit yang dicari.
    ///
    /// # Returns
    /// `Some(SymbolId)` jika ordinal tersedia pada host, atau `None` jika belum didukung.
    ///
    /// # Context
    /// Fungsi `no_std` murni tanpa alokasi heap.
    pub fn resolve_ordinal(&self, lowercase_library: &str, ordinal: u16) -> Option<SymbolId> {
        let canonical = Self::canonicalize_library_name(lowercase_library);
        for entry in self.ordinal_entries {
            if entry.library == canonical && entry.ordinal == ordinal {
                return Some(entry.id);
            }
        }
        None
    }

    /// audit_imports - Mengklasifikasikan seluruh simbol pada `ImportTable` PE32+.
    ///
    /// # Parameters
    /// - `imports`: Hasil `PortableExecutable::parse_imports`.
    ///
    /// # Returns
    /// `ImportAuditReport` berisi status `Ready`/`Missing` beserta totalnya.
    ///
    /// # Context
    /// Fungsi `no_std`; menyimpan hingga 64 entri secara inline di stack.
    pub fn audit_imports<'a>(&self, imports: &ImportTable<'a>) -> ImportAuditReport<'a> {
        let mut report = ImportAuditReport::default();
        for imported in &imports.symbols {
            let Some(library) = imports.libraries.get(imported.library_index) else {
                continue;
            };
            let canonical_str = Self::canonicalize_library_name(library.canonical_str());
            let mut canonical_library = SmallVec::<[u8; 32]>::new();
            canonical_library.extend_from_slice(canonical_str.as_bytes());

            let status = match imported.lookup {
                SymbolLookup::Name(name) => match self.resolve(library.canonical_str(), name) {
                    Some(id) => SymbolStatus::Ready(id),
                    None => SymbolStatus::Missing,
                },
                SymbolLookup::Ordinal(ordinal) => {
                    match self.resolve_ordinal(library.canonical_str(), ordinal) {
                        Some(id) => SymbolStatus::Ready(id),
                        None => SymbolStatus::Missing,
                    }
                }
            };

            match status {
                SymbolStatus::Ready(_) => report.ready_count = report.ready_count.saturating_add(1),
                SymbolStatus::Missing => {
                    report.missing_count = report.missing_count.saturating_add(1);
                }
            }

            report.entries.push(AuditedSymbol {
                library_name: library.original_name,
                canonical_library,
                lookup: imported.lookup,
                iat_slot_rva: imported.iat_slot_rva,
                status,
            });
        }
        report
    }
}

#[cfg(test)]
mod tests {
    use portable_executable::{ImportedLibrary, ImportedSymbol};

    use super::*;

    fn make_lib<'a>(original: &'a str, lower: &str) -> ImportedLibrary<'a> {
        let mut canonical = SmallVec::<[u8; 32]>::new();
        canonical.extend_from_slice(lower.as_bytes());
        ImportedLibrary {
            original_name: original,
            canonical_name: canonical,
        }
    }

    #[test]
    fn symbol_registry_resolves_all_twenty_four_milestone_zero_symbols() {
        let registry = SymbolRegistry::milestone_zero();
        assert_eq!(registry.entries().len(), 24);
        for entry in registry.entries() {
            assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
        }
    }

    #[test]
    fn symbol_registry_resolves_wave_one_a_kernel32_and_msvcrt_symbols() {
        let registry = SymbolRegistry::wave_one_a();
        assert_eq!(registry.entries().len(), 69);
        for entry in registry.entries() {
            assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
        }
    }

    #[test]
    fn symbol_registry_resolves_all_ninety_eight_wave_one_b_symbols() {
        let registry = SymbolRegistry::wave_one_b();
        assert_eq!(registry.entries().len(), 98);
        for entry in registry.entries() {
            assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
        }
    }

    #[test]
    fn symbol_registry_resolves_all_one_hundred_four_wave_one_c_symbols() {
        let registry = SymbolRegistry::wave_one_c();
        assert_eq!(registry.entries().len(), 104);
        for entry in registry.entries() {
            assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
        }
    }

    #[test]
    fn symbol_registry_resolves_all_one_hundred_ninety_five_wave_two_a_symbols() {
        let registry = SymbolRegistry::wave_two_a();
        assert_eq!(registry.entries().len(), 195);
        for entry in registry.entries() {
            assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
        }
        assert_eq!(registry.resolve("kernel32.dll", "RegOpenKeyExA"), None);
        assert_eq!(
            registry.resolve("advapi32.dll", "RegOpenKeyExA"),
            Some(SymbolId::RegOpenKeyExA)
        );
        assert_eq!(
            registry.resolve("setupapi.dll", "SetupDiGetClassDevsW"),
            Some(SymbolId::SetupDiGetClassDevsW)
        );
        assert_eq!(
            registry.resolve("version.dll", "GetFileVersionInfoA"),
            Some(SymbolId::GetFileVersionInfoA)
        );
    }

    #[test]
    fn symbol_registry_resolves_all_two_hundred_forty_one_wave_two_b_symbols() {
        let registry = SymbolRegistry::wave_two_b();
        assert_eq!(registry.entries().len(), 241);
        for entry in registry.entries() {
            assert_eq!(registry.resolve(entry.library, entry.name), Some(entry.id));
        }
        assert_eq!(
            registry.resolve("user32.dll", "CreateWindowExW"),
            Some(SymbolId::CreateWindowExW)
        );
        assert_eq!(
            registry.resolve("gdi32.dll", "D3DKMTOpenAdapterFromLuid"),
            Some(SymbolId::D3DKMTOpenAdapterFromLuid)
        );
        assert_eq!(registry.resolve("kernel32.dll", "CreateWindowExW"), None);
    }

    #[test]
    fn symbol_registry_keeps_msvcrt_and_kernel32_namespaces_distinct() {
        let registry = SymbolRegistry::wave_one_a();
        assert_eq!(registry.resolve("kernel32.dll", "malloc"), None);
        assert_eq!(registry.resolve("msvcrt.dll", "CreateFileW"), None);
    }

    #[test]
    fn symbol_registry_forwards_api_ms_win_core_dlls_to_kernel32() {
        let registry = SymbolRegistry::milestone_zero();
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-core-processthreads-l1-1-0.dll"),
            "kernel32.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("user32.dll"),
            "user32.dll"
        );
        assert_eq!(
            registry.resolve("api-ms-win-core-processthreads-l1-1-0.dll", "ExitProcess"),
            Some(SymbolId::ExitProcess)
        );
        assert_eq!(
            registry.resolve("api-ms-win-core-synch-l1-2-0.dll", "CreateEventW"),
            Some(SymbolId::CreateEventW)
        );
        assert_eq!(registry.resolve("user32.dll", "CreateEventW"), None);
    }

    #[test]
    fn symbol_registry_audit_imports_classifies_ready_missing_and_ordinals() {
        let registry = SymbolRegistry::milestone_zero();
        let mut imports = ImportTable::default();
        imports.libraries.push(make_lib("KERNEL32.DLL", "kernel32.dll"));
        imports.libraries.push(make_lib(
            "api-ms-win-core-heap-l1-1-0.dll",
            "api-ms-win-core-heap-l1-1-0.dll",
        ));
        imports.symbols.push(ImportedSymbol {
            library_index: 0,
            lookup: SymbolLookup::Name("WriteFile"),
            iat_slot_rva: RelativeVirtualAddress::new(0x2000),
        });
        imports.symbols.push(ImportedSymbol {
            library_index: 1,
            lookup: SymbolLookup::Name("HeapAlloc"),
            iat_slot_rva: RelativeVirtualAddress::new(0x2008),
        });
        imports.symbols.push(ImportedSymbol {
            library_index: 0,
            lookup: SymbolLookup::Name("GetVolumeInformationW"),
            iat_slot_rva: RelativeVirtualAddress::new(0x2010),
        });
        imports.symbols.push(ImportedSymbol {
            library_index: 0,
            lookup: SymbolLookup::Ordinal(99),
            iat_slot_rva: RelativeVirtualAddress::new(0x2018),
        });

        let report = registry.audit_imports(&imports);
        assert_eq!(report.entries.len(), 4);
        assert_eq!(report.ready_count, 2);
        assert_eq!(report.missing_count, 2);
        assert_eq!(report.entries[0].status, SymbolStatus::Ready(SymbolId::WriteFile));
        assert_eq!(report.entries[1].status, SymbolStatus::Ready(SymbolId::HeapAlloc));
        assert_eq!(report.entries[2].status, SymbolStatus::Missing);
        assert_eq!(report.entries[3].status, SymbolStatus::Missing);
    }

    #[test]
    fn symbol_registry_wave_three_a_resolves_ordinals_and_starrail_symbols() {
        let registry = SymbolRegistry::wave_three_a();
        assert!(registry.resolve_ordinal("wldap32.dll", 14).is_some());
        assert!(registry.resolve_ordinal("wldap32.dll", 301).is_some());
        assert_eq!(registry.resolve_ordinal("wldap32.dll", 999), None);

        let mut imports = ImportTable::default();
        imports
            .libraries
            .push(make_lib("WLDAP32.DLL", "wldap32.dll"));
        imports.symbols.push(ImportedSymbol {
            library_index: 0,
            lookup: SymbolLookup::Ordinal(14),
            iat_slot_rva: RelativeVirtualAddress::new(0x3000),
        });
        let report = registry.audit_imports(&imports);
        assert_eq!(report.ready_count, 1);
        assert_eq!(report.missing_count, 0);

        assert!(registry.resolve("kernel32.dll", "CreateProcessW").is_some());
        assert!(
            registry
                .resolve("kernel32.dll", "CreateToolhelp32Snapshot")
                .is_some()
        );
        assert!(
            registry
                .resolve("ntdll.dll", "NtQuerySystemInformation")
                .is_some()
        );
        assert!(
            registry
                .resolve("ntdll.dll", "RtlDllShutdownInProgress")
                .is_some()
        );
        assert!(registry.resolve("bcrypt.dll", "BCryptGenRandom").is_some());
        assert!(
            registry
                .resolve("shell32.dll", "SHGetKnownFolderPath")
                .is_some()
        );
        assert!(registry.resolve("shlwapi.dll", "PathCombineW").is_some());
        assert!(registry.resolve("normaliz.dll", "IdnToAscii").is_some());
        assert!(registry.resolve("normaliz.dll", "IdnToUnicode").is_some());
        assert!(
            registry
                .resolve("advapi32.dll", "RegCreateKeyExW")
                .is_some()
        );
        assert!(
            registry
                .resolve("dbghelp.dll", "MiniDumpWriteDump")
                .is_some()
        );
        assert!(
            registry
                .resolve("powrprof.dll", "CallNtPowerInformation")
                .is_some()
        );
        assert!(
            registry
                .resolve("wlanapi.dll", "WlanOpenHandle")
                .is_some()
        );
        assert!(
            registry
                .resolve("iphlpapi.dll", "GetAdaptersAddresses")
                .is_some()
        );

        // Pastikan tidak ada duplikat (library, name) maupun (library, ordinal).
        let entries = registry.entries();
        for i in 0..entries.len() {
            for j in (i + 1)..entries.len() {
                assert!(
                    entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                    "duplicate named symbol {}!{}",
                    entries[i].library,
                    entries[i].name
                );
            }
        }
        let ords = registry.ordinal_entries();
        assert_eq!(ords.len(), 16);
    }

    #[test]
    fn symbol_registry_wave_three_b_resolves_all_named_and_ordinals_without_duplicates() {
        let registry = SymbolRegistry::wave_three_b();
        assert_eq!(registry.entries().len(), 861);
        assert_eq!(registry.ordinal_entries().len(), 60);
        assert!(registry.resolve_ordinal("ws2_32.dll", 16).is_some());
        assert!(registry.resolve_ordinal("ws2_32.dll", 115).is_some());
        assert!(registry.resolve_ordinal("oleaut32.dll", 2).is_some());
        assert!(registry.resolve("winhttp.dll", "WinHttpSetStatusCallback").is_some());
        assert!(registry.resolve("ole32.dll", "CoCreateInstance").is_some());
        assert!(registry.resolve("wintrust.dll", "WinVerifyTrust").is_some());
        assert!(registry.resolve("user32.dll", "CallWindowProcW").is_some());

        let entries = registry.entries();
        for i in 0..entries.len() {
            for j in (i + 1)..entries.len() {
                assert!(
                    entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                    "duplicate named symbol {}!{}",
                    entries[i].library,
                    entries[i].name
                );
            }
        }
        let ords = registry.ordinal_entries();
        for i in 0..ords.len() {
            for j in (i + 1)..ords.len() {
                assert!(
                    ords[i].library != ords[j].library || ords[i].ordinal != ords[j].ordinal,
                    "duplicate ordinal symbol {}!#{}",
                    ords[i].library,
                    ords[i].ordinal
                );
            }
        }
    }

    #[test]
    fn symbol_registry_wave_three_c_covers_all_wave_three_b_plus_six_os_and_xinput() {
        let registry = SymbolRegistry::wave_three_c();
        assert_eq!(registry.entries().len(), 861 + 27);
        assert_eq!(registry.ordinal_entries().len(), 60 + 18);

        for (dll, name) in [
            ("kernel32.dll", "SetThreadAffinityMask"),
            ("kernel32.dll", "SetHandleCount"),
            ("kernel32.dll", "HeapSetInformation"),
            ("kernel32.dll", "GetVersion"),
            ("kernel32.dll", "HeapDestroy"),
            ("setupapi.dll", "SetupDiGetDeviceInstanceIdW"),
        ] {
            assert!(
                registry.resolve(dll, name).is_some(),
                "missing wave 3c OS symbol {dll}!{name}"
            );
        }

        for dll in ["xinput1_4.dll", "xinput1_3.dll", "xinput9_1_0.dll"] {
            for name in [
                "XInputGetState",
                "XInputSetState",
                "XInputGetCapabilities",
                "XInputEnable",
                "XInputGetBatteryInformation",
                "XInputGetDSoundAudioDeviceGuids",
                "XInputGetKeystroke",
            ] {
                assert!(
                    registry.resolve(dll, name).is_some(),
                    "missing xinput symbol {dll}!{name}"
                );
            }
            for ord in [2u16, 3, 4, 5, 7, 100] {
                assert!(
                    registry.resolve_ordinal(dll, ord).is_some(),
                    "missing xinput ordinal {dll}!#{ord}"
                );
            }
        }

        let entries = registry.entries();
        for i in 0..entries.len() {
            for j in (i + 1)..entries.len() {
                assert!(
                    entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                    "duplicate named symbol {}!{}",
                    entries[i].library,
                    entries[i].name
                );
            }
        }
        let ords = registry.ordinal_entries();
        for i in 0..ords.len() {
            for j in (i + 1)..ords.len() {
                assert!(
                    ords[i].library != ords[j].library || ords[i].ordinal != ords[j].ordinal,
                    "duplicate ordinal symbol {}!#{}",
                    ords[i].library,
                    ords[i].ordinal
                );
            }
        }
    }

    #[test]
    fn symbol_registry_wave_four_a_forwards_kernelbase_security_ntuser_and_resolves_extras() {
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("kernelbase.dll"),
            "kernel32.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-core-fibers-l1-1-1.dll"),
            "kernel32.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-security-base-l1-1-0.dll"),
            "advapi32.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("ext-ms-win-ntuser-dialogbox-l1-1-0.dll"),
            "user32.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("kernel_custom.dll"),
            "kernel_custom.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("user32_extra.dll"),
            "user32_extra.dll"
        );

        let registry = SymbolRegistry::wave_four_a();
        assert_eq!(registry.entries().len(), 888 + 2);
        assert_eq!(registry.ordinal_entries().len(), 78);
        assert!(
            registry
                .resolve("advapi32.dll", "SystemFunction036")
                .is_some()
        );
        assert!(
            registry
                .resolve("api-ms-win-security-base-l1-1-0.dll", "RegOpenKeyExW")
                .is_some()
        );
        assert!(
            registry
                .resolve("kernelbase.dll", "VirtualProtect")
                .is_some()
        );
        assert!(
            registry
                .resolve("ext-ms-win-ntuser-dialogbox-l1-1-0.dll", "PeekMessageW")
                .is_some()
        );
        assert!(registry.resolve("user32.dll", "PeekMessageW").is_some());

        let entries = registry.entries();
        for i in 0..entries.len() {
            for j in (i + 1)..entries.len() {
                assert!(
                    entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                    "duplicate named symbol {}!{}",
                    entries[i].library,
                    entries[i].name
                );
            }
        }
    }

    #[test]
    fn symbol_registry_wave_four_c_resolves_all_977_named_and_90_ordinals_without_duplicates() {
        let registry = SymbolRegistry::wave_four_c();
        assert_eq!(registry.entries().len(), 977);
        assert_eq!(registry.ordinal_entries().len(), 90);

        for (dll, name) in [
            ("avrt.dll", "AvSetMmThreadCharacteristicsA"),
            ("psapi.dll", "GetProcessMemoryInfo"),
            ("rpcrt4.dll", "UuidCreate"),
            ("propsys.dll", "PropVariantToStringAlloc"),
            ("mfplat.dll", "MFStartup"),
            ("bcrypt.dll", "BCryptOpenAlgorithmProvider"),
            ("winhttp.dll", "WinHttpCrackUrl"),
            ("advapi32.dll", "EventRegister"),
            ("kernel32.dll", "CreateIoCompletionPort"),
        ] {
            assert!(
                registry.resolve(dll, name).is_some(),
                "missing wave 4c symbol {dll}!{name}"
            );
        }
        assert!(registry.resolve_ordinal("wldap32.dll", 143).is_some());
        assert!(registry.resolve_ordinal("wldap32.dll", 217).is_some());

        let entries = registry.entries();
        for i in 0..entries.len() {
            for j in (i + 1)..entries.len() {
                assert!(
                    entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                    "duplicate named symbol {}!{}",
                    entries[i].library,
                    entries[j].name
                );
            }
        }
        let ords = registry.ordinal_entries();
        for i in 0..ords.len() {
            for j in (i + 1)..ords.len() {
                assert!(
                    ords[i].library != ords[j].library || ords[i].ordinal != ords[j].ordinal,
                    "duplicate ordinal symbol {}!#{}",
                    ords[i].library,
                    ords[i].ordinal
                );
            }
        }
    }

    #[test]
    fn symbol_registry_wave_five_a_forwards_ucrt_and_resolves_all_1249_named_without_duplicates() {
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-crt-runtime-l1-1-0.dll"),
            "msvcrt.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-crt-stdio-l1-1-0.dll"),
            "msvcrt.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-crt-math-l1-1-0.dll"),
            "msvcrt.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-crt_custom.dll"),
            "api-ms-win-crt_custom.dll"
        );

        let registry = SymbolRegistry::wave_five_a();
        assert_eq!(registry.entries().len(), 1249);
        assert_eq!(registry.ordinal_entries().len(), 90);

        for (dll, name) in [
            ("dinput8.dll", "DirectInput8Create"),
            ("cfgmgr32.dll", "CM_Locate_DevNodeW"),
            ("secur32.dll", "AcquireCredentialsHandleW"),
            ("userenv.dll", "GetUserProfileDirectoryW"),
            ("wininet.dll", "InternetOpenA"),
            ("vcruntime140.dll", "__C_specific_handler"),
            ("msvcp140.dll", "_Mtx_lock"),
            ("concrt140.dll", "?Free@Concurrency@@YAXPEAX@Z"),
            ("advapi32.dll", "EventSetInformation"),
            ("api-ms-win-crt-stdio-l1-1-0.dll", "__acrt_iob_func"),
            ("api-ms-win-crt-heap-l1-1-0.dll", "malloc"),
        ] {
            assert!(
                registry.resolve(dll, name).is_some(),
                "missing wave 5a symbol {dll}!{name}"
            );
        }

        let entries = registry.entries();
        for i in 0..entries.len() {
            for j in (i + 1)..entries.len() {
                assert!(
                    entries[i].library != entries[j].library || entries[i].name != entries[j].name,
                    "duplicate named symbol {}!{}",
                    entries[i].library,
                    entries[i].name
                );
            }
        }
        let ords = registry.ordinal_entries();
        for i in 0..ords.len() {
            for j in (i + 1)..ords.len() {
                assert!(
                    ords[i].library != ords[j].library || ords[i].ordinal != ords[j].ordinal,
                    "duplicate ordinal symbol {}!#{}",
                    ords[i].library,
                    ords[i].ordinal
                );
            }
        }
    }

    #[test]
    fn symbol_registry_wave_five_b_resolves_all_1713_named_and_110_ordinals_without_duplicates() {
        extern crate alloc;
        let registry = SymbolRegistry::wave_five_b();
        assert_eq!(registry.entries().len(), 1713);
        assert_eq!(registry.ordinal_entries().len(), 110);

        for (dll, name) in [
            ("comctl32.dll", "InitCommonControlsEx"),
            ("dwmapi.dll", "DwmIsCompositionEnabled"),
            ("dwrite.dll", "DWriteCreateFactory"),
            ("esent.dll", "JetInit"),
            ("ncrypt.dll", "NCryptOpenStorageProvider"),
            ("uxtheme.dll", "OpenThemeData"),
            ("winspool.drv", "OpenPrinterW"),
            ("wtsapi32.dll", "WTSFreeMemory"),
            ("kernel32.dll", "lstrcmpW"),
            ("user32.dll", "RegisterWindowMessageW"),
            ("gdi32.dll", "CreateSolidBrush"),
            ("shell32.dll", "SHGetSpecialFolderPathW"),
            ("winmm.dll", "midiOutOpen"),
        ] {
            assert!(
                registry.resolve(dll, name).is_some(),
                "missing wave 5b symbol {dll}!{name}"
            );
        }

        for (dll, ord) in [
            ("oleaut32.dll", 10u16),
            ("oleaut32.dll", 16),
            ("oleaut32.dll", 17),
            ("oleaut32.dll", 19),
            ("oleaut32.dll", 20),
            ("oleaut32.dll", 26),
            ("oleaut32.dll", 77),
            ("oleaut32.dll", 161),
            ("oleaut32.dll", 162),
            ("oleaut32.dll", 185),
            ("oleaut32.dll", 277),
            ("oleaut32.dll", 314),
            ("oleaut32.dll", 411),
            ("shell32.dll", 2),
            ("shell32.dll", 4),
            ("shell32.dll", 680),
            ("shlwapi.dll", 12),
            ("shlwapi.dll", 437),
            ("uxtheme.dll", 47),
            ("winspool.drv", 203),
        ] {
            assert!(
                registry.resolve_ordinal(dll, ord).is_some(),
                "missing wave 5b ordinal {dll}!#{ord}"
            );
        }

        let mut named_keys: alloc::vec::Vec<(&str, &str)> = registry
            .entries()
            .iter()
            .map(|e| (e.library, e.name))
            .collect();
        named_keys.sort_unstable();
        for pair in named_keys.windows(2) {
            assert_ne!(
                pair[0], pair[1],
                "duplicate named symbol {}!{}",
                pair[0].0, pair[0].1
            );
        }

        let mut ord_keys: alloc::vec::Vec<(&str, u16)> = registry
            .ordinal_entries()
            .iter()
            .map(|e| (e.library, e.ordinal))
            .collect();
        ord_keys.sort_unstable();
        for pair in ord_keys.windows(2) {
            assert_ne!(
                pair[0], pair[1],
                "duplicate ordinal symbol {}!#{}",
                pair[0].0, pair[0].1
            );
        }
    }

    #[test]
    fn symbol_registry_canonicalizes_wave_c_appmodel_and_downlevel_shell32() {
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-appmodel-runtime-l1-1-1.dll"),
            "kernel32.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-appmodel-runtime-l1-1-2.dll"),
            "kernel32.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name(
                "ext-ms-win-kernel32-package-current-l1-1-0.dll"
            ),
            "kernel32.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-downlevel-shell32-l1-1-0.dll"),
            "shell32.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-appmodel_custom.dll"),
            "api-ms-win-appmodel_custom.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("api-ms-win-downlevel-custom-l1-1-0.dll"),
            "api-ms-win-downlevel-custom-l1-1-0.dll"
        );
        assert_eq!(
            SymbolRegistry::canonicalize_library_name("combase.dll"),
            "ole32.dll"
        );
    }
}
