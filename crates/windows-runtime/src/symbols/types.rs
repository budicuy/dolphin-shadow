// Copyright (c) budicuy by dolphin developer 2026
//! Definisi `SymbolId`, entri katalog simbol, dan hasil audit impor PE32+.

use portable_executable::{RelativeVirtualAddress, SymbolLookup};
use smallvec::SmallVec;

/// SymbolId - Identifikator unik untuk seluruh simbol host Win64.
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

    // --- CRT inti: Modul & DLL ---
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

    // --- CRT inti: FLS ---
    /// Mengalokasikan slot Fiber-Local Storage (dengan callback opsional).
    FlsAlloc,
    /// Membaca nilai slot FLS.
    FlsGetValue,
    /// Menulis nilai slot FLS.
    FlsSetValue,
    /// Membebaskan slot FLS dan memanggil destructor bila terpasang.
    FlsFree,

    // --- CRT inti: Waktu, ANSI & Env ---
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

    // --- CRT inti: Filesystem minimal ---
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

    // --- CRT inti: Subset `msvcrt.dll` ---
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

    // --- Threads & VM: Threading & Process ---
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

    // --- Threads & VM: NTSync Lengkap & ANSI ---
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

    // --- Threads & VM: User-Space Futex Primitives ---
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

    // --- Threads & VM: Virtual Memory ---
    /// Mengubah proteksi halaman memori virtual.
    VirtualProtect,
    /// Mengambil `MEMORY_BASIC_INFORMATION` untuk satu alamat virtual.
    VirtualQuery,

    // --- SEH / Unwind x64 Ramping ---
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

    // --- DXVK Non-Grafis (91 simbol) ---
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

    // --- Grafis Dasar (`USER32.dll` 25 + `GDI32.dll` 21) ---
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
    /// Simbol bernama domain OS inti (berindeks ke `OS_CORE_EXTRA_SYMBOLS`).
    OsCore(u16),
    /// Simbol ordinal domain OS inti (berindeks ke `OS_CORE_ORDINALS`).
    OsCoreOrdinal(u16),
    /// Simbol bernama domain jaringan dan media (berindeks ke `NET_MEDIA_EXTRA_SYMBOLS`).
    NetMedia(u16),
    /// Simbol ordinal domain jaringan dan media (berindeks ke `NET_MEDIA_ORDINALS`).
    NetMediaOrdinal(u16),
    /// Simbol bernama domain input dan XInput (berindeks ke `INPUT_XINPUT_EXTRA_SYMBOLS`).
    InputXInput(u16),
    /// Simbol ordinal domain input dan XInput (berindeks ke `INPUT_XINPUT_ORDINALS`).
    InputXInputOrdinal(u16),
    /// Simbol bernama domain loader ekstensi (0..2) dan SDK/kriptografi (2..89).
    SdkCrypto(u16),
    /// Simbol ordinal domain SDK/kriptografi (berindeks ke `SDK_CRYPTO_ORDINALS`).
    SdkCryptoOrdinal(u16),
    /// Simbol bernama domain CRT dan plugin (berindeks ke `CRT_PLUGINS_EXTRA_SYMBOLS`).
    CrtPlugins(u16),
    /// Simbol bernama domain browser dan GUI (berindeks ke `BROWSER_GUI_EXTRA_SYMBOLS`).
    BrowserGui(u16),
    /// Simbol ordinal domain browser dan GUI (berindeks ke `BROWSER_GUI_ORDINALS`).
    BrowserGuiOrdinal(u16),
    /// Simbol bernama domain kompatibilitas sistem dan telemetri (`SYSTEM_COMPAT_EXTRA_SYMBOLS`).
    SystemCompat(u16),
    /// Simbol ordinal domain kompatibilitas sistem (`SYSTEM_COMPAT_ORDINALS`).
    SystemCompatOrdinal(u16),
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

/// BUNDLED_SIDECAR_DLLS - 16 DLL sidecar open-source resmi (Wine 10.0, DXVK, vkd3d-proton).
pub const BUNDLED_SIDECAR_DLLS: &[&str] = &[
    // Wine 10.0 (10)
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "msvcp140.dll",
    "msvcp140_1.dll",
    "msvcp140_2.dll",
    "concrt140.dll",
    "xaudio2_9.dll",
    "comctl32.dll",
    "riched20.dll",
    "msftedit.dll",
    // DXVK (4)
    "d3d9.dll",
    "d3d10core.dll",
    "d3d11.dll",
    "dxgi.dll",
    // vkd3d-proton (2)
    "d3d12.dll",
    "d3d12core.dll",
];

/// is_bundled_sidecar_dll - Mengecek apakah nama DLL kanonis termasuk sidecar bundel resmi.
///
/// # Parameters
/// - `canonical_library`: Nama DLL kanonis lowercase ASCII.
///
/// # Returns
/// `true` jika DLL dipasok oleh bundel sidecar (Wine 10.0 / DXVK / vkd3d-proton).
///
/// # Context
/// Fungsi `no_std` murni tanpa alokasi heap maupun `unsafe`.
pub fn is_bundled_sidecar_dll(canonical_library: &str) -> bool {
    for &dll in BUNDLED_SIDECAR_DLLS {
        if dll == canonical_library {
            return true;
        }
    }
    false
}

/// SymbolStatus - Status ketersediaan simbol hasil audit statis.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolStatus {
    /// Simbol tersedia di host Rust dan dipetakan ke `SymbolId`.
    Ready(SymbolId),
    /// Simbol berasal dari DLL sidecar yang dibundel (Wine 10.0 / DXVK / vkd3d-proton).
    Bundled,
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
    /// Status ketersediaan simbol (`Ready`, `Bundled`, atau `Missing`).
    pub status: SymbolStatus,
}

/// ImportAuditReport - Ringkasan audit seluruh impor PE32+.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportAuditReport<'a> {
    /// Daftar seluruh simbol impor hasil audit (inline hingga 64 entri).
    pub entries: SmallVec<[AuditedSymbol<'a>; 64]>,
    /// Jumlah simbol berstatus `Ready`.
    pub ready_count: usize,
    /// Jumlah simbol berstatus `Bundled`.
    pub bundled_count: usize,
    /// Jumlah simbol berstatus `Missing`.
    pub missing_count: usize,
}

