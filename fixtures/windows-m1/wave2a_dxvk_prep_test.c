/* Copyright (c) budicuy by dolphin developer 2026 */
/* Fixture PE64 Wave 2A: uji KERNEL32 baru, msvcrt baru, ADVAPI32, SETUPAPI, dan VERSION. */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int i32;
typedef void *HANDLE;

#define STD_OUTPUT_HANDLE ((u32)-11)
#define INVALID_HANDLE_VALUE ((u64)0xFFFFFFFFFFFFFFFFULL)
#define ERROR_FILE_NOT_FOUND 2U

typedef struct _SYSTEM_INFO {
    u16 wProcessorArchitecture;
    u16 wReserved;
    u32 dwPageSize;
    u64 lpMinimumApplicationAddress;
    u64 lpMaximumApplicationAddress;
    u64 dwActiveProcessorMask;
    u32 dwNumberOfProcessors;
    u32 dwProcessorType;
    u32 dwAllocationGranularity;
    u16 wProcessorLevel;
    u16 wProcessorRevision;
} SYSTEM_INFO;

typedef struct _FILETIME {
    u32 dwLowDateTime;
    u32 dwHighDateTime;
} FILETIME;

typedef struct _LUID {
    u32 LowPart;
    i32 HighPart;
} LUID;

typedef struct _CRITICAL_SECTION {
    u64 DebugInfo;
    i32 LockCount;
    i32 RecursionCount;
    u64 OwningThread;
    u64 LockSemaphore;
    u64 SpinCount;
} CRITICAL_SECTION;

__declspec(dllimport) HANDLE GetStdHandle(u32 nStdHandle);
__declspec(dllimport) i32 WriteFile(HANDLE hFile, const void *lpBuffer, u32 nBytes, u32 *lpWritten, void *lpOverlapped);
__declspec(dllimport) void ExitProcess(u32 uExitCode);
__declspec(dllimport) void GetSystemInfo(SYSTEM_INFO *lpSystemInfo);
__declspec(dllimport) void GetSystemTimeAsFileTime(FILETIME *lpSystemTimeAsFileTime);
__declspec(dllimport) i32 WideCharToMultiByte(u32 cp, u32 flags, const u16 *wide, i32 wide_len, char *mb, i32 mb_len, const char *def, i32 *used);
__declspec(dllimport) void InitializeCriticalSection(CRITICAL_SECTION *cs);
__declspec(dllimport) i32 TryEnterCriticalSection(CRITICAL_SECTION *cs);
__declspec(dllimport) void LeaveCriticalSection(CRITICAL_SECTION *cs);
__declspec(dllimport) void DeleteCriticalSection(CRITICAL_SECTION *cs);
__declspec(dllimport) i32 SwitchToThread(void);
__declspec(dllimport) i32 DeleteFileW(const u16 *path);

__declspec(dllimport) void *memmove(void *dst, const void *src, u64 count);
__declspec(dllimport) u32 strtoul(const char *s, const char **endptr, i32 base);
__declspec(dllimport) u64 _strtoui64(const char *s, const char **endptr, i32 base);
__declspec(dllimport) void *fopen(const char *path, const char *mode);
__declspec(dllimport) i32 fclose(void *stream);
__declspec(dllimport) i32 fseek(void *stream, i32 offset, i32 origin);
__declspec(dllimport) i32 ftell(void *stream);
__declspec(dllimport) i32 fputc(i32 ch, void *stream);
__declspec(dllimport) i32 getc(void *stream);
__declspec(dllimport) i32 ungetc(i32 ch, void *stream);

__declspec(dllimport) i32 AllocateLocallyUniqueId(LUID *luid);
__declspec(dllimport) u32 RegOpenKeyExA(u64 hkey, const char *subkey, u32 opts, u32 sam, u64 *out);
__declspec(dllimport) u32 RegCloseKey(u64 hkey);
__declspec(dllimport) u64 SetupDiGetClassDevsW(const void *guid, const u16 *enumerator, u64 hwnd, u32 flags);
__declspec(dllimport) u32 GetFileVersionInfoSizeA(const char *filename, u32 *handle_out);

static HANDLE g_stdout;

static void write_str(const char *s) {
    u32 len = 0;
    u32 written = 0;
    while (s[len] != '\0') {
        len++;
    }
    (void)WriteFile(g_stdout, s, len, &written, (void *)0);
}

static void fail(const char *msg, u32 code) {
    write_str("FAIL ");
    write_str(msg);
    write_str("\n");
    ExitProcess(code);
}

void mainCRTStartup(void) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);

    SYSTEM_INFO si;
    GetSystemInfo(&si);
    if (si.wProcessorArchitecture != 9 || si.dwPageSize != 4096) {
        fail("SYSINFO", 1);
    }

    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    u64 ticks = ((u64)ft.dwHighDateTime << 32) | (u64)ft.dwLowDateTime;
    if (ticks < 130000000000000000ULL) {
        fail("FILETIME", 2);
    }

    u16 wbuf[4] = { 'D', 'X', '1', 0 };
    char abuf[8] = { 0 };
    if (WideCharToMultiByte(65001, 0, wbuf, -1, abuf, 8, (const char *)0, (i32 *)0) != 4 ||
        abuf[0] != 'D' || abuf[1] != 'X' || abuf[2] != '1' || abuf[3] != '\0') {
        fail("WCTOMB", 3);
    }

    CRITICAL_SECTION cs;
    InitializeCriticalSection(&cs);
    if (TryEnterCriticalSection(&cs) == 0 || TryEnterCriticalSection(&cs) == 0) {
        fail("TRY_CS", 4);
    }
    LeaveCriticalSection(&cs);
    LeaveCriticalSection(&cs);
    DeleteCriticalSection(&cs);
    (void)SwitchToThread();

    char overlap[8] = "abcdefg";
    (void)memmove(overlap + 2, overlap, 5);
    if (overlap[0] != 'a' || overlap[1] != 'b' || overlap[2] != 'a' || overlap[3] != 'b' || overlap[6] != 'e') {
        fail("MEMMOVE", 5);
    }

    const char *endp = (const char *)0;
    if (strtoul("0x2a!", &endp, 0) != 42U || *endp != '!') {
        fail("STRTOUL", 6);
    }
    if (_strtoui64("0x100000002", &endp, 0) != 0x100000002ULL) {
        fail("STRTOUI64", 7);
    }

    void *f = fopen("C:\\wave2a_tmp.bin", "w+");
    if (f == (void *)0) {
        fail("FOPEN", 8);
    }
    if (fputc('Z', f) != 'Z' || fseek(f, 0, 0) != 0 || ftell(f) != 0) {
        fail("FSEEK", 9);
    }
    i32 ch = getc(f);
    if (ch != 'Z' || ungetc('Y', f) != 'Y' || getc(f) != 'Y') {
        fail("GETC_UNGETC", 10);
    }
    (void)fclose(f);
    u16 del_path[] = { 'C', ':', '\\', 'w', 'a', 'v', 'e', '2', 'a', '_', 't', 'm', 'p', '.', 'b', 'i', 'n', 0 };
    if (DeleteFileW(del_path) == 0) {
        fail("DELETE_FILE", 11);
    }

    LUID l1 = { 0, 0 };
    LUID l2 = { 0, 0 };
    if (AllocateLocallyUniqueId(&l1) == 0 || AllocateLocallyUniqueId(&l2) == 0 || l1.LowPart == l2.LowPart) {
        fail("LUID", 12);
    }
    u64 hkey = 0x55;
    if (RegOpenKeyExA(0, "SOFTWARE\\Missing", 0, 0, &hkey) != ERROR_FILE_NOT_FOUND || hkey != 0) {
        fail("REG_OPEN", 13);
    }
    (void)RegCloseKey(0);
    if (SetupDiGetClassDevsW((const void *)0, (const u16 *)0, 0, 0) != INVALID_HANDLE_VALUE) {
        fail("SETUPAPI", 14);
    }
    if (GetFileVersionInfoSizeA("dxgi.dll", (u32 *)0) != 0) {
        fail("VERSION", 15);
    }

    write_str("WAVE2A_DXVK_PREP_OK\n");
    ExitProcess(0);
}
