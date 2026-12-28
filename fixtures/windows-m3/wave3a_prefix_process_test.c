// Copyright (c) budicuy by dolphin developer 2026
#include <stdint.h>

typedef int32_t BOOL;
typedef uint32_t DWORD;
typedef uint16_t WCHAR;
typedef uint64_t HANDLE;
typedef uint64_t HMODULE;
typedef uint64_t HKEY;
typedef void *PVOID;

#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define INFINITE 0xFFFFFFFFU
#define INVALID_HANDLE_VALUE ((HANDLE)-1)
#define TH32CS_SNAPPROCESS 0x00000002U
#define PAGE_READWRITE 0x04U
#define FILE_MAP_ALL_ACCESS 0x000F001FU

typedef struct {
    DWORD dwSize;
    DWORD cntUsage;
    DWORD th32ProcessID;
    DWORD pad0;
    uint64_t th32DefaultHeapID;
    DWORD th32ModuleID;
    DWORD cntThreads;
    DWORD th32ParentProcessID;
    int32_t pcPriClassBase;
    DWORD dwFlags;
    WCHAR szExeFile[260];
} PROCESSENTRY32W;

typedef struct {
    DWORD dwFileAttributes;
    DWORD ftCreationTime[2];
    DWORD ftLastAccessTime[2];
    DWORD ftLastWriteTime[2];
    DWORD nFileSizeHigh;
    DWORD nFileSizeLow;
    DWORD dwReserved0;
    DWORD dwReserved1;
    WCHAR cFileName[260];
    WCHAR cAlternateFileName[14];
} WIN32_FIND_DATAW;

typedef struct {
    DWORD cb;
    DWORD pad0;
    uint64_t lpReserved;
    uint64_t lpDesktop;
    uint64_t lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize;
    DWORD dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    uint16_t wShowWindow, cbReserved2;
    DWORD pad1;
    uint64_t lpReserved2, hStdInput, hStdOutput, hStdError;
} STARTUPINFOW;

typedef struct {
    HANDLE hProcess;
    HANDLE hThread;
    DWORD dwProcessId;
    DWORD dwThreadId;
} PROCESS_INFORMATION;

__declspec(dllimport) void __stdcall ExitProcess(DWORD code);
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD id);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE h, const void *buf, DWORD len, DWORD *written, PVOID ov);
__declspec(dllimport) DWORD __stdcall GetModuleFileNameW(HMODULE h, WCHAR *buf, DWORD size);
__declspec(dllimport) DWORD __stdcall GetLogicalDrives(void);
__declspec(dllimport) HMODULE __stdcall LoadLibraryA(const char *name);
__declspec(dllimport) HMODULE __stdcall LoadLibraryW(const WCHAR *name);
__declspec(dllimport) PVOID __stdcall GetProcAddress(HMODULE h, const char *name_or_ord);
__declspec(dllimport) HANDLE __stdcall CreateToolhelp32Snapshot(DWORD flags, DWORD pid);
__declspec(dllimport) BOOL __stdcall Process32FirstW(HANDLE snap, PROCESSENTRY32W *entry);
__declspec(dllimport) BOOL __stdcall Process32NextW(HANDLE snap, PROCESSENTRY32W *entry);
__declspec(dllimport) BOOL __stdcall FindClose(HANDLE h);
__declspec(dllimport) HANDLE __stdcall FindFirstFileExW(const WCHAR *p, DWORD lvl, WIN32_FIND_DATAW *d, DWORD op, PVOID f, DWORD fl);
__declspec(dllimport) BOOL __stdcall CreateProcessW(const WCHAR *app, WCHAR *cmd, PVOID pa, PVOID ta, BOOL inh, DWORD fl, PVOID env, const WCHAR *cwd, const STARTUPINFOW *si, PROCESS_INFORMATION *pi);
__declspec(dllimport) DWORD __stdcall WaitForSingleObject(HANDLE h, DWORD ms);
__declspec(dllimport) BOOL __stdcall GetExitCodeProcess(HANDLE h, DWORD *code);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE h);
__declspec(dllimport) HANDLE __stdcall CreateFileMappingW(HANDLE file, PVOID sec, DWORD prot, DWORD hi, DWORD lo, const WCHAR *name);
__declspec(dllimport) PVOID __stdcall MapViewOfFile(HANDLE map, DWORD acc, DWORD hi, DWORD lo, uint64_t bytes);
__declspec(dllimport) BOOL __stdcall UnmapViewOfFile(const void *addr);
__declspec(dllimport) DWORD __stdcall RegCreateKeyExW(HKEY hk, const WCHAR *sub, DWORD r, WCHAR *c, DWORD o, DWORD s, PVOID sec, HKEY *out, DWORD *disp);
__declspec(dllimport) DWORD __stdcall RegSetValueExW(HKEY hk, const WCHAR *name, DWORD r, DWORD t, const void *data, DWORD cb);
__declspec(dllimport) DWORD __stdcall RegGetValueW(HKEY hk, const WCHAR *sub, const WCHAR *name, DWORD fl, DWORD *t, void *data, DWORD *cb);
__declspec(dllimport) DWORD __stdcall RegCloseKey(HKEY hk);
__declspec(dllimport) DWORD __stdcall BCryptGenRandom(PVOID alg, uint8_t *buf, DWORD cb, DWORD fl);
__declspec(dllimport) DWORD __stdcall SHGetKnownFolderPath(const uint8_t *rfid, DWORD fl, HANDLE tok, WCHAR **out);
__declspec(dllimport) DWORD __stdcall NtQuerySystemInformation(DWORD cls, void *buf, DWORD len, DWORD *ret);

static void print_str(const char *s) {
    DWORD len = 0;
    while (s[len] != 0) len++;
    DWORD written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, len, &written, (PVOID)0);
}

static int wstr_eq_ascii(const WCHAR *w, const char *a) {
    DWORD i = 0;
    while (a[i] != 0) {
        WCHAR wa = w[i];
        WCHAR ca = (WCHAR)(uint8_t)a[i];
        if (wa >= 'A' && wa <= 'Z') wa += 32;
        if (ca >= 'A' && ca <= 'Z') ca += 32;
        if (wa != ca) return 0;
        i++;
    }
    return w[i] == 0;
}

static int wstr_contains_ascii(const WCHAR *w, const char *sub) {
    for (DWORD i = 0; w[i] != 0; i++) {
        DWORD j = 0;
        while (sub[j] != 0) {
            WCHAR wa = w[i + j];
            WCHAR ca = (WCHAR)(uint8_t)sub[j];
            if (wa >= 'A' && wa <= 'Z') wa += 32;
            if (ca >= 'A' && ca <= 'Z') ca += 32;
            if (wa != ca) break;
            j++;
        }
        if (sub[j] == 0) return 1;
    }
    return 0;
}

void mainCRTStartup(void) {
    // 1. GetModuleFileNameW & non-Z GetLogicalDrives
    WCHAR mod_path[260];
    DWORD mlen = GetModuleFileNameW(0, mod_path, 260);
    if (mlen == 0 || !wstr_contains_ascii(mod_path, "D:\\")) {
        print_str("FAIL: GetModuleFileNameW\n");
        ExitProcess(1);
    }
    DWORD drives = GetLogicalDrives();
    if ((drives & (1U << 2)) == 0 || (drives & (1U << 3)) == 0 || (drives & (1U << 25)) != 0) {
        print_str("FAIL: GetLogicalDrives\n");
        ExitProcess(2);
    }
    print_str("OK: prefix-drives\n");

    // 2. SHGetKnownFolderPath(FOLDERID_LocalAppDataLow)
    static const uint8_t FOLDERID_LocalAppDataLow[16] = {
        0xA4, 0xA1, 0x20, 0xA5, 0x80, 0x17, 0xF6, 0x4F,
        0xBD, 0x18, 0x16, 0x73, 0x43, 0xC5, 0xAF, 0x16
    };
    WCHAR *low_path = (WCHAR *)0;
    if (SHGetKnownFolderPath(FOLDERID_LocalAppDataLow, 0, 0, &low_path) != 0 ||
        low_path == (WCHAR *)0 || !wstr_contains_ascii(low_path, "LocalLow")) {
        print_str("FAIL: SHGetKnownFolderPath\n");
        ExitProcess(3);
    }
    print_str("OK: known-folder\n");

    // 3. FindFirstFileExW on C:\windows\Fonts\*
    WIN32_FIND_DATAW fd;
    static const WCHAR fonts_pat[] = u"C:\\windows\\Fonts\\*";
    HANDLE ffind = FindFirstFileExW(fonts_pat, 0, &fd, 0, (PVOID)0, 0);
    if (ffind != INVALID_HANDLE_VALUE) {
        FindClose(ffind);
    }
    print_str("OK: find-fonts\n");

    // 4. Toolhelp32 + NtQuerySystemInformation parent emulation (PID 4000 steam.exe)
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    int saw_steam = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 4000 && wstr_eq_ascii(pe.szExeFile, "steam.exe")) {
                saw_steam = 1;
            }
        } while (Process32NextW(snap, &pe));
    }
    FindClose(snap);
    if (!saw_steam) {
        print_str("FAIL: Toolhelp32 steam.exe\n");
        ExitProcess(4);
    }
    uint8_t sys_buf[1024];
    DWORD ret_len = 0;
    if (NtQuerySystemInformation(5, sys_buf, sizeof(sys_buf), &ret_len) != 0 || ret_len < 512) {
        print_str("FAIL: NtQuerySystemInformation\n");
        ExitProcess(5);
    }
    print_str("OK: parent-emulation\n");

    // 5. Registry + BCryptGenRandom + FileMapping
    HKEY hk = 0;
    DWORD disp = 0;
    static const WCHAR reg_key[] = u"Software\\Wave3A";
    static const WCHAR reg_val[] = u"Magic";
    DWORD magic_in = 0x55AA1234U;
    DWORD magic_out = 0;
    DWORD cb = sizeof(magic_out);
    if (RegCreateKeyExW(0x80000001ULL, reg_key, 0, (WCHAR *)0, 0, 0, (PVOID)0, &hk, &disp) != 0 ||
        RegSetValueExW(hk, reg_val, 0, 4, &magic_in, sizeof(magic_in)) != 0 ||
        RegGetValueW(hk, (WCHAR *)0, reg_val, 0, (DWORD *)0, &magic_out, &cb) != 0 ||
        magic_out != magic_in) {
        print_str("FAIL: Registry\n");
        ExitProcess(6);
    }
    RegCloseKey(hk);

    uint8_t rnd[16];
    for (DWORD i = 0; i < 16; i++) rnd[i] = 0;
    if (BCryptGenRandom((PVOID)0, rnd, 16, 2) != 0) {
        print_str("FAIL: BCryptGenRandom\n");
        ExitProcess(7);
    }
    HANDLE hmap = CreateFileMappingW(INVALID_HANDLE_VALUE, (PVOID)0, PAGE_READWRITE, 0, 4096, (WCHAR *)0);
    uint8_t *view = (uint8_t *)MapViewOfFile(hmap, FILE_MAP_ALL_ACCESS, 0, 0, 4096);
    if (view == (uint8_t *)0) {
        print_str("FAIL: MapViewOfFile\n");
        ExitProcess(8);
    }
    view[0] = 0xAB;
    UnmapViewOfFile(view);
    CloseHandle(hmap);
    print_str("OK: reg-rng-map\n");

    // 6. TracedStub ordinal call wldap32.dll!#14
    HMODULE ldap = LoadLibraryA("wldap32.dll");
    typedef uint64_t (__stdcall *stub_fn)(void);
    stub_fn fn14 = (stub_fn)GetProcAddress(ldap, (const char *)(uintptr_t)14);
    if (fn14 == (stub_fn)0) {
        print_str("FAIL: wldap32 #14 missing\n");
        ExitProcess(9);
    }
    (void)fn14();
    (void)fn14();
    print_str("OK: wldap32-stub\n");

    // 7. CreateProcessW child helper + NTSync WaitForSingleObject + GetExitCodeProcess == 42
    STARTUPINFOW si;
    for (DWORD i = 0; i < sizeof(si); i++) ((uint8_t *)&si)[i] = 0;
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    for (DWORD i = 0; i < sizeof(pi); i++) ((uint8_t *)&pi)[i] = 0;
    static const WCHAR child_path[] = u"D:\\wave3a_child_helper.exe";
    if (!CreateProcessW(child_path, (WCHAR *)0, (PVOID)0, (PVOID)0, 0, 0, (PVOID)0, (WCHAR *)0, &si, &pi)) {
        print_str("FAIL: CreateProcessW\n");
        ExitProcess(10);
    }
    // Idiom Win32 standar: tutup hThread sebelum menunggu hProcess (uji refcount).
    if (pi.hThread == pi.hProcess || !CloseHandle(pi.hThread)) {
        print_str("FAIL: CloseHandle(hThread)\n");
        ExitProcess(12);
    }
    DWORD wr = WaitForSingleObject(pi.hProcess, 5000);
    DWORD child_code = 0;
    GetExitCodeProcess(pi.hProcess, &child_code);
    CloseHandle(pi.hProcess);
    if (wr != 0 || child_code != 42) {
        print_str("FAIL: child exit code\n");
        ExitProcess(11);
    }
    print_str("PASS: wave3a-complete\n");
    ExitProcess(0);
}
