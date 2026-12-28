// Copyright (c) budicuy by dolphin developer 2026
#include <stdint.h>

typedef void* HANDLE;
typedef void* HMODULE;
typedef uint32_t DWORD;
typedef uint32_t ULONG;
typedef int32_t BOOL;
typedef uint8_t BOOLEAN;
typedef const char* LPCSTR;
typedef const uint16_t* LPCWSTR;

typedef BOOLEAN (__stdcall *SystemFunction036Fn)(void* buf, ULONG len);

__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall WriteFile(
    HANDLE hFile,
    const void* lpBuffer,
    DWORD nNumberOfBytesToWrite,
    DWORD* lpNumberOfBytesWritten,
    void* lpOverlapped
);
__declspec(dllimport) void __stdcall ExitProcess(DWORD uExitCode);
__declspec(dllimport) HMODULE __stdcall LoadLibraryA(LPCSTR lpLibFileName);
__declspec(dllimport) HMODULE __stdcall LoadLibraryW(LPCWSTR lpLibFileName);
__declspec(dllimport) void* __stdcall GetProcAddress(HMODULE hModule, LPCSTR lpProcName);

static void write_stdout(const char* text, DWORD len) {
    HANDLE out = GetStdHandle((DWORD)-11);
    DWORD written = 0;
    (void)WriteFile(out, text, len, &written, 0);
}

static void fail(const char* msg, DWORD len, DWORD code) {
    write_stdout(msg, len);
    ExitProcess(code);
}

void mainCRTStartup(void) {
    HMODULE h_k32 = LoadLibraryW(L"kernel32.dll");
    HMODULE h_kbase = LoadLibraryW(L"kernelbase.dll");
    HMODULE h_fibers = LoadLibraryW(L"api-ms-win-core-fibers-l1-1-1.dll");
    HMODULE h_ntuser = LoadLibraryW(L"ext-ms-win-ntuser-dialogbox-l1-1-0.dll");
    if (!h_k32 || !h_kbase || !h_fibers || !h_ntuser) {
        fail("FAIL: forward-dll\n", 18, 10);
    }

    HMODULE h_adv = LoadLibraryA("advapi32.dll");
    if (!h_adv) {
        fail("FAIL: advapi32\n", 15, 11);
    }
    SystemFunction036Fn rtl_gen_random =
        (SystemFunction036Fn)GetProcAddress(h_adv, "SystemFunction036");
    if (!rtl_gen_random) {
        fail("FAIL: SystemFunction036-missing\n", 32, 12);
    }

    if (rtl_gen_random(0, 16) != 0) {
        fail("FAIL: rand-null\n", 16, 13);
    }
    if (rtl_gen_random(0, 0) != 1) {
        fail("FAIL: rand-zero\n", 16, 14);
    }

    uint8_t buf[32];
    for (int i = 0; i < 32; ++i) {
        buf[i] = 0;
    }
    if (rtl_gen_random(buf, 32) != 1) {
        fail("FAIL: rand-fill\n", 16, 15);
    }
    int nonzero = 0;
    for (int i = 0; i < 32; ++i) {
        if (buf[i] != 0) {
            nonzero = 1;
            break;
        }
    }
    if (!nonzero) {
        fail("FAIL: rand-all-zero\n", 20, 16);
    }

    HMODULE h_missing = LoadLibraryW(L"missing_probe_4a.dll");
    if (h_missing != 0) {
        fail("FAIL: missing-dll-loaded\n", 25, 17);
    }
    void* p_missing = GetProcAddress(h_k32, "MissingProc4A");
    if (p_missing != 0) {
        fail("FAIL: missing-proc-found\n", 25, 18);
    }

    write_stdout("PASS: wave4a-complete\n", 22);
    ExitProcess(0);
}
