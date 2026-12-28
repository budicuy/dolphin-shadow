// Copyright (c) budicuy by dolphin developer 2026
// Fixture PE64 freestanding untuk verifikasi Wave 3C: XInput aliases + #100,
// raw input/pointer lock USER32, 6 simbol OS tersisa, dan prioritas builtin vulkan-1.dll.

#include <stdint.h>

typedef void *HANDLE;
typedef void *HMODULE;
typedef const char *LPCSTR;
typedef uint32_t DWORD;
typedef int32_t BOOL;
typedef uint16_t WORD;
typedef uint8_t BYTE;

#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define ERROR_DEVICE_NOT_CONNECTED 1167u
#define RID_INPUT 0x10000003u

typedef struct {
    WORD wButtons;
    BYTE bLeftTrigger;
    BYTE bRightTrigger;
    int16_t sThumbLX;
    int16_t sThumbLY;
    int16_t sThumbRX;
    int16_t sThumbRY;
} XINPUT_GAMEPAD;

typedef struct {
    DWORD dwPacketNumber;
    XINPUT_GAMEPAD Gamepad;
} XINPUT_STATE;

typedef struct {
    int32_t left;
    int32_t top;
    int32_t right;
    int32_t bottom;
} RECT;

typedef struct {
    uint16_t usUsagePage;
    uint16_t usUsage;
    uint32_t dwFlags;
    void *hwndTarget;
} RAWINPUTDEVICE;

__declspec(dllimport) HANDLE GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL WriteFile(HANDLE h, const void *buf, DWORD len, DWORD *written, void *ov);
__declspec(dllimport) void ExitProcess(DWORD code);
__declspec(dllimport) HMODULE LoadLibraryA(LPCSTR name);
__declspec(dllimport) void *GetProcAddress(HMODULE mod, LPCSTR name);
__declspec(dllimport) HANDLE GetProcessHeap(void);
__declspec(dllimport) uint64_t SetThreadAffinityMask(HANDLE thread, uint64_t mask);
__declspec(dllimport) DWORD SetHandleCount(DWORD count);
__declspec(dllimport) BOOL HeapSetInformation(HANDLE heap, DWORD cls, const void *info, uint64_t len);
__declspec(dllimport) DWORD GetVersion(void);
__declspec(dllimport) BOOL HeapDestroy(HANDLE heap);

__declspec(dllimport) DWORD XInputGetState(DWORD user, XINPUT_STATE *state);

__declspec(dllimport) BOOL RegisterRawInputDevices(const RAWINPUTDEVICE *devs, DWORD count, DWORD sz);
__declspec(dllimport) DWORD GetRawInputData(void *hraw, DWORD cmd, void *data, DWORD *size, DWORD hdr);
__declspec(dllimport) BOOL ClipCursor(const RECT *rect);
__declspec(dllimport) int32_t ShowCursor(BOOL show);

static DWORD cstr_len(const char *s) {
    DWORD n = 0;
    while (s[n] != 0) n++;
    return n;
}

static void print_str(const char *s) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD written = 0;
    WriteFile(out, s, cstr_len(s), &written, 0);
}

static void fail(DWORD code, const char *msg) {
    print_str("FAIL: ");
    print_str(msg);
    print_str("\n");
    ExitProcess(code);
}

void mainCRTStartup(void) {
    // 1. Verifikasi ketiga alias XInput & ordinal #100 (XInputGetStateEx).
    HMODULE x14 = LoadLibraryA("xinput1_4.dll");
    HMODULE x13 = LoadLibraryA("xinput1_3.dll");
    HMODULE x91 = LoadLibraryA("xinput9_1_0.dll");
    if (!x14 || !x13 || !x91) {
        fail(1, "xinput alias LoadLibraryA failed");
    }
    void *fn_std = GetProcAddress(x14, "XInputGetState");
    void *fn_ex = GetProcAddress(x14, (LPCSTR)(uintptr_t)100);
    if (!fn_std || !fn_ex || fn_std == fn_ex) {
        fail(2, "xinput ordinal #100 missing or aliased to XInputGetState");
    }

    // 2. Uji XInputGetState(0) aman (0 atau 1167) dan slot 4 selalu 1167.
    XINPUT_STATE st = {0};
    DWORD rc0 = XInputGetState(0, &st);
    if (rc0 != 0 && rc0 != ERROR_DEVICE_NOT_CONNECTED) {
        fail(3, "XInputGetState(0) unexpected status");
    }
    if (XInputGetState(4, &st) != ERROR_DEVICE_NOT_CONNECTED) {
        fail(4, "XInputGetState(4) must return ERROR_DEVICE_NOT_CONNECTED");
    }

    // 3. Uji builtin vulkan-1.dll mengalahkan berkas dummy di disk bila ada.
    HMODULE hvk = LoadLibraryA("vulkan-1.dll");
    if (!hvk || !GetProcAddress(hvk, "vkGetInstanceProcAddr")) {
        fail(5, "vulkan-1.dll builtin resolution failed");
    }

    // 4. Uji raw input, ClipCursor, dan ShowCursor tanpa crash.
    RAWINPUTDEVICE dev = {1, 2, 0, 0};
    if (!RegisterRawInputDevices(&dev, 1, sizeof(RAWINPUTDEVICE))) {
        fail(6, "RegisterRawInputDevices failed");
    }
    RECT clip = {0, 0, 640, 480};
    if (!ClipCursor(&clip)) {
        fail(7, "ClipCursor(rect) failed");
    }
    uint8_t buf[64];
    DWORD sz = sizeof(buf);
    (void)GetRawInputData((void *)(uintptr_t)1, RID_INPUT, buf, &sz, 24);
    if (!ClipCursor(0)) {
        fail(8, "ClipCursor(NULL) failed");
    }
    (void)ShowCursor(0);
    (void)ShowCursor(1);

    // 5. Uji simbol OS tambahan Wave 3C (AkSoundEngine / XInputInterface64).
    if (SetThreadAffinityMask((HANDLE)0, 0x3) == 0) {
        fail(9, "SetThreadAffinityMask failed");
    }
    if (SetHandleCount(512) != 512) {
        fail(10, "SetHandleCount failed");
    }
    if (!HeapSetInformation(GetProcessHeap(), 0, 0, 0)) {
        fail(11, "HeapSetInformation failed");
    }
    if ((GetVersion() & 0xFFu) != 10u) {
        fail(12, "GetVersion major != 10");
    }
    if (HeapDestroy(GetProcessHeap()) != 0) {
        fail(13, "HeapDestroy(PROCESS_HEAP) must fail");
    }

    print_str("PASS: wave3c-complete\n");
    ExitProcess(0);
}
