// Copyright (c) budicuy by dolphin developer 2026
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned long long u64;
typedef int i32;
typedef unsigned char u8;
typedef void *HANDLE;

#define STD_OUTPUT_HANDLE ((u32)-11)

typedef struct {
    i32 left;
    i32 top;
    i32 right;
    i32 bottom;
} RECT;

__declspec(dllimport) HANDLE GetStdHandle(u32 nStdHandle);
__declspec(dllimport) i32 WriteFile(HANDLE hFile, const void *buf, u32 len, u32 *written, void *ov);
__declspec(dllimport) void ExitProcess(u32 code);
__declspec(dllimport) i32 lstrcmpW(const u16 *a, const u16 *b);
__declspec(dllimport) i32 CheckRemoteDebuggerPresent(u64 proc, i32 *present);
__declspec(dllimport) i32 LCIDToLocaleName(u32 lcid, u16 *out, i32 cap, u32 flags);

__declspec(dllimport) u32 DwmIsCompositionEnabled(i32 *pfEnabled);
__declspec(dllimport) i32 OpenPrinterW(const u16 *name, u64 *out_printer, const void *defaults);
__declspec(dllimport) u32 DocPropOrd203(void);
__declspec(dllimport) u64 OpenThemeData(u64 hwnd, const u16 *cls);
__declspec(dllimport) u32 ThemeOrd47(void);
__declspec(dllimport) i32 ShellOrd680(void);
__declspec(dllimport) const u16 *PathFindExtensionW(const u16 *path);
__declspec(dllimport) u64 ShlwOrd12(void);
__declspec(dllimport) u32 OaOrd10(void);

__declspec(dllimport) i32 EqualRect(const RECT *a, const RECT *b);
__declspec(dllimport) i32 SetPropW(u64 hwnd, const u16 *key, u64 val);
__declspec(dllimport) u64 GetPropW(u64 hwnd, const u16 *key);
__declspec(dllimport) u32 RegisterWindowMessageW(const u16 *name);
__declspec(dllimport) i32 EnumDisplaySettingsExW(const u16 *dev, u32 mode, u8 *dm, u32 flags);

__declspec(dllimport) u64 CreateSolidBrush(u32 color);

static void emit(HANDLE out, const char *s) {
    u32 n = 0;
    while (s[n] != '\0') {
        n++;
    }
    u32 written = 0;
    WriteFile(out, s, n, &written, (void *)0);
}

void mainCRTStartup(void) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    i32 ok = 1;

    u64 printer = 0xDEADBEEFull;
    i32 p_ok = OpenPrinterW((const u16 *)0, &printer, (const void *)0);
    u32 p203 = DocPropOrd203();
    if (p_ok == 0 && printer == 0 && p203 == 0x80004001u) {
        emit(out, "WINSPOOL_OK=1\n");
    } else {
        emit(out, "WINSPOOL_OK=0\n");
        ok = 0;
    }

    u64 th = OpenThemeData(0, (const u16 *)0);
    u32 t47 = ThemeOrd47();
    if (th == 0 && t47 == 0x80004001u) {
        emit(out, "UXTHEME_OK=1\n");
    } else {
        emit(out, "UXTHEME_OK=0\n");
        ok = 0;
    }

    i32 enabled = 1;
    u32 hr = DwmIsCompositionEnabled(&enabled);
    if (hr == 0 && enabled == 0) {
        emit(out, "DWM_OK=1\n");
    } else {
        emit(out, "DWM_OK=0\n");
        ok = 0;
    }

    u16 fname[] = { 'a', '.', 'd', 'l', 'l', 0 };
    const u16 *ext = PathFindExtensionW(fname);
    if (ShellOrd680() == 0 && ShlwOrd12() == 0 && OaOrd10() == 0x80004001u && ext == &fname[1]) {
        emit(out, "ORDINALS_OK=1\n");
    } else {
        emit(out, "ORDINALS_OK=0\n");
        ok = 0;
    }

    u16 wa[] = { 'A', 'b', 0 };
    u16 wb[] = { 'a', 'b', 0 };
    i32 dbg = 1;
    u16 loc[16];
    i32 loc_n = LCIDToLocaleName(0x0409u, loc, 16, 0);
    if (lstrcmpW(wa, wa) == 0 && lstrcmpW(wa, wb) < 0 && CheckRemoteDebuggerPresent(~0ull, &dbg) == 1 && dbg == 0 && loc_n == 6) {
        emit(out, "K32_CEF_OK=1\n");
    } else {
        emit(out, "K32_CEF_OK=0\n");
        ok = 0;
    }

    RECT r = { 0, 0, 10, 10 };
    u16 prop[] = { 'P', 'r', 'o', 'p', 0 };
    u8 dm[256];
    for (u32 i = 0; i < 256; ++i) {
        dm[i] = 0;
    }
    u32 msg = RegisterWindowMessageW(prop);
    if (EqualRect(&r, &r) == 1
        && SetPropW(0x123, prop, 0xCAFEull) == 1
        && GetPropW(0x123, prop) == 0xCAFEull
        && msg >= 0xC000u && msg <= 0xFFFFu
        && EnumDisplaySettingsExW((const u16 *)0, 0, dm, 0) == 1
        && EnumDisplaySettingsExW((const u16 *)0, 1, dm, 0) == 0) {
        emit(out, "USER32_CEF_OK=1\n");
    } else {
        emit(out, "USER32_CEF_OK=0\n");
        ok = 0;
    }

    if (CreateSolidBrush(0x00FF00u) != 0) {
        emit(out, "GDI32_CEF_OK=1\n");
    } else {
        emit(out, "GDI32_CEF_OK=0\n");
        ok = 0;
    }

    if (ok) {
        emit(out, "PASS: wave5b-complete\n");
        ExitProcess(0);
    }
    ExitProcess(1);
}
