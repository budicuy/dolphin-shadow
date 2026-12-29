// Copyright (c) budicuy by dolphin developer 2026
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned long long u64;
typedef long long i64;
typedef int i32;
typedef void *HANDLE;

#define STD_OUTPUT_HANDLE ((u32)-11)
#define E_NOINTERFACE 0x80004002u

typedef struct {
    u64 first;
    u64 last;
    u64 end;
} OnexitTable;

typedef i32 (*OnexitFn)(void);

__declspec(dllimport) HANDLE GetStdHandle(u32 nStdHandle);
__declspec(dllimport) i32 WriteFile(HANDLE hFile, const void *buf, u32 len, u32 *written, void *ov);
__declspec(dllimport) void ExitProcess(u32 code);
__declspec(dllimport) u32 SetThreadExecutionState(u32 flags);
__declspec(dllimport) i32 lstrlenA(const char *s);
__declspec(dllimport) i32 GetProductInfo(u32 maj, u32 min, u32 spm, u32 spn, u32 *out);

__declspec(dllimport) u32 DirectInput8Create(u64 hinst, u32 ver, const void *iid, u64 *ppv, u64 outer);
__declspec(dllimport) i32 StrCmpW(const u16 *a, const u16 *b);
__declspec(dllimport) i32 PathMatchSpecW(const u16 *file, const u16 *spec);

__declspec(dllimport) u64 LoadCursorW(u64 hinst, u64 name);
__declspec(dllimport) i32 SetProcessDPIAware(void);
__declspec(dllimport) i32 PostMessageW(u64 hwnd, u32 msg, u64 wp, i64 lp);
__declspec(dllimport) u32 GetQueueStatus(u32 flags);

__declspec(dllimport) i32 _initialize_onexit_table(OnexitTable *t);
__declspec(dllimport) i32 _register_onexit_function(OnexitTable *t, OnexitFn fn);
__declspec(dllimport) i32 _execute_onexit_table(OnexitTable *t);
__declspec(dllimport) i32 atoi(const char *s);
__declspec(dllimport) double sqrt(double x);
__declspec(dllimport) void *malloc(u64 n);
__declspec(dllimport) void free(void *p);

__declspec(dllimport) i32 __std_type_info_compare(const void *lhs, const void *rhs);
__declspec(dllimport) void *memcpy(void *dst, const void *src, u64 n);
__declspec(dllimport) void *memset(void *dst, i32 val, u64 n);
__declspec(dllimport) i32 memcmp(const void *a, const void *b, u64 n);

static i32 g_onexit_hit = 0;
int _fltused = 0;

static i32 onexit_cb(void) {
    g_onexit_hit = 1;
    return 0;
}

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

    u64 di = 0xDEADBEEFull;
    u32 hr = DirectInput8Create(0, 0x0800, (const void *)0, &di, 0);
    if (hr == E_NOINTERFACE && di == 0) {
        emit(out, "DINPUT8_OK=1\n");
    } else {
        emit(out, "DINPUT8_OK=0\n");
        ok = 0;
    }

    u32 prev = SetThreadExecutionState(0x80000003u);
    u32 cur = SetThreadExecutionState(0);
    u32 prod = 0;
    i32 pi_ok = GetProductInfo(10, 0, 0, 0, &prod);
    if (prev == 0x80000000u && cur == 0x80000003u && lstrlenA("hello") == 5 && pi_ok == 1 && prod == 0x30u) {
        emit(out, "EXEC_STATE_OK=1\n");
    } else {
        emit(out, "EXEC_STATE_OK=0\n");
        ok = 0;
    }

    u16 w1[] = { 'A', 'b', 'c', 0 };
    u16 w2[] = { 'a', 'b', 'c', 0 };
    u16 fn[] = { 't', 'e', 's', 't', '.', 'd', 'l', 'l', 0 };
    u16 sp[] = { '*', '.', 'd', 'l', 'l', 0 };
    if (StrCmpW(w1, w1) == 0 && StrCmpW(w1, w2) < 0 && PathMatchSpecW(fn, sp) == 1) {
        emit(out, "STRCMP_OK=1\n");
    } else {
        emit(out, "STRCMP_OK=0\n");
        ok = 0;
    }

    OnexitTable tbl;
    i32 t_ok = _initialize_onexit_table(&tbl) == 0
        && _register_onexit_function(&tbl, onexit_cb) == 0
        && _execute_onexit_table(&tbl) == 0
        && g_onexit_hit == 1;
    void *blk = malloc(16);
    if (blk != (void *)0) {
        memset(blk, 0x33, 16);
        free(blk);
    }
    if (t_ok && atoi(" -42") == -42 && sqrt(9.0) == 3.0 && blk != (void *)0) {
        emit(out, "UCRT_OK=1\n");
    } else {
        emit(out, "UCRT_OK=0\n");
        ok = 0;
    }

    u64 cur_h = LoadCursorW(0, 32512);
    i32 dpi = SetProcessDPIAware();
    i32 posted = PostMessageW(0x100, 0x0401, 1, 2);
    u32 qs = GetQueueStatus(0xFFFFu);
    if (cur_h != 0 && dpi == 1 && posted == 1 && (qs & 0x0008u) != 0) {
        emit(out, "USER32_OK=1\n");
    } else {
        emit(out, "USER32_OK=0\n");
        ok = 0;
    }

    u8 a[4] = { 1, 2, 3, 4 };
    u8 b[4] = { 0, 0, 0, 0 };
    memcpy(b, a, 4);
    if (memcmp(a, b, 4) != 0) {
        ok = 0;
    }
    i32 cmp = __std_type_info_compare(a, a);
    if (cmp == 777) {
        emit(out, "VCR_SOURCE=DISK\n");
    } else if (cmp == 0) {
        emit(out, "VCR_SOURCE=BUILTIN\n");
    } else {
        emit(out, "VCR_SOURCE=ERROR\n");
        ok = 0;
    }

    if (ok) {
        emit(out, "PASS: wave5a-complete\n");
        ExitProcess(0);
    }
    ExitProcess(1);
}
