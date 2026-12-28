typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int i32;
typedef long long i64;
typedef void *handle_t;
typedef void (__stdcall *fls_cb_t)(void *);
typedef void (__stdcall *init_fn_t)(void);

#define STD_OUTPUT_HANDLE ((u32)-11)
#define GENERIC_READ 0x80000000u
#define GENERIC_WRITE 0x40000000u
#define CREATE_ALWAYS 2u
#define OPEN_EXISTING 3u
#define FILE_BEGIN 0u

__declspec(dllimport) handle_t __stdcall GetStdHandle(u32 std_handle);
__declspec(dllimport) i32 __stdcall WriteFile(handle_t file, const void *buf, u32 len, u32 *written, void *ov);
__declspec(dllimport) i32 __stdcall ReadFile(handle_t file, void *buf, u32 len, u32 *read, void *ov);
__declspec(dllimport) handle_t __stdcall CreateFileA(const char *path, u32 access, u32 share, void *sec, u32 disp, u32 flags, handle_t tmpl);
__declspec(dllimport) handle_t __stdcall CreateFileW(const u16 *path, u32 access, u32 share, void *sec, u32 disp, u32 flags, handle_t tmpl);
__declspec(dllimport) i32 __stdcall SetFilePointerEx(handle_t file, i64 dist, i64 *new_pos, u32 method);
__declspec(dllimport) i32 __stdcall GetFileSizeEx(handle_t file, i64 *size);
__declspec(dllimport) i32 __stdcall CreateDirectoryW(const u16 *path, void *sec);
__declspec(dllimport) i32 __stdcall FlushFileBuffers(handle_t file);
__declspec(dllimport) i32 __stdcall CloseHandle(handle_t handle);
__declspec(dllimport) u32 __stdcall FlsAlloc(fls_cb_t cb);
__declspec(dllimport) void *__stdcall FlsGetValue(u32 idx);
__declspec(dllimport) i32 __stdcall FlsSetValue(u32 idx, void *val);
__declspec(dllimport) i32 __stdcall FlsFree(u32 idx);
__declspec(dllimport) i32 __stdcall QueryPerformanceCounter(i64 *out);
__declspec(dllimport) i32 __stdcall QueryPerformanceFrequency(i64 *out);
__declspec(dllimport) void __stdcall Sleep(u32 ms);
__declspec(dllimport) u64 __stdcall GetTickCount64(void);
__declspec(dllimport) u32 __stdcall GetEnvironmentVariableW(const u16 *name, u16 *buf, u32 size);
__declspec(dllimport) i32 __stdcall MultiByteToWideChar(u32 cp, u32 flags, const char *src, i32 src_len, u16 *dst, i32 dst_cap);
__declspec(dllimport) u32 __stdcall GetLastError(void);
__declspec(dllimport) void __stdcall ExitProcess(u32 code);

__declspec(dllimport) void *malloc(u64 size);
__declspec(dllimport) void *calloc(u64 count, u64 size);
__declspec(dllimport) void *realloc(void *ptr, u64 size);
__declspec(dllimport) void free(void *ptr);
__declspec(dllimport) void *_aligned_malloc(u64 size, u64 align);
__declspec(dllimport) void _aligned_free(void *ptr);
__declspec(dllimport) void *fopen(const char *path, const char *mode);
__declspec(dllimport) void *_wfopen(const u16 *path, const u16 *mode);
__declspec(dllimport) u64 fread(void *buf, u64 sz, u64 cnt, void *stream);
__declspec(dllimport) u64 fwrite(const void *buf, u64 sz, u64 cnt, void *stream);
__declspec(dllimport) i32 fflush(void *stream);
__declspec(dllimport) i32 fclose(void *stream);
__declspec(dllimport) void _initterm(const u64 *start, const u64 *end);
__declspec(dllimport) void _lock(i32 id);
__declspec(dllimport) void _unlock(i32 id);
__declspec(dllimport) i32 *_errno(void);
__declspec(dllimport) i32 _wcsicmp(const u16 *a, const u16 *b);

static u32 g_fls_destroyed = 0;
static u32 g_init_ran = 0;

static void __stdcall on_fls_destroy(void *value) {
    if (value) {
        g_fls_destroyed = 1;
    }
}

static void __stdcall sample_init_fn(void) {
    g_init_ran = 1;
}

void mainCRTStartup(void) {
    // 1. FLS + destructor
    u32 fls_idx = FlsAlloc(on_fls_destroy);
    if (fls_idx == 0xFFFFFFFFu) {
        ExitProcess(1);
    }
    u32 dummy = 99;
    if (!FlsSetValue(fls_idx, &dummy) || FlsGetValue(fls_idx) != &dummy) {
        ExitProcess(2);
    }
    if (!FlsFree(fls_idx) || g_fls_destroyed != 1) {
        ExitProcess(3);
    }

    // 2. Time + ANSI + Env
    i64 freq = 0, t1 = 0, t2 = 0;
    if (!QueryPerformanceFrequency(&freq) || freq <= 0) {
        ExitProcess(4);
    }
    if (!QueryPerformanceCounter(&t1)) {
        ExitProcess(5);
    }
    u64 tick1 = GetTickCount64();
    Sleep(2);
    if (!QueryPerformanceCounter(&t2) || t2 < t1) {
        ExitProcess(6);
    }
    if (GetTickCount64() < tick1) {
        ExitProcess(7);
    }
    static const u16 missing_env[] = {'N','O','_','S','U','C','H','_','E','N','V',0};
    u16 env_buf[16];
    if (GetEnvironmentVariableW(missing_env, env_buf, 16) != 0 || GetLastError() != 203u) {
        ExitProcess(8);
    }
    u16 wide_buf[16];
    if (MultiByteToWideChar(65001u, 0u, "abc", 3, wide_buf, 16) != 3 || wide_buf[0] != 'a' || wide_buf[2] != 'c') {
        ExitProcess(9);
    }

    // 3. Filesystem case-insensitive
    static const u16 dir_path[] = {'C',':','\\','T','e','s','t','D','i','r',0};
    static const u16 file_w[] = {'C',':','\\','t','e','s','t','d','i','r','\\','D','a','t','a','.','t','x','t',0};
    (void)CreateDirectoryW(dir_path, 0);
    handle_t fh = CreateFileW(file_w, GENERIC_READ | GENERIC_WRITE, 0, 0, CREATE_ALWAYS, 0, 0);
    if (fh == (handle_t)-1) {
        ExitProcess(10);
    }
    u32 io = 0;
    if (!WriteFile(fh, "WAVE1A", 6, &io, 0) || io != 6) {
        ExitProcess(11);
    }
    FlushFileBuffers(fh);
    i64 sz = 0, pos = 0;
    if (!GetFileSizeEx(fh, &sz) || sz != 6) {
        ExitProcess(12);
    }
    if (!SetFilePointerEx(fh, 0, &pos, FILE_BEGIN) || pos != 0) {
        ExitProcess(13);
    }
    char rbuf[8] = {0};
    if (!ReadFile(fh, rbuf, 6, &io, 0) || io != 6 || rbuf[0] != 'W' || rbuf[5] != 'A') {
        ExitProcess(14);
    }
    CloseHandle(fh);

    handle_t fh_a = CreateFileA("c:/TESTDIR/data.txt", GENERIC_READ, 0, 0, OPEN_EXISTING, 0, 0);
    if (fh_a == (handle_t)-1) {
        ExitProcess(15);
    }
    CloseHandle(fh_a);

    // 4. Subset msvcrt.dll
    u8 *m = (u8 *)malloc(16);
    u8 *c = (u8 *)calloc(4, 8);
    if (!m || !c || c[31] != 0) {
        ExitProcess(16);
    }
    m[0] = 0x5A;
    m = (u8 *)realloc(m, 64);
    if (!m || m[0] != 0x5A) {
        ExitProcess(17);
    }
    free(m);
    free(c);

    void *al = _aligned_malloc(128, 64);
    if (!al || ((u64)al % 64) != 0) {
        ExitProcess(18);
    }
    _aligned_free(al);

    _lock(0);
    _unlock(0);
    u64 init_table[2] = { (u64)sample_init_fn, 0 };
    _initterm(&init_table[0], &init_table[2]);
    if (g_init_ran != 1) {
        ExitProcess(19);
    }

    static const u16 w1[] = {'A','b','C',0};
    static const u16 w2[] = {'a','B','c',0};
    if (_wcsicmp(w1, w2) != 0) {
        ExitProcess(20);
    }

    void *fp = fopen("C:\\testdir\\crt_file.txt", "w");
    if (!fp) {
        ExitProcess(21);
    }
    if (fwrite("CRT_OK", 1, 6, fp) != 6 || fflush(fp) != 0 || fclose(fp) != 0) {
        ExitProcess(22);
    }
    static const u16 crt_wpath[] = {'c',':','\\','T','E','S','T','D','I','R','\\','C','R','T','_','F','I','L','E','.','T','X','T',0};
    static const u16 crt_wmode[] = {'r',0};
    void *fp2 = _wfopen(crt_wpath, crt_wmode);
    char crt_buf[8] = {0};
    if (!fp2 || fread(crt_buf, 1, 6, fp2) != 6 || fclose(fp2) != 0 || crt_buf[0] != 'C' || crt_buf[5] != 'K') {
        ExitProcess(23);
    }
    if (fopen("C:\\nonexistent_dir_xyz\\missing.txt", "r") != 0 || *_errno() == 0) {
        ExitProcess(24);
    }

    u32 out = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "CRT_FS_TLS_OK\n", 14, &out, 0);
    ExitProcess(0);
}
