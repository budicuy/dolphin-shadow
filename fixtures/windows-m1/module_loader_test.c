typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int i32;
typedef void *handle_t;
typedef i32 (__stdcall *add_fn_t)(i32, i32);
typedef i32 (__stdcall *mul_fn_t)(i32, i32);
typedef i32 (__stdcall *tag_fn_t)(void);

#define STD_OUTPUT_HANDLE ((u32)-11)
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS 4u

__declspec(dllimport) handle_t __stdcall GetStdHandle(u32 std_handle);
__declspec(dllimport) i32 __stdcall WriteFile(handle_t file, const void *buf, u32 len, u32 *written, void *ov);
__declspec(dllimport) handle_t __stdcall LoadLibraryA(const char *name);
__declspec(dllimport) handle_t __stdcall LoadLibraryW(const u16 *name);
__declspec(dllimport) i32 __stdcall FreeLibrary(handle_t module);
__declspec(dllimport) handle_t __stdcall GetModuleHandleA(const char *name);
__declspec(dllimport) handle_t __stdcall GetModuleHandleW(const u16 *name);
__declspec(dllimport) i32 __stdcall GetModuleHandleExA(u32 flags, const void *name_or_addr, handle_t *out);
__declspec(dllimport) i32 __stdcall GetModuleHandleExW(u32 flags, const void *name_or_addr, handle_t *out);
__declspec(dllimport) void *__stdcall GetProcAddress(handle_t module, const char *name_or_ord);
__declspec(dllimport) u32 __stdcall GetModuleFileNameW(handle_t module, u16 *buf, u32 size);
__declspec(dllimport) void __stdcall ExitProcess(u32 exit_code);

void mainCRTStartup(void) {
    handle_t core = LoadLibraryA("PLUGIN_CORE.DLL");
    if (!core) {
        ExitProcess(1);
    }
    static const u16 fwd_name[] = {
        'p','l','u','g','i','n','_','f','o','r','w','a','r','d','e','r','.','d','l','l',0
    };
    handle_t fwd = LoadLibraryW(fwd_name);
    if (!fwd) {
        ExitProcess(2);
    }

    if (GetModuleHandleA("plugin_core.dll") != core) {
        ExitProcess(3);
    }
    if (GetModuleHandleW(fwd_name) != fwd) {
        ExitProcess(4);
    }

    add_fn_t fwd_add = (add_fn_t)GetProcAddress(fwd, "ForwardedAdd");
    if (!fwd_add || fwd_add(19, 23) != 42) {
        ExitProcess(5);
    }

    mul_fn_t core_mul = (mul_fn_t)GetProcAddress(core, (const char *)(u64)2);
    if (!core_mul || core_mul(6, 7) != 42) {
        ExitProcess(6);
    }

    tag_fn_t local_tag = (tag_fn_t)GetProcAddress(fwd, "LocalTag");
    if (!local_tag || local_tag() != 42) {
        ExitProcess(7);
    }

    handle_t from_addr_a = 0;
    handle_t from_addr_w = 0;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (const void *)local_tag, &from_addr_a) || from_addr_a != fwd) {
        ExitProcess(8);
    }
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (const void *)fwd_add, &from_addr_w) || from_addr_w != core) {
        ExitProcess(9);
    }

    u16 mod_path[128];
    u32 path_len = GetModuleFileNameW(core, mod_path, 128);
    if (path_len == 0 || mod_path[0] != 'C' || mod_path[1] != ':') {
        ExitProcess(10);
    }

    if (!FreeLibrary(fwd) || !FreeLibrary(core)) {
        ExitProcess(11);
    }

    u32 written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), "LOADER_OK\n", 10, &written, 0);
    ExitProcess(0);
}
