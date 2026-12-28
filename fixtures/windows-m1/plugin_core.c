typedef unsigned int u32;
typedef int i32;
typedef void *handle_t;

#define STD_OUTPUT_HANDLE ((u32)-11)
__declspec(dllimport) handle_t __stdcall GetStdHandle(u32 std_handle);
__declspec(dllimport) i32 __stdcall WriteFile(handle_t file, const void *buf, u32 len, u32 *written, void *ov);

static void print_tag(const char *tag, u32 len) {
    u32 written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), tag, len, &written, 0);
}

i32 __stdcall AddNumbers(i32 a, i32 b) {
    return a + b;
}

i32 __stdcall MultiplyNumbers(i32 a, i32 b) {
    return a * b;
}

i32 __stdcall DllMain(handle_t module, u32 reason, void *reserved) {
    (void)module;
    (void)reserved;
    if (reason == 1u) {
        print_tag("CORE_ATTACH\n", 12);
    } else if (reason == 0u) {
        print_tag("CORE_DETACH\n", 12);
    }
    return 1;
}
