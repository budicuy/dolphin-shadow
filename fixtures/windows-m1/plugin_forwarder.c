typedef unsigned int u32;
typedef int i32;
typedef void *handle_t;

i32 __stdcall LocalTag(void) {
    return 42;
}

i32 __stdcall DllMain(handle_t module, u32 reason, void *reserved) {
    (void)module;
    (void)reason;
    (void)reserved;
    return 1;
}
