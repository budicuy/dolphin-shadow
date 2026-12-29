// Copyright (c) budicuy by dolphin developer 2026
typedef unsigned long long u64;
typedef unsigned int u32;
typedef int i32;

__declspec(dllexport) i32 __std_type_info_compare(const void *lhs, const void *rhs) {
    (void)lhs;
    (void)rhs;
    return 777;
}

__declspec(dllexport) void *memcpy(void *dst, const void *src, u64 n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (u64 i = 0; i < n; ++i) {
        d[i] = s[i];
    }
    return dst;
}

__declspec(dllexport) void *memset(void *dst, i32 val, u64 n) {
    unsigned char *d = (unsigned char *)dst;
    unsigned char b = (unsigned char)(val & 0xFF);
    for (u64 i = 0; i < n; ++i) {
        d[i] = b;
    }
    return dst;
}

__declspec(dllexport) i32 memcmp(const void *a, const void *b, u64 n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    for (u64 i = 0; i < n; ++i) {
        if (pa[i] != pb[i]) {
            return (i32)pa[i] - (i32)pb[i];
        }
    }
    return 0;
}

i32 __stdcall DllMain(void *hinst, u32 reason, void *reserved) {
    (void)hinst;
    (void)reason;
    (void)reserved;
    return 1;
}
