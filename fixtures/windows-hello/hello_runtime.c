typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int i32;
typedef void *handle_t;

#define STD_OUTPUT_HANDLE ((u32)-11)
#define FILE_TYPE_CHAR 2u
#define HEAP_ZERO_MEMORY 0x08u
#define MEM_COMMIT_RESERVE 0x3000u
#define PAGE_READWRITE 0x04u
#define MEM_RELEASE 0x8000u

__declspec(dllimport) handle_t __stdcall GetStdHandle(u32 std_handle);
__declspec(dllimport) u32 __stdcall GetFileType(handle_t handle);
__declspec(dllimport) i32 __stdcall WriteConsoleW(handle_t handle, const u16 *buffer, u32 chars_to_write, u32 *chars_written, void *reserved);
__declspec(dllimport) u32 __stdcall GetCurrentProcessId(void);
__declspec(dllimport) u32 __stdcall GetCurrentThreadId(void);
__declspec(dllimport) void __stdcall SetLastError(u32 error_code);
__declspec(dllimport) u32 __stdcall GetLastError(void);
__declspec(dllimport) handle_t __stdcall GetProcessHeap(void);
__declspec(dllimport) void *__stdcall HeapAlloc(handle_t heap, u32 flags, u64 bytes);
__declspec(dllimport) void *__stdcall HeapReAlloc(handle_t heap, u32 flags, void *mem, u64 bytes);
__declspec(dllimport) i32 __stdcall HeapFree(handle_t heap, u32 flags, void *mem);
__declspec(dllimport) void *__stdcall VirtualAlloc(void *address, u64 size, u32 alloc_type, u32 protect);
__declspec(dllimport) i32 __stdcall VirtualFree(void *address, u64 size, u32 free_type);
__declspec(dllimport) u32 __stdcall TlsAlloc(void);
__declspec(dllimport) i32 __stdcall TlsSetValue(u32 index, void *value);
__declspec(dllimport) void *__stdcall TlsGetValue(u32 index);
__declspec(dllimport) i32 __stdcall TlsFree(u32 index);
__declspec(dllimport) void __stdcall ExitProcess(u32 exit_code);

void mainCRTStartup(void) {
    handle_t stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
    if (GetFileType(stdout_handle) != FILE_TYPE_CHAR) {
        ExitProcess(1);
    }
    if (GetCurrentProcessId() == 0 || GetCurrentThreadId() == 0) {
        ExitProcess(2);
    }
    SetLastError(0x1234u);
    if (GetLastError() != 0x1234u) {
        ExitProcess(3);
    }

    handle_t heap = GetProcessHeap();
    u8 *block = (u8 *)HeapAlloc(heap, HEAP_ZERO_MEMORY, 32);
    if (!block) {
        ExitProcess(4);
    }
    for (u32 i = 0; i < 32; ++i) {
        if (block[i] != 0) {
            ExitProcess(5);
        }
    }
    block[0] = 0xAB;
    block[31] = 0xCD;

    block = (u8 *)HeapReAlloc(heap, HEAP_ZERO_MEMORY, block, 128);
    if (!block || block[0] != 0xAB || block[31] != 0xCD || block[127] != 0) {
        ExitProcess(6);
    }
    if (!HeapFree(heap, 0, block)) {
        ExitProcess(7);
    }

    u8 *page = (u8 *)VirtualAlloc(0, 4096, MEM_COMMIT_RESERVE, PAGE_READWRITE);
    if (!page) {
        ExitProcess(8);
    }
    page[0] = 0x55;
    if (page[0] != 0x55 || !VirtualFree(page, 0, MEM_RELEASE)) {
        ExitProcess(9);
    }

    u32 tls_index = TlsAlloc();
    void *sentinel = (void *)0xCAFEBABEull;
    if (tls_index == 0xFFFFFFFFu) {
        ExitProcess(10);
    }
    if (!TlsSetValue(tls_index, sentinel) || TlsGetValue(tls_index) != sentinel) {
        ExitProcess(11);
    }
    if (!TlsFree(tls_index)) {
        ExitProcess(12);
    }

    static const u16 message[] = {
        'R', 'u', 'n', 't', 'i', 'm', 'e', ' ', 'O', 'K', '\n'
    };
    u32 written = 0;
    if (!WriteConsoleW(stdout_handle, message, 11, &written, 0) || written != 11) {
        ExitProcess(13);
    }

    ExitProcess(0);
}
