typedef unsigned int u32;
typedef unsigned long long u64;
typedef int i32;
typedef void *handle_t;

#define STD_OUTPUT_HANDLE ((u32)-11)
#define WAIT_OBJECT_0 0u
#define WAIT_TIMEOUT 0x102u
#define INFINITE 0xFFFFFFFFu

__declspec(dllimport) handle_t __stdcall GetStdHandle(u32 std_handle);
__declspec(dllimport) i32 __stdcall WriteFile(handle_t file, const void *buffer, u32 bytes_to_write, u32 *bytes_written, void *overlapped);
__declspec(dllimport) handle_t __stdcall CreateEventW(void *attrs, i32 manual_reset, i32 initial_state, const unsigned short *name);
__declspec(dllimport) i32 __stdcall SetEvent(handle_t event);
__declspec(dllimport) i32 __stdcall ResetEvent(handle_t event);
__declspec(dllimport) u32 __stdcall WaitForSingleObject(handle_t handle, u32 timeout_ms);
__declspec(dllimport) i32 __stdcall CloseHandle(handle_t handle);
__declspec(dllimport) void __stdcall ExitProcess(u32 exit_code);

void mainCRTStartup(void) {
    static const char message[] = "Hello from Windows PE64!\n";
    handle_t stdout_handle = GetStdHandle(STD_OUTPUT_HANDLE);
    u32 written = 0;
    if (!WriteFile(stdout_handle, message, 25, &written, 0) || written != 25) {
        ExitProcess(1);
    }

    handle_t event = CreateEventW(0, 1, 0, 0);
    if (!event) {
        ExitProcess(2);
    }
    if (WaitForSingleObject(event, 0) != WAIT_TIMEOUT) {
        ExitProcess(10);
    }
    if (!SetEvent(event)) {
        ExitProcess(13);
    }
    if (WaitForSingleObject(event, INFINITE) != WAIT_OBJECT_0) {
        ExitProcess(11);
    }
    if (!ResetEvent(event)) {
        ExitProcess(14);
    }
    if (WaitForSingleObject(event, 0) != WAIT_TIMEOUT) {
        ExitProcess(12);
    }
    if (!CloseHandle(event)) {
        ExitProcess(15);
    }

    ExitProcess(0);
}
