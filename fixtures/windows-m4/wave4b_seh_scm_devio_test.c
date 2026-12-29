// Copyright (c) budicuy by dolphin developer 2026
#include <stdint.h>

typedef void* HANDLE;
typedef void* HMODULE;
typedef void* SC_HANDLE;
typedef uint32_t DWORD;
typedef int32_t BOOL;
typedef const uint16_t* LPCWSTR;

typedef struct {
    uint32_t service_type;
    uint32_t current_state;
    uint32_t controls_accepted;
    uint32_t win32_exit_code;
    uint32_t service_specific_exit_code;
    uint32_t check_point;
    uint32_t wait_hint;
} SERVICE_STATUS;

typedef struct {
    uint32_t service_type;
    uint32_t current_state;
    uint32_t controls_accepted;
    uint32_t win32_exit_code;
    uint32_t service_specific_exit_code;
    uint32_t check_point;
    uint32_t wait_hint;
    uint32_t process_id;
    uint32_t service_flags;
} SERVICE_STATUS_PROCESS;

typedef struct {
    void* lpBaseOfDll;
    uint32_t SizeOfImage;
    uint32_t _pad;
    void* EntryPoint;
} MODULEINFO;

typedef struct {
    uint32_t ExceptionCode;
    uint32_t ExceptionFlags;
    void* ExceptionRecord;
    void* ExceptionAddress;
    uint32_t NumberParameters;
    uint32_t _pad;
    uint64_t ExceptionInformation[15];
} EXCEPTION_RECORD;

typedef struct {
    uint64_t ControlPc;
    uint64_t ImageBase;
    void* FunctionEntry;
    uint64_t EstablisherFrame;
    uint64_t TargetIp;
    void* ContextRecord;
    void* LanguageHandler;
    void* HandlerData;
    void* HistoryTable;
    uint32_t ScopeIndex;
    uint32_t Fill0;
} DISPATCHER_CONTEXT;

__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD nStdHandle);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE, const void*, DWORD, DWORD*, void*);
__declspec(dllimport) void __stdcall ExitProcess(DWORD);
__declspec(dllimport) DWORD __stdcall GetLastError(void);
__declspec(dllimport) HANDLE __stdcall GetCurrentProcess(void);
__declspec(dllimport) HMODULE __stdcall GetModuleHandleW(LPCWSTR);
__declspec(dllimport) void __stdcall RaiseException(DWORD, DWORD, DWORD, const uint64_t*);
__declspec(dllimport) void __stdcall RtlUnwindEx(void*, void*, EXCEPTION_RECORD*, void*, void*, void*);
__declspec(dllimport) HANDLE __stdcall CreateFileW(LPCWSTR, DWORD, DWORD, void*, DWORD, DWORD, HANDLE);
__declspec(dllimport) BOOL __stdcall DeviceIoControl(HANDLE, DWORD, const void*, DWORD, void*, DWORD, DWORD*, void*);
__declspec(dllimport) BOOL __stdcall CloseHandle(HANDLE);
__declspec(dllimport) int32_t __stdcall GetLocaleInfoEx(LPCWSTR, DWORD, uint16_t*, int32_t);
__declspec(dllimport) BOOL __stdcall K32GetModuleInformation(HANDLE, HMODULE, MODULEINFO*, DWORD);

__declspec(dllimport) SC_HANDLE __stdcall OpenSCManagerW(LPCWSTR, LPCWSTR, DWORD);
__declspec(dllimport) SC_HANDLE __stdcall CreateServiceW(
    SC_HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD,
    LPCWSTR, LPCWSTR, DWORD*, LPCWSTR, LPCWSTR, LPCWSTR
);
__declspec(dllimport) SC_HANDLE __stdcall OpenServiceW(SC_HANDLE, LPCWSTR, DWORD);
__declspec(dllimport) BOOL __stdcall StartServiceW(SC_HANDLE, DWORD, LPCWSTR*);
__declspec(dllimport) BOOL __stdcall ControlService(SC_HANDLE, DWORD, SERVICE_STATUS*);
__declspec(dllimport) BOOL __stdcall DeleteService(SC_HANDLE);
__declspec(dllimport) BOOL __stdcall ChangeServiceConfigW(
    SC_HANDLE, DWORD, DWORD, DWORD, LPCWSTR, LPCWSTR, DWORD*, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR
);
__declspec(dllimport) BOOL __stdcall QueryServiceStatusEx(SC_HANDLE, DWORD, void*, DWORD, DWORD*);
__declspec(dllimport) BOOL __stdcall EnumServicesStatusExW(
    SC_HANDLE, DWORD, DWORD, DWORD, void*, DWORD, DWORD*, DWORD*, DWORD*, LPCWSTR
);
__declspec(dllimport) BOOL __stdcall CloseServiceHandle(SC_HANDLE);

static volatile int g_seh_caught = 0;
static volatile int g_unwind_cleanup = 0;
extern uint8_t seh_catch_resume[];

static void write_stdout(const char* text, DWORD len) {
    HANDLE out = GetStdHandle((DWORD)-11);
    DWORD written = 0;
    (void)WriteFile(out, text, len, &written, 0);
}

static void fail(const char* msg, DWORD len, DWORD code) {
    write_stdout(msg, len);
    ExitProcess(code);
}

uint32_t seh_inner_uhandler(
    EXCEPTION_RECORD* rec,
    uint64_t establisher_frame,
    void* context_record,
    DISPATCHER_CONTEXT* dispatcher_context
) {
    (void)establisher_frame;
    (void)context_record;
    (void)dispatcher_context;
    if ((rec->ExceptionFlags & 0x2u) != 0) {
        g_unwind_cleanup = 1;
    }
    return 1; /* ExceptionContinueSearch */
}

uint32_t seh_outer_ehandler(
    EXCEPTION_RECORD* rec,
    uint64_t establisher_frame,
    void* context_record,
    DISPATCHER_CONTEXT* dispatcher_context
) {
    (void)dispatcher_context;
    if ((rec->ExceptionFlags & 0x2u) == 0 && rec->ExceptionCode == 0xE06D7363u) {
        g_seh_caught = 1;
        RtlUnwindEx((void*)establisher_frame, seh_catch_resume, rec, (void*)0x42, context_record, 0);
    }
    return 1; /* ExceptionContinueSearch */
}

extern void raise_cxx_inner(void);
extern int run_seh_probe(void);

__asm__(
    ".text\n"
    ".globl raise_cxx_inner\n"
    ".def raise_cxx_inner; .scl 2; .type 32; .endef\n"
    ".seh_proc raise_cxx_inner\n"
    "raise_cxx_inner:\n"
    "    subq $40, %rsp\n"
    "    .seh_stackalloc 40\n"
    "    .seh_endprologue\n"
    "    movl $0xE06D7363, %ecx\n"
    "    movl $1, %edx\n"
    "    xorl %r8d, %r8d\n"
    "    xorl %r9d, %r9d\n"
    "    call *__imp_RaiseException(%rip)\n"
    "    addq $40, %rsp\n"
    "    ret\n"
    "    .seh_handler seh_inner_uhandler, @unwind\n"
    ".seh_endproc\n"
    "\n"
    ".globl run_seh_probe\n"
    ".def run_seh_probe; .scl 2; .type 32; .endef\n"
    ".seh_proc run_seh_probe\n"
    "run_seh_probe:\n"
    "    subq $40, %rsp\n"
    "    .seh_stackalloc 40\n"
    "    .seh_endprologue\n"
    "    call raise_cxx_inner\n"
    "    xorl %eax, %eax\n"
    "    jmp .Lseh_done\n"
    ".globl seh_catch_resume\n"
    "seh_catch_resume:\n"
    ".Lseh_done:\n"
    "    addq $40, %rsp\n"
    "    ret\n"
    "    .seh_handler seh_outer_ehandler, @except\n"
    ".seh_endproc\n"
);

void mainCRTStartup(void) {
    int seh_val = run_seh_probe();
    if (g_seh_caught != 1 || seh_val != 0x42) {
        fail("FAIL: seh-catch\n", 16, 10);
    }
    write_stdout("SEH_CAUGHT=1\n", 13);
    if (g_unwind_cleanup != 1) {
        fail("FAIL: unwind-cleanup\n", 21, 11);
    }
    write_stdout("UNWIND_CLEANUP=1\n", 17);

    uint16_t loc_buf[16];
    int32_t loc_len = GetLocaleInfoEx(L"en-US", 0x5C, loc_buf, 16);
    if (loc_len <= 0) {
        fail("FAIL: locale\n", 13, 12);
    }

    HMODULE h_self = GetModuleHandleW(0);
    MODULEINFO mi;
    mi.lpBaseOfDll = 0;
    mi.SizeOfImage = 0;
    mi.EntryPoint = 0;
    if (!K32GetModuleInformation(GetCurrentProcess(), h_self, &mi, sizeof(mi))) {
        fail("FAIL: modinfo\n", 14, 13);
    }
    if (mi.lpBaseOfDll != h_self || mi.SizeOfImage == 0) {
        fail("FAIL: modinfo-val\n", 18, 14);
    }

    SC_HANDLE scm = OpenSCManagerW(0, 0, 0);
    if (!scm) {
        fail("FAIL: OpenSCManagerW\n", 21, 20);
    }
    SC_HANDLE svc = CreateServiceW(
        scm, L"Wave4BProbe", L"Wave4B Probe", 0, 1, 3, 0,
        L"C:\\wave4b.sys", 0, 0, 0, 0, 0
    );
    if (!svc) {
        fail("FAIL: CreateServiceW\n", 21, 21);
    }
    SC_HANDLE svc2 = OpenServiceW(scm, L"wave4bprobe", 0);
    if (!svc2) {
        fail("FAIL: OpenServiceW\n", 19, 22);
    }
    if (!StartServiceW(svc, 0, 0)) {
        fail("FAIL: StartServiceW\n", 20, 23);
    }
    SERVICE_STATUS_PROCESS ssp;
    DWORD needed = 0;
    if (!QueryServiceStatusEx(svc2, 0, &ssp, sizeof(ssp), &needed) || ssp.current_state != 4) {
        fail("FAIL: QueryServiceStatusEx\n", 27, 24);
    }
    if (!ChangeServiceConfigW(svc, 0xFFFFFFFFu, 2, 0, L"C:\\wave4b_v2.sys", 0, 0, 0, 0, 0, 0)) {
        fail("FAIL: ChangeServiceConfigW\n", 27, 25);
    }
    uint8_t enum_buf[512];
    DWORD returned = 0;
    DWORD resume = 0;
    if (!EnumServicesStatusExW(scm, 0, 1, 3, enum_buf, sizeof(enum_buf), &needed, &returned, &resume, 0) || returned != 1) {
        fail("FAIL: EnumServicesStatusExW\n", 28, 26);
    }

    HANDLE h_dev = CreateFileW(L"\\\\.\\Wave4BProbe", 0, 0, 0, 3, 0, 0);
    if (h_dev == (HANDLE)(uint64_t)-1) {
        fail("FAIL: CreateFileW-dev\n", 22, 27);
    }
    DWORD bytes_ret = 99;
    (void)DeviceIoControl(h_dev, 0x00222004u, 0, 0, 0, 0, &bytes_ret, 0);
    if (bytes_ret != 0) {
        fail("FAIL: devio-bytes\n", 18, 28);
    }
    if (!CloseHandle(h_dev)) {
        fail("FAIL: CloseHandle-dev\n", 22, 29);
    }

    HANDLE h_unknown = CreateFileW(L"\\\\.\\UnknownProbe4B", 0, 0, 0, 3, 0, 0);
    if (h_unknown != (HANDLE)(uint64_t)-1) {
        fail("FAIL: unknown-dev-opened\n", 25, 30);
    }

    SERVICE_STATUS stop_st;
    if (!ControlService(svc, 1, &stop_st) || stop_st.current_state != 1) {
        fail("FAIL: ControlService\n", 21, 31);
    }
    if (!DeleteService(svc)) {
        fail("FAIL: DeleteService\n", 20, 32);
    }
    if (!CloseServiceHandle(svc2) || !CloseServiceHandle(svc) || !CloseServiceHandle(scm)) {
        fail("FAIL: CloseServiceHandle\n", 25, 33);
    }

    write_stdout("PASS: wave4b-complete\n", 22);
    ExitProcess(0);
}
