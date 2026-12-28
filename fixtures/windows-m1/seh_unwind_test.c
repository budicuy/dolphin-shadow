/* Copyright (c) budicuy by dolphin developer 2026 */
/* Fixture PE64 Wave 2A: .pdata, CONTEXT 1232B, RtlVirtualUnwind, RtlUnwindEx, dan VEH + RaiseException. */

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int i32;
typedef void *HANDLE;
typedef void *PVOID;

#define STD_OUTPUT_HANDLE ((u32)-11)
#define EXCEPTION_CONTINUE_EXECUTION (-1)
#define EXCEPTION_CONTINUE_SEARCH 0

typedef struct _RUNTIME_FUNCTION {
    u32 BeginAddress;
    u32 EndAddress;
    u32 UnwindData;
} RUNTIME_FUNCTION;

typedef struct __declspec(align(16)) _X64_CONTEXT {
    u64 PHome[6];
    u32 ContextFlags;
    u32 MxCsr;
    u16 SegCs, SegDs, SegEs, SegFs, SegGs, SegSs;
    u32 EFlags;
    u64 Dr[6];
    u64 Rax;
    u64 Rcx;
    u64 Rdx;
    u64 Rbx;
    u64 Rsp;
    u64 Rbp;
    u64 Rsi;
    u64 Rdi;
    u64 R8;
    u64 R9;
    u64 R10;
    u64 R11;
    u64 R12;
    u64 R13;
    u64 R14;
    u64 R15;
    u64 Rip;
    u8 FltSave[512];
    u8 VectorRegister[416];
    u64 VectorControl;
    u64 DebugControl;
    u64 LastBranchToRip;
    u64 LastBranchFromRip;
    u64 LastExceptionToRip;
    u64 LastExceptionFromRip;
} X64_CONTEXT;

_Static_assert(sizeof(X64_CONTEXT) == 1232, "CONTEXT must be 1232 bytes");
_Static_assert(__builtin_offsetof(X64_CONTEXT, Rsp) == 0x98, "Rsp offset mismatch");
_Static_assert(__builtin_offsetof(X64_CONTEXT, Rip) == 0xF8, "Rip offset mismatch");

typedef struct _EXCEPTION_RECORD {
    u32 ExceptionCode;
    u32 ExceptionFlags;
    u64 ExceptionRecord;
    u64 ExceptionAddress;
    u32 NumberParameters;
    u32 Padding0;
    u64 ExceptionInformation[15];
} EXCEPTION_RECORD;

typedef struct _EXCEPTION_POINTERS {
    EXCEPTION_RECORD *ExceptionRecord;
    X64_CONTEXT *ContextRecord;
} EXCEPTION_POINTERS;

typedef i32 (__cdecl *PVECTORED_EXCEPTION_HANDLER)(EXCEPTION_POINTERS *ExceptionInfo);

__declspec(dllimport) HANDLE GetStdHandle(u32 nStdHandle);
__declspec(dllimport) i32 WriteFile(HANDLE hFile, const void *lpBuffer, u32 nBytes, u32 *lpWritten, void *lpOverlapped);
__declspec(dllimport) void ExitProcess(u32 uExitCode);
__declspec(dllimport) u32 TlsAlloc(void);
__declspec(dllimport) i32 TlsSetValue(u32 dwTlsIndex, PVOID lpTlsValue);
__declspec(dllimport) PVOID TlsGetValue(u32 dwTlsIndex);
__declspec(dllimport) i32 TlsFree(u32 dwTlsIndex);
__declspec(dllimport) RUNTIME_FUNCTION *RtlLookupFunctionEntry(u64 ControlPc, u64 *ImageBase, void *HistoryTable);
__declspec(dllimport) u64 RtlVirtualUnwind(u32 HandlerType, u64 ImageBase, u64 ControlPc, const RUNTIME_FUNCTION *FunctionEntry, X64_CONTEXT *ContextRecord, u64 *HandlerData, u64 *EstablisherFrame, void *ContextPointers);
__declspec(dllimport) void RtlCaptureContext(X64_CONTEXT *ContextRecord);
__declspec(dllimport) void RtlUnwindEx(u64 TargetFrame, u64 TargetIp, const EXCEPTION_RECORD *ExceptionRecord, u64 ReturnValue, X64_CONTEXT *ContextRecord, void *HistoryTable);
__declspec(dllimport) u64 AddVectoredExceptionHandler(u32 First, PVECTORED_EXCEPTION_HANDLER Handler);
__declspec(dllimport) u32 RemoveVectoredExceptionHandler(u64 Handle);
__declspec(dllimport) void RaiseException(u32 dwExceptionCode, u32 dwExceptionFlags, u32 nNumberOfArguments, const u64 *lpArguments);

static HANDLE g_stdout;
static u32 g_tls_slot;
static u32 g_veh_order[4];
static u32 g_veh_count;
static u32 g_veh_code;
static u32 g_veh_params;
static u64 g_veh_arg0;
static u64 g_veh_addr;
static u64 g_veh_tls_val;
static u64 g_veh_self_handle;
static u32 g_veh_self_removed;
static volatile u64 g_sink;
static volatile u64 g_unwind_ret;
static X64_CONTEXT g_unwind_target_ctx;

static void write_str(const char *s) {
    u32 len = 0;
    u32 written = 0;
    while (s[len] != '\0') {
        len++;
    }
    (void)WriteFile(g_stdout, s, len, &written, (void *)0);
}

static void fail(const char *msg, u32 code) {
    write_str("FAIL ");
    write_str(msg);
    write_str("\n");
    ExitProcess(code);
}

static void zero_bytes(void *ptr, u32 count) {
    u8 *p = (u8 *)ptr;
    for (u32 i = 0; i < count; i++) {
        p[i] = 0;
    }
}

__declspec(noinline) static u64 outer_marker_end(void) {
    g_sink += 1;
    return g_sink;
}

__declspec(noinline) static i32 inner_frame(u64 outer_base, u64 outer_begin, u64 outer_end) {
    volatile u64 scratch[8];
    scratch[0] = outer_begin;
    scratch[1] = outer_end;
    g_sink += scratch[0] & 0xF;

    X64_CONTEXT ctx;
    zero_bytes(&ctx, (u32)sizeof(ctx));
    RtlCaptureContext(&ctx);

    u64 inner_base = 0;
    RUNTIME_FUNCTION *inner_fn = RtlLookupFunctionEntry(ctx.Rip, &inner_base, (void *)0);
    if (inner_fn == (RUNTIME_FUNCTION *)0) {
        return 10;
    }
    if (inner_base != outer_base) {
        return 11;
    }
    u64 inner_pc = ctx.Rip - inner_base;
    if (inner_pc < inner_fn->BeginAddress || inner_pc >= inner_fn->EndAddress) {
        return 12;
    }
    write_str("PASS PDATA_LOOKUP\n");

    u64 handler_data = 0;
    u64 establisher = 0;
    (void)RtlVirtualUnwind(0, inner_base, ctx.Rip, inner_fn, &ctx, &handler_data, &establisher, (void *)0);

    u64 unwound_rva = ctx.Rip - outer_base;
    if (unwound_rva < outer_begin || unwound_rva >= outer_end) {
        return 20;
    }
    write_str("PASS VIRTUAL_UNWIND\n");
    return 0;
}

__declspec(noinline) static i32 outer_frame(void) {
    volatile u64 local_buf[8];
    local_buf[0] = 0x12345678ULL;
    g_sink = local_buf[0];

    u64 outer_base = 0;
    RUNTIME_FUNCTION *outer_fn = RtlLookupFunctionEntry((u64)&outer_frame, &outer_base, (void *)0);
    if (outer_fn == (RUNTIME_FUNCTION *)0 || outer_base == 0) {
        return 1;
    }
    u64 outer_rva = (u64)&outer_frame - outer_base;
    if (outer_rva < outer_fn->BeginAddress || outer_rva >= outer_fn->EndAddress) {
        return 2;
    }

    i32 rc = inner_frame(outer_base, outer_fn->BeginAddress, outer_fn->EndAddress);
    (void)outer_marker_end();
    return rc;
}

static i32 veh_first(EXCEPTION_POINTERS *info) {
    if (g_veh_count < 4) {
        g_veh_order[g_veh_count++] = 1;
    }
    if (info != (EXCEPTION_POINTERS *)0 && info->ExceptionRecord != (EXCEPTION_RECORD *)0) {
        g_veh_code = info->ExceptionRecord->ExceptionCode;
        g_veh_params = info->ExceptionRecord->NumberParameters;
        g_veh_arg0 = info->ExceptionRecord->ExceptionInformation[0];
        g_veh_addr = info->ExceptionRecord->ExceptionAddress;
    }
    g_veh_tls_val = (u64)TlsGetValue(g_tls_slot);
    if (g_veh_self_handle != 0) {
        g_veh_self_removed = RemoveVectoredExceptionHandler(g_veh_self_handle);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static i32 veh_second(EXCEPTION_POINTERS *info) {
    (void)info;
    if (g_veh_count < 4) {
        g_veh_order[g_veh_count++] = 2;
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}

__declspec(noinline) static void unwind_ex_landing(void) {
    /* Dipanggil lewat RtlUnwindEx dengan nilai rax = 0x12345678 dan rsp valid dari mainCRTStartup. */
    u64 captured_rax = 0;
    __asm__ volatile("movq %%rax, %0" : "=r"(captured_rax));
    g_unwind_ret = captured_rax;
    if (g_unwind_ret != 0x12345678ULL) {
        fail("UNWIND_EX_RAX", 41);
    }
    write_str("PASS RTL_UNWIND_EX\n");
    write_str("SEH_UNWIND_OK\n");
    ExitProcess(0);
}

void mainCRTStartup(void) {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);

    i32 unwind_rc = outer_frame();
    if (unwind_rc != 0) {
        fail("UNWIND", (u32)unwind_rc);
    }

    g_tls_slot = TlsAlloc();
    if (g_tls_slot == 0xFFFFFFFFU) {
        fail("TLS_ALLOC", 30);
    }
    if (!TlsSetValue(g_tls_slot, (PVOID)0xCAFEBABEULL)) {
        fail("TLS_SET", 31);
    }

    u64 h_second = AddVectoredExceptionHandler(0, veh_second);
    u64 h_first = AddVectoredExceptionHandler(1, veh_first);
    if (h_first == 0 || h_second == 0) {
        fail("VEH_ADD", 32);
    }
    g_veh_self_handle = h_first;

    u64 exe_base = 0;
    (void)RtlLookupFunctionEntry((u64)&outer_frame, &exe_base, (void *)0);

    u64 args[2];
    args[0] = 0x1122334455667788ULL;
    args[1] = 0xAABBCCDDEEFF0011ULL;
    RaiseException(0xE0001234U, 0, 2, args);

    if (g_veh_count != 2 || g_veh_order[0] != 1 || g_veh_order[1] != 2) {
        fail("VEH_ORDER", 33);
    }
    if (g_veh_code != 0xE0001234U || g_veh_params != 2 || g_veh_arg0 != 0x1122334455667788ULL) {
        fail("VEH_RECORD", 34);
    }
    if (g_veh_tls_val != 0xCAFEBABEULL) {
        fail("VEH_TLS", 35);
    }
    if (exe_base == 0 || g_veh_addr < exe_base || g_veh_addr >= exe_base + 0x10000ULL) {
        fail("VEH_CALLER_RIP", 39);
    }
    if (g_veh_self_removed == 0) {
        fail("VEH_SELF_REM", 36);
    }
    if (RemoveVectoredExceptionHandler(h_second) == 0) {
        fail("VEH_REM2", 37);
    }
    if (RemoveVectoredExceptionHandler(h_first) != 0) {
        fail("VEH_REM_DUP", 38);
    }
    (void)TlsFree(g_tls_slot);

    write_str("PASS VEH_RAISE\n");

    zero_bytes(&g_unwind_target_ctx, (u32)sizeof(g_unwind_target_ctx));
    RtlCaptureContext(&g_unwind_target_ctx);
    /* Pindahkan rsp mundur 8 byte (slot return address palsu ter-align 16-byte) agar fungsi C biasa bisa dieksekusi. */
    g_unwind_target_ctx.Rsp = (g_unwind_target_ctx.Rsp & ~0xFULL) - 0x28ULL;
    RtlUnwindEx(0, (u64)&unwind_ex_landing, (const EXCEPTION_RECORD *)0, 0x12345678ULL, &g_unwind_target_ctx, (void *)0);
    fail("UNWIND_EX_RETURNED", 40);
}
