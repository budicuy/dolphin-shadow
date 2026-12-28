// Copyright (c) budicuy by dolphin developer 2026
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef int int32_t;
typedef void *HANDLE;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef uint32_t (*LPTHREAD_START_ROUTINE)(LPVOID);

typedef struct _CRITICAL_SECTION {
    uint64_t debug_info;
    uint32_t lock_count;
    uint32_t recursion_count;
    uint64_t owning_thread;
    uint64_t lock_semaphore;
    uint64_t spin_count;
} CRITICAL_SECTION;

typedef struct _SRWLOCK {
    uint64_t ptr;
} SRWLOCK;

typedef struct _CONDITION_VARIABLE {
    uint64_t ptr;
} CONDITION_VARIABLE;

typedef struct _MEMORY_BASIC_INFORMATION {
    uint64_t base_address;
    uint64_t allocation_base;
    uint32_t allocation_protect;
    uint16_t partition_id;
    uint16_t padding0;
    uint64_t region_size;
    uint32_t state;
    uint32_t protect;
    uint32_t memory_type;
    uint32_t padding1;
} MEMORY_BASIC_INFORMATION;

#define STD_OUTPUT_HANDLE ((uint32_t)-11)
#define WAIT_OBJECT_0 0u
#define WAIT_TIMEOUT 0x102u
#define INFINITE 0xFFFFFFFFu
#define MEM_COMMIT 0x1000u
#define MEM_RESERVE 0x2000u
#define MEM_DECOMMIT 0x4000u
#define MEM_RELEASE 0x8000u
#define PAGE_READONLY 0x02u
#define PAGE_READWRITE 0x04u

extern HANDLE __stdcall GetStdHandle(uint32_t nStdHandle);
extern int32_t __stdcall WriteFile(HANDLE hFile, LPCVOID lpBuffer, uint32_t nBytes, uint32_t *lpWritten, LPVOID lpOverlapped);
extern void __stdcall ExitProcess(uint32_t uExitCode);
extern uint32_t __stdcall GetCurrentThreadId(void);
extern uint32_t __stdcall GetLastError(void);
extern void __stdcall SetLastError(uint32_t dwErrCode);
extern uint32_t __stdcall TlsAlloc(void);
extern LPVOID __stdcall TlsGetValue(uint32_t dwTlsIndex);
extern int32_t __stdcall TlsSetValue(uint32_t dwTlsIndex, LPVOID lpTlsValue);
extern int32_t __stdcall TlsFree(uint32_t dwTlsIndex);
extern LPVOID __stdcall VirtualAlloc(LPVOID lpAddress, uint64_t dwSize, uint32_t flAllocationType, uint32_t flProtect);
extern int32_t __stdcall VirtualFree(LPVOID lpAddress, uint64_t dwSize, uint32_t dwFreeType);
extern int32_t __stdcall VirtualProtect(LPVOID lpAddress, uint64_t dwSize, uint32_t flNewProtect, uint32_t *lpflOldProtect);
extern uint64_t __stdcall VirtualQuery(LPCVOID lpAddress, MEMORY_BASIC_INFORMATION *lpBuffer, uint64_t dwLength);
extern uint32_t __stdcall WaitForSingleObject(HANDLE hHandle, uint32_t dwMilliseconds);
extern uint32_t __stdcall WaitForMultipleObjects(uint32_t nCount, const HANDLE *lpHandles, int32_t bWaitAll, uint32_t dwMilliseconds);
extern int32_t __stdcall CloseHandle(HANDLE hObject);
extern HANDLE __stdcall CreateThread(LPVOID lpAttrs, uint64_t dwStackSize, LPTHREAD_START_ROUTINE lpStart, LPVOID lpParam, uint32_t dwFlags, uint32_t *lpThreadId);
extern void __stdcall ExitThread(uint32_t dwExitCode);
extern int32_t __stdcall GetExitCodeThread(HANDLE hThread, uint32_t *lpExitCode);
extern uint32_t __stdcall GetThreadId(HANDLE Thread);
extern HANDLE __stdcall GetCurrentThread(void);
extern HANDLE __stdcall GetCurrentProcess(void);
extern int32_t __stdcall DuplicateHandle(HANDLE hSrcProc, HANDLE hSrcHandle, HANDLE hDstProc, HANDLE *lpDstHandle, uint32_t dwAccess, int32_t bInherit, uint32_t dwOptions);
extern HANDLE __stdcall CreateEventA(LPVOID lpAttrs, int32_t bManualReset, int32_t bInitialState, const char *lpName);
extern HANDLE __stdcall CreateMutexW(LPVOID lpAttrs, int32_t bInitialOwner, const uint16_t *lpName);
extern int32_t __stdcall ReleaseMutex(HANDLE hMutex);
extern HANDLE __stdcall CreateSemaphoreA(LPVOID lpAttrs, int32_t lInit, int32_t lMax, const char *lpName);
extern HANDLE __stdcall CreateSemaphoreW(LPVOID lpAttrs, int32_t lInit, int32_t lMax, const uint16_t *lpName);
extern int32_t __stdcall ReleaseSemaphore(HANDLE hSem, int32_t lRelease, int32_t *lpPrev);
extern void __stdcall InitializeCriticalSection(CRITICAL_SECTION *lpCS);
extern void __stdcall EnterCriticalSection(CRITICAL_SECTION *lpCS);
extern void __stdcall LeaveCriticalSection(CRITICAL_SECTION *lpCS);
extern void __stdcall DeleteCriticalSection(CRITICAL_SECTION *lpCS);
extern void __stdcall InitializeSRWLock(SRWLOCK *srw);
extern void __stdcall AcquireSRWLockExclusive(SRWLOCK *srw);
extern void __stdcall ReleaseSRWLockExclusive(SRWLOCK *srw);
extern void __stdcall AcquireSRWLockShared(SRWLOCK *srw);
extern void __stdcall ReleaseSRWLockShared(SRWLOCK *srw);
extern void __stdcall InitializeConditionVariable(CONDITION_VARIABLE *cv);
extern int32_t __stdcall SleepConditionVariableSRW(CONDITION_VARIABLE *cv, SRWLOCK *srw, uint32_t dwMs, uint32_t flags);
extern void __stdcall WakeConditionVariable(CONDITION_VARIABLE *cv);
extern void __stdcall WakeAllConditionVariable(CONDITION_VARIABLE *cv);

static HANDLE g_out;
static uint32_t g_tls_idx;
static CRITICAL_SECTION g_cs;
static uint64_t g_cs_counter;
static SRWLOCK g_srw;
static CONDITION_VARIABLE g_cv;
static volatile uint32_t g_ready;
static uint64_t g_sum;

static void write_str(const char *s) {
    uint32_t len = 0;
    while (s[len] != 0) {
        len++;
    }
    uint32_t written = 0;
    WriteFile(g_out, s, len, &written, (LPVOID)0);
}

static void fail(const char *msg, uint32_t code) {
    write_str("FAIL: ");
    write_str(msg);
    write_str("\n");
    ExitProcess(code);
}

typedef struct _WORKER_DATA {
    uint32_t marker;
    uint32_t observed_tid;
    uint32_t observed_err;
    uint64_t observed_tls;
} WORKER_DATA;

static uint32_t __stdcall tls_and_cs_worker(LPVOID param) {
    WORKER_DATA *d = (WORKER_DATA *)param;
    d->observed_tid = GetCurrentThreadId();
    SetLastError(500u + d->marker);
    TlsSetValue(g_tls_idx, (LPVOID)(uint64_t)(900u + d->marker));
    for (uint32_t i = 0; i < 2000u; i++) {
        EnterCriticalSection(&g_cs);
        EnterCriticalSection(&g_cs);
        g_cs_counter++;
        LeaveCriticalSection(&g_cs);
        LeaveCriticalSection(&g_cs);
    }
    d->observed_err = GetLastError();
    d->observed_tls = (uint64_t)TlsGetValue(g_tls_idx);
    if (d->marker == 2u) {
        ExitThread(20u);
    }
    return 10u;
}

static uint32_t __stdcall producer_thread(LPVOID param) {
    (void)param;
    for (uint32_t v = 1u; v <= 20u; v++) {
        AcquireSRWLockExclusive(&g_srw);
        while (g_ready != 0u) {
            SleepConditionVariableSRW(&g_cv, &g_srw, INFINITE, 0u);
        }
        g_ready = v;
        ReleaseSRWLockExclusive(&g_srw);
        WakeAllConditionVariable(&g_cv);
    }
    return 0u;
}

static uint32_t __stdcall consumer_thread(LPVOID param) {
    (void)param;
    for (uint32_t i = 0; i < 20u; i++) {
        AcquireSRWLockExclusive(&g_srw);
        while (g_ready == 0u) {
            SleepConditionVariableSRW(&g_cv, &g_srw, INFINITE, 0u);
        }
        g_sum += g_ready;
        g_ready = 0u;
        ReleaseSRWLockExclusive(&g_srw);
        WakeConditionVariable(&g_cv);
    }
    return 0u;
}

void mainCRTStartup(void) {
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);

    // 1. Pseudo handles
    if (GetCurrentProcess() != (HANDLE)0xFFFFFFFFFFFFFFFFULL) {
        fail("GetCurrentProcess", 1);
    }
    if (GetCurrentThread() != (HANDLE)0xFFFFFFFFFFFFFFFEULL) {
        fail("GetCurrentThread", 2);
    }

    // 2. Parallel threads + isolated TLS & LastError + CriticalSection + WaitAll + ExitThread
    g_tls_idx = TlsAlloc();
    InitializeCriticalSection(&g_cs);
    g_cs_counter = 0;
    WORKER_DATA d1 = {1u, 0u, 0u, 0u};
    WORKER_DATA d2 = {2u, 0u, 0u, 0u};
    uint32_t tid1 = 0, tid2 = 0;
    HANDLE h1 = CreateThread((LPVOID)0, 0, tls_and_cs_worker, &d1, 0, &tid1);
    HANDLE h2 = CreateThread((LPVOID)0, 0, tls_and_cs_worker, &d2, 0, &tid2);
    if (!h1 || !h2 || tid1 == 0 || tid2 == 0 || tid1 == tid2) {
        fail("CreateThread", 3);
    }
    HANDLE pair[2] = {h1, h2};
    if (WaitForMultipleObjects(2u, pair, 1, 5000u) != WAIT_OBJECT_0) {
        fail("WaitForMultipleObjects(ALL)", 4);
    }
    uint32_t ec1 = 0, ec2 = 0;
    if (!GetExitCodeThread(h1, &ec1) || ec1 != 10u) {
        fail("GetExitCodeThread1", 5);
    }
    if (!GetExitCodeThread(h2, &ec2) || ec2 != 20u) {
        fail("GetExitCodeThread2", 6);
    }
    if (GetThreadId(h1) != d1.observed_tid || GetThreadId(h2) != d2.observed_tid) {
        fail("GetThreadId", 7);
    }
    if (d1.observed_err != 501u || d2.observed_err != 502u) {
        fail("LastError isolation", 8);
    }
    if (d1.observed_tls != 901u || d2.observed_tls != 902u) {
        fail("TLS isolation", 9);
    }
    if (g_cs_counter != 4000u) {
        fail("CriticalSection counter", 10);
    }
    CloseHandle(h1);
    CloseHandle(h2);
    DeleteCriticalSection(&g_cs);
    TlsFree(g_tls_idx);
    write_str("PASS THREADS_TLS_CS\n");

    // 3. NTSync EventA, Mutex, SemaphoreA/W, WaitAny, DuplicateHandle
    HANDLE ev = CreateEventA((LPVOID)0, 1, 1, "ready_ev");
    HANDLE ev_dup = (HANDLE)0;
    if (!DuplicateHandle(GetCurrentProcess(), ev, GetCurrentProcess(), &ev_dup, 0, 0, 0)) {
        fail("DuplicateHandle", 11);
    }
    CloseHandle(ev);
    if (WaitForSingleObject(ev_dup, 0u) != WAIT_OBJECT_0) {
        fail("DuplicateHandle signal", 12);
    }
    HANDLE mx = CreateMutexW((LPVOID)0, 1, (const uint16_t *)0);
    if (!ReleaseMutex(mx)) {
        fail("ReleaseMutex", 13);
    }
    HANDLE sem_a = CreateSemaphoreA((LPVOID)0, 0, 2, "sem_a");
    HANDLE sem_w = CreateSemaphoreW((LPVOID)0, 1, 2, (const uint16_t *)0);
    int32_t prev_sem = -1;
    if (!ReleaseSemaphore(sem_a, 1, &prev_sem) || prev_sem != 0) {
        fail("ReleaseSemaphore", 14);
    }
    HANDLE any_objs[2] = {mx, sem_w};
    uint32_t idx = WaitForMultipleObjects(2u, any_objs, 0, 1000u);
    if (idx != WAIT_OBJECT_0 && idx != WAIT_OBJECT_0 + 1u) {
        fail("WaitForMultipleObjects(ANY)", 15);
    }
    ReleaseMutex(mx);
    CloseHandle(ev_dup);
    CloseHandle(mx);
    CloseHandle(sem_a);
    CloseHandle(sem_w);
    write_str("PASS NTSYNC_DUP\n");

    // 4. SRWLock + ConditionVariable (timeout + producer-consumer)
    InitializeSRWLock(&g_srw);
    InitializeConditionVariable(&g_cv);
    AcquireSRWLockShared(&g_srw);
    ReleaseSRWLockShared(&g_srw);
    AcquireSRWLockExclusive(&g_srw);
    if (SleepConditionVariableSRW(&g_cv, &g_srw, 5u, 0u) != 0) {
        fail("CV timeout expected 0", 16);
    }
    ReleaseSRWLockExclusive(&g_srw);

    g_ready = 0u;
    g_sum = 0u;
    HANDLE prod = CreateThread((LPVOID)0, 0, producer_thread, (LPVOID)0, 0, (uint32_t *)0);
    HANDLE cons = CreateThread((LPVOID)0, 0, consumer_thread, (LPVOID)0, 0, (uint32_t *)0);
    HANDLE pc[2] = {prod, cons};
    if (WaitForMultipleObjects(2u, pc, 1, 5000u) != WAIT_OBJECT_0 || g_sum != 210u) {
        fail("SRW+CV producer-consumer", 17);
    }
    CloseHandle(prod);
    CloseHandle(cons);
    write_str("PASS SRW_CV\n");

    // 5. VirtualAlloc(RESERVE) -> Query -> COMMIT -> Write/Read -> Protect -> Query -> DECOMMIT -> RELEASE
    uint8_t *base = (uint8_t *)VirtualAlloc((LPVOID)0, 0x4000u, MEM_RESERVE, PAGE_READWRITE);
    MEMORY_BASIC_INFORMATION mbi;
    if (!base || VirtualQuery(base, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.state != MEM_RESERVE) {
        fail("VirtualAlloc RESERVE/Query", 18);
    }
    if (!VirtualAlloc(base, 0x1000u, MEM_COMMIT, PAGE_READWRITE)) {
        fail("VirtualAlloc COMMIT", 19);
    }
    base[0] = 0x5Au;
    if (base[0] != 0x5Au) {
        fail("VM read/write", 20);
    }
    uint32_t old_prot = 0u;
    if (!VirtualProtect(base, 0x1000u, PAGE_READONLY, &old_prot) || old_prot != PAGE_READWRITE) {
        fail("VirtualProtect", 21);
    }
    if (VirtualQuery(base, &mbi, sizeof(mbi)) != sizeof(mbi) || mbi.protect != PAGE_READONLY) {
        fail("VirtualQuery RO", 22);
    }
    if (!VirtualFree(base, 0x1000u, MEM_DECOMMIT)) {
        fail("VirtualFree DECOMMIT", 23);
    }
    if (!VirtualFree(base, 0u, MEM_RELEASE)) {
        fail("VirtualFree RELEASE", 24);
    }
    write_str("PASS VIRTUAL_MEMORY\n");
    write_str("THREADS_SYNC_VM_OK\n");
    ExitProcess(0);
}
