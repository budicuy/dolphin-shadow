// Copyright (c) budicuy by dolphin developer 2026
// Freestanding PE64 fixture: Wave 4C BCrypt (SHA256/HMAC/AES), IOCP NTSync, TimerQueue, WinHttpCrackUrl, UuidCreate, PSAPI.

typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef int int32_t;
typedef void *HANDLE;

#define STD_OUTPUT_HANDLE ((uint32_t)-11)
#define INVALID_HANDLE_VALUE ((HANDLE)(uint64_t)-1)
#define BCRYPT_ALG_HANDLE_HMAC_FLAG 0x8u
#define BCRYPT_BLOCK_PADDING 0x1u

__declspec(dllimport) HANDLE __stdcall GetStdHandle(uint32_t nStdHandle);
__declspec(dllimport) int32_t __stdcall WriteFile(
    HANDLE hFile, const void *buf, uint32_t len, uint32_t *written, void *ov);
__declspec(dllimport) void __stdcall ExitProcess(uint32_t code);
__declspec(dllimport) int32_t __stdcall CloseHandle(HANDLE h);
__declspec(dllimport) void __stdcall Sleep(uint32_t ms);

__declspec(dllimport) HANDLE __stdcall CreateIoCompletionPort(
    HANDLE file, HANDLE existing, uint64_t key, uint32_t max_threads);
__declspec(dllimport) int32_t __stdcall PostQueuedCompletionStatus(
    HANDLE port, uint32_t bytes, uint64_t key, uint64_t ov);
__declspec(dllimport) int32_t __stdcall GetQueuedCompletionStatus(
    HANDLE port, uint32_t *bytes, uint64_t *key, uint64_t *ov, uint32_t timeout_ms);
__declspec(dllimport) int32_t __stdcall InitOnceExecuteOnce(
    uint64_t *once, int32_t (__stdcall *fn)(uint64_t *, void *, void **), void *param, void **ctx);
__declspec(dllimport) HANDLE __stdcall CreateTimerQueue(void);
__declspec(dllimport) int32_t __stdcall CreateTimerQueueTimer(
    HANDLE *new_timer, HANDLE q, void (__stdcall *cb)(void *, uint8_t), void *param,
    uint32_t due, uint32_t period, uint32_t flags);
__declspec(dllimport) int32_t __stdcall DeleteTimerQueueTimer(HANDLE q, HANDLE t, HANDLE ev);

__declspec(dllimport) uint32_t __stdcall BCryptOpenAlgorithmProvider(
    uint64_t *alg, const uint16_t *id, const uint16_t *impl, uint32_t flags);
__declspec(dllimport) uint32_t __stdcall BCryptCloseAlgorithmProvider(uint64_t alg, uint32_t flags);
__declspec(dllimport) uint32_t __stdcall BCryptSetProperty(
    uint64_t obj, const uint16_t *prop, const uint8_t *inp, uint32_t len, uint32_t flags);
__declspec(dllimport) uint32_t __stdcall BCryptCreateHash(
    uint64_t alg, uint64_t *h, uint8_t *obj, uint32_t obj_len,
    const uint8_t *secret, uint32_t secret_len, uint32_t flags);
__declspec(dllimport) uint32_t __stdcall BCryptHashData(
    uint64_t h, const uint8_t *inp, uint32_t len, uint32_t flags);
__declspec(dllimport) uint32_t __stdcall BCryptFinishHash(
    uint64_t h, uint8_t *out, uint32_t len, uint32_t flags);
__declspec(dllimport) uint32_t __stdcall BCryptDestroyHash(uint64_t h);
__declspec(dllimport) uint32_t __stdcall BCryptGenerateSymmetricKey(
    uint64_t alg, uint64_t *key, uint8_t *obj, uint32_t obj_len,
    const uint8_t *secret, uint32_t secret_len, uint32_t flags);
__declspec(dllimport) uint32_t __stdcall BCryptEncrypt(
    uint64_t key, const uint8_t *inp, uint32_t in_len, void *pad_info,
    uint8_t *iv, uint32_t iv_len, uint8_t *out, uint32_t out_len,
    uint32_t *res_len, uint32_t flags);
__declspec(dllimport) uint32_t __stdcall BCryptDestroyKey(uint64_t key);

typedef struct UrlComponentsW {
    uint32_t dwStructSize;
    uint32_t _pad0;
    uint64_t lpszScheme;
    uint32_t dwSchemeLength;
    uint32_t nScheme;
    uint64_t lpszHostName;
    uint32_t dwHostNameLength;
    uint16_t nPort;
    uint16_t _pad1;
    uint64_t lpszUserName;
    uint32_t dwUserNameLength;
    uint32_t _pad2;
    uint64_t lpszPassword;
    uint32_t dwPasswordLength;
    uint32_t _pad3;
    uint64_t lpszUrlPath;
    uint32_t dwUrlPathLength;
    uint32_t _pad4;
    uint64_t lpszExtraInfo;
    uint32_t dwExtraInfoLength;
    uint32_t _pad5;
} UrlComponentsW;

__declspec(dllimport) int32_t __stdcall WinHttpCrackUrl(
    const uint16_t *url, uint32_t len, uint32_t flags, UrlComponentsW *comp);

__declspec(dllimport) int32_t __stdcall UuidCreate(uint8_t *uuid16);

typedef struct ProcessMemoryCounters {
    uint32_t cb;
    uint32_t pageFaultCount;
    uint64_t peakWorkingSet;
    uint64_t workingSet;
    uint64_t quotaPeakPaged;
    uint64_t quotaPaged;
    uint64_t quotaPeakNonPaged;
    uint64_t quotaNonPaged;
    uint64_t pagefile;
    uint64_t peakPagefile;
} ProcessMemoryCounters;

__declspec(dllimport) int32_t __stdcall GetProcessMemoryInfo(
    HANDLE proc, ProcessMemoryCounters *pmc, uint32_t cb);

static void print_str(const char *s) {
    uint32_t len = 0;
    while (s[len] != '\0') {
        len++;
    }
    uint32_t written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, len, &written, 0);
}

static volatile int32_t g_timer_fired = 0;

static void __stdcall on_timer(void *param, uint8_t timed_out) {
    (void)param;
    (void)timed_out;
    g_timer_fired = 1;
}

static int32_t __stdcall on_init_once(uint64_t *once, void *param, void **ctx) {
    (void)once;
    uint32_t *counter = (uint32_t *)param;
    (*counter)++;
    if (ctx) {
        *ctx = param;
    }
    return 1;
}

static int bytes_eq(const uint8_t *a, const uint8_t *b, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

static const uint16_t W_SHA256[] = { 'S','H','A','2','5','6',0 };
static const uint16_t W_AES[] = { 'A','E','S',0 };
static const uint16_t W_CHAIN_MODE[] = { 'C','h','a','i','n','i','n','g','M','o','d','e',0 };
static const uint16_t W_CBC[] = { 'C','h','a','i','n','i','n','g','M','o','d','e','C','B','C',0 };
static const uint16_t W_URL[] = {
    'h','t','t','p','s',':','/','/','a','p','i','.','e','x','a','m','p','l','e','.','c','o','m',
    ':','8','4','4','3','/','v','1','/','l','o','g','i','n',0
};

void mainCRTStartup(void) {
    static const uint8_t expected_sha256[32] = {
        0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
        0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad
    };
    static const uint8_t expected_hmac[32] = {
        0xb0,0x34,0x4c,0x61,0xd8,0xdb,0x38,0x53,0x5c,0xa8,0xaf,0xce,0xaf,0x0b,0xf1,0x2b,
        0x88,0x1d,0xc2,0x00,0xc9,0x83,0x3d,0xa7,0x26,0xe9,0x37,0x6c,0x2e,0x32,0xcf,0xf7
    };

    // 1. SHA-256("abc")
    uint64_t alg = 0, hh = 0;
    uint8_t digest[32];
    for (int i = 0; i < 32; i++) digest[i] = 0;
    if (BCryptOpenAlgorithmProvider(&alg, W_SHA256, 0, 0) != 0) ExitProcess(10);
    if (BCryptCreateHash(alg, &hh, 0, 0, 0, 0, 0) != 0) ExitProcess(11);
    const uint8_t abc[3] = { 'a','b','c' };
    if (BCryptHashData(hh, abc, 3, 0) != 0) ExitProcess(12);
    if (BCryptFinishHash(hh, digest, 32, 0) != 0) ExitProcess(13);
    BCryptDestroyHash(hh);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!bytes_eq(digest, expected_sha256, 32)) ExitProcess(14);
    print_str("SHA256_OK=1\n");

    // 2. HMAC-SHA256([0x0b;20], "Hi There")
    uint8_t hkey[20];
    for (int i = 0; i < 20; i++) hkey[i] = 0x0b;
    uint8_t mac[32];
    for (int i = 0; i < 32; i++) mac[i] = 0;
    const uint8_t hi_there[8] = { 'H','i',' ','T','h','e','r','e' };
    if (BCryptOpenAlgorithmProvider(&alg, W_SHA256, 0, BCRYPT_ALG_HANDLE_HMAC_FLAG) != 0) ExitProcess(20);
    if (BCryptCreateHash(alg, &hh, 0, 0, hkey, 20, 0) != 0) ExitProcess(21);
    if (BCryptHashData(hh, hi_there, 8, 0) != 0) ExitProcess(22);
    if (BCryptFinishHash(hh, mac, 32, 0) != 0) ExitProcess(23);
    BCryptDestroyHash(hh);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (!bytes_eq(mac, expected_hmac, 32)) ExitProcess(24);
    print_str("HMAC_OK=1\n");

    // 3. AES-128-CBC
    uint64_t aes_alg = 0, kh = 0;
    uint8_t aes_key[16];
    uint8_t iv[16];
    uint8_t ct[32];
    for (int i = 0; i < 16; i++) { aes_key[i] = 0x2b; iv[i] = 0x01; }
    for (int i = 0; i < 32; i++) ct[i] = 0;
    uint32_t out_len = 0;
    if (BCryptOpenAlgorithmProvider(&aes_alg, W_AES, 0, 0) != 0) ExitProcess(30);
    if (BCryptSetProperty(aes_alg, W_CHAIN_MODE, (const uint8_t *)W_CBC, sizeof(W_CBC), 0) != 0) ExitProcess(31);
    if (BCryptGenerateSymmetricKey(aes_alg, &kh, 0, 0, aes_key, 16, 0) != 0) ExitProcess(32);
    const uint8_t pt[11] = { 'h','e','l','l','o',' ','w','o','r','l','d' };
    if (BCryptEncrypt(kh, pt, 11, 0, iv, 16, ct, 32, &out_len, BCRYPT_BLOCK_PADDING) != 0) ExitProcess(33);
    BCryptDestroyKey(kh);
    BCryptCloseAlgorithmProvider(aes_alg, 0);
    if (out_len != 16) ExitProcess(34);
    print_str("AES_OK=1\n");

    // 4. IOCP NTSync FIFO
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, 0, 0, 1);
    if (!port) ExitProcess(40);
    if (!PostQueuedCompletionStatus(port, 11, 0x1111, 0xAAA0)) ExitProcess(41);
    if (!PostQueuedCompletionStatus(port, 22, 0x2222, 0xBBB0)) ExitProcess(42);
    uint32_t b = 0;
    uint64_t k = 0, ov = 0;
    if (!GetQueuedCompletionStatus(port, &b, &k, &ov, 100) || b != 11 || k != 0x1111) ExitProcess(43);
    if (!GetQueuedCompletionStatus(port, &b, &k, &ov, 0) || b != 22 || k != 0x2222) ExitProcess(44);
    if (GetQueuedCompletionStatus(port, &b, &k, &ov, 10)) ExitProcess(45);
    CloseHandle(port);
    print_str("IOCP_OK=1\n");

    // 5. InitOnceExecuteOnce + TimerQueue
    uint64_t once = 0;
    uint32_t init_count = 0;
    void *init_ctx = 0;
    if (!InitOnceExecuteOnce(&once, on_init_once, &init_count, &init_ctx) || init_count != 1) ExitProcess(50);
    if (!InitOnceExecuteOnce(&once, on_init_once, &init_count, &init_ctx) || init_count != 1) ExitProcess(51);
    HANDLE tq = CreateTimerQueue();
    HANDLE timer = 0;
    if (!tq || !CreateTimerQueueTimer(&timer, tq, on_timer, 0, 10, 0, 0)) ExitProcess(52);
    for (int i = 0; i < 50 && !g_timer_fired; i++) Sleep(10);
    DeleteTimerQueueTimer(tq, timer, 0);
    if (!g_timer_fired) ExitProcess(53);
    print_str("TIMER_OK=1\n");

    // 6. WinHttpCrackUrl
    UrlComponentsW uc;
    uint8_t *ucp = (uint8_t *)&uc;
    for (uint32_t i = 0; i < sizeof(uc); i++) ucp[i] = 0;
    uc.dwStructSize = sizeof(uc);
    uc.dwHostNameLength = 1;
    uc.dwUrlPathLength = 1;
    if (!WinHttpCrackUrl(W_URL, 0, 0, &uc) || uc.nPort != 8443 || uc.dwHostNameLength != 15) ExitProcess(60);
    print_str("URL_OK=1\n");

    // 7. UuidCreate
    uint8_t uuid[16];
    for (int i = 0; i < 16; i++) uuid[i] = 0;
    if (UuidCreate(uuid) != 0 || (uuid[7] >> 4) != 4 || (uuid[8] & 0xC0) != 0x80) ExitProcess(70);
    print_str("UUID_OK=1\n");

    // 8. GetProcessMemoryInfo
    ProcessMemoryCounters pmc;
    uint8_t *pmcp = (uint8_t *)&pmc;
    for (uint32_t i = 0; i < sizeof(pmc); i++) pmcp[i] = 0;
    if (!GetProcessMemoryInfo(INVALID_HANDLE_VALUE, &pmc, sizeof(pmc)) || pmc.workingSet == 0) ExitProcess(80);
    print_str("PSAPI_OK=1\n");

    print_str("PASS: wave4c-complete\n");
    ExitProcess(0);
}
