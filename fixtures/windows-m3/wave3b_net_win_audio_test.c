// Copyright (c) budicuy by dolphin developer 2026
#include <stdint.h>

typedef int32_t BOOL;
typedef uint16_t WCHAR;
typedef uint32_t DWORD;
typedef uint64_t HANDLE;
typedef uint64_t HWND;
typedef uint64_t SOCKET;
typedef void *PVOID;

#define STD_OUTPUT_HANDLE ((DWORD)-11)
#define INVALID_SOCKET ((SOCKET)-1)
#define AF_INET 2
#define SOCK_STREAM 1
#define IPPROTO_TCP 6
#define WSAECONNREFUSED 10061
#define GWLP_USERDATA (-21)
#define WM_QUIT 0x0012
#define PM_REMOVE 1

typedef struct {
    uint16_t wVersion;
    uint16_t wHighVersion;
    uint16_t iMaxSockets;
    uint16_t iMaxUdpDg;
    uint64_t lpVendorInfo;
    char szDescription[257];
    char szSystemStatus[129];
} WSADATA;

typedef struct {
    uint16_t sin_family;
    uint16_t sin_port;
    uint8_t sin_addr[4];
    uint8_t sin_zero[8];
} SOCKADDR_IN;

typedef struct {
    DWORD cbStruct;
    WCHAR wszCatalogFile[260];
} CATALOG_INFO;

typedef struct {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t Data4[8];
} GUID;

typedef struct {
    int32_t x;
    int32_t y;
} POINT;

typedef struct {
    HWND hwnd;
    DWORD message;
    DWORD pad0;
    uint64_t wParam;
    int64_t lParam;
    DWORD time;
    POINT pt;
    DWORD pad1;
} MSG;

typedef struct {
    DWORD cbSize;
    DWORD style;
    uint64_t lpfnWndProc;
    int32_t cbClsExtra;
    int32_t cbWndExtra;
    uint64_t hInstance;
    uint64_t hIcon;
    uint64_t hCursor;
    uint64_t hbrBackground;
    const WCHAR *lpszMenuName;
    const WCHAR *lpszClassName;
    uint64_t hIconSm;
} WNDCLASSEXW;

__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD id);
__declspec(dllimport) BOOL __stdcall WriteFile(HANDLE h, const void *buf, DWORD len, DWORD *written, PVOID ov);
__declspec(dllimport) void __stdcall ExitProcess(DWORD code);

__declspec(dllimport) int32_t __stdcall WSAStartup(uint16_t ver, WSADATA *data);
__declspec(dllimport) int32_t __stdcall WSACleanup(void);
__declspec(dllimport) SOCKET __stdcall socket(int32_t af, int32_t type, int32_t proto);
__declspec(dllimport) int32_t __stdcall bind(SOCKET s, const SOCKADDR_IN *addr, int32_t len);
__declspec(dllimport) int32_t __stdcall listen(SOCKET s, int32_t backlog);
__declspec(dllimport) int32_t __stdcall getsockname(SOCKET s, SOCKADDR_IN *addr, int32_t *len);
__declspec(dllimport) SOCKET __stdcall accept(SOCKET s, SOCKADDR_IN *addr, int32_t *len);
__declspec(dllimport) int32_t __stdcall connect(SOCKET s, const SOCKADDR_IN *addr, int32_t len);
__declspec(dllimport) int32_t __stdcall send(SOCKET s, const char *buf, int32_t len, int32_t flags);
__declspec(dllimport) int32_t __stdcall recv(SOCKET s, char *buf, int32_t len, int32_t flags);
__declspec(dllimport) int32_t __stdcall closesocket(SOCKET s);
__declspec(dllimport) int32_t __stdcall WSAGetLastError(void);
__declspec(dllimport) int32_t __stdcall getaddrinfo(const char *node, const char *svc, const void *hints, void **res);
__declspec(dllimport) void __stdcall freeaddrinfo(void *res);

__declspec(dllimport) PVOID __stdcall CertOpenSystemStoreW(uint64_t hprov, const WCHAR *name);
__declspec(dllimport) PVOID __stdcall CertEnumCertificatesInStore(PVOID store, PVOID prev);
__declspec(dllimport) BOOL __stdcall CertFreeCertificateContext(PVOID ctx);
__declspec(dllimport) BOOL __stdcall CertCloseStore(PVOID store, DWORD flags);

__declspec(dllimport) BOOL __stdcall CryptCATAdminAcquireContext(PVOID *ctx, const void *subsys, DWORD flags);
__declspec(dllimport) PVOID __stdcall CryptCATAdminEnumCatalogFromHash(PVOID ctx, uint8_t *hash, DWORD cb, DWORD flags, PVOID *prev);
__declspec(dllimport) BOOL __stdcall CryptCATCatalogInfoFromContext(PVOID cat, CATALOG_INFO *info, DWORD flags);
__declspec(dllimport) BOOL __stdcall CryptCATAdminReleaseCatalogContext(PVOID ctx, PVOID cat, DWORD flags);
__declspec(dllimport) BOOL __stdcall CryptCATAdminReleaseContext(PVOID ctx, DWORD flags);

__declspec(dllimport) uint32_t __stdcall CoInitializeEx(PVOID pv, DWORD model);
__declspec(dllimport) void __stdcall CoUninitialize(void);
__declspec(dllimport) uint32_t __stdcall CoCreateInstance(const GUID *rclsid, PVOID outer, DWORD ctx, const GUID *riid, PVOID *out);
__declspec(dllimport) void __stdcall CoTaskMemFree(PVOID pv);

__declspec(dllimport) DWORD __stdcall timeGetTime(void);

__declspec(dllimport) uint16_t __stdcall RegisterClassExW(const WNDCLASSEXW *wc);
__declspec(dllimport) HWND __stdcall CreateWindowExW(DWORD ex, const WCHAR *cls, const WCHAR *name, DWORD style, int32_t x, int32_t y, int32_t w, int32_t h, HWND parent, uint64_t menu, uint64_t inst, PVOID param);
__declspec(dllimport) BOOL __stdcall DestroyWindow(HWND hwnd);
__declspec(dllimport) BOOL __stdcall PeekMessageA(MSG *msg, HWND hwnd, DWORD min, DWORD max, DWORD flags);
__declspec(dllimport) int64_t __stdcall DispatchMessageW(const MSG *msg);
__declspec(dllimport) int64_t __stdcall SendMessageW(HWND hwnd, DWORD msg, uint64_t wp, int64_t lp);
__declspec(dllimport) void __stdcall PostQuitMessage(int32_t code);
__declspec(dllimport) uint64_t __stdcall GetWindowLongPtrW(HWND hwnd, int32_t idx);
__declspec(dllimport) uint64_t __stdcall SetWindowLongPtrW(HWND hwnd, int32_t idx, uint64_t val);
__declspec(dllimport) int64_t __stdcall DefWindowProcW(HWND hwnd, DWORD msg, uint64_t wp, int64_t lp);

__declspec(dllimport) PVOID __stdcall WinHttpOpen(const WCHAR *ua, DWORD access, const WCHAR *proxy, const WCHAR *bypass, DWORD flags);
__declspec(dllimport) BOOL __stdcall WinHttpCloseHandle(PVOID h);

static void print_str(const char *s) {
    DWORD len = 0;
    while (s[len] != '\0') len++;
    DWORD written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, len, &written, 0);
}

static uint16_t htons_u16(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}

static int64_t __stdcall test_wndproc(HWND hwnd, DWORD msg, uint64_t wp, int64_t lp) {
    if (msg == 0x0401) {
        uint64_t tag = GetWindowLongPtrW(hwnd, GWLP_USERDATA);
        PostQuitMessage((int32_t)wp);
        return (int64_t)tag;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

typedef struct {
    void **vtbl;
} COM_OBJ;

void mainCRTStartup(void) {
    /* 1. ws2_32 + DNS + BLOCK_FIRST_REQ=1 */
    WSADATA wsa;
    if (WSAStartup(0x0202, &wsa) != 0) {
        print_str("FAIL: WSAStartup\n");
        ExitProcess(10);
    }
    void *ai = 0;
    if (getaddrinfo("localhost", "80", 0, &ai) != 0 || ai == 0) {
        print_str("FAIL: getaddrinfo\n");
        ExitProcess(11);
    }
    freeaddrinfo(ai);

    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv == INVALID_SOCKET) {
        print_str("FAIL: socket srv\n");
        ExitProcess(12);
    }
    SOCKADDR_IN addr;
    for (int i = 0; i < (int)sizeof(addr); i++) ((uint8_t *)&addr)[i] = 0;
    addr.sin_family = AF_INET;
    addr.sin_port = 0;
    addr.sin_addr[0] = 127; addr.sin_addr[1] = 0; addr.sin_addr[2] = 0; addr.sin_addr[3] = 1;
    int32_t addr_len = sizeof(addr);
    if (bind(srv, &addr, sizeof(addr)) != 0 || getsockname(srv, &addr, &addr_len) != 0 || listen(srv, 1) != 0) {
        closesocket(srv);
        print_str("FAIL: bind/listen\n");
        ExitProcess(13);
    }
    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (connect(cli, &addr, sizeof(addr)) != 0) {
        closesocket(cli);
        closesocket(srv);
        print_str("FAIL: loopback connect blocked\n");
        ExitProcess(14);
    }
    SOCKET acc = accept(srv, 0, 0);
    const char ping = 'Z';
    char pong = 0;
    if (send(cli, &ping, 1, 0) != 1 || recv(acc, &pong, 1, 0) != 1 || pong != 'Z') {
        print_str("FAIL: loopback send/recv\n");
        ExitProcess(15);
    }
    closesocket(acc);
    closesocket(cli);
    closesocket(srv);

    /* Non-loopback TCP pertama harus ditolak WSAECONNREFUSED saat BLOCK_FIRST_REQ=1 */
    SOCKET ext = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKADDR_IN ext_addr;
    for (int i = 0; i < (int)sizeof(ext_addr); i++) ((uint8_t *)&ext_addr)[i] = 0;
    ext_addr.sin_family = AF_INET;
    ext_addr.sin_port = htons_u16(443);
    ext_addr.sin_addr[0] = 192; ext_addr.sin_addr[1] = 0; ext_addr.sin_addr[2] = 2; ext_addr.sin_addr[3] = 1;
    int32_t ext_rc = connect(ext, &ext_addr, sizeof(ext_addr));
    int32_t ext_err = WSAGetLastError();
    closesocket(ext);
    if (ext_rc == -1 && ext_err == WSAECONNREFUSED) {
        print_str("NET_GATE_BLOCKED=1\n");
    } else {
        print_str("FAIL: expected BLOCK_FIRST_REQ 10061\n");
        ExitProcess(16);
    }
    WSACleanup();

    /* 2. crypt32 ROOT CA store */
    static const WCHAR root_name[] = { 'R', 'O', 'O', 'T', 0 };
    PVOID store = CertOpenSystemStoreW(0, root_name);
    if (store == 0) {
        print_str("FAIL: CertOpenSystemStoreW\n");
        ExitProcess(20);
    }
    PVOID cert = CertEnumCertificatesInStore(store, 0);
    if (cert == 0) {
        CertCloseStore(store, 0);
        print_str("FAIL: empty ROOT CA store\n");
        ExitProcess(21);
    }
    CertFreeCertificateContext(cert);
    CertCloseStore(store, 0);

    /* 3. wintrust opt-in check */
    PVOID wt_ctx = 0;
    CryptCATAdminAcquireContext(&wt_ctx, 0, 0);
    uint8_t hash[20];
    for (int i = 0; i < 20; i++) hash[i] = 1;
    PVOID cat = CryptCATAdminEnumCatalogFromHash(wt_ctx, hash, 20, 0, 0);
    if (cat == 0) {
        CryptCATAdminReleaseContext(wt_ctx, 0);
        print_str("WINTRUST_DISABLED\n");
        ExitProcess(30);
    }
    CATALOG_INFO ci;
    ci.cbStruct = sizeof(ci);
    if (!CryptCATCatalogInfoFromContext(cat, &ci, 0) ||
        !CryptCATAdminReleaseCatalogContext(wt_ctx, cat, 0)) {
        print_str("FAIL: wintrust catalog info/release\n");
        ExitProcess(31);
    }
    CryptCATAdminReleaseContext(wt_ctx, 0);

    /* 4. winmm monotonic */
    DWORD t1 = timeGetTime();
    DWORD t2 = timeGetTime();
    if (t2 < t1) {
        print_str("FAIL: timeGetTime regressed\n");
        ExitProcess(40);
    }

    /* 5. ole32 WASAPI lifecycle */
    static const GUID CLSID_MMDevEnum = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E,0x3D,0xC4,0x57,0x92,0x91,0x69,0x2E } };
    static const GUID IID_IAudioClient = { 0x1CB9AD4C, 0xDBFA, 0x4C32, { 0xB1,0x78,0xC2,0xF5,0x68,0xA7,0x03,0xB2 } };
    static const GUID IID_IAudioRender = { 0xF294ACFC, 0x3146, 0x4483, { 0xA7,0xBF,0xAD,0xDC,0xA7,0xC2,0x60,0xE2 } };
    if (CoInitializeEx(0, 0) != 0) {
        print_str("FAIL: CoInitializeEx\n");
        ExitProcess(50);
    }
    COM_OBJ *enum_obj = 0;
    if (CoCreateInstance(&CLSID_MMDevEnum, 0, 1, &CLSID_MMDevEnum, (PVOID *)&enum_obj) != 0 || enum_obj == 0) {
        print_str("FAIL: CoCreateInstance MMDeviceEnumerator\n");
        ExitProcess(51);
    }
    typedef uint32_t (__stdcall *GetDefaultEpFn)(COM_OBJ *, uint32_t, uint32_t, COM_OBJ **);
    typedef uint32_t (__stdcall *ActivateFn)(COM_OBJ *, const GUID *, uint32_t, const void *, COM_OBJ **);
    typedef uint32_t (__stdcall *GetMixFmtFn)(COM_OBJ *, PVOID *);
    typedef uint32_t (__stdcall *InitFn)(COM_OBJ *, uint32_t, uint32_t, int64_t, int64_t, const void *, const GUID *);
    typedef uint32_t (__stdcall *GetServiceFn)(COM_OBJ *, const GUID *, COM_OBJ **);
    typedef uint32_t (__stdcall *VoidFn)(COM_OBJ *);
    typedef uint32_t (__stdcall *GetBufFn)(COM_OBJ *, uint32_t, uint8_t **);
    typedef uint32_t (__stdcall *RelBufFn)(COM_OBJ *, uint32_t, uint32_t);

    COM_OBJ *dev = 0;
    if (((GetDefaultEpFn)enum_obj->vtbl[4])(enum_obj, 0, 0, &dev) != 0 || dev == 0) {
        print_str("FAIL: GetDefaultAudioEndpoint\n");
        ExitProcess(52);
    }
    COM_OBJ *client = 0;
    if (((ActivateFn)dev->vtbl[3])(dev, &IID_IAudioClient, 1, 0, &client) != 0 || client == 0) {
        print_str("FAIL: Activate IAudioClient\n");
        ExitProcess(53);
    }
    PVOID fmt = 0;
    if (((GetMixFmtFn)client->vtbl[8])(client, &fmt) != 0 || fmt == 0) {
        print_str("FAIL: GetMixFormat\n");
        ExitProcess(54);
    }
    CoTaskMemFree(fmt);
    if (((InitFn)client->vtbl[3])(client, 0, 0, 100000, 0, 0, 0) != 0) {
        print_str("FAIL: IAudioClient::Initialize\n");
        ExitProcess(55);
    }
    COM_OBJ *rc = 0;
    if (((GetServiceFn)client->vtbl[14])(client, &IID_IAudioRender, &rc) != 0 || rc == 0) {
        print_str("FAIL: GetService IAudioRenderClient\n");
        ExitProcess(56);
    }
    uint8_t *pcm = 0;
    if (((GetBufFn)rc->vtbl[3])(rc, 256, &pcm) != 0 || pcm == 0) {
        print_str("FAIL: GetBuffer\n");
        ExitProcess(57);
    }
    for (int i = 0; i < 256 * 2 * 4; i++) pcm[i] = 0;
    ((RelBufFn)rc->vtbl[4])(rc, 256, 0);
    ((VoidFn)client->vtbl[10])(client);
    ((VoidFn)client->vtbl[11])(client);
    ((VoidFn)rc->vtbl[2])(rc);
    ((VoidFn)client->vtbl[2])(client);
    ((VoidFn)dev->vtbl[2])(dev);
    ((VoidFn)enum_obj->vtbl[2])(enum_obj);
    CoUninitialize();

    /* 6. user32 reentrant message loop */
    static const WCHAR cls_name[] = { 'W', '3', 'B', 'T', 'e', 's', 't', 0 };
    WNDCLASSEXW wc;
    for (int i = 0; i < (int)sizeof(wc); i++) ((uint8_t *)&wc)[i] = 0;
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = (uint64_t)test_wndproc;
    wc.lpszClassName = cls_name;
    if (RegisterClassExW(&wc) == 0) {
        print_str("FAIL: RegisterClassExW\n");
        ExitProcess(60);
    }
    HWND hw = CreateWindowExW(0, cls_name, cls_name, 0, 0, 0, 64, 64, 0, 0, 0, 0);
    if (hw == 0) {
        print_str("FAIL: CreateWindowExW\n");
        ExitProcess(61);
    }
    SetWindowLongPtrW(hw, GWLP_USERDATA, 0x12345678ULL);
    if (SendMessageW(hw, 0x0401, 7, 0) != 0x12345678LL) {
        print_str("FAIL: reentrant SendMessageW\n");
        ExitProcess(62);
    }
    MSG msg;
    if (!PeekMessageA(&msg, 0, 0, 0, PM_REMOVE) || msg.message != WM_QUIT || msg.wParam != 7) {
        print_str("FAIL: WM_QUIT\n");
        ExitProcess(63);
    }
    DestroyWindow(hw);

    /* 7. winhttp open/close */
    static const WCHAR ua[] = { 'W', '3', 'B', 0 };
    PVOID wh = WinHttpOpen(ua, 1, 0, 0, 0);
    if (wh == 0 || !WinHttpCloseHandle(wh)) {
        print_str("FAIL: WinHttpOpen/Close\n");
        ExitProcess(70);
    }

    print_str("PASS: wave3b-complete\n");
    ExitProcess(0);
}
