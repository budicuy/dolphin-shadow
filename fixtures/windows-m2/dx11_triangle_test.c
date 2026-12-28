// Copyright (c) budicuy by dolphin developer 2026
// Fixture freestanding PE32+ untuk membuktikan DXVK (dxgi.dll + d3d11.dll) merender segitiga DX11 di Wayland.

#include "dx11_shaders.h"

typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int i32;
typedef long long i64;
typedef void *HANDLE;
typedef i32 HRESULT;

#define STD_OUTPUT_HANDLE ((u32)-11)
#define WS_OVERLAPPEDWINDOW 0x00CF0000u
#define D3D_DRIVER_TYPE_HARDWARE 1
#define D3D11_SDK_VERSION 7
#define D3D_FEATURE_LEVEL_11_0 0xB000u
#define DXGI_FORMAT_R8G8B8A8_UNORM 28
#define DXGI_USAGE_RENDER_TARGET_OUTPUT 0x20u
#define DXGI_SWAP_EFFECT_DISCARD 0
#define D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST 4

typedef struct {
    u32 Data1;
    u16 Data2;
    u16 Data3;
    u8 Data4[8];
} GUID;

typedef struct {
    u32 cbSize;
    u32 style;
    i64 (*lpfnWndProc)(HANDLE, u32, u64, i64);
    i32 cbClsExtra;
    i32 cbWndExtra;
    HANDLE hInstance;
    HANDLE hIcon;
    HANDLE hCursor;
    HANDLE hbrBackground;
    const u16 *lpszMenuName;
    const u16 *lpszClassName;
    HANDLE hIconSm;
} WNDCLASSEXW;

typedef struct {
    u32 Width;
    u32 Height;
    u32 RefreshNum;
    u32 RefreshDen;
    u32 Format;
    u32 ScanlineOrdering;
    u32 Scaling;
} DXGI_MODE_DESC;

typedef struct {
    u32 Count;
    u32 Quality;
} DXGI_SAMPLE_DESC;

typedef struct {
    DXGI_MODE_DESC BufferDesc;
    DXGI_SAMPLE_DESC SampleDesc;
    u32 BufferUsage;
    u32 BufferCount;
    HANDLE OutputWindow;
    i32 Windowed;
    u32 SwapEffect;
    u32 Flags;
} DXGI_SWAP_CHAIN_DESC;

typedef struct {
    float TopLeftX;
    float TopLeftY;
    float Width;
    float Height;
    float MinDepth;
    float MaxDepth;
} D3D11_VIEWPORT;

__declspec(dllimport) HANDLE GetStdHandle(u32 nStdHandle);
__declspec(dllimport) i32 WriteFile(HANDLE hFile, const void *buf, u32 len, u32 *written, void *ov);
__declspec(dllimport) void ExitProcess(u32 code);

__declspec(dllimport) u16 RegisterClassExW(const WNDCLASSEXW *wc);
__declspec(dllimport) HANDLE CreateWindowExW(
    u32 exStyle, const u16 *cls, const u16 *title, u32 style,
    i32 x, i32 y, i32 w, i32 h, HANDLE parent, HANDLE menu, HANDLE inst, void *param);
__declspec(dllimport) i64 DefWindowProcW(HANDLE hwnd, u32 msg, u64 wp, i64 lp);
__declspec(dllimport) i32 DestroyWindow(HANDLE hwnd);

__declspec(dllimport) HRESULT CreateDXGIFactory1(const GUID *riid, void **ppFactory);
__declspec(dllimport) HRESULT D3D11CreateDeviceAndSwapChain(
    void *pAdapter, u32 DriverType, HANDLE Software, u32 Flags,
    const u32 *pFeatureLevels, u32 FeatureLevels, u32 SDKVersion,
    const DXGI_SWAP_CHAIN_DESC *pSwapChainDesc, void **ppSwapChain,
    void **ppDevice, u32 *pFeatureLevel, void **ppImmediateContext);

static const GUID IID_IDXGIFactory1 = {
    0x770aae78u, 0xf26fu, 0x4dbau, { 0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87 }
};
static const GUID IID_ID3D11Texture2D = {
    0x6f15aaf2u, 0xd208u, 0x4e89u, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c }
};

static void print_str(const char *s) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    u32 len = 0;
    while (s[len] != 0) {
        len++;
    }
    u32 written = 0;
    WriteFile(out, s, len, &written, (void *)0);
}

static void print_hex(u32 v) {
    static const char HEX[] = "0123456789abcdef";
    char buf[11];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 8; i++) {
        buf[2 + i] = HEX[(v >> ((7 - i) * 4)) & 0xFu];
    }
    buf[10] = 0;
    print_str(buf);
}

static void com_release(void *obj) {
    if (!obj) {
        return;
    }
    void **vtbl = *(void ***)obj;
    u32 (*release_fn)(void *) = (u32 (*)(void *))vtbl[2];
    release_fn(obj);
}

int mainCRTStartup(void) {
    static const u16 CLS_NAME[] = { 'D', 'X', '1', '1', 'T', 'r', 'i', 0 };
    static const u16 WIN_TITLE[] = { 'D', 'X', '1', '1', ' ', 'T', 'r', 'i', 'a', 'n', 'g', 'l', 'e', 0 };

    void *factory = (void *)0;
    HRESULT hr = CreateDXGIFactory1(&IID_IDXGIFactory1, &factory);
    if (hr < 0 || !factory) {
        print_str("FAIL: CreateDXGIFactory1 hr=");
        print_hex((u32)hr);
        print_str("\n");
        ExitProcess(1);
    }
    com_release(factory);
    print_str("OK: CreateDXGIFactory1\n");

    WNDCLASSEXW wc;
    for (u32 i = 0; i < sizeof(wc); i++) {
        ((u8 *)&wc)[i] = 0;
    }
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.lpszClassName = CLS_NAME;
    if (RegisterClassExW(&wc) == 0) {
        print_str("FAIL: RegisterClassExW\n");
        ExitProcess(2);
    }

    HANDLE hwnd = CreateWindowExW(
        0, CLS_NAME, WIN_TITLE, WS_OVERLAPPEDWINDOW,
        0, 0, 640, 480, (HANDLE)0, (HANDLE)0, (HANDLE)0, (void *)0);
    if (!hwnd) {
        print_str("FAIL: CreateWindowExW\n");
        ExitProcess(3);
    }

    DXGI_SWAP_CHAIN_DESC desc;
    for (u32 i = 0; i < sizeof(desc); i++) {
        ((u8 *)&desc)[i] = 0;
    }
    desc.BufferDesc.Width = 640;
    desc.BufferDesc.Height = 480;
    desc.BufferDesc.RefreshNum = 60;
    desc.BufferDesc.RefreshDen = 1;
    desc.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    desc.SampleDesc.Count = 1;
    desc.SampleDesc.Quality = 0;
    desc.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    desc.BufferCount = 2;
    desc.OutputWindow = hwnd;
    desc.Windowed = 1;
    desc.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    u32 req_level = D3D_FEATURE_LEVEL_11_0;
    u32 got_level = 0;
    void *swapchain = (void *)0;
    void *device = (void *)0;
    void *ctx = (void *)0;

    hr = D3D11CreateDeviceAndSwapChain(
        (void *)0, D3D_DRIVER_TYPE_HARDWARE, (HANDLE)0, 0,
        &req_level, 1, D3D11_SDK_VERSION,
        &desc, &swapchain, &device, &got_level, &ctx);
    if (hr < 0 || !swapchain || !device || !ctx) {
        print_str("FAIL: D3D11CreateDeviceAndSwapChain hr=");
        print_hex((u32)hr);
        print_str("\n");
        DestroyWindow(hwnd);
        ExitProcess(4);
    }
    print_str("OK: D3D11CreateDeviceAndSwapChain\n");

    void **sc_vtbl = *(void ***)swapchain;
    HRESULT (*sc_present)(void *, u32, u32) = (HRESULT (*)(void *, u32, u32))sc_vtbl[8];
    HRESULT (*sc_get_buffer)(void *, u32, const GUID *, void **) =
        (HRESULT (*)(void *, u32, const GUID *, void **))sc_vtbl[9];

    void *backbuf = (void *)0;
    hr = sc_get_buffer(swapchain, 0, &IID_ID3D11Texture2D, &backbuf);
    if (hr < 0 || !backbuf) {
        print_str("FAIL: SwapChain::GetBuffer hr=");
        print_hex((u32)hr);
        print_str("\n");
        ExitProcess(5);
    }

    void **dev_vtbl = *(void ***)device;
    HRESULT (*dev_create_rtv)(void *, void *, const void *, void **) =
        (HRESULT (*)(void *, void *, const void *, void **))dev_vtbl[9];
    HRESULT (*dev_create_vs)(void *, const void *, u64, void *, void **) =
        (HRESULT (*)(void *, const void *, u64, void *, void **))dev_vtbl[12];
    HRESULT (*dev_create_ps)(void *, const void *, u64, void *, void **) =
        (HRESULT (*)(void *, const void *, u64, void *, void **))dev_vtbl[15];

    void *rtv = (void *)0;
    hr = dev_create_rtv(device, backbuf, (const void *)0, &rtv);
    com_release(backbuf);
    if (hr < 0 || !rtv) {
        print_str("FAIL: CreateRenderTargetView hr=");
        print_hex((u32)hr);
        print_str("\n");
        ExitProcess(6);
    }

    void *vs = (void *)0;
    hr = dev_create_vs(device, VS_DXBC, sizeof(VS_DXBC), (void *)0, &vs);
    if (hr < 0 || !vs) {
        print_str("FAIL: CreateVertexShader hr=");
        print_hex((u32)hr);
        print_str("\n");
        ExitProcess(7);
    }

    void *ps = (void *)0;
    hr = dev_create_ps(device, PS_DXBC, sizeof(PS_DXBC), (void *)0, &ps);
    if (hr < 0 || !ps) {
        print_str("FAIL: CreatePixelShader hr=");
        print_hex((u32)hr);
        print_str("\n");
        ExitProcess(8);
    }
    print_str("OK: DXBC VS/PS accepted by DXVK\n");

    void **ctx_vtbl = *(void ***)ctx;
    void (*ctx_ps_set)(void *, void *, void **, u32) =
        (void (*)(void *, void *, void **, u32))ctx_vtbl[9];
    void (*ctx_vs_set)(void *, void *, void **, u32) =
        (void (*)(void *, void *, void **, u32))ctx_vtbl[11];
    void (*ctx_draw)(void *, u32, u32) = (void (*)(void *, u32, u32))ctx_vtbl[13];
    void (*ctx_set_topo)(void *, u32) = (void (*)(void *, u32))ctx_vtbl[24];
    void (*ctx_om_set_rtv)(void *, u32, void **, void *) =
        (void (*)(void *, u32, void **, void *))ctx_vtbl[33];
    void (*ctx_rs_viewports)(void *, u32, const D3D11_VIEWPORT *) =
        (void (*)(void *, u32, const D3D11_VIEWPORT *))ctx_vtbl[44];
    void (*ctx_clear_rtv)(void *, void *, const float *) =
        (void (*)(void *, void *, const float *))ctx_vtbl[50];

    D3D11_VIEWPORT vp = { 0.0f, 0.0f, 640.0f, 480.0f, 0.0f, 1.0f };
    float bg[4] = { 0.08f, 0.12f, 0.22f, 1.0f };

    for (u32 frame = 0; frame < 30; frame++) {
        ctx_om_set_rtv(ctx, 1, &rtv, (void *)0);
        ctx_rs_viewports(ctx, 1, &vp);
        ctx_clear_rtv(ctx, rtv, bg);
        ctx_set_topo(ctx, D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ctx_vs_set(ctx, vs, (void **)0, 0);
        ctx_ps_set(ctx, ps, (void **)0, 0);
        ctx_draw(ctx, 3, 0);
        hr = sc_present(swapchain, 1, 0);
        if (hr < 0) {
            print_str("FAIL: SwapChain::Present hr=");
            print_hex((u32)hr);
            print_str("\n");
            ExitProcess(9);
        }
    }

    print_str("OK: 30 frames presented\n");
    com_release(ps);
    print_str("OK: release ps\n");
    com_release(vs);
    print_str("OK: release vs\n");
    com_release(rtv);
    print_str("OK: release rtv\n");
    com_release(swapchain);
    print_str("OK: release swapchain\n");
    com_release(ctx);
    print_str("OK: release ctx\n");
    com_release(device);
    print_str("OK: release device\n");
    DestroyWindow(hwnd);
    print_str("PASS: DX11 triangle rendered 30 frames\n");
    ExitProcess(0);
    return 0;
}
