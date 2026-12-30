// Copyright (c) budicuy by dolphin developer 2026
//! Fixture smoke DX12 PE64 `#![no_std]` clean-room: `D3D12CreateDevice` -> ClearRTV -> `Present(1, 0)`.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::panic::PanicInfo;

#[repr(C)]
#[derive(Clone, Copy)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[repr(C)]
struct WndClassW {
    style: u32,
    pad0: u32,
    wnd_proc: extern "system" fn(u64, u32, u64, i64) -> i64,
    cls_extra: i32,
    wnd_extra: i32,
    instance: u64,
    icon: u64,
    cursor: u64,
    background: u64,
    menu_name: *const u16,
    class_name: *const u16,
}

#[repr(C)]
struct D3d12CommandQueueDesc {
    queue_type: u32,
    priority: i32,
    flags: u32,
    node_mask: u32,
}

#[repr(C)]
struct D3d12DescriptorHeapDesc {
    heap_type: u32,
    num_descriptors: u32,
    flags: u32,
    node_mask: u32,
}

#[repr(C)]
struct DxgiSampleDesc {
    count: u32,
    quality: u32,
}

#[repr(C)]
struct DxgiSwapChainDesc1 {
    width: u32,
    height: u32,
    format: u32,
    stereo: i32,
    sample_desc: DxgiSampleDesc,
    buffer_usage: u32,
    buffer_count: u32,
    scaling: u32,
    swap_effect: u32,
    alpha_mode: u32,
    flags: u32,
}

#[repr(C)]
struct D3d12ResourceTransitionBarrier {
    resource: *mut c_void,
    subresource: u32,
    state_before: u32,
    state_after: u32,
}

#[repr(C)]
struct D3d12ResourceBarrier {
    barrier_type: u32,
    flags: u32,
    transition: D3d12ResourceTransitionBarrier,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryA(name: *const u8) -> u64;
    fn GetProcAddress(module: u64, name: *const u8) -> *const c_void;
    fn GetStdHandle(which: u32) -> u64;
    fn WriteFile(handle: u64, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> i32;
    fn ExitProcess(code: u32) -> !;
    fn GetModuleHandleW(name: *const u16) -> u64;
}

#[link(name = "user32")]
unsafe extern "system" {
    fn RegisterClassW(cls: *const WndClassW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: u64,
        menu: u64,
        instance: u64,
        param: *mut c_void,
    ) -> u64;
    fn DefWindowProcW(hwnd: u64, msg: u32, wp: u64, lp: i64) -> i64;
    fn ShowWindow(hwnd: u64, cmd: i32) -> i32;
    fn DestroyWindow(hwnd: u64) -> i32;
}

const STD_OUTPUT_HANDLE: u32 = 0xFFFF_FFF5;
const D3D_FEATURE_LEVEL_11_0: u32 = 0xB000;
const DXGI_FORMAT_R8G8B8A8_UNORM: u32 = 28;
const DXGI_USAGE_RENDER_TARGET_OUTPUT: u32 = 0x20;
const DXGI_SWAP_EFFECT_FLIP_DISCARD: u32 = 4;
const D3D12_RESOURCE_STATE_PRESENT: u32 = 0;
const D3D12_RESOURCE_STATE_RENDER_TARGET: u32 = 4;
const D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES: u32 = 0xFFFF_FFFF;

const IID_IDXGIFACTORY4: Guid = Guid {
    data1: 0x1BC6_EA02,
    data2: 0xEF36,
    data3: 0x464F,
    data4: [0xBF, 0x0C, 0x21, 0xCA, 0x39, 0xE5, 0x16, 0x8A],
};
const IID_ID3D12DEVICE: Guid = Guid {
    data1: 0x1898_19F1,
    data2: 0x1DB6,
    data3: 0x4B57,
    data4: [0xBE, 0x54, 0x18, 0x21, 0x33, 0x9B, 0x85, 0xF7],
};
const IID_ID3D12COMMAND_QUEUE: Guid = Guid {
    data1: 0x0EC8_70A6,
    data2: 0x5D7E,
    data3: 0x4C22,
    data4: [0x8C, 0xFC, 0x5B, 0xAA, 0xE0, 0x76, 0x16, 0xED],
};
const IID_ID3D12DESCRIPTOR_HEAP: Guid = Guid {
    data1: 0x8EFB_471D,
    data2: 0x616C,
    data3: 0x4F49,
    data4: [0x90, 0xF7, 0x12, 0x7B, 0xB7, 0x63, 0xFA, 0x51],
};
const IID_ID3D12RESOURCE: Guid = Guid {
    data1: 0x6964_42BE,
    data2: 0xA72E,
    data3: 0x4059,
    data4: [0xBC, 0x79, 0x5B, 0x5C, 0x98, 0x04, 0x0F, 0xAD],
};
const IID_ID3D12COMMAND_ALLOCATOR: Guid = Guid {
    data1: 0x6102_DEE4,
    data2: 0xAF59,
    data3: 0x4B09,
    data4: [0xB9, 0x99, 0xB4, 0x4D, 0x73, 0xF0, 0x9B, 0x24],
};
const IID_ID3D12GRAPHICS_COMMAND_LIST: Guid = Guid {
    data1: 0x5B16_0D0F,
    data2: 0xAC1B,
    data3: 0x4185,
    data4: [0x8B, 0xA8, 0xB3, 0xAE, 0x42, 0xA5, 0xA4, 0x55],
};

fn log_str(msg: &[u8]) {
    // SAFETY: Menulis byte statis ke handle stdout standar Windows.
    unsafe {
        let h = GetStdHandle(STD_OUTPUT_HANDLE);
        let mut written = 0u32;
        let _ = WriteFile(h, msg.as_ptr(), msg.len() as u32, &mut written, core::ptr::null_mut());
    }
}

fn fail(msg: &[u8], code: u32) -> ! {
    log_str(b"FAIL: ");
    log_str(msg);
    log_str(b"\n");
    // SAFETY: Menghentikan proses fixture dengan exit code kegagalan spesifik.
    unsafe { ExitProcess(code) }
}

unsafe fn vtable_slot(obj: *mut c_void, index: usize) -> *const c_void {
    // SAFETY: `obj` adalah pointer antarmuka COM valid dengan vtable di offset 0.
    unsafe {
        let vtbl = *(obj as *const *const *const c_void);
        *vtbl.add(index)
    }
}

unsafe fn com_release(obj: *mut c_void) {
    if obj.is_null() {
        return;
    }
    // SAFETY: Slot 2 selalu `IUnknown::Release`.
    unsafe {
        let rel: extern "system" fn(*mut c_void) -> u32 =
            core::mem::transmute(vtable_slot(obj, 2));
        let _ = rel(obj);
    }
}

extern "system" fn smoke_wnd_proc(hwnd: u64, msg: u32, wp: u64, lp: i64) -> i64 {
    // SAFETY: Meneruskan seluruh pesan ke `DefWindowProcW`.
    unsafe { DefWindowProcW(hwnd, msg, wp, lp) }
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    fail(b"panic", 99)
}

const CLASS_NAME: [u16; 13] = [
    b'D' as u16, b'x' as u16, b'1' as u16, b'2' as u16, b'S' as u16, b'm' as u16,
    b'o' as u16, b'k' as u16, b'e' as u16, b'W' as u16, b'n' as u16, b'd' as u16, 0,
];

#[unsafe(no_mangle)]
pub extern "system" fn mainCRTStartup() -> ! {
    // SAFETY: Seluruh pemanggilan melewati ABI resmi Win32/DXGI/D3D12 x64.
    unsafe {
        let dxgi_mod = LoadLibraryA(c"dxgi.dll".as_ptr().cast());
        if dxgi_mod == 0 {
            fail(b"LoadLibraryA(dxgi.dll)", 10);
        }
        let d3d12_mod = LoadLibraryA(c"d3d12.dll".as_ptr().cast());
        if d3d12_mod == 0 {
            fail(b"LoadLibraryA(d3d12.dll)", 11);
        }
        let create_factory_ptr = GetProcAddress(dxgi_mod, c"CreateDXGIFactory1".as_ptr().cast());
        let create_device_ptr = GetProcAddress(d3d12_mod, c"D3D12CreateDevice".as_ptr().cast());
        if create_factory_ptr.is_null() || create_device_ptr.is_null() {
            fail(b"GetProcAddress(CreateDXGIFactory1/D3D12CreateDevice)", 12);
        }

        let create_factory: extern "system" fn(*const Guid, *mut *mut c_void) -> i32 =
            core::mem::transmute(create_factory_ptr);
        let create_device: extern "system" fn(*mut c_void, u32, *const Guid, *mut *mut c_void) -> i32 =
            core::mem::transmute(create_device_ptr);

        let mut factory: *mut c_void = core::ptr::null_mut();
        if create_factory(&IID_IDXGIFACTORY4, &mut factory) < 0 || factory.is_null() {
            fail(b"CreateDXGIFactory1", 13);
        }
        let mut device: *mut c_void = core::ptr::null_mut();
        if create_device(core::ptr::null_mut(), D3D_FEATURE_LEVEL_11_0, &IID_ID3D12DEVICE, &mut device) < 0
            || device.is_null()
        {
            fail(b"D3D12CreateDevice", 14);
        }

        let queue_desc = D3d12CommandQueueDesc {
            queue_type: 0, // DIRECT
            priority: 0,
            flags: 0,
            node_mask: 0,
        };
        let create_queue: extern "system" fn(*mut c_void, *const D3d12CommandQueueDesc, *const Guid, *mut *mut c_void) -> i32 =
            core::mem::transmute(vtable_slot(device, 8));
        let mut queue: *mut c_void = core::ptr::null_mut();
        if create_queue(device, &queue_desc, &IID_ID3D12COMMAND_QUEUE, &mut queue) < 0 || queue.is_null() {
            fail(b"CreateCommandQueue", 15);
        }

        let hinst = GetModuleHandleW(core::ptr::null());
        let wc = WndClassW {
            style: 0,
            pad0: 0,
            wnd_proc: smoke_wnd_proc,
            cls_extra: 0,
            wnd_extra: 0,
            instance: hinst,
            icon: 0,
            cursor: 0,
            background: 0,
            menu_name: core::ptr::null(),
            class_name: CLASS_NAME.as_ptr(),
        };
        let _ = RegisterClassW(&wc);
        let hwnd = CreateWindowExW(
            0,
            CLASS_NAME.as_ptr(),
            CLASS_NAME.as_ptr(),
            0x00CF_0000,
            0,
            0,
            320,
            240,
            0,
            0,
            hinst,
            core::ptr::null_mut(),
        );
        if hwnd == 0 {
            fail(b"CreateWindowExW", 16);
        }
        let _ = ShowWindow(hwnd, 5);

        let sc_desc = DxgiSwapChainDesc1 {
            width: 320,
            height: 240,
            format: DXGI_FORMAT_R8G8B8A8_UNORM,
            stereo: 0,
            sample_desc: DxgiSampleDesc { count: 1, quality: 0 },
            buffer_usage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
            buffer_count: 2,
            scaling: 0,
            swap_effect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
            alpha_mode: 0,
            flags: 0,
        };
        let create_sc: extern "system" fn(
            *mut c_void,
            *mut c_void,
            u64,
            *const DxgiSwapChainDesc1,
            *const c_void,
            *mut c_void,
            *mut *mut c_void,
        ) -> i32 = core::mem::transmute(vtable_slot(factory, 15));
        let mut swapchain: *mut c_void = core::ptr::null_mut();
        if create_sc(factory, queue, hwnd, &sc_desc, core::ptr::null(), core::ptr::null_mut(), &mut swapchain) < 0
            || swapchain.is_null()
        {
            fail(b"CreateSwapChainForHwnd", 17);
        }

        let heap_desc = D3d12DescriptorHeapDesc {
            heap_type: 2, // RTV
            num_descriptors: 2,
            flags: 0,
            node_mask: 0,
        };
        let create_heap: extern "system" fn(*mut c_void, *const D3d12DescriptorHeapDesc, *const Guid, *mut *mut c_void) -> i32 =
            core::mem::transmute(vtable_slot(device, 14));
        let mut rtv_heap: *mut c_void = core::ptr::null_mut();
        if create_heap(device, &heap_desc, &IID_ID3D12DESCRIPTOR_HEAP, &mut rtv_heap) < 0 || rtv_heap.is_null() {
            fail(b"CreateDescriptorHeap", 18);
        }

        let get_rtv_start: extern "system" fn(*mut c_void, *mut u64) -> *mut u64 =
            core::mem::transmute(vtable_slot(rtv_heap, 9));
        let mut rtv_handle = 0u64;
        let _ = get_rtv_start(rtv_heap, &mut rtv_handle);

        let get_buf: extern "system" fn(*mut c_void, u32, *const Guid, *mut *mut c_void) -> i32 =
            core::mem::transmute(vtable_slot(swapchain, 9));
        let mut backbuf: *mut c_void = core::ptr::null_mut();
        if get_buf(swapchain, 0, &IID_ID3D12RESOURCE, &mut backbuf) < 0 || backbuf.is_null() {
            fail(b"GetBuffer", 19);
        }

        let create_rtv: extern "system" fn(*mut c_void, *mut c_void, *const c_void, u64) =
            core::mem::transmute(vtable_slot(device, 20));
        create_rtv(device, backbuf, core::ptr::null(), rtv_handle);

        let create_alloc: extern "system" fn(*mut c_void, u32, *const Guid, *mut *mut c_void) -> i32 =
            core::mem::transmute(vtable_slot(device, 9));
        let mut cmd_alloc: *mut c_void = core::ptr::null_mut();
        if create_alloc(device, 0, &IID_ID3D12COMMAND_ALLOCATOR, &mut cmd_alloc) < 0 || cmd_alloc.is_null() {
            fail(b"CreateCommandAllocator", 20);
        }

        let create_list: extern "system" fn(*mut c_void, u32, u32, *mut c_void, *mut c_void, *const Guid, *mut *mut c_void) -> i32 =
            core::mem::transmute(vtable_slot(device, 12));
        let mut cmd_list: *mut c_void = core::ptr::null_mut();
        if create_list(device, 0, 0, cmd_alloc, core::ptr::null_mut(), &IID_ID3D12GRAPHICS_COMMAND_LIST, &mut cmd_list) < 0
            || cmd_list.is_null()
        {
            fail(b"CreateCommandList", 21);
        }

        let barrier_fn: extern "system" fn(*mut c_void, u32, *const D3d12ResourceBarrier) =
            core::mem::transmute(vtable_slot(cmd_list, 26));
        let clear_rtv: extern "system" fn(*mut c_void, u64, *const [f32; 4], u32, *const c_void) =
            core::mem::transmute(vtable_slot(cmd_list, 48));
        let close_list: extern "system" fn(*mut c_void) -> i32 =
            core::mem::transmute(vtable_slot(cmd_list, 9));

        let to_rt = D3d12ResourceBarrier {
            barrier_type: 0,
            flags: 0,
            transition: D3d12ResourceTransitionBarrier {
                resource: backbuf,
                subresource: D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
                state_before: D3D12_RESOURCE_STATE_PRESENT,
                state_after: D3D12_RESOURCE_STATE_RENDER_TARGET,
            },
        };
        barrier_fn(cmd_list, 1, &to_rt);
        let clear_color = [0.2f32, 0.4f32, 0.8f32, 1.0f32];
        clear_rtv(cmd_list, rtv_handle, &clear_color, 0, core::ptr::null());
        let to_present = D3d12ResourceBarrier {
            barrier_type: 0,
            flags: 0,
            transition: D3d12ResourceTransitionBarrier {
                resource: backbuf,
                subresource: D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES,
                state_before: D3D12_RESOURCE_STATE_RENDER_TARGET,
                state_after: D3D12_RESOURCE_STATE_PRESENT,
            },
        };
        barrier_fn(cmd_list, 1, &to_present);
        if close_list(cmd_list) < 0 {
            fail(b"CommandList::Close", 22);
        }

        let exec_lists: extern "system" fn(*mut c_void, u32, *const *mut c_void) =
            core::mem::transmute(vtable_slot(queue, 10));
        exec_lists(queue, 1, &cmd_list);

        let present: extern "system" fn(*mut c_void, u32, u32) -> i32 =
            core::mem::transmute(vtable_slot(swapchain, 8));
        if present(swapchain, 1, 0) < 0 {
            fail(b"SwapChain::Present", 23);
        }

        com_release(cmd_list);
        com_release(cmd_alloc);
        com_release(backbuf);
        com_release(rtv_heap);
        com_release(swapchain);
        com_release(queue);
        com_release(device);
        com_release(factory);
        let _ = DestroyWindow(hwnd);
        log_str(b"PASS: dx12-smoke-present\n");
        ExitProcess(0)
    }
}
