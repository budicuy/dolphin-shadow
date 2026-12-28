typedef unsigned int u32;
typedef int i32;

__declspec(dllimport) i32 __stdcall GetVolumeInformationW(
    const unsigned short *root_path,
    unsigned short *volume_name,
    u32 volume_name_size,
    u32 *serial_number,
    u32 *max_component_len,
    u32 *fs_flags,
    unsigned short *fs_name,
    u32 fs_name_size
);
__declspec(dllimport) void __stdcall ExitProcess(u32 exit_code);

void mainCRTStartup(void) {
    (void)GetVolumeInformationW(0, 0, 0, 0, 0, 0, 0, 0);
    ExitProcess(0);
}
