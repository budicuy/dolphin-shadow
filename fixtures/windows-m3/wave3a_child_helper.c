// Copyright (c) budicuy by dolphin developer 2026
typedef unsigned int UINT;
__declspec(dllimport) void __stdcall ExitProcess(UINT uExitCode);

void mainCRTStartup(void) {
    ExitProcess(42);
}
