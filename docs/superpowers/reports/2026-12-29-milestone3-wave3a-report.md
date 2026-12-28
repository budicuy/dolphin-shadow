# Laporan Verifikasi Milestone 3 — Wave 3A

> **Tanggal:** 2026-12-29
> **Spec:** [2026-12-29-milestone3-starrail-design.md](../specs/2026-12-29-milestone3-starrail-design.md)
> **Plan:** [2026-12-29-milestone3-wave3a-ordinal-prefix-process-core.md](../plans/2026-12-29-milestone3-wave3a-ordinal-prefix-process-core.md)
> **Metode Eksekusi:** Native (TDD per task + whole-branch final review)

---

## Ringkasan Pencapaian

1. **Resolusi Ordinal & Registri Wave 3A (`windows-runtime`):**
   - `SymbolRegistry::wave_three_a()` mencakup **602 simbol bernama** (241 M0–M2 + 361 baru) dan **16 ordinal `wldap32.dll`** (`#14..#301`).
   - `audit_imports` dan `BuiltinModuleRegistry` mendukung resolusi ordinal 16-bit penuh.
   - `DriveLetter` menolak `Z:`/`z:` di tingkat tipe; `DriveMap` mendukung mode dual-prefix (`FlatLegacy` tanpa efek samping untuk M1/M2, `ThinPrefix` dengan `C:\` → `<prefix>/drive_c/` dan drive non-`Z:` `D:`..`Y:`).
   - `extract_module_basename` & `BuiltinModuleRegistry::find_by_path_or_name` menjamin prioritas modul builtin di atas DLL disk bahkan untuk path penuh (`D:\...\vulkan-1.dll`).
2. **Infrastruktur `TracedStub` & Prefix Tipis (`linux-host`):**
   - `define_traced_stub!` mencetak `[STUB] <dll>!<simbol> (first call, returning 0x...)` tepat sekali per simbol (atau setiap kali bila cocok `--trace-module`).
   - `HostFilesystem::initialize_thin_prefix` membuat `drive_c/windows/{system32,Fonts}`, `AppData/{Local,LocalLow,Roaming}`, dan `dxvk_cache/`; `sync_system_fonts_from_sources` memakai `sys_lstat` agar tidak pernah mengikuti symlink melingkar.
3. **`CreateProcessW` + NTSync Bridge & Emulasi Parent Opt-In:**
   - `ProcessManager` memakai `Arc<ChildExitShared>` (menutup fd event `/dev/ntsync` pada `Drop`, aman terhadap early `CloseHandle` & double-wait) dan `PosixProcessSpawner` (`std::process::Command` → `posix_spawn`).
   - Emulasi parent sintetis (PID `4000`) aktif hanya melalui `--emulate-parent-process=<name>` / `WIN64_PARENT_PROCESS`, diekspos di `CreateToolhelp32Snapshot`/`Process32FirstW`/`Process32NextW` dan `ntdll!NtQuerySystemInformation(5)`.
4. **Penuntasan Simbol OS Wave 3A:**
   - `kernel32.dll`: **+247 simbol** (146 handler langsung + 101 `define_traced_stub!`).
   - `ntdll.dll`: **+4 simbol** (`RtlInitUnicodeString`, `RtlPcToFileHeader`, `NtQueryInformationThread`, `NtQuerySystemInformation`) + `RtlDllShutdownInProgress`.
   - `advapi32.dll` (+51, incl. in-memory registry & `CryptGenRandom`), `shell32.dll` (6), `shlwapi.dll` (18), `bcrypt.dll` (1), `version.dll` (+3), `setupapi.dll` (+6), `normaliz.dll` (2), `wldap32.dll` (16 ordinal), `dbghelp.dll` (1), `powrprof.dll` (1), `wlanapi.dll` (6), `iphlpapi.dll` (14).

---

## Hasil Verifikasi Otomatis & Audit HSR

| Gerbang | Hasil |
|---|---|
| `cargo test --workspace` | **183/183 PASS** (`portable-executable` 21, `windows-runtime` 52, `linux-host` 71, `executable-runner` E2E 21, `wayland-runner` 18) |
| `cargo +nightly miri test -p portable-executable -p windows-runtime` | **73/73 PASS** (21 + 52, 0 UB, 0 leak) |
| `cargo clippy --workspace --all-targets -- -D warnings` | **0 warning** |
| Release `win64-runner` (`readelf -d`) | **Statis ELF64 murni** (`784K`, nol dynamic section) |
| Release `win64-wayland-runner` | `1.8M` |
| Fixture `wave3a_prefix_process_test.exe` + `wave3a_child_helper.exe` | **`PASS: wave3a-complete`, `EXIT=0`**, `[STUB] wldap32.dll!#14` tepat 1× |
| `inspect StarRail.exe` | **`73 ready, 1 missing`** (hanya `UnityPlayer.dll!UnityMain`, **0 missing OS**) |
| `inspect GameAssembly.dll` (DLL Wave 3A) | **0 missing** (incl. 16 ordinal `wldap32.dll`) |
| `inspect mhypbase.dll` (DLL Wave 3A) | **0 missing** (incl. 4 `ntdll.dll`) |
| `inspect UnityPlayer.dll` (DLL Wave 3A) | **0 missing** (`IMM32.dll` dijadwalkan di Wave 3B) |
| `inspect dxgi.dll` / `d3d11.dll` | `dxgi.dll`: **`199 ready, 0 missing`**; `d3d11.dll`: **`199 ready, 1 missing`** |
| Audit statis `AGENTS.md` | 0 `#[allow]`, 0 `.unwrap()`/`.expect()`, 0 `dolphin`/`shadow` di luar header baris 1, 0 `libc`/`std`/`wayland`/`vulkan` di 4 crate inti |

---

## Catatan untuk Wave 3B
- Lanjutkan ke `ws2_32.dll` (nama + 33 ordinal + `BLOCK_FIRST_REQ=1` khusus TCP non-loopback + hook `DnsResolver`), `crypt32.dll` (root CA Linux + hook `CryptoVerifier`), `wintrust.dll` (`STUB_WINTRUST=1`), `winhttp.dll` (sync + `WINHTTP_FLAG_ASYNC` via `libssl.so.3`/`.4`), `user32.dll` message loop + `wl_seat` → `WndProc`, `gdi32.dll`, `imm32`/`opengl32`/`hid`, `winmm`, dan `ole32`/`oleaut32` (WASAPI COM → `libpipewire-0.3.so.0`).
