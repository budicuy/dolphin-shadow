# Desain Arsitektur IPC Split-Plane untuk Kompatibilitas Chromium/CEF Universal

**Tanggal:** 2026-12-29  
**Cakupan:** Arsitektur lintas-proses generik untuk seluruh aplikasi/game Windows ber-Chromium (CEF / Unity `ZFBrowser`, Unreal WebBrowser, Electron, launcher, WebView2) tanpa daemon terpusat ala `wineserver`, tetap menjaga 4 crate inti 100% `#![no_std]` tanpa `std`/`libc` dan jalur sinkronisasi `/dev/ntsync` langsung.

---

## 1. Tujuan, Masalah, & Kriteria Keberhasilan

### Masalah Aktual
Saat `StarRail.exe` menyelesaikan login akun ke server HoYoverse (`status=200`), server meminta **Verifikasi Keamanan** (perangkat baru, `verify_type: 2`) yang dirender di dalam WebView in-game. Kerangka WebView muncul, tetapi area konten tetap hitam kosong karena proses anak `ZFGameBrowser.exe` gagal dijalankan (`Error: 2` → `Browser init failed`).

Audit terhadap seluruh rantai CEF (`ZFProxyWeb.dll`, `ZFGameBrowser.exe`, `zf_cef.dll` 168 MB, `chrome_elf.dll`, `libEGL.dll`, `libGLESv2.dll`, `vk_swiftshader.dll`) menunjukkan **0 simbol OS yang hilang** — seluruh kegagalan berasal dari 4 celah IPC lintas-proses:
1. `PosixProcessSpawner::spawn_child` menolak child `.exe` yang membawa argumen CLI (`tokens.len() > 1`), dan subperintah `run` belum menerima argumen guest untuk `GetCommandLineA/W`.
2. `CreateNamedPipeA/W` & `ConnectNamedPipe` masih berupa stub in-process (tidak melayani koneksi lintas-proses `CreateFileA/W("\\.\pipe\*")`).
3. `CreateFileMappingA/W` mengabaikan nama mapping dan `OpenFileMappingA/W` masih stub `0` (sehingga buffer piksel BGRA lintas-proses gagal dibuka).
4. Chromium multi-process (`zf_cef.dll` → subprocess `--type=renderer`, `--type=gpu-process`, `--type=utility`) membutuhkan pewarisan handle nyata (`bInheritHandles` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` untuk `--mojo-platform-channel-handle=<N>`), `DuplicateHandle` lintas-proses, `JobObject` (`KILL_ON_JOB_CLOSE`), dan font sistem di `drive_c/windows/Fonts`.

### Tujuan
- Membangun lapisan IPC lintas-proses Win32 generik dengan **Arsitektur Split-Plane**: jalur data 100% langsung di kernel Linux (NTSync, `AF_UNIX`, `mmap(MAP_SHARED)`), jalur kontrol peer-to-peer tanpa daemon terpusat.
- Kompatibel lintas semua game/aplikasi Windows ber-Chromium/CEF/Electron/WebView2.
- Membuktikan secara live di `StarRail.exe` bahwa WebView **Verifikasi Keamanan** (dan halaman web umum) tampil tajam, merespons input keyboard/mouse, serta meneruskan hasil verifikasi kembali ke game.

### Non-Goal & Anti-Goal
- **Non-Goal:** Tidak membangun daemon `wineserver` terpusat yang memproxy setiap syscall intra-proses; tidak mengemulasi Windows Security Sandbox token/ACLs penuh (Chromium berjalan aman dengan isolasi OS Linux tanpa sandbox kernel Windows).
- **Anti-Goal:** Dilarang hardcode nama game atau membuat shim khusus `ZFProxyWeb.dll`; dilarang melanggar `#![no_std]` bebas `std`/`libc` pada 4 crate inti (`portable-executable`, `windows-runtime`, `linux-host`, `executable-runner`); dilarang menambah dependensi eksternal baru di `Cargo.toml`; dilarang menyentuh repo `dolphin-proton`.

---

## 2. Batasan Arsitektur (`AGENTS.md`)

- 4 crate inti tetap `#![no_std]` tanpa `std`/`libc`, dengan `portable-executable` dan `windows-runtime` lulus `cargo +nightly miri test`.
- Seluruh syscall IPC baru (`sendmsg`, `recvmsg`, `fcntl`, `socketpair`, `chmod`) ditulis langsung sebagai raw syscall Linux di `crates/linux-host/src/syscall.rs`.
- Header baris 1 wajib `// Copyright (c) budicuy by dolphin developer 2026`; nol kata `dolphin`/`shadow` di luar header baris 1; nol `#[allow(...)]`/`#![allow(...)]`; `dead_code = "deny"`; Disiplin Tipe Data & ABI (`#[repr(transparent)]`, fixed-width + `size_of` assert, `checked_*`/`TryFrom`); komentar Linux kernel-doc + `// SAFETY:`.
- Seluruh state IPC terisolasi di dalam `<WIN64_PREFIX>/.runtime-ipc/` (tiap prefix game terisolasi 100%).

---

## 3. Pendekatan yang Dipertimbangkan

1. **Pendekatan Split-Plane Peer-to-Peer (Dipilih):**
   - **Data Plane langsung di kernel Linux:** `/dev/ntsync` langsung, `AF_UNIX` langsung untuk `\\.\pipe\*`, berkas di `.runtime-ipc/shm/` + `mmap(MAP_SHARED)` langsung untuk `CreateFileMapping`/`OpenFileMapping`.
   - **Control Plane tanpa daemon:** forwarding CLI guest (`--`), pewarisan tabel handle (`bInheritHandles` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`) lintas `exec`, dan peer-to-peer `SCM_RIGHTS` via `<ipc>/proc/<pid>.sock` untuk `DuplicateHandle` lintas-proses.
   - *Alasan dipilih:* Memberi kompatibilitas universal setara `wineserver` untuk seluruh Chromium/CEF/Electron/WebView2 tanpa overhead daemon terpusat dan tetap menjaga fast-path `#![no_std]` + `/dev/ntsync`.
2. **IPC Parsial (Hanya Named Pipe + Named Shared Memory tanpa Pewarisan Handle / `DuplicateHandle` — Ditolak):**
   - Cukup menyambungkan `ZFProxyWeb.dll` ↔ `ZFGameBrowser.exe`, tetapi rawan macet saat `zf_cef.dll` meluncurkan subprocess Mojo multi-process (`--mojo-platform-channel-handle`).
3. **Daemon Terpusat Ala `wineserver` (Ditolak):**
   - Menambah proses daemon ekstra untuk dikelola siklus hidupnya dan berisiko menjadi bottleneck/single point of failure bila ditempatkan di jalur panas.
4. **Shim `ZFProxyWeb.dll` ke Native Linux WebKitGTK (Ditolak):**
   - Tidak generik (terikat ABI 62 fungsi khusus plugin ZenFulcrum, tidak membantu game ber-CEF/Electron/WebView2 lain).

---

## 4. Rancangan Teknis

### 4.1 Ruang Nama IPC Prefix, Fallback `FlatLegacy`, & Batas `sun_path` Linux (108 Byte)
Semua objek IPC lintas-proses berada di direktori `WIN64_IPC_ROOT`:
- **Mode `ThinPrefix` (`--prefix` atau `WIN64_PREFIX` aktif):** `<WIN64_PREFIX>/.runtime-ipc/` (tiap prefix game terisolasi 100%).
- **Mode `FlatLegacy` (tanpa `--prefix`/`WIN64_PREFIX`, keputusan arsitektur):** fallback ke `$XDG_RUNTIME_DIR/win64-ipc-<root_pid>/` (atau `/tmp/win64-ipc-<uid>-<root_pid>/`), dipropagasikan ke proses anak lewat env internal `WIN64_IPC_ROOT` dan dibersihkan saat proses akar keluar — sehingga direktori game (yang mungkin read-only) tidak pernah tercemar berkas socket/shm.

Subdirektori di dalam `WIN64_IPC_ROOT`:
- `<ipc>/pipes/` — socket `AF_UNIX` untuk `\\.\pipe\<name>`.
- `<ipc>/shm/` — berkas backing `mmap(MAP_SHARED)` untuk `CreateFileMappingA/W` bernama.
- `<ipc>/proc/` — socket kontrol peer-to-peer `<pid>.sock` untuk `DuplicateHandle` lintas-proses.

**Cakupan Binary Runner (keputusan arsitektur):**
- `wayland-runner` (`win64-wayland-runner`) mendukung penuh multi-process IPC Wave A/B (`PosixProcessSpawner` dengan pewarisan fd `pre_exec`, env `WIN64_INHERITED_HANDLES`/`WIN64_NTSYNC_DEVICE_FD`, dan thread listener `<ipc>/proc/<pid>.sock`).
- `executable-runner` (`win64-runner`, statis `#![no_std]`) mendapat forwarding argumen CLI `--` ke `GetCommandLineA/W` serta akses langsung syscall pipe/shm di `linux-host`, tanpa menambah `fork`/`execve` + listener `clone` mentah baru.

**Solusi batas `sun_path` 108 byte (penting di Linux):**
- Nama pipe Win32 (mis. `\\.\pipe\mojo.12345.67890.1234567890123456`) dan path `WIN64_PREFIX` yang dalam dapat melebihi 108 byte `sockaddr_un.sun_path`.
- Normalisasi nama objek Win32: buang awalan `\\.\pipe\`, `Global\`, `Local\` (case-insensitive ASCII), lowercase, lalu petakan deterministik dengan hash FNV-1a 64-bit (`p_<16-hex>.sock` untuk pipe, `s_<16-hex>` untuk shm) agar panjang nama berkas selalu <= 23 byte.
- Jika panjang absolut `<prefix>/.runtime-ipc/pipes/p_<hex>.sock` tetap >= 100 byte, buka direktori `<prefix>/.runtime-ipc/pipes` dengan `O_DIRECTORY | O_PATH` dan gunakan `/proc/self/fd/<dirfd>/p_<hex>.sock` (selalu <= 42 byte) saat `bind`/`connect`, sehingga isolasi fisik di dalam `WIN64_PREFIX` terjaga 100% tanpa pernah terbentur batas 108 byte `sun_path`.

### 4.2 Wave A — Fondasi IPC Dasar, CLI Guest Forwarding, & Sync Font

#### A.1 Child CLI Forwarding & `GetCommandLineA/W`
- **CLI runner (`wayland-runner` & `executable-runner`):**
  - Perluas `run` agar menerima argumen guest setelah `<exe>` (atau pemisah eksplisit `--` agar flag guest seperti `--type=renderer` tidak salah diurai sebagai flag runner):
    `win64-wayland-runner run [flag-runner...] [--] <exe> [arg-guest...]`
  - Rekonstruksi baris perintah Windows penuh (atau terima langsung lewat env internal `WIN64_GUEST_CMDLINE_UTF8` saat dipanggil dari `PosixProcessSpawner` untuk mempertahankan quoting asli dari `CreateProcessW` secara bit-exact!).
  - Teruskan `guest_command_line: Option<&str>` melalui `RunnerOptions` di `linux-host` ke `initialize_process_environment` sehingga `GetCommandLineA` & `GetCommandLineW` mengembalikan string lengkap persis seperti Windows (termasuk program + seluruh switch `--...`).
- **`PosixProcessSpawner::spawn_child` (`crates/wayland-runner/src/posix_spawner.rs`):**
  - Hapus penolakan `tokens.len() > 1`; teruskan `WIN64_GUEST_CMDLINE_UTF8` dan teruskan argumen setelah `--` ke `/proc/self/exe run [forwarded-flags] -- <exe_host_path>`.
  - Propagasikan `WIN64_PREFIX`, `WIN64_PARENT_PROCESS`, `BLOCK_FIRST_REQ`, `STUB_WINTRUST`, dan `--drive=...` ke setiap child PE agar seluruh proses anak berada di namespace prefix & drive yang sama persis.

#### A.2 Real Cross-Process Named Pipes (`\\.\pipe\*`)
- **Tipe & Modul:** Tambah `NamedPipeId(u64)` (`#[repr(transparent)]`) di `windows-runtime` dan varian `HandleEntry::NamedPipe(NamedPipeId)` di `HandleTable` agar `ReadFile`, `WriteFile`, `CloseHandle`, `GetFileType` (`FILE_TYPE_PIPE = 3`), `DuplicateHandle`, dan `WaitForSingleObject` bekerja seragam lewat `HandleTable` (menggantikan tag sintetis `NAMED_PIPE_HANDLE_TAG` yang terpisah).
- **Mode Server (`CreateNamedPipeA/W`, `ConnectNamedPipe`, `DisconnectNamedPipe`):**
  - `CreateNamedPipeA/W` menentukan tipe socket: `SOCK_SEQPACKET` bila `(pipe_mode & PIPE_TYPE_MESSAGE) != 0`, atau `SOCK_STREAM` untuk byte stream (dengan fallback `SOCK_STREAM` bila kernel menolak).
  - Buat listener `AF_UNIX` pada path hash di `<ipc>/pipes/p_<hex>.sock` (`O_NONBLOCK` untuk `FILE_FLAG_OVERLAPPED`, blocking/poll untuk sinkron). Simpan `listener_fd`, `connected_fd: Option<FileDescriptor>`, **`cancel_eventfd: FileDescriptor`** (`eventfd2(0, EFD_NONBLOCK | EFD_CLOEXEC)` karena fd `/dev/ntsync` tidak bisa di-`poll()`), dan **`io_done_event: NtSyncObjectId`** (event manual-reset `/dev/ntsync`, awal signaled).
  - **Semantik `WaitForSingleObject` / `WaitForMultipleObjects` pada `HandleEntry::NamedPipe` (keputusan arsitektur):** menunggu `io_done_event` milik pipe (di-reset saat operasi `OVERLAPPED` dimulai dan di-set saat selesai) sehingga terpadu penuh dengan `/dev/ntsync` tanpa butuh thread `poll`-bridge per pipe; pemanggil yang menyerahkan `OVERLAPPED.hEvent` non-null juga menerima sinyal pada `hEvent` tersebut.
  - **`ConnectNamedPipe` (menghapus workaround bounded-timeout `08f77a6`, keputusan arsitektur):**
    - Hapus workaround lama (timeout 50–200 ms mengembalikan `TRUE` palsu saat tak ada client) karena akan merusak server CEF/Chromium asli ketika proses anak butuh >200 ms untuk boot; ganti unit test lama dengan test blocking nyata + pembatalan via `CloseHandle`/`DisconnectNamedPipe` + koneksi client nyata.
    - Jika client sudah terhubung sebelum `ConnectNamedPipe`, kembalikan `0` + `ERROR_PIPE_CONNECTED (535)`.
    - Mode sinkron: `poll` pada `[listener_fd, cancel_eventfd]` lalu `accept4` (dibatalkan bersih bila `CloseHandle` / `DisconnectNamedPipe` menulis ke `cancel_eventfd`, mengembalikan `0` + `ERROR_OPERATION_ABORTED`).
    - Mode `OVERLAPPED`: luncurkan penerimaan non-blocking / worker accept yang men-signal `io_done_event` + `overlapped.h_event` dan mengirim paket IOCP bila terasosiasi, lalu kembalikan `0` + `ERROR_IO_PENDING (997)`.
- **Mode Client (`CreateFileA/W("\\.\pipe\*")`, `WaitNamedPipeW`, `PeekNamedPipe`, `SetNamedPipeHandleState`):**
  - Deteksi awalan `\\.\pipe\` (atau `//./pipe/`) di `CreateFileA/W` sebelum translasi drive huruf, lalu `socket(AF_UNIX)` + `connect()` ke `<ipc>/pipes/p_<hex>.sock` (coba `SOCK_SEQPACKET`, fallback `SOCK_STREAM` bila `EPROTOTYPE`).
  - `WaitNamedPipeW(name, timeout_ms)`: poll keberadaan & kesiapan connect hingga `timeout_ms` (default 50 ms jika `NMPWAIT_USE_DEFAULT_WAIT`, batas wajar jika `NMPWAIT_WAIT_FOREVER`).
  - `PeekNamedPipe`: gunakan `recv(MSG_PEEK | MSG_DONTWAIT)` pada fd socket yang terhubung untuk melaporkan `total_bytes_avail` tanpa mengonsumsi data.
  - `ReadFile` / `WriteFile` pada `HandleEntry::NamedPipe`: baca/tulis langsung ke `connected_fd`; `EOF` (`0` byte) atau `EPIPE`/`ECONNRESET` menghasilkan `ERROR_BROKEN_PIPE (109)`; mendukung `OVERLAPPED` async + IOCP.
  - Hapus file socket di `<ipc>/pipes/` saat instance server terakhir ditutup agar tidak meninggalkan socket basi.

#### A.3 Real Cross-Process Named Shared Memory (`CreateFileMappingA/W` & `OpenFileMappingA/W`)
- Di `crates/linux-host/src/kernel32_wave3a.rs`:
  - Bila `CreateFileMappingA/W` dipanggil dengan `file_handle == INVALID_HANDLE_VALUE` dan `lpName` **non-null** (tidak kosong):
    - Buka/buat berkas `<ipc>/shm/s_<hash>` via `openat(O_RDWR | O_CREAT | O_CLOEXEC, 0o600)`.
    - Bila berkas baru (`size > 0`), jalankan `sys_ftruncate(fd, size)`; bila sudah ada (buka ulang), set `LastError = ERROR_ALREADY_EXISTS (183)` dan gunakan ukuran existing bila `size == 0`.
    - Simpan `fd` nyata di `FileMappingRecord` sehingga `MapViewOfFile` memetakan dengan `MAP_SHARED` (perubahan piksel dari `ZFGameBrowser.exe` langsung terlihat oleh `ZFProxyWeb.dll`!).
  - Bila `CreateFileMappingA/W` dipanggil dengan `file_handle == INVALID_HANDLE_VALUE` dan `lpName == NULL` (anonim — dipakai luas oleh Mojo shared memory yang diwariskan lewat `DuplicateHandle`!):
    - Buat `memfd_create` (atau unlinked temp file di `<ipc>/shm/`) + `sys_ftruncate(fd, size)` sehingga mapping anonim pun memiliki `fd` Linux yang bisa di-`MAP_SHARED` dan dikirim lintas-proses lewat `SCM_RIGHTS`!
  - Implementasikan `OpenFileMappingA` dan `OpenFileMappingW` (menggantikan stub `0`): buka `<ipc>/shm/s_<hash>` via `openat(O_RDWR | O_CLOEXEC)` (atau `O_RDONLY` bila hanya `FILE_MAP_READ`), baca ukuran dari `fstat`, daftarkan `FileMappingRecord` + `HandleEntry::FileMapping`, dan kembalikan handle valid (atau `0` + `ERROR_FILE_NOT_FOUND` bila tidak ada).

#### A.4 Sync Font Sistem ke Prefix (`drive_c/windows/Fonts`)
- Saat inisialisasi `ThinPrefix` di `wayland-runner` (sebelum menjalankan guest), bila `drive_c/windows/Fonts` kosong, buat symlink `.ttf`/`.otf`/`.ttc` dari direktori font sistem Linux (`/usr/share/fonts`) secara rekursif (maks batas aman, lewati duplikat nama) sehingga DirectWrite/GDI/Blink di dalam CEF menemukan font standar tanpa crash rekursi fallback.

---

### 4.3 Wave B — Pewarisan Handle, Berbagi `/dev/ntsync`, & Peer-to-Peer `DuplicateHandle` (`SCM_RIGHTS`)

#### B.0 Pewarisan Satu Instance `/dev/ntsync` Lintas Pohon Proses (Keputusan Arsitektur)
- Di kernel Linux (`drivers/misc/ntsync.c`), `NTSYNC_IOC_WAIT_ANY`/`NTSYNC_IOC_WAIT_ALL` menolak seluruh fd objek `NtSync*` yang `obj->dev`-nya tidak sama dengan `device_fd` pemanggil. Jika setiap proses anak memanggil `open("/dev/ntsync")` sendiri, menunggu objek `Event`/`Mutex`/`Semaphore` yang diwariskan atau diduplikasi lintas proses akan selalu gagal.
- **Solusi (tanpa daemon):** Proses akar membuka `/dev/ntsync` satu kali, lalu `PosixProcessSpawner::spawn_child` selalu mewariskan `device_fd` tersebut (tanpa `FD_CLOEXEC`) ke setiap proses anak melalui env internal `WIN64_NTSYNC_DEVICE_FD=<fd>`. Saat child boot, `LinuxNtSyncDevice::from_inherited_fd(fd)` mengadopsi fd tersebut sehingga seluruh pohon proses (`game → ZFGameBrowser → renderer/gpu/utility`) berbagi satu `struct ntsync_device` kernel yang identik — `WaitForMultipleObjects` yang mencampur handle lokal dan handle lintas-proses langsung bekerja 100% natif. *(Cakupan: satu pohon proses `CreateProcessW`; proses terpisah yang diluncurkan manual di luar pohon tidak berbagi instance `/dev/ntsync`.)*

#### B.1 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` & `bInheritHandles`
- Implementasikan `InitializeProcThreadAttributeList`, `UpdateProcThreadAttribute` (khususnya `PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x0002_0002`), dan `DeleteProcThreadAttributeList` secara nyata pada buffer pemanggil (menyimpan daftar handle yang boleh diwariskan secara eksplisit).
- Tambahkan flag `inheritable: bool` pada setiap slot di `HandleTable` (`crates/windows-runtime/src/handle_table.rs`), diisi dari `SECURITY_ATTRIBUTES.bInheritHandle` saat `CreateFile*`, `CreatePipe`, `CreateNamedPipe*`, `CreateEvent*`, `CreateMutex*`, `CreateSemaphore*`, `CreateFileMapping*`, `DuplicateHandle`, dan diperbarui oleh `SetHandleInformation(HANDLE_FLAG_INHERIT)`.
- Perluas `CreateProcessW`/`CreateProcessA` untuk menerima `b_inherit_handles` dan `EXTENDED_STARTUPINFO_PRESENT` (`STARTUPINFOEXW`, mengambil `lpAttributeList` + `hStdInput`/`hStdOutput`/`hStdError` bila `STARTF_USESTDHANDLES`):
  - Kumpulkan daftar `InheritedHandleSpec { win32_handle: u64, kind: InheritedHandleKind, fd: FileDescriptor, meta: u64 }` dari `HANDLE_LIST` (jika diberikan) atau seluruh handle bertanda `inheritable == true` (jika `bInheritHandles == TRUE`).
  - Tipe yang didukung: `File`, `NamedPipe`, `FileMapping` (memfd/shm fd + size), `NtSyncEvent`, `NtSyncMutex`, `NtSyncSemaphore`.
  - Di `PosixProcessSpawner::spawn_child` (hook `pre_exec` atau `dup` ke rentang fd bersih `>= 10` tanpa `FD_CLOEXEC`): pastikan fd yang diwariskan tidak tertutup oleh `exec`, lalu kirim tabel serialisasi ringkas lewat env `WIN64_INHERITED_HANDLES` (`<handle_hex>:<kind>:<fd>:<meta>,...`).
  - Saat child runner boot, `HandleTable::insert_at(Handle(win32_handle), entry)` menempatkan setiap handle di **nomor `HANDLE` Win32 yang identik persis** dengan proses induk — sehingga `--mojo-platform-channel-handle=<N>` dan `--field-trial-handle=<N>` langsung bekerja!

#### B.2 Peer-to-Peer `DuplicateHandle` Lintas-Proses (`SCM_RIGHTS`)
- **Kontrol Socket Per-PID:** Saat proses runner aktif dalam suatu `WIN64_PREFIX`, buka 1 thread listener ringan di `<ipc>/proc/<pid>.sock` (`AF_UNIX`, `SOCK_SEQPACKET`, dihapus otomatis saat shutdown).
- **Protokol Biner Fixed-Width (`#[repr(C)]`, dengan `const _: () = assert!(size_of == ...)`):**
  - `IpcDupOpcode`: `PushHandle = 1` (kirim fd dari source ke target → terima `target_handle: u64`) dan `PullHandle = 2` (minta fd dari source berdasarkan `source_handle: u64` + flag `DUPLICATE_CLOSE_SOURCE` → terima fd via `SCM_RIGHTS` + `kind` + `meta`).
  - Validasi ketat: hanya menerima koneksi dari UID yang sama (`SO_PEERCRED`), tolak payload salah ukuran, tutup fd tak terpakai agar nol kebocoran.
- **`OpenProcess(access, inherit, pid)` & `DuplicateHandle(hSrcProc, hSrc, hDstProc, lpDst, ...)`:**
  - `OpenProcess` menerima PID child maupun PID proses lain dalam prefix yang sama (`HandleEntry::RemoteProcess(pid)` atau `ChildProcess`).
  - `DuplicateHandle` menangani 4 kasus:
    1. `self → self`: lokal seperti sekarang (plus menyalin flag `inheritable`).
    2. `self → remote_pid`: ekstraksi `(fd, kind, meta)` lokal lalu kirim `PushHandle` + `SCM_RIGHTS` ke `<ipc>/proc/<remote_pid>.sock`, tulis `target_handle` ke `*lpDst`.
    3. `remote_pid → self`: kirim `PullHandle` ke `<ipc>/proc/<remote_pid>.sock`, terima fd lewat `SCM_RIGHTS`, masukkan ke `HandleTable` lokal, tulis ke `*lpDst`.
    4. `remote_a → remote_b`: `PullHandle` dari `a` lalu `PushHandle` ke `b`.
  - Mendukung flag `DUPLICATE_CLOSE_SOURCE (0x1)`.

#### B.3 `JobObject` (`KILL_ON_JOB_CLOSE`) & Lifecycle Subprocess
- Implementasikan `CreateJobObjectW`, `SetInformationJobObject` (`JobObjectExtendedLimitInformation` → deteksi `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000`), dan `AssignProcessToJobObject` secara nyata.
- Ketika handle `JobObject` ditutup (atau proses induk keluar), kirim `SIGTERM` (lalu `SIGKILL` singkat) ke seluruh PID anak yang terdaftar di job agar subprocess Chromium tidak pernah tertinggal sebagai zombie.

---

### 4.4 Wave C — Penuntasan Runtime Chromium/CEF Live (`ZFGameBrowser.exe` + `zf_cef.dll`)
- Setelah Wave A & B terverifikasi penuh oleh unit test + integration test lintas-proses (2 proses runner nyata saling berkomunikasi lewat Named Pipe, Named Shared Memory, `bInheritHandles`, dan `DuplicateHandle`), jalankan `StarRail.exe` secara live.
- Inspeksi log `ZFWeb` / `proxyShell.log` / stderr proses anak `ZFGameBrowser.exe` dan subprocess renderer/GPU-nya untuk menemukan dan menuntaskan celah runtime spesifik Chromium yang muncul di lapangan (misalnya: opsi `CreatePipe` / `SetNamedPipeHandleState`, `GetFinalPathNameByHandleW`, `DirectWrite`/GDI font metrics, `GetQueuedCompletionStatusEx` pada Mojo IO thread, atau `libEGL`/`vk_swiftshader` GPU init).
- Semua perbaikan runtime tetap ditulis generik (nol hardcode game/plugin), berpola TDD (RED → GREEN), dan lulus seluruh gerbang `AGENTS.md`.

---

## 5. Rencana Verifikasi

1. **Unit & Integration Test Wave A (`cargo test --workspace`):**
   - `HandleTable` & `windows-runtime` lulus `cargo +nightly miri test -p portable-executable -p windows-runtime` (0 UB, 0 leak).
   - Test integrasi 2-proses nyata: proses A membuat Named Pipe `\\.\pipe\test-...` + Named Shared Memory `Local\test-shm-...`, meluncurkan proses B dengan argumen CLI `--channel=abc "quoted arg"`, proses B membaca `GetCommandLineW`, terhubung ke pipe, bertukar pesan byte & message, menulis piksel ke shared memory, dan proses A memverifikasi isi piksel yang sama.
   - Uji `sun_path > 108` byte pada prefix direktori dalam (tidak gagal `ENAMETOOLONG`), `WaitNamedPipeW` timeout/ready, `PeekNamedPipe`, dan `ERROR_BROKEN_PIPE` saat peer tutup.
2. **Unit & Integration Test Wave B (`cargo test --workspace`):**
   - Test pewarisan handle nyata: proses induk membuat `CreateFileMappingW(NULL)` (anonim) + `CreateEventW` + `CreatePipe` dengan `bInheritHandle=TRUE` dan `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, meluncurkan proses anak dengan `--handle=<N>`, lalu proses anak memakai nomor `HANDLE` yang identik untuk memetakan memori dan men-signal event induk.
   - Test peer-to-peer `DuplicateHandle`: `self → remote` dan `remote → self` lewat `<ipc>/proc/<pid>.sock` (`SCM_RIGHTS`), termasuk `DUPLICATE_CLOSE_SOURCE` dan pembersihan socket saat keluar.
   - Test `JobObject` dengan `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: menutup handle job menghentikan proses anak secara otomatis (0 zombie).
3. **Verifikasi Visual Live Wave C (`StarRail.exe`):**
   - Menjalankan `StarRail.exe` → login akun → halaman **Verifikasi Keamanan** tampil utuh (bukan layar hitam), kolom `Kode Verifikasi` bisa diketik, tombol `Berikutnya` dapat diklik, dan tidak ada proses `ZFGameBrowser.exe` zombie setelah game ditutup.
4. **Gerbang Kualitas Permanen (`AGENTS.md`):**
   - `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo build --release --workspace`, `cargo +nightly miri test -p portable-executable -p windows-runtime`, dan `readelf -d target/release/win64-runner` (100% statis).
