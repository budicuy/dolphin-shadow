// Copyright (c) budicuy by dolphin developer 2026
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef int i32;
typedef void *HANDLE;

#define STD_OUTPUT_HANDLE ((u32)-11)
#define ERROR_INVALID_HANDLE 6u
#define ERROR_INSUFFICIENT_BUFFER 122u
#define ERROR_MORE_DATA 234u
#define TOKEN_USER 1u
#define TOKEN_ELEVATION 20u
#define PROV_RSA_AES 24u
#define CRYPT_VERIFYCONTEXT 0xF0000000u
#define CALG_SHA_256 0x0000800Cu
#define HP_HASHVAL 2u
#define HP_HASHSIZE 4u

__declspec(dllimport) HANDLE GetStdHandle(u32 nStdHandle);
__declspec(dllimport) i32 WriteFile(HANDLE hFile, const void *buf, u32 len, u32 *written, void *ov);
__declspec(dllimport) void ExitProcess(u32 code);
__declspec(dllimport) i32 CloseHandle(HANDLE h);
__declspec(dllimport) HANDLE GetCurrentProcess(void);
__declspec(dllimport) u32 GetLastError(void);

__declspec(dllimport) i32 OpenProcessToken(HANDLE proc, u32 access, u64 *tok_out);
__declspec(dllimport) i32 GetTokenInformation(u64 tok, u32 cls, void *buf, u32 len, u32 *ret_len);
__declspec(dllimport) i32 CryptAcquireContextW(u64 *ph_prov, const u16 *cont, const u16 *prov, u32 prov_type, u32 flags);
__declspec(dllimport) i32 CryptCreateHash(u64 h_prov, u32 alg_id, u64 h_key, u32 flags, u64 *ph_hash);
__declspec(dllimport) i32 CryptHashData(u64 h_hash, const u8 *data, u32 len, u32 flags);
__declspec(dllimport) i32 CryptGetHashParam(u64 h_hash, u32 param, u8 *out, u32 *len_io, u32 flags);
__declspec(dllimport) i32 CryptDestroyHash(u64 h_hash);
__declspec(dllimport) i32 CryptReleaseContext(u64 h_prov, u32 flags);

__declspec(dllimport) i32 wvsprintfA(char *out_buf, const char *fmt, const u64 *args);
__declspec(dllimport) i32 EnumDisplaySettingsW(const u16 *dev, u32 mode_num, u8 *dev_mode);

static void emit(HANDLE out, const char *s) {
    u32 n = 0;
    while (s[n] != '\0') {
        n++;
    }
    u32 written = 0;
    WriteFile(out, s, n, &written, (void *)0);
}

static i32 str_eq(const char *a, const char *b) {
    u32 i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) {
            return 0;
        }
        i++;
    }
    return a[i] == b[i];
}

void mainCRTStartup(void) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    i32 ok = 1;

    /* 1. OpenProcessToken + GetTokenInformation + CloseHandle + double-close */
    u64 tok = 0;
    u32 ret_len = 0;
    u8 elev_buf[4] = { 0xAA, 0xAA, 0xAA, 0xAA };
    u8 user_buf[28];
    for (u32 i = 0; i < 28; ++i) {
        user_buf[i] = 0;
    }
    i32 tok_ok = 0;
    if (OpenProcessToken(GetCurrentProcess(), 0x0008u, &tok) == 1 && tok != 0) {
        i32 probe_elev = GetTokenInformation(tok, TOKEN_ELEVATION, (void *)0, 0, &ret_len);
        u32 probe_err = GetLastError();
        i32 got_elev = GetTokenInformation(tok, TOKEN_ELEVATION, elev_buf, 4, &ret_len);
        u32 elev_val = (u32)elev_buf[0]
            | ((u32)elev_buf[1] << 8)
            | ((u32)elev_buf[2] << 16)
            | ((u32)elev_buf[3] << 24);
        i32 probe_user = GetTokenInformation(tok, TOKEN_USER, (void *)0, 0, &ret_len);
        i32 got_user = GetTokenInformation(tok, TOKEN_USER, user_buf, 28, &ret_len);
        u64 sid_ptr = 0;
        for (u32 i = 0; i < 8; ++i) {
            sid_ptr |= ((u64)user_buf[i]) << (i * 8);
        }
        u64 expected_sid = (u64)(&user_buf[16]);
        i32 closed1 = CloseHandle((HANDLE)tok);
        i32 closed2 = CloseHandle((HANDLE)tok);
        i32 after_close = GetTokenInformation(tok, TOKEN_ELEVATION, elev_buf, 4, &ret_len);
        u32 after_err = GetLastError();
        if (probe_elev == 0 && probe_err == ERROR_INSUFFICIENT_BUFFER
            && got_elev == 1 && elev_val == 0
            && probe_user == 0 && got_user == 1
            && sid_ptr == expected_sid && user_buf[16] == 1 && user_buf[17] == 1 && user_buf[23] == 5
            && closed1 == 1 && closed2 == 0
            && after_close == 0 && after_err == ERROR_INVALID_HANDLE) {
            tok_ok = 1;
        }
    }
    if (tok_ok) {
        emit(out, "TOKEN_OK=1\n");
    } else {
        emit(out, "TOKEN_OK=0\n");
        ok = 0;
    }

    /* 2. Legacy CryptoAPI SHA-256("ab" + "c") == NIST vector */
    const u8 expected_sha256[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
    };
    i32 sha_ok = 0;
    u64 h_prov = 0;
    u64 h_hash = 0;
    if (CryptAcquireContextW(&h_prov, (const u16 *)0, (const u16 *)0, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) == 1
        && CryptCreateHash(h_prov, CALG_SHA_256, 0, 0, &h_hash) == 1
        && CryptHashData(h_hash, (const u8 *)"ab", 2, 0) == 1
        && CryptHashData(h_hash, (const u8 *)"c", 1, 0) == 1) {
        u8 size_buf[4] = { 0, 0, 0, 0 };
        u32 len_io = 4;
        i32 sz_ok = CryptGetHashParam(h_hash, HP_HASHSIZE, size_buf, &len_io, 0);
        u32 dlen = (u32)size_buf[0] | ((u32)size_buf[1] << 8) | ((u32)size_buf[2] << 16) | ((u32)size_buf[3] << 24);
        u8 short_buf[8];
        len_io = 8;
        i32 short_rc = CryptGetHashParam(h_hash, HP_HASHVAL, short_buf, &len_io, 0);
        u32 short_err = GetLastError();
        u8 digest[32];
        len_io = 32;
        i32 full_rc = CryptGetHashParam(h_hash, HP_HASHVAL, digest, &len_io, 0);
        i32 match = 1;
        for (u32 i = 0; i < 32; ++i) {
            if (digest[i] != expected_sha256[i]) {
                match = 0;
            }
        }
        i32 d1 = CryptDestroyHash(h_hash);
        i32 d2 = CryptDestroyHash(h_hash);
        i32 r1 = CryptReleaseContext(h_prov, 0);
        if (sz_ok == 1 && dlen == 32 && short_rc == 0 && short_err == ERROR_MORE_DATA
            && full_rc == 1 && len_io == 32 && match == 1
            && d1 == 1 && d2 == 0 && r1 == 1) {
            sha_ok = 1;
        }
    }
    if (sha_ok) {
        emit(out, "LEGACY_SHA256_OK=1\n");
    } else {
        emit(out, "LEGACY_SHA256_OK=0\n");
        ok = 0;
    }

    /* 3. wvsprintfA modifiers */
    char fmt_out[128];
    const char *sample = "abcdef";
    u64 args[5] = {
        0xABull,
        (u64)(-7LL),
        (u64)sample,
        0x12345678ull,
        0x100000001ull
    };
    i32 n = wvsprintfA(fmt_out, "%08x %ld %.3s %p %% %I64x", args);
    if (n > 0 && str_eq(fmt_out, "000000ab -7 abc 0000000012345678 % 100000001")) {
        emit(out, "WVSPRINTF_OK=1\n");
    } else {
        emit(out, "WVSPRINTF_OK=0\n");
        ok = 0;
    }

    /* 4. EnumDisplaySettingsW stops past mode 0 */
    u8 dm[256];
    for (u32 i = 0; i < 256; ++i) {
        dm[i] = 0;
    }
    if (EnumDisplaySettingsW((const u16 *)0, 0, dm) == 1
        && EnumDisplaySettingsW((const u16 *)0, 0xFFFFFFFFu, dm) == 1
        && EnumDisplaySettingsW((const u16 *)0, 0xFFFFFFFEu, dm) == 1
        && EnumDisplaySettingsW((const u16 *)0, 1, dm) == 0
        && EnumDisplaySettingsW((const u16 *)0, 2, dm) == 0) {
        emit(out, "DISPLAY_ENUM_OK=1\n");
    } else {
        emit(out, "DISPLAY_ENUM_OK=0\n");
        ok = 0;
    }

    if (ok) {
        emit(out, "PASS: wave5c-complete\n");
        ExitProcess(0);
    }
    ExitProcess(1);
}
