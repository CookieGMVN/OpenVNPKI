/*
 * ovnp-castle-capture - one-shot APDU capture for a Feitian Castle PKCS#11 driver
 * ------------------------------------------------------------------------------
 * Purpose: learn, from the user's OWN token, two things an open read-only
 * OpenSC emulator cannot guess:
 *   1. how the vendor middleware presents the PIN (the VERIFY APDU), and
 *   2. which key reference it uses to sign (the MSE / PSO APDUs).
 *
 * It loads the vendor PKCS#11 DLL, hooks winscard!SCardTransmit BEFORE the
 * driver initialises (so the secure-messaging setup is captured too), then
 * performs exactly:
 *     list token -> read-only session -> ONE C_Login -> one C_Sign.
 * The log is written to the Desktop (or the current folder).
 *
 * ============================ SAFETY ======================================
 * The token locks after a few wrong PINs, and the user has only one token.
 *   - C_Login is called from a SINGLE call site, ONCE. There is no retry
 *     loop anywhere in this program. If login fails, the program logs the
 *     error and goes straight to cleanup.
 *   - Before asking for the PIN it checks the token's PIN-counter flags:
 *       USER_PIN_LOCKED     -> refuse and exit.
 *       USER_PIN_FINAL_TRY  -> refuse and exit (never spend the last try).
 *       USER_PIN_COUNT_LOW  -> warn; require the user to type YES.
 *       USER_PIN_INITIALIZED not set -> refuse and exit.
 *   - If the log file cannot be created, it exits BEFORE asking for the PIN,
 *     so a login is never spent without a recording.
 *   - The session is opened READ-ONLY (CKF_SERIAL_SESSION only).
 *   - It NEVER calls C_InitToken, C_InitPIN, C_SetPIN, C_CreateObject,
 *     C_DestroyObject, C_SetAttributeValue, C_GenerateKey, C_GenerateKeyPair,
 *     C_WrapKey, C_UnwrapKey or C_DeriveKey. Those slots are untyped void*.
 *   - The PIN is read without echo and wiped right after the single C_Login.
 *     It is never printed or written to the log. The log DOES contain the
 *     VERIFY APDU, which encodes PIN material: that is the point of the
 *     capture. Keep the log private and delete it after analysis.
 *   - If the vendor driver opens its OWN PIN window at any point, press
 *     Cancel. Typing the PIN there would be a second attempt.
 *
 * Build 32-bit to match a 32-bit vendor DLL (see README.md).
 * License: MIT, like the rest of OVNP's own code. It uses only the standard
 * PKCS#11 and WinSCard APIs; it does not copy or disassemble vendor code.
 */

#include <windows.h>
#include <winscard.h>
#include <tlhelp32.h>
#include <shlobj.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <conio.h>

/* ---------------------- minimal PKCS#11 (v2.40 ABI) ---------------------- */
/* Windows Cryptoki: 1-byte packing, CK_ULONG is 32-bit, cdecl functions.   */
#pragma pack(push, cryptoki, 1)

typedef unsigned char   CK_BYTE;
typedef CK_BYTE         CK_CHAR;
typedef CK_BYTE         CK_UTF8CHAR;
typedef CK_BYTE         CK_BBOOL;
typedef unsigned long   CK_ULONG;
typedef CK_ULONG        CK_FLAGS;
typedef CK_ULONG        CK_RV;
typedef CK_ULONG        CK_SLOT_ID;
typedef CK_ULONG        CK_SESSION_HANDLE;
typedef CK_ULONG        CK_OBJECT_HANDLE;
typedef CK_ULONG        CK_USER_TYPE;
typedef CK_ULONG        CK_OBJECT_CLASS;
typedef CK_ULONG        CK_ATTRIBUTE_TYPE;
typedef CK_ULONG        CK_MECHANISM_TYPE;
typedef void           *CK_VOID_PTR;
typedef CK_BYTE        *CK_BYTE_PTR;
typedef CK_UTF8CHAR    *CK_UTF8CHAR_PTR;
typedef CK_ULONG       *CK_ULONG_PTR;
typedef CK_SLOT_ID     *CK_SLOT_ID_PTR;
typedef CK_OBJECT_HANDLE *CK_OBJECT_HANDLE_PTR;

typedef struct CK_VERSION { CK_BYTE major, minor; } CK_VERSION;

typedef struct CK_TOKEN_INFO {
    CK_UTF8CHAR label[32];
    CK_UTF8CHAR manufacturerID[32];
    CK_UTF8CHAR model[16];
    CK_CHAR     serialNumber[16];
    CK_FLAGS    flags;
    CK_ULONG    ulMaxSessionCount, ulSessionCount;
    CK_ULONG    ulMaxRwSessionCount, ulRwSessionCount;
    CK_ULONG    ulMaxPinLen, ulMinPinLen;
    CK_ULONG    ulTotalPublicMemory, ulFreePublicMemory;
    CK_ULONG    ulTotalPrivateMemory, ulFreePrivateMemory;
    CK_VERSION  hardwareVersion, firmwareVersion;
    CK_CHAR     utcTime[16];
} CK_TOKEN_INFO;

typedef struct CK_ATTRIBUTE {
    CK_ATTRIBUTE_TYPE type;
    CK_VOID_PTR       pValue;
    CK_ULONG          ulValueLen;
} CK_ATTRIBUTE;

typedef struct CK_MECHANISM {
    CK_MECHANISM_TYPE mechanism;
    CK_VOID_PTR       pParameter;
    CK_ULONG          ulParameterLen;
} CK_MECHANISM;

typedef CK_RV (*CK_C_Initialize)(CK_VOID_PTR);
typedef CK_RV (*CK_C_Finalize)(CK_VOID_PTR);
typedef CK_RV (*CK_C_GetSlotList)(CK_BBOOL, CK_SLOT_ID_PTR, CK_ULONG_PTR);
typedef CK_RV (*CK_C_GetTokenInfo)(CK_SLOT_ID, CK_TOKEN_INFO*);
typedef CK_RV (*CK_C_OpenSession)(CK_SLOT_ID, CK_FLAGS, CK_VOID_PTR, CK_VOID_PTR, CK_SESSION_HANDLE*);
typedef CK_RV (*CK_C_CloseSession)(CK_SESSION_HANDLE);
typedef CK_RV (*CK_C_Login)(CK_SESSION_HANDLE, CK_USER_TYPE, CK_UTF8CHAR_PTR, CK_ULONG);
typedef CK_RV (*CK_C_Logout)(CK_SESSION_HANDLE);
typedef CK_RV (*CK_C_GetAttributeValue)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
typedef CK_RV (*CK_C_FindObjectsInit)(CK_SESSION_HANDLE, CK_ATTRIBUTE*, CK_ULONG);
typedef CK_RV (*CK_C_FindObjects)(CK_SESSION_HANDLE, CK_OBJECT_HANDLE_PTR, CK_ULONG, CK_ULONG_PTR);
typedef CK_RV (*CK_C_FindObjectsFinal)(CK_SESSION_HANDLE);
typedef CK_RV (*CK_C_SignInit)(CK_SESSION_HANDLE, CK_MECHANISM*, CK_OBJECT_HANDLE);
typedef CK_RV (*CK_C_Sign)(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR);

/* Full v2.40 ordering. Used slots are typed; every other slot is void* so
 * the offsets stay exact. Destructive functions are void* and never called. */
typedef struct CK_FUNCTION_LIST {
    CK_VERSION version;
    CK_C_Initialize   C_Initialize;
    CK_C_Finalize     C_Finalize;
    void *C_GetInfo;
    void *C_GetFunctionList;
    CK_C_GetSlotList  C_GetSlotList;
    void *C_GetSlotInfo;
    CK_C_GetTokenInfo C_GetTokenInfo;
    void *C_GetMechanismList;
    void *C_GetMechanismInfo;
    void *C_InitToken;      /* never called */
    void *C_InitPIN;        /* never called */
    void *C_SetPIN;         /* never called */
    CK_C_OpenSession  C_OpenSession;
    CK_C_CloseSession C_CloseSession;
    void *C_CloseAllSessions;
    void *C_GetSessionInfo;
    void *C_GetOperationState;
    void *C_SetOperationState;
    CK_C_Login        C_Login;
    CK_C_Logout       C_Logout;
    void *C_CreateObject;   /* never called */
    void *C_CopyObject;
    void *C_DestroyObject;  /* never called */
    void *C_GetObjectSize;
    CK_C_GetAttributeValue C_GetAttributeValue;
    void *C_SetAttributeValue; /* never called */
    CK_C_FindObjectsInit  C_FindObjectsInit;
    CK_C_FindObjects      C_FindObjects;
    CK_C_FindObjectsFinal C_FindObjectsFinal;
    void *C_EncryptInit;   void *C_Encrypt;      void *C_EncryptUpdate; void *C_EncryptFinal;
    void *C_DecryptInit;   void *C_Decrypt;      void *C_DecryptUpdate; void *C_DecryptFinal;
    void *C_DigestInit;    void *C_Digest;       void *C_DigestUpdate;  void *C_DigestKey;    void *C_DigestFinal;
    CK_C_SignInit     C_SignInit;
    CK_C_Sign         C_Sign;
    void *C_SignUpdate;    void *C_SignFinal;
    void *C_SignRecoverInit; void *C_SignRecover;
    void *C_VerifyInit;    void *C_Verify;       void *C_VerifyUpdate;  void *C_VerifyFinal;
    void *C_VerifyRecoverInit; void *C_VerifyRecover;
    void *C_DigestEncryptUpdate; void *C_DecryptDigestUpdate;
    void *C_SignEncryptUpdate;   void *C_DecryptVerifyUpdate;
    void *C_GenerateKey;   void *C_GenerateKeyPair;  /* never called */
    void *C_WrapKey;       void *C_UnwrapKey;        /* never called */
    void *C_DeriveKey;                               /* never called */
    void *C_SeedRandom;    void *C_GenerateRandom;
    void *C_GetFunctionStatus; void *C_CancelFunction;
    void *C_WaitForSlotEvent;
} CK_FUNCTION_LIST;

typedef CK_RV (*CK_C_GetFunctionList)(CK_FUNCTION_LIST **);

#pragma pack(pop, cryptoki)

#define CKR_OK                    0UL
#define CKF_SERIAL_SESSION        0x00000004UL
#define CKU_USER                  1UL
#define CKF_USER_PIN_INITIALIZED  0x00000008UL
#define CKF_USER_PIN_COUNT_LOW    0x00010000UL
#define CKF_USER_PIN_FINAL_TRY    0x00020000UL
#define CKF_USER_PIN_LOCKED       0x00040000UL
#define CKO_PRIVATE_KEY           3UL
#define CKA_CLASS                 0x00000000UL
#define CKA_LABEL                 0x00000003UL
#define CKA_ID                    0x00000102UL
#define CKM_SHA256_RSA_PKCS       0x00000040UL

/* ------------------------------ logging --------------------------------- */
static FILE *g_log = NULL;

static void log_line(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    if (g_log) { vfprintf(g_log, fmt, ap); fputc('\n', g_log); fflush(g_log); }
    va_end(ap);
    va_start(ap, fmt);
    vprintf(fmt, ap); putchar('\n');
    va_end(ap);
}

static const char *ins_hint(const BYTE *a, DWORD n) {
    if (n < 2) return "";
    switch (a[1]) {                 /* INS byte; CLA may show secure messaging */
        case 0xA4: return "  (SELECT)";
        case 0xB0: return "  (READ BINARY)";
        case 0x20: return "  (VERIFY - PIN material is in this APDU)";
        case 0x22: return "  (MANAGE SECURITY ENVIRONMENT)";
        case 0x2A: return "  (PERFORM SECURITY OPERATION)";
        case 0x84: return "  (GET CHALLENGE)";
        case 0x82: return "  (EXTERNAL / MUTUAL AUTHENTICATE)";
        case 0x88: return "  (INTERNAL AUTHENTICATE)";
        case 0xC0: return "  (GET RESPONSE)";
        default:   return "";
    }
}

static void log_hex(const char *title, const BYTE *buf, DWORD len, const char *hint) {
    if (!g_log) return;
    fprintf(g_log, "%s [%lu]%s\n    ", title, (unsigned long)len, hint ? hint : "");
    for (DWORD i = 0; i < len; i++) {
        fprintf(g_log, "%02X ", buf[i]);
        if ((i & 31) == 31 && i + 1 < len) fprintf(g_log, "\n    ");
    }
    fputc('\n', g_log);
    fflush(g_log);
}

/* -------------------------- WinSCard capture ---------------------------- */
typedef LONG (WINAPI *PFN_SCardTransmit)(SCARDHANDLE, LPCSCARD_IO_REQUEST, LPCBYTE,
    DWORD, LPSCARD_IO_REQUEST, LPBYTE, LPDWORD);
typedef FARPROC (WINAPI *PFN_GetProcAddress)(HMODULE, LPCSTR);

static PFN_SCardTransmit  real_SCardTransmit  = NULL;
static PFN_GetProcAddress real_GetProcAddress = NULL;
static HMODULE            g_self              = NULL;
static unsigned long      g_apdu_count        = 0;

static LONG WINAPI hook_SCardTransmit(SCARDHANDLE hCard, LPCSCARD_IO_REQUEST sPci,
    LPCBYTE sBuf, DWORD sLen, LPSCARD_IO_REQUEST rPci, LPBYTE rBuf, LPDWORD rLen) {
    g_apdu_count++;
    log_hex(">> C-APDU", sBuf, sLen, ins_hint(sBuf, sLen));
    LONG r = real_SCardTransmit(hCard, sPci, sBuf, sLen, rPci, rBuf, rLen);
    if (r == SCARD_S_SUCCESS && rBuf && rLen) log_hex("<< R-APDU", rBuf, *rLen, NULL);
    else if (g_log) { fprintf(g_log, "<< SCardTransmit returned 0x%lX\n", (unsigned long)r); fflush(g_log); }
    return r;
}

/* Catches drivers (and delay-load helpers) that look SCardTransmit up at
 * run time instead of importing it. */
static FARPROC WINAPI hook_GetProcAddress(HMODULE m, LPCSTR name) {
    if (name && HIWORD((ULONG_PTR)name) != 0 && strcmp(name, "SCardTransmit") == 0)
        return (FARPROC)(void*)hook_SCardTransmit;
    return real_GetProcAddress(m, name);
}

static int is_loader_dll(const char *dll) {
    return _stricmp(dll, "kernel32.dll") == 0 || _stricmp(dll, "kernelbase.dll") == 0 ||
           _strnicmp(dll, "api-ms-win-core-libraryloader", 29) == 0;
}

/* Rewrite one module's import table entries for SCardTransmit and
 * GetProcAddress. Safe to repeat: entries are matched by name. */
static int patch_module(HMODULE hmod) {
    if (hmod == g_self) return 0;               /* never hook ourselves */
    BYTE *base = (BYTE*)hmod;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER*)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS*)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    IMAGE_DATA_DIRECTORY d = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!d.VirtualAddress) return 0;
    IMAGE_IMPORT_DESCRIPTOR *imp = (IMAGE_IMPORT_DESCRIPTOR*)(base + d.VirtualAddress);
    int patched = 0;
    for (; imp->Name; imp++) {
        const char *dll = (const char*)(base + imp->Name);
        int want_scard  = _stricmp(dll, "winscard.dll") == 0;
        int want_loader = is_loader_dll(dll);
        if (!want_scard && !want_loader) continue;
        if (!imp->OriginalFirstThunk) continue;            /* need names */
        IMAGE_THUNK_DATA *oft = (IMAGE_THUNK_DATA*)(base + imp->OriginalFirstThunk);
        IMAGE_THUNK_DATA *ft  = (IMAGE_THUNK_DATA*)(base + imp->FirstThunk);
        for (int i = 0; ft[i].u1.Function; i++) {
            if (IMAGE_SNAP_BY_ORDINAL(oft[i].u1.Ordinal)) continue;
            IMAGE_IMPORT_BY_NAME *n = (IMAGE_IMPORT_BY_NAME*)(base + oft[i].u1.AddressOfData);
            ULONG_PTR target = 0;
            if (want_scard && strcmp((char*)n->Name, "SCardTransmit") == 0)
                target = (ULONG_PTR)hook_SCardTransmit;
            else if (want_loader && strcmp((char*)n->Name, "GetProcAddress") == 0)
                target = (ULONG_PTR)hook_GetProcAddress;
            if (!target) continue;
            DWORD old;
            if (VirtualProtect(&ft[i].u1.Function, sizeof(void*), PAGE_READWRITE, &old)) {
                ft[i].u1.Function = target;
                VirtualProtect(&ft[i].u1.Function, sizeof(void*), old, &old);
                patched++;
            }
        }
    }
    return patched;
}

static int install_hooks(const char *stage) {
    int total = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32 me;
        me.dwSize = sizeof(me);
        if (Module32First(snap, &me)) do {
            total += patch_module(me.hModule);
        } while (Module32Next(snap, &me));
        CloseHandle(snap);
    }
    log_line("hooks (%s): %d import entries patched", stage, total);
    return total;
}

/* ------------------------------ PIN input ------------------------------- */
static int read_pin_noecho(char *buf, int cap) {
    int n = 0, c;
    while ((c = _getch()) != '\r' && c != '\n') {
        if (c == 3) { buf[0] = '\0'; return -1; }                /* Ctrl-C */
        if (c == 0 || c == 0xE0) { _getch(); continue; }          /* arrows, F-keys */
        if (c == '\b' || c == 127) { if (n > 0) { n--; printf("\b \b"); } continue; }
        if (n < cap - 1) { buf[n++] = (char)c; putchar('*'); }
    }
    buf[n] = '\0';
    putchar('\n');
    return n;
}

/* Read-only: print what the driver says about the private key. Includes
 * Feitian's documented CKA_REAL_KEY_INDEX (CKA_VENDOR_DEFINED + 0x455054),
 * CKA_CONTAINER_NAME (+ 0x455053), and 0x80000100 seen on the token. */
static void dump_key_attrs(CK_FUNCTION_LIST *p, CK_SESSION_HANDLE s, CK_OBJECT_HANDLE k) {
    static const struct { CK_ULONG type; const char *name; } attrs[] = {
        { CKA_ID,      "CKA_ID" },
        { CKA_LABEL,   "CKA_LABEL" },
        { 0x80000100UL, "vendor 0x80000100" },
        { 0x80455053UL, "CKA_CONTAINER_NAME (0x80455053)" },
        { 0x80455054UL, "CKA_REAL_KEY_INDEX (0x80455054)" },
    };
    for (size_t i = 0; i < sizeof(attrs) / sizeof(attrs[0]); i++) {
        BYTE val[512];
        CK_ATTRIBUTE a = { attrs[i].type, val, sizeof(val) };
        CK_RV rv = p->C_GetAttributeValue(s, k, &a, 1);
        if (rv == CKR_OK && a.ulValueLen != (CK_ULONG)-1 && a.ulValueLen <= sizeof(val))
            log_hex(attrs[i].name, val, (DWORD)a.ulValueLen, NULL);
        else
            log_line("%s: not available (rv=0x%lX)", attrs[i].name, (unsigned long)rv);
    }
}

/* ------------------------------- main ----------------------------------- */
int main(int argc, char **argv) {
    printf("ovnp-castle-capture: one login, one signature, read-only session.\n\n");

    if (argc < 2) {
        printf("Usage: %s \"C:\\full\\path\\to\\vendor_pkcs11.dll\"\n", argv[0]);
        printf("The PKCS#11 DLL is installed with the CA's Token Manager.\n");
        return 2;
    }
    const char *dll_path = argv[1];
    g_self = GetModuleHandleA(NULL);

    /* ---- log file: real Desktop (handles OneDrive), else current folder ---- */
    char dir[MAX_PATH], logpath[MAX_PATH + 64];
    SYSTEMTIME st;
    GetLocalTime(&st);
    if (FAILED(SHGetFolderPathA(NULL, CSIDL_DESKTOPDIRECTORY, NULL, 0, dir)))
        GetCurrentDirectoryA(sizeof(dir), dir);
    snprintf(logpath, sizeof(logpath), "%s\\ovnp-castle-capture-%04d%02d%02d-%02d%02d%02d.log",
             dir, st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    g_log = fopen(logpath, "w");
    if (!g_log) {
        snprintf(logpath, sizeof(logpath), "ovnp-castle-capture.log");
        g_log = fopen(logpath, "w");
    }
    if (!g_log) {
        printf("!! Cannot create a log file. Stopping before anything touches the token.\n");
        return 1;
    }
    log_line("# ovnp-castle-capture log");
    log_line("# Contains the VERIFY APDU (PIN material). Keep it private; delete after analysis.");
    log_line("# DLL: %s", dll_path);

    /* Resolve the real functions BEFORE any import table is patched. */
    HMODULE ws = LoadLibraryA("winscard.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (ws)  real_SCardTransmit  = (PFN_SCardTransmit)(void*)GetProcAddress(ws, "SCardTransmit");
    if (k32) real_GetProcAddress = (PFN_GetProcAddress)(void*)GetProcAddress(k32, "GetProcAddress");
    if (!real_SCardTransmit || !real_GetProcAddress) {
        log_line("!! Cannot resolve SCardTransmit/GetProcAddress. Stopping.");
        fclose(g_log); return 1;
    }

    HMODULE h = LoadLibraryA(dll_path);
    if (!h) {
        DWORD e = GetLastError();
        log_line("!! LoadLibrary failed (error %lu).%s", e,
                 e == 193 ? " Error 193 = 32/64-bit mismatch: build the other architecture." : "");
        fclose(g_log); return 1;
    }
    CK_C_GetFunctionList pGFL = (CK_C_GetFunctionList)(void*)GetProcAddress(h, "C_GetFunctionList");
    if (!pGFL) { log_line("!! C_GetFunctionList not found: is this a PKCS#11 DLL?"); fclose(g_log); return 1; }
    CK_FUNCTION_LIST *p = NULL;
    if (pGFL(&p) != CKR_OK || !p) { log_line("!! C_GetFunctionList call failed"); fclose(g_log); return 1; }

    /* Hook before C_Initialize, so the secure-messaging setup is captured. */
    install_hooks("before C_Initialize");

    CK_RV rv = p->C_Initialize(NULL);
    if (rv != CKR_OK) { log_line("!! C_Initialize rv=0x%lX", (unsigned long)rv); fclose(g_log); return 1; }
    install_hooks("after C_Initialize");     /* catch DLLs loaded during init */

    CK_SLOT_ID slots[16];
    CK_ULONG nslots = 16;
    rv = p->C_GetSlotList(1 /* token present */, slots, &nslots);
    if (rv != CKR_OK || nslots == 0) {
        log_line("!! No slot with a token (rv=0x%lX, count=%lu)", (unsigned long)rv, (unsigned long)nslots);
        p->C_Finalize(NULL); fclose(g_log); return 1;
    }
    if (nslots > 1) log_line("note: %lu tokens present, using the first", (unsigned long)nslots);
    CK_SLOT_ID slot = slots[0];

    CK_TOKEN_INFO ti;
    memset(&ti, 0, sizeof(ti));
    rv = p->C_GetTokenInfo(slot, &ti);
    if (rv != CKR_OK) { log_line("!! C_GetTokenInfo rv=0x%lX", (unsigned long)rv); p->C_Finalize(NULL); fclose(g_log); return 1; }
    log_line("token label        : %.32s", ti.label);
    log_line("token manufacturer : %.32s", ti.manufacturerID);
    log_line("token model        : %.16s", ti.model);
    log_line("token flags        : 0x%08lX", (unsigned long)ti.flags);

    /* ---- PIN-counter safety gate, before any PIN is entered ---- */
    if (ti.flags & CKF_USER_PIN_LOCKED) {
        log_line("!! USER_PIN_LOCKED: the token is already locked. Refusing.");
        p->C_Finalize(NULL); fclose(g_log); return 3;
    }
    if (!(ti.flags & CKF_USER_PIN_INITIALIZED)) {
        log_line("!! USER_PIN_INITIALIZED not set: nothing to log in to. Refusing.");
        p->C_Finalize(NULL); fclose(g_log); return 3;
    }
    if (ti.flags & CKF_USER_PIN_FINAL_TRY) {
        log_line("!! USER_PIN_FINAL_TRY: only one try is left. Refusing to spend it.");
        p->C_Finalize(NULL); fclose(g_log); return 3;
    }
    if (ti.flags & CKF_USER_PIN_COUNT_LOW) {
        printf("\nWARNING: USER_PIN_COUNT_LOW. A wrong PIN was entered before.\n");
        printf("A wrong PIN now brings the token closer to locking.\n");
        printf("Type YES (uppercase) to make ONE attempt, anything else to stop: ");
        char ack[16];
        if (!fgets(ack, sizeof(ack), stdin) || strncmp(ack, "YES", 3) != 0) {
            log_line("stopped by user at the COUNT_LOW prompt");
            p->C_Finalize(NULL); fclose(g_log); return 0;
        }
    }

    CK_SESSION_HANDLE sess = 0;
    rv = p->C_OpenSession(slot, CKF_SERIAL_SESSION /* read-only */, NULL, NULL, &sess);
    if (rv != CKR_OK) { log_line("!! C_OpenSession rv=0x%lX", (unsigned long)rv); p->C_Finalize(NULL); fclose(g_log); return 1; }

    install_hooks("before C_Login");
    log_line("APDUs captured so far: %lu", g_apdu_count);
    if (g_apdu_count == 0)
        log_line("WARNING: no APDUs captured yet. The driver may reach the card another way.\n"
                 "         You can stop now (press Enter on an empty PIN) and send this log.");

    printf("\nIf a vendor PIN window appears at any point, press CANCEL in it.\n");
    printf("Enter the token PIN (used for ONE login attempt; empty = stop): ");
    char pin[64];
    int pinlen = read_pin_noecho(pin, (int)sizeof(pin));
    if (pinlen <= 0) {
        SecureZeroMemory(pin, sizeof(pin));
        log_line("no PIN entered; stopped before login");
        p->C_CloseSession(sess); p->C_Finalize(NULL); fclose(g_log); return 0;
    }

    /* ======================== THE SINGLE LOGIN ========================== */
    /* The only C_Login call in this program. There is no retry.            */
    log_line("--- C_Login (single attempt) ---");
    rv = p->C_Login(sess, CKU_USER, (CK_UTF8CHAR_PTR)pin, (CK_ULONG)pinlen);
    SecureZeroMemory(pin, sizeof(pin));
    pinlen = 0;
    /* ==================================================================== */

    int logged_in = (rv == CKR_OK);
    if (!logged_in) {
        log_line("C_Login failed rv=0x%lX. Not retrying.", (unsigned long)rv);
    } else {
        log_line("--- C_Login OK ---");
        CK_OBJECT_CLASS kc = CKO_PRIVATE_KEY;
        CK_ATTRIBUTE tmpl[1] = { { CKA_CLASS, &kc, sizeof(kc) } };
        CK_OBJECT_HANDLE key = 0;
        CK_ULONG found = 0;
        if (p->C_FindObjectsInit(sess, tmpl, 1) == CKR_OK) {
            p->C_FindObjects(sess, &key, 1, &found);
            p->C_FindObjectsFinal(sess);
        }
        if (found == 0) {
            log_line("no private key object found; no signature made");
        } else {
            dump_key_attrs(p, sess, key);
            CK_MECHANISM mech = { CKM_SHA256_RSA_PKCS, NULL, 0 };
            static const char msg[] = "OVNP Castle capture - single test signature";
            log_line("--- C_SignInit / C_Sign ---");
            rv = p->C_SignInit(sess, &mech, key);
            if (rv != CKR_OK) {
                log_line("C_SignInit rv=0x%lX", (unsigned long)rv);
            } else {
                BYTE sig[1024];
                CK_ULONG siglen = sizeof(sig);       /* single call, big buffer */
                rv = p->C_Sign(sess, (CK_BYTE_PTR)msg, (CK_ULONG)(sizeof(msg) - 1), sig, &siglen);
                log_line("C_Sign rv=0x%lX", (unsigned long)rv);
                if (rv == CKR_OK && siglen <= sizeof(sig)) log_hex("signature", sig, (DWORD)siglen, NULL);
            }
        }
        p->C_Logout(sess);
    }

    p->C_CloseSession(sess);
    p->C_Finalize(NULL);
    log_line("APDUs captured in total: %lu", g_apdu_count);
    fclose(g_log);
    printf("\nDone. Log written to:\n  %s\n", logpath);
    printf("The log contains PIN material. Keep it private and delete it after analysis.\n");
    return logged_in ? 0 : 1;
}
