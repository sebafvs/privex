#pragma once

/*
 * common.h
 * Shared helpers used across all credential research tools.
 * Copy this file (and common.c) into every project as-is.
 */

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "advapi32.lib")

 // ─── Print helpers ────────────────────────────────────────────────────────────
#define LOG_OK(fmt, ...)   printf("[+] " fmt "\n", ##__VA_ARGS__)
#define LOG_ERR(fmt, ...)  printf("[-] " fmt "\n", ##__VA_ARGS__)
#define LOG_INFO(fmt, ...) printf("[*] " fmt "\n", ##__VA_ARGS__)

static inline void PrintHex(const BYTE* d, DWORD n) {
    for (DWORD i = 0; i < n; i++) printf("%02x", d[i]);
    printf("\n");
}

// ─── Hive filenames ───────────────────────────────────────────────────────────
#define HIVE_SAM        "sam.hiv"
#define HIVE_SYSTEM     "system.hiv"
#define HIVE_SECURITY   "security.hiv"

// ─── Temp registry key names ──────────────────────────────────────────────────
#define TK_SYSTEM       "SYSTEM_TEMP"
#define TK_SAM          "SAM_TEMP"
#define TK_SAM2         "SAM_TEMP2"
#define TK_SECURITY     "SECURITY_TEMP"
#define TK_SECURITY2    "SECURITY_TEMP2"
#define TK_SECURITY3    "SECURITY_TEMP3"

// ─── Privileges ───────────────────────────────────────────────────────────────
BOOL IsElevated(void);
BOOL EnablePrivilege(LPCSTR name);
BOOL EnableCredPrivileges(void);   // enables Backup + Security + Restore
VOID PrintAllPrivileges(void);     // used by priv-check

// ─── Hive operations ──────────────────────────────────────────────────────────
BOOL DumpAllHives(void);
BOOL HiveLoad(LPCSTR file, LPCSTR tempKey);
BOOL HiveUnload(LPCSTR tempKey);
VOID DeleteHiveFiles(void);

// ─── Registry helpers ─────────────────────────────────────────────────────────
BOOL ReadRegValue(HKEY hKey, LPCSTR name, BYTE** out, DWORD* outLen);
BOOL GetActiveControlSet(CHAR* pathOut, DWORD size);

// ─── Crypto ───────────────────────────────────────────────────────────────────
BOOL CryptoInit(void);
VOID CryptoCleanup(void);

BOOL AesDecrypt(BYTE* key, DWORD kLen, BYTE* iv, DWORD ivLen,
    BYTE* data, DWORD dLen, BYTE* out, DWORD* outLen);
BOOL AesDecryptImpacket(BYTE* key, DWORD kLen, BYTE* data, DWORD dLen, BYTE* out);
BOOL DesDecrypt(BYTE* key8, BYTE* data8, BYTE* out8);
BOOL Md5Hash(BYTE* data, DWORD len, BYTE out[16]);
BOOL Sha256Iter(BYTE* key, DWORD kLen, BYTE* salt, DWORD sLen, BYTE out[32]);
VOID Rc4(BYTE* key, DWORD kLen, BYTE* data, DWORD dLen);
VOID DeriveDesKeys(DWORD rid, BYTE k1[8], BYTE k2[8]);

// ─── Bootkey ──────────────────────────────────────────────────────────────────
BOOL ExtractBootkey(BYTE bootkey[16]);