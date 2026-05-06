/*
 * priv-check - token privilege inspector and dynamic enabler
 * Windows 11 / Server 2025
 *
 * Usage:
 *   priv-check.exe                          list all privileges and their state
 *   priv-check.exe enable <PrivilegeName>   enable a specific privilege
 *
 * Examples:
 *   priv-check.exe enable SeBackupPrivilege
 *   priv-check.exe enable SeDebugPrivilege
 *   priv-check.exe enable SeRestorePrivilege
 *
 * Build: Console App, x64, /MT, No precompiled headers
 * Files: main.c  common.h  common.c
 */

#include "common.h"

typedef enum {
    PRIV_NOT_HELD,   // not present in token at all
    PRIV_DISABLED,   // present but disabled
    PRIV_ENABLED,    // present and active
} PRIV_STATE;

// Check the current state of a named privilege in the process token.
static PRIV_STATE CheckPrivilege(LPCSTR name) {
    HANDLE hToken = NULL;
    DWORD  needed = 0;
    PRIV_STATE result = PRIV_NOT_HELD;

    LUID luid = { 0 };
    if (!LookupPrivilegeValueA(NULL, name, &luid)) {
        LOG_ERR("Unknown privilege name: %s", name);
        return PRIV_NOT_HELD;
    }

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        LOG_ERR("OpenProcessToken: %lu", GetLastError());
        return PRIV_NOT_HELD;
    }

    GetTokenInformation(hToken, TokenPrivileges, NULL, 0, &needed);
    TOKEN_PRIVILEGES* tp = (TOKEN_PRIVILEGES*)malloc(needed);
    if (!tp) { CloseHandle(hToken); return PRIV_NOT_HELD; }

    if (!GetTokenInformation(hToken, TokenPrivileges, tp, needed, &needed)) {
        LOG_ERR("GetTokenInformation: %lu", GetLastError());
        free(tp); CloseHandle(hToken); return PRIV_NOT_HELD;
    }

    for (DWORD i = 0; i < tp->PrivilegeCount; i++) {
        if (tp->Privileges[i].Luid.LowPart == luid.LowPart &&
            tp->Privileges[i].Luid.HighPart == luid.HighPart) {
            result = (tp->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED)
                ? PRIV_ENABLED : PRIV_DISABLED;
            break;
        }
    }

    free(tp);
    CloseHandle(hToken);
    return result;
}

int main(int argc, char* argv[]) {
    LOG_INFO("priv-check - token privilege inspector");
    printf("    Elevated: %s\n\n", IsElevated() ? "yes" : "no");

    // ── priv-check.exe enable <PrivilegeName> ─────────────────────────────────
    if (argc == 3 && strcmp(argv[1], "enable") == 0) {
        LPCSTR name = argv[2];

        printf("[*] Privilege: %s\n", name);

        PRIV_STATE state = CheckPrivilege(name);

        switch (state) {
        case PRIV_NOT_HELD:
            LOG_ERR("Not held in token - cannot enable");
            LOG_ERR("Run as a higher-privileged account or grant via policy");
            return 1;

        case PRIV_ENABLED:
            LOG_OK("Already enabled - nothing to do");
            break;

        case PRIV_DISABLED:
            LOG_INFO("Found in token (disabled) - enabling...");
            if (!EnablePrivilege(name)) return 1;
            if (CheckPrivilege(name) == PRIV_ENABLED)
                LOG_OK("Confirmed enabled");
            else
                LOG_ERR("Enable call succeeded but privilege still not active");
            break;
        }

        printf("\n");
        LOG_INFO("Current token state:");
        printf("\n");
        PrintAllPrivileges();
        return 0;
    }

    // ── priv-check.exe (no args) - list only ──────────────────────────────────
    if (argc == 1) {
        PrintAllPrivileges();
        return 0;
    }

    // ── Bad usage ─────────────────────────────────────────────────────────────
    printf("Usage:\n");
    printf("  priv-check.exe                          list all privileges\n");
    printf("  priv-check.exe enable <PrivilegeName>   enable a specific privilege\n\n");
    printf("Examples:\n");
    printf("  priv-check.exe enable SeBackupPrivilege\n");
    printf("  priv-check.exe enable SeDebugPrivilege\n");
    printf("  priv-check.exe enable SeRestorePrivilege\n");
    return 1;
}