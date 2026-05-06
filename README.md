# Privex

Windows token privilege inspector and dynamic enabler.

Privex lets you inspect every privilege in the current process token and enable specific privileges by name, with pre-flight validation that checks whether the privilege is held and whether it is already active before attempting to enable it.

Part of a layered Windows credential research series. Used across all layers to verify and enable token privileges before running extraction tools.

---

## Usage

Lists every privilege in the current token with its state and elevation status.
```
privex.exe
```

Validates and enables a specific privilege, then prints the updated token state.
```
privex.exe enable <PrivilegeName>
```
---

### Examples

```
privex.exe enable SeBackupPrivilege
privex.exe enable SeSecurityPrivilege
privex.exe enable SeRestorePrivilege
privex.exe enable SeDebugPrivilege
```
---

### Sample output

```
[*] Privex — token privilege inspector
    Elevated: yes

[*] Privilege: SeBackupPrivilege
[*] Found in token (disabled) — enabling...
[+] Enabled: SeBackupPrivilege
[+] Confirmed enabled

[*] Current token state:

SeIncreaseQuotaPrivilege                      Disabled
SeSecurityPrivilege                           Disabled
SeTakeOwnershipPrivilege                      Disabled
SeBackupPrivilege                             Enabled
SeRestorePrivilege                            Disabled
...
```
---

### Important note

Privileges are per-process. Enabling a privilege in one Privex invocation has no effect on other processes or subsequent invocations, each process gets its own token. Every tool that needs privileges must enable them at startup itself.

---

## Build

**Requirements:** Visual Studio 2022/2026, Windows SDK, x64 target

1. Open `privex.slnx` in Visual Studio
2. Set configuration to **Release / x64**
3. Build → Build Solution (`Ctrl+Shift+B`)
4. Output: `x64\Release\privex.exe`

**Project settings:**
- Runtime Library: `/MT`, fully static, no runtime DLL dependency
- Precompiled Headers: disabled
- No external dependencies beyond the Windows SDK

---

## Files

| File       | Description                                                   |
| ---------- | ------------------------------------------------------------- |
| `main.c`   | Entry point, privilege inspection and enable logic            |
| `common.h` | Shared declarations used across all research tools            |
| `common.c` | Shared implementations (privileges, registry, crypto helpers) |
