#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <vector>

#pragma comment(lib, "advapi32.lib")

static bool IsElevated(HANDLE tok) {
    TOKEN_ELEVATION e{}; DWORD sz=sizeof(e);
    return GetTokenInformation(tok, TokenElevation, &e, sz, &sz) && e.TokenIsElevated;
}

static DWORD PidOfExplorer() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0);
    DWORD pid=0; PROCESSENTRY32W pe{}; pe.dwSize=sizeof(pe);
    if(Process32FirstW(snap,&pe)) do {
        if(_wcsicmp(pe.szExeFile,L"explorer.exe")==0) { pid=pe.th32ProcessID; break; }
    } while(Process32NextW(snap,&pe));
    CloseHandle(snap); return pid;
}

int wmain() {
    DWORD pid = PidOfExplorer();
    wprintf(L"explorer pid=%lu\n", pid);
    if(!pid) return 1;
    HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
    wprintf(L"OpenProcess=%p err=%lu\n", hProc, GetLastError());
    if(!hProc) return 1;
    HANDLE hTok=nullptr;
    if(!OpenProcessToken(hProc, TOKEN_QUERY|TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY, &hTok)) {
        wprintf(L"OpenProcessToken fail err=%lu\n", GetLastError()); return 1;
    }
    TOKEN_LINKED_TOKEN lt{}; DWORD rl=0;
    if(!GetTokenInformation(hTok, TokenLinkedToken, &lt, sizeof(lt), &rl)) {
        wprintf(L"no linked err=%lu\n", GetLastError());
        wprintf(L"explorer tok elevated=%d\n", IsElevated(hTok)?1:0);
        return 1;
    }
    HANDLE linked = lt.LinkedToken;
    wprintf(L"linked token=%p elevated=%d\n", linked, IsElevated(linked)?1:0); 
    if(!linked) { CloseHandle(hTok); CloseHandle(hProc); return 1; }

    HANDLE dup=nullptr;
    BOOL okD = DuplicateTokenEx(linked, TOKEN_DUPLICATE|TOKEN_QUERY|TOKEN_ASSIGN_PRIMARY,
                                nullptr, SecurityIdentification, TokenPrimary, &dup);
    wprintf(L"DuplicateTokenEx=%d err=%lu\n", okD, GetLastError());
    if(okD && dup) {
        STARTUPINFOW si{}; si.cb=sizeof(si);
        si.lpDesktop=const_cast<LPWSTR>(L"WinSta0\\Default");
        PROCESS_INFORMATION pi{};
        wchar_t cmd[]=L"C:\\Windows\\System32\\cmd.exe";
        BOOL ok = CreateProcessWithTokenW(dup, 0, cmd, cmd,
                            CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr, &si, &pi);
        wprintf(L"CreateProcessWithTokenW=%d err=%lu\n", ok, GetLastError());
        if(ok){ wprintf(L"spawned pid=%lu\n", pi.dwProcessId); }
        if(pi.hThread) CloseHandle(pi.hThread);
        if(pi.hProcess) CloseHandle(pi.hProcess);
        CloseHandle(dup);
    }
    // Fallback: try CreateProcessAsUser with the raw linked token.
    if(!okD || !dup) {
        STARTUPINFOW si{}; si.cb=sizeof(si);
        si.lpDesktop=const_cast<LPWSTR>(L"WinSta0\\Default");
        PROCESS_INFORMATION pi{};
        wchar_t cmd[]=L"C:\\Windows\\System32\\cmd.exe";
        BOOL ok = CreateProcessAsUserW(linked, nullptr, cmd, nullptr, nullptr, FALSE,
                            CREATE_UNICODE_ENVIRONMENT, nullptr, nullptr, &si, &pi);
        wprintf(L"CreateProcessAsUser=%d err=%lu\n", ok, GetLastError());
        if(ok){ wprintf(L"spawned pid=%lu\n", pi.dwProcessId); }
        if(pi.hThread) CloseHandle(pi.hThread);
        if(pi.hProcess) CloseHandle(pi.hProcess);
    }
    CloseHandle(linked);
    CloseHandle(hTok); CloseHandle(hProc);
    return 0;
}