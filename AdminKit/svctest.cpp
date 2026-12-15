#include <windows.h>
#include <stdio.h>
#include <winsvc.h>

#pragma comment(lib,"advapi32.lib")

static bool RestartService(const wchar_t*name){
    SC_HANDLE mgr=OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT|SC_MANAGER_ENUMERATE_SERVICE);
    if(!mgr){ wprintf(L"OpenSCManager fail %lu\n",GetLastError()); return false; }
    SC_HANDLE svc=OpenServiceW(mgr,name,SERVICE_STOP|SERVICE_START|SERVICE_QUERY_STATUS);
    if(!svc){ wprintf(L"OpenService(%ls) fail %lu\n",name,GetLastError()); CloseServiceHandle(mgr); return false; }
    SERVICE_STATUS st{};
    BOOL okStop=ControlService(svc,SERVICE_CONTROL_STOP,&st);
    wprintf(L"ControlService(STOP)=%d err=%lu\n",okStop,GetLastError());
    // wait stopped
    for(int i=0;i<20;i++){
        if(!QueryServiceStatus(svc,&st)) break;
        if(st.dwCurrentState==SERVICE_STOPPED) break;
        Sleep(300);
    }
    BOOL okStart=StartServiceW(svc,0,nullptr);
    wprintf(L"StartService=%d err=%lu\n",okStart,GetLastError());
    CloseServiceHandle(svc); CloseServiceHandle(mgr);
    return okStart==TRUE;
}

int wmain(){
    bool ok=RestartService(L"Appinfo");
    wprintf(L"restart=%d\n",ok?1:0);
    return ok?0:1;
}