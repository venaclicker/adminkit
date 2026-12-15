@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 goto no_vcvars
cd /d "%~dp0"

echo [*] adminhelper.exe
cl /nologo /utf-8 /std:c++20 /EHsc /O2 /MT /DUNICODE /D_UNICODE /W3 /GS- adminhelper.cpp /Fe:adminhelper.exe /link /SUBSYSTEM:WINDOWS /MANIFEST:NO
if errorlevel 1 goto helper_fail

echo [*] uacd.exe
cl /nologo /utf-8 /std:c++20 /EHsc /O2 /MT /DUNICODE /D_UNICODE /W3 /GS- uacd.cpp /Fe:uacd.exe /link /SUBSYSTEM:CONSOLE /MANIFEST:NO
if errorlevel 1 goto daemon_fail

echo [+] done: adminhelper.exe uacd.exe
exit /b 0

:no_vcvars
echo [!] vcvars64.bat not found
exit /b 1

:helper_fail
echo [!] helper build failed
exit /b 1

:daemon_fail
echo [!] daemon build failed
exit /b 1
