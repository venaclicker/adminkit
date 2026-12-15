@echo off
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (
  echo [!] vcvars64.bat not found
  exit /b 1
)
cd /d "%~dp0"
cl /nologo /std:c++20 /EHsc /O2 /MT /DUNICODE /D_UNICODE ^
   /W3 /GS- ^
   uac_simple.cpp ^
   /Fe:uac_simple.exe ^
   /link /SUBSYSTEM:CONSOLE /MANIFEST:NO
if errorlevel 1 (
  echo [!] build failed
  exit /b 1
)
echo [+] built uac_simple.exe
exit /b 0
