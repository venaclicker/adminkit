@echo off
setlocal
set VCVARS="C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
call %VCVARS% >nul 2>&1
if errorlevel 1 (
  echo [!] vcvars64.bat not found
  exit /b 1
)
cd /d "%~dp0"
cl /nologo /std:c++20 /EHsc /O2 /MT /DUNICODE /D_UNICODE ^
   /W3 /GS- /GL ^
   uac_bypass.cpp ^
   /Fe:uac_bypass.exe ^
   /link /SUBSYSTEM:CONSOLE /LTCG /DYNAMICBASE /NXCOMPAT /MANIFEST:EMBED
if errorlevel 1 (
  echo [!] build failed
  exit /b 1
)
echo [+] built uac_bypass.exe
exit /b 0
