@echo off
setlocal EnableDelayedExpansion

rem ---------------------------------------------------------------------------
rem  Builds nocap.exe plus the x64 and x86 payload DLLs.
rem  Output: .\dist\
rem ---------------------------------------------------------------------------

set VCVARS="C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if not exist %VCVARS% (
  set VCVARS="C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
)
if not exist %VCVARS% (
  set VCVARS="C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat"
)

cd /d "%~dp0"
if not exist dist mkdir dist

rem -- payload DLLs ----------------------------------------------------------
call %VCVARS% >nul 2>&1
if errorlevel 1 (
  echo [!] Visual Studio C++ build tools not found
  exit /b 1
)

echo [*] building payload (x64)
cl /nologo /std:c++20 /EHsc /O2 /MT /LD /DUNICODE /D_UNICODE /W3 ^
   payload\payload.cpp /Fe:dist\nocap_payload_x64.dll ^
   /link /MACHINE:X64 /MANIFEST:NO /DYNAMICBASE /NXCOMPAT user32.lib
if errorlevel 1 goto :fail

echo [*] building payload (x86)
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars32.bat" >nul 2>&1
cl /nologo /std:c++20 /EHsc /O2 /MT /LD /DUNICODE /D_UNICODE /W3 ^
   payload\payload.cpp /Fe:dist\nocap_payload_x86.dll ^
   /link /MACHINE:X86 /MANIFEST:NO /DYNAMICBASE /NXCOMPAT user32.lib
if errorlevel 1 goto :fail

rem -- CLI -------------------------------------------------------------------
echo [*] building nocap.exe
call %VCVARS% >nul 2>&1
cl /nologo /std:c++20 /EHsc /O2 /MT /DUNICODE /D_UNICODE /W3 ^
   src\nocap.cpp /Fe:dist\nocap.exe ^
   /link /SUBSYSTEM:CONSOLE /MANIFEST:NO /DYNAMICBASE /NXCOMPAT user32.lib
if errorlevel 1 goto :fail

rem -- tidy build leftovers -------------------------------------------------
del /q *.obj 2>nul
del /q dist\*.exp dist\*.lib 2>nul

echo.
echo [+] built:
dir /b dist
exit /b 0

:fail
echo [!] build failed
exit /b 1
