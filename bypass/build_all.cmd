@echo off
rem Собирает все методы обхода по очереди.
setlocal
cd /d "%~dp0"
set FAIL=0

for %%D in (01_icmlua 02_linkedtoken 03_fodhelper 04_cmstp 05_auto) do (
  echo.
  echo === %%D ===
  pushd "%%D"
  call build.cmd
  if errorlevel 1 set FAIL=1
  popd
)

echo.
if "%FAIL%"=="1" (
  echo [!] часть методов не собралась
  exit /b 1
)
echo [+] всё собрано
exit /b 0
