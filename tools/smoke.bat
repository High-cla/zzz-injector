@echo off
setlocal
set "ROOT=%~dp0.."
if not exist "%ROOT%\build\injector.exe" (
  echo [x] run build.bat first
  exit /b 1
)
start "" notepad.exe
ping -n 3 127.0.0.1 >nul
"%ROOT%\build\injector.exe" --process notepad.exe --dll "%ROOT%\build\test_payload.dll" --wait-module none --wait 15000 --no-pause
set "RC=%ERRORLEVEL%"
taskkill /IM notepad.exe /F >nul 2>nul
if "%RC%"=="0" echo [ok] smoke pass
if not "%RC%"=="0" echo [x] smoke fail rc=%RC%
exit /b %RC%
