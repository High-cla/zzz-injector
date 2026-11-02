@echo off
setlocal
for %%i in ("%~dp0..") do set "ROOT=%%~fi"
set "HOST=%ROOT%\build\test_host.exe"
set "INJECTOR=%ROOT%\build\injector.exe"
set "PAYLOAD=%ROOT%\build\test_payload.dll"
set "PIDFILE=%TEMP%\zzz-testhost.pid"
set "RESULT=%TEMP%\zzz-testhost.result"
set "VERDICT="
set "HOSTPID="
set "RC="

if not exist "%INJECTOR%" (echo [x] run build.bat first & exit /b 1)
if not exist "%HOST%" (echo [x] test_host.exe missing & exit /b 1)
if not exist "%PAYLOAD%" (echo [x] test_payload.dll missing & exit /b 1)

del /q "%PIDFILE%" "%RESULT%" 2>nul
start "" "%HOST%" --pidfile "%PIDFILE%" --result "%RESULT%" --timeout 20000

rem 等宿主写出自己的 PID；绝不按进程名杀任何进程
for /l %%i in (1,1,100) do (
  if exist "%PIDFILE%" goto have_pid
  ping -n 1 -w 50 127.0.0.1 >nul
)
echo [x] test host did not announce its pid
goto fail

:have_pid
set /p HOSTPID=<"%PIDFILE%"
echo [*] test host pid=%HOSTPID%

rem --no-elevate 保证退出码来自真正的执行者，而不是 UAC 拉起后的父进程
"%INJECTOR%" --process test_host.exe --dll "%PAYLOAD%" --no-watch --wait-module none --no-elevate --no-pause --wait 15000
set "RC=%ERRORLEVEL%"

for /l %%i in (1,1,100) do (
  if exist "%RESULT%" goto have_result
  ping -n 1 -w 50 127.0.0.1 >nul
)

:have_result
if exist "%RESULT%" set /p VERDICT=<"%RESULT%"

rem 只清理本次启动的实例
if defined HOSTPID taskkill /PID %HOSTPID% /F >nul 2>nul

echo [*] injector rc=%RC% host=%VERDICT%
if not "%RC%"=="0" goto fail
if /i not "%VERDICT%"=="loaded" goto fail
echo [ok] smoke pass
exit /b 0

:fail
if defined HOSTPID taskkill /PID %HOSTPID% /F >nul 2>nul
echo [x] smoke fail rc=%RC% host=%VERDICT%
exit /b 1
