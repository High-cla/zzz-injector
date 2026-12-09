@echo off
setlocal enabledelayedexpansion
set "ROOT=%~dp0"

if defined VSCMD_VER goto check
if defined VCVARS goto use_var
if exist "D:\BuildTools\VC\Auxiliary\Build\vcvars64.bat" goto use_default
if exist "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" goto use_vs2022c
if exist "%ProgramFiles%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" goto use_vs2022b
goto no_toolchain

:use_var
call "%VCVARS%" >nul
goto check
:use_default
call "D:\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
goto check
:use_vs2022c
call "%ProgramFiles%\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul
goto check
:use_vs2022b
call "%ProgramFiles%\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
goto check

:no_toolchain
echo [x] MSVC not found. Set VCVARS=full\path\vcvars64.bat or install VS Build Tools.
exit /b 1

:check
set "APP=injector cli logging platform module_query diagnostics snapshot patch injection remote_region app metrics common"
set "CFLAGS=/nologo /std:c++17 /EHsc /O2 /MT /W4 /utf-8 /DUNICODE /D_UNICODE"
set "LIBS=kernel32.lib user32.lib advapi32.lib shell32.lib"

if not exist "%ROOT%build" mkdir "%ROOT%build"
pushd "%ROOT%build"

set "SRCS="
for %%m in (%APP%) do set "SRCS=!SRCS! ..\src\%%m.cpp"
cl %CFLAGS% !SRCS! /Fe:injector.exe /link /SUBSYSTEM:CONSOLE %LIBS%
if errorlevel 1 (popd & exit /b 1)

cl %CFLAGS% /LD ..\src\test_payload.cpp /Fe:test_payload.dll /link kernel32.lib
if errorlevel 1 (popd & exit /b 1)

cl %CFLAGS% ..\tools\test_host.cpp /Fe:test_host.exe /link /SUBSYSTEM:CONSOLE kernel32.lib
if errorlevel 1 (popd & exit /b 1)

popd
echo [ok] build\injector.exe build\test_payload.dll build\test_host.exe
