@echo off
setlocal
set "ROOT=%~dp0"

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
if not exist "%ROOT%build" mkdir "%ROOT%build"
pushd "%ROOT%build"
cl /nologo /std:c++17 /EHsc /O2 /MT /W4 /utf-8 /DUNICODE /D_UNICODE ..\src\injector.cpp ..\src\common.cpp ..\src\remote_region.cpp /Fe:injector.exe /link /SUBSYSTEM:CONSOLE kernel32.lib user32.lib advapi32.lib shell32.lib
if errorlevel 1 (popd & exit /b 1)
cl /nologo /std:c++17 /EHsc /O2 /MT /W4 /utf-8 /DUNICODE /D_UNICODE /LD ..\src\test_payload.cpp /Fe:test_payload.dll /link kernel32.lib
if errorlevel 1 (popd & exit /b 1)
popd
echo [ok] build\injector.exe build\test_payload.dll
