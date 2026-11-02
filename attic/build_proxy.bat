@echo off
setlocal
set "ROOT=%~dp0"
call "D:\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b 1
if not exist "%ROOT%build" mkdir "%ROOT%build"
pushd "%ROOT%build"
ml64 /nologo /c /Fo"%ROOT%build\proxy_stubs.obj" "%ROOT%proxy\proxy_stubs.asm"
if errorlevel 1 (popd & exit /b 1)
cl /nologo /std:c++17 /EHsc /O2 /MT /W4 /utf-8 /DUNICODE /D_UNICODE /LD ../proxy/winhttp_proxy.cpp ../proxy/proxy_names.cpp ../proxy/local_image.cpp proxy_stubs.obj /Fe:winhttp.dll /link /DEF:../proxy/proxy_exports.def /MACHINE:X64 kernel32.lib user32.lib
if errorlevel 1 (popd & exit /b 1)
popd
echo [ok] build\winhttp.dll
