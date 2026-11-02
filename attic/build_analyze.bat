@echo off
setlocal
call "D:\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
pushd "%~dp0build"
cl /nologo /std:c++17 /EHsc /O2 /MT /W4 /utf-8 /DUNICODE /D_UNICODE ..\src\analyze_payload.cpp /Fe:analyze_payload.exe /link kernel32.lib psapi.lib
if errorlevel 1 (popd & exit /b 1)
popd
echo [ok] build\analyze_payload.exe
