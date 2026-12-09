@echo off
setlocal
for %%i in ("%~dp0..") do set "ROOT=%%~fi"
where clang-tidy >nul 2>nul
if errorlevel 1 (echo [x] clang-tidy not found & exit /b 1)
pushd "%ROOT%"
set "SRC=src\cli.cpp src\logging.cpp src\platform.cpp src\diagnostics.cpp src\injection.cpp src\remote_region.cpp src\app.cpp src\common.cpp src\injector.cpp"
clang-tidy --version
clang-tidy %SRC% -- -std=c++17 -DUNICODE -D_UNICODE -Isrc -D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH
set "RC=%ERRORLEVEL%"
popd
if not "%RC%"=="0" (echo [x] lint fail & exit /b %RC%)
echo [ok] lint clean
