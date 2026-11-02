#pragma once
#include <windows.h>

#include <string>

// ---- 进程 / 模块查询 ----
std::wstring win32ErrorText(DWORD code);
std::wstring fileNameOf(const std::wstring& path);
bool findLoadedModule(DWORD pid, const std::wstring& moduleName, ULONG_PTR& baseAddress);
DWORD findProcessId(const std::wstring& processName);
bool isTarget32Bit(HANDLE process, bool& is32Bit);

// ---- 文件 ----
bool fileExists(const std::wstring& path);
bool fileSizeOf(const std::wstring& path, unsigned long long& size);
bool readImageMachine(const std::wstring& path, WORD& machine);
std::wstring executableDirectory();
std::wstring joinPath(const std::wstring& directory, const wchar_t* name);

// ---- 权限 ----
bool isElevated();
bool enableDebugPrivilege();
std::wstring commandTail();  // 整个命令行去掉首个 token，用于 UAC 原样转交