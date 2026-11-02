#pragma once
#include <windows.h>

#include <string>

// 对单个已在运行的目标进程注入一次（重复调用会在检测到已加载时直接返回成功）。
bool injectOnce(DWORD pid, const std::wstring& dllPath, bool verbose, const std::wstring& snapshotPath = L"",
                const std::wstring& patchSpec = L"");