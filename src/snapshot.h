#pragma once
#include <windows.h>

#include <string>

// 把目标进程里已加载模块的运行时映像写到文件，供离线反汇编。
// 文件格式：SnapshotHeader + 每块 BlockHeader + 块数据（见 snapshot.cpp）。
bool snapshotModule(HANDLE process, DWORD pid, const std::wstring& moduleName, const std::wstring& outPath,
                    std::wstring& failure);
