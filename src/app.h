#pragma once
#include <string>

#include "cli.h"

// 三种运行模式：返回 0 表示注入成功。
int runWatchMode(const std::wstring& dllPath, const Options& options);
int runSpawnMode(const std::wstring& dllPath, const Options& options);
int runSingleShot(const std::wstring& dllPath, const Options& options);