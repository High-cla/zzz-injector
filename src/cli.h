#pragma once
#include <windows.h>

#include <string>

// 参数契约的唯一来源：默认值、帮助文本、校验都在 cli.cpp 内。
struct Options {
    std::wstring processName = L"ZenlessZoneZero.exe";
    std::wstring dllPath;  // 空 = exe 同目录 Cheat.dll
    DWORD waitMs = 180000;
    std::wstring waitModule = L"dxgi.dll";  // 空 = 不等模块
    std::wstring spawnExe;
    std::wstring spawnArguments;
    std::wstring spawnWorkingDir;
    bool watch = true;
    bool noPause = false;
    bool noElevate = false;  // 测试用：不触发 UAC，保证退出码来自真正的执行者
    bool relaunched = false;
};

enum class ParseStatus { Ok, Help, Error };

ParseStatus parseArguments(int argc, wchar_t** argv, Options& options, std::wstring& error);
void printUsage();