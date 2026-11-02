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
    DWORD targetPid = 0;  // 非 0 时按 PID 定位目标，忽略 --process 的名称匹配
    DWORD processPollMs = 20;  // 等进程出现的轮询间隔
    DWORD modulePollMs = 10;   // 等模块加载的轮询间隔
    std::wstring metricsPath;  // 非空则每次运行追加一行 JSON 度量
    std::wstring snapshotPath;  // 非空则注入成功后把 payload 运行时映像写到该文件
    std::wstring patchSpec;     // 非空则注入后按 <模块>@<rva>=<hex> 写入运行时补丁（可重复）
    bool watch = true;
    bool noPause = false;
    bool noElevate = false;  // 测试用：不触发 UAC，保证退出码来自真正的执行者
    bool noDefaultPatch = false;  // 关闭针对已知 payload 的内置兼容补丁
    bool relaunched = false;
};

enum class ParseStatus { Ok, Help, Error };

ParseStatus parseArguments(int argc, wchar_t** argv, Options& options, std::wstring& error);
void printUsage();