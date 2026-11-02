#define WIN32_LEAN_AND_MEAN
#include "app.h"

#include <windows.h>

#include "common.h"
#include "injection.h"
#include "logging.h"
#include "metrics.h"
#include "platform.h"

namespace {

constexpr ULONGLONG kWarmPollWindowMs = 3000;  // 启动后头 3 秒用快速轮询
constexpr DWORD kIdleProcessPollMs = 100;      // 之后降到 100 ms（一次快照约 0.3~0.8 ms）

bool waitForModule(DWORD pid, const std::wstring& moduleName, DWORD waitMs, DWORD pollMs) {
    if (moduleName.empty()) return true;
    const ULONGLONG deadline = GetTickCount64() + waitMs;
    while (GetTickCount64() < deadline) {
        ULONG_PTR baseAddress = 0;
        if (findLoadedModule(pid, moduleName, baseAddress)) {
            logLine(L"[*] 目标已加载 %s @ 0x%llX，立即注入", moduleName.c_str(),
                    static_cast<unsigned long long>(baseAddress));
            return true;
        }
        Sleep(pollMs);
    }
    logLine(L"[x] 等待 %s 超时（%lu ms）", moduleName.c_str(), waitMs);
    return false;
}

}  // namespace

int runWatchMode(const std::wstring& dllPath, const Options& options) {
    logLine(L"[*] 监听模式：等待 %s 出现（最长 %lu ms，进程轮询 %lu ms→%lu ms，模块轮询 %lu ms）",
            options.processName.c_str(), options.waitMs, options.processPollMs, kIdleProcessPollMs,
            options.modulePollMs);
    const ULONGLONG startedAt = GetTickCount64();
    const ULONGLONG deadline = startedAt + options.waitMs;
    DWORD pid = 0;
    // 空转轮询的成本主要在 Toolhelp 快照（实测每次 0.3~0.8 ms）：
    // 前几秒按快速间隔盯着（游戏刚启动的场景），之后退到慢速，把 3 分钟等待的 CPU 从 ~4% 降到 ~1%。
    while (GetTickCount64() < deadline) {
        pid = findProcessId(options.processName);
        if (pid != 0) break;
        const bool warm = GetTickCount64() - startedAt < kWarmPollWindowMs;
        Sleep(warm ? options.processPollMs : kIdleProcessPollMs);
    }
    metrics::mark("process_found");
    if (pid == 0) {
        logLine(L"[x] 监听超时，未发现进程 %s", options.processName.c_str());
        return 1;
    }
    const ULONGLONG foundAt = GetTickCount64();
    logLine(L"[*] 发现进程 PID=%lu（耗时 %llu ms），开始等模块", pid, foundAt - (deadline - options.waitMs));

    const DWORD remaining = static_cast<DWORD>(deadline > GetTickCount64() ? deadline - GetTickCount64() : 0);
    if (!waitForModule(pid, options.waitModule, remaining, options.modulePollMs)) return 1;
    metrics::mark("module_ready");
    return injectOnce(pid, dllPath, true) ? 0 : 1;
}

int runSpawnMode(const std::wstring& dllPath, const Options& options) {
    logLine(L"[*] 挂起启动: %s", options.spawnExe.c_str());
    std::wstring commandLine = L"\"" + options.spawnExe + L"\"";
    if (!options.spawnArguments.empty()) commandLine += L" " + options.spawnArguments;
    std::wstring workingDir = options.spawnWorkingDir;
    if (workingDir.empty()) {
        const size_t slash = options.spawnExe.find_last_of(L"\\/");
        if (slash != std::wstring::npos) workingDir = options.spawnExe.substr(0, slash);
    }
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION processInfo{};
    if (CreateProcessW(options.spawnExe.c_str(), commandLine.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED, nullptr,
                       workingDir.empty() ? nullptr : workingDir.c_str(), &startup, &processInfo) == FALSE) {
        logLine(L"[x] CreateProcess 失败: %s", win32ErrorText(GetLastError()).c_str());
        return 1;
    }
    UniqueHandle process(processInfo.hProcess);
    UniqueHandle thread(processInfo.hThread);
    logLine(L"[*] 已创建挂起进程 PID=%lu，开始注入...", processInfo.dwProcessId);
    const bool injected = injectOnce(processInfo.dwProcessId, dllPath, true);
    if (injected) {
        logLine(L"[*] 注入完成，放行主线程");
        ResumeThread(thread.get());
        return 0;
    }
    logLine(L"[x] 注入失败，终止该进程（避免半启动状态）");
    TerminateProcess(process.get(), 1);
    return 1;
}

int runSingleShot(const std::wstring& dllPath, const Options& options) {
    logLine(L"[*] 查找运行中的进程...");
    const DWORD pid = options.targetPid != 0 ? options.targetPid : findProcessId(options.processName);
    if (pid != 0) metrics::mark("process_found");
    if (pid == 0) {
        logLine(L"[x] 未找到进程 %s。加 --watch 可等它启动后自动注入。", options.processName.c_str());
        return 1;
    }
    return injectOnce(pid, dllPath, true) ? 0 : 1;
}