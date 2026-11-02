#define WIN32_LEAN_AND_MEAN
#include "app.h"

#include <windows.h>

#include "common.h"
#include "injection.h"
#include "logging.h"
#include "metrics.h"
#include "module_query.h"
#include "platform.h"

namespace {

constexpr ULONGLONG kWarmPollWindowMs = 3000;   // 启动后头 3 秒用快速轮询
constexpr DWORD kIdleProcessPollMs = 100;       // 之后降到 100 ms（一次快照约 0.3~0.8 ms）
constexpr size_t kTimeoutModuleDumpLimit = 12;  // 超时时打印的模块清单上限

enum class ModuleWait { Ready, TimedOut, TargetExited };

ModuleWait waitForModule(DWORD pid, const std::wstring& moduleName, DWORD waitMs, DWORD pollMs) {
    if (moduleName.empty()) return ModuleWait::Ready;
    UniqueHandle target(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    const ULONGLONG deadline = GetTickCount64() + waitMs;
    bool channelLogged = false;
    while (GetTickCount64() < deadline) {
        const ModuleProbe probe = probeModules(pid);
        ULONG_PTR baseAddress = 0;
        if (findModuleInProbe(probe, moduleName, baseAddress)) {
            logLine(L"[*] 目标已加载 %s @ 0x%llX（枚举通道 %s），立即注入", moduleName.c_str(),
                    static_cast<unsigned long long>(baseAddress), channelName(probe.channel));
            return ModuleWait::Ready;
        }
        if (!channelLogged) {
            channelLogged = true;
            if (probe.channel == ModuleChannel::None) {
                logLine(L"[!] 模块枚举三条通道都失败（%s），继续重试", win32ErrorText(probe.error).c_str());
            } else {
                logLine(L"[*] 模块枚举通道: %s（%zu 个模块），尚未出现 %s", channelName(probe.channel),
                        probe.modules.size(), moduleName.c_str());
            }
        }
        if (target && WaitForSingleObject(target.get(), 0) == WAIT_OBJECT_0) {
            logLine(L"[x] 目标进程已退出（PID=%lu），停止等待 %s", pid, moduleName.c_str());
            return ModuleWait::TargetExited;
        }
        Sleep(pollMs);
    }

    const ModuleProbe finalProbe = probeModules(pid);
    if (finalProbe.channel == ModuleChannel::None) {
        logLine(L"[x] 等待 %s 超时（%lu ms），模块枚举不可用（%s）", moduleName.c_str(), waitMs,
                win32ErrorText(finalProbe.error).c_str());
        return ModuleWait::TimedOut;
    }
    const size_t shown =
        finalProbe.modules.size() < kTimeoutModuleDumpLimit ? finalProbe.modules.size() : kTimeoutModuleDumpLimit;
    logLine(L"[x] 等待 %s 超时（%lu ms），通道 %s 共 %zu 个模块，前 %zu 个：", moduleName.c_str(), waitMs,
            channelName(finalProbe.channel), finalProbe.modules.size(), shown);
    for (size_t i = 0; i < shown; ++i) {
        logLine(L"    %s @ 0x%llX", finalProbe.modules[i].first.c_str(),
                static_cast<unsigned long long>(finalProbe.modules[i].second));
    }
    return ModuleWait::TimedOut;
}

}  // namespace

int runWatchMode(const std::wstring& dllPath, const Options& options) {
    logLine(L"[*] 监听模式：等待 %s 出现（最长 %lu ms，进程轮询 %lu ms→%lu ms，模块轮询 %lu ms）",
            options.processName.c_str(), options.waitMs, options.processPollMs, kIdleProcessPollMs,
            options.modulePollMs);
    const ULONGLONG startedAt = GetTickCount64();
    const ULONGLONG deadline = startedAt + options.waitMs;

    while (GetTickCount64() < deadline) {
        DWORD pid = options.targetPid;
        if (pid == 0) {
            // 空转轮询的成本主要在 Toolhelp 快照（实测每次 0.3~0.8 ms）：
            // 前几秒按快速间隔盯着（游戏刚启动的场景），之后退到慢速，把 3 分钟等待的 CPU 从 ~4% 降到 ~1%。
            while (GetTickCount64() < deadline) {
                pid = findProcessId(options.processName);
                if (pid != 0) break;
                const bool warm = GetTickCount64() - startedAt < kWarmPollWindowMs;
                Sleep(warm ? options.processPollMs : kIdleProcessPollMs);
            }
        }
        if (pid == 0) {
            logLine(L"[x] 监听超时，未发现进程 %s", options.processName.c_str());
            return 1;
        }
        metrics::mark("process_found");
        logLine(L"[*] 发现进程 PID=%lu（耗时 %llu ms），开始等模块", pid, GetTickCount64() - startedAt);

        const DWORD remaining = static_cast<DWORD>(deadline > GetTickCount64() ? deadline - GetTickCount64() : 0);
        const ModuleWait outcome = waitForModule(pid, options.waitModule, remaining, options.modulePollMs);
        if (outcome == ModuleWait::Ready) {
            metrics::mark("module_ready");
            return injectOnce(pid, dllPath, true, options.snapshotPath, options.patchSpec) ? 0 : 1;
        }
        if (outcome == ModuleWait::TargetExited && options.targetPid == 0) {
            // 常见：先起的是引导进程，它退出后再拉起真正的游戏进程，继续监听新的 PID。
            logLine(L"[!] 等待期间目标进程退出，重新监听新进程");
            continue;
        }
        return 1;
    }
    logLine(L"[x] 监听超时，未发现进程 %s", options.processName.c_str());
    return 1;
}

int runSpawnMode(const std::wstring& dllPath, const Options& options) {
    logLine(L"[*] 挂起启动: %s", options.spawnExe.c_str());
    std::wstring commandLine = L"\"" + options.spawnExe + L"\"";
    if (!options.spawnArguments.empty()) commandLine += L" " + options.spawnArguments;
    std::wstring workingDir = options.spawnWorkingDir;
    if (workingDir.empty()) {
        const size_t slash = options.spawnExe.find_last_of(L"\\\\/");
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
    const bool injected = injectOnce(processInfo.dwProcessId, dllPath, true, options.snapshotPath, options.patchSpec);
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
    return injectOnce(pid, dllPath, true, options.snapshotPath, options.patchSpec) ? 0 : 1;
}
