#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <conio.h>

#include <string>

#include "app.h"
#include "cli.h"
#include "logging.h"
#include "metrics.h"
#include "platform.h"

namespace {

constexpr const wchar_t* kDefaultDll = L"Cheat.dll";
constexpr int kExitFailed = 1;
constexpr int kExitUsage = 2;

// 已知的 14 MB 加壳 payload：偏移表与 3.3.0 不匹配，实测在其 0x87eeb 处跳过
// 一次硬编码调用（call rax -> nop nop）后大厅稳定。按文件大小识别，避免误伤其他 payload。
constexpr unsigned long long kKnownPayloadBytes = 14427648ULL;
constexpr const wchar_t* kKnownPayloadPatch = L"0x87eeb=9090";

bool relaunchElevated() {
    wchar_t exePath[MAX_PATH * 4]{};
    if (GetModuleFileNameW(nullptr, exePath, ARRAYSIZE(exePath)) == 0) return false;
    const std::wstring parameters = commandTail() + L" --relaunched";
    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof(info);
    info.lpVerb = L"runas";
    info.lpFile = exePath;
    info.lpParameters = parameters.c_str();
    info.nShow = SW_SHOWNORMAL;
    return ShellExecuteExW(&info) != FALSE;
}

void pauseIfInteractive(bool noPause) {
    if (noPause) return;
    DWORD mode = 0;
    if (GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) == FALSE) return;
    logLine(L"按任意键退出...");
    _getch();
}

// DLL 预检：存在性 + x64，避免把失败原因埋到目标进程里。
bool validatePayload(const std::wstring& dllPath) {
    if (!fileExists(dllPath)) {
        logLine(L"[x] DLL 不存在: %s", dllPath.c_str());
        return false;
    }
    WORD machine = 0;
    if (!readImageMachine(dllPath, machine)) {
        logLine(L"[x] 无法读取 DLL 的 PE 头（文件损坏？）");
        return false;
    }
    if (machine != IMAGE_FILE_MACHINE_AMD64) {
        logLine(L"[x] DLL 不是 x64 (machine=0x%04X)", machine);
        return false;
    }
    return true;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    metrics::begin();
    SetConsoleTitleW(L"ZZZ Cheat 一键注入");
    SetConsoleOutputCP(CP_UTF8);
    logStartSession();
    logLine(L"[*] 会话 %s", logSessionId().c_str());
    logLine(L"[*] 日志文件: %s", logFilePath().c_str());

    Options options;
    std::wstring parseError;
    const ParseStatus status = parseArguments(argc, argv, options, parseError);
    if (status == ParseStatus::Help) {
        printUsage();
        return 0;
    }
    if (status == ParseStatus::Error) {
        logLine(L"[x] %s", parseError.c_str());
        printUsage();
        pauseIfInteractive(false);
        return kExitUsage;
    }

    metrics::setScenario(options.spawnExe.empty() ? (options.watch ? "watch" : "single") : "spawn");
    if (!options.relaunched && !options.noElevate && !isElevated()) {
        logLine(L"[*] 需要管理员权限，正在通过 UAC 重新启动（参数已原样转交）...");
        if (relaunchElevated()) return 0;
        logLine(L"[!] 提权被取消，继续以普通权限运行（游戏若以管理员运行会失败）。");
    }

    const std::wstring dllPath =
        options.dllPath.empty() ? joinPath(executableDirectory(), kDefaultDll) : options.dllPath;
    logLine(L"[*] 目标进程: %s", options.processName.c_str());
    logLine(L"[*] 目标 DLL: %s", dllPath.c_str());
    logLine(L"[%s] SeDebugPrivilege", enableDebugPrivilege() ? L"+" : L"x");

    if (!validatePayload(dllPath)) {
        metrics::setResult(false);
        metrics::write(options.metricsPath.c_str());
        pauseIfInteractive(options.noPause);
        return kExitFailed;
    }

    if (options.patchSpec.empty() && !options.noDefaultPatch) {
        unsigned long long payloadBytes = 0;
        if (fileSizeOf(dllPath, payloadBytes) && payloadBytes == kKnownPayloadBytes) {
            options.patchSpec = fileNameOf(dllPath) + L"@" + kKnownPayloadPatch;
            logLine(L"[*] 已启用内置兼容补丁: %s（payload %llu 字节匹配已知版本）", options.patchSpec.c_str(),
                    payloadBytes);
        }
    }

    int code = kExitFailed;
    if (!options.spawnExe.empty()) {
        code = runSpawnMode(dllPath, options);
    } else if (options.watch) {
        code = runWatchMode(dllPath, options);
    } else {
        code = runSingleShot(dllPath, options);
    }

    logLine(code == 0 ? L"[+] Injection successful. %s" : L"[x] Injection failed.", fileNameOf(dllPath).c_str());
    metrics::setResult(code == 0);
    metrics::write(options.metricsPath.c_str());
    pauseIfInteractive(options.noPause);
    return code;
}