#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <conio.h>

#include <string>

#include "common.h"
#include "remote_region.h"

namespace {

// ---------- 常量（不再散落魔法数字） ----------
constexpr const wchar_t* kDefaultProcess = L"ZenlessZoneZero.exe";
constexpr const wchar_t* kDefaultDll = L"Cheat.dll";
constexpr DWORD kDefaultWaitMs = 180000;      // 一键模式最多等 3 分钟
constexpr DWORD kProcessPollMs = 20;          // 等进程出现
constexpr DWORD kModulePollMs = 10;           // 等 dxgi.dll（窗口只有 100~200ms）
constexpr ACCESS_MASK kRemoteThreadAllAccess = 0x1FFFFF;
constexpr DWORD kTargetAccess = PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                                PROCESS_CREATE_THREAD | PROCESS_QUERY_LIMITED_INFORMATION;

struct Options {
    std::wstring processName = kDefaultProcess;
    std::wstring dllPath;
    DWORD waitMs = kDefaultWaitMs;
    bool watch = true;
    DWORD spawn = 0;                 // 保留位
    std::wstring waitModule = L"dxgi.dll";
    std::wstring spawnExe;
    std::wstring spawnArguments;
    std::wstring spawnWorkingDir;
    bool noPause = false;
    bool relaunched = false;         // 防止 UAC 重启循环
    bool showHelp = false;
};

bool isElevated() {
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE) return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = sizeof(elevation);
    const bool elevated = GetTokenInformation(token, TokenElevation, &elevation, size, &size) != FALSE &&
                          elevation.TokenIsElevated != 0;
    CloseHandle(token);
    return elevated;
}

bool enableDebugPrivilege() {
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token) == FALSE) return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid) != FALSE) {
        TOKEN_PRIVILEGES privileges{};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token, FALSE, &privileges, sizeof(privileges), nullptr, nullptr) != FALSE &&
             GetLastError() == ERROR_SUCCESS;
    }
    CloseHandle(token);
    return ok;
}

std::wstring executableDirectory() {
    wchar_t buffer[MAX_PATH * 4]{};
    const DWORD length = GetModuleFileNameW(nullptr, buffer, ARRAYSIZE(buffer));
    const std::wstring path(buffer, length);
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

std::wstring joinPath(const std::wstring& directory, const wchar_t* name) {
    return directory.empty() ? std::wstring(name) : directory + L"\\" + name;
}

bool fileExists(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

DWORD findProcessId(const std::wstring& processName) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    DWORD pid = 0;
    for (BOOL has = Process32FirstW(snapshot, &entry); has != FALSE; has = Process32NextW(snapshot, &entry)) {
        if (_wcsicmp(entry.szExeFile, processName.c_str()) == 0) {
            pid = entry.th32ProcessID;
            break;
        }
    }
    CloseHandle(snapshot);
    return pid;
}

bool isTarget32Bit(HANDLE process, bool& is32Bit) {
    using IsWow64Process2Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
    const auto isWow64Process2 =
        reinterpret_cast<IsWow64Process2Fn>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"));
    if (isWow64Process2 != nullptr) {
        USHORT processMachine = 0;
        USHORT nativeMachine = 0;
        if (isWow64Process2(process, &processMachine, &nativeMachine) != FALSE) {
            is32Bit = processMachine == IMAGE_FILE_MACHINE_I386;
            return true;
        }
    }
    BOOL wow64 = FALSE;
    if (IsWow64Process(process, &wow64) == FALSE) return false;
    is32Bit = wow64 != FALSE;
    return true;
}

bool readImageMachine(const std::wstring& path, WORD& machine) {
    UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) return false;
    IMAGE_DOS_HEADER dos{};
    DWORD read = 0;
    bool ok = ReadFile(file.get(), &dos, sizeof(dos), &read, nullptr) != FALSE && read == sizeof(dos) &&
              dos.e_magic == IMAGE_DOS_SIGNATURE;
    if (!ok) return false;
    LARGE_INTEGER offset{};
    offset.QuadPart = dos.e_lfanew;
    if (SetFilePointerEx(file.get(), offset, nullptr, FILE_BEGIN) == FALSE) return false;
    IMAGE_NT_HEADERS64 headers{};
    ok = ReadFile(file.get(), &headers, sizeof(headers), &read, nullptr) != FALSE &&
         read >= sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) && headers.Signature == 0x00004550;  // "PE\0\0"
    if (!ok) return false;
    machine = headers.FileHeader.Machine;
    return true;
}

// CreateRemoteThread 失败时退回 NtCreateThreadEx（两者都是"建远程线程"，语义等价）。
HANDLE createRemoteThreadRobust(HANDLE process, void* startRoutine, void* parameter, std::wstring& failure) {
    HANDLE thread = CreateRemoteThread(process, nullptr, 0,
                                       reinterpret_cast<LPTHREAD_START_ROUTINE>(startRoutine), parameter, 0, nullptr);
    if (thread != nullptr) return thread;

    const DWORD createError = GetLastError();
    using NtCreateThreadExFn = LONG(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, HANDLE, PVOID, PVOID, ULONG, SIZE_T, SIZE_T,
                                            SIZE_T, PVOID);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto ntCreateThreadEx =
        ntdll == nullptr ? nullptr : reinterpret_cast<NtCreateThreadExFn>(GetProcAddress(ntdll, "NtCreateThreadEx"));
    if (ntCreateThreadEx == nullptr) {
        failure = L"CreateRemoteThread 失败: " + win32ErrorText(createError);
        return nullptr;
    }
    HANDLE ntThread = nullptr;
    const LONG status = ntCreateThreadEx(&ntThread, kRemoteThreadAllAccess, nullptr, process, startRoutine, parameter, 0,
                                         0, 0, 0, nullptr);
    if (status >= 0 && ntThread != nullptr) return ntThread;
    failure = L"CreateRemoteThread 失败(" + win32ErrorText(createError) + L")，NtCreateThreadEx 也失败(NTSTATUS=0x" +
              std::to_wstring(status) + L")";
    return nullptr;
}

// 把整条命令行（去掉首 token）原样转交，避免 UAC 重启丢失 --dll 等参数。
std::wstring commandTail() {
    const wchar_t* line = GetCommandLineW();
    if (line == nullptr) return std::wstring();
    if (*line == L'"') {
        const wchar_t* closing = wcschr(line + 1, L'"');
        if (closing != nullptr) return std::wstring(closing + 1);
    }
    const wchar_t* space = wcschr(line, L' ');
    return space == nullptr ? std::wstring() : std::wstring(space + 1);
}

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

int printUsage() {
    logLine(L"用法: ZZZ-Cheat.exe [选项]     —— 不加参数即一键模式");
    logLine(L"  一键模式: 等 ZenlessZoneZero.exe 出现 -> 等它加载 dxgi.dll -> 注入同目录 Cheat.dll");
    logLine(L"  --process <name>     目标进程名（默认 ZenlessZoneZero.exe）");
    logLine(L"  --dll <path>         要注入的 DLL（默认 exe 同目录 Cheat.dll）");
    logLine(L"  --wait <ms>          等待上限（默认 180000）");
    logLine(L"  --wait-module <dll>  等目标加载该模块后注入（默认 dxgi.dll；传 none 关闭）");
    logLine(L"  --spawn <exe>        以挂起方式启动该程序，注入后放行");
    logLine(L"  --spawn-args <args>  --spawn 的命令行参数");
    logLine(L"  --spawn-dir <dir>    --spawn 的工作目录");
    logLine(L"  --no-pause           结束后不停顿");
    return 0;
}

Options parseArguments(int argc, wchar_t** argv) {
    Options options;
    for (int i = 1; i < argc; ++i) {
        const std::wstring key = argv[i];
        const bool hasValue = i + 1 < argc;
        if (key == L"--help" || key == L"-h") {
            options.showHelp = true;
        } else if ((key == L"--process" || key == L"-p") && hasValue) {
            options.processName = argv[++i];
        } else if ((key == L"--dll" || key == L"-d") && hasValue) {
            options.dllPath = argv[++i];
        } else if ((key == L"--wait" || key == L"-w") && hasValue) {
            const long parsed = _wtol(argv[++i]);
            if (parsed > 0) options.waitMs = static_cast<DWORD>(parsed);
        } else if (key == L"--wait-module" && hasValue) {
            const std::wstring value = argv[++i];
            options.waitModule = (_wcsicmp(value.c_str(), L"none") == 0) ? std::wstring() : value;
        } else if (key == L"--spawn" && hasValue) {
            options.spawnExe = argv[++i];
        } else if (key == L"--spawn-args" && hasValue) {
            options.spawnArguments = argv[++i];
        } else if (key == L"--spawn-dir" && hasValue) {
            options.spawnWorkingDir = argv[++i];
        } else if (key == L"--no-pause") {
            options.noPause = true;
        } else if (key == L"--relaunched") {
            options.relaunched = true;
        } else if (key == L"--mode" || key == L"-m") {
            if (hasValue) ++i;
            logLine(L"[!] --mode 已移除：manual map 不可用于加壳 payload，请改用默认 LoadLibrary 路径");
        } else {
            logLine(L"[!] 未知参数: %s", key.c_str());
            options.showHelp = true;
        }
    }
    return options;
}

void pauseIfInteractive(bool noPause) {
    if (noPause) return;
    DWORD mode = 0;
    if (GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) == FALSE) return;
    logLine(L"按任意键退出...");
    _getch();
}

void printModuleMatches(DWORD pid, const wchar_t* const* keywords, size_t keywordCount) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) {
        logLine(L"  模块枚举失败: %s", win32ErrorText(GetLastError()).c_str());
        return;
    }
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    for (BOOL has = Module32FirstW(snapshot, &entry); has != FALSE; has = Module32NextW(snapshot, &entry)) {
        for (size_t i = 0; i < keywordCount; ++i) {
            if (wcsstr(entry.szModule, keywords[i]) != nullptr) {
                logLine(L"  反作弊相关模块: %s", entry.szModule);
            }
        }
    }
    CloseHandle(snapshot);
}

void diagnoseTarget(DWORD pid, HANDLE process) {
    wchar_t imagePath[MAX_PATH * 2]{};
    DWORD size = static_cast<DWORD>(ARRAYSIZE(imagePath));
    if (QueryFullProcessImageNameW(process, 0, imagePath, &size) != FALSE) logLine(L"  进程路径: %s", imagePath);

    using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto ntQuery = ntdll == nullptr ? nullptr : reinterpret_cast<NtQueryInformationProcessFn>(
                                                                  GetProcAddress(ntdll, "NtQueryInformationProcess"));
    if (ntQuery != nullptr) {
        DWORD protection = 0;
        DWORD returned = 0;
        const ULONG kProcessProtectionInformation = 61;
        if (ntQuery(process, kProcessProtectionInformation, &protection, sizeof(protection), &returned) == 0) {
            logLine(L"  PS_PROTECTION=0x%02X", protection);
        }
    }
    static const wchar_t* const kAntiCheat[] = {L"HoYoKProtect", L"mhypbase", L"ACE-", L"anti", L"SGuard"};
    printModuleMatches(pid, kAntiCheat, ARRAYSIZE(kAntiCheat));
}

// 远程临时内存：VirtualAllocEx（匿名，首选）或 section 视图（被拒时回退）。
// 作用域结束时自动释放，任何提前返回路径都不会漏。
struct RemotePath {
    HANDLE process = nullptr;
    void* address = nullptr;
    bool viaSection = false;
    RemoteRegion region{};

    ~RemotePath() { release(); }

    void release() {
        if (address == nullptr && region.section == nullptr) return;
        if (viaSection) {
            freeRemoteRegion(process, region);
        } else if (address != nullptr) {
            VirtualFreeEx(process, address, 0, MEM_RELEASE);
        }
        address = nullptr;
        region = RemoteRegion{};
        viaSection = false;
    }
};

bool prepareRemotePath(HANDLE process, const std::wstring& dllPath, RemotePath& path, std::wstring& failure) {
    const SIZE_T payloadBytes = (dllPath.size() + 1) * sizeof(wchar_t);
    path.process = process;

    void* anonymous = VirtualAllocEx(process, nullptr, payloadBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (anonymous != nullptr) {
        SIZE_T written = 0;
        if (WriteProcessMemory(process, anonymous, dllPath.c_str(), payloadBytes, &written) == FALSE ||
            written != payloadBytes) {
            failure = L"WriteProcessMemory 失败: " + win32ErrorText(GetLastError());
            VirtualFreeEx(process, anonymous, 0, MEM_RELEASE);
            return false;
        }
        path.address = anonymous;
        logLine(L"  路径写入方式: VirtualAllocEx @ 0x%llX",
                static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(anonymous)));
        return true;
    }

    logLine(L"  VirtualAllocEx 被拒（%s），改用 section 映射", win32ErrorText(GetLastError()).c_str());
    RemoteRegion region{};
    if (!allocateRemoteRegion(process, payloadBytes, PAGE_READWRITE, region, failure)) {
        failure = L"两种分配方式都失败: " + failure;
        return false;
    }
    path.region = region;
    path.viaSection = true;
    path.address = region.base;
    logLine(L"  路径写入方式: section 映射 @ 0x%llX",
            static_cast<unsigned long long>(reinterpret_cast<ULONG_PTR>(region.base)));
    if (!writeRemoteRegion(region, 0, dllPath.c_str(), payloadBytes, failure)) return false;
    return true;
}

bool injectWithLoadLibrary(HANDLE process, DWORD pid, const std::wstring& dllPath, DWORD waitMs,
                           std::wstring& failure) {
    RemotePath path;
    if (!prepareRemotePath(process, dllPath, path, failure)) return false;

    const auto loadLibrary =
        reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW"));
    if (loadLibrary == nullptr) {
        failure = L"解析 LoadLibraryW 失败";
        return false;
    }

    UniqueHandle thread(createRemoteThreadRobust(process, reinterpret_cast<void*>(loadLibrary), path.address, failure));
    if (!thread) return false;

    const DWORD waitResult = WaitForSingleObject(thread.get(), waitMs);
    DWORD exitCode = 0;
    GetExitCodeThread(thread.get(), &exitCode);
    if (waitResult != WAIT_OBJECT_0) {
        failure = L"远程线程未在超时内结束（可能卡在 DLL 初始化）";
        return false;
    }
    path.release();  // LoadLibraryW 已复制路径字符串，临时内存可以回收

    logLine(L"  远程线程退出码(LoadLibraryW): 0x%08lX", exitCode);
    if (exitCode == 0) {
        failure = L"LoadLibraryW 返回 0：DLL 未能加载（缺依赖或 DllMain 返回 FALSE）";
        return false;
    }
    ULONG_PTR baseAddress = 0;
    if (findLoadedModule(pid, fileNameOf(dllPath), baseAddress)) {
        logLine(L"  模块已进入 LDR: %s @ 0x%llX", fileNameOf(dllPath).c_str(),
                static_cast<unsigned long long>(baseAddress));
    } else {
        logLine(L"  [!] 模块枚举未命中（进程早期枚举常被拒），以远程线程退出码为准");
    }
    return true;
}

bool injectOnce(DWORD pid, const std::wstring& dllPath, bool verbose) {
    logLine(L"[*] 找到进程 PID=%lu，打开句柄...", pid);
    UniqueHandle process(OpenProcess(kTargetAccess, FALSE, pid));
    if (!process) {
        logLine(L"[x] OpenProcess 失败: %s", win32ErrorText(GetLastError()).c_str());
        return false;
    }

    if (verbose) {
        logLine(L"[*] 目标进程诊断：");
        diagnoseTarget(pid, process.get());
    }

    bool targetIs32Bit = false;
    if (!isTarget32Bit(process.get(), targetIs32Bit) || targetIs32Bit) {
        logLine(L"[x] 目标不是 x64 进程，放弃");
        return false;
    }

    // 已经是注入过的状态：直接成功，绝不重复注入（重复注入会双份加载并崩溃）
    ULONG_PTR existingBase = 0;
    if (findLoadedModule(pid, fileNameOf(dllPath), existingBase)) {
        logLine(L"[=] %s 已在目标进程中 (基址 0x%llX)，无需再注入。", fileNameOf(dllPath).c_str(),
                static_cast<unsigned long long>(existingBase));
        return true;
    }

    logLine(L"[*] LoadLibrary 远程线程注入...");
    std::wstring failure;
    if (!injectWithLoadLibrary(process.get(), pid, dllPath, 60000, failure)) {
        logLine(L"[x] 注入失败: %s", failure.c_str());
        return false;
    }
    return true;
}

bool waitForModule(DWORD pid, const std::wstring& moduleName, DWORD waitMs) {
    if (moduleName.empty()) return true;
    const ULONGLONG deadline = GetTickCount64() + waitMs;
    while (GetTickCount64() < deadline) {
        ULONG_PTR baseAddress = 0;
        if (findLoadedModule(pid, moduleName, baseAddress)) {
            logLine(L"[*] 目标已加载 %s @ 0x%llX，立即注入", moduleName.c_str(),
                    static_cast<unsigned long long>(baseAddress));
            return true;
        }
        Sleep(kModulePollMs);
    }
    logLine(L"[x] 等待 %s 超时（%lu ms）", moduleName.c_str(), waitMs);
    return false;
}

int runWatchMode(const std::wstring& dllPath, const Options& options) {
    logLine(L"[*] 监听模式：等待 %s 出现（最长 %lu ms，进程轮询 %lu ms，模块轮询 %lu ms）", options.processName.c_str(),
            options.waitMs, kProcessPollMs, kModulePollMs);
    const ULONGLONG deadline = GetTickCount64() + options.waitMs;
    DWORD pid = 0;
    while (GetTickCount64() < deadline) {
        pid = findProcessId(options.processName);
        if (pid != 0) break;
        Sleep(kProcessPollMs);
    }
    if (pid == 0) {
        logLine(L"[x] 监听超时，未发现进程 %s", options.processName.c_str());
        return 1;
    }
    const ULONGLONG foundAt = GetTickCount64();
    logLine(L"[*] 发现进程 PID=%lu（耗时 %llu ms），开始等模块", pid, foundAt - (deadline - options.waitMs));

    const DWORD remaining = static_cast<DWORD>(deadline > GetTickCount64() ? deadline - GetTickCount64() : 0);
    if (!waitForModule(pid, options.waitModule, remaining)) return 1;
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
    const DWORD pid = findProcessId(options.processName);
    if (pid == 0) {
        logLine(L"[x] 未找到进程 %s。加 --watch 可等它启动后自动注入。", options.processName.c_str());
        return 1;
    }
    return injectOnce(pid, dllPath, true) ? 0 : 1;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    SetConsoleTitleW(L"ZZZ Cheat 一键注入");
    SetConsoleOutputCP(CP_UTF8);
    logInit(L"zzz-cheat.log");

    Options options = parseArguments(argc, argv);
    if (!options.relaunched && !isElevated()) {
        logLine(L"[*] 需要管理员权限，正在通过 UAC 重新启动（参数已原样转交）...");
        if (relaunchElevated()) return 0;
        logLine(L"[!] 提权被取消，继续以普通权限运行（游戏若以管理员运行会失败）。");
    }
    if (options.showHelp) {
        printUsage();
        pauseIfInteractive(options.noPause);
        return 2;
    }

    const std::wstring dllPath =
        options.dllPath.empty() ? joinPath(executableDirectory(), kDefaultDll) : options.dllPath;
    logLine(L"[*] 目标进程: %s", options.processName.c_str());
    logLine(L"[*] 目标 DLL: %s", dllPath.c_str());
    logLine(L"[*] 日志文件: %s", logFilePath().c_str());
    logLine(L"[%s] SeDebugPrivilege", enableDebugPrivilege() ? L"+" : L"x");

    if (!fileExists(dllPath)) {
        logLine(L"[x] DLL 不存在: %s", dllPath.c_str());
        pauseIfInteractive(options.noPause);
        return 1;
    }
    WORD machine = 0;
    if (!readImageMachine(dllPath, machine)) {
        logLine(L"[x] 无法读取 DLL 的 PE 头（文件损坏？）");
        pauseIfInteractive(options.noPause);
        return 1;
    }
    if (machine != IMAGE_FILE_MACHINE_AMD64) {
        logLine(L"[x] DLL 不是 x64 (machine=0x%04X)", machine);
        pauseIfInteractive(options.noPause);
        return 1;
    }

    int code = 1;
    if (!options.spawnExe.empty()) {
        code = runSpawnMode(dllPath, options);
    } else if (options.watch) {
        code = runWatchMode(dllPath, options);
    } else {
        code = runSingleShot(dllPath, options);
    }

    logLine(code == 0 ? L"[+] Injection successful. %s" : L"[x] Injection failed.", fileNameOf(dllPath).c_str());
    pauseIfInteractive(options.noPause);
    return code;
}
