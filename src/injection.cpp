#define WIN32_LEAN_AND_MEAN
#include "injection.h"

#include "common.h"
#include "diagnostics.h"
#include "logging.h"
#include "metrics.h"
#include "platform.h"
#include "remote_region.h"
#include "patch.h"
#include "snapshot.h"

namespace {

constexpr ACCESS_MASK kRemoteThreadAllAccess = 0x1FFFFF;
constexpr DWORD kTargetAccess = PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                                PROCESS_CREATE_THREAD | PROCESS_QUERY_LIMITED_INFORMATION;
constexpr DWORD kThreadWaitMs = 60000;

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
        metrics::mark("remote_ready");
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
    metrics::mark("remote_ready");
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

bool injectWithLoadLibrary(HANDLE process, DWORD pid, const std::wstring& dllPath, std::wstring& failure) {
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
    metrics::mark("thread_created");

    const DWORD waitResult = WaitForSingleObject(thread.get(), kThreadWaitMs);
    DWORD exitCode = 0;
    GetExitCodeThread(thread.get(), &exitCode);
    if (waitResult != WAIT_OBJECT_0) {
        failure = L"远程线程未在超时内结束（可能卡在 DLL 初始化）";
        return false;
    }
    path.release();  // LoadLibraryW 已复制路径字符串，临时内存可以回收
    metrics::mark("module_loaded");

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

void takeSnapshotIfRequested(HANDLE process, DWORD pid, const std::wstring& dllPath,
                             const std::wstring& snapshotPath) {
    if (snapshotPath.empty()) return;
    std::wstring snapshotFailure;
    if (!snapshotModule(process, pid, fileNameOf(dllPath), snapshotPath, snapshotFailure)) {
        logLine(L"[!] 运行期快照失败: %s", snapshotFailure.c_str());
    }
}

void applyPatchIfRequested(HANDLE process, DWORD pid, const std::wstring& patchSpec) {
    if (patchSpec.empty()) return;
    size_t begin = 0;
    while (begin < patchSpec.size()) {
        const size_t sep = patchSpec.find(L';', begin);
        const std::wstring item = patchSpec.substr(begin, sep == std::wstring::npos ? std::wstring::npos : sep - begin);
        if (!item.empty()) {
            RuntimePatch patch;
            std::wstring error;
            if (!parseRuntimePatch(item, patch, error)) {
                logLine(L"[!] 补丁参数无效: %s", error.c_str());
            } else if (!applyRuntimePatch(process, pid, patch, error)) {
                logLine(L"[!] 补丁未应用: %s", error.c_str());
            }
        }
        if (sep == std::wstring::npos) break;
        begin = sep + 1;
    }
}

}  // namespace

bool injectOnce(DWORD pid, const std::wstring& dllPath, bool verbose, const std::wstring& snapshotPath,
                const std::wstring& patchSpec) {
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
        applyPatchIfRequested(process.get(), pid, patchSpec);
        takeSnapshotIfRequested(process.get(), pid, dllPath, snapshotPath);
        return true;
    }

    logLine(L"[*] LoadLibrary 远程线程注入...");
    std::wstring failure;
    if (!injectWithLoadLibrary(process.get(), pid, dllPath, failure)) {
        logLine(L"[x] 注入失败: %s", failure.c_str());
        return false;
    }
    applyPatchIfRequested(process.get(), pid, patchSpec);
    takeSnapshotIfRequested(process.get(), pid, dllPath, snapshotPath);
    return true;
}