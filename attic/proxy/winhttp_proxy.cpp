// winhttp_proxy.cpp — winhttp.dll 代理
// 每个导出由 proxy_stubs.asm 的跳转桩实现，桩目标在 DllMain 阶段填入系统 winhttp 的真实地址；
// 同时延迟加载同目录的 Cheat.dll（纯进程内 LoadLibrary，不做跨进程内存操作）。
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <string>

#include "local_image.h"

extern "C" unsigned long long g_slots[128];
extern "C" const char* kExportNames[];
extern "C" unsigned kExportCount;

namespace {

constexpr wchar_t kPayloadName[] = L"Cheat.dll";
constexpr wchar_t kLogName[] = L"zzz-winhttp-proxy.log";

std::wstring moduleDirectory(HMODULE module) {
    wchar_t buffer[MAX_PATH * 4]{};
    const DWORD length = GetModuleFileNameW(module, buffer, ARRAYSIZE(buffer));
    const std::wstring path(buffer, length);
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

void appendLog(const wchar_t* format, ...) {
    wchar_t line[1024]{};
    va_list args;
    va_start(args, format);
    vswprintf_s(line, format, args);
    va_end(args);

    wchar_t tempPath[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tempPath) == 0) return;
    const std::wstring fullPath = std::wstring(tempPath) + kLogName;
    HANDLE file = CreateFileW(fullPath.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    char utf8[2048]{};
    const int length = WideCharToMultiByte(CP_UTF8, 0, line, -1, utf8, sizeof(utf8) - 1, nullptr, nullptr);
    if (length > 0) {
        DWORD written = 0;
        WriteFile(file, utf8, static_cast<DWORD>(length - 1), &written, nullptr);
        WriteFile(file, "\r\n", 2, &written, nullptr);
    }
    CloseHandle(file);
}

HMODULE loadSystemWinHttp() {
    wchar_t systemDirectory[MAX_PATH]{};
    const UINT length = GetSystemDirectoryW(systemDirectory, ARRAYSIZE(systemDirectory));
    if (length == 0 || length >= ARRAYSIZE(systemDirectory)) return nullptr;
    const std::wstring path = std::wstring(systemDirectory) + L"\\winhttp.dll";
    return LoadLibraryExW(path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
}

// 本代理被加载 = 游戏要调 winhttp，此时先补全跳转桩，再加载 Cheat.dll
// ---- 模块隐藏：把已加载的模块从 PEB 的三条 LDR 链表中摘除 ----
// 反作弊常见的检测方式是遍历 PEB->Ldr 或 EnumProcessModules/Toolhelp 比对模块名，
// 摘链后这些视图看不到该模块，而模块代码与导出仍然可用。
struct LdrUnicodeString {
    USHORT length;
    USHORT maximumLength;
    PWSTR buffer;
};

struct PebLdrEntry {
    LIST_ENTRY inLoadOrder;
    LIST_ENTRY inMemoryOrder;
    LIST_ENTRY inInitializationOrder;
    PVOID dllBase;
    PVOID entryPoint;
    ULONG sizeOfImage;
    LdrUnicodeString fullDllName;
    LdrUnicodeString baseDllName;
};

struct PebLdrData {
    ULONG length;
    BOOLEAN initialized;
    PVOID ssHandle;
    LIST_ENTRY inLoadOrderModuleList;
    LIST_ENTRY inMemoryOrderModuleList;
    LIST_ENTRY inInitializationOrderModuleList;
};

PebLdrData* pebLdr() {
#if defined(_M_X64)
    const auto peb = reinterpret_cast<PBYTE>(__readgsqword(0x60));
    return reinterpret_cast<PebLdrData*>(*reinterpret_cast<PBYTE*>(peb + 0x18));
#else
    const auto peb = reinterpret_cast<PBYTE>(__readfsdword(0x30));
    return reinterpret_cast<PebLdrData*>(*reinterpret_cast<PBYTE*>(peb + 0x0C));
#endif
}

void unlinkEntry(LIST_ENTRY* entry) {
    entry->Blink->Flink = entry->Flink;
    entry->Flink->Blink = entry->Blink;
    entry->Flink = entry;
    entry->Blink = entry;
}

bool hideModuleFromLdr(HMODULE module) {
    PebLdrData* ldr = pebLdr();
    if (ldr == nullptr) return false;
    for (LIST_ENTRY* node = ldr->inLoadOrderModuleList.Flink; node != &ldr->inLoadOrderModuleList; node = node->Flink) {
        auto* entry = reinterpret_cast<PebLdrEntry*>(node);
        if (entry->dllBase != module) continue;
        unlinkEntry(&entry->inLoadOrder);
        unlinkEntry(&entry->inMemoryOrder);
        unlinkEntry(&entry->inInitializationOrder);
        return true;
    }
    return false;
}

// 同步解析：必须在 DllMain 返回前完成，否则游戏可能在槽位为空时调用导出 → 跳空崩溃
bool resolveForwarders() {
    HMODULE realWinHttp = loadSystemWinHttp();
    if (realWinHttp == nullptr) {
        appendLog(L"[x] 加载系统 winhttp 失败 error=%lu", GetLastError());
        return false;
    }
    unsigned resolved = 0;
    for (unsigned i = 0; i < kExportCount; ++i) {
        const FARPROC address = GetProcAddress(realWinHttp, kExportNames[i]);
        g_slots[i] = reinterpret_cast<unsigned long long>(address);
        if (address != nullptr) ++resolved;
    }
    appendLog(L"[+] winhttp 跳转桩就绪 %u/%u", resolved, kExportCount);
    return resolved == kExportCount;
}

struct WindowSearch {
    DWORD pid;
    HWND window;
};

BOOL CALLBACK findMainWindow(HWND window, LPARAM parameter) {
    auto* search = reinterpret_cast<WindowSearch*>(parameter);
    DWORD pid = 0;
    GetWindowThreadProcessId(window, &pid);
    if (pid != search->pid) return TRUE;
    if (IsWindowVisible(window) == FALSE) return TRUE;
    RECT rect{};
    if (GetWindowRect(window, &rect) == FALSE) return TRUE;
    if (rect.right - rect.left < 320 || rect.bottom - rect.top < 240) return TRUE;
    search->window = window;
    return FALSE;
}

// 延迟挂载：等游戏自己的窗口出来、渲染器与反作弊初始化都过了，再挂 payload。
// 启动期的模块扫描/完整性检查是最容易被抓的时刻，绕开它。
void waitForGameWindow(DWORD timeoutMs) {
    const DWORD pid = GetCurrentProcessId();
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    while (GetTickCount64() < deadline) {
        WindowSearch search{pid, nullptr};
        EnumWindows(findMainWindow, reinterpret_cast<LPARAM>(&search));
        if (search.window != nullptr) {
            Sleep(2000);
            return;
        }
        Sleep(250);
    }
}

DWORD WINAPI bootstrap(LPVOID parameter) {
    const auto module = static_cast<HMODULE>(parameter);
    appendLog(L"[*] 等游戏窗口出现后再挂 payload...");
    waitForGameWindow(240000);
    appendLog(L"[*] 开始挂载 payload");

    // payload 优先取游戏目录，其次取 %TEMP%\\zzz-payload（避免在游戏目录留痕）
    std::wstring payloadPath = moduleDirectory(module) + L"\\" + kPayloadName;
    if (GetFileAttributesW(payloadPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
        wchar_t tempPath[MAX_PATH]{};
        if (GetTempPathW(MAX_PATH, tempPath) != 0) {
            payloadPath = std::wstring(tempPath) + L"zzz-payload\\" + kPayloadName;
        }
    }

    // 先用系统加载器（打包 DLL 的自解包 stub 依赖加载器语义），手工映射作为兜底
    HMODULE payload = LoadLibraryW(payloadPath.c_str());
    if (payload == nullptr) {
        appendLog(L"[x] 加载 %s 失败 error=%lu", payloadPath.c_str(), GetLastError());
        std::wstring mapFailure;
        void* mapped = mapImageLocally(payloadPath, mapFailure);
        if (mapped != nullptr) {
            appendLog(L"[+] 兜底手工映射 %s @ 0x%p（无模块记录）", kPayloadName, mapped);
            return 0;
        }
        appendLog(L"[x] 兜底手工映射也失败: %s", mapFailure.c_str());
        return 1;
    }
    appendLog(L"[+] 已加载 %s @ 0x%p", kPayloadName, reinterpret_cast<void*>(payload));
    const bool hidden = hideModuleFromLdr(payload);
    appendLog(L"[%s] PEB 模块链表摘除%s", hidden ? L"+" : L"x", hidden ? L"" : L"失败（未找到该节点）");
    return 0;

    // 注：手工映射对这份加壳 DLL 会崩（自解包 stub 依赖真实加载器），保留代码供后续排查
}

}  // namespace

extern "C" unsigned long long g_slots[128] = {};

BOOL WINAPI DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        if (!resolveForwarders()) return TRUE;  // 解析失败也别让游戏起不来，桩会被调用时暴露
        HANDLE thread = CreateThread(nullptr, 0, bootstrap, module, 0, nullptr);
        if (thread != nullptr) CloseHandle(thread);
    }
    return TRUE;
}
