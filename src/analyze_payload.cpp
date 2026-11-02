// analyze_payload.cpp — 探针：把指定 DLL 加载进本进程，记录它对 dxgi 做了什么、
// 分配了哪些内存、起了哪些线程、加载了哪些新模块。用于对比两份 payload 的行为差异。
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>

#include <cstdio>
#include <string>
#include <vector>

namespace {

FILE* g_log = nullptr;

void logf(const wchar_t* format, ...) {
    wchar_t buffer[2048]{};
    va_list args;
    va_start(args, format);
    _vsnwprintf_s(buffer, _TRUNCATE, format, args);
    va_end(args);
    char utf8[4096]{};
    const int bytes = WideCharToMultiByte(CP_UTF8, 0, buffer, -1, utf8, sizeof(utf8), nullptr, nullptr);
    if (bytes > 1 && g_log != nullptr) {
        fwrite(utf8, 1, static_cast<size_t>(bytes - 1), g_log);
        fwrite("\r\n", 1, 2, g_log);
        fflush(g_log);
    }
    wprintf(L"%ls\n", buffer);
}

std::wstring baseName(const wchar_t* path) {
    std::wstring value(path);
    const size_t slash = value.find_last_of(L"\\/");
    return slash == std::wstring::npos ? value : value.substr(slash + 1);
}

std::vector<std::wstring> moduleNames() {
    std::vector<std::wstring> names;
    HMODULE modules[1024]{};
    DWORD needed = 0;
    if (K32EnumProcessModules(GetCurrentProcess(), modules, sizeof(modules), &needed) == FALSE) return names;
    const size_t count = needed / sizeof(HMODULE);
    for (size_t i = 0; i < count; ++i) {
        wchar_t name[MAX_PATH]{};
        if (K32GetModuleBaseNameW(GetCurrentProcess(), modules[i], name, MAX_PATH) != 0) names.emplace_back(name);
    }
    return names;
}

void dumpRegionStats() {
    MEMORY_BASIC_INFORMATION info{};
    BYTE* address = nullptr;
    size_t executableWritable = 0;
    size_t privateExecutable = 0;
    while (VirtualQuery(address, &info, sizeof(info)) == sizeof(info)) {
        const bool exec = (info.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0;
        const bool write = (info.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY)) != 0;
        if (exec && write && info.Type == MEM_PRIVATE) {
            ++executableWritable;
            if (executableWritable <= 8) {
                logf(L"  RWX 私有区: 0x%p size=0x%zX", info.BaseAddress, info.RegionSize);
            }
        }
        if (exec && info.Type == MEM_PRIVATE) ++privateExecutable;
        address = static_cast<BYTE*>(info.BaseAddress) + info.RegionSize;
    }
    logf(L"  RWX 私有区数量=%zu  私有可执行区数量=%zu", executableWritable, privateExecutable);
}

void dumpHooks(const wchar_t* moduleName, const char* functionName, const BYTE* before, const BYTE* after, size_t length) {
    if (before == nullptr || after == nullptr) return;
    if (memcmp(before, after, length) == 0) {
        logf(L"  %s!%S: 未修改", moduleName, functionName);
        return;
    }
    wchar_t hex[3 * 32 + 1]{};
    size_t position = 0;
    for (size_t i = 0; i < length && i < 32; ++i) {
        position += swprintf_s(hex + position, 4, L"%02X ", after[i]);
    }
    logf(L"  %s!%S: **已修改** 前32字节=%s", moduleName, functionName, hex);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        wprintf(L"用法: analyze_payload.exe <payload.dll> <report.txt>\n");
        return 2;
    }
    _wfopen_s(&g_log, argv[2], L"w, ccs=UTF-8");
    const HMODULE dxgi = LoadLibraryW(L"dxgi.dll");
    logf(L"[*] dxgi.dll base=0x%p", dxgi);
    BYTE beforeFactory[32]{};
    BYTE beforePresent[32]{};
    if (dxgi != nullptr) {
        memcpy(beforeFactory, reinterpret_cast<const void*>(GetProcAddress(dxgi, "CreateDXGIFactory1")), 32);
        memcpy(beforePresent, reinterpret_cast<const void*>(GetProcAddress(dxgi, "CreateDXGIFactory2")), 32);
    }

    const auto baselineModules = moduleNames();
    logf(L"[*] 加载前模块数=%zu", baselineModules.size());

    const HMODULE payload = LoadLibraryW(argv[1]);
    logf(L"[*] payload=%s base=0x%p GetLastError=%lu", baseName(argv[1]).c_str(), payload, GetLastError());
    if (payload == nullptr) {
        if (g_log) fclose(g_log);
        return 1;
    }
    Sleep(4000);

    logf(L"[*] 加载后模块增量:");
    for (const auto& name : moduleNames()) {
        bool existed = false;
        for (const auto& old : baselineModules) {
            if (old == name) {
                existed = true;
                break;
            }
        }
        if (!existed) logf(L"  + %ls", name.c_str());
    }
    logf(L"[*] 内存属性:");
    dumpRegionStats();
    logf(L"[*] dxgi 函数是否被改:");
    if (dxgi != nullptr) {
        dumpHooks(L"dxgi", "CreateDXGIFactory1", beforeFactory,
                  reinterpret_cast<const BYTE*>(GetProcAddress(dxgi, "CreateDXGIFactory1")), 32);
        dumpHooks(L"dxgi", "CreateDXGIFactory2", beforePresent,
                  reinterpret_cast<const BYTE*>(GetProcAddress(dxgi, "CreateDXGIFactory2")), 32);
    }
    logf(L"[*] 线程数=%lu", [] {
        DWORD count = 0;
        HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snapshot == INVALID_HANDLE_VALUE) return 0UL;
        THREADENTRY32 entry{};
        entry.dwSize = sizeof(entry);
        const DWORD pid = GetCurrentProcessId();
        if (Thread32First(snapshot, &entry)) {
            do {
                if (entry.th32OwnerProcessID == pid) ++count;
            } while (Thread32Next(snapshot, &entry));
        }
        CloseHandle(snapshot);
        return count;
    }());
    logf(L"[*] 完成");
    if (g_log) fclose(g_log);
    return 0;
}
