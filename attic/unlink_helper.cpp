// unlink_helper.cpp — 注入后把指定模块从 PEB 三条 LDR 链表中摘除，然后把自己也摘掉。
// 用途：注入器加载 payload 后，让 EnumProcessModules / Toolhelp / LDR 遍历看不到它。
#include <windows.h>
#include <string>

namespace {

HMODULE g_hSelf = nullptr;

void appendLog(const wchar_t* message) {
    wchar_t tempPath[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tempPath) == 0) return;
    const std::wstring path = std::wstring(tempPath) + L"zzz-helper.log";
    HANDLE file = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    char buffer[512]{};
    const int bytes = WideCharToMultiByte(CP_UTF8, 0, message, -1, buffer, sizeof(buffer) - 1, nullptr, nullptr);
    if (bytes > 1) {
        DWORD written = 0;
        WriteFile(file, buffer, static_cast<DWORD>(bytes - 1), &written, nullptr);
        WriteFile(file, "\r\n", 2, &written, nullptr);
    }
    CloseHandle(file);
}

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

bool equalsIgnoreCase(const LdrUnicodeString& name, const wchar_t* expected) {
    const size_t count = name.length / sizeof(wchar_t);
    if (count != wcslen(expected)) return false;
    for (size_t i = 0; i < count; ++i) {
        if (towlower(name.buffer[i]) != towlower(expected[i])) return false;
    }
    return true;
}

void unlinkEntry(LIST_ENTRY* entry) {
    entry->Blink->Flink = entry->Flink;
    entry->Flink->Blink = entry->Blink;
    entry->Flink = entry;
    entry->Blink = entry;
}

// 摘除所有基名匹配的模块（含调用者自己）
void unlinkModules(const wchar_t* const* names, size_t count) {
    PebLdrData* ldr = pebLdr();
    if (ldr == nullptr) return;
    for (size_t n = 0; n < count; ++n) {
        for (LIST_ENTRY* node = ldr->inLoadOrderModuleList.Flink; node != &ldr->inLoadOrderModuleList;
             node = node->Flink) {
            auto* entry = reinterpret_cast<PebLdrEntry*>(node);
            if (!equalsIgnoreCase(entry->baseDllName, names[n])) continue;
            unlinkEntry(&entry->inLoadOrder);
            unlinkEntry(&entry->inMemoryOrder);
            unlinkEntry(&entry->inInitializationOrder);
            break;
        }
    }
}

// 在独立线程里干活：DllMain 持 loader lock，直接 LoadLibrary 有死锁风险
DWORD WINAPI bootstrap(LPVOID) {
    wchar_t modulePath[MAX_PATH * 4]{};
    const DWORD length = GetModuleFileNameW(g_hSelf, modulePath, ARRAYSIZE(modulePath));
    std::wstring directory(modulePath, length);
    const size_t slash = directory.find_last_of(L"\\/");
    if (slash != std::wstring::npos) directory.resize(slash);

    const std::wstring payloadPath = directory + L"\\Cheat.dll";
    appendLog(L"开始加载 payload");
    if (LoadLibraryW(payloadPath.c_str()) == nullptr) {
        appendLog(L"payload 加载失败");
        static const wchar_t* const kNames[] = {L"unlink_helper.dll"};
        unlinkModules(kNames, ARRAYSIZE(kNames));
        return 1;
    }
    Sleep(1000);  // 给 payload 的初始化线程留时间
    static const wchar_t* const kNames[] = {L"Cheat.dll", L"unlink_helper.dll"};
    unlinkModules(kNames, ARRAYSIZE(kNames));
    appendLog(L"unlink 完成");
    return 0;
}

}  // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        g_hSelf = module;
        HANDLE thread = CreateThread(nullptr, 0, bootstrap, nullptr, 0, nullptr);
        if (thread != nullptr) CloseHandle(thread);
    }
    return TRUE;
}
