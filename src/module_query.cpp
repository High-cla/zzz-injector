#define WIN32_LEAN_AND_MEAN
#include "module_query.h"

#include <tlhelp32.h>

#include <cstdlib>

namespace {

using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using EnumProcessModulesExFn = BOOL(WINAPI*)(HANDLE, HMODULE*, DWORD, LPDWORD, DWORD);
using GetModuleBaseNameFn = DWORD(WINAPI*)(HANDLE, HMODULE, LPWSTR, DWORD);

constexpr DWORD kListModulesAll = 0x03;
constexpr ULONG kProcessBasicInformation = 0;
constexpr ULONG_PTR kPebLdrOffset = 0x18;                 // PEB.Ldr（x64）
constexpr ULONG_PTR kLdrInMemoryOrderOffset = 0x20;       // PEB_LDR_DATA.InMemoryOrderModuleList
constexpr ULONG_PTR kEntryInMemoryLinksOffset = 0x10;     // LDR_DATA_TABLE_ENTRY.InMemoryOrderLinks
constexpr ULONG_PTR kEntryDllBaseOffset = 0x30;
constexpr ULONG_PTR kEntryBaseDllNameOffset = 0x58;
constexpr int kMaxLdrEntries = 2048;

struct RemoteUnicodeString {
    USHORT length;
    USHORT maximumLength;
    PWSTR buffer;
};

struct BasicProcessInfo {
    LONG exitStatus;
    void* pebBase;
    ULONG_PTR affinityMask;
    LONG basePriority;
    ULONG_PTR uniqueProcessId;
    ULONG_PTR inheritedFromUniqueProcessId;
};

bool readRemote(HANDLE process, ULONG_PTR address, void* buffer, size_t size) {
    SIZE_T read = 0;
    return ReadProcessMemory(process, reinterpret_cast<LPCVOID>(address), buffer, size, &read) != FALSE && read == size;
}

bool probeToolhelp(DWORD pid, ModuleProbe& probe) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) {
        probe.error = GetLastError();
        return false;
    }
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    BOOL has = Module32FirstW(snapshot, &entry);
    if (has == FALSE) {
        probe.error = GetLastError();
        CloseHandle(snapshot);
        return false;
    }
    for (; has != FALSE; has = Module32NextW(snapshot, &entry)) {
        probe.modules.emplace_back(entry.szModule, reinterpret_cast<ULONG_PTR>(entry.modBaseAddr));
    }
    CloseHandle(snapshot);
    probe.channel = ModuleChannel::Toolhelp;
    return true;
}

bool probePsapi(DWORD pid, ModuleProbe& probe) {
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (process == nullptr) {
        probe.error = GetLastError();
        return false;
    }
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
    const auto enumModules = kernel32 == nullptr ? nullptr : reinterpret_cast<EnumProcessModulesExFn>(
                                                            GetProcAddress(kernel32, "K32EnumProcessModulesEx"));
    const auto baseName = kernel32 == nullptr ? nullptr : reinterpret_cast<GetModuleBaseNameFn>(
                                                          GetProcAddress(kernel32, "K32GetModuleBaseNameW"));
    if (enumModules == nullptr || baseName == nullptr) {
        probe.error = ERROR_PROC_NOT_FOUND;
        CloseHandle(process);
        return false;
    }
    HMODULE handles[2048]{};
    DWORD needed = 0;
    if (enumModules(process, handles, sizeof(handles), &needed, kListModulesAll) == FALSE) {
        probe.error = GetLastError();
        CloseHandle(process);
        return false;
    }
    const size_t count = needed / sizeof(HMODULE) < ARRAYSIZE(handles) ? needed / sizeof(HMODULE) : ARRAYSIZE(handles);
    for (size_t i = 0; i < count; ++i) {
        wchar_t name[MAX_PATH]{};
        if (baseName(process, handles[i], name, ARRAYSIZE(name)) == 0) continue;
        probe.modules.emplace_back(name, reinterpret_cast<ULONG_PTR>(handles[i]));
    }
    CloseHandle(process);
    probe.channel = ModuleChannel::Psapi;
    return true;
}

bool probePeb(DWORD pid, ModuleProbe& probe) {
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (process == nullptr) {
        probe.error = GetLastError();
        return false;
    }
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    const auto query = ntdll == nullptr ? nullptr : reinterpret_cast<NtQueryInformationProcessFn>(
                                                       GetProcAddress(ntdll, "NtQueryInformationProcess"));
    if (query == nullptr) {
        probe.error = ERROR_PROC_NOT_FOUND;
        CloseHandle(process);
        return false;
    }
    BasicProcessInfo info{};
    ULONG returned = 0;
    if (query(process, kProcessBasicInformation, &info, sizeof(info), &returned) != 0 || info.pebBase == nullptr) {
        probe.error = ERROR_PARTIAL_COPY;
        CloseHandle(process);
        return false;
    }
    ULONG_PTR ldr = 0;
    ULONG_PTR head = 0;
    ULONG_PTR cursor = 0;
    if (!readRemote(process, reinterpret_cast<ULONG_PTR>(info.pebBase) + kPebLdrOffset, &ldr, sizeof(ldr)) || ldr == 0 ||
        !readRemote(process, ldr + kLdrInMemoryOrderOffset, &head, sizeof(head)) || head == 0 ||
        !readRemote(process, head, &cursor, sizeof(cursor))) {
        probe.error = ERROR_PARTIAL_COPY;
        CloseHandle(process);
        return false;
    }
    for (int guard = 0; guard < kMaxLdrEntries && cursor != 0 && cursor != head; ++guard) {
        const ULONG_PTR entryBase = cursor - kEntryInMemoryLinksOffset;
        ULONG_PTR dllBase = 0;
        RemoteUnicodeString fullName{};
        if (readRemote(process, entryBase + kEntryDllBaseOffset, &dllBase, sizeof(dllBase)) &&
            readRemote(process, entryBase + kEntryBaseDllNameOffset, &fullName, sizeof(fullName)) &&
            fullName.buffer != nullptr && fullName.length >= sizeof(wchar_t) && fullName.length < 1024 * sizeof(wchar_t)) {
            wchar_t buffer[512]{};
            const size_t chars = fullName.length / sizeof(wchar_t);
            if (readRemote(process, reinterpret_cast<ULONG_PTR>(fullName.buffer), buffer, chars * sizeof(wchar_t))) {
                const std::wstring text(buffer, chars);
                const size_t slash = text.find_last_of(L"\\/");
                probe.modules.emplace_back(slash == std::wstring::npos ? text : text.substr(slash + 1), dllBase);
            }
        }
        if (!readRemote(process, cursor, &cursor, sizeof(cursor))) break;
    }
    CloseHandle(process);
    if (probe.modules.empty()) {
        probe.error = ERROR_PARTIAL_COPY;
        return false;
    }
    probe.channel = ModuleChannel::Peb;
    return true;
}

}  // namespace

// 强制指定通道仅用于排障与自检：ZZZ_MODULE_CHANNEL=psapi|peb 跳过更前面的通道。
std::wstring forcedChannel() {
    const wchar_t* value = _wgetenv(L"ZZZ_MODULE_CHANNEL");
    return value == nullptr ? std::wstring() : std::wstring(value);
}

ModuleProbe probeModules(DWORD pid) {
    const std::wstring forced = forcedChannel();
    ModuleProbe probe;
    if (forced != L"psapi" && forced != L"peb" && probeToolhelp(pid, probe)) return probe;
    const DWORD toolhelpError = probe.error;
    if (forced != L"peb" && probePsapi(pid, probe)) return probe;
    const DWORD psapiError = probe.error;
    if (probePeb(pid, probe)) return probe;
    probe.error = probe.error != 0 ? probe.error : (psapiError != 0 ? psapiError : toolhelpError);
    return probe;
}

bool findModuleInProbe(const ModuleProbe& probe, const std::wstring& moduleName, ULONG_PTR& baseAddress) {
    for (const auto& entry : probe.modules) {
        if (_wcsicmp(entry.first.c_str(), moduleName.c_str()) == 0) {
            baseAddress = entry.second;
            return true;
        }
    }
    return false;
}

const wchar_t* channelName(ModuleChannel channel) {
    switch (channel) {
        case ModuleChannel::Toolhelp:
            return L"toolhelp";
        case ModuleChannel::Psapi:
            return L"psapi";
        case ModuleChannel::Peb:
            return L"peb";
        case ModuleChannel::None:
        default:
            return L"none";
    }
}
