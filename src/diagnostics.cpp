#define WIN32_LEAN_AND_MEAN
#include "diagnostics.h"

#include <tlhelp32.h>

#include "common.h"
#include "logging.h"
#include "platform.h"

namespace {

constexpr ULONG kProcessProtectionInformation = 61;

void printModuleMatches(DWORD pid, const wchar_t* const* keywords, size_t keywordCount) {
    UniqueHandle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!snapshot) {
        logLine(L"  模块枚举失败: %s", win32ErrorText(GetLastError()).c_str());
        return;
    }
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    for (BOOL has = Module32FirstW(snapshot.get(), &entry); has != FALSE; has = Module32NextW(snapshot.get(), &entry)) {
        for (size_t i = 0; i < keywordCount; ++i) {
            if (wcsstr(entry.szModule, keywords[i]) != nullptr) {
                logLine(L"  反作弊相关模块: %s", entry.szModule);
            }
        }
    }
}

}  // namespace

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
        if (ntQuery(process, kProcessProtectionInformation, &protection, sizeof(protection), &returned) == 0) {
            logLine(L"  PS_PROTECTION=0x%02X", protection);
        }
    }
    static const wchar_t* const kAntiCheat[] = {L"HoYoKProtect", L"mhypbase", L"ACE-", L"anti", L"SGuard"};
    printModuleMatches(pid, kAntiCheat, ARRAYSIZE(kAntiCheat));
}