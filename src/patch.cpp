#define WIN32_LEAN_AND_MEAN
#include "patch.h"

#include <algorithm>
#include <cstdint>

#include "logging.h"
#include "module_query.h"
#include "platform.h"

namespace {

constexpr size_t kMaxPatchBytes = 64;

int hexDigit(wchar_t c) {
    if (c >= L'0' && c <= L'9') return c - L'0';
    if (c >= L'a' && c <= L'f') return c - L'a' + 10;
    if (c >= L'A' && c <= L'F') return c - L'A' + 10;
    return -1;
}

}  // namespace

bool parseRuntimePatch(const std::wstring& text, RuntimePatch& patch, std::wstring& error) {
    const size_t at = text.find(L'@');
    const size_t eq = text.find(L'=');
    if (at == std::wstring::npos || eq == std::wstring::npos || at == 0 || eq < at + 2 || eq + 2 > text.size()) {
        error = L"补丁格式应为 <模块>@<rva>=<十六进制字节>，例如 Cheat.dll@0x87eca=e9a9010000";
        return false;
    }
    patch.moduleName = text.substr(0, at);

    const std::wstring rvaText = text.substr(at + 1, eq - at - 1);
    wchar_t* end = nullptr;
    const unsigned long long rva = wcstoull(rvaText.c_str(), &end, 0);
    if (end == nullptr || *end != L'\0' || rva == 0 || rva > 0xFFFFFFFFULL) {
        error = L"补丁的 RVA 无效: " + rvaText;
        return false;
    }
    patch.rva = static_cast<DWORD>(rva);

    const std::wstring hexText = text.substr(eq + 1);
    if (hexText.size() % 2 != 0 || hexText.size() / 2 > kMaxPatchBytes) {
        error = L"补丁字节必须是偶数个十六进制字符且不超过 64 字节";
        return false;
    }
    for (size_t i = 0; i < hexText.size(); i += 2) {
        const int high = hexDigit(hexText[i]);
        const int low = hexDigit(hexText[i + 1]);
        if (high < 0 || low < 0) {
            error = L"补丁包含非十六进制字符: " + hexText.substr(i, 2);
            return false;
        }
        patch.bytes.push_back(static_cast<BYTE>(high * 16 + low));
    }
    if (patch.bytes.empty()) {
        error = L"补丁字节为空";
        return false;
    }
    return true;
}

bool applyRuntimePatch(HANDLE process, DWORD pid, const RuntimePatch& patch, std::wstring& error) {
    const ModuleProbe probe = probeModules(pid);
    ULONG_PTR baseAddress = 0;
    if (!findModuleInProbe(probe, patch.moduleName, baseAddress)) {
        error = L"补丁目标模块未加载: " + patch.moduleName;
        return false;
    }
    void* target = reinterpret_cast<void*>(baseAddress + patch.rva);

    BYTE before[kMaxPatchBytes]{};
    SIZE_T read = 0;
    if (ReadProcessMemory(process, target, before, patch.bytes.size(), &read) == FALSE ||
        read != patch.bytes.size()) {
        error = L"读取原字节失败: " + win32ErrorText(GetLastError());
        return false;
    }
    if (std::equal(patch.bytes.begin(), patch.bytes.end(), before)) {
        logLine(L"[=] 补丁已是目标状态（%s@0x%lX）", patch.moduleName.c_str(), patch.rva);
        return true;
    }

    DWORD oldProtect = 0;
    if (VirtualProtectEx(process, target, patch.bytes.size(), PAGE_EXECUTE_READWRITE, &oldProtect) == FALSE) {
        error = L"VirtualProtectEx 失败: " + win32ErrorText(GetLastError());
        return false;
    }
    SIZE_T written = 0;
    const BOOL wrote = WriteProcessMemory(process, target, patch.bytes.data(), patch.bytes.size(), &written);
    const DWORD writeError = GetLastError();
    DWORD ignored = 0;
    VirtualProtectEx(process, target, patch.bytes.size(), oldProtect, &ignored);
    if (wrote == FALSE || written != patch.bytes.size()) {
        error = L"WriteProcessMemory 失败: " + win32ErrorText(writeError);
        return false;
    }
    logLine(L"[*] 已应用运行时补丁: %s@0x%lX（%zu 字节）", patch.moduleName.c_str(), patch.rva, patch.bytes.size());
    BYTE after[kMaxPatchBytes]{};
    SIZE_T readBack = 0;
    if (ReadProcessMemory(process, target, after, patch.bytes.size(), &readBack) == FALSE ||
        readBack != patch.bytes.size()) {
        logLine(L"[!] 补丁回读失败: %s", win32ErrorText(GetLastError()).c_str());
        return true;
    }
    std::wstring hex;
    const wchar_t* digits = L"0123456789ABCDEF";
    for (SIZE_T i = 0; i < readBack; ++i) {
        hex += digits[after[i] >> 4];
        hex += digits[after[i] & 0xF];
        hex += L' ';
    }
    logLine(L"[*] 补丁回读: %s", hex.c_str());
    if (!std::equal(patch.bytes.begin(), patch.bytes.end(), after)) {
        logLine(L"[!] 回读与写入不一致：补丁可能被反作弊拦截，或内存随后又被改写");
        return false;
    }
    return true;
}
