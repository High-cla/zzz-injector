#pragma once
#include <windows.h>

#include <string>
#include <utility>
#include <vector>

// 模块枚举三条通道：Toolhelp 快照 -> PSAPI（内部读 PEB）-> 手写 PEB Ldr 遍历。
// 反作弊会在进程早期拒绝 Toolhelp（实测 0xC0000022），单通道会让「等模块」永远等不到。
enum class ModuleChannel { None, Toolhelp, Psapi, Peb };

struct ModuleProbe {
    ModuleChannel channel = ModuleChannel::None;
    DWORD error = 0;  // 三条通道全失败时，最后一条的错误码
    std::vector<std::pair<std::wstring, ULONG_PTR>> modules;
};

ModuleProbe probeModules(DWORD pid);
bool findModuleInProbe(const ModuleProbe& probe, const std::wstring& moduleName, ULONG_PTR& baseAddress);
const wchar_t* channelName(ModuleChannel channel);
