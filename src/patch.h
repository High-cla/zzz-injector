#pragma once
#include <windows.h>

#include <string>
#include <vector>

// 运行时字节补丁：在目标模块加载后按 RVA 写入替换字节（用于修正版本耦合的硬编码偏移）。
struct RuntimePatch {
    std::wstring moduleName;
    DWORD rva;
    std::vector<BYTE> bytes;
};

// 解析 "Cheat.dll@0x87eca=e9a901000090909090" 形式；失败时返回 false 并给出原因。
bool parseRuntimePatch(const std::wstring& text, RuntimePatch& patch, std::wstring& error);

// 应用补丁：模块必须已在目标进程中；写入前临时改为 PAGE_EXECUTE_READWRITE。
bool applyRuntimePatch(HANDLE process, DWORD pid, const RuntimePatch& patch, std::wstring& error);
