#pragma once
#include <windows.h>
#include <string>

// 反射式 manual map：在目标进程内自行映射映像、修重定位/导入并调用 DllMain。
// 不进入目标进程的模块列表（LDR），因此不能用 module 枚举验证。
bool manualMapInject(HANDLE process, DWORD pid, const std::wstring& dllPath, DWORD waitMs,
                     std::wstring& failure);
