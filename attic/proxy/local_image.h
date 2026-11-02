#pragma once
#include <windows.h>
#include <string>

// 把 PE 映像手工映射进当前进程：不进模块链表、无 PE 加载记录、无文件路径。
// 返回映像基址；失败返回 nullptr 并写入 failure。
void* mapImageLocally(const std::wstring& path, std::wstring& failure);
