#pragma once
#include <windows.h>

// 轻量度量：只在内存里记时间点（QPC 微秒），结束时写一行 JSON，供 tools/bench.ts 统计。
// 设计约束：不分配、不加锁、不影响被测量的路径（唯一额外成本是 GetTickCount64）。
namespace metrics {

void begin();
void mark(const char* stage);          // 记录相对 begin() 的毫秒数；同名只保留第一次
void setScenario(const char* name);    // 例如 "single" / "watch"
void setResult(bool success);
void write(const wchar_t* path);

}  // namespace metrics