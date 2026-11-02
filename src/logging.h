#pragma once
#include <windows.h>

#include <string>

// 每次运行一个独立日志会话：文件名含启动时刻与 PID，避免父子实例互相截断。
void logStartSession();
void logLine(const wchar_t* format, ...);
std::wstring logFilePath();
std::wstring logSessionId();
ULONGLONG logElapsedMs();