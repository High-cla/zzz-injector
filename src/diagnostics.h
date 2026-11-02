#pragma once
#include <windows.h>

// 打出进程路径、缓解措施状态与可疑模块名（只用于排障日志，不参与决策）。
void diagnoseTarget(DWORD pid, HANDLE process);