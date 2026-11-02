#define WIN32_LEAN_AND_MEAN
#include "logging.h"

#include <cstdarg>
#include <cstdio>
#include <ctime>

namespace {

ULONGLONG g_startTick = 0;
FILE* g_logFile = nullptr;
std::wstring g_logPath;
std::wstring g_sessionId;

std::wstring formatTimestamp() {
    SYSTEMTIME now{};
    GetLocalTime(&now);
    wchar_t buffer[32]{};
    swprintf_s(buffer, L"%04u%02u%02u-%02u%02u%02u", now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute,
               now.wSecond);
    return buffer;
}

}  // namespace

void logStartSession() {
    g_startTick = GetTickCount64();
    g_sessionId = formatTimestamp() + L"-" + std::to_wstring(GetCurrentProcessId());
    wchar_t tempPath[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tempPath) == 0) return;
    g_logPath = std::wstring(tempPath) + L"zzz-cheat-" + g_sessionId + L".log";
    _wfopen_s(&g_logFile, g_logPath.c_str(), L"wb");  // 二进制写 UTF-8 字节，避免宽字符流的未定义行为
}

std::wstring logFilePath() { return g_logPath; }
std::wstring logSessionId() { return g_sessionId; }
ULONGLONG logElapsedMs() { return g_startTick == 0 ? 0 : GetTickCount64() - g_startTick; }

void logLine(const wchar_t* format, ...) {  // NOLINT(modernize-avoid-variadic-functions): 沿用 printf 风格
    wchar_t wideBuffer[2048]{};
    va_list args;
    va_start(args, format);
    vswprintf_s(wideBuffer, format, args);
    va_end(args);

    wchar_t stamped[2200]{};
    swprintf_s(stamped, L"[+%6llu ms] %s", logElapsedMs(), wideBuffer);

    char utf8Buffer[8192]{};
    const int length = WideCharToMultiByte(CP_UTF8, 0, stamped, -1, utf8Buffer, static_cast<int>(sizeof(utf8Buffer)) - 1,
                                           nullptr, nullptr);
    if (length > 0) {
        fwrite(utf8Buffer, 1, static_cast<size_t>(length - 1), stdout);
        if (g_logFile != nullptr) fwrite(utf8Buffer, 1, static_cast<size_t>(length - 1), g_logFile);
    }
    fputc('\n', stdout);
    fflush(stdout);
    if (g_logFile != nullptr) {
        fputc('\n', g_logFile);
        fflush(g_logFile);
    }
}