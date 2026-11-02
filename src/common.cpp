#define WIN32_LEAN_AND_MEAN
#include "common.h"

#include <tlhelp32.h>
#include <cstdarg>
#include <cstdio>

namespace {

ULONGLONG g_startTick = 0;
FILE* g_logFile = nullptr;
std::wstring g_logPath;

}  // namespace

void logInit(const wchar_t* logFileName) {
    g_startTick = GetTickCount64();
    wchar_t tempPath[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tempPath) == 0) return;
    g_logPath = std::wstring(tempPath) + logFileName;
    _wfopen_s(&g_logFile, g_logPath.c_str(), L"wb");  // 二进制写 UTF-8 字节，避免宽字符流的未定义行为
}

std::wstring logFilePath() { return g_logPath; }

void logLine(const wchar_t* format, ...) {
    wchar_t wideBuffer[2048]{};
    va_list args;
    va_start(args, format);
    vswprintf_s(wideBuffer, format, args);
    va_end(args);

    const ULONGLONG elapsed = g_startTick == 0 ? 0 : GetTickCount64() - g_startTick;
    wchar_t stamped[2200]{};
    swprintf_s(stamped, L"[+%6llu ms] %s", elapsed, wideBuffer);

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

std::wstring win32ErrorText(DWORD code) {
    wchar_t* buffer = nullptr;
    const DWORD length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0,
        reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::wstring text = (length != 0 && buffer != nullptr) ? std::wstring(buffer, length) : L"(未知错误)";
    if (buffer != nullptr) LocalFree(buffer);
    while (!text.empty() && (text.back() == L'\n' || text.back() == L'\r' || text.back() == L' ')) text.pop_back();
    return text;
}

std::wstring fileNameOf(const std::wstring& path) {
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

bool findLoadedModule(DWORD pid, const std::wstring& moduleName, ULONG_PTR& baseAddress) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    bool found = false;
    for (BOOL has = Module32FirstW(snapshot, &entry); has != FALSE; has = Module32NextW(snapshot, &entry)) {
        if (_wcsicmp(entry.szModule, moduleName.c_str()) == 0) {
            baseAddress = reinterpret_cast<ULONG_PTR>(entry.modBaseAddr);
            found = true;
            break;
        }
    }
    CloseHandle(snapshot);
    return found;
}

void UniqueHandle::reset(HANDLE handle) {
    if (handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE) CloseHandle(handle_);
    handle_ = handle;
}

HANDLE UniqueHandle::release() {
    HANDLE handle = handle_;
    handle_ = nullptr;
    return handle;
}
