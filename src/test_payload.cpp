// test_payload.cpp — 端到端验证用的无害 DLL：DllMain 追加一行到 %TEMP%\zzz-injector-test.log
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cwchar>

namespace {

constexpr wchar_t kLogName[] = L"zzz-injector-test.log";

void appendLog(const wchar_t* text) {
    wchar_t tempPath[MAX_PATH]{};
    if (GetTempPathW(MAX_PATH, tempPath) == 0) return;
    wchar_t fullPath[MAX_PATH * 2]{};
    swprintf_s(fullPath, L"%s%s", tempPath, kLogName);
    HANDLE file = CreateFileW(fullPath, FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(file, text, static_cast<DWORD>(wcslen(text) * sizeof(wchar_t)), &written, nullptr);
    CloseHandle(file);
}

}  // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(instance);
        wchar_t line[96]{};
        swprintf_s(line, L"payload attached pid=%lu\r\n", GetCurrentProcessId());
        appendLog(line);
    }
    return TRUE;
}
