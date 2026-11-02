// 冒烟测试专用宿主：等待 test_payload.dll 被加载，把结果写成文件，不碰任何用户进程。
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdio>
#include <cstdlib>

namespace {

constexpr DWORD kPollMs = 50;

void writeText(const wchar_t* path, const wchar_t* text) {
    FILE* file = nullptr;
    if (_wfopen_s(&file, path, L"wb") != 0 || file == nullptr) return;
    const int bytes = WideCharToMultiByte(CP_UTF8, 0, text, -1, nullptr, 0, nullptr, nullptr);
    if (bytes > 1) {
        char* buffer = new char[static_cast<size_t>(bytes)];
        WideCharToMultiByte(CP_UTF8, 0, text, -1, buffer, bytes, nullptr, nullptr);
        fwrite(buffer, 1, static_cast<size_t>(bytes - 1), file);
        delete[] buffer;
    }
    fclose(file);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    const wchar_t* pidFile = nullptr;
    const wchar_t* resultFile = nullptr;
    DWORD timeoutMs = 20000;
    for (int i = 1; i < argc; ++i) {
        const wchar_t* key = argv[i];
        const bool hasValue = i + 1 < argc;
        if (wcscmp(key, L"--pidfile") == 0 && hasValue) {
            pidFile = argv[++i];
        } else if (wcscmp(key, L"--result") == 0 && hasValue) {
            resultFile = argv[++i];
        } else if (wcscmp(key, L"--timeout") == 0 && hasValue) {
            timeoutMs = static_cast<DWORD>(_wtoi(argv[++i]));
        }
    }

    wchar_t pidText[32]{};
    swprintf_s(pidText, L"%lu", GetCurrentProcessId());
    if (pidFile != nullptr) writeText(pidFile, pidText);

    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    bool loaded = false;
    while (GetTickCount64() < deadline) {
        if (GetModuleHandleW(L"test_payload.dll") != nullptr) {
            loaded = true;
            break;
        }
        Sleep(kPollMs);
    }
    if (resultFile != nullptr) writeText(resultFile, loaded ? L"loaded" : L"timeout");
    return loaded ? 0 : 3;
}