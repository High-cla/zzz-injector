#pragma once
#include <windows.h>
#include <string>

// ---- 日志：带相对时间戳（毫秒），同时落盘到 %TEMP%\zzz-cheat.log ----
void logInit(const wchar_t* logFileName);
void logLine(const wchar_t* format, ...);
std::wstring logFilePath();

// ---- Win32 辅助 ----
std::wstring win32ErrorText(DWORD code);
std::wstring fileNameOf(const std::wstring& path);
bool findLoadedModule(DWORD pid, const std::wstring& moduleName, ULONG_PTR& baseAddress);

// ---- RAII 句柄：唯一所有者语义，析构即关闭 ----
class UniqueHandle {
public:
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE handle) : handle_(handle) {}
    ~UniqueHandle() { reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept : handle_(other.release()) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) reset(other.release());
        return *this;
    }

    HANDLE get() const { return handle_; }
    explicit operator bool() const { return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE; }
    HANDLE* put() {
        reset();
        return &handle_;
    }
    void reset(HANDLE handle = nullptr);
    HANDLE release();

private:
    HANDLE handle_ = nullptr;
};
