#define WIN32_LEAN_AND_MEAN
#include "platform.h"

#include <tlhelp32.h>

#include "common.h"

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

DWORD findProcessId(const std::wstring& processName) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    DWORD pid = 0;
    for (BOOL has = Process32FirstW(snapshot, &entry); has != FALSE; has = Process32NextW(snapshot, &entry)) {
        if (_wcsicmp(entry.szExeFile, processName.c_str()) == 0) {
            pid = entry.th32ProcessID;
            break;
        }
    }
    CloseHandle(snapshot);
    return pid;
}

bool isTarget32Bit(HANDLE process, bool& is32Bit) {
    using IsWow64Process2Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
    const auto isWow64Process2 =
        reinterpret_cast<IsWow64Process2Fn>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"));
    if (isWow64Process2 != nullptr) {
        USHORT processMachine = 0;
        USHORT nativeMachine = 0;
        if (isWow64Process2(process, &processMachine, &nativeMachine) != FALSE) {
            is32Bit = processMachine == IMAGE_FILE_MACHINE_I386;
            return true;
        }
    }
    BOOL wow64 = FALSE;
    if (IsWow64Process(process, &wow64) == FALSE) return false;
    is32Bit = wow64 != FALSE;
    return true;
}

bool fileExists(const std::wstring& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool readImageMachine(const std::wstring& path, WORD& machine) {
    UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                  FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file) return false;
    IMAGE_DOS_HEADER dos{};
    DWORD read = 0;
    bool ok = ReadFile(file.get(), &dos, sizeof(dos), &read, nullptr) != FALSE && read == sizeof(dos) &&
              dos.e_magic == IMAGE_DOS_SIGNATURE;
    if (!ok) return false;
    LARGE_INTEGER offset{};
    offset.QuadPart = dos.e_lfanew;
    if (SetFilePointerEx(file.get(), offset, nullptr, FILE_BEGIN) == FALSE) return false;
    IMAGE_NT_HEADERS64 headers{};
    ok = ReadFile(file.get(), &headers, sizeof(headers), &read, nullptr) != FALSE &&
         read >= sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) && headers.Signature == 0x00004550;  // PE\0\0
    if (!ok) return false;
    machine = headers.FileHeader.Machine;
    return true;
}

std::wstring executableDirectory() {
    wchar_t buffer[MAX_PATH * 4]{};
    const DWORD length = GetModuleFileNameW(nullptr, buffer, ARRAYSIZE(buffer));
    const std::wstring path(buffer, length);
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

std::wstring joinPath(const std::wstring& directory, const wchar_t* name) {
    return directory.empty() ? std::wstring(name) : directory + L"\\" + name;
}

bool isElevated() {
    UniqueHandle token;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, token.put()) == FALSE) return false;
    TOKEN_ELEVATION elevation{};
    DWORD size = sizeof(elevation);
    return GetTokenInformation(token.get(), TokenElevation, &elevation, size, &size) != FALSE &&
           elevation.TokenIsElevated != 0;
}

bool enableDebugPrivilege() {
    UniqueHandle token;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, token.put()) == FALSE)
        return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid) != FALSE) {
        TOKEN_PRIVILEGES privileges{};
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        ok = AdjustTokenPrivileges(token.get(), FALSE, &privileges, sizeof(privileges), nullptr, nullptr) != FALSE &&
             GetLastError() == ERROR_SUCCESS;
    }
    return ok;
}

std::wstring commandTail() {
    const wchar_t* line = GetCommandLineW();
    if (line == nullptr) return std::wstring();
    if (*line == L'"') {
        const wchar_t* closing = wcschr(line + 1, L'"');
        if (closing != nullptr) return std::wstring(closing + 1);
    }
    const wchar_t* space = wcschr(line, L' ');
    return space == nullptr ? std::wstring() : std::wstring(space + 1);
}