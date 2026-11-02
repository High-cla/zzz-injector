#define WIN32_LEAN_AND_MEAN
#include "manual_map.h"
#include <tlhelp32.h>
#include <cstdint>
#include <cstring>
#include <vector>
#include "common.h"

namespace {

constexpr SIZE_T kMaxImageBytes = 256ull * 1024 * 1024;
constexpr SIZE_T kScratchSize = 0x2000;
constexpr SIZE_T kStringOffset = 0x100;
constexpr SIZE_T kStringCapacity = 0x1000;
constexpr SIZE_T kResultOffset = 0x20;
constexpr SIZE_T kStubOffset = 0x40;

std::wstring widen(const char* text) {
    if (text == nullptr) return std::wstring();
    const int length = MultiByteToWideChar(CP_ACP, 0, text, -1, nullptr, 0);
    if (length <= 1) return std::wstring();
    std::wstring wide(static_cast<size_t>(length - 1), L'\0');
    MultiByteToWideChar(CP_ACP, 0, text, -1, wide.data(), length);
    return wide;
}

bool readFileBytes(const std::wstring& path, std::vector<uint8_t>& bytes, std::wstring& failure) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        failure = L"打开 DLL 失败: " + win32ErrorText(GetLastError());
        return false;
    }
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file, &size) == FALSE || size.QuadPart <= 0 ||
        size.QuadPart > static_cast<LONGLONG>(kMaxImageBytes)) {
        failure = L"DLL 大小非法或超出上限";
        CloseHandle(file);
        return false;
    }
    bytes.resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const BOOL ok = ReadFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr);
    CloseHandle(file);
    if (ok == FALSE || read != bytes.size()) {
        failure = L"读取 DLL 内容失败";
        return false;
    }
    return true;
}

const IMAGE_NT_HEADERS64* parsePe64(const std::vector<uint8_t>& bytes) {
    if (bytes.size() < sizeof(IMAGE_DOS_HEADER)) return nullptr;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(bytes.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return nullptr;
    const size_t ntOffset = static_cast<size_t>(dos->e_lfanew);
    if (ntOffset + sizeof(IMAGE_NT_HEADERS64) > bytes.size()) return nullptr;
    const auto* headers = reinterpret_cast<const IMAGE_NT_HEADERS64*>(bytes.data() + ntOffset);
    if (headers->Signature != IMAGE_NT_SIGNATURE || headers->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        return nullptr;
    }
    return headers;
}

void pushBytes(std::vector<uint8_t>& out, std::initializer_list<uint8_t> values) {
    for (const uint8_t value : values) out.push_back(value);
}

void pushQword(std::vector<uint8_t>& out, uint64_t value) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((value >> (i * 8)) & 0xFF));
}

// 在目标进程内执行 function(arg1, arg2)，并把 64 位返回值读回。
// 用于取回 LoadLibraryA / GetProcAddress 的完整地址（CreateRemoteThread 的退出码只有 32 位）。
bool remoteInvoke(HANDLE process, void* scratch, ULONG_PTR function, ULONG_PTR arg1, ULONG_PTR arg2,
                  DWORD waitMs, ULONG_PTR& result, std::wstring& failure) {
    std::vector<uint8_t> stub;
    // mov rcx, arg1
    pushBytes(stub, {0x48, 0xB9});
    pushQword(stub, arg1);
    // mov rdx, arg2
    pushBytes(stub, {0x48, 0xBA});
    pushQword(stub, arg2);
    // mov rax, function
    pushBytes(stub, {0x48, 0xB8});
    pushQword(stub, function);
    // sub rsp, 0x28 ; call rax ; add rsp, 0x28
    pushBytes(stub, {0x48, 0x83, 0xEC, 0x28, 0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28});
    // mov rcx, resultSlot ; mov [rcx], rax
    pushBytes(stub, {0x48, 0xB9});
    pushQword(stub, reinterpret_cast<ULONG_PTR>(scratch) + kResultOffset);
    pushBytes(stub, {0x48, 0x89, 0x01});
    // xor eax, eax ; ret
    pushBytes(stub, {0x31, 0xC0, 0xC3});

    if (kStubOffset + stub.size() > kScratchSize) {
        failure = L"stub 超出 scratch 缓冲区";
        return false;
    }
    const ULONG_PTR zero = 0;
    if (WriteProcessMemory(process, static_cast<uint8_t*>(scratch) + kResultOffset, &zero, sizeof(zero), nullptr) == FALSE ||
        WriteProcessMemory(process, static_cast<uint8_t*>(scratch) + kStubOffset, stub.data(), stub.size(), nullptr) == FALSE) {
        failure = L"写入远程 stub 失败: " + win32ErrorText(GetLastError());
        return false;
    }
    HANDLE thread = CreateRemoteThread(
        process, nullptr, 0,
        reinterpret_cast<LPTHREAD_START_ROUTINE>(static_cast<uint8_t*>(scratch) + kStubOffset), nullptr, 0, nullptr);
    if (thread == nullptr) {
        failure = L"CreateRemoteThread 失败: " + win32ErrorText(GetLastError());
        return false;
    }
    const DWORD waitResult = WaitForSingleObject(thread, waitMs);
    CloseHandle(thread);
    if (waitResult != WAIT_OBJECT_0) {
        failure = L"远程调用超时";
        return false;
    }
    if (ReadProcessMemory(process, static_cast<uint8_t*>(scratch) + kResultOffset, &result, sizeof(result), nullptr) == FALSE) {
        failure = L"读取远程返回值失败: " + win32ErrorText(GetLastError());
        return false;
    }
    return true;
}

bool remoteLoadLibrary(HANDLE process, void* scratch, const char* moduleName, DWORD waitMs,
                       ULONG_PTR& handle, std::wstring& failure) {
    const SIZE_T length = std::strlen(moduleName) + 1;
    if (length > kStringCapacity) {
        failure = L"依赖名过长";
        return false;
    }
    const auto loadLibrary = reinterpret_cast<ULONG_PTR>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryA"));
    if (loadLibrary == 0) {
        failure = L"解析 LoadLibraryA 失败";
        return false;
    }
    if (WriteProcessMemory(process, static_cast<uint8_t*>(scratch) + kStringOffset, moduleName, length, nullptr) == FALSE) {
        failure = L"写入依赖名失败: " + win32ErrorText(GetLastError());
        return false;
    }
    if (!remoteInvoke(process, scratch, loadLibrary, reinterpret_cast<ULONG_PTR>(scratch) + kStringOffset, 0,
                      waitMs, handle, failure)) {
        return false;
    }
    if (handle == 0) {
        failure = L"目标进程加载依赖失败: " + widen(moduleName);
        return false;
    }
    return true;
}

bool remoteGetProcAddress(HANDLE process, void* scratch, ULONG_PTR module, const char* functionName,
                          DWORD waitMs, ULONG_PTR& address, std::wstring& failure) {
    const SIZE_T length = std::strlen(functionName) + 1;
    if (length > kStringCapacity) {
        failure = L"函数名过长";
        return false;
    }
    const auto getProcAddress = reinterpret_cast<ULONG_PTR>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetProcAddress"));
    if (getProcAddress == 0) {
        failure = L"解析 GetProcAddress 失败";
        return false;
    }
    if (WriteProcessMemory(process, static_cast<uint8_t*>(scratch) + kStringOffset, functionName, length, nullptr) == FALSE) {
        failure = L"写入函数名失败: " + win32ErrorText(GetLastError());
        return false;
    }
    return remoteInvoke(process, scratch, getProcAddress, module,
                        reinterpret_cast<ULONG_PTR>(scratch) + kStringOffset, waitMs, address, failure);
}

bool findModuleNameByBase(DWORD pid, ULONG_PTR base, std::wstring& moduleName) {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    bool found = false;
    for (BOOL has = Module32FirstW(snapshot, &entry); has != FALSE; has = Module32NextW(snapshot, &entry)) {
        if (reinterpret_cast<ULONG_PTR>(entry.modBaseAddr) == base) {
            moduleName = entry.szModule;
            found = true;
            break;
        }
    }
    CloseHandle(snapshot);
    return found;
}

DWORD protectionOf(DWORD characteristics) {
    const bool executable = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    const bool writable = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;
    if (executable && writable) return PAGE_EXECUTE_READWRITE;
    if (executable) return PAGE_EXECUTE_READ;
    if (writable) return PAGE_READWRITE;
    return PAGE_READONLY;
}

bool applyRelocations(std::vector<uint8_t>& image, const IMAGE_NT_HEADERS64& headers, ULONG_PTR delta,
                      std::wstring& failure) {
    if (delta == 0) return true;
    const auto& directory = headers.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (directory.VirtualAddress == 0 || directory.Size == 0) {
        failure = L"映像需要重定位但缺少 .reloc";
        return false;
    }
    if (static_cast<size_t>(directory.VirtualAddress) + directory.Size > image.size()) {
        failure = L"重定位目录越界";
        return false;
    }
    size_t processed = 0;
    while (processed + sizeof(IMAGE_BASE_RELOCATION) <= directory.Size) {
        auto* block = reinterpret_cast<IMAGE_BASE_RELOCATION*>(image.data() + directory.VirtualAddress + processed);
        if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
        const size_t count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        auto* entries = reinterpret_cast<WORD*>(reinterpret_cast<uint8_t*>(block) + sizeof(IMAGE_BASE_RELOCATION));
        for (size_t i = 0; i < count; ++i) {
            if ((entries[i] >> 12) != IMAGE_REL_BASED_DIR64) continue;
            const size_t offset = static_cast<size_t>(block->VirtualAddress) + (entries[i] & 0x0FFF);
            if (offset + sizeof(ULONG_PTR) > image.size()) {
                failure = L"重定位项越界";
                return false;
            }
            *reinterpret_cast<ULONG_PTR*>(image.data() + offset) += delta;
        }
        processed += block->SizeOfBlock;
    }
    return true;
}

bool resolveImports(std::vector<uint8_t>& image, const IMAGE_NT_HEADERS64& headers, HANDLE process, DWORD pid,
                    void* scratch, DWORD waitMs, std::wstring& failure) {
    const auto& directory = headers.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (directory.VirtualAddress == 0 || directory.Size == 0) return true;
    if (static_cast<size_t>(directory.VirtualAddress) + directory.Size > image.size()) {
        failure = L"导入目录越界";
        return false;
    }
    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image.data() + directory.VirtualAddress);
    for (; descriptor->Name != 0; ++descriptor) {
        const char* moduleName = reinterpret_cast<const char*>(image.data() + descriptor->Name);
        ULONG_PTR remoteHandle = 0;
        if (!remoteLoadLibrary(process, scratch, moduleName, waitMs, remoteHandle, failure)) return false;

        // 优先按“模块基址 + 本地 RVA”解析；API set 伪句柄没有真实基址时退回远程 GetProcAddress。
        ULONG_PTR remoteBase = 0;
        HMODULE localBase = nullptr;
        std::wstring realName;
        bool useRva = findModuleNameByBase(pid, remoteHandle, realName);
        if (useRva) {
            localBase = LoadLibraryW(realName.c_str());
            useRva = localBase != nullptr;
            remoteBase = remoteHandle;
        }

        auto* firstThunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(
            image.data() + (descriptor->FirstThunk != 0 ? descriptor->FirstThunk : descriptor->OriginalFirstThunk));
        const auto* originalThunk = reinterpret_cast<const IMAGE_THUNK_DATA64*>(image.data() + (
            descriptor->OriginalFirstThunk != 0 ? descriptor->OriginalFirstThunk : descriptor->FirstThunk));

        std::vector<IMAGE_THUNK_DATA64> entries;
        for (const auto* thunk = originalThunk; thunk->u1.AddressOfData != 0; ++thunk) entries.push_back(*thunk);

        for (size_t i = 0; i < entries.size(); ++i) {
            char functionName[256]{};
            bool byOrdinal = false;
            WORD ordinal = 0;
            if ((entries[i].u1.Ordinal & IMAGE_ORDINAL_FLAG64) != 0) {
                byOrdinal = true;
                ordinal = static_cast<WORD>(entries[i].u1.Ordinal & 0xFFFF);
            } else {
                const auto* byName = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(
                    image.data() + entries[i].u1.AddressOfData);
                strncpy_s(functionName, reinterpret_cast<const char*>(byName->Name), sizeof(functionName) - 1);
            }

            ULONG_PTR target = 0;
            if (useRva) {
                FARPROC localAddress = byOrdinal ? GetProcAddress(localBase, MAKEINTRESOURCEA(ordinal))
                                                 : GetProcAddress(localBase, functionName);
                if (localAddress != nullptr) {
                    target = remoteBase + (reinterpret_cast<ULONG_PTR>(localAddress) -
                                           reinterpret_cast<ULONG_PTR>(localBase));
                }
            }
            if (target == 0) {
                if (byOrdinal) {
                    failure = L"无法解析序号导入: " + widen(moduleName);
                    return false;
                }
                if (!remoteGetProcAddress(process, scratch, remoteHandle, functionName, waitMs, target, failure)) {
                    return false;
                }
                if (target == 0) {
                    failure = L"解析导入函数失败: " + widen(moduleName) + L"!" + widen(functionName);
                    return false;
                }
            }
            firstThunk[i].u1.Function = target;
        }
    }
    return true;
}

std::vector<uint8_t> buildDllMainStub(ULONG_PTR imageBase, ULONG_PTR entryPoint) {
    std::vector<uint8_t> stub;
    // mov rcx, imageBase
    pushBytes(stub, {0x48, 0xB9});
    pushQword(stub, imageBase);
    // mov edx, DLL_PROCESS_ATTACH
    pushBytes(stub, {0xBA, 0x01, 0x00, 0x00, 0x00});
    // xor r8d, r8d
    pushBytes(stub, {0x45, 0x31, 0xC0});
    // sub rsp, 0x28
    pushBytes(stub, {0x48, 0x83, 0xEC, 0x28});
    // mov rax, entryPoint ; call rax ; add rsp, 0x28 ; ret
    pushBytes(stub, {0x48, 0xB8});
    pushQword(stub, entryPoint);
    pushBytes(stub, {0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3});
    return stub;
}

}  // namespace

bool manualMapInject(HANDLE process, DWORD pid, const std::wstring& dllPath, DWORD waitMs,
                     std::wstring& failure) {
    std::vector<uint8_t> file;
    if (!readFileBytes(dllPath, file, failure)) return false;
    const IMAGE_NT_HEADERS64* headers = parsePe64(file);
    if (headers == nullptr) {
        failure = L"不是有效的 x64 PE 文件";
        return false;
    }
    const size_t imageSize = headers->OptionalHeader.SizeOfImage;
    logLine(L"  [manual] 映像大小 %zu 字节，分配远程内存...", imageSize);

    void* remoteImage = VirtualAllocEx(process, nullptr, imageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (remoteImage == nullptr) {
        failure = L"VirtualAllocEx(映像) 失败: " + win32ErrorText(GetLastError());
        return false;
    }
    void* scratch = VirtualAllocEx(process, nullptr, kScratchSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (scratch == nullptr) {
        failure = L"VirtualAllocEx(scratch) 失败: " + win32ErrorText(GetLastError());
        VirtualFreeEx(process, remoteImage, 0, MEM_RELEASE);
        return false;
    }

    std::vector<uint8_t> image(imageSize, 0);
    const size_t headerBytes = min(file.size(), static_cast<size_t>(headers->OptionalHeader.SizeOfHeaders));
    std::memcpy(image.data(), file.data(), headerBytes);
    const auto* section = IMAGE_FIRST_SECTION(headers);
    for (WORD i = 0; i < headers->FileHeader.NumberOfSections; ++i, ++section) {
        if (section->SizeOfRawData == 0) continue;
        const size_t destination = section->VirtualAddress;
        const size_t source = section->PointerToRawData;
        if (destination + section->SizeOfRawData > imageSize || source + section->SizeOfRawData > file.size()) {
            failure = L"节表越界，无法映射";
            VirtualFreeEx(process, scratch, 0, MEM_RELEASE);
            VirtualFreeEx(process, remoteImage, 0, MEM_RELEASE);
            return false;
        }
        std::memcpy(image.data() + destination, file.data() + source, section->SizeOfRawData);
    }

    const ULONG_PTR delta = reinterpret_cast<ULONG_PTR>(remoteImage) - headers->OptionalHeader.ImageBase;
    logLine(L"  [manual] 解析导入表...");
    if (!applyRelocations(image, *headers, delta, failure) ||
        !resolveImports(image, *headers, process, pid, scratch, waitMs, failure)) {
        VirtualFreeEx(process, scratch, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteImage, 0, MEM_RELEASE);
        return false;
    }

    SIZE_T written = 0;
    if (WriteProcessMemory(process, remoteImage, image.data(), imageSize, &written) == FALSE ||
        written != imageSize) {
        failure = L"WriteProcessMemory(映像) 失败: " + win32ErrorText(GetLastError());
        VirtualFreeEx(process, scratch, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteImage, 0, MEM_RELEASE);
        return false;
    }

    section = IMAGE_FIRST_SECTION(headers);
    for (WORD i = 0; i < headers->FileHeader.NumberOfSections; ++i, ++section) {
        DWORD previous = 0;
        VirtualProtectEx(process, static_cast<uint8_t*>(remoteImage) + section->VirtualAddress,
                         section->Misc.VirtualSize, protectionOf(section->Characteristics), &previous);
    }

    const ULONG_PTR imageBase = reinterpret_cast<ULONG_PTR>(remoteImage);
    const ULONG_PTR entryPoint = imageBase + headers->OptionalHeader.AddressOfEntryPoint;
    const std::vector<uint8_t> stub = buildDllMainStub(imageBase, entryPoint);
    if (WriteProcessMemory(process, scratch, stub.data(), stub.size(), nullptr) == FALSE) {
        failure = L"写入 DllMain stub 失败: " + win32ErrorText(GetLastError());
        VirtualFreeEx(process, scratch, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteImage, 0, MEM_RELEASE);
        return false;
    }

    logLine(L"  [manual] 调用 DllMain (映像 0x%llX, 入口 0x%llX)...",
            static_cast<unsigned long long>(imageBase), static_cast<unsigned long long>(entryPoint));
    HANDLE thread = CreateRemoteThread(process, nullptr, 0,
                                       reinterpret_cast<LPTHREAD_START_ROUTINE>(scratch), nullptr, 0, nullptr);
    if (thread == nullptr) {
        failure = L"CreateRemoteThread(DllMain) 失败: " + win32ErrorText(GetLastError());
        VirtualFreeEx(process, scratch, 0, MEM_RELEASE);
        VirtualFreeEx(process, remoteImage, 0, MEM_RELEASE);
        return false;
    }
    const DWORD waitResult = WaitForSingleObject(thread, waitMs);
    DWORD exitCode = 0;
    GetExitCodeThread(thread, &exitCode);
    CloseHandle(thread);
    VirtualFreeEx(process, scratch, 0, MEM_RELEASE);
    if (waitResult != WAIT_OBJECT_0) {
        failure = L"DllMain 调用超时（可能卡死），映像保留在 0x" +
                  win32ErrorText(0).substr(0, 0) + std::to_wstring(imageBase);
        return false;
    }
    if (exitCode == 0) {
        failure = L"DllMain 返回 FALSE（初始化被放弃）";
        return false;
    }
    logLine(L"  [manual] DllMain 返回 0x%08lX，映像基址 0x%llX（不在模块列表，属正常）", exitCode,
            static_cast<unsigned long long>(imageBase));
    return true;
}
