// local_image.cpp — 本进程手工映射（不经过 LoadLibrary，不进 PEB 模块链表，不产生模块记录）
#include "local_image.h"

#include <windows.h>
#include <string>
#include <vector>

namespace {

struct SectionInfo {
    DWORD virtualAddress;
    DWORD virtualSize;
    DWORD rawOffset;
    DWORD rawSize;
    DWORD characteristics;
};

bool readFileBytes(const std::wstring& path, std::vector<BYTE>& out) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file, &size) == FALSE || size.QuadPart <= 0 || size.QuadPart > (64LL << 20)) {
        CloseHandle(file);
        return false;
    }
    out.resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const BOOL ok = ReadFile(file, out.data(), static_cast<DWORD>(out.size()), &read, nullptr);
    CloseHandle(file);
    return ok != FALSE && read == out.size();
}

bool applyRelocations(BYTE* image, ULONG_PTR delta) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (directory.Size == 0) return delta == 0;
    BYTE* cursor = image + directory.VirtualAddress;
    BYTE* end = cursor + directory.Size;
    while (cursor + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        const auto* block = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(cursor);
        if (block->SizeOfBlock == 0) break;
        const DWORD count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        const auto* entries = reinterpret_cast<const WORD*>(cursor + sizeof(IMAGE_BASE_RELOCATION));
        for (DWORD i = 0; i < count; ++i) {
            const WORD type = entries[i] >> 12;
            const WORD offset = entries[i] & 0x0FFF;
            auto* target = reinterpret_cast<ULONG_PTR*>(image + block->VirtualAddress + offset);
            if (type == IMAGE_REL_BASED_DIR64) *target += delta;
            else if (type == IMAGE_REL_BASED_HIGHLOW) *reinterpret_cast<DWORD*>(target) += static_cast<DWORD>(delta);
            else if (type != IMAGE_REL_BASED_ABSOLUTE) return false;
        }
        cursor += block->SizeOfBlock;
    }
    return true;
}

bool resolveImports(BYTE* image) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (directory.Size == 0) return true;
    auto* descriptor = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(image + directory.VirtualAddress);
    for (; descriptor->Name != 0; ++descriptor) {
        const char* moduleName = reinterpret_cast<const char*>(image + descriptor->Name);
        HMODULE module = LoadLibraryA(moduleName);
        if (module == nullptr) return false;
        auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(image + descriptor->FirstThunk);
        auto* nameThunk = descriptor->OriginalFirstThunk != 0
                              ? reinterpret_cast<IMAGE_THUNK_DATA64*>(image + descriptor->OriginalFirstThunk)
                              : thunk;
        for (; nameThunk->u1.AddressOfData != 0; ++thunk, ++nameThunk) {
            if ((nameThunk->u1.Ordinal & IMAGE_ORDINAL_FLAG64) != 0) {
                const WORD ordinal = static_cast<WORD>(nameThunk->u1.Ordinal & 0xFFFF);
                thunk->u1.Function = reinterpret_cast<ULONG_PTR>(GetProcAddress(module, reinterpret_cast<LPCSTR>(ordinal)));
            } else {
                const auto* import = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(image + nameThunk->u1.AddressOfData);
                thunk->u1.Function = reinterpret_cast<ULONG_PTR>(GetProcAddress(module, import->Name));
            }
            if (thunk->u1.Function == 0) return false;
        }
    }
    return true;
}

// 正确的 TLS 处理：分配 TLS 索引、把模板数据复制到当前线程的 TLS 块，再跑回调。
// 少了这一步，DLL 里任何 __declspec(thread) 变量一访问就会崩（上次手工映射闪退的主因）。
void setupTls(BYTE* image, ULONG_PTR base) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (directory.Size == 0) return;
    auto* tls = reinterpret_cast<IMAGE_TLS_DIRECTORY64*>(image + directory.VirtualAddress);

    const DWORD index = TlsAlloc();
    if (index == TLS_OUT_OF_INDEXES) return;
    if (tls->AddressOfIndex != 0) {
        const ULONG_PTR indexAddress =
            static_cast<ULONG_PTR>(tls->AddressOfIndex) - base + reinterpret_cast<ULONG_PTR>(image);
        *reinterpret_cast<DWORD*>(indexAddress) = index;
    }

    const SIZE_T rawSize = static_cast<SIZE_T>(tls->EndAddressOfRawData - tls->StartAddressOfRawData);
    const SIZE_T blockSize = rawSize + static_cast<SIZE_T>(tls->SizeOfZeroFill);
    if (blockSize == 0) return;
    auto* block = static_cast<BYTE*>(calloc(1, blockSize));
    if (block == nullptr) return;
    if (rawSize > 0) {
        const void* templateData = reinterpret_cast<const void*>(static_cast<ULONG_PTR>(tls->StartAddressOfRawData));
        memcpy(block, templateData, rawSize);
    }
    TlsSetValue(index, block);
}

void runTlsCallbacks(BYTE* image, ULONG_PTR base) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (directory.Size == 0) return;
    auto* tls = reinterpret_cast<IMAGE_TLS_DIRECTORY64*>(image + directory.VirtualAddress);
    if (tls->AddressOfCallBacks == 0) return;
    auto* callbacks = reinterpret_cast<PIMAGE_TLS_CALLBACK*>(tls->AddressOfCallBacks - base + image);
    for (; callbacks != nullptr && *callbacks != nullptr; ++callbacks) {
        (*callbacks)(reinterpret_cast<PVOID>(base), DLL_PROCESS_ATTACH, nullptr);
    }
}

bool protectSections(BYTE* image) {
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const auto* sectionHeaders = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        reinterpret_cast<const BYTE*>(&nt->OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const IMAGE_SECTION_HEADER& section = sectionHeaders[i];
        DWORD protection = PAGE_READONLY;
        if ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0 && (section.Characteristics & IMAGE_SCN_MEM_WRITE) != 0) {
            protection = PAGE_EXECUTE_READWRITE;
        } else if ((section.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            protection = PAGE_EXECUTE_READ;
        } else if ((section.Characteristics & IMAGE_SCN_MEM_WRITE) != 0) {
            protection = PAGE_READWRITE;
        }
        DWORD old = 0;
        if (VirtualProtect(image + section.VirtualAddress, section.Misc.VirtualSize, protection, &old) == FALSE) {
            return false;
        }
    }
    return true;
}

}  // namespace

void* mapImageLocally(const std::wstring& path, std::wstring& failure) {
    std::vector<BYTE> fileBytes;
    if (!readFileBytes(path, fileBytes)) {
        failure = L"读取文件失败";
        return nullptr;
    }
    if (fileBytes.size() < sizeof(IMAGE_DOS_HEADER)) {
        failure = L"文件过小";
        return nullptr;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(fileBytes.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        failure = L"不是有效的 PE 文件";
        return nullptr;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(fileBytes.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        failure = L"不是 x64 PE";
        return nullptr;
    }
    const SIZE_T imageSize = nt->OptionalHeader.SizeOfImage;
    auto* preferred = reinterpret_cast<BYTE*>(nt->OptionalHeader.ImageBase);
    BYTE* image = static_cast<BYTE*>(VirtualAlloc(preferred, imageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    if (image == nullptr) {
        image = static_cast<BYTE*>(VirtualAlloc(nullptr, imageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    }
    if (image == nullptr) {
        failure = L"VirtualAlloc(映像) 失败";
        return nullptr;
    }
    memcpy(image, fileBytes.data(), nt->OptionalHeader.SizeOfHeaders);
    const auto* sectionHeaders = reinterpret_cast<const IMAGE_SECTION_HEADER*>(
        reinterpret_cast<const BYTE*>(&nt->OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const IMAGE_SECTION_HEADER& section = sectionHeaders[i];
        if (section.SizeOfRawData == 0) continue;
        const SIZE_T copySize = section.SizeOfRawData < section.Misc.VirtualSize ? section.SizeOfRawData
                                                                                : section.Misc.VirtualSize;
        if (section.PointerToRawData + copySize > fileBytes.size()) {
            failure = L"节数据越界";
            VirtualFree(image, 0, MEM_RELEASE);
            return nullptr;
        }
        memcpy(image + section.VirtualAddress, fileBytes.data() + section.PointerToRawData, copySize);
    }
    const ULONG_PTR delta = reinterpret_cast<ULONG_PTR>(image) - reinterpret_cast<ULONG_PTR>(preferred);
    if (delta != 0 && !applyRelocations(image, delta)) {
        failure = L"重定位失败（映像要求固定基址）";
        VirtualFree(image, 0, MEM_RELEASE);
        return nullptr;
    }
    if (!resolveImports(image)) {
        failure = L"导入表解析失败";
        VirtualFree(image, 0, MEM_RELEASE);
        return nullptr;
    }
    setupTls(image, reinterpret_cast<ULONG_PTR>(image));
    runTlsCallbacks(image, reinterpret_cast<ULONG_PTR>(image));
    if (!protectSections(image)) {
        failure = L"节保护设置失败";
        VirtualFree(image, 0, MEM_RELEASE);
        return nullptr;
    }
    using DllMainFn = BOOL(WINAPI*)(HMODULE, DWORD, LPVOID);
    const auto entry = reinterpret_cast<DllMainFn>(image + nt->OptionalHeader.AddressOfEntryPoint);
    const BOOL result = entry(reinterpret_cast<HMODULE>(image), DLL_PROCESS_ATTACH, nullptr);
    if (result == FALSE) {
        failure = L"DllMain 返回 FALSE";
        return image;  // 映像已映射，保留供排查
    }
    return image;
}
