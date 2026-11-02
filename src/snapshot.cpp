#define WIN32_LEAN_AND_MEAN
#include "snapshot.h"

#include <cstring>
#include <vector>

#include "logging.h"
#include "module_query.h"
#include "platform.h"

namespace {

constexpr char kSnapshotMagic[8] = {'Z', 'Z', 'Z', 'S', 'N', 'A', 'P', '1'};
constexpr DWORD kSnapshotVersion = 1;
constexpr DWORD kBlockBytes = 64 * 1024;
constexpr DWORD kMaxImageBytes = 512u * 1024u * 1024u;  // 越界即视为异常模块，直接拒绝
constexpr SIZE_T kPeHeaderBytes = 0x1000;

#pragma pack(push, 1)
struct SnapshotHeader {
    char magic[8];
    DWORD version;
    DWORD blockSize;
    ULONGLONG imageBase;
    DWORD imageSize;
    DWORD blockCount;
    DWORD pid;
    DWORD reserved;
};

struct BlockHeader {
    DWORD rva;
    DWORD size;  // 0 表示该块读取失败，后面没有数据
};
#pragma pack(pop)

bool writeAll(HANDLE file, const void* data, DWORD bytes) {
    const BYTE* cursor = static_cast<const BYTE*>(data);
    DWORD remaining = bytes;
    while (remaining > 0) {
        DWORD written = 0;
        if (WriteFile(file, cursor, remaining, &written, nullptr) == FALSE || written == 0) return false;
        cursor += written;
        remaining -= written;
    }
    return true;
}

bool readImageSize(HANDLE process, ULONG_PTR baseAddress, DWORD& imageSize) {
    std::vector<BYTE> header(kPeHeaderBytes);
    SIZE_T read = 0;
    if (ReadProcessMemory(process, reinterpret_cast<LPCVOID>(baseAddress), header.data(), kPeHeaderBytes, &read) ==
        FALSE) {
        return false;
    }
    if (read < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(header.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < 0) return false;
    const SIZE_T ntOffset = static_cast<SIZE_T>(dos->e_lfanew);
    if (ntOffset + sizeof(IMAGE_NT_HEADERS64) > read) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(header.data() + ntOffset);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    imageSize = nt->OptionalHeader.SizeOfImage;
    return imageSize != 0;
}

}  // namespace

bool snapshotModule(HANDLE process, DWORD pid, const std::wstring& moduleName, const std::wstring& outPath,
                    std::wstring& failure) {
    const ModuleProbe probe = probeModules(pid);
    ULONG_PTR baseAddress = 0;
    if (!findModuleInProbe(probe, moduleName, baseAddress)) {
        failure = L"模块枚举未找到 " + moduleName;
        return false;
    }
    DWORD imageSize = 0;
    if (!readImageSize(process, baseAddress, imageSize)) {
        failure = L"读取模块 PE 头失败: " + win32ErrorText(GetLastError());
        return false;
    }
    if (imageSize > kMaxImageBytes) {
        failure = L"模块映像大小异常: " + std::to_wstring(imageSize);
        return false;
    }

    HANDLE file =
        CreateFileW(outPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        failure = L"创建快照文件失败: " + win32ErrorText(GetLastError());
        return false;
    }

    const DWORD blockCount = (imageSize + kBlockBytes - 1) / kBlockBytes;
    SnapshotHeader header{};
    std::memcpy(header.magic, kSnapshotMagic, sizeof(header.magic));
    header.version = kSnapshotVersion;
    header.blockSize = kBlockBytes;
    header.imageBase = static_cast<ULONGLONG>(baseAddress);
    header.imageSize = imageSize;
    header.blockCount = blockCount;
    header.pid = pid;

    std::vector<BYTE> buffer(kBlockBytes);
    DWORD captured = 0;
    DWORD missing = 0;
    bool ok = writeAll(file, &header, sizeof(header));
    for (DWORD index = 0; ok && index < blockCount; ++index) {
        const DWORD rva = index * kBlockBytes;
        const DWORD size = (imageSize - rva) < kBlockBytes ? (imageSize - rva) : kBlockBytes;
        SIZE_T read = 0;
        const BOOL got =
            ReadProcessMemory(process, reinterpret_cast<LPCVOID>(baseAddress + rva), buffer.data(), size, &read);
        BlockHeader block{rva, (got != FALSE && read == size) ? size : 0};
        if (block.size == 0) {
            ++missing;
        } else {
            ++captured;
        }
        ok = writeAll(file, &block, sizeof(block));
        if (ok && block.size != 0) ok = writeAll(file, buffer.data(), block.size);
    }
    CloseHandle(file);
    if (!ok) {
        failure = L"写入快照文件失败（磁盘空间？）";
        return false;
    }
    logLine(L"[*] 运行期快照: %s（%s @ 0x%llX，%lu 块，成功 %lu，失败 %lu）", outPath.c_str(), moduleName.c_str(),
            static_cast<unsigned long long>(baseAddress), blockCount, captured, missing);
    return true;
}
