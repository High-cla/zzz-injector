#include "remote_region.h"

#include "common.h"

namespace {

using NtCreateSectionFn = LONG(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, PLARGE_INTEGER, ULONG, ULONG, HANDLE);
using NtMapViewOfSectionFn = LONG(NTAPI*)(HANDLE, HANDLE, PVOID*, ULONG_PTR, SIZE_T, PLARGE_INTEGER, PSIZE_T, ULONG,
                                          ULONG, ULONG);
using NtUnmapViewOfSectionFn = LONG(NTAPI*)(HANDLE, PVOID);

constexpr ACCESS_MASK kSectionAllAccess = 0xF001F;
constexpr ULONG kSecCommit = 0x08000000;
constexpr ULONG kViewShare = 1;   // 原 Launcher 用的是 ViewShare(1)，不是 ViewUnmap(2)

struct NtApi {
    NtCreateSectionFn createSection = nullptr;
    NtMapViewOfSectionFn mapView = nullptr;
    NtUnmapViewOfSectionFn unmapView = nullptr;
};

const NtApi& ntApi() {
    static NtApi api = [] {
        NtApi resolved;
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll == nullptr) ntdll = LoadLibraryW(L"ntdll.dll");
        if (ntdll != nullptr) {
            resolved.createSection = reinterpret_cast<NtCreateSectionFn>(GetProcAddress(ntdll, "NtCreateSection"));
            resolved.mapView = reinterpret_cast<NtMapViewOfSectionFn>(GetProcAddress(ntdll, "NtMapViewOfSection"));
            resolved.unmapView = reinterpret_cast<NtUnmapViewOfSectionFn>(GetProcAddress(ntdll, "NtUnmapViewOfSection"));
        }
        return resolved;
    }();
    return api;
}

}  // namespace

bool allocateRemoteRegion(HANDLE process, SIZE_T size, DWORD protection, RemoteRegion& region,
                          std::wstring& failure) {
    const NtApi& api = ntApi();
    if (api.createSection == nullptr || api.mapView == nullptr || api.unmapView == nullptr) {
        failure = L"无法解析 ntdll 的 section API";
        return false;
    }
    LARGE_INTEGER maximumSize{};
    maximumSize.QuadPart = static_cast<LONGLONG>(size);
    HANDLE section = nullptr;
    const LONG createStatus =
        api.createSection(&section, kSectionAllAccess, nullptr, &maximumSize, PAGE_EXECUTE_READWRITE, kSecCommit, nullptr);
    if (createStatus < 0) {
        failure = L"NtCreateSection 失败: NTSTATUS=0x" + std::to_wstring(createStatus);
        return false;
    }
    void* remoteBase = nullptr;
    SIZE_T viewSize = size;
    const LONG mapStatus = api.mapView(section, process, &remoteBase, 0, 0, nullptr, &viewSize, kViewShare, 0,
                                       protection);
    if (mapStatus < 0 || remoteBase == nullptr) {
        failure = L"NtMapViewOfSection 失败: NTSTATUS=0x" + std::to_wstring(mapStatus);
        CloseHandle(section);
        return false;
    }
    region.section = section;
    region.base = remoteBase;
    region.size = size;
    return true;
}

bool writeRemoteRegion(const RemoteRegion& region, SIZE_T offset, const void* data, SIZE_T bytes,
                       std::wstring& failure) {
    const NtApi& api = ntApi();
    if (region.section == nullptr || offset + bytes > region.size) {
        failure = L"写入越界或 section 无效";
        return false;
    }
    void* localBase = nullptr;
    SIZE_T viewSize = region.size;
    const LONG mapStatus =
        api.mapView(region.section, GetCurrentProcess(), &localBase, 0, 0, nullptr, &viewSize, kViewShare, 0,
                    PAGE_READWRITE);
    if (mapStatus < 0 || localBase == nullptr) {
        failure = L"本地映射失败: NTSTATUS=0x" + std::to_wstring(mapStatus);
        return false;
    }
    memcpy(static_cast<uint8_t*>(localBase) + offset, data, bytes);
    api.unmapView(GetCurrentProcess(), localBase);
    return true;
}

void freeRemoteRegion(HANDLE process, RemoteRegion& region) {
    const NtApi& api = ntApi();
    if (region.base != nullptr && api.unmapView != nullptr) {
        api.unmapView(process, region.base);
        region.base = nullptr;
    }
    closeRemoteRegion(region);
}

void closeRemoteRegion(RemoteRegion& region) {
    if (region.section != nullptr) {
        CloseHandle(region.section);
        region.section = nullptr;
    }
}
