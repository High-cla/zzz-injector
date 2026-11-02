#pragma once
#include <windows.h>
#include <string>

// 用 NtCreateSection + NtMapViewOfSection 在目标进程里开一块内存。
// 反作弊驱动拦的是 VirtualAllocEx 这类"分配-写入-建线程"路径，
// section 映射是另一条链（原 Launcher.exe 也走这条）。
struct RemoteRegion {
    HANDLE section = nullptr;
    void* base = nullptr;
    SIZE_T size = 0;
};

bool allocateRemoteRegion(HANDLE process, SIZE_T size, DWORD protection, RemoteRegion& region,
                          std::wstring& failure);

// 通过本地视图写入：同一 section 的物理页共享，目标进程立即可见。
bool writeRemoteRegion(const RemoteRegion& region, SIZE_T offset, const void* data, SIZE_T bytes,
                       std::wstring& failure);

// 只释放句柄（目标进程的映射仍保留，映像需要留在那里）。
void closeRemoteRegion(RemoteRegion& region);

// 解除目标进程映射 + 关闭句柄：只对“临时数据”（如路径字符串）使用。
void freeRemoteRegion(HANDLE process, RemoteRegion& region);

// 作用域守卫：离开作用域时自动 freeRemoteRegion（含异常/提前返回路径）。
class RemoteRegionScope {
public:
    RemoteRegionScope(HANDLE process, RemoteRegion region) : process_(process), region_(region) {}
    ~RemoteRegionScope() { freeRemoteRegion(process_, region_); }
    RemoteRegionScope(const RemoteRegionScope&) = delete;
    RemoteRegionScope& operator=(const RemoteRegionScope&) = delete;

    void* base() const { return region_.base; }

private:
    HANDLE process_;
    RemoteRegion region_;
};
