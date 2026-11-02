#define WIN32_LEAN_AND_MEAN
#include "metrics.h"

#include <cstdio>

namespace {

constexpr size_t kMaxStages = 12;

struct Stage {
    const char* name = nullptr;
    unsigned long long us = 0;
};

// GetTickCount64 的粒度是 15.6 ms，量不出毫秒级注入延迟 → 用 QPC（微秒）。
LARGE_INTEGER g_frequency{};
LARGE_INTEGER g_start{};
Stage g_stages[kMaxStages];
size_t g_stageCount = 0;
const char* g_scenario = "single";
bool g_success = false;

bool clockReady() {
    if (g_frequency.QuadPart != 0) return true;
    return QueryPerformanceFrequency(&g_frequency) != FALSE && g_frequency.QuadPart != 0;
}

unsigned long long elapsedUs() {
    if (g_start.QuadPart == 0 || !clockReady()) return 0;
    LARGE_INTEGER now{};
    if (QueryPerformanceCounter(&now) == FALSE) return 0;
    return static_cast<unsigned long long>((now.QuadPart - g_start.QuadPart) * 1000000 / g_frequency.QuadPart);
}

}  // namespace

namespace metrics {

void begin() {
    if (!clockReady()) return;
    QueryPerformanceCounter(&g_start);
    g_stageCount = 0;
}

void mark(const char* stage) {
    if (g_start.QuadPart == 0 || stage == nullptr) return;
    for (size_t i = 0; i < g_stageCount; ++i) {
        if (g_stages[i].name == stage) return;  // 同名保留第一次
    }
    if (g_stageCount == kMaxStages) return;
    g_stages[g_stageCount].name = stage;
    g_stages[g_stageCount].us = elapsedUs();
    ++g_stageCount;
}

void setScenario(const char* name) { g_scenario = name == nullptr ? "single" : name; }
void setResult(bool success) { g_success = success; }

void write(const wchar_t* path) {
    if (path == nullptr || path[0] == L'\0') return;
    FILE* file = nullptr;
    if (_wfopen_s(&file, path, L"ab") != 0 || file == nullptr) return;

    FILETIME created{}, exited{}, kernel{}, user{};
    const bool haveCpu = GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user) != FALSE;
    const auto toMs = [](const FILETIME& ft) -> unsigned long long {
        ULARGE_INTEGER value{};
        value.LowPart = ft.dwLowDateTime;
        value.HighPart = ft.dwHighDateTime;
        return value.QuadPart / 10000ull;
    };

    fprintf(file, "{\"scenario\":\"%s\",\"success\":%s,\"total_us\":%llu", g_scenario,
            g_success ? "true" : "false", elapsedUs());
    if (haveCpu) {
        fprintf(file, ",\"cpu_user_ms\":%llu,\"cpu_kernel_ms\":%llu", toMs(user), toMs(kernel));
    }
    fprintf(file, ",\"stages\":{");
    for (size_t i = 0; i < g_stageCount; ++i) {
        fprintf(file, "%s\"%s\":%llu", i == 0 ? "" : ",", g_stages[i].name, g_stages[i].us);
    }
    fprintf(file, "}}\n");
    fclose(file);
}

}  // namespace metrics