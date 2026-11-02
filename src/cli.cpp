#define WIN32_LEAN_AND_MEAN
#include "cli.h"

#include <cstdint>
#include <cwchar>

#include "logging.h"

namespace {

// 严格解析：整串必须是正整数，避免 --wait 12abc 被当成 12。
bool parsePositiveDword(const std::wstring& text, DWORD& value) {
    if (text.empty() || text.size() > 10) return false;
    wchar_t* end = nullptr;
    const unsigned long long parsed = wcstoull(text.c_str(), &end, 10);
    if (end == nullptr || *end != L'\0' || parsed == 0 || parsed > 0xFFFFFFFFULL) return false;
    value = static_cast<DWORD>(parsed);
    return true;
}

enum class ApplyResult : std::uint8_t { Ok, Help, Error };

// 表驱动解析：每个参数一个处理函数，新增参数只加一行表项。
struct ParseContext {
    int index = 0;
    int argc = 0;
    wchar_t** argv = nullptr;
    Options* options = nullptr;
    std::wstring error;
};

ApplyResult takeValue(ParseContext& ctx, const std::wstring& key, std::wstring& value) {
    if (ctx.index + 1 >= ctx.argc) {
        ctx.error = L"参数缺少取值: " + key;
        return ApplyResult::Error;
    }
    value = ctx.argv[++ctx.index];
    return ApplyResult::Ok;
}

ApplyResult setProcess(ParseContext& ctx) {
    return takeValue(ctx, ctx.argv[ctx.index], ctx.options->processName);
}
ApplyResult setDll(ParseContext& ctx) {
    return takeValue(ctx, ctx.argv[ctx.index], ctx.options->dllPath);
}
ApplyResult setPid(ParseContext& ctx) {
    std::wstring value;
    if (takeValue(ctx, ctx.argv[ctx.index], value) != ApplyResult::Ok) return ApplyResult::Error;
    if (!parsePositiveDword(value, ctx.options->targetPid)) {
        ctx.error = L"--pid 需要正整数进程号";
        return ApplyResult::Error;
    }
    return ApplyResult::Ok;
}
ApplyResult setProcessPoll(ParseContext& ctx) {
    std::wstring value;
    if (takeValue(ctx, ctx.argv[ctx.index], value) != ApplyResult::Ok) return ApplyResult::Error;
    if (!parsePositiveDword(value, ctx.options->processPollMs)) {
        ctx.error = L"--poll 需要正整数毫秒值";
        return ApplyResult::Error;
    }
    return ApplyResult::Ok;
}
ApplyResult setMetrics(ParseContext& ctx) {
    return takeValue(ctx, ctx.argv[ctx.index], ctx.options->metricsPath);
}
ApplyResult setSnapshot(ParseContext& ctx) {
    return takeValue(ctx, ctx.argv[ctx.index], ctx.options->snapshotPath);
}
ApplyResult setPatch(ParseContext& ctx) {
    return takeValue(ctx, ctx.argv[ctx.index], ctx.options->patchSpec);
}
ApplyResult setNoDefaultPatch(ParseContext& ctx) {
    ctx.options->noDefaultPatch = true;
    return ApplyResult::Ok;
}
ApplyResult setWait(ParseContext& ctx) {
    std::wstring value;
    if (takeValue(ctx, ctx.argv[ctx.index], value) != ApplyResult::Ok) return ApplyResult::Error;
    if (!parsePositiveDword(value, ctx.options->waitMs)) {
        ctx.error = L"--wait 需要正整数毫秒值";
        return ApplyResult::Error;
    }
    return ApplyResult::Ok;
}
ApplyResult setWaitModule(ParseContext& ctx) {
    std::wstring value;
    if (takeValue(ctx, ctx.argv[ctx.index], value) != ApplyResult::Ok) return ApplyResult::Error;
    ctx.options->waitModule = (_wcsicmp(value.c_str(), L"none") == 0) ? std::wstring() : value;
    return ApplyResult::Ok;
}
ApplyResult setWatch(ParseContext& ctx) {
    ctx.options->watch = true;
    return ApplyResult::Ok;
}
ApplyResult setNoWatch(ParseContext& ctx) {
    ctx.options->watch = false;
    return ApplyResult::Ok;
}
ApplyResult setSpawn(ParseContext& ctx) {
    return takeValue(ctx, ctx.argv[ctx.index], ctx.options->spawnExe);
}
ApplyResult setSpawnArgs(ParseContext& ctx) {
    return takeValue(ctx, ctx.argv[ctx.index], ctx.options->spawnArguments);
}
ApplyResult setSpawnDir(ParseContext& ctx) {
    return takeValue(ctx, ctx.argv[ctx.index], ctx.options->spawnWorkingDir);
}
ApplyResult setNoPause(ParseContext& ctx) {
    ctx.options->noPause = true;
    return ApplyResult::Ok;
}
ApplyResult setNoElevate(ParseContext& ctx) {
    ctx.options->noElevate = true;
    return ApplyResult::Ok;
}
ApplyResult setRelaunched(ParseContext& ctx) {
    ctx.options->relaunched = true;
    return ApplyResult::Ok;
}
ApplyResult showHelp(ParseContext& context) {
    (void)context;
    return ApplyResult::Help;
}
ApplyResult legacyMode(ParseContext& ctx) {
    if (ctx.index + 1 < ctx.argc) ++ctx.index;  // 旧 --mode <x>：吞掉取值后提示已移除
    logLine(L"[!] --mode 已移除：manual map 不可用于加壳 payload，请改用默认 LoadLibrary 路径");
    return ApplyResult::Ok;
}

struct OptionSpec {
    const wchar_t* name;   // 用于精确匹配，不含占位符
    const wchar_t* value;  // 取值占位符，仅用于帮助文本（nullptr = 无取值）
    const wchar_t* shortFlag;
    ApplyResult (*apply)(ParseContext&);
    const wchar_t* help;
};

// 帮助文本与解析的唯一来源。
const OptionSpec kOptions[] = {
    {L"--process", L"<name>", L"-p", setProcess, L"目标进程名（默认 ZenlessZoneZero.exe）"},
    {L"--dll", L"<path>", L"-d", setDll, L"要注入的 DLL（默认 exe 同目录 Cheat.dll）"},
    {L"--pid", L"<n>", nullptr, setPid, L"直接指定目标进程号（跳过按名称查找）"},
    {L"--poll", L"<ms>", nullptr, setProcessPoll, L"等进程出现的轮询间隔（默认 20，测量用）"},
    {L"--metrics", L"<path>", nullptr, setMetrics, L"把本次运行的阶段耗时追加成一行 JSON（基准测量用）"},
    {L"--snapshot", L"<path>", nullptr, setSnapshot, L"注入成功后把 payload 运行时映像写到该文件（离线分析用）"},
    {L"--patch", L"<mod@rva=hex>", nullptr, setPatch, L"注入后按 RVA 写入字节补丁（修正硬编码偏移）"},
    {L"--no-patch", nullptr, nullptr, setNoDefaultPatch, L"关闭针对已知 payload 的内置兼容补丁"},
    {L"--wait", L"<ms>", L"-w", setWait, L"等待上限（默认 180000）"},
    {L"--wait-module", L"<dll>", nullptr, setWaitModule, L"等目标加载该模块后注入（默认 dxgi.dll；none 关闭）"},
    {L"--watch", nullptr, nullptr, setWatch, L"监听目标进程出现（默认开启）"},
    {L"--no-watch", nullptr, nullptr, setNoWatch, L"不监听，只注入当前已在运行的进程"},
    {L"--spawn", L"<exe>", nullptr, setSpawn, L"以挂起方式启动该程序，注入后放行（排障用）"},
    {L"--spawn-args", L"<args>", nullptr, setSpawnArgs, L"--spawn 的命令行参数"},
    {L"--spawn-dir", L"<dir>", nullptr, setSpawnDir, L"--spawn 的工作目录"},
    {L"--no-pause", nullptr, nullptr, setNoPause, L"结束不停顿（脚本用）"},
    {L"--no-elevate", nullptr, nullptr, setNoElevate, L"不自动申请管理员权限（测试用）"},
    {L"--relaunched", nullptr, nullptr, setRelaunched, L"内部使用：标记本次已是提权后的实例"},
    {L"--help", nullptr, L"-h", showHelp, L"显示本帮助"},
    {L"--mode", L"<x>", L"-m", legacyMode, L"已移除（保留仅为给出提示）"},
};

const OptionSpec* findOption(const std::wstring& key) {
    for (const OptionSpec& spec : kOptions) {
        if (key == spec.name || (spec.shortFlag != nullptr && key == spec.shortFlag)) return &spec;
    }
    return nullptr;
}

}  // namespace

void printUsage() {
    logLine(L"用法: ZZZ-Cheat.exe [选项]     —— 不加参数即一键模式");
    logLine(L"  一键模式: 等目标进程出现 -> 等它加载 --wait-module -> 注入 --dll");
    for (const OptionSpec& spec : kOptions) {
        std::wstring synopsis = spec.name;
        if (spec.value != nullptr) synopsis += std::wstring(L" ") + spec.value;
        logLine(L"  %-26s %s", synopsis.c_str(), spec.help);
    }
}

ParseStatus parseArguments(int argc, wchar_t** argv, Options& options, std::wstring& error) {
    ParseContext ctx;
    ctx.argc = argc;
    ctx.argv = argv;
    ctx.options = &options;

    for (ctx.index = 1; ctx.index < argc; ++ctx.index) {
        const std::wstring key = argv[ctx.index];
        const OptionSpec* spec = findOption(key);
        if (spec == nullptr) {
            error = L"未知参数: " + key;
            return ParseStatus::Error;
        }
        const ApplyResult result = spec->apply(ctx);
        if (result == ApplyResult::Help) return ParseStatus::Help;
        if (result == ApplyResult::Error) {
            error = ctx.error.empty() ? (L"参数无效: " + key) : ctx.error;
            return ParseStatus::Error;
        }
    }
    return ParseStatus::Ok;
}