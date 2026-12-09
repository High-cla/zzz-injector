# ZZZ 一键注入器

把同目录的 payload DLL 注入目标进程（默认 `ZenlessZoneZero.exe`），在它加载 `dxgi.dll` 之后、首个 swapchain 建立之前完成。

## 用法

1. 双击 `D:\git\zzz\ZZZ-Cheat.exe`（UAC 允许；参数会原样转交给提权后的实例）
2. 启动游戏（顺序无所谓，注入器先等进程）
3. 日志出现 `[+] Injection successful.` 后回游戏按 `Insert` 开菜单

日志：控制台 + `%TEMP%\zzz-cheat-<时间>-<PID>.log`（每次运行一个文件，行首带 `[+ N ms]` 相对时间戳）

## 一键模式等于

```
ZZZ-Cheat.exe --watch --wait 180000 --wait-module dxgi.dll
```

## 参数

| 参数 | 说明 |
|---|---|
| `--process <name>` | 目标进程（默认 ZenlessZoneZero.exe） |
| `--dll <path>` | payload（默认同目录 Cheat.dll） |
| `--wait <ms>` | 等待上限（默认 180000，必须是正整数） |
| `--wait-module <dll>` | 等该模块加载后注入（默认 dxgi.dll；`none` 关闭） |
| `--watch` / `--no-watch` | 监听进程出现（默认开）/ 只注入已在运行的进程 |
| `--spawn <exe>` | 挂起启动目标，注入后放行（排障用） |
| `--spawn-args <args>` / `--spawn-dir <dir>` | 配合 `--spawn` |
| `--no-pause` | 结束不停顿（脚本用） |
| `--pid <n>` | 直接指定目标进程号（跳过按名称查找，测试用） |
| `--poll <ms>` | 等进程出现的轮询间隔（默认 20；3 秒后退避到 100） |
| `--metrics <path>` | 把本次运行的阶段耗时追加成一行 JSON（基准测量用） |
| `--no-elevate` | 不自动申请管理员权限（测试用） |
| `--patch <模块@rva=hex>` | 注入成功后按 RVA 写字节（修正 payload 硬编码偏移） |
| `--snapshot <path>` | 注入成功后把 payload 运行时映像写成文件（离线分析用） |
| `--help` | 帮助（退出码 0） |

退出码：`0` 成功，`1` 运行失败，`2` 参数错误。

## 已知补丁（`--patch`，按需显式传入）

内置默认补丁已全部移除：补丁与游戏 / payload 版本强耦合，写死会误伤新版本。当前经验证的补丁如下。

### 拍卖大亨（BidKing）显示层全揭示（实验性）

目标：`GameAssembly.dll` 的 `GMKDHNHAFIC.PONAMECEMMF()`（线索行数据谓词，读 `[rcx+0x14]` / `[rcx+0x1c]` 两个 `Nullable` 的 `hasValue`）。

```bat
ZZZ-Cheat.exe --patch GameAssembly.dll@0x1789A170=B001C3
```

- 原字节（与本机 576,775,472 字节的 `GameAssembly.dll` 逐字节核对过）：`56 48 83 ec 20 48 89 ce 80 3d ...`
- `B0 01 C3` = `mov al,1; ret`，谓词恒真（所有线索行按「已揭示」处理）；想试反向用 `33 C0 C3`（`xor eax,eax; ret`）
- 只改进程内存，不动磁盘文件，重启游戏即恢复；是否真的全揭示必须在游戏内看线索面板确认
- 风险：改的是游戏本体代码，反作弊可能判定，先用无价值账号验证

## 原理（每条都是实测逼出来的）

| 设计 | 原因 |
|---|---|
| 远程线程 `LoadLibraryW` | payload 加壳（真实代码在 .HSp），自解包依赖真实加载器语义；manual map 实测 DllMain 返回 0x80000004 并崩宿主 |
| 等 `dxgi.dll` 加载后注入 | 菜单靠 hook `CreateDXGIFactory1`；太早 hook 找不到目标（注入成功但没菜单），太晚 swapchain 已建（同样没菜单） |
| `VirtualAllocEx` 优先，section 映射回退 | 前者匿名内存无文件来源；后者会在目标 VAD 留下指向 Cheat.dll 的文件视图 |
| 不摘 PEB 链表、不 manual map | 实测摘链版本进大厅被终止，直接注入则正常 —— 摘链本身成了新的可疑点 |
| 只注入一次 | 反作弊在进程起来后很快上锁，第二次 CreateRemoteThread 会被拒；失败即放弃 |
| 必须管理员 | OpenProcess 需要 VM_OPERATION / VM_WRITE / CREATE_THREAD |
| 不内置补丁 | 旧 14 MB payload 的 `0x87eeb=9090` 兼容补丁随 payload 换版失效，已移除（2026-12-02）；版本相关的字节补丁改为 `--patch` 显式传入，见「已知补丁」 |

## 代码结构（分层模块化单体）

```
src/injector.cpp     入口：会话日志 → 解析参数 → 提权 → payload 预检 → 分派模式
src/cli.*            参数契约：默认值 / 帮助文本 / 表驱动解析（唯一来源）
src/app.*            运行编排：watch / spawn / 单次注入
src/injection.*      注入实现：远程内存 + LoadLibraryW，单次语义
src/remote_region.*  NtCreateSection 回退路径 + 作用域守卫
src/diagnostics.*    目标进程诊断（只写日志，不参与决策）
src/platform.*       Win32 查询 / 文件 / 权限 / 命令行
src/logging.*        按会话独立的日志（控制台 + 文件）
src/common.*         RAII 句柄
tools/test_host.cpp  冒烟测试宿主（自带 PID/结果文件，不按进程名杀进程）
tools/smoke.bat      冒烟：注入测试宿主并核对宿主自报结果
tools/bench.ts       性能基线：并行跑 N 次注入，输出 p50/p95/p99（见 docs/perf-baseline.md）
src/metrics.*        QPC 微秒计时打点 + 一行 JSON 输出
tools/lint.bat       clang-tidy（配置见 .clang-tidy）
attic/               已废弃路线（winhttp 代理、manual map、helper、分析脚本）
```

依赖方向：`injector → app → injection → remote_region/platform`，`cli/logging/platform` 为叶子。应用层不持有原生句柄。

## 构建与验证

```
build.bat        # 自动找 vcvars：VCVARS → D:\BuildTools → VS2022；产物 build\{injector.exe,test_payload.dll,test_host.exe}
tools\smoke.bat  # 冒烟：必须输出 [ok] smoke pass
tools\lint.bat   # clang-tidy
```

冒烟判定规则：注入器返回 0 **且** 测试宿主自报 `loaded`，两者缺一即失败；脚本只 `taskkill /PID` 自己启动的实例。

## 性能基线

`node tools/bench.ts --single 25 --watch 20 --idle 4 --write`（约 6 秒，8 路并行，产物写 `docs/perf-baseline.md`）

本机实测（对测试宿主，非游戏）：

| 场景 | total p50 | total p95 | total p99 |
|---|---:|---:|---:|
| 单发（宿主已在运行） | 2.23 ms | 4.36 ms | 5.06 ms |
| 监听（宿主随后启动） | 5.60 ms | 7.58 ms | 8.37 ms |

- 注入本身（发现进程 → 远程线程建立）约 1.3 ms；绝大部分时间花在等进程出现的轮询相位。
- 空转等 5 s 的轮询开销：内核 CPU 约 62 ms（≈1.2% 单核）；前 3 s 用 20 ms 间隔，之后退避到 100 ms。
- 数据只反映注入器自身开销，**不含**游戏侧 dxgi 加载与反作弊判定的时间。

## 模块枚举通道（2026-11-03）

「等模块」不再依赖单一 Toolhelp 快照：依次尝试 `toolhelp` → `psapi`（K32EnumProcessModulesEx）→ `peb`（手写 PEB Ldr 遍历，x64 固定偏移）。任一通道命中即注入，日志写明用了哪条。

- 三条全失败：日志 `[!] 模块枚举三条通道都失败（0x...），继续重试`
- 等待超时：打印通道名、模块总数与前 12 个模块名 —— 直接看出 dxgi.dll 有没有加载过
- 排障开关：`set ZZZ_MODULE_CHANNEL=psapi`（或 `peb`）强制跳过前面的通道，分别自检实现
- 等待期间目标退出：`[x] 目标进程已退出（PID=…）`；`--watch` 会回去重新监听新进程（引导进程先退、主进程后起的场景）

## 排障

| 现象 | 原因 |
|---|---|
| 等 dxgi 超时 | 游戏没真正启动，或 --wait-module 写错 |
| 注入成功但没菜单 | 时机不对：检查日志里是在 dxgi 加载之后注入 |
| 日志出现「VirtualAllocEx 被拒，改用 section 映射」 | 正常回退，不影响结果 |
| 进大厅被踢 | 说明用了摘链/helper 路线，确认没有多余组件 |
| 退出码 2 | 参数写错（未知参数 / --wait 非正整数 / 缺取值） |