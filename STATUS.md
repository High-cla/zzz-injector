# zzz 注入器项目状态

## 结论（已验证）

- 一键程序：`D:\git\zzz\ZZZ-Cheat.exe` + 同目录 `Cheat.dll`(md5 e9f64919cfa84831777e82f5a61b06ef)
- 有效组合：`--watch --wait 180000 --wait-module dxgi.dll`（默认值即此）
- 实测：主菜单出菜单、进大厅不被踢
- 无效路线（已归档 attic/）：winhttp/version 代理劫持（11008 / 被终止）、manual map（0x80000004）、PEB 摘链（进大厅被终止）

## 关键事实

- 注入窗口 = dxgi.dll 加载后到首个 swapchain 创建前（约 100~200 ms），模块轮询 10 ms；进程轮询 20 ms 起、3 秒后退避到 100 ms
- VirtualAllocEx 常被反作弊拒；section 回退需 CommitSize=0 + ViewShare(1)
- 官方 Launcher.exe 只做 LoadLibrary 注入，不摘链、不 manual map（反汇编 0 处 PEB 访问，属有限扫描）
- 反作弊终止进程时事件日志异常码为 0x00000000、模块 unknown、偏移 0、无 dump

## 架构（分层模块化单体，2026-11-03 落地）

```
injector.cpp（入口）→ app（编排）→ injection（注入）→ remote_region / platform
                       ↘ cli（参数契约） logging（会话日志） diagnostics（诊断）
```

- 编译单元 9 个：injector / app / injection / remote_region / cli / logging / platform / diagnostics / common
- 应用层不持有原生句柄；参数表、帮助文本、校验同一份 `kOptions` 表
- 部署仍是单 EXE（+ 外部 payload DLL），无服务、无 IPC

## 本轮修复（对照架构评估的近期项）

| 问题 | 修复 | 验证 |
|---|---|---|
| 冒烟 `taskkill /IM` 误杀用户同名进程 | 新增 `tools/test_host.cpp` 自有宿主，脚本只 `taskkill /PID` 本次实例 | 脚本内无 `/IM` |
| 冒烟假通过（UAC 父进程 rc=0） | 新增 `--no-elevate`；判定要求注入器 rc=0 **且** 宿主自报 `loaded` | 失败路径 rc=1 不被当成通过 |
| README 写 `--watch` 但解析器不接受 | 表驱动解析，`kOptions` 为唯一来源；支持 `--watch/--no-watch` | `--help` rc=0、未知参数 rc=2、`--wait 12abc` rc=2 |
| 日志被父子实例互相截断 | 每次运行 `zzz-cheat-<时间>-<PID>.log`，启动即打印会话 ID | 日志路径含 PID |
| 主入口职责集中 | 拆为 cli/app/injection/diagnostics/platform/logging | clang-tidy 0 告警 |
| 无静态分析 | `.clang-tidy` + `tools/lint.bat` + `.github/workflows/ci.yml` | clang-tidy 9 个源文件 0 告警 |
| 旧构建入口指向已归档目录 | `build_proxy.bat` 移入 attic/；build.bat 用显式模块清单 | build.bat 构建三产物 |

## 构建与验证命令

```
MSYS_NO_PATHCONV=1 cmd.exe /c 'D:\git\zzz-injector\build.bat'   # [ok] build\injector.exe ...
MSYS_NO_PATHCONV=1 cmd.exe /c 'D:\git\zzz-injector\tools\smoke.bat'  # [ok] smoke pass
tools\lint.bat                                                  # [ok] lint clean
```

## 性能（2026-11-03 实测，对测试宿主）

| 场景 | n | total p50 | p95 | p99 | CPU/次 |
|---|---:|---:|---:|---:|---|
| 单发 `--no-watch` | 25 | 2.23 ms | 4.36 ms | 5.06 ms | < 15 ms（系统粒度下限） |
| 监听 `--watch` | 20 | 5.60 ms | 7.58 ms | 8.37 ms | 同上 |
| 空转 5 s | 4 | — | — | — | 内核 62 ms ≈ 1.2% 单核 |

- 管道内部：发现进程 1.0 ms → 写入远程路径 0.3 ms → 远程线程 0.04 ms → 模块可见 0.5 ms（p50）。
- 工具：`tools/bench.ts`（8 路并行 + 每 slot 独立宿主副本，全量 49 次运行 ~6.4 s）；`src/metrics.*` 用 QPC 微秒打点并追加一行 JSON。
- 优化已落地：进程轮询在头 3 s 保持 20 ms、之后退避到 100 ms（长等待 CPU 从 ~4% 降到 ~1.2%）。
- 口径限制：只测注入器自身开销；游戏侧 dxgi 加载/反作弊判定时间不在样本内，故"实机注入延迟"仍未知。

## 2026-11-03 修「一直在等模块」

- 现象：日志停在「发现进程 PID=…，开始等模块」，之后无输出。
- 根因面：模块检测只有 Toolhelp 一条通道，进程早期快照常被拒（0xC0000022），于是永远等不到。
- 修复：新增 `src/module_query.*` 三通道降级（toolhelp → psapi → peb）；`findLoadedModule` 改走它，注入侧零改动。
- 等待逻辑：首次成功/失败都写日志；超时打印模块清单；目标退出立即返回并重新监听。
- 自检：`ZZZ_MODULE_CHANNEL=psapi|peb` 两种实现都能在 test_host 上解析到同一 kernel32.dll 基址。

## 仍未闭合

- 实机回归：注入时机未变，但当前构建尚未在游戏里复测（需用户执行）
- 真实游戏内注入延迟未测（样本只覆盖注入器侧；游戏侧时机需实机日志对照）
- 兼容矩阵（系统版本 / 目标版本）未定义