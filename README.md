# ZZZ 一键注入器

## 用法

1. 双击 `D:\git\zzz\ZZZ-Cheat.exe`（UAC 允许；参数会原样转交给提权后的实例）
2. 启动游戏（顺序无所谓，注入器先等进程）
3. 日志出现 `[+] Injection successful.` 后回游戏按 `Insert` 开菜单

日志：控制台 + `%TEMP%\zzz-cheat.log`（每行带 `[+ 1234 ms]` 相对时间戳，便于算注入延迟）

## 一键模式等于

```
ZZZ-Cheat.exe --watch --wait 180000 --wait-module dxgi.dll
```

## 原理（每条都是实测逼出来的）

| 设计 | 原因 |
|---|---|
| 远程线程 `LoadLibraryW` | payload 加壳（真实代码在 .HSp），自解包依赖真实加载器语义；manual map 实测 DllMain 返回 0x80000004 并崩宿主 |
| 等 `dxgi.dll` 加载后注入 | 菜单靠 hook `CreateDXGIFactory1`；太早 hook 找不到目标（注入成功但没菜单），太晚 swapchain 已建（同样没菜单） |
| `VirtualAllocEx` 优先，section 映射回退 | 前者匿名内存无文件来源；后者会在目标 VAD 留下指向 Cheat.dll 的文件视图，是最刺眼的注入痕迹 |
| 不摘 PEB 链表、不 manual map | 实测摘链版本进大厅被终止，直接注入则正常 —— 摘链本身成了新的可疑点 |
| 只注入一次、HTTP 无重试 | 反作弊在进程起来后很快上锁，第二次 CreateRemoteThread 会被拒；失败即放弃 |
| 必须管理员 | OpenProcess 需要 VM_OPERATION / VM_WRITE / CREATE_THREAD |

## 选项

| 参数 | 说明 |
|---|---|
| `--process <名>` | 目标进程（默认 ZenlessZoneZero.exe） |
| `--dll <路径>` | payload（默认同目录 Cheat.dll） |
| `--wait <ms>` | 等待上限（默认 180000） |
| `--wait-module <dll>` | 等该模块加载后注入（默认 dxgi.dll；`none` 关闭） |
| `--spawn <exe>` | 挂起启动目标，注入后放行（排障用） |
| `--no-pause` | 结束不停顿（脚本用） |

## 排障

| 现象 | 原因 |
|---|---|
| 等 dxgi 超时 | 游戏没真正启动，或 --wait-module 写错 |
| 注入成功但没菜单 | 时机不对：检查日志里是在 dxgi 加载之后注入 |
| 日志出现「VirtualAllocEx 被拒，改用 section 映射」 | 正常回退，不影响结果 |
| 进大厅被踢 | 说明用了摘链/helper 路线，确认没有多余组件 |

## 目录

```
src/injector.cpp      主程序（参数 / 提权 / 诊断 / 注入 / 三种模式）
src/common.h|cpp      日志（时间戳+落盘）、Win32 辅助、RAII 句柄
src/remote_region.*   NtCreateSection 回退路径 + 作用域守卫
src/test_payload.cpp  冒烟用无害 DLL
tools/smoke.bat       冒烟：注入 notepad 验证链路
attic/                已废弃路线（winhttp 代理、manual map、helper、分析脚本）
```

构建：`build.bat`（自动找 vcvars：VCVARS 环境变量 → D:\BuildTools → VS2022），`tools\smoke.bat` 冒烟。