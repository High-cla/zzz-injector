# zzz 注入器项目状态

## 结论（已验证）

- 一键程序：`D:\git\zzz\ZZZ-Cheat.exe` + 同目录 `Cheat.dll`(md5 e9f64919cfa84831777e82f5a61b06ef)
- 有效组合：`--watch --wait 180000 --wait-module dxgi.dll`（默认值即此）
- 实测：主菜单出菜单、进大厅不被踢
- 无效路线（已归档 attic/）：winhttp/version 代理劫持（11008 / 被终止）、manual map（0x80000004）、PEB 摘链（进大厅被终止）

## 关键事实

- 注入窗口 = dxgi.dll 加载后到首个 swapchain 创建前（约 100~200 ms），轮询 10 ms
- VirtualAllocEx 常被反作弊拒；section 回退需 CommitSize=0 + ViewShare(1)
- 官方 Launcher.exe 只做 LoadLibrary 注入，不摘链、不 manual map（反汇编 0 处 PEB 访问）
- 反作弊终止进程时事件日志异常码为 0x00000000、模块 unknown、偏移 0、无 dump

## 本轮代码审查修复

| 级别 | 修复 | 位置 |
|---|---|---|
| P0 | 去掉 manual map 自动回退（消除双份加载自崩） | injector.cpp injectOnce |
| P0 | UAC 重启原样转交参数 + --relaunched 防循环 | injector.cpp relaunchElevated/commandTail |
| P1 | section/句柄 RAII（RemotePath、UniqueHandle、RemoteRegionScope） | injector.cpp / remote_region.* / common.* |
| P1 | 轮询分级 20 ms 等进程、10 ms 等模块 | injector.cpp waitForModule/runWatchMode |
| P1 | 日志时间戳 + 落盘 %TEMP%\zzz-cheat.log | common.cpp |
| P1 | 死代码归档 attic/（proxy 633 行、manual_map 431 行、unlink_helper） | attic/ |
| P2 | 具名常量、wmain 拆分（runWatchMode/runSpawnMode/runSingleShot）、构建脚本去硬编码、.clang-format、git、冒烟脚本 | 全局 |

## 验证

- `tools/smoke.bat` → `[ok] smoke pass`（注入 notepad 的 test_payload.dll）
- `ZZZ-Cheat.exe --relaunched --help` → 正常输出、rc=2、日志落盘
- 实机回归：待用户复测（注入时机未变，风险低）