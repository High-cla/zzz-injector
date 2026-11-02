#!/usr/bin/env node
// 注入链耗时基准（并行版）：每个 slot 用独立宿主进程名，天然隔离同名冲突。
// 用法: node tools/bench.ts [--single N] [--watch N] [--idle N] [--parallel P] [--write] [--json]
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = join(import.meta.dirname, "..");
const BUILD = join(ROOT, "build");
const INJECTOR = join(BUILD, "injector.exe");
const HOST = join(BUILD, "test_host.exe");
const PAYLOAD = join(BUILD, "test_payload.dll");
const TMP = join(process.env.TEMP ?? "C:/Windows/Temp", `zzz-bench-${process.pid}`);

type Metrics = {
  scenario: string;
  success: boolean;
  total_us: number;
  cpu_user_ms?: number;
  cpu_kernel_ms?: number;
  stages?: Record<string, number>;
};

const args = process.argv.slice(2);
const flag = (name: string, fallback: number) => {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? Number(args[i + 1]) : fallback;
};
const singleRuns = flag("--single", 25);
const watchRuns = flag("--watch", 20);
const idleRuns = flag("--idle", 3);
const parallel = Math.max(1, flag("--parallel", 8));
const idleWaitMs = flag("--idle-wait", 5000);
const shouldWrite = args.includes("--write");
const asJson = args.includes("--json");

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

type Slot = { index: number; exe: string; name: string; busy: boolean };

function prepareSlots(): Slot[] {
  rmSync(TMP, { recursive: true, force: true });
  mkdirSync(TMP, { recursive: true });
  const slots: Slot[] = [];
  for (let i = 0; i < parallel; ++i) {
    const exe = join(BUILD, `bench_host_${i}.exe`);
    spawnSync("taskkill", ["/F", "/FI", `IMAGENAME eq bench_host_${i}.exe`], { stdio: "ignore" });
    copyFileSync(HOST, exe);
    slots.push({ index: i, exe, name: `bench_host_${i}.exe`, busy: false });
  }
  return slots;
}

async function acquire(slots: Slot[]): Promise<Slot> {
  for (;;) {
    const free = slots.find((s) => !s.busy);
    if (free) {
      free.busy = true;
      return free;
    }
    await sleep(2);
  }
}

async function readable(path: string, attempts = 100): Promise<string> {
  for (let i = 0; i < attempts; ++i) {
    try {
      return readFileSync(path, "utf8").trim();
    } catch {
      await sleep(2);
    }
  }
  return "";
}

function spawnTracked(exe: string, exeArgs: string[]) {
  const child = spawn(exe, exeArgs, { stdio: ["ignore", "pipe", "pipe"] });
  let log = "";
  child.stdout?.on("data", (c) => (log += c));
  child.stderr?.on("data", (c) => (log += c));
  const exited = new Promise<number | null>((resolve) => {
    child.on("exit", (code) => resolve(code));
    child.on("error", () => resolve(null));
  });
  return { child, exited, log: () => log };
}

// 一次运行：宿主与注入器同时起，靠 slot 独占的进程名/pid 定位，不再需要人为等待。
async function runOnce(slot: Slot, mode: "single" | "watch", seq: number) {
  const base = join(TMP, `${mode}-${slot.index}-${seq}`);
  const pidFile = `${base}.pid`;
  const resultFile = `${base}.result`;
  const metricsFile = `${base}.jsonl`;

  const common = ["--dll", PAYLOAD, "--wait-module", "none", "--no-elevate", "--no-pause", "--metrics", metricsFile];
  const hostArgs = ["--pidfile", pidFile, "--result", resultFile, "--timeout", "8000"];

  // 单发要先有 PID；watch 则先让监听跑起来。两者都避免固定 sleep。
  const host = spawnTracked(slot.exe, hostArgs);
  let injector;
  if (mode === "single") {
    const pid = Number(await readable(pidFile));
    if (!Number.isFinite(pid) || pid <= 0) {
      host.child.kill();
      return { ok: false, metrics: [] };
    }
    injector = spawnTracked(INJECTOR, ["--no-watch", "--pid", String(pid), ...common]);
  } else {
    injector = spawnTracked(INJECTOR, ["--watch", "--wait", "15000", "--process", slot.name, ...common]);
  }

  const code = await injector.exited;
  const verdict = await readable(resultFile);
  if (verdict !== "loaded") host.child.kill();

  const metrics = existsSync(metricsFile)
    ? readFileSync(metricsFile, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as Metrics)
    : [];
  const ok = code === 0 && verdict === "loaded";
  if (!ok) console.error(`[!] ${mode} 失败 rc=${code} host=${verdict || "none"}\n${injector.log().split("\n").slice(-4).join("\n")}`);
  return { ok, metrics };
}

async function runBatch(mode: "single" | "watch", count: number, slots: Slot[], offset: number) {
  const results = await Promise.all(
    Array.from({ length: count }, async (_, i) => {
      const slot = await acquire(slots);
      try {
        return await runOnce(slot, mode, offset + i);
      } finally {
        slot.busy = false;
      }
    }),
  );
  return results;
}

async function runIdle(count: number, slots: Slot[]) {
  const results = await Promise.all(
    Array.from({ length: count }, async (_, i) => {
      const slot = await acquire(slots);
      try {
        const metricsFile = join(TMP, `idle-${slot.index}-${i}.jsonl`);
        // 异步起：空转样本必须并行，否则 3×5 s 会串成 15 s 的墙钟。
        const run = spawnTracked(INJECTOR, ["--process", "no_such_target.exe", "--dll", PAYLOAD, "--watch", "--wait", String(idleWaitMs), "--no-elevate", "--no-pause", "--metrics", metricsFile]);
        const status = await run.exited;
        const metrics = existsSync(metricsFile)
          ? readFileSync(metricsFile, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as Metrics)
          : [];
        return { ok: status === 1, metrics };
      } finally {
        slot.busy = false;
      }
    }),
  );
  return results;
}

function percentile(sorted: number[], p: number) {
  if (sorted.length === 0) return 0;
  return sorted[Math.max(1, Math.ceil((p / 100) * sorted.length)) - 1];
}

function summarize(values: number[]) {
  const sorted = [...values].sort((a, b) => a - b);
  const mean = sorted.reduce((a, b) => a + b, 0) / (sorted.length || 1);
  return { n: sorted.length, p50: percentile(sorted, 50), p95: percentile(sorted, 95), p99: percentile(sorted, 99), max: sorted[sorted.length - 1] ?? 0, mean };
}

const ms = (us: number) => (us / 1000).toFixed(3);

function stageTable(title: string, runs: Metrics[], offsetMs = 0) {
  const ok = runs.filter((r) => r.success);
  const off = offsetMs * 1000;
  const pick = (m: Metrics, key: string) => {
    const raw = key === "total" ? m.total_us : (m.stages?.[key] ?? (key === "cpu_user" ? m.cpu_user_ms : key === "cpu_kernel" ? m.cpu_kernel_ms : undefined));
    if (typeof raw !== "number") return undefined;
    return key.startsWith("cpu") ? raw : Math.max(0, raw - off);
  };
  const keys: Array<[string, string]> = [
    ["total", "total (ms)"],
    ["process_found", "process_found (ms)"],
    ["module_ready", "module_ready (ms)"],
    ["remote_ready", "remote_ready (ms)"],
    ["thread_created", "thread_created (ms)"],
    ["module_loaded", "module_loaded (ms)"],
    ["cpu_user", "cpu_user (ms, CPU)"],
    ["cpu_kernel", "cpu_kernel (ms, CPU)"],
  ];
  const rows = keys
    .map(([key, label]) => [label, summarize(ok.map((m) => pick(m, key)).filter((v): v is number => typeof v === "number"))] as const)
    .filter(([, s]) => s.n > 0);
  const out = [`### ${title}`, "", `样本 n=${ok.length}/${runs.length}（仅统计成功运行）`, "", "| 指标 | p50 | p95 | p99 | max | mean |", "|---|---:|---:|---:|---:|---:|"];
  for (const [label, s] of rows) {
    const unit = label.startsWith("cpu") ? (v: number) => v.toFixed(1) : ms;
    out.push(`| ${label} | ${unit(s.p50)} | ${unit(s.p95)} | ${unit(s.p99)} | ${unit(s.max)} | ${unit(s.mean)} |`);
  }
  return out.join("\n");
}

async function main() {
  if (!existsSync(INJECTOR) || !existsSync(HOST)) {
    console.error("[x] 先跑 build.bat");
    process.exit(1);
  }
  const started = Date.now();
  const slots = prepareSlots();

  const singleResults = await runBatch("single", singleRuns, slots, 0);
  const watchResults = await runBatch("watch", watchRuns, slots, 10000);
  const idleResults = await runIdle(idleRuns, slots);

  for (const slot of slots) spawnSync("taskkill", ["/F", "/FI", `IMAGENAME eq ${slot.name}`], { stdio: "ignore" });

  const single = singleResults.flatMap((r) => r.metrics);
  const watch = watchResults.flatMap((r) => r.metrics);
  const idle = idleResults.flatMap((r) => r.metrics.map((m) => ({ ...m, success: true })));

  if (asJson) {
    console.log(JSON.stringify({ single, watch, idle }, null, 2));
    return;
  }

  const pass = (rs: Array<{ ok: boolean }>) => `${rs.filter((r) => r.ok).length}/${rs.length}`;
  const report = [
    "# 注入链性能基线",
    "",
    `生成: ${new Date().toISOString()}　并行度: ${parallel}　总耗时: ${((Date.now() - started) / 1000).toFixed(1)} s`,
    "目标: build/test_host.exe 的副本（同机同用户进程，非游戏；测注入器自身开销）",
    "",
    "口径：阶段值为 QPC 微秒（表内换算 ms），相对各自注入器进程启动；CPU 为进程自身时间（系统粒度约 15 ms）。",
    "百分位 nearest-rank；n<20 时 p95/p99 接近 max，只看量级。",
    "",
    stageTable("single（--no-watch，宿主已在运行）", single),
    "",
    stageTable("watch（先监听，后启动宿主）", watch),
    "",
    stageTable(`idle（无目标空转 ${idleWaitMs} ms 的轮询成本）`, idle),
    "",
    `通过率：single ${pass(singleResults)}，watch ${pass(watchResults)}，idle ${pass(idleResults)}`,
    "",
  ].join("\n");

  console.log(report);
  if (shouldWrite) {
    mkdirSync(join(ROOT, "docs"), { recursive: true });
    writeFileSync(join(ROOT, "docs", "perf-baseline.md"), report, "utf8");
    console.log("[ok] 写入 docs/perf-baseline.md");
  }
}

await main();