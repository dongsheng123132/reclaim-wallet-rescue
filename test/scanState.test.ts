// 第 4 例安全假阴性回归：「无法观测」不能输出成「观测到 0」。
//
// 旧行为：扫一个不存在的目录 → 打印「✅ 没有发现」且退出码 0，脚本调用方会以为这台机器干净。
// 这里从三层覆盖：路径层（validRootCount）、编排层（scanState）、CLI 层（退出码 6 + 文案）。

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { walkFiles, computeScanState, type PathInfo, type WalkResult } from "../src/hygiene/paths.js";
import { scanFileSecrets } from "../src/hygiene/index.js";
import { scanWithValue, renderScanWithValue } from "../src/hygiene/scanWithValue.js";
import { renderFindings, summarizeSkipped } from "../src/hygiene/report.js";

const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const TSX = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
const REPO = fileURLToPath(new URL("..", import.meta.url));

function run(args: string[]) {
  const r = spawnSync(process.execPath, [TSX, CLI, ...args], {
    cwd: REPO,
    encoding: "utf8",
    timeout: 30000,
    env: { ...process.env, NO_COLOR: "1" },
  });
  if (r.error) throw r.error;
  return r;
}

let base: string;
let missing: string;
let emptyDir: string;
let dirWithFile: string;

beforeAll(() => {
  base = mkdtempSync(join(tmpdir(), "scan-state-"));
  missing = join(base, "this-dir-does-not-exist");
  emptyDir = join(base, "empty");
  dirWithFile = join(base, "has-file");
  mkdirSync(emptyDir);
  mkdirSync(dirWithFile);
  writeFileSync(join(dirWithFile, "notes.txt"), "这里只是一句普通的话，没有任何密钥");
});

afterAll(() => {
  rmSync(base, { recursive: true, force: true });
});

describe("路径层：walkFiles 如实报告可用 root 数", () => {
  it("全不存在 → validRootCount=0，且每个路径都进 skipped", () => {
    const res = walkFiles([missing]);
    expect(res.rootCount).toBe(1);
    expect(res.validRootCount).toBe(0);
    expect(res.files).toEqual([]);
    expect(res.skipped.some((s) => s.reason === "不存在或不可访问")).toBe(true);
  });

  it("一个存在 + 一个不存在 → validRootCount=1 / rootCount=2", () => {
    const res = walkFiles([dirWithFile, missing]);
    expect(res.rootCount).toBe(2);
    expect(res.validRootCount).toBe(1);
    expect(res.files.length).toBe(1);
  });

  it("空目录也是有效 root（能读空 ≠ 打不开）", () => {
    const res = walkFiles([emptyDir]);
    expect(res.validRootCount).toBe(1);
    expect(res.files).toEqual([]);
  });
});

describe("判定层：computeScanState 的三态与两个边界", () => {
  const fakeWalk = (over: Partial<WalkResult>): WalkResult => ({
    files: [],
    skipped: [],
    validRootCount: 1,
    rootCount: 1,
    unreadableRoots: [],
    ...over,
  });
  const oneFile = [{} as PathInfo];

  it("root 全不可用 → nothing-to-scan（即使找到了 0 个文件）", () => {
    expect(
      computeScanState({
        walk: fakeWalk({ validRootCount: 0, rootCount: 2 }),
        filesScanned: 0,
        filesAttempted: 0,
      }),
    ).toBe("nothing-to-scan");
  });

  // 这一条曾经是错的：只要有 TODO 子目录读不了就判「无法观测」→ 用户扫个正常空目录被 exit 6 打断。
  // 正确口径：只有 **root 本身**读不了才算没观测到；子目录读不了只是少扫一块，仍算扫过。
  it("子目录不可读 ≠ 无法观测（可读空目录仍算 scanned）", () => {
    expect(
      computeScanState({
        walk: fakeWalk({
          validRootCount: 1,
          rootCount: 1,
          skipped: [{ path: "/root/.Trashes", reason: "目录不可读" }],
        }),
        filesScanned: 0,
        filesAttempted: 0,
      }),
    ).toBe("scanned");
  });

  it("root 本身不可读 → nothing-to-scan", () => {
    expect(
      computeScanState({
        walk: fakeWalk({ validRootCount: 0, rootCount: 1, unreadableRoots: ["/root"] }),
        filesScanned: 0,
        filesAttempted: 0,
      }),
    ).toBe("nothing-to-scan");
  });

  it("可读目录 + 一个不可用 root → partial（不是 scanned）且没有候选文件时也要标出", () => {
    // agy 指出的漏判：filesAttempted=0 时旧代码直接返回 scanned，丢掉了「有一个 root 没用上」
    expect(
      computeScanState({
        walk: fakeWalk({ files: [], validRootCount: 1, rootCount: 2 }),
        filesScanned: 0,
        filesAttempted: 0,
      }),
    ).toBe("partial");
  });

  it("找到文件但一个都没读成（全读取失败）→ nothing-to-scan", () => {
    expect(
      computeScanState({
        walk: fakeWalk({ files: oneFile }),
        filesScanned: 0,
        filesAttempted: 1,
      }),
    ).toBe("nothing-to-scan");
  });

  it("候选全被扩展名筛掉（只剩图片）→ scanned，不是无法观测", () => {
    expect(
      computeScanState({
        walk: fakeWalk({ files: oneFile }),
        filesScanned: 0,
        filesAttempted: 0,
      }),
    ).toBe("scanned");
  });

  it("读到文件且有 root 不可用 → partial", () => {
    expect(
      computeScanState({
        walk: fakeWalk({ files: oneFile, validRootCount: 1, rootCount: 2 }),
        filesScanned: 1,
        filesAttempted: 1,
      }),
    ).toBe("partial");
  });
});

describe("编排层：scan-files / scan-linked 的 scanState", () => {
  it("scan-files 全不存在 → nothing-to-scan，且 findings 为空", async () => {
    const res = await scanFileSecrets({ roots: [missing] });
    expect(res.scanState).toBe("nothing-to-scan");
    expect(res.stats.scanState).toBe("nothing-to-scan");
    expect(res.stats.validRootCount).toBe(0);
    expect(res.findings).toEqual([]);
  });

  it("scan-files 空目录 → scanned（真扫描，只是 0 个文件）", async () => {
    const res = await scanFileSecrets({ roots: [emptyDir] });
    expect(res.scanState).toBe("scanned");
    expect(res.stats.filesScanned).toBe(0);
  });

  it("scan-files 部分可用 → partial，并保留 skipped 原因", async () => {
    const res = await scanFileSecrets({ roots: [dirWithFile, missing] });
    expect(res.scanState).toBe("partial");
    expect(res.stats.rootCount).toBe(2);
    expect(res.stats.validRootCount).toBe(1);
    expect(res.skipped.some((s) => s.reason === "不存在或不可访问")).toBe(true);
  });

  it("scan-linked 全不存在 → nothing-to-scan，且不触发余额查询", async () => {
    const res = await scanWithValue({ roots: [missing], queryBalances: false });
    expect(res.scanState).toBe("nothing-to-scan");
    expect(res.results).toEqual([]);
  });

  it("scan-linked 部分可用 → partial", async () => {
    const res = await scanWithValue({ roots: [dirWithFile, missing], queryBalances: false });
    expect(res.scanState).toBe("partial");
  });
});

describe("渲染层：无法观测时不许出现『没有发现』", () => {
  it("renderFindings 首行是 ❌ 无法扫描，且全文不含『没有发现』", async () => {
    const res = await scanFileSecrets({ roots: [missing] });
    const text = renderFindings(res.findings, res.stats, summarizeSkipped(res.skipped));
    const lines = text.split("\n");
    expect(lines[0]).toContain("❌ 无法扫描");
    expect(lines[0]).toContain("1 个路径都不可访问");
    expect(text).not.toContain("没有发现");
    expect(text).not.toContain("✅");
  });

  it("renderScanWithValue 同样只报无法扫描", async () => {
    const res = await scanWithValue({ roots: [missing], queryBalances: false });
    const text = renderScanWithValue(res, { valued: false });
    expect(text.split("\n")[0]).toContain("❌ 无法扫描");
    expect(text).not.toContain("没有发现");
  });

  it("空目录渲染出『扫了 0 个文件』，仍是 scanned 口径", async () => {
    const res = await scanFileSecrets({ roots: [emptyDir] });
    const text = renderFindings(res.findings, res.stats, summarizeSkipped(res.skipped));
    expect(text).toContain("扫了 0 个文件");
    expect(text).toContain("没有发现");
  });

  it("partial 渲染出『N 个路径不可用』且明确说不完整", async () => {
    const res = await scanFileSecrets({ roots: [dirWithFile, missing] });
    const text = renderFindings(res.findings, res.stats, summarizeSkipped(res.skipped));
    expect(text).toContain("1 个路径不可用");
    expect(text).toContain("不完整");
  });
});

describe("CLI 层：P3/P4 全不存在必须硬失败（退出码 6）", () => {
  it("P3 scan-linked 不存在目录 → 6，stdout 含『无法扫描』不含『没有发现』", () => {
    const r = run(["scan-linked", missing, "--no-value", "--no-cache"]);
    expect(r.status).toBe(6);
    expect(r.stdout).toContain("无法扫描");
    expect(r.stdout).not.toContain("没有发现");
    expect(r.stdout).not.toContain("✅");
    expect(r.stderr).toContain("退出码 6");
  });

  it("P4 scan-files 不存在目录 → 6，同口径", () => {
    const r = run(["scan-files", missing, "--no-cache"]);
    expect(r.status).toBe(6);
    expect(r.stdout).toContain("无法扫描");
    expect(r.stdout).not.toContain("没有发现");
    expect(r.stderr).toContain("退出码 6");
  });
});

describe("CLI 层：P5 空目录 ≠ 无法扫描", () => {
  it("scan-linked 空目录 → 0，并明说扫了 0 个文件", () => {
    const r = run(["scan-linked", emptyDir, "--no-value", "--no-cache"]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("扫了 0 个文件");
    expect(r.stdout).toContain("没有发现");
  });

  it("scan-files 空目录 → 0，并明说扫了 0 个文件", () => {
    const r = run(["scan-files", emptyDir, "--no-cache"]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("扫了 0 个文件");
    expect(r.stdout).toContain("没有发现");
  });
});

describe("CLI 层：P6 部分可用仍算可观测", () => {
  it("一个存在 + 一个不存在 → 0，报告含『1 个路径不可用』", () => {
    const r = run(["scan-linked", dirWithFile, missing, "--no-value", "--no-cache"]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("1 个路径不可用");
    expect(r.stdout).toContain("没有发现");
  });
});

describe("CLI 层：P7 --json 带 scanState", () => {
  it("scan-files --json 全不存在 → stats.scanState = nothing-to-scan", () => {
    const r = run(["scan-files", missing, "--no-cache", "--json"]);
    expect(r.status).toBe(6);
    const parsed = JSON.parse(r.stdout) as { stats: { scanState: string } };
    expect(parsed.stats.scanState).toBe("nothing-to-scan");
  });

  it("scan-linked --json 部分可用 → 顶层 scanState = partial", () => {
    const r = run(["scan-linked", dirWithFile, missing, "--no-value", "--no-cache", "--json"]);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout) as { scanState: string; stats: { scanState: string } };
    expect(parsed.scanState).toBe("partial");
    expect(parsed.stats.scanState).toBe("partial");
  });
});

// ── 第 5 例：scan-images 的同类假阴性（DSH 补，cheap 报告后套用同一口径）──
describe("scan-images 也必须区分「无法观测」与「观测到 0」", () => {
  it("路径全不存在 → scanState=nothing-to-scan", async () => {
    const { scanImageSecrets } = await import("../src/hygiene/scanImages.js");
    const res = await scanImageSecrets({ roots: ["/tmp/definitely-not-here-xyz-image"] });
    expect(res.scanState).toBe("nothing-to-scan");
    // 状态也要进 stats，渲染层是从 stats 读的
    expect(res.stats.scanState).toBe("nothing-to-scan");
  });

  it("空目录 → scanState=scanned（真扫了，只是没图）", async () => {
    const { scanImageSecrets } = await import("../src/hygiene/scanImages.js");
    const { mkdtempSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const dir = mkdtempSync(join(tmpdir(), "empty-img-"));
    try {
      const res = await scanImageSecrets({ roots: [dir] });
      expect(res.scanState).toBe("scanned");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ── agy 第 2 轮指出的补充边界（DSH 修）──
describe("补充边界：单文件 root / 部分失败 / 截断", () => {
  const walkOf = (over: Partial<WalkResult>): WalkResult => ({
    files: [],
    skipped: [],
    validRootCount: 1,
    rootCount: 1,
    unreadableRoots: [],
    ...over,
  });
  it("单文件作为 root 必须可扫（曾经被 readdir 复核误杀成 exit 6）", async () => {
    const { walkFiles } = await import("../src/hygiene/paths.js");
    const { writeFileSync, mkdtempSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const dir = mkdtempSync(join(tmpdir(), "single-root-"));
    const f = join(dir, "one.txt");
    try {
      writeFileSync(f, "hello");
      const res = walkFiles([f]);
      expect(res.validRootCount).toBe(1);
      expect(res.files.length).toBe(1);
      expect(res.unreadableRoots).toEqual([]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("部分文件读不成 → partial（不能宣称扫完）", () => {
    expect(
      computeScanState({
        walk: walkOf({ files: [{} as PathInfo, {} as PathInfo] }),
        filesScanned: 1,
        filesAttempted: 2,
      }),
    ).toBe("partial");
  });

  it("达到 maxFiles 上限必须留痕（不许静默截断）", async () => {
    const { walkFiles } = await import("../src/hygiene/paths.js");
    const { writeFileSync, mkdtempSync, rmSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const dir = mkdtempSync(join(tmpdir(), "maxfiles-"));
    try {
      for (let i = 0; i < 5; i++) writeFileSync(join(dir, `f${i}.txt`), "x");
      const res = walkFiles([dir], { maxFiles: 2 });
      expect(res.files.length).toBe(2);
      expect(res.skipped.some((s) => s.reason.includes("文件数上限"))).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
