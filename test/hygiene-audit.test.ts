// M7+ 时间窗快扫（--since）与负证据审计清单（--skipped-out）
//
// 这两项能力都源自"应急快扫"场景：用户刚把助记词粘到某个地方，想立刻知道"是不是刚写的那个文件"。
// 它们的风险也同源 —— **缩小观测范围**。所以测试的重点不是"能跑通"，而是守住两条线：
//   1. 被时间窗跳过的文件绝不能进缓存（否则之后的全盘扫描会永久漏掉它，是假阴性）；
//   2. 报告不能把"只看了最近 7 天"说成"整台机器干净"（不许出现裸的 ✅）。
// 负证据清单这一侧守的是第三条铁律：清单里只有路径和原因，永不含任何文件内容/明文。

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  classifySkippedReason,
  parseSinceSpec,
  scanFileSecrets,
  writeSkippedJsonl,
} from "../src/hygiene/index.js";
import { renderFindings, summarizeSkipped } from "../src/hygiene/report.js";
import { emptyCache, isCacheHit } from "../src/hygiene/cache.js";

const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const TSX = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
const REPO = fileURLToPath(new URL("..", import.meta.url));

/** 公开的 BIP39 测试词（校验和合法，无任何真实资产） */
const VALID_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const DAY = 24 * 60 * 60_000;
/** 固定的"现在"：2026-11-15T12:00:00Z，让绝对日期的断言与跑测试那天无关 */
const NOW = Date.UTC(2026, 10, 15, 12, 0, 0);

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

describe("parseSinceSpec：相对时间窗", () => {
  it("30m / 24h / 7d / 2w 都按对应毫秒数从 nowMs 往回推", () => {
    expect(parseSinceSpec("30m", NOW)).toBe(NOW - 30 * 60_000);
    expect(parseSinceSpec("24h", NOW)).toBe(NOW - 24 * 60 * 60_000);
    expect(parseSinceSpec("7d", NOW)).toBe(NOW - 7 * DAY);
    expect(parseSinceSpec("2w", NOW)).toBe(NOW - 14 * DAY);
  });

  it("单位大小写不敏感", () => {
    expect(parseSinceSpec("24H", NOW)).toBe(NOW - DAY);
    expect(parseSinceSpec("7D", NOW)).toBe(NOW - 7 * DAY);
  });
});

describe("parseSinceSpec：绝对日期", () => {
  it("YYYY-MM-DD 按 UTC 00:00 解释", () => {
    expect(parseSinceSpec("2026-11-01", NOW)).toBe(Date.UTC(2026, 10, 1));
  });

  it("完整 ISO-8601 按字面解析", () => {
    expect(parseSinceSpec("2026-11-01T00:00:00Z", NOW)).toBe(Date.UTC(2026, 10, 1));
    expect(parseSinceSpec("2026-11-01T12:30:00Z", NOW)).toBe(Date.UTC(2026, 10, 1, 12, 30));
  });

  it("刚好压在允许的 60 秒容差内不算未来", () => {
    const almostNow = new Date(NOW + 30_000).toISOString();
    expect(parseSinceSpec(almostNow, NOW)).toBe(NOW + 30_000);
  });
});

describe("parseSinceSpec：非法输入必须硬失败（绝不回落默认值）", () => {
  for (const bad of ["abc", "", "7", "d7", "0d", "0h", "-5h", "7d5", "2026-99-99", "2026-02-30"]) {
    it(`「${bad}」抛中文错误`, () => {
      expect(() => parseSinceSpec(bad, NOW)).toThrow(/--since/);
    });
  }

  it("0d 明确提示数值必须 ≥1（否则窗口塌成此刻之后，会扫出一份空结果）", () => {
    expect(() => parseSinceSpec("0d", NOW)).toThrow(/≥1/);
  });

  it("未来时间被拒（否则一个文件都扫不到）", () => {
    expect(() => parseSinceSpec("2099-01-01", NOW)).toThrow(/未来/);
    expect(() => parseSinceSpec("2026-11-16T00:00:00Z", NOW)).toThrow(/未来/);
  });
});

let base: string;
let root: string;
let outside: string;

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), "hygiene-audit-"));
  root = join(base, "root");
  outside = join(base, "outside");
  mkdirSync(root);
  mkdirSync(outside);
});

afterEach(() => {
  rmSync(base, { recursive: true, force: true });
});

describe("scanFileSecrets --since：只扫窗内文件，且被跳过的文件绝不入缓存", () => {
  it("只读窗内的新文件、旧文件计入 sinceSkipped", async () => {
    const oldFile = join(root, "old-notes.txt");
    const newFile = join(root, "new-notes.txt");
    writeFileSync(oldFile, VALID_MNEMONIC + "\n");
    writeFileSync(newFile, "今天写的一点笔记，没有任何密钥\n");
    const tenDaysAgo = new Date(Date.now() - 10 * DAY);
    utimesSync(oldFile, tenDaysAgo, tenDaysAgo);

    const res = await scanFileSecrets({
      roots: [root],
      sinceMs: Date.now() - DAY,
      cache: null,
    });

    expect(res.sinceSkipped).toBe(1);
    expect(res.stats.sinceSkipped).toBe(1);
    expect(typeof res.stats.sinceCutoffMs).toBe("number");
    expect(res.findings).toHaveLength(0);
    expect(res.stats.filesScanned).toBe(1);
    expect(res.stats.filesAttempted).toBe(1);
    // 目录可访问 → 不是"无法观测"
    expect(res.scanState).toBe("scanned");
    expect(res.skipped.some((s) => s.path === realpathSync(oldFile))).toBe(true);
  });

  it("旧文件不会被 markClean：之后不带 --since 的扫描必须把它抓出来", async () => {
    const oldFile = join(root, "old-notes.txt");
    const newFile = join(root, "new-notes.txt");
    writeFileSync(oldFile, VALID_MNEMONIC + "\n");
    writeFileSync(newFile, "干净内容\n");
    const tenDaysAgo = new Date(Date.now() - 10 * DAY);
    utimesSync(oldFile, tenDaysAgo, tenDaysAgo);

    const cache = emptyCache();
    const oldReal = realpathSync(oldFile);
    const newReal = realpathSync(newFile);

    const windowed = await scanFileSecrets({ roots: [root], sinceMs: Date.now() - DAY, cache });
    expect(windowed.findings).toHaveLength(0);
    // 关键断言：窗外的文件既不在缓存里，也没有被当成命中
    expect(cache.clean[oldReal]).toBeUndefined();
    expect(isCacheHit(cache, oldReal, statSync(oldReal).mtimeMs, statSync(oldReal).size)).toBe(false);
    // 窗内干净文件照常入缓存（增量缓存能力不受影响）
    expect(cache.clean[newReal]).toBeDefined();

    // 同一份缓存、不带时间窗再扫一次：旧文件里的助记词必须被抓出来
    const full = await scanFileSecrets({ roots: [root], cache });
    const hit = full.findings.find((f) => f.path === oldReal);
    expect(hit).toBeDefined();
    expect(hit?.kind).toBe("mnemonic-valid");
    expect(full.sinceSkipped).toBe(0);
  });

  it("报告不许只打裸的 ✅：必须注明更早文件未扫", async () => {
    const oldFile = join(root, "old-notes.txt");
    writeFileSync(oldFile, VALID_MNEMONIC + "\n");
    writeFileSync(join(root, "new-notes.txt"), "干净内容\n");
    const tenDaysAgo = new Date(Date.now() - 10 * DAY);
    utimesSync(oldFile, tenDaysAgo, tenDaysAgo);

    const res = await scanFileSecrets({ roots: [root], sinceMs: Date.now() - DAY, cache: null });
    const text = renderFindings(res.findings, res.stats, summarizeSkipped(res.skipped));

    expect(text).toContain("⏱️");
    expect(text).toContain("更早文件未扫");
    expect(text).toContain("不等于全盘干净");
    // 假阴性防线：结论行不能是毫无保留的 ✅
    expect(text).not.toContain("✅ 没有发现明文助记词/私钥");
  });

  it("全部文件都在窗内时，仍然给正常的 ✅（不误伤无 --since 的场景）", async () => {
    writeFileSync(join(root, "new-notes.txt"), "干净内容\n");
    const res = await scanFileSecrets({ roots: [root], sinceMs: Date.now() - DAY, cache: null });
    expect(res.sinceSkipped).toBe(0);
    const text = renderFindings(res.findings, res.stats, summarizeSkipped(res.skipped));
    expect(text).toContain("✅ 没有发现明文助记词/私钥");
    expect(text).not.toContain("更早文件未扫");
  });

  it("不传 --since 时行为与旧版一致：没有时间窗字段、正常抓命中", async () => {
    writeFileSync(join(root, "old-notes.txt"), VALID_MNEMONIC + "\n");
    const res = await scanFileSecrets({ roots: [root], cache: null });
    expect(res.sinceSkipped).toBe(0);
    expect(res.stats.sinceCutoffMs).toBeUndefined();
    expect(res.findings).toHaveLength(1);
    const text = renderFindings(res.findings, res.stats, summarizeSkipped(res.skipped));
    expect(text).not.toContain("⏱️");
  });
});

describe("classifySkippedReason：把自由文本归一到可筛选类别", () => {
  const cases: [string, string][] = [
    ["symlink 未跟随（默认安全策略）", "symlink"],
    ["越界（symlink 指向白名单外）", "symlink"],
    ["失效 symlink", "symlink"],
    ["超过单文件上限 8388608 字节", "oversized"],
    ["达到文件数上限 200000，其余文件未扫描", "truncated"],
    ["目录不可读", "permission"],
    ["不可访问", "permission"],
    ["读取失败：EIO: i/o error, open '/x'", "read-error"],
    ["重复文件（同一 inode 已扫）", "other"],
    ["按策略跳过目录", "other"],
    ["早于 --since 时间窗，未读取（不代表干净）", "other"],
  ];
  for (const [reason, category] of cases) {
    it(`「${reason}」→ ${category}`, () => {
      expect(classifySkippedReason(reason)).toBe(category);
    });
  }

  it("超大文件不会被归到 truncated（两者都含「上限」，顺序判错就会看错桶）", () => {
    expect(classifySkippedReason("超过单文件上限 100 字节")).toBe("oversized");
  });
});

describe("writeSkippedJsonl：机器可读、不含明文、权限 0600", () => {
  it("每行一个对象，含 path/reason/category/generatedAt", () => {
    const out = join(base, "skipped.jsonl");
    const at = new Date("2026-11-15T12:00:00Z");
    const n = writeSkippedJsonl(
      out,
      [
        { path: join(root, "big.log"), reason: "超过单文件上限 100 字节" },
        { path: join(root, "link.txt"), reason: "symlink 未跟随（默认安全策略）" },
        { path: join(root, "old.txt"), reason: "早于 --since 时间窗，未读取（不代表干净）" },
      ],
      at,
    );
    expect(n).toBe(3);

    const raw = readFileSync(out, "utf8");
    expect(raw.endsWith("\n")).toBe(true);
    const lines = raw.trimEnd().split("\n");
    expect(lines).toHaveLength(3);
    const records = lines.map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(records[0].category).toBe("oversized");
    expect(records[1].category).toBe("symlink");
    expect(records[2].category).toBe("other");
    for (const r of records) {
      expect(typeof r.path).toBe("string");
      expect(typeof r.reason).toBe("string");
      expect(r.generatedAt).toBe(at.toISOString());
    }
    // 权限必须收紧（清单里有用户文件路径）；Windows 不支持 POSIX mode，由用户目录 ACL 控制
    if (process.platform !== "win32") {
      expect(statSync(out).mode & 0o777).toBe(0o600);
    }
  });

  it("清单里绝不出现任何明文密钥", () => {
    const out = join(base, "skipped.jsonl");
    writeSkippedJsonl(out, [
      { path: join(root, "notes.txt"), reason: "早于 --since 时间窗，未读取（不代表干净）" },
    ]);
    const raw = readFileSync(out, "utf8");
    expect(raw).not.toContain("abandon");
    expect(raw.toLowerCase()).not.toContain("mnemonic");
  });

  it("0 条时写空文件（空清单 = 本次没有漏扫项，是个有效结论）", () => {
    const out = join(base, "empty.jsonl");
    expect(writeSkippedJsonl(out, [])).toBe(0);
    expect(readFileSync(out, "utf8")).toBe("");
  });

  it("目录不存在：清晰报错，不静默建目录、不吞错", () => {
    const out = join(base, "no-such-dir", "skipped.jsonl");
    expect(() => writeSkippedJsonl(out, [])).toThrow(/无法写入负证据清单/);
    expect(() => writeSkippedJsonl(out, [])).toThrow(/目录不存在/);
    expect(existsSync(join(base, "no-such-dir"))).toBe(false);
  });

  it("已存在的宽松权限文件会被回收成 0600（POSIX）", () => {
    const out = join(base, "loose.jsonl");
    writeFileSync(out, "x");
    chmodSync(out, 0o644);
    writeSkippedJsonl(out, [{ path: "/p", reason: "不可访问" }]);
    if (process.platform !== "win32") {
      expect(statSync(out).mode & 0o777).toBe(0o600);
    }
  });
});

// ---------- CLI 端到端：参数严格性 + 负证据清单落盘 ----------

describe("CLI scan-files --since / --skipped-out", () => {
  let cliRoot: string;
  let outFile: string;

  beforeEach(() => {
    cliRoot = join(base, "cli-root");
    mkdirSync(cliRoot);
    writeFileSync(join(cliRoot, "clean.txt"), "清白的一组笔记\n");
    writeFileSync(join(cliRoot, "with-key.txt"), VALID_MNEMONIC + "\n");
    writeFileSync(join(cliRoot, "big.txt"), "x".repeat(600));
    writeFileSync(join(outside, "target.txt"), "外部文件\n");
    symlinkSync(join(outside, "target.txt"), join(cliRoot, "link.txt"));
    outFile = join(base, "skipped.jsonl");
  });

  it("--since bad → 退出码 1、中文报错、不打印任何扫描结论", () => {
    const r = run(["scan-files", cliRoot, "--since", "bad", "--no-cache"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--since");
    expect(r.stdout).not.toContain("扫描位置");
    expect(r.stdout).not.toContain("没有发现");
  });

  it("--skipped-out 缺值 → 退出码 1、绝不写一个名叫 true 的文件", () => {
    const r = run(["scan-files", cliRoot, "--skipped-out"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--skipped-out 需要一个值");
    expect(r.stdout).not.toContain("扫描位置");
  });

  it("--skipped-out 指向不存在的目录 → 扫之前就退出码 1", () => {
    const r = run(["scan-files", cliRoot, "--skipped-out", join(base, "nope", "s.jsonl"), "--no-cache"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("目录不存在");
    expect(r.stdout).not.toContain("扫描位置");
  });

  it("--since 7d 正常跑通，报告带时间窗声明", () => {
    const r = run(["scan-files", cliRoot, "--since", "7d", "--no-cache"]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("⏱️");
    expect(r.stdout).toContain("仅扫描");
  });

  it("--skipped-out 导出合法的负证据清单（超大 + symlink），且不含明文", () => {
    const r = run(["scan-files", cliRoot, "--skipped-out", outFile, "--no-cache", "--max-bytes", "200"]);
    expect(r.status).toBe(0);

    const raw = readFileSync(outFile, "utf8");
    expect(raw.endsWith("\n")).toBe(true);
    const records = raw.trimEnd().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
    const categories = new Set(records.map((x) => x.category));
    expect(categories.has("oversized")).toBe(true);
    expect(categories.has("symlink")).toBe(true);
    // 铁律：清单只指路，绝不带内容
    expect(raw).not.toContain("abandon");
    expect(raw).not.toContain(VALID_MNEMONIC);

    // 终端尾部提示
    expect(r.stdout).toContain("📝 负证据清单已写入");
    expect(r.stdout).toContain("不含明文");
    expect(r.stdout).toContain(outFile);
  });

  it("--json 时 stdout 是纯 JSON，skippedOut 计数进 JSON、人看的提示走 stderr", () => {
    const r = run([
      "scan-files", cliRoot, "--json", "--skipped-out", outFile, "--no-cache", "--max-bytes", "200",
    ]);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout) as {
      stats: { filesScanned: number };
      skippedOut: { path: string; count: number };
    };
    expect(parsed.skippedOut.path).toBe(outFile);
    expect(parsed.skippedOut.count).toBeGreaterThan(0);
    expect(r.stderr).toContain("📝 负证据清单已写入");
    expect(r.stdout).not.toContain("📝");
  });

  it("--json + --since 时旧文件被排除，结论不说「✅」", () => {
    const onlyOld = join(base, "only-old");
    mkdirSync(onlyOld);
    const oldFile = join(onlyOld, "old.txt");
    writeFileSync(oldFile, VALID_MNEMONIC + "\n");
    const tenDaysAgo = new Date(Date.now() - 10 * DAY);
    utimesSync(oldFile, tenDaysAgo, tenDaysAgo);
    writeFileSync(join(onlyOld, "fresh.txt"), "刚写的干净笔记\n");

    const r = run(["scan-files", onlyOld, "--since", "7d", "--json", "--no-cache"]);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout) as {
      stats: { sinceCutoffMs?: number; sinceSkipped?: number };
      findings: { path: string }[];
    };
    expect(typeof parsed.stats.sinceCutoffMs).toBe("number");
    expect(parsed.stats.sinceSkipped).toBe(1);
    expect(parsed.findings).toHaveLength(0);
    expect(r.stdout).not.toContain("✅ 没有发现明文助记词/私钥");

    // 人类可读报告同样不许打裸 ✅
    const human = run(["scan-files", onlyOld, "--since", "7d", "--no-cache"]);
    expect(human.status).toBe(0);
    expect(human.stdout).toContain("更早文件未扫");
    expect(human.stdout).not.toContain("✅ 没有发现明文助记词/私钥");
  });
});
