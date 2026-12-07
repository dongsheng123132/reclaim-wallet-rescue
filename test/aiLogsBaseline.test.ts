// 基线（定时复查只报变化）回归：
//   - 文件里只有指纹，没有明文；
//   - 新增 / 已消失 / 未变三态正确；
//   - 不完整扫描保存基线时只增不减，不能把没扫到的旧命中当成已清理；
//   - --fail-on-new 给出可脚本化的退出码 3。

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { entropyToMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import {
  buildBaseline,
  compareBaseline,
  baselineKey,
  loadBaseline,
  saveBaseline,
} from "../src/hygiene/aiLogsBaseline.js";

const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const TSX = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
const REPO = fileURLToPath(new URL("..", import.meta.url));

function run(args: string[]) {
  const r = spawnSync(process.execPath, [TSX, CLI, ...args], {
    cwd: REPO,
    encoding: "utf8",
    timeout: 120000,
    env: { ...process.env, NO_COLOR: "1" },
  });
  if (r.error) throw r.error;
  return r;
}

// 动态派生，确保通过 BIP39 校验和且不落在公开样例表里
const MNEMONIC_A = entropyToMnemonic(
  Buffer.from([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x0f, 0xf1]),
  wordlist,
);
const MNEMONIC_B = entropyToMnemonic(
  Buffer.from([0xde, 0xad, 0xbe, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76]),
  wordlist,
);

describe("aiLogsBaseline（纯函数）", () => {
  let tmp: string;

  beforeEach(() => {
    tmp = mkdtempSync(join(tmpdir(), "reclaim-base-"));
  });

  afterEach(() => {
    rmSync(tmp, { recursive: true, force: true });
  });

  it("构建时按身份键去重排序；保存文件权限 0600 且不含明文", () => {
    const snapshot = buildBaseline(
      [
        { tool: "codex", kind: "mnemonic-valid", fingerprint: "aaaaaaaaaaaa", isTestVector: false },
        { tool: "codex", kind: "mnemonic-valid", fingerprint: "aaaaaaaaaaaa", isTestVector: false },
        { tool: "t3", kind: "privkey-hex", fingerprint: "bbbbbbbbbbbb", isTestVector: true },
      ],
      new Date("2026-12-01T00:00:00.000Z"),
    );
    expect(snapshot.entries).toHaveLength(2);
    expect(snapshot.createdAt).toBe("2026-12-01T00:00:00.000Z");

    const path = join(tmp, "baseline.json");
    saveBaseline(path, snapshot);
    expect(statSync(path).mode & 0o777).toBe(0o600);

    const raw = readFileSync(path, "utf8");
    expect(raw).not.toContain(MNEMONIC_A);
    expect(raw).not.toContain(MNEMONIC_B);

    const loaded = loadBaseline(path);
    expect(loaded.baseline.entries).toEqual(snapshot.entries);
  });

  it("compareBaseline 正确给出新增 / 已消失 / 未变", () => {
    const baseline = buildBaseline([
      { tool: "codex", kind: "mnemonic-valid", fingerprint: "aaaaaaaaaaaa", isTestVector: false },
      { tool: "codex", kind: "privkey-hex", fingerprint: "bbbbbbbbbbbb", isTestVector: false },
    ]);
    const diff = compareBaseline(baseline, [
      { tool: "codex", kind: "mnemonic-valid", fingerprint: "aaaaaaaaaaaa", isTestVector: false },
      { tool: "t3", kind: "mnemonic-valid", fingerprint: "cccccccccccc", isTestVector: false },
    ]);
    expect(diff.newEntries.map(baselineKey)).toEqual(["t3:mnemonic-valid:cccccccccccc"]);
    expect(diff.resolvedEntries.map(baselineKey)).toEqual(["codex:privkey-hex:bbbbbbbbbbbb"]);
    expect(diff.unchangedCount).toBe(1);
  });

  it("不支持/损坏的基线文件必须报错，不能静默当成空基线", () => {
    const bad = join(tmp, "bad.json");
    writeFileSync(bad, JSON.stringify({ version: 2, createdAt: "x", entries: [] }));
    expect(() => loadBaseline(bad)).toThrow(/格式不支持/);
    writeFileSync(bad, "{not json");
    expect(() => loadBaseline(bad)).toThrow(/不是合法 JSON/);
  });
});

describe("scan-ai-logs 基线端到端", () => {
  let tmp: string;
  let logs: string;
  let baselinePath: string;

  beforeEach(() => {
    tmp = mkdtempSync(join(tmpdir(), "reclaim-base-cli-"));
    logs = join(tmp, ".codex", "sessions");
    mkdirSync(logs, { recursive: true });
    baselinePath = join(tmp, "baseline.json");
  });

  afterEach(() => {
    rmSync(tmp, { recursive: true, force: true });
  });

  function writeSession(name: string, mnemonic: string): void {
    writeFileSync(join(logs, name), JSON.stringify({ role: "user", text: `备份：${mnemonic}` }) + "\n");
  }

  it("保存基线 → 新增告警（exit 3）→ 移除后报已消失，且基线永不含明文", () => {
    writeSession("a.jsonl", MNEMONIC_A);

    const first = run(["scan-ai-logs", logs, "--json", "--save-baseline", baselinePath]);
    expect(first.status).toBe(0);
    const firstJson = JSON.parse(first.stdout);
    expect(firstJson.findings.length).toBeGreaterThan(0);
    expect(existsSync(baselinePath)).toBe(true);
    const baselineRaw = readFileSync(baselinePath, "utf8");
    expect(baselineRaw).not.toContain(MNEMONIC_A);

    // 新增第二个会话（不同助记词）→ 基线对比只应把它算作新增
    writeSession("b.jsonl", MNEMONIC_B);
    const second = run([
      "scan-ai-logs",
      logs,
      "--json",
      "--baseline",
      baselinePath,
      "--save-baseline",
      baselinePath,
      "--fail-on-new",
    ]);
    expect(second.status).toBe(3);
    const secondJson = JSON.parse(second.stdout);
    expect(secondJson.baseline.newRealCount).toBe(1);
    expect(secondJson.baseline.newCount).toBe(1);
    expect(secondJson.baseline.resolvedCount).toBe(0);
    const newFinding = secondJson.findings.find((f: { isNew?: boolean }) => f.isNew === true);
    expect(newFinding).toBeTruthy();

    // 移除第二个会话 → 基线里那条应报「已消失」
    rmSync(join(logs, "b.jsonl"));
    const third = run(["scan-ai-logs", logs, "--json", "--baseline", baselinePath]);
    expect(third.status).toBe(0);
    const thirdJson = JSON.parse(third.stdout);
    expect(thirdJson.baseline.newCount).toBe(0);
    expect(thirdJson.baseline.resolvedCount).toBe(1);
  });

  it("不完整扫描保存基线时只增不减：没扫到的旧命中不能被当成已清理", () => {
    writeSession("a.jsonl", MNEMONIC_A);
    expect(run(["scan-ai-logs", logs, "--json", "--save-baseline", baselinePath]).status).toBe(0);

    // 第二次只扫另一个目录，并故意带一个不存在的 root → scanState=partial
    const otherLogs = join(tmp, ".claude", "projects");
    mkdirSync(otherLogs, { recursive: true });
    writeFileSync(join(otherLogs, "b.jsonl"), JSON.stringify({ text: MNEMONIC_B }) + "\n");

    const partial = run([
      "scan-ai-logs",
      otherLogs,
      join(tmp, "does-not-exist"),
      "--json",
      "--baseline",
      baselinePath,
      "--save-baseline",
      baselinePath,
    ]);
    expect(partial.status).toBe(0);
    const partialJson = JSON.parse(partial.stdout);
    expect(partialJson.scanState).toBe("partial");
    expect(partialJson.baseline.resolvedCount).toBe(1); // A 没扫到
    expect(partialJson.baseline.newCount).toBe(1); // B 是新命中

    // 但基线文件必须仍然包含 A（只增不减）
    const saved = loadBaseline(baselinePath).baseline;
    const keys = saved.entries.map(baselineKey);
    expect(keys.some((k) => k.startsWith("codex:mnemonic-valid:"))).toBe(true);
    expect(keys.some((k) => k.startsWith("claude:mnemonic-valid:"))).toBe(true);
  });

  it("基线文件不存在 / --fail-on-new 缺基线 → exit 1 且明确报错", () => {
    const missing = run(["scan-ai-logs", logs, "--json", "--baseline", join(tmp, "nope.json")]);
    expect(missing.status).toBe(1);
    expect(missing.stderr).toContain("基线文件不存在");

    writeSession("a.jsonl", MNEMONIC_A);
    const noBaseline = run(["scan-ai-logs", logs, "--fail-on-new"]);
    expect(noBaseline.status).toBe(1);
    expect(noBaseline.stderr).toContain("--baseline");
  });

  it("什么都没扫到时拒绝写基线（exit 6），不能把空结果固化成基线", () => {
    const empty = join(tmp, "empty-logs");
    mkdirSync(empty, { recursive: true });
    const r = run(["scan-ai-logs", empty, "--json", "--save-baseline", baselinePath]);
    expect(r.status).toBe(6);
    expect(existsSync(baselinePath)).toBe(false);
    expect(r.stderr).toContain("拒绝写基线");
  });
});
