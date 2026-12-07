import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { scanAiLogs, renderAiLogScan } from "../src/hygiene/aiLogs.js";
import { scanT3Sqlite } from "../src/hygiene/aiLogsT3.js";

const nodeRequire = createRequire(import.meta.url);

// node:sqlite 是 Node >= 22.5 才有的内置模块；CI 还跑 Node 20，那里必须整组跳过，
// 不能用顶层 require 把整个测试文件搞崩（这本身就是"环境不支持 ≠ 干净"的同一条原则）。
let DatabaseSync: typeof import("node:sqlite").DatabaseSync | null = null;
try {
  DatabaseSync = (nodeRequire("node:sqlite") as typeof import("node:sqlite")).DatabaseSync;
} catch {
  DatabaseSync = null;
}
const SQLITE_AVAILABLE = typeof DatabaseSync === "function";

// 标准 BIP39 公开测试向量（24 词，断言会被标记 isTestVector，不与真实密钥混淆）
const PUBLIC_TEST_VECTOR =
  Array(23).fill("abandon").join(" ") + " art";
// 非公开样例 64-hex 私钥（随机合成，仅用于单测，非真实钱包）
const SYNTHETIC_HEX_KEY = "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d";
// 纯 sha256 哈希（无密钥上下文）——必须被降级而不是误报
const HASH_NOISE = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

function createDb(path: string, rows: {
  threadId: string;
  ordinal: number;
  type: string;
  updatedAt: string;
  payload: unknown;
}[]): void {
  const db = new DatabaseSync!(path);
  db.exec(`
    CREATE TABLE orchestration_v2_projection_turn_items (
      turn_item_id TEXT PRIMARY KEY,
      thread_id TEXT NOT NULL,
      run_id TEXT,
      node_id TEXT,
      provider_thread_id TEXT,
      provider_turn_id TEXT,
      parent_item_id TEXT,
      ordinal INTEGER NOT NULL,
      type TEXT NOT NULL,
      status TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      payload_json TEXT NOT NULL
    );
  `);
  const stmt = db.prepare(
    `INSERT INTO orchestration_v2_projection_turn_items
       (turn_item_id, thread_id, ordinal, type, status, updated_at, payload_json)
     VALUES (?, ?, ?, ?, 'completed', ?, ?)`,
  );
  for (const row of rows) {
    stmt.run(
      `${row.threadId}:${row.ordinal}`,
      row.threadId,
      row.ordinal,
      row.type,
      row.updatedAt,
      JSON.stringify(row.payload),
    );
  }
  db.close();
}

describe.skipIf(!SQLITE_AVAILABLE)("aiLogs / T3 Code SQLite", () => {
  let tmp: string;

  beforeEach(() => {
    tmp = mkdtempSync(join(tmpdir(), "reclaim-t3-"));
  });

  afterEach(() => {
    rmSync(tmp, { recursive: true, force: true });
  });

  it("只读扫描 SQLite turn_items，命中助记词/私钥，且报告永不含明文", async () => {
    const dir = join(tmp, ".t3", "userdata");
    mkdirSync(dir, { recursive: true });
    const dbPath = join(dir, "statev2.sqlite");
    createDb(dbPath, [
      {
        threadId: "thread-a",
        ordinal: 1,
        type: "user_message",
        updatedAt: "2026-11-30T10:00:00.000Z",
        payload: { type: "user_message", text: `备份一下：${PUBLIC_TEST_VECTOR}` },
      },
      {
        threadId: "thread-a",
        ordinal: 2,
        type: "command_execution",
        updatedAt: "2026-11-30T10:01:00.000Z",
        payload: {
          type: "command_execution",
          command: "export PRIVATE_KEY=0x" + SYNTHETIC_HEX_KEY,
          output: "ok",
        },
      },
      {
        threadId: "thread-a",
        ordinal: 3,
        type: "tool_result",
        updatedAt: "2026-11-30T10:02:00.000Z",
        payload: { type: "tool_result", output: `sha256: ${HASH_NOISE}` },
      },
    ]);

    const res = await scanAiLogs({ roots: [dbPath] });
    expect(res.scanState).toBe("scanned");
    expect(res.stats.toolsScanned).toEqual(["t3"]);
    expect(res.stats.filesScanned).toBe(1); // 1 个线程 ≈ 1 个会话

    const kinds = res.findings.map((f) => f.kind);
    expect(kinds).toContain("mnemonic-valid");
    expect(kinds).toContain("privkey-hex");
    // 纯 sha256 无密钥上下文 → 必须被降级过滤，不能误报
    expect(res.findings.some((f) => f.fingerprint === HASH_NOISE.slice(0, 12))).toBe(false);

    const mnemonic = res.findings.find((f) => f.kind === "mnemonic-valid");
    expect(mnemonic?.isTestVector).toBe(true);
    expect(mnemonic?.exposureLevel).toBe("local-ai-log");
    expect(mnemonic?.path).toContain("#thread:thread-a");
    expect(mnemonic?.line).toBe(1);

    // 铁律：输出永不含明文
    const report = renderAiLogScan(res) + JSON.stringify(res);
    expect(report).not.toContain(PUBLIC_TEST_VECTOR);
    expect(report).not.toContain(SYNTHETIC_HEX_KEY);
  });

  it("maxThreads 按最近更新排序，只扫最新线程", async () => {
    const dir = join(tmp, ".t3", "userdata");
    mkdirSync(dir, { recursive: true });
    const dbPath = join(dir, "statev2.sqlite");
    createDb(dbPath, [
      {
        threadId: "old-thread",
        ordinal: 1,
        type: "user_message",
        updatedAt: "2026-11-01T00:00:00.000Z",
        payload: { text: `旧会话 ${PUBLIC_TEST_VECTOR}` },
      },
      {
        threadId: "new-thread",
        ordinal: 1,
        type: "user_message",
        updatedAt: "2026-11-30T00:00:00.000Z",
        payload: { text: "新会话，没有密钥" },
      },
    ]);

    const outcome = await scanT3Sqlite(dbPath, {
      maxThreads: 1,
      scanText: () => [],
    });
    expect(outcome.supported).toBe(true);
    expect(outcome.threadsScanned).toBe(1);
    expect(outcome.itemsScanned).toBe(1);
  });

  it("sinceMs 过滤旧线程后诚实报告 nothing-to-scan（而不是谎报干净）", async () => {
    const dir = join(tmp, ".t3", "userdata");
    mkdirSync(dir, { recursive: true });
    const dbPath = join(dir, "statev2.sqlite");
    createDb(dbPath, [
      {
        threadId: "old-thread",
        ordinal: 1,
        type: "user_message",
        updatedAt: "2026-11-01T00:00:00.000Z",
        payload: { text: `旧会话 ${PUBLIC_TEST_VECTOR}` },
      },
    ]);

    const res = await scanAiLogs({ roots: [dbPath], sinceMs: Date.parse("2026-11-30T00:00:00.000Z") });
    expect(res.stats.filesScanned).toBe(0);
    expect(res.scanState).toBe("nothing-to-scan");
    expect(res.findings).toHaveLength(0);
  });
});
