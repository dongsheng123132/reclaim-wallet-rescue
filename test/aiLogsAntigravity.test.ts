import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { entropyToMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { scanAiLogs, renderAiLogScan } from "../src/hygiene/aiLogs.js";

const nodeRequire = createRequire(import.meta.url);

// node:sqlite 是 Node >= 22.5 才有的内置模块；CI 还跑 Node 20，那里必须整组跳过。
let DatabaseSync: typeof import("node:sqlite").DatabaseSync | null = null;
try {
  DatabaseSync = (nodeRequire("node:sqlite") as typeof import("node:sqlite")).DatabaseSync;
} catch {
  DatabaseSync = null;
}
const SQLITE_AVAILABLE = typeof DatabaseSync === "function";

// 动态派生，确保通过 BIP39 校验和且不在公开样例表里（不与真实资金混淆）
const SYNTHETIC_MNEMONIC = entropyToMnemonic(
  Buffer.from([0x5a, 0x17, 0x93, 0x2c, 0x4d, 0x88, 0x61, 0x0f, 0xbb, 0x34, 0x72, 0xe9, 0x08, 0xa5, 0x3e, 0xd1]),
  wordlist,
);
// 非公开样例 64-hex 私钥（确定性合成，仅用于单测，非真实钱包）
const SYNTHETIC_HEX_KEY = createHash("sha256").update("reclaim-antigravity-test").digest("hex");
// 纯 sha256 哈希（无密钥上下文）——必须被降级而不是误报
const HASH_NOISE = createHash("sha256").update("reclaim-antigravity-noise").digest("hex");

function createStepsDb(path: string, rows: { idx: number; payload: Buffer }[]): void {
  const db = new DatabaseSync!(path);
  db.exec(`
    CREATE TABLE steps (
      idx INTEGER PRIMARY KEY,
      step_type INTEGER NOT NULL DEFAULT 0,
      step_payload BLOB
    );
  `);
  const stmt = db.prepare("INSERT INTO steps (idx, step_type, step_payload) VALUES (?, 1, ?)");
  for (const row of rows) stmt.run(row.idx, row.payload);
  db.close();
}

describe.skipIf(!SQLITE_AVAILABLE)("aiLogs / Antigravity SQLite", () => {
  let tmp: string;

  beforeEach(() => {
    tmp = mkdtempSync(join(tmpdir(), "reclaim-agy-"));
  });

  afterEach(() => {
    rmSync(tmp, { recursive: true, force: true });
  });

  it("只读扫描 Antigravity .db：从 protobuf BLOB 解出助记词/私钥，且报告永不含明文", async () => {
    const dir = join(tmp, ".gemini", "antigravity-cli", "conversations");
    mkdirSync(dir, { recursive: true });
    const dbPath = join(dir, "conv-a.db");
    createStepsDb(dbPath, [
      {
        idx: 1,
        payload: Buffer.from(
          JSON.stringify({
            type: "user_message",
            content: `帮我备份一下：${SYNTHETIC_MNEMONIC}`,
            env: `PRIVATE_KEY=0x${SYNTHETIC_HEX_KEY}`,
          }),
          "utf8",
        ),
      },
      {
        idx: 2,
        payload: Buffer.from(JSON.stringify({ output: `sha256: ${HASH_NOISE}` }), "utf8"),
      },
    ]);

    const res = await scanAiLogs({ homeDir: tmp });
    expect(res.scanState).toBe("scanned");
    expect(res.stats.toolsScanned).toContain("antigravity");
    expect(res.stats.filesScanned).toBe(1); // 一个 .db ≈ 一段会话

    const kinds = res.findings.map((f) => f.kind);
    expect(kinds).toContain("mnemonic-valid");
    expect(kinds).toContain("privkey-hex");
    // 纯 sha256 无密钥上下文 → 必须被降级过滤，不能误报
    expect(res.findings.some((f) => f.fingerprint === HASH_NOISE.slice(0, 12))).toBe(false);

    const mnemonic = res.findings.find((f) => f.kind === "mnemonic-valid");
    expect(mnemonic?.tool).toBe("antigravity");
    expect(mnemonic?.line).toBe(1);
    expect(mnemonic?.detail).toContain("steps");
    expect(mnemonic?.exposureLevel).toBe("local-ai-log");

    // 铁律：输出永不含明文
    const report = renderAiLogScan(res) + JSON.stringify(res);
    expect(report).not.toContain(SYNTHETIC_MNEMONIC);
    expect(report).not.toContain(SYNTHETIC_HEX_KEY);
  });

  it("没有可读表时记 skipped 并说明原因，而不是谎报干净", async () => {
    const dir = join(tmp, ".gemini", "antigravity", "conversations");
    mkdirSync(dir, { recursive: true });
    const dbPath = join(dir, "empty.db");
    const db = new DatabaseSync!(dbPath);
    db.close();

    const res = await scanAiLogs({ homeDir: tmp });
    expect(res.findings).toHaveLength(0);
    expect(res.stats.filesScanned).toBe(0);
    expect(res.skipped.some((s) => s.reason.includes("未找到可读表"))).toBe(true);
    expect(res.scanState).not.toBe("scanned");
  });

  it("用户随手传目录里的 .db 不会被误当 Antigravity 会话库", async () => {
    const dir = join(tmp, "random-data");
    mkdirSync(dir, { recursive: true });
    createStepsDb(join(dir, "notes.db"), [
      {
        idx: 1,
        payload: Buffer.from(`PRIVATE_KEY=0x${SYNTHETIC_HEX_KEY}`, "utf8"),
      },
    ]);

    const res = await scanAiLogs({ roots: [dir] });
    expect(res.stats.filesScanned).toBe(0);
    expect(res.findings).toHaveLength(0);
  });
});
