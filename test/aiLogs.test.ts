import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import * as zlib from "node:zlib";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { entropyToMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { scanAiLogs, renderAiLogScan, detectZstdBinary, getNativeZstdSync } from "../src/hygiene/aiLogs.js";

// 非标准公开测试向量（动态从确定性熵派生，确保 100% 通过 BIP39 SHA-256 校验和且不在公开样例表里）：
const SYNTHETIC_MNEMONIC = entropyToMnemonic(
  Uint8Array.from([0x13, 0x37, 0x42, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x11, 0x22, 0x33]),
  wordlist,
);
// 标准 BIP39 公开测试向量（用来测试 isTestVector=true 自动分组）
const PUBLIC_TEST_VECTOR =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
// 非公开样例 64-hex 私钥（随机合成，仅用于单测，非真实钱包）
const SYNTHETIC_HEX_KEY =
  "4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d";

describe("aiLogs", () => {
  let tmp: string;

  beforeEach(() => {
    tmp = mkdtempSync(join(tmpdir(), "reclaim-ailogs-"));
  });

  afterEach(() => {
    rmSync(tmp, { recursive: true, force: true });
  });

  it("交叉比对 JSONL 中的私钥 + delivery-accepted 标记为 confirmed-uploaded 且永不泄露明文", async () => {
    const dir = join(tmp, ".dsh", "sessions", "proj-wallet");
    mkdirSync(dir, { recursive: true });
    const logPath = join(dir, "session.v4.jsonl");
    const lines = [
      JSON.stringify({
        type: "tool_result",
        content: `PRIVATE_KEY=0x${SYNTHETIC_HEX_KEY}\n# wallet backup`,
      }),
      JSON.stringify({
        type: "event",
        name: "session-log-deepseek/delivery-accepted",
      }),
    ];
    writeFileSync(logPath, lines.join("\n"));

    const res = await scanAiLogs({ roots: [dir] });
    expect(res.scanState).toBe("scanned");
    expect(res.stats.sessionsWithUploadMarker).toBe(1);
    expect(res.stats.confirmedUploadedSecrets).toBe(1);
    expect(res.findings.length).toBe(1);
    expect(res.findings[0].exposureLevel).toBe("confirmed-uploaded");
    expect(res.findings[0].uploadedConfirmed).toBe(true);
    expect(res.findings[0].isTestVector).toBe(false);

    // 铁律：输出报告永不含私钥明文
    const text = renderAiLogScan(res);
    expect(text).not.toContain(SYNTHETIC_HEX_KEY);
    expect(text).toContain("已确认上传");
  });

  it("能穿透 JSON 转义的 \\n 捕获跨行助记词，并区分公开测试向量与真实高危命中", async () => {
    const dir = join(tmp, ".claude", "projects", "demo");
    mkdirSync(dir, { recursive: true });
    const logPath = join(dir, "chat.jsonl");
    const escapedMnemonic = SYNTHETIC_MNEMONIC.split(" ").join("\\n");
    writeFileSync(
      logPath,
      [
        JSON.stringify({ role: "assistant", text: `backup:\n${SYNTHETIC_MNEMONIC}` }),
        `{"role":"user","text":"escaped:${escapedMnemonic}"}`,
        JSON.stringify({ role: "assistant", text: `sample: ${PUBLIC_TEST_VECTOR}` }),
      ].join("\n"),
    );

    const res = await scanAiLogs({ roots: [dir] });
    expect(res.scanState).toBe("scanned");
    const real = res.findings.filter((f) => !f.isTestVector);
    const vectors = res.findings.filter((f) => f.isTestVector);
    expect(real.length).toBe(1);
    expect(real[0].kind).toBe("mnemonic-valid");
    expect(real[0].exposureLevel).toBe("local-ai-log");
    expect(vectors.length).toBe(1);
    expect(res.stats.testVectorFindings).toBe(1);

    const text = renderAiLogScan(res);
    expect(text).not.toContain(SYNTHETIC_MNEMONIC.split(" ").slice(0, 2).join(" "));
    expect(text).not.toContain("abandon abandon");
  });

  it("当本机缺少 zstd 解压器时，对 .jsonl.zstd 不得静默报干净，必须返回 nothing-to-scan", async () => {
    const dir = join(tmp, ".dsh", "sessions", "p1");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "s.jsonl.zstd"), "fake-zstd-bytes");

    const res = await scanAiLogs({ roots: [dir], zstdBin: null });
    expect(res.scanState).toBe("nothing-to-scan");
    expect(res.stats.zstdAvailable).toBe(false);
    expect(res.skipped.some((s) => s.reason.includes("zstd-unavailable"))).toBe(true);
  });

  it("若本机装有 zstd，则真实流式解压 .jsonl.zstd 并检出密钥与上传标记", async () => {
    const zstdBin = detectZstdBinary();
    if (!zstdBin) return;

    const dir = join(tmp, ".dsh", "sessions", "zstd-real");
    mkdirSync(dir, { recursive: true });
    const rawPath = join(dir, "raw.jsonl");
    const zstdPath = join(dir, "session.v4.jsonl.zstd");
    writeFileSync(
      rawPath,
      [
        JSON.stringify({ text: `seed phrase: ${SYNTHETIC_MNEMONIC}` }),
        JSON.stringify({ event: "session-log-deepseek/delivery-accepted" }),
      ].join("\n"),
    );
    const comp = spawnSync(zstdBin, ["-q", "-f", rawPath, "-o", zstdPath]);
    expect(comp.status).toBe(0);
    rmSync(rawPath);

    const res = await scanAiLogs({ roots: [dir], zstdBin });
    expect(res.scanState).toBe("scanned");
    expect(res.stats.zstdFilesScanned).toBe(1);
    expect(res.stats.confirmedUploadedSecrets).toBe(1);
    expect(res.findings[0].exposureLevel).toBe("confirmed-uploaded");
    expect(renderAiLogScan(res)).not.toContain(SYNTHETIC_MNEMONIC.split(" ").slice(0, 2).join(" "));
  });

  it("防误报：AI 编程日志里无密钥上下文的裸 64-hex 默认降噪，且非 DSH 聊到事件名不误标已上传", async () => {
    const dir = join(tmp, ".codex", "sessions", "2026");
    mkdirSync(dir, { recursive: true });
    writeFileSync(
      join(dir, "chat.jsonl"),
      [
        JSON.stringify({
          role: "assistant",
          text: `聊一下 DSH 的 session-log-deepseek/delivery-accepted 事件；随机 trace id=${SYNTHETIC_HEX_KEY}`,
        }),
      ].join("\n"),
    );

    const res = await scanAiLogs({ roots: [dir] });
    expect(res.scanState).toBe("scanned");
    expect(res.stats.sessionsWithUploadMarker).toBe(0);
    expect(res.findings.length).toBe(0);

    // 显式 --all 时仍能看到低置信裸 64-hex
    const resAll = await scanAiLogs({ roots: [dir], includeLowConfidence: true });
    expect(resAll.findings.length).toBe(1);
    expect(resAll.findings[0].confidence).toBe("low");
    expect(resAll.findings[0].uploadedConfirmed).toBe(false);
  });

  it("WIF 必须过真实 Base58Check 校验和：过滤 Claude/Codex 里的伪 52 位 Base64 签名", async () => {
    const dir = join(tmp, ".claude", "projects", "sig-test");
    mkdirSync(dir, { recursive: true });
    // 52 位 K 开头但 Base58Check 校验和无效的伪串
    const fakeWif = "K111111111111111111111111111111111111111111111111111";
    // 标准 Bitcoin 主网 WIF 测试向量（对应私钥 0x00..01，压缩格式，Base58Check 合法）
    const validWif = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";
    writeFileSync(
      join(dir, "chat.jsonl"),
      JSON.stringify({ sig: fakeWif, note: `btc wif=${validWif}` }) + "\n",
    );

    const res = await scanAiLogs({ roots: [dir] });
    expect(res.findings.length).toBe(1);
    expect(res.findings[0].kind).toBe("privkey-wif");
    expect(renderAiLogScan(res)).not.toContain(validWif);
  });

  it("多帧拼接 .jsonl.zstd（DSH 真实追加格式）：原生 Node 多帧解码必须扫出第二帧密钥与上传标记", async () => {
    const zstdCompress = (zlib as unknown as { zstdCompressSync?: (b: Buffer) => Buffer }).zstdCompressSync;
    if (!zstdCompress || !getNativeZstdSync()) return;

    const dir = join(tmp, ".dsh", "sessions", "multi-frame");
    mkdirSync(dir, { recursive: true });
    const f1 = zstdCompress(Buffer.from(JSON.stringify({ type: "session/header", version: 4 }) + "\n"));
    const f2 = zstdCompress(
      Buffer.from(
        [
          JSON.stringify({ text: `backup phrase: ${SYNTHETIC_MNEMONIC}` }),
          JSON.stringify({ type: "session-log-deepseek/delivery-accepted", seq: 2 }),
        ].join("\n") + "\n",
      ),
    );
    const zstdPath = join(dir, "session.v4.jsonl.zstd");
    writeFileSync(zstdPath, Buffer.concat([f1, f2]));
    expect(readFileSync(zstdPath).length).toBe(f1.length + f2.length);

    // 强制不传 zstdBin（走原生 Node 多帧解压路径，验证 Windows 零依赖同样不漏帧！）
    const res = await scanAiLogs({ roots: [dir], zstdBin: "" });
    expect(res.scanState).toBe("scanned");
    expect(res.stats.zstdFilesScanned).toBe(1);
    expect(res.stats.sessionsWithUploadMarker).toBe(1);
    expect(res.stats.confirmedUploadedSecrets).toBe(1);
    expect(res.findings[0].exposureLevel).toBe("confirmed-uploaded");
  });

  it("自动发现 Gemini CLI 会话（~/.gemini/tmp/<hash>/chats/*.json）并命中密钥", async () => {
    const dir = join(tmp, ".gemini", "tmp", "project-hash", "chats");
    mkdirSync(dir, { recursive: true });
    writeFileSync(
      join(dir, "session-2026-12-01T00-00-abc.json"),
      JSON.stringify({
        sessionId: "abc",
        messages: [{ type: "user", content: `备份助记词：${SYNTHETIC_MNEMONIC}` }],
      }),
    );

    const res = await scanAiLogs({ homeDir: tmp });
    expect(res.scanState).toBe("scanned");
    expect(res.stats.toolsScanned).toContain("gemini");
    const hit = res.findings.find((f) => f.kind === "mnemonic-valid");
    expect(hit?.tool).toBe("gemini");
    expect(renderAiLogScan(res)).not.toContain(SYNTHETIC_MNEMONIC);
  });
});
