// 缓存正确性回归（codex 2026-12-02 外部审查发现的两个假阴性）：
//   ① 只有"低置信命中"的文件被缓存成干净 → 以后带 --all 也跳过 → 永久漏报；
//   ② 被字节上限截断/判定二进制的文件被缓存成干净 → 没读到的部分永远不再检查。

import { describe, expect, it } from "vitest";
import { mkdtempSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanFileSecrets } from "../src/hygiene/index.js";
import { emptyCache } from "../src/hygiene/cache.js";

const HEX = "0x" + "ab".repeat(32);

describe("低置信命中不能把文件缓存成干净", () => {
  it("hash 上下文里的裸 hex：默认不展示，但也不能入缓存；带 --all 再扫必须能找到", async () => {
    const root = mkdtempSync(join(tmpdir(), "reclaim-lowconf-"));
    writeFileSync(join(root, "manifest.txt"), `integrity sha256 ${HEX}\n`);
    const cache = emptyCache();

    // 第一次：默认（不含低置信）→ 不报，但绝不能 markClean
    const first = await scanFileSecrets({ roots: [root], cache });
    expect(first.findings.filter((f) => f.kind === "privkey-hex")).toHaveLength(0);

    // 第二次：同一份缓存 + --all → 必须能报出来（证明第一次没把它缓存成干净）
    const second = await scanFileSecrets({ roots: [root], cache, includeLowConfidence: true });
    const hits = second.findings.filter((f) => f.kind === "privkey-hex");
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0].confidence).toBe("low");
  });
});

describe("乱序助记词（includeScrambled 默认关）也不能把文件缓存成干净", () => {
  it("默认扫描不展示乱序命中，但缓存不能记成干净；之后 --scrambled 必须能找到", async () => {
    const root = mkdtempSync(join(tmpdir(), "reclaim-scrambled-"));
    // 官方测试助记词，故意把前两个词对调 → 词都在 BIP39 表内但校验和不过
    const scrambled =
      "about abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    writeFileSync(join(root, "notes.txt"), scrambled + "\n");
    const cache = emptyCache();

    const first = await scanFileSecrets({ roots: [root], cache });
    expect(first.findings.filter((f) => f.kind === "mnemonic-scrambled")).toHaveLength(0);

    const second = await scanFileSecrets({ roots: [root], cache, includeScrambled: true });
    const hits = second.findings.filter((f) => f.kind === "mnemonic-scrambled");
    expect(hits.length).toBeGreaterThan(0);
  });
});

describe("未完整读取的文件不能缓存成干净", () => {
  it("超过字节上限被截断的文件，放宽上限后必须能扫到后面的密钥", async () => {
    const root = mkdtempSync(join(tmpdir(), "reclaim-trunc-"));
    const dir = join(root, "sub");
    mkdirSync(dir, { recursive: true });
    // 密钥放在第 4KB 之后，用 1KB 上限扫必然读不到
    const padding = "x".repeat(4096);
    writeFileSync(join(root, "big.txt"), padding + "\n" + `private key ${HEX}\n`);
    const cache = emptyCache();

    const first = await scanFileSecrets({ roots: [root], cache, maxFileBytes: 1024 });
    expect(first.findings.filter((f) => f.kind === "privkey-hex")).toHaveLength(0);

    // 放宽上限后必须能命中（说明第一次没有把这个截断文件缓存成干净）
    const second = await scanFileSecrets({ roots: [root], cache, maxFileBytes: 1024 * 1024 });
    const hits = second.findings.filter((f) => f.kind === "privkey-hex");
    expect(hits.length).toBeGreaterThan(0);
  });
});
