// C2/F3 对撞测试 —— 密钥 → 地址 → （地址）余额。
//
// 覆盖规格 §6 的 P2/P3/P5：
//   P2 红线：linkage.ts 的 import 清单里没有网络模块；结果 JSON 里 grep 不到明文；
//   P3 向量：abandon×11 + about 的第 0 个 ETH 地址；
//   P5 五个必备用例：助记词→地址、hex 私钥→地址、无法还原→null、结果无明文、--no-value 不联网。
//
// 余额查询一律 mock：测试不联网，也避免被节点限流影响判定。

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtempSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

vi.mock("../src/scan/index.js", () => ({ scanAndValue: vi.fn() }));

import { detectInText } from "../src/hygiene/detectInText.js";
import { linkSecretToAddresses, canLinkKind, type KeyLinkage } from "../src/hygiene/linkage.js";
import { scanWithValue } from "../src/hygiene/scanWithValue.js";
import { emptyCache, type ScanCache } from "../src/hygiene/cache.js";
import { scanAndValue, type ScanReport } from "../src/scan/index.js";

// 公认 BIP39 测试向量（Trezor）：11×abandon + about
const ABANDON =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const ABANDON_ETH = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";
const ABANDON_BTC_SEGWIT = "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu";

// 私钥 = 1 的权威向量（与 derive.test.ts 同源）
const PK1 = "0".repeat(63) + "1";
const PK1_ETH = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf";

const scanAndValueMock = vi.mocked(scanAndValue);

function fakeReport(totalValueUsd: number, totalNetUsd: number): ScanReport {
  return {
    reports: [],
    totalValueUsd,
    totalNetUsd,
    scannedAt: new Date().toISOString(),
    proxyUsed: false,
    unknownAddresses: [],
  };
}

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "linkage-test-"));
  scanAndValueMock.mockReset();
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

function mnemonicHit(text: string) {
  const hit = detectInText(text).find((h) => h.kind === "mnemonic-valid");
  expect(hit).toBeDefined();
  return hit!;
}

describe("P3 推导向量：助记词 → 地址", () => {
  it("abandon×11+about 的第 0 个 ETH 地址是公开向量", () => {
    const text = `助记词：${ABANDON}`;
    const link = linkSecretToAddresses(text, mnemonicHit(text));
    expect(link).not.toBeNull();
    expect(link!.addresses.eth[0]).toBe(ABANDON_ETH);
    expect(link!.addresses.btc).toBe(ABANDON_BTC_SEGWIT);
    expect(link!.addresses.sol).toBeTruthy();
  });

  it("默认推 3 个 ETH 账户，ethAccounts 可调，账户互不相同", () => {
    const text = ABANDON;
    const hit = mnemonicHit(text);
    const l3 = linkSecretToAddresses(text, hit)!;
    expect(l3.ethAccountCount).toBe(3);
    expect(l3.addresses.eth).toHaveLength(3);
    expect(new Set(l3.addresses.eth).size).toBe(3);

    const l1 = linkSecretToAddresses(text, hit, { ethAccounts: 1 })!;
    expect(l1.ethAccountCount).toBe(1);
    expect(l1.addresses.eth).toEqual([ABANDON_ETH]);
  });

  it("命中位置随 startLine 正确换算成全局行号", () => {
    const text = ["第一行", `第二行 ${ABANDON}`].join("\n");
    const hit = mnemonicHit(text);
    const link = linkSecretToAddresses(text, hit, { path: "/x/y.txt", startLine: 41 })!;
    expect(link.path).toBe("/x/y.txt");
    expect(link.line).toBe(42);
    expect(link.occurrences).toEqual([{ path: "/x/y.txt", line: 42 }]);
  });
});

describe("P5-② hex 私钥 → 地址", () => {
  it("私钥=1 推出公认 ETH 地址", () => {
    const text = `私钥：0x${PK1}`;
    const hit = detectInText(text)[0];
    expect(hit.kind).toBe("privkey-hex");
    const link = linkSecretToAddresses(text, hit);
    expect(link).not.toBeNull();
    expect(link!.addresses.eth).toEqual([PK1_ETH]);
    expect(link!.ethAccountCount).toBe(1);
    expect(link!.addresses.btc).toBeTruthy();
    expect(link!.addresses.sol).toBeUndefined(); // secp256k1 私钥推不出 ed25519 地址
  });
});

describe("P5-③ 无法还原就返回 null，绝不猜", () => {
  it("指纹与原文对不上 → null", () => {
    const text = `助记词：${ABANDON}`;
    const hit = mnemonicHit(text);
    const fake = { ...hit, fingerprint: "000000000000" };
    expect(linkSecretToAddresses(text, fake)).toBeNull();
  });

  it("偏移不在词首 / 文本被截断 → null", () => {
    const text = `助记词：${ABANDON}`;
    const hit = mnemonicHit(text);
    expect(linkSecretToAddresses(text, { ...hit, offset: hit.offset + 1 })).toBeNull();
    expect(linkSecretToAddresses("abandon abandon", hit)).toBeNull();
  });

  it("xprv / keystore / 乱序助记词不支持推导 → null，且 canLinkKind 为 false", () => {
    const xprvText = `wallet xprv${"a".repeat(100)}`;
    const xhit = detectInText(xprvText).find((h) => h.kind === "xprv")!;
    expect(xhit).toBeDefined();
    expect(linkSecretToAddresses(xprvText, xhit)).toBeNull();
    expect(canLinkKind("xprv")).toBe(false);
    expect(canLinkKind("keystore-json")).toBe(false);
    expect(canLinkKind("mnemonic-scrambled")).toBe(false);
    expect(canLinkKind("mnemonic-valid")).toBe(true);
  });
});

describe("P2 红线：明文不跨生命周期", () => {
  it("linkage.ts 的 import 清单里没有任何网络模块", () => {
    const src = readFileSync(new URL("../src/hygiene/linkage.ts", import.meta.url), "utf8");
    const specs = [...src.matchAll(/from\s+"([^"]+)"/g)].map((m) => m[1]).sort();
    expect(specs).toEqual(["../core/derive.js", "./detectInText.js"]);
    for (const s of specs) {
      expect(s).not.toMatch(/undici|viem|node:http|node:https|node:net|node:dgram/);
    }
  });

  it("KeyLinkage 类型上没有明文字段，序列化后 grep 不到助记词/私钥", () => {
    const text = `助记词：${ABANDON}`;
    const link = linkSecretToAddresses(text, mnemonicHit(text))!;
    const fields = Object.keys(link).sort();
    expect(fields).toEqual([
      "addresses",
      "ethAccountCount",
      "fingerprint",
      "kind",
      "line",
      "occurrences",
      "path",
    ]);
    const dumped = JSON.stringify(link);
    expect(dumped).not.toContain("abandon");
    expect(dumped).not.toContain("legal");
    expect(dumped).not.toContain("about");
    expect(dumped).not.toContain(ABANDON);
  });

  it("hex 私钥的任何一个片段都不会出现在结果 JSON 里", () => {
    const text = `私钥：0x${PK1}`;
    const link = linkSecretToAddresses(text, detectInText(text)[0])!;
    const dumped = JSON.stringify(link);
    expect(dumped).not.toContain(PK1);
    expect(dumped).not.toContain(PK1.slice(0, 8));
    expect(dumped).not.toContain(PK1.slice(-8));
  });
});

describe("P5-⑤ --no-value：不联网、只出地址", () => {
  it("scanWithValue(queryBalances:false) 完全不调用 scanAndValue", async () => {
    writeFileSync(join(root, "note.txt"), `助记词：${ABANDON}`);
    const res = await scanWithValue({ roots: [root], queryBalances: false });

    expect(res.results).toHaveLength(1);
    expect(res.results[0].report).toBeUndefined();
    expect(res.results[0].totalValueUsd).toBeUndefined();
    expect(res.results[0].verdict).toContain("--no-value");
    expect(res.results[0].linkage.addresses.eth[0]).toBe(ABANDON_ETH);
    expect(scanAndValueMock).not.toHaveBeenCalled();

    const dumped = JSON.stringify(res);
    expect(dumped).not.toContain(ABANDON);
    expect(dumped).not.toContain("abandon");
  });
});

describe("编排：去重、位置、查询与失败降级", () => {
  it("同一份密钥散落两个文件 → 一条结果、两处位置", async () => {
    writeFileSync(join(root, "a.txt"), ABANDON);
    writeFileSync(join(root, "b.txt"), `备份：${ABANDON}`);
    const res = await scanWithValue({ roots: [root], queryBalances: false });

    expect(res.results).toHaveLength(1);
    const l = res.results[0].linkage;
    expect(l.occurrences).toHaveLength(2);
    // walkFiles 给的是 realpath（macOS 上 /var 会被解析成 /private/var）
    const realRoot = realpathSync(root);
    expect(l.occurrences.map((o) => o.path).sort()).toEqual(
      [join(realRoot, "a.txt"), join(realRoot, "b.txt")].sort(),
    );
    // path/line 取排序后的首项，保证可复现
    expect(l.path).toBe(l.occurrences[0].path);
    expect(l.line).toBe(l.occurrences[0].line);
  });

  it("查余额成功：只传地址，结论带金额", async () => {
    writeFileSync(join(root, "old.txt"), `助记词：${ABANDON}`);
    scanAndValueMock.mockResolvedValue(fakeReport(128.4, 121.1));

    const res = await scanWithValue({ roots: [root], ethAccounts: 2 });

    expect(scanAndValueMock).toHaveBeenCalledTimes(1);
    const passed = scanAndValueMock.mock.calls[0][0] as string[];
    expect(passed).toContain(ABANDON_ETH);
    expect(passed).toContain(ABANDON_BTC_SEGWIT);
    // 传给热侧的只有地址：每个参数都必须是地址形态，不能夹带密钥
    for (const a of passed) expect(a).not.toContain("abandon");

    expect(res.results[0].report).toBeDefined();
    expect(res.results[0].totalValueUsd).toBe(128.4);
    expect(res.results[0].totalNetUsd).toBe(121.1);
    expect(res.results[0].verdict).toContain("$128.4");
    expect(res.results[0].verdict).toContain("建议立即归集");
  });

  it("零余额：结论说没钱但仍建议核对", async () => {
    writeFileSync(join(root, "old.txt"), `助记词：${ABANDON}`);
    scanAndValueMock.mockResolvedValue(fakeReport(0, 0));
    const res = await scanWithValue({ roots: [root] });
    expect(res.results[0].verdict).toContain("地址上没钱");
  });

  it("查余额抛错不影响整体：该条 report 为空、结论写明失败", async () => {
    writeFileSync(join(root, "old.txt"), `助记词：${ABANDON}`);
    scanAndValueMock.mockRejectedValue(new Error("network down"));
    const res = await scanWithValue({ roots: [root] });
    expect(res.results).toHaveLength(1);
    expect(res.results[0].report).toBeUndefined();
    expect(res.results[0].verdict).toContain("查询失败");
    expect(res.results[0].verdict).toContain("network down");
  });

  it("有命中的文件不进增量缓存（缓存不能变成密钥地图）", async () => {
    mkdirSync(join(root, "sub"));
    writeFileSync(join(root, "secret.txt"), `助记词：${ABANDON}`);
    writeFileSync(join(root, "clean.txt"), "nothing to see here");
    const cache: ScanCache = emptyCache();

    await scanWithValue({ roots: [root], queryBalances: false, cache });

    const realSecret = join(realpathSync(root), "secret.txt");
    const realClean = join(realpathSync(root), "clean.txt");
    expect(cache.clean[realSecret]).toBeUndefined();
    expect(cache.clean[realClean]).toBeDefined();
  });

  it("低置信命中（sha256 字段里的 64hex）默认不参与对撞", async () => {
    writeFileSync(join(root, "hashes.json"), `{"sha256":"${"d".repeat(64)}"}`);
    const res = await scanWithValue({ roots: [root], queryBalances: false });
    expect(res.results).toHaveLength(0);
    expect(res.stats.lowConfidenceSkipped).toBe(1);
  });

  it("xprv 命中不静默消失，进 skipped 并说明原因", async () => {
    writeFileSync(join(root, "wallet.txt"), `wallet xprv${"a".repeat(100)}`);
    const res = await scanWithValue({ roots: [root], queryBalances: false });
    expect(res.results).toHaveLength(0);
    expect(res.skipped.some((s) => s.reason.includes("xprv"))).toBe(true);
  });
});
