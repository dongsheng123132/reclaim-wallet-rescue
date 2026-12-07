// F2 回归：把"查不到"和"确实没钱"分开。
//
// 旧实现只看 totalValueUsd<=0，于是网络失败（reports[].error 有值、总价值仍是 0）
// 会被显示成"地址上没钱"。这里用 mock 的 scanAndValue 覆盖四种 valueState。

import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

vi.mock("../src/scan/index.js", () => ({ scanAndValue: vi.fn() }));

import { scanWithValue } from "../src/hygiene/scanWithValue.js";
import {
  scanAndValue,
  type ScanReport,
  type WalletChainReport,
} from "../src/scan/index.js";

const ABANDON =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const scanAndValueMock = vi.mocked(scanAndValue);

function chainEntry(address: string, error?: string): WalletChainReport {
  return {
    address,
    chainKey: "ethereum",
    chainName: "Ethereum",
    balances: [],
    totalValueUsd: 0,
    netRecovery: {
      grossUsd: 0,
      gasCostUsd: 0,
      swapCostUsd: 0,
      bridgeCostUsd: 0,
      netUsd: 0,
      recommendation: "skip",
      reasons: [],
    },
    suggestedStatus: "observing",
    statusLabel: "观察期",
    error,
  };
}

function makeReport(
  reports: WalletChainReport[],
  totalValueUsd = 0,
  unknownAddresses: string[] = [],
): ScanReport {
  return {
    reports,
    totalValueUsd,
    totalNetUsd: totalValueUsd,
    scannedAt: new Date().toISOString(),
    proxyUsed: false,
    unknownAddresses,
  };
}

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "value-state-"));
  writeFileSync(join(root, "old.txt"), `助记词：${ABANDON}`);
  scanAndValueMock.mockReset();
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

describe("F2 valueState 四态", () => {
  it("所有地址查询失败 → query-failed，结论说'没能查到'而不是'没钱'", async () => {
    scanAndValueMock.mockResolvedValue(
      makeReport([
        chainEntry("0x1111111111111111111111111111111111111111", "timeout"),
        chainEntry("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "http 502"),
      ]),
    );

    const res = await scanWithValue({ roots: [root] });
    const r = res.results[0];

    expect(r.valueState).toBe("query-failed");
    expect(r.verdict).toContain("没能查到");
    expect(r.verdict).toContain("不代表地址上没钱");
    // 绝不能落到"确认没钱"那句
    expect(r.verdict).not.toContain("建议核对");
  });

  it("查询成功且确认余额为 0 → confirmed-empty，才可以说'地址上没钱'", async () => {
    scanAndValueMock.mockResolvedValue(
      makeReport([
        chainEntry("0x1111111111111111111111111111111111111111"),
        chainEntry("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"),
      ]),
    );

    const res = await scanWithValue({ roots: [root] });
    const r = res.results[0];

    expect(r.valueState).toBe("confirmed-empty");
    expect(r.verdict).toContain("地址上没钱");
  });

  it("部分地址查询失败 → 结论写明'N 个地址查询失败'", async () => {
    scanAndValueMock.mockResolvedValue(
      makeReport([
        chainEntry("0x1111111111111111111111111111111111111111"),
        chainEntry("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "ECONNRESET"),
      ]),
    );

    const res = await scanWithValue({ roots: [root] });
    const r = res.results[0];

    // 一条失败就不能确认"整体没钱"
    expect(r.valueState).toBe("query-failed");
    expect(r.verdict).toContain("1 个地址查询失败");
    expect(r.verdict).toContain("不能据此判断没钱");
  });

  it("部分失败但有余额 → has-value，且提示实际资产可能更多", async () => {
    scanAndValueMock.mockResolvedValue(
      makeReport(
        [
          chainEntry("0x1111111111111111111111111111111111111111"),
          chainEntry("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "ECONNRESET"),
        ],
        42.5,
      ),
    );

    const res = await scanWithValue({ roots: [root] });
    const r = res.results[0];

    expect(r.valueState).toBe("has-value");
    expect(r.verdict).toContain("$42.5");
    expect(r.verdict).toContain("1 个地址查询失败");
  });

  it("--no-value → skipped，且完全不调用 scanAndValue", async () => {
    const res = await scanWithValue({ roots: [root], queryBalances: false });
    expect(res.results[0].valueState).toBe("skipped");
    expect(scanAndValueMock).not.toHaveBeenCalled();
  });
});
