import { describe, it, expect } from "vitest";
import { bestRecommendation, applyScanToWorkspace } from "../src/core/patrol.js";
import { emptyWorkspace, newWallet } from "../src/core/workspace.js";
import type { ScanReport, WalletChainReport } from "../src/scan/index.js";
import type { Recommendation } from "../src/core/types.js";

function rep(address: string, valueUsd: number, rec: Recommendation, danger = false): WalletChainReport {
  return {
    address,
    chainKey: "ethereum",
    chainName: "Ethereum",
    balances: [{ chain: "eth", symbol: "ETH", amount: 1, decimals: 18, valueUsd, riskLevel: danger ? "danger" : undefined }],
    totalValueUsd: valueUsd,
    netRecovery: { grossUsd: valueUsd, gasCostUsd: 0, swapCostUsd: 0, bridgeCostUsd: 0, netUsd: valueUsd, recommendation: rec, reasons: [] },
    suggestedStatus: "assets-found",
    statusLabel: "已发现资产",
  };
}
function report(reports: WalletChainReport[]): ScanReport {
  return { reports, totalValueUsd: 0, totalNetUsd: 0, scannedAt: "t", proxyUsed: false, unknownAddresses: [] };
}

describe("巡检逻辑 patrol", () => {
  it("bestRecommendation 取最值得动手的", () => {
    expect(bestRecommendation(["skip", "immediate", "wait-gas"])).toBe("immediate");
    expect(bestRecommendation(["skip", "wait-gas"])).toBe("wait-gas");
    expect(bestRecommendation([])).toBe("skip");
  });

  it("未扫描 + 有价值立即 -> 待清理，并写快照", () => {
    const ws = emptyWorkspace();
    const w = newWallet("0xAAA", "钱包A", {}, "2026-01-01T00:00:00Z");
    ws.wallets.push(w);
    const changes = applyScanToWorkspace(ws, report([rep("0xAAA", 100, "immediate")]), "2026-07-17T00:00:00Z");
    expect(w.status).toBe("pending-cleanup");
    expect(w.lastSnapshot?.totalValueUsd).toBe(100);
    expect(changes[0].oldStatus).toBe("unscanned");
    expect(changes[0].newStatus).toBe("pending-cleanup");
  });

  it("已退休钱包收到新资产 -> 唤醒为已发现", () => {
    const ws = emptyWorkspace();
    const w = newWallet("0xBBB", "退休号", { status: "retired" }, "2026-01-01T00:00:00Z");
    ws.wallets.push(w);
    applyScanToWorkspace(ws, report([rep("0xBBB", 50, "immediate")]), "2026-07-17T00:00:00Z");
    expect(w.status).toBe("assets-found");
  });

  it("扫到危险币 -> 风险隔离", () => {
    const ws = emptyWorkspace();
    const w = newWallet("0xCCC", "可疑号", {}, "2026-01-01T00:00:00Z");
    ws.wallets.push(w);
    applyScanToWorkspace(ws, report([rep("0xCCC", 10, "risk-isolate", true)]), "2026-07-17T00:00:00Z");
    expect(w.status).toBe("risk-isolated");
  });
});
