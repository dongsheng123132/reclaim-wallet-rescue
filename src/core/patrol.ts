// 巡检逻辑 —— 把一次扫描结果应用到工作空间（CLI 与网页复用，不复制）
// 依据扫描结果自动流转每个钱包的生命周期状态并写快照。

import type { ScanReport, WalletChainReport } from "../scan/index.js";
import type { Workspace } from "./workspace.js";
import { applyEvent } from "./lifecycle.js";

const REC_PRIORITY: Record<string, number> = {
  immediate: 4, batch: 3, "wait-gas": 2, skip: 1, "risk-isolate": 0,
};

/** 一个钱包跨多条链的建议里，挑最"值得动手"的那个 */
export function bestRecommendation(recs: string[]): "immediate" | "batch" | "wait-gas" | "skip" | "risk-isolate" {
  let best = "skip";
  for (const r of recs) if ((REC_PRIORITY[r] ?? -1) > (REC_PRIORITY[best] ?? -1)) best = r;
  return best as "immediate" | "batch" | "wait-gas" | "skip" | "risk-isolate";
}

/** 从多条链余额里挑价值最高的几项，拼成"历史资产"摘要 */
export function topAssetsOf(reps: WalletChainReport[]): string {
  const all = reps.flatMap((r) => r.balances.filter((b) => b.riskLevel !== "danger" && (b.valueUsd ?? 0) > 0));
  all.sort((a, b) => (b.valueUsd ?? 0) - (a.valueUsd ?? 0));
  return all.slice(0, 3).map((b) => `${b.symbol} $${Math.round(b.valueUsd ?? 0)}`).join(", ");
}

export interface PatrolChange {
  id: string;
  label: string;
  address: string;
  oldStatus: string;
  newStatus: string;
  totalValueUsd: number;
}

/** 把扫描报告应用到工作空间（原地更新状态+快照），返回每个钱包的变化 */
export function applyScanToWorkspace(ws: Workspace, report: ScanReport, now: string): PatrolChange[] {
  const changes: PatrolChange[] = [];
  for (const w of ws.wallets) {
    const reps = report.reports.filter((r) => r.address.toLowerCase() === w.address.toLowerCase());
    const hasValue = reps.some((r) => r.totalValueUsd > 0);
    const hasRisk = reps.some(
      (r) => r.netRecovery.recommendation === "risk-isolate" || r.balances.some((b) => b.riskLevel === "danger"),
    );
    const rec = bestRecommendation(reps.map((r) => r.netRecovery.recommendation));
    const totalValueUsd = Math.round(reps.reduce((s, r) => s + r.totalValueUsd, 0) * 100) / 100;
    const oldStatus = w.status;
    w.status = applyEvent(w.status, { type: "scanned", hasValue, hasRisk, recommendation: rec });
    w.lastSnapshot = { totalValueUsd, topAssets: topAssetsOf(reps) || undefined, scannedAt: now };
    w.updatedAt = now;
    changes.push({ id: w.id, label: w.label, address: w.address, oldStatus, newStatus: w.status, totalValueUsd });
  }
  return changes;
}
