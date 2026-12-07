// 钱包生命周期状态机 —— 纯函数，事件驱动，可全量单测
//
// 9 个状态贯穿"发现→清理→归档→退休"。关键规则：
//  - 已退休/观察期的钱包一旦有新资产到账，自动"唤醒"回已发现（防止漏空投）
//  - 永久保留是受保护状态，扫描/到账都不会自动改它
//  - 观察期到期 → 已退休

import type { Recommendation } from "./types.js";

export type LifecycleStatus =
  | "unscanned" // 未扫描
  | "assets-found" // 已发现资产
  | "pending-cleanup" // 待清理
  | "partial" // 部分清理
  | "wait-low-fee" // 等待低手续费
  | "risk-isolated" // 风险隔离
  | "observing" // 观察期
  | "retired" // 已退休
  | "kept-forever"; // 永久保留

export const STATUS_LABEL: Record<LifecycleStatus, string> = {
  unscanned: "未扫描",
  "assets-found": "已发现资产",
  "pending-cleanup": "待清理",
  partial: "部分清理",
  "wait-low-fee": "等待低手续费",
  "risk-isolated": "风险隔离",
  observing: "观察期",
  retired: "已退休",
  "kept-forever": "永久保留",
};

export const ALL_STATUSES = Object.keys(STATUS_LABEL) as LifecycleStatus[];

export type LifecycleEvent =
  | { type: "scanned"; hasValue: boolean; hasRisk: boolean; recommendation: Recommendation }
  | { type: "cleanup-started" }
  | { type: "cleanup-done"; residual: boolean }
  | { type: "enter-observation" }
  | { type: "observation-expired" }
  | { type: "new-inflow" }
  | { type: "mark"; to: LifecycleStatus };

/** 根据一次扫描结果，建议一个状态（advisory，用于展示/自动同步） */
export function suggestStatusFromScan(
  hasValue: boolean,
  hasRisk: boolean,
  recommendation: Recommendation,
): LifecycleStatus {
  if (hasRisk) return "risk-isolated";
  if (hasValue) {
    return recommendation === "immediate" || recommendation === "batch" ? "pending-cleanup" : "wait-low-fee";
  }
  return "observing"; // 没资产，先观察（可能有后续空投）
}

/** 手动改状态时的目标校验：除了初始态 unscanned，其余都允许人工指定 */
export function canMark(to: LifecycleStatus): boolean {
  return to !== "unscanned" && ALL_STATUSES.includes(to);
}

/** 应用一个事件，返回新状态（纯函数） */
export function applyEvent(current: LifecycleStatus, event: LifecycleEvent): LifecycleStatus {
  switch (event.type) {
    case "scanned": {
      if (current === "kept-forever") return current; // 受保护，不自动变
      if (event.hasRisk) return "risk-isolated";
      if (event.hasValue) {
        // 已退休/观察期收到新资产 → 唤醒
        if (current === "retired" || current === "observing") return "assets-found";
        return event.recommendation === "immediate" || event.recommendation === "batch"
          ? "pending-cleanup"
          : "wait-low-fee";
      }
      // 无资产：已退休/观察期/永久保留 维持不变；其余进观察期
      if (current === "retired" || current === "observing") return current;
      return "observing";
    }
    case "cleanup-started":
      return "partial";
    case "cleanup-done":
      return event.residual ? "partial" : "observing";
    case "enter-observation":
      return "observing";
    case "observation-expired":
      return current === "observing" ? "retired" : current;
    case "new-inflow":
      return current === "kept-forever" ? current : "assets-found";
    case "mark":
      if (!canMark(event.to)) throw new Error(`不能手动设置为 ${event.to}`);
      return event.to;
  }
}

export function statusLabel(s: LifecycleStatus): string {
  return STATUS_LABEL[s] ?? s;
}
