import { describe, it, expect, afterEach } from "vitest";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { existsSync, rmSync } from "node:fs";
import {
  applyEvent,
  suggestStatusFromScan,
  canMark,
  statusLabel,
} from "../src/core/lifecycle.js";
import {
  emptyWorkspace,
  newWallet,
  findWallet,
  buildRetireCard,
  saveWorkspace,
  loadWorkspace,
} from "../src/core/workspace.js";

describe("生命周期 · suggestStatusFromScan", () => {
  it("有风险 -> 风险隔离", () => {
    expect(suggestStatusFromScan(true, true, "immediate")).toBe("risk-isolated");
  });
  it("有价值且建议立即 -> 待清理", () => {
    expect(suggestStatusFromScan(true, false, "immediate")).toBe("pending-cleanup");
  });
  it("有价值但等 Gas -> 等待低手续费", () => {
    expect(suggestStatusFromScan(true, false, "wait-gas")).toBe("wait-low-fee");
  });
  it("无资产 -> 观察期", () => {
    expect(suggestStatusFromScan(false, false, "skip")).toBe("observing");
  });
});

describe("生命周期 · applyEvent", () => {
  it("永久保留受保护：扫描/到账都不改", () => {
    expect(applyEvent("kept-forever", { type: "scanned", hasValue: true, hasRisk: true, recommendation: "immediate" })).toBe("kept-forever");
    expect(applyEvent("kept-forever", { type: "new-inflow" })).toBe("kept-forever");
  });
  it("已退休钱包收到新资产 -> 唤醒为已发现", () => {
    expect(applyEvent("retired", { type: "scanned", hasValue: true, hasRisk: false, recommendation: "immediate" })).toBe("assets-found");
    expect(applyEvent("retired", { type: "new-inflow" })).toBe("assets-found");
  });
  it("观察期到期 -> 已退休", () => {
    expect(applyEvent("observing", { type: "observation-expired" })).toBe("retired");
  });
  it("清理完成：有残留->部分清理；无残留->观察期", () => {
    expect(applyEvent("pending-cleanup", { type: "cleanup-done", residual: true })).toBe("partial");
    expect(applyEvent("pending-cleanup", { type: "cleanup-done", residual: false })).toBe("observing");
  });
  it("扫描有风险 -> 风险隔离", () => {
    expect(applyEvent("assets-found", { type: "scanned", hasValue: true, hasRisk: true, recommendation: "immediate" })).toBe("risk-isolated");
  });
  it("手动标记：合法目标生效，unscanned 抛错", () => {
    expect(applyEvent("assets-found", { type: "mark", to: "kept-forever" })).toBe("kept-forever");
    expect(() => applyEvent("assets-found", { type: "mark", to: "unscanned" })).toThrow();
    expect(canMark("unscanned")).toBe(false);
    expect(statusLabel("retired")).toBe("已退休");
  });
});

describe("工作空间存储", () => {
  const created: string[] = [];
  const tmp = () => {
    const p = join(tmpdir(), `butler-ws-${randomUUID()}.json`);
    created.push(p);
    return p;
  };
  afterEach(() => {
    for (const p of created) if (existsSync(p)) rmSync(p);
    created.length = 0;
  });

  it("按 id 和地址都能找到钱包", () => {
    const ws = emptyWorkspace();
    const w = newWallet("0xABC0000000000000000000000000000000000001", "旧钱包A", { chains: ["EVM"] }, "2026-07-17T00:00:00Z");
    ws.wallets.push(w);
    expect(findWallet(ws, w.id)?.label).toBe("旧钱包A");
    expect(findWallet(ws, "0xabc0000000000000000000000000000000000001")?.label).toBe("旧钱包A");
    expect(findWallet(ws, "0xnope")).toBeUndefined();
  });

  it("退休档案卡：助记词只存提示，含关键字段", () => {
    const w = newWallet("0xABC", "空投号", { chains: ["EVM"], purpose: "撸空投", mnemonicHint: "保险柜第二层" }, "2026-01-01T00:00:00Z");
    const card = buildRetireCard(w, { hasMemorabilia: true, inheritanceNote: "见家庭文档" }, "2026-07-17T00:00:00Z");
    expect(card.label).toBe("空投号");
    expect(card.purpose).toBe("撸空投");
    expect(card.mnemonicHint).toBe("保险柜第二层"); // 只是提示，不是助记词
    expect(card.hasMemorabilia).toBe(true);
    expect(card.retiredAt).toBe("2026-07-17T00:00:00Z");
  });

  it("保存 + 读取 往返一致", () => {
    const p = tmp();
    const ws = emptyWorkspace();
    ws.wallets.push(newWallet("0x1", "钱包1", {}, "2026-07-17T00:00:00Z"));
    saveWorkspace(p, ws);
    expect(loadWorkspace(p)).toEqual(ws);
  });
});
