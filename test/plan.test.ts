import { describe, it, expect } from "vitest";
import { generateCleanupPlan, type PlanContext } from "../src/plan/cleanup.js";
import type { NetRecovery, TokenBalance } from "../src/core/types.js";
import type { ApprovalInfo } from "../src/risk/approvals.js";

const nr = (over: Partial<NetRecovery> = {}): NetRecovery => ({
  grossUsd: 50, gasCostUsd: 1, swapCostUsd: 0.15, bridgeCostUsd: 0, netUsd: 48.85,
  recommendation: "immediate", reasons: [], ...over,
});

const evmCtx = (over: Partial<PlanContext> = {}): PlanContext => ({
  chainKey: "ethereum", chainName: "Ethereum", nativeSymbol: "ETH",
  nativePriceUsd: 3000, gasPriceGwei: 30, isEvm: true, mainWallet: "0xMAIN00000000000000000000000000000000beef", ...over,
});

const native = (amount: number): TokenBalance => ({ chain: "eth", symbol: "ETH", amount, decimals: 18, priceUsd: 3000, valueUsd: amount * 3000 });
const token = (symbol: string, valueUsd: number, risk?: "danger"): TokenBalance =>
  ({ chain: "eth", symbol, contract: "0x" + symbol, amount: 100, decimals: 18, priceUsd: valueUsd / 100, valueUsd, riskLevel: risk });

describe("清理计划生成器", () => {
  it("EVM：低 Gas + 长尾币 + 无限授权 -> 补Gas/撤授权/换币/归集/留尾/观察，顺序连续", () => {
    const approvals: ApprovalInfo[] = [
      { token: "0xtok", tokenSymbol: "TKN", spender: "0xspender0000000000000000000000000000dead", allowanceRaw: "999", unlimited: true, riskLevel: "warn", note: "" },
    ];
    const plan = generateCleanupPlan(
      "0xowner",
      [native(0.0001), token("TKN", 50)],
      nr(),
      evmCtx({ approvals }),
    );
    const actions = plan.steps.map((s) => s.action);
    expect(actions).toContain("top-up-gas");
    expect(actions).toContain("revoke");
    expect(actions).toContain("swap");
    expect(actions).toContain("consolidate");
    expect(actions).toContain("keep");
    expect(actions).toContain("observe");
    // 顺序应为 1,2,3,...
    expect(plan.steps.map((s) => s.order)).toEqual(plan.steps.map((_, i) => i + 1));
    expect(plan.verdict).toContain("值得清理");
  });

  it("危险币 -> 生成隔离步骤，且不出现在兑换步骤", () => {
    const plan = generateCleanupPlan("0xowner", [native(1), token("SCAM", 20, "danger")], nr(), evmCtx());
    const isolate = plan.steps.find((s) => s.action === "isolate");
    expect(isolate).toBeTruthy();
    expect(isolate!.title).toContain("SCAM");
    expect(plan.steps.some((s) => s.action === "swap" && s.title.includes("SCAM"))).toBe(false);
  });

  it("充足 Gas 时不生成补 Gas 步骤", () => {
    const plan = generateCleanupPlan("0xowner", [native(1), token("TKN", 50)], nr(), evmCtx());
    expect(plan.steps.some((s) => s.action === "top-up-gas")).toBe(false);
  });

  it("非 EVM（BTC）：无撤授权/补Gas/换币，仅归集 + 观察", () => {
    const btc: TokenBalance = { chain: "btc", symbol: "BTC", amount: 0.5, decimals: 8, priceUsd: 60000, valueUsd: 30000 };
    const plan = generateCleanupPlan("bc1xxx", [btc], nr(), evmCtx({ chainKey: "btc", chainName: "Bitcoin", nativeSymbol: "BTC", isEvm: false }));
    const actions = plan.steps.map((s) => s.action);
    expect(actions).toContain("consolidate");
    expect(actions).toContain("observe");
    expect(actions).not.toContain("revoke");
    expect(actions).not.toContain("top-up-gas");
    expect(actions).not.toContain("keep");
  });

  it("不值得处理时给出对应结论", () => {
    const plan = generateCleanupPlan("0xowner", [native(0.001)], nr({ recommendation: "skip", netUsd: -1 }), evmCtx());
    expect(plan.verdict).toContain("不值得清理");
  });
});
