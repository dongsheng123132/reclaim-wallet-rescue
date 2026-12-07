import { describe, it, expect } from "vitest";
import { computeNetRecovery, computeNetRecoverySimple } from "../src/valuation/netRecovery.js";
import type { TokenBalance } from "../src/core/types.js";

const usdc = (amount: number): TokenBalance => ({
  chain: "eth",
  symbol: "USDC",
  contract: "0xUSDC",
  amount,
  decimals: 6,
  priceUsd: 1,
});

describe("净回收价值计算", () => {
  it("大额资产、低 Gas -> 立即处理", () => {
    const eth: TokenBalance = { chain: "eth", symbol: "ETH", amount: 0.1, decimals: 18, priceUsd: 2000 };
    const r = computeNetRecovery([eth], { gasPriceGwei: 60, nativePriceUsd: 2000 });
    expect(r.grossUsd).toBe(200);
    expect(r.recommendation).toBe("immediate");
  });

  it("产品经典案例：~$12 资产，~$8 成本 -> 净 ~$4 -> 等待 Gas", () => {
    // USDC 12 枚(=$12)，gas 60 Gwei，ETH $2000
    // ERC20 转账 65000 gas * 60 / 1e9 * 2000 = $7.8
    const r = computeNetRecovery([usdc(12)], { gasPriceGwei: 60, nativePriceUsd: 2000 });
    expect(r.gasCostUsd).toBeCloseTo(7.8, 2);
    expect(r.netUsd).toBeCloseTo(4.2, 2);
    expect(r.recommendation).toBe("wait-gas");
  });

  it("成本超过资产价值 -> 不值得处理", () => {
    const r = computeNetRecovery([usdc(3)], { gasPriceGwei: 100, nativePriceUsd: 2000 });
    expect(r.netUsd).toBeLessThan(0);
    expect(r.recommendation).toBe("skip");
  });

  it("命中风险标记 -> 风险隔离，禁止操作", () => {
    const r = computeNetRecovery([usdc(100)], { gasPriceGwei: 10, nativePriceUsd: 2000, hasRisk: true });
    expect(r.recommendation).toBe("risk-isolate");
  });

  it("无价格源的长尾币按 0 计 -> 不虚报", () => {
    const junk: TokenBalance = { chain: "eth", symbol: "SCAMCOIN", contract: "0x1", amount: 1e9, decimals: 18 };
    const r = computeNetRecovery([junk], { gasPriceGwei: 10, nativePriceUsd: 2000 });
    expect(r.grossUsd).toBe(0);
    expect(r.recommendation).toBe("skip");
  });

  it("中额净回收落在合并区间", () => {
    // USDC 12, gas 50 Gwei, ETH 2000 -> gas 6.5, net 5.5 -> batch
    const r = computeNetRecovery([usdc(12)], { gasPriceGwei: 50, nativePriceUsd: 2000 });
    expect(r.netUsd).toBeCloseTo(5.5, 2);
    expect(r.recommendation).toBe("batch");
  });
});

describe("非 EVM（BTC/SOL）简化净回收", () => {
  it("大额减小费 -> 立即处理", () => {
    const r = computeNetRecoverySimple(500, 0.66);
    expect(r.netUsd).toBeCloseTo(499.34, 2);
    expect(r.recommendation).toBe("immediate");
  });
  it("小额被费吃掉 -> 不值得", () => {
    const r = computeNetRecoverySimple(0.4, 0.66);
    expect(r.netUsd).toBeLessThan(0);
    expect(r.recommendation).toBe("skip");
  });
});
