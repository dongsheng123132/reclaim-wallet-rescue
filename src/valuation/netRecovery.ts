// 净回收价值计算器 —— 产品与普通资产看板最大的区别
//
//   净回收价值 = Σ 资产可卖估值 − 归集 Gas − 兑换成本 − 跨链成本
//
// 纯函数、可离线单测。宁可低估也不虚报：无价格源的资产按 0 计。

import type { NetRecovery, Recommendation, TokenBalance } from "../core/types.js";

// 各操作的 gas 单位（EVM）
export const GAS_UNITS = {
  nativeTransfer: 21000,
  erc20Transfer: 65000,
  approve: 46000,
  swap: 180000,
} as const;

// 流动性折扣：主流币不打折，长尾币按 0.85 估
export const LIQUIDITY_DISCOUNT = { major: 1.0, longtail: 0.85 } as const;

const MAJOR = new Set(["ETH", "BTC", "SOL", "USDT", "USDC", "DAI", "WBTC", "WETH", "BNB", "MATIC"]);

export interface CostParams {
  /** 当前 gas 价格（Gwei），EVM 用 */
  gasPriceGwei: number;
  /** 原生币价格（USD），用于把 gas 折成美元 */
  nativePriceUsd: number;
  /** 兑换手续费率下限（默认 0.3%） */
  swapFeeRate?: number;
  /** 跨链固定成本（USD），默认 0 */
  bridgeCostUsd?: number;
  /** 是否命中风险标记（诈骗币/貔貅盘等） */
  hasRisk?: boolean;
}

export interface Thresholds {
  immediate: number; // >= 该值：立即处理
  batch: number; // >= 该值：合并处理
}

export const DEFAULT_THRESHOLDS: Thresholds = { immediate: 20, batch: 5 };

function isMajor(symbol: string): boolean {
  return MAJOR.has(symbol.toUpperCase());
}

/** 是否主流币（清理计划等复用） */
export function isMajorSymbol(symbol: string): boolean {
  return isMajor(symbol);
}

/** 单个资产的可卖估值（已扣流动性折扣；无价格 -> 0） */
export function sellableValue(b: TokenBalance): number {
  if (!b.priceUsd || b.priceUsd <= 0) return 0;
  const gross = b.amount * b.priceUsd;
  const discount = isMajor(b.symbol) ? LIQUIDITY_DISCOUNT.major : LIQUIDITY_DISCOUNT.longtail;
  return gross * discount;
}

function gweiToUsd(gasUnits: number, gasPriceGwei: number, nativePriceUsd: number): number {
  const eth = (gasUnits * gasPriceGwei) / 1e9; // gwei -> ETH
  return eth * nativePriceUsd;
}

/**
 * 计算一个钱包（同链一批资产）的净回收价值与建议。
 * 归集成本 = 每个非零资产一次转账的 gas + 长尾资产兑换成本。
 */
export function computeNetRecovery(
  balances: TokenBalance[],
  cost: CostParams,
  thresholds: Thresholds = DEFAULT_THRESHOLDS,
): NetRecovery {
  const reasons: string[] = [];
  const swapFeeRate = cost.swapFeeRate ?? 0.003;
  const bridgeCostUsd = cost.bridgeCostUsd ?? 0;

  let grossUsd = 0;
  let gasCostUsd = 0;
  let swapCostUsd = 0;

  for (const b of balances) {
    const val = sellableValue(b);
    if (val <= 0) continue;
    grossUsd += val;

    const isNative = !b.contract;
    const gasUnits = isNative ? GAS_UNITS.nativeTransfer : GAS_UNITS.erc20Transfer;
    gasCostUsd += gweiToUsd(gasUnits, cost.gasPriceGwei, cost.nativePriceUsd);

    // 长尾币需要先兑换成主流币，加一次 swap 的 gas + 手续费
    if (!isMajor(b.symbol)) {
      gasCostUsd += gweiToUsd(GAS_UNITS.swap, cost.gasPriceGwei, cost.nativePriceUsd);
      swapCostUsd += val * swapFeeRate;
    }
  }

  const netUsd = grossUsd - gasCostUsd - swapCostUsd - bridgeCostUsd;
  const band = recommend(grossUsd, netUsd, gasCostUsd + swapCostUsd + bridgeCostUsd, thresholds, cost.hasRisk);
  reasons.push(...band.reasons);

  return {
    grossUsd: round2(grossUsd),
    gasCostUsd: round2(gasCostUsd),
    swapCostUsd: round2(swapCostUsd),
    bridgeCostUsd: round2(bridgeCostUsd),
    netUsd: round2(netUsd),
    recommendation: band.recommendation,
    reasons,
  };
}

/** 建议分档 —— EVM 与非 EVM 复用同一套阈值判断 */
export function recommend(
  grossUsd: number,
  netUsd: number,
  totalCostUsd: number,
  thresholds: Thresholds,
  hasRisk?: boolean,
): { recommendation: Recommendation; reasons: string[] } {
  if (hasRisk) return { recommendation: "risk-isolate", reasons: ["命中风险标记，禁止任何自动操作，仅隔离展示"] };
  if (grossUsd <= 0) return { recommendation: "skip", reasons: ["无可估值资产（可能全是无价格源的长尾币）"] };
  if (netUsd <= 0)
    return { recommendation: "skip", reasons: [`回收成本(${fmt(totalCostUsd)}) 已超过资产价值(${fmt(grossUsd)})，不值得处理`] };
  if (netUsd >= thresholds.immediate)
    return { recommendation: "immediate", reasons: [`净回收 ${fmt(netUsd)} ≥ ${fmt(thresholds.immediate)}，建议立即处理`] };
  if (netUsd >= thresholds.batch)
    return { recommendation: "batch", reasons: [`净回收 ${fmt(netUsd)} 在合并区间，建议与同链其他钱包凑单处理`] };
  return { recommendation: "wait-gas", reasons: [`净回收 ${fmt(netUsd)} 偏低，建议等 Gas 降低再处理`] };
}

/** 非 EVM（BTC/SOL）用固定网络费估算的简化净回收 */
export function computeNetRecoverySimple(
  grossUsd: number,
  feeUsd: number,
  thresholds: Thresholds = DEFAULT_THRESHOLDS,
  hasRisk?: boolean,
): NetRecovery {
  const netUsd = grossUsd - feeUsd;
  const band = recommend(grossUsd, netUsd, feeUsd, thresholds, hasRisk);
  return {
    grossUsd: round2(grossUsd),
    gasCostUsd: round2(feeUsd),
    swapCostUsd: 0,
    bridgeCostUsd: 0,
    netUsd: round2(netUsd),
    recommendation: band.recommendation,
    reasons: band.reasons,
  };
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}
function fmt(n: number): string {
  return `$${round2(n)}`;
}
