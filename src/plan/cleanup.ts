// 清理计划生成器 —— 产品第三块卖点"退得掉"
//
// 输入一个(地址,链)的扫描结果 + 上下文，输出有顺序、有理由、有成本估算的步骤单：
//   补 Gas → 撤危险授权 → 隔离危险币 → 换长尾币 → 归集主钱包 → 留尾款 → 进观察期
//
// 纯函数、可离线单测。只生成"计划"，绝不生成或发送任何交易（计划与执行分离）。

import type { NetRecovery, TokenBalance } from "../core/types.js";
import type { ApprovalInfo } from "../risk/approvals.js";
import { GAS_UNITS, isMajorSymbol } from "../valuation/netRecovery.js";

export type PlanAction =
  | "top-up-gas"
  | "revoke"
  | "isolate"
  | "swap"
  | "consolidate"
  | "keep"
  | "observe";

export interface PlanStep {
  order: number;
  action: PlanAction;
  title: string;
  reason: string;
  estCostUsd: number;
}

export interface CleanupPlan {
  address: string;
  chainKey: string;
  verdict: string; // 一句话结论
  steps: PlanStep[];
  totalCostUsd: number;
  netUsd: number;
}

export interface PlanContext {
  chainKey: string;
  chainName: string;
  nativeSymbol: string;
  nativePriceUsd: number;
  gasPriceGwei: number;
  isEvm: boolean;
  mainWallet?: string;
  approvals?: ApprovalInfo[];
}

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}
function fmtNative(nativeAmount: number): string {
  return nativeAmount < 0.0001 ? nativeAmount.toExponential(2) : String(round4(nativeAmount));
}
function round4(n: number): number {
  return Math.round(n * 10000) / 10000;
}

function gasUnitsToUsd(units: number, gwei: number, nativePriceUsd: number): number {
  return (units * gwei) / 1e9 * nativePriceUsd;
}
function gasUnitsToNative(units: number, gwei: number): number {
  return (units * gwei) / 1e9;
}

function verdictOf(nr: NetRecovery): string {
  switch (nr.recommendation) {
    case "immediate": return "值得清理，建议本次处理";
    case "batch": return "净回收中等，建议与同链其他钱包凑单一起清理省 Gas";
    case "wait-gas": return "净回收偏低，建议等 Gas 降低再执行下面的计划";
    case "skip": return "当前不值得清理（成本≥价值），可暂时保留或直接进观察期";
    case "risk-isolate": return "以风险处置为主，先撤授权、隔离危险币，暂不归集";
    default: return "";
  }
}

/**
 * 生成一个(地址,链)的清理计划。
 * @param balances 已附价格与风险等级的余额
 * @param nr 该(地址,链)的净回收结果
 */
export function generateCleanupPlan(
  address: string,
  balances: TokenBalance[],
  nr: NetRecovery,
  ctx: PlanContext,
): CleanupPlan {
  const steps: PlanStep[] = [];
  let order = 1;
  const gwei = ctx.gasPriceGwei;
  const px = ctx.nativePriceUsd;

  const nonZero = balances.filter((b) => b.amount > 0);
  const nativeBal = nonZero.find((b) => !b.contract)?.amount ?? 0;
  const danger = nonZero.filter((b) => b.riskLevel === "danger");
  const usable = nonZero.filter((b) => b.contract && b.riskLevel !== "danger" && (b.valueUsd ?? 0) > 0);
  const longtail = usable.filter((b) => !isMajorSymbol(b.symbol));
  const majors = usable.filter((b) => isMajorSymbol(b.symbol));
  const riskyApprovals = (ctx.approvals ?? []).filter((a) => a.unlimited || a.riskLevel !== "ok");

  if (ctx.isEvm) {
    // 估算本次清理所需 gas 单位
    const transferCount = majors.length + longtail.length; // 长尾换成稳定币后也要转
    const totalUnits =
      riskyApprovals.length * GAS_UNITS.approve +
      longtail.length * GAS_UNITS.swap +
      transferCount * GAS_UNITS.erc20Transfer +
      (transferCount > 0 || nativeBal > 0 ? GAS_UNITS.nativeTransfer : 0);

    // 1) 补 Gas
    const gasNeededNative = gasUnitsToNative(totalUnits, gwei);
    if (totalUnits > 0 && nativeBal < gasNeededNative) {
      const shortfall = gasNeededNative - nativeBal;
      steps.push({
        order: order++,
        action: "top-up-gas",
        title: `补充约 ${fmtNative(shortfall)} ${ctx.nativeSymbol} 作为 Gas`,
        reason: `当前 ${ctx.nativeSymbol} 余额不足以支付后续所有操作（预计需 ${fmtNative(gasNeededNative)}）`,
        estCostUsd: round2(shortfall * px),
      });
    }

    // 2) 撤销危险授权
    for (const a of riskyApprovals) {
      steps.push({
        order: order++,
        action: "revoke",
        title: `撤销 ${a.tokenSymbol || a.token.slice(0, 10)} 对 ${a.spender.slice(0, 12)}… 的${a.unlimited ? "无限" : ""}授权`,
        reason: "被授权合约可动用你的代币，长期无限授权是最常见的被盗途径",
        estCostUsd: round2(gasUnitsToUsd(GAS_UNITS.approve, gwei, px)),
      });
    }

    // 3) 隔离危险币
    for (const d of danger) {
      steps.push({
        order: order++,
        action: "isolate",
        title: `隔离危险代币 ${d.symbol}（不要授权/兑换/点击相关链接）`,
        reason: (d.riskFlags && d.riskFlags.join("、")) || "疑似诈骗/貔貅盘",
        estCostUsd: 0,
      });
    }

    // 4) 兑换长尾币
    for (const t of longtail) {
      steps.push({
        order: order++,
        action: "swap",
        title: `将 ${round4(t.amount)} ${t.symbol}（约 $${round2(t.valueUsd ?? 0)}）兑换为 USDC`,
        reason: "长尾币流动性有限，先换成稳定币再归集，减少后续转账与滑点",
        estCostUsd: round2(gasUnitsToUsd(GAS_UNITS.swap, gwei, px) + (t.valueUsd ?? 0) * 0.003),
      });
    }
  } else {
    // 非 EVM（BTC/SOL）：无授权/兑换概念，直接归集
    for (const d of danger) {
      steps.push({ order: order++, action: "isolate", title: `隔离可疑资产 ${d.symbol}`, reason: (d.riskFlags && d.riskFlags.join("、")) || "可疑", estCostUsd: 0 });
    }
  }

  // 5) 归集
  const hasSomethingToMove = nonZero.some((b) => b.riskLevel !== "danger" && (b.valueUsd ?? 0) > 0);
  if (hasSomethingToMove) {
    steps.push({
      order: order++,
      action: "consolidate",
      title: ctx.mainWallet
        ? `将稳定币与 ${ctx.nativeSymbol} 归集到主钱包 ${ctx.mainWallet.slice(0, 12)}…`
        : `将稳定币与 ${ctx.nativeSymbol} 归集到你的主钱包`,
      reason: "集中管理、减少分散，也便于后续退休归档",
      estCostUsd: 0, // 转账 gas 已在上面估算
    });
    // 6) 留尾款
    if (ctx.isEvm) {
      steps.push({
        order: order++,
        action: "keep",
        title: `保留少量 ${ctx.nativeSymbol} 作为将来 Gas`,
        reason: "留一点手续费，方便日后领空投或再操作，避免清空后无法动弹",
        estCostUsd: 0,
      });
    }
  }

  // 7) 观察期
  steps.push({
    order: order++,
    action: "observe",
    title: "进入 30 天观察期",
    reason: "继续只读监控是否有新到账或可领空投，确认无遗漏后再正式退休",
    estCostUsd: 0,
  });

  const totalCostUsd = round2(steps.reduce((s, x) => s + x.estCostUsd, 0));
  return {
    address,
    chainKey: ctx.chainKey,
    verdict: verdictOf(nr),
    steps,
    totalCostUsd,
    netUsd: nr.netUsd,
  };
}
