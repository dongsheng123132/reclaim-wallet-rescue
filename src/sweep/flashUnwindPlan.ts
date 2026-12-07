const BPS = 10_000n;
const U64_MAX = (1n << 64n) - 1n;

export function validateFlashSlippage(slippageBps: number) {
  if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps >= Number(BPS)) {
    throw new Error("--slippage-bps 需要 0–9999 的整数");
  }
}

function ceilDiv(value: bigint, divisor: bigint) {
  return (value + divisor - 1n) / divisor;
}

function ratioParts(value: number) {
  if (!Number.isFinite(value) || value < 0) throw new Error("闪电解仓的费率或换汇比率无效");
  const [decimal, exponent = "0"] = value.toString().split("e");
  const [whole, fraction = ""] = decimal.split(".");
  const scale = fraction.length - Number(exponent);
  const digits = BigInt(whole + fraction);
  return scale >= 0 ? [digits, 10n ** BigInt(scale)] : [digits * 10n ** BigInt(-scale), 1n];
}

export function flashUnwindAmounts(requiredRepay: bigint, flashFeeRate: number, slippageBps: number, bufferRatio = 0.002) {
  validateFlashSlippage(slippageBps);
  if (requiredRepay <= 0n) throw new Error("Scallop 债务必须大于 0");
  const [buffer, scale] = ratioParts(bufferRatio);
  const flashAmount = requiredRepay + ceilDiv(requiredRepay * buffer, scale);
  const [fee, feeScale] = ratioParts(flashFeeRate);
  // The Scallop reserve charges floor(principal * rate) + 1 for nonzero rates.
  const flashFee = fee === 0n ? 0n : flashAmount * fee / feeScale + 1n;
  const flashRepay = flashAmount + flashFee;
  const targetOut = ceilDiv(flashRepay * BPS, BPS - BigInt(slippageBps));
  if (targetOut > U64_MAX) throw new Error("闪电解仓金额超出 Sui u64 范围");
  return { flashAmount, flashFee, flashRepay, targetOut };
}

// Amounts and quote ratios use the smallest units of each coin. A live exact-input
// quote can replace the price estimate without changing the repayment guarantees.
export function planFlashUnwind({ requiredRepay, flashFeeRate, supply, slippageBps, usdcPerUsdt, bufferRatio, quote }: {
  requiredRepay: bigint;
  flashFeeRate: number;
  supply: bigint;
  slippageBps: number;
  usdcPerUsdt: number;
  bufferRatio?: number;
  quote?: { amountIn: bigint; amountOut: bigint };
}) {
  const amounts = flashUnwindAmounts(requiredRepay, flashFeeRate, slippageBps, bufferRatio);
  const [price, scale] = ratioParts(usdcPerUsdt);
  if (price === 0n) throw new Error("闪电解仓的换汇比率必须大于 0");
  const swapIn = quote?.amountIn ?? ceilDiv(amounts.targetOut * price, scale);
  const swapOut = quote?.amountOut ?? swapIn * scale / price;
  if (swapIn <= 0n || supply > U64_MAX || swapIn > supply) throw new Error("抵押供给不足或换汇输入无效");
  const minOut = swapOut * (BPS - BigInt(slippageBps)) / BPS;
  if (swapOut > U64_MAX || minOut < amounts.flashRepay) {
    throw new Error(`换汇最少到账 ${minOut} 小于闪电贷应还 ${amounts.flashRepay}（最小单位）或报价超出 Sui u64 范围`);
  }
  return { ...amounts, swapIn, swapOut, minOut, remainingUsdc: supply - swapIn };
}
