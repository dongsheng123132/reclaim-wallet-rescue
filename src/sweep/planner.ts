// 归集规划器 —— 纯逻辑，可离线单测
//
// 给定一个钱包在某链上的原始余额 + 当前 gas 价，算出"秒集"的转账顺序与 gas 预留：
//   1) 先把每个 ERC20 全额转到目标地址（各耗 ~65000 gas）
//   2) 扣除 gas 预留后，按需给应急 gas 钱包转一笔，再把剩余原生币转到目标地址
// 关键点：原生币必须最后转，且要预留足够 gas 付前面所有笔；不够就提示"先补 gas"。

import { formatUnits } from "viem";

export interface RawBalance {
  symbol: string;
  contract?: string; // 空 = 原生币
  raw: bigint; // 原始最小单位余额
  decimals: number;
  riskLevel?: "ok" | "warn" | "danger";
}

export interface SweepStep {
  kind: "erc20" | "native";
  symbol: string;
  token?: string; // ERC20 合约
  to?: string; // 仅原生币步骤可指定收款方
  amountRaw: bigint;
  gasUnits: number;
}

export interface SweepPlan {
  steps: SweepStep[];
  gasPriceWei: bigint;
  gasReserveWei: bigint; // 本计划所有交易的 gas 总成本
  nativeSweepWei: bigint; // 转给归集终点的原生币数量
  skipped: { symbol: string; reason: string }[];
  warnings: string[];
  needsGasTopUp: boolean; // 原生币不足以支付 gas，需先补
}

/** 单笔 gas 用量画像：部分链（如 zkSync Era）账户校验/pubdata 开销远高于 21000/65000 */
export interface GasProfile {
  gasErc20?: bigint;
  gasNative?: bigint;
}

export interface GasAllocation {
  wallet: string;
  amountWei: bigint;
}

export function planSweep(
  balances: RawBalance[],
  gasPriceWei: bigint,
  gasProfile: GasProfile = {},
  keepNativeWei: bigint = 0n,
  skipTokens: ReadonlySet<string> = new Set(),
  gas?: GasAllocation,
  onlyTokens?: ReadonlySet<string>,
  destination?: string,
  tokenOnly = false,
): SweepPlan {
  if (gas && gas.wallet.toLowerCase() === destination?.toLowerCase()) {
    throw new Error("应急 gas 钱包地址不能与归集终点相同");
  }
  if (gas && gas.amountWei <= 0n) throw new Error("应急 gas 金额必须大于 0");

  const GAS_ERC20 = gasProfile.gasErc20 ?? 65000n;
  const GAS_NATIVE = gasProfile.gasNative ?? 21000n;
  const steps: SweepStep[] = [];
  const skipped: { symbol: string; reason: string }[] = [];
  const warnings: string[] = [];
  const allowedTokens = new Set(Array.from(onlyTokens ?? [], (token) => token.trim().toLowerCase()).filter(Boolean));

  for (const b of balances) {
    if (b.raw <= 0n) continue;
    const contract = b.contract?.toLowerCase();
    if (contract && allowedTokens.size && !allowedTokens.has(contract)) {
      skipped.push({ symbol: b.symbol, reason: "不在 --only-token 白名单，跳过" });
    } else if (b.riskLevel === "danger") {
      skipped.push({ symbol: b.symbol, reason: "危险代币，已隔离不归集" });
    } else if (contract && skipTokens.has(contract)) {
      skipped.push({ symbol: b.symbol, reason: "已在 --skip-token 中排除，不构造交易" });
    } else if (contract) {
      steps.push({ kind: "erc20", symbol: b.symbol, token: b.contract, amountRaw: b.raw, gasUnits: Number(GAS_ERC20) });
    }
  }

  const native = balances.find((b) => !b.contract);
  const nativeRaw = native?.raw ?? 0n;
  const erc20Count = steps.length;
  const gasErc20 = BigInt(erc20Count) * GAS_ERC20 * gasPriceWei;
  const nativeFee = GAS_NATIVE * gasPriceWei;
  let gasWithNative = gasErc20 + nativeFee;

  let gasReserveWei: bigint;
  let nativeSweepWei = 0n;
  let needsGasTopUp = false;

  const nativeAvail = nativeRaw > keepNativeWei ? nativeRaw - keepNativeWei : 0n;
  const nativeStep = { kind: "native" as const, symbol: native?.symbol ?? "NATIVE", gasUnits: Number(GAS_NATIVE) };
  if (tokenOnly) {
    const needsGasTopUp = nativeAvail < gasErc20;
    if (needsGasTopUp) warnings.push("原生币不足以支付代币归集的 Gas");
    return { steps: needsGasTopUp ? [] : steps, gasPriceWei, gasReserveWei: gasErc20,
      nativeSweepWei: 0n, skipped, warnings, needsGasTopUp };
  }
  let gasWalletAmount = 0n;
  if (gas) {
    const reserveWithGasWallet = gasWithNative + nativeFee;
    if (nativeAvail > reserveWithGasWallet + gas.amountWei) {
      gasWalletAmount = gas.amountWei;
      gasWithNative = reserveWithGasWallet;
      steps.push({ ...nativeStep, to: gas.wallet, amountRaw: gasWalletAmount });
    } else {
      const decimals = native?.decimals ?? 18;
      const required = keepNativeWei + reserveWithGasWallet + gas.amountWei + 1n;
      warnings.push(`原生币不足，未抽取应急 gas（需要 ${formatUnits(required, decimals)}，现有 ${formatUnits(nativeRaw, decimals)}）`);
    }
  }

  if (nativeAvail > gasWithNative + gasWalletAmount) {
    // 够付所有 gas 且还能转走原生币（扣掉要留的本币）
    nativeSweepWei = nativeAvail - gasWithNative - gasWalletAmount;
    steps.push({ ...nativeStep, amountRaw: nativeSweepWei, ...(gasWalletAmount > 0n && destination ? { to: destination } : {}) });
    gasReserveWei = gasWithNative;
  } else if (erc20Count > 0 && nativeAvail >= gasErc20) {
    // 够付 ERC20 的 gas，但不够再单独转原生币 —— 归集代币，原生币留作 gas
    gasReserveWei = gasErc20;
    warnings.push("原生币仅够支付代币归集的 Gas，未单独转出（留作手续费）");
  } else {
    // 原生币不足以支付 gas —— 需先补 gas
    needsGasTopUp = true;
    gasReserveWei = erc20Count > 0 ? gasErc20 : gasWithNative;
    if (erc20Count > 0 || nativeRaw > 0n) {
      warnings.push("原生币不足以支付 Gas，请先给该钱包补充少量原生币再归集");
    }
  }

  return {
    steps: needsGasTopUp ? [] : steps, // 缺 gas 时不产出可执行步骤
    gasPriceWei,
    gasReserveWei,
    nativeSweepWei,
    skipped,
    warnings,
    needsGasTopUp,
  };
}
