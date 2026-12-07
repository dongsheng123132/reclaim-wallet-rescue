import type { SuiGrpcClient } from "@mysten/sui/grpc";
import { coinWithBalance, Transaction } from "@mysten/sui/transactions";
import { normalizeStructTag, normalizeSuiAddress, SUI_TYPE_ARG } from "@mysten/sui/utils";
import { formatUnits } from "viem";
import { parseSuiAddress, parseSuiAmount, parseSuiCoinType } from "./suiTokenSweep.js";

const SUI = normalizeStructTag(SUI_TYPE_ARG);
const U64_MAX = (1n << 64n) - 1n;
const NATIVE_GAS_RESERVE = 10_000_000n;

export function parseSuiSwapOptions(input: {
  from: string; target: string; amount?: string; slippage?: string; to?: string;
}) {
  function parseType(value: string, flag: string) {
    try {
      return parseSuiCoinType(value);
    } catch {
      throw new Error(`--${flag} 需要合法的 Sui coinType（0x…::module::COIN）`);
    }
  }
  const from = parseType(input.from, "from-coin-type");
  const target = input.target.toLowerCase() === "sui" ? SUI : parseType(input.target, "to-coin");
  if (from === target) throw new Error("输入和目标币种必须不同");
  const amount = input.amount ?? "all";
  if (amount !== "all") parseSuiAmount(amount, from === SUI ? 9 : 255);
  const slippage = input.slippage ?? "100";
  const slippageBps = Number(slippage);
  if (!/^\d+$/.test(slippage) || !Number.isInteger(slippageBps) || slippageBps >= 10_000) {
    throw new Error("--slippage-bps 需要 0–9999 的整数");
  }
  const destination = input.to === undefined ? undefined : parseSuiAddress(input.to);
  return { from, target, amount, slippageBps, destination };
}

export function planSuiSwapAmount(balance: bigint, decimals: number, input: string, native: boolean) {
  if (balance === 0n) throw new Error("输入代币余额为 0");
  const all = input === "all";
  const gasReserve = all && native ? NATIVE_GAS_RESERVE : 0n;
  const amount = all ? balance - gasReserve : parseSuiAmount(input, decimals);
  if (native && (amount <= 0n || amount === balance)) {
    throw new Error("SUI 余额不足以支付 gas，请指定较小的 --amount 或补充 SUI");
  }
  if (amount > balance) throw new Error(`输入代币余额不足（当前 ${formatUnits(balance, decimals)}）`);
  if (amount > U64_MAX) throw new Error("换币金额超过链上 u64 范围，请指定较小的 --amount");
  return { amount, gasReserve };
}

export function suiSwapMinOut(quote: bigint, slippageBps: number) {
  if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps >= 10_000) {
    throw new Error("--slippage-bps 需要 0–9999 的整数");
  }
  const minimum = quote * BigInt(10_000 - slippageBps) / 10_000n;
  if (minimum <= 0n) throw new Error("滑点保护后的最低到手为 0，请提高输入金额或降低滑点");
  return minimum;
}

export async function prepareSuiSwap(client: SuiGrpcClient, address: string, options: ReturnType<typeof parseSuiSwapOptions>) {
  const { from, target, amount, slippageBps } = options;
  const destination = options.destination ?? address;
  const { balance } = await client.core.getBalance({ owner: address, coinType: from, signal: AbortSignal.timeout(12_000) });
  const rawBalance = BigInt(balance.balance);
  if (!rawBalance) throw new Error("输入代币余额为 0");
  async function metadata(coinType: string) {
    if (coinType === SUI) return { decimals: 9, symbol: "SUI" };
    const { coinMetadata } = await client.core.getCoinMetadata({ coinType, signal: AbortSignal.timeout(12_000) });
    if (!coinMetadata) throw new Error(`找不到 Sui 代币元数据 ${coinType}`);
    return coinMetadata;
  }
  const [input, output, sui] = await Promise.all([
    metadata(from), metadata(target),
    from === SUI ? balance : client.core.getBalance({ owner: address, coinType: SUI, signal: AbortSignal.timeout(12_000) })
      .then(result => result.balance),
  ]);
  const plan = planSuiSwapAmount(rawBalance, input.decimals, amount, from === SUI);
  if (BigInt(sui.balance) === 0n) throw new Error("SUI 余额不足以支付 gas（当前余额为 0）");

  const { AggregatorClient, parseAggregatorContractError } = await import("@cetusprotocol/aggregator-sdk");
  const aggregator = new AggregatorClient({ signer: address, client });
  const slippage = slippageBps / 10_000;
  const route = await aggregator.findRouters({
    from, target, amount: plan.amount.toString(), byAmountIn: true, depth: 3, slippage,
  }).catch(error => {
    throw new Error(`Cetus 报价查询失败：${error instanceof Error ? error.message : String(error)}`);
  });
  if (!route || route.error || route.insufficientLiquidity || !route.paths.length) {
    throw new Error(`Cetus 找不到可用路由：${from} → ${target}${route?.error ? `（${route.error.msg}）` : ""}`);
  }
  const quoted = BigInt(route.amountOut.toString());
  if (!route.byAmountIn || BigInt(route.amountIn.toString()) !== plan.amount || quoted <= 0n || quoted > U64_MAX) {
    throw new Error("Cetus 返回的换币数量与请求不符");
  }
  const minimum = suiSwapMinOut(quoted, slippageBps);
  const tx = new Transaction();
  tx.setSender(address);
  const inputCoin = tx.add(coinWithBalance({ type: from, balance: plan.amount }));
  try {
    const outputCoin = await aggregator.routerSwap({ txb: tx, router: route, inputCoin, slippage });
    // Enforce the displayed integer minimum on-chain, independently of router rounding.
    const guaranteed = tx.splitCoins(outputCoin, [minimum])[0];
    tx.mergeCoins(outputCoin, [guaranteed]);
    tx.transferObjects([outputCoin], destination);
    const bytes = await tx.build({ client });
    const simulation = await client.simulateTransaction({
      transaction: bytes, include: { effects: true, balanceChanges: true }, signal: AbortSignal.timeout(15_000),
    });
    if (simulation.$kind === "FailedTransaction") {
      throw new Error(simulation.FailedTransaction.status.error?.message ?? "交易模拟失败");
    }
    if (simulation.gasPaymentMocked) throw new Error("无法用钱包的真实 SUI 支付 gas");
    const { effects, balanceChanges } = simulation.Transaction;
    const gas = effects.gasUsed;
    const gasMist = BigInt(gas.computationCost) + BigInt(gas.storageCost) - BigInt(gas.storageRebate);
    const received = balanceChanges.filter(change =>
      normalizeStructTag(change.coinType) === target && normalizeSuiAddress(change.address) === destination)
      .reduce((sum, change) => sum + BigInt(change.amount), 0n);
    const simulatedOut = received + (target === SUI && destination === address ? gasMist : 0n);
    if (simulatedOut < minimum) throw new Error("滑点保护：模拟到手低于最低到手");
    return {
      bytes,
      preview: {
        address, destination, fromCoinType: from, toCoinType: target, slippageBps,
        fromSymbol: input.symbol, toSymbol: output.symbol,
        amountIn: formatUnits(plan.amount, input.decimals),
        quotedOut: formatUnits(quoted, output.decimals),
        minOut: formatUnits(minimum, output.decimals),
        simulatedOut: formatUnits(simulatedOut, output.decimals),
        gasEstimateSui: formatUnits(gasMist, 9),
        gasReserveSui: formatUnits(plan.gasReserve, 9),
      },
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (/insufficient.?gas|gas.?balance.*(?:low|insufficient)|no valid gas|not enough gas|gas.*(?:insufficient|too low)|out of gas|真实 SUI 支付 gas/i.test(message)) {
      throw new Error(`SUI 余额不足以支付 gas：${message}`);
    }
    if (parseAggregatorContractError(message)?.errorCode === "AmountOutSlippageCheckFailed"
      || /slippage|min(?:imum)?[_ ](?:amount[_ ])?out|滑点|(?:coin|balance)::split|InsufficientCoinBalance/i.test(message)) {
      throw new Error(`滑点保护未通过，请重新报价或调整 --slippage-bps：${message}`);
    }
    throw new Error(`Sui 换币预演失败：${message}`);
  }
}
