import { Scallop } from "@scallop-io/sui-scallop-sdk";
import { normalizeStructTag, SUI_TYPE_ARG } from "@mysten/sui/utils";
import type { SuiGrpcClient } from "@mysten/sui/grpc";
import { formatUnits } from "viem";
import { parseSuiAmount, prepareSuiTransaction } from "./suiTokenSweep.js";
import { flashUnwindAmounts, planFlashUnwind } from "./flashUnwindPlan.js";

// Mainnet address book documented in the Scallop 5.4.4 SDK README.
const SCALLOP_MAINNET_ADDRESS_ID = "695fcdc084f790c04eb068dc";
// Original incentive program, as recorded in mainnet unstake transaction
// 4MSNVRwNN6fUXv2zWV3n4ommupBUQ55TV27tWcbo6mUD. Its owner-authorized
// unstake requires the original program's shared objects and the obligation key.
const LEGACY_INCENTIVE = {
  lockKey: "41c0788f4ab64cf36dc882174f467634c033bf68c3c1b5ef9819507825eb510b::incentive_account::IncentiveProgramLockKey",
  package: "0xc63072e7f5f4983a2efaf5bdba1480d5e7d74d57948e1c7cc436f8e22cbeb410",
  pools: "0x64972b713ccec45ec3964809e477cea6f97350c0c50ca3aec85bb631639266ec",
  accounts: "0x3c0b707068bdcea8bb859d751ad3e2149a9f83c13fcf4054ef91372a00bccdd3",
};

type ScallopQuery = Awaited<ReturnType<Scallop["createScallopQuery"]>>;
type Obligation = Awaited<ReturnType<ScallopQuery["getObligations"]>>[number];

function scallopSdk(address: string, suiClient: SuiGrpcClient) {
  return new Scallop({ networkType: "mainnet", addressId: SCALLOP_MAINNET_ADDRESS_ID, walletAddress: address, suiClient });
}

async function readObligation(query: ScallopQuery, obligation: Obligation) {
  const data = await query.queryObligation(obligation.id);
  if (!data) throw new Error(`无法读取 Scallop 仓位 ${obligation.id}`);
  return data;
}

const symbolAliases: Readonly<Record<string, string>> = { wusdc: "USDC.e", wusdt: "USDT.e" };

function coinDetails(query: ScallopQuery, type: string) {
  const coinType = normalizeStructTag(type);
  const name = query.utils.parseCoinNameFromType(coinType);
  const knownType = query.utils.parseCoinType(name);
  const known = knownType !== "" && normalizeStructTag(knownType) === coinType;
  return {
    coinType, name,
    symbol: known ? (symbolAliases[name] ?? query.utils.parseSymbol(name)) : coinType,
    decimals: known ? query.utils.getCoinDecimal(name) : null,
  };
}

function positionCoin<T extends { type: string; amount: string }>(query: ScallopQuery, rows: T[], coin: string) {
  const requested = coin.toLowerCase();
  const active = rows.filter(row => BigInt(row.amount) > 0n)
    .map(row => ({ ...row, ...coinDetails(query, row.type), raw: BigInt(row.amount) }))
    .filter(row => row.decimals !== null);
  return active.find(row => [row.name, row.symbol.toLowerCase()].includes(requested))
    ?? active.find(row => row.symbol.toLowerCase() === `${requested}.e`);
}

function debtWithInterest(recorded: bigint, recordedIndex: bigint, poolIndex: number) {
  const index = Math.ceil(poolIndex);
  if (recordedIndex <= 0n || !Number.isSafeInteger(index) || BigInt(index) < recordedIndex) return null;
  return (recorded * BigInt(index) + recordedIndex - 1n) / recordedIndex;
}

function totalUsd(rows: { usd: number | null }[]): number | null {
  return rows.some(row => row.usd === null) ? null : rows.reduce((sum, row) => sum + (row.usd ?? 0), 0);
}

export async function listScallopObligations(address: string, suiClient: SuiGrpcClient) {
  const query = await scallopSdk(address, suiClient).createScallopQuery();
  const obligations = await query.getObligations(address);
  const positions = await Promise.all(obligations.map(async obligation => {
    const data = await readObligation(query, obligation);
    return {
      id: obligation.id, locked: obligation.locked,
      supply: data.collaterals.filter(row => BigInt(row.amount) > 0n)
        .map(row => ({ ...coinDetails(query, row.type), amountRaw: row.amount })),
      borrow: data.debts.filter(row => BigInt(row.amount) > 0n)
        .map(row => ({ ...coinDetails(query, row.type), amountRaw: row.amount, borrowIndex: row.borrowIndex })),
    };
  }));

  const names = [...new Set(positions.flatMap(pos => [...pos.supply, ...pos.borrow])
    .filter(row => row.decimals !== null).map(row => row.name))];
  const debtNames = [...new Set(positions.flatMap(pos => pos.borrow)
    .filter(row => row.decimals !== null).map(row => row.name))];
  const [prices, markets] = await Promise.all([
    names.length ? query.getCoinPricesWithFallback({ coinNames: names }).catch(() => undefined) : undefined,
    debtNames.length ? query.getMarketPools(debtNames, { coinPrices: {} }).catch(() => undefined) : undefined,
  ]);

  function value(row: typeof positions[number]["supply"][number], amountRaw = BigInt(row.amountRaw)) {
    const amount = row.decimals === null ? null : formatUnits(amountRaw, row.decimals);
    const price = prices?.[row.name];
    const usd = amount !== null && price && price > 0 ? Number(amount) * price : null;
    return { symbol: row.symbol, coinType: row.coinType, amount, amountRaw: String(amountRaw), usd: Number.isFinite(usd) ? usd : null };
  }

  const rows = positions.map(({ id, locked, supply, borrow }) => ({
    id, locked,
    supply: supply.map(row => value(row)),
    borrow: borrow.map(row => {
      const recorded = BigInt(row.amountRaw);
      const accrued = debtWithInterest(recorded, BigInt(row.borrowIndex), markets?.pools[row.name]?.borrowIndex ?? 0);
      return { ...value(row, accrued ?? recorded), includesInterest: accrued !== null };
    }),
  }));
  return {
    address, obligations: rows,
    totalSupplyUsd: totalUsd(rows.flatMap(row => row.supply)),
    totalBorrowUsd: totalUsd(rows.flatMap(row => row.borrow)),
  };
}

export function selectScallopObligation<T extends { id: string }>(obligations: readonly T[], id?: string): T {
  if (!obligations.length) throw new Error("找不到 Scallop 仓位");
  if (id) {
    const match = obligations.find(obligation => obligation.id === id);
    if (!match) throw new Error(`找不到该钱包拥有的 Scallop 仓位 ${id}`);
    return match;
  }
  if (obligations.length > 1) throw new Error(`找到多个 Scallop 仓位，请用 --obligation 选择：${obligations.map(o => o.id).join("、")}`);
  return obligations[0];
}

export async function prepareScallopRepay(suiClient: SuiGrpcClient, opts: {
  address: string; coin: string; amount: string; obligationId?: string; redeemCoin?: string;
}) {
  const { address, coin, amount, obligationId, redeemCoin } = opts;
  const client = await scallopSdk(address, suiClient).createScallopClient();
  const obligation = selectScallopObligation(await client.query.getObligations(address), obligationId);
  const data = await readObligation(client.query, obligation);
  const debt = positionCoin(client.query, data.debts, coin);
  if (!debt || debt.decimals === null) throw new Error(`${coin} 债务为 0（Scallop 仓位 ${obligation.id}）`);
  let redeem;
  if (redeemCoin !== undefined) {
    if (data.debts.some(row => BigInt(row.amount) > 0n && normalizeStructTag(row.type) !== debt.coinType)) {
      throw new Error(`Scallop 仓位 ${obligation.id} 还有其他币种的债务，请先逐笔偿还`);
    }
    const collateral = positionCoin(client.query, data.collaterals, redeemCoin);
    if (!collateral || collateral.decimals === null) {
      throw new Error(`${redeemCoin} 供给为 0（Scallop 仓位 ${obligation.id}）`);
    }
    const { name, coinType, symbol, raw, decimals } = collateral;
    if (!Number.isSafeInteger(Number(raw))) throw new Error("全额赎回数量超出 Scallop SDK 支持的精确范围");
    redeem = { coin: name, coinType, symbol, amount: formatUnits(raw, decimals) };
  }
  const { decimals, symbol, name, coinType } = debt;
  const [markets, { balance }] = await Promise.all([
    client.query.getMarketPools([name], { coinPrices: {}, indexer: false }),
    suiClient.core.getBalance({ owner: address, coinType }),
  ]);
  const debtRaw = debtWithInterest(debt.raw, BigInt(debt.borrowIndex), markets.pools[name]?.borrowIndex ?? 0);
  if (debtRaw === null) throw new Error(`无法估算 ${symbol} 当前债务：Scallop 借款指数不可用`);
  const balanceRaw = BigInt(balance.balance);
  const all = amount === "all";
  const target = all ? (debtRaw * 1005n + 999n) / 1000n : parseSuiAmount(amount, decimals);
  const minimum = all ? debtRaw : target;
  const shortfall = balanceRaw < minimum ? formatUnits(minimum - balanceRaw, decimals) : null;
  const amountRaw = target < balanceRaw ? target : balanceRaw;
  const plan = {
    address, obligationId: obligation.id, coinType, symbol, shortfall, redeem,
    debt: formatUnits(debtRaw, decimals), balance: formatUnits(balanceRaw, decimals),
    amount: formatUnits(shortfall === null ? amountRaw : 0n, decimals),
  };
  if (shortfall !== null) return { ...plan, transaction: null };
  const units = Number(amountRaw);
  if (!Number.isSafeInteger(units)) throw new Error("还款数量超出 Scallop SDK 支持的精确范围，请指定较小的 --amount");
  const tx = await client.repay(name, units, false, obligation.id, obligation.keyId, address);
  return { ...plan, transaction: await prepareSuiTransaction(suiClient, tx) };
}

export async function prepareScallopRedeem(suiClient: SuiGrpcClient, opts: {
  address: string; coin: string; amount: string; obligationId?: string; allowReduction?: boolean;
}) {
  const { address, coin, amount, obligationId } = opts;
  const client = await scallopSdk(address, suiClient).createScallopClient();
  const obligation = selectScallopObligation(await client.query.getObligations(address), obligationId);
  const data = await readObligation(client.query, obligation);
  if (data.debts.some(debt => BigInt(debt.amount) > 0n)) {
    throw new Error(`仓位里还有借贷，请先还清（Scallop 仓位 ${obligation.id}）`);
  }
  const collateral = positionCoin(client.query, data.collaterals, coin);
  if (!collateral || collateral.decimals === null) {
    throw new Error(`${coin} 供给为 0（Scallop 仓位 ${obligation.id}）`);
  }
  const { decimals, name, symbol, coinType, raw: supplyRaw } = collateral;
  const all = amount === "all";
  const requestedRaw = all ? supplyRaw : parseSuiAmount(amount, decimals);
  if (requestedRaw > supplyRaw) throw new Error(`${symbol} 供给不足（当前 ${formatUnits(supplyRaw, decimals)}）`);

  async function prepare(raw: bigint) {
    const units = Number(raw);
    if (!Number.isSafeInteger(units)) throw new Error("赎回数量超出 Scallop SDK 支持的精确范围，请指定较小的 --amount");
    const tx = await client.withdrawCollateral(name, units, false, obligation.id, obligation.keyId, address);
    return prepareSuiTransaction(suiClient, tx);
  }

  let amountRaw = requestedRaw;
  let transaction;
  try {
    transaction = await prepare(amountRaw);
  } catch (first) {
    const reduced = amountRaw * 99n / 100n;
    if (!all || opts.allowReduction === false || reduced === 0n) throw first;
    try {
      transaction = await prepare(reduced);
      amountRaw = reduced;
    } catch (retry) {
      throw new Error(`Scallop 全额赎回预演失败：${first instanceof Error ? first.message : first}\n退让 1% 后仍失败：${retry instanceof Error ? retry.message : retry}`, { cause: retry });
    }
  }
  return {
    obligationId: obligation.id, address, coinType, symbol, transaction,
    supply: formatUnits(supplyRaw, decimals), amount: formatUnits(amountRaw, decimals),
    reduced: amountRaw !== requestedRaw,
  };
}

export async function prepareScallopFlashUnwind(suiClient: SuiGrpcClient, opts: {
  address: string; destination: string; repayCoin: string; redeemCoin: string;
  obligationId?: string; slippageBps: number;
}) {
  const { address, destination, obligationId, repayCoin, redeemCoin, slippageBps } = opts;
  const { AggregatorClient } = await import("@cetusprotocol/aggregator-sdk");
  const client = await scallopSdk(address, suiClient).createScallopClient();
  const obligation = selectScallopObligation(await client.query.getObligations(address), obligationId);
  const data = await readObligation(client.query, obligation);
  const debt = positionCoin(client.query, data.debts, repayCoin);
  const collateral = positionCoin(client.query, data.collaterals, redeemCoin);
  if (!debt || debt.decimals === null) throw new Error(`仓位没有 ${repayCoin} 债务，请检查 --repay-coin`);
  if (!collateral || collateral.decimals === null) throw new Error(`仓位没有 ${redeemCoin} 抵押，请检查 --redeem-coin`);
  if (debt.coinType === collateral.coinType) throw new Error("闪电解仓需要两种不同的币");
  if (data.debts.some(row => BigInt(row.amount) > 0n && normalizeStructTag(row.type) !== debt.coinType)) {
    throw new Error(`Scallop 仓位 ${obligation.id} 还有其他币种的债务，请先逐笔偿还`);
  }

  const [account, fees, lockedObject] = await Promise.all([
    client.query.getObligationAccountById(obligation.id, { indexer: false }),
    client.query.getFlashLoanFees([debt.name]),
    obligation.locked ? suiClient.getObject({ objectId: obligation.id, include: { json: true } }) : null,
  ]);
  const repayEstimate = account.debts[debt.name];
  const repayUnits = Math.ceil(repayEstimate?.requiredRepayAmount ?? NaN);
  const debtUnits = Math.ceil(repayEstimate?.borrowedAmount ?? NaN);
  if (!repayEstimate || normalizeStructTag(repayEstimate.coinType) !== debt.coinType
    || !Number.isSafeInteger(debtUnits) || debtUnits <= 0
    || !Number.isSafeInteger(repayUnits) || repayUnits < debtUnits || BigInt(repayUnits) < debt.raw) {
    throw new Error(`无法读取 ${debt.symbol} 含利息的应还金额`);
  }
  const requiredRepay = BigInt(repayUnits);
  const flashFeeRate = fees[debt.name];
  if (!Number.isFinite(flashFeeRate) || flashFeeRate < 0) throw new Error(`无法读取 ${debt.symbol} 闪电贷费率`);
  const { targetOut } = flashUnwindAmounts(requiredRepay, flashFeeRate, slippageBps);
  const aggregator = new AggregatorClient({ signer: address, client: suiClient });
  const from = collateral.coinType;
  const target = debt.coinType;
  async function quote(amount: bigint, byAmountIn: boolean) {
    const route = await aggregator.findRouters({
      from, target, amount: amount.toString(), byAmountIn, depth: 3, slippage: slippageBps / 10_000,
    }).catch((error: Error) => {
      throw new Error(`Cetus 换汇报价失败：${error.message}`, { cause: error });
    });
    if (!route || route.error || route.insufficientLiquidity || !route.paths.length || route.byAmountIn !== byAmountIn) {
      throw new Error(`Cetus 找不到可用的 ${redeemCoin} → ${repayCoin} 路由${route?.error ? `（${route.error.msg}）` : ""}`);
    }
    const amountIn = BigInt(route.amountIn.toString());
    const amountOut = BigInt(route.amountOut.toString());
    if (amountIn <= 0n || amountOut <= 0n || (byAmountIn ? amountIn : amountOut) !== amount) {
      throw new Error("Cetus 返回的换汇数量与请求不符");
    }
    return { route, amountIn, amountOut };
  }
  const estimate = await quote(targetOut, false);
  if (estimate.amountIn > collateral.raw) throw new Error("抵押供给不足以换出闪电贷还款所需的代币");
  const swap = await quote(estimate.amountIn, true);
  const plan = planFlashUnwind({
    requiredRepay, flashFeeRate, supply: collateral.raw, slippageBps,
    usdcPerUsdt: Number(estimate.amountIn) / Number(estimate.amountOut), quote: swap,
  });

  const supplyUnits = Number(collateral.raw);
  if (!Number.isSafeInteger(supplyUnits)) throw new Error("赎回金额超出 Scallop SDK 支持的精确范围");
  // Use the two SDK primitives so the awaited oracle/swap builders and all
  // transfers can be appended to the same unsigned Transaction.
  const block = client.builder.createTxBlock();
  const tx = block.txBlock;
  tx.setSender(address);
  const [borrowed, receipt] = block.borrowFlashLoan(tx.pure.u64(plan.flashAmount), debt.name);
  const obligationArg = tx.object(obligation.id);
  const clock = tx.object.clock();
  const rawLockKey = lockedObject?.object.json?.lock_key;
  const lockKey = typeof rawLockKey === "string" ? rawLockKey.replace(/^0x/, "") : null;
  if (obligation.locked && !lockKey) throw new Error("无法读取 Scallop 仓位的锁定类型");
  if (lockKey === LEGACY_INCENTIVE.lockKey) {
    tx.moveCall({
      target: `${LEGACY_INCENTIVE.package}::user::unstake`,
      typeArguments: [SUI_TYPE_ARG],
      arguments: [tx.object(LEGACY_INCENTIVE.pools), tx.object(LEGACY_INCENTIVE.accounts),
        tx.object(obligation.keyId), obligationArg, clock],
    });
  } else if (obligation.locked) {
    block.unstakeObligation(obligation.id, obligation.keyId);
  }

  // Scallop's repay entry point sends any overpayment back to the sender.
  // Accrue at the PTB clock and split the precise on-chain debt so the unused
  // loan buffer stays available for transfer to the requested destination.
  const addresses = client.builder.address;
  const protocol = addresses.get("core.packages.protocol.id");
  tx.moveCall({
    target: `${protocol}::accrue_interest::accrue_interest_for_market_and_obligation`,
    arguments: [tx.object(addresses.get("core.version")), tx.object(addresses.get("core.market")), obligationArg, clock],
  });
  const debtType = tx.moveCall({ target: "0x1::type_name::get", typeArguments: [debt.coinType] });
  const [accruedDebt] = tx.moveCall({
    target: `${protocol}::obligation::debt`, arguments: [obligationArg, debtType],
  });
  block.repay(obligation.id, tx.splitCoins(borrowed, [accruedDebt])[0], debt.name);
  const withdrawn = await block.takeCollateralQuick(supplyUnits, collateral.name, obligation.id, obligation.keyId);
  const inputCoin = tx.splitCoins(withdrawn, [plan.swapIn])[0];
  const outputCoin = await aggregator.routerSwap({
    txb: tx, router: swap.route, inputCoin, slippage: slippageBps / 10_000,
  });
  // Enforce the exact integer minimum even if the router rounds slippage differently.
  const guaranteedOutput = tx.splitCoins(outputCoin, [plan.minOut])[0];
  const repayment = tx.splitCoins(guaranteedOutput, [plan.flashRepay])[0];
  block.repayFlashLoan(repayment, receipt, debt.name);
  tx.mergeCoins(outputCoin, [guaranteedOutput, borrowed]);
  tx.transferObjects([withdrawn, outputCoin], destination);

  const inputDecimals = collateral.decimals;
  const outputDecimals = debt.decimals;
  const inUnits = (amount: bigint) => formatUnits(amount, inputDecimals);
  const outUnits = (amount: bigint) => formatUnits(amount, outputDecimals);
  const summary = {
    address, destination, obligationId: obligation.id, debtSymbol: debt.symbol, collateralSymbol: collateral.symbol,
    debt: outUnits(BigInt(debtUnits)), requiredRepay: outUnits(requiredRepay),
    supply: inUnits(collateral.raw), flashAmount: outUnits(plan.flashAmount), flashFee: outUnits(plan.flashFee),
    flashRepay: outUnits(plan.flashRepay), flashFeeRate, slippageBps,
    swapIn: inUnits(plan.swapIn), swapOut: outUnits(plan.swapOut), minOut: outUnits(plan.minOut),
    remainingCollateral: inUnits(plan.remainingUsdc),
    remainingDebtCoin: outUnits(plan.swapOut - plan.flashRepay + plan.flashAmount - BigInt(debtUnits)),
  };
  try {
    const transaction = await prepareSuiTransaction(suiClient, tx);
    return { ...summary, transaction, simulation: { success: true } as const };
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    const message = /insufficient.*(?:gas|sui)|(?:gas|sui).*insufficient|no valid gas coins|gas.?balance.*too low/i.test(detail)
      ? `SUI 余额不足以支付 gas：${detail}` : `闪电解仓模拟失败：${detail}`;
    return { ...summary, transaction: null, simulation: { success: false, error: message } as const };
  }
}
