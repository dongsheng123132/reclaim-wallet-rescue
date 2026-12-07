import type { SuiClientTypes } from "@mysten/sui/client";
import { bcs } from "@mysten/sui/bcs";
import type { SuiGrpcClient } from "@mysten/sui/grpc";
import { deriveDynamicFieldID, normalizeStructTag, normalizeSuiAddress, parseStructTag, SUI_TYPE_ARG } from "@mysten/sui/utils";
import { formatUnits } from "viem";
import { readOnceStreaming } from "../hygiene/readKeyOnce.js";
import { httpJson } from "../net/http.js";
import { runPool } from "../hygiene/index.js";
import { listScallopObligations } from "../sweep/suiDeFi.js";
import { parseSuiAddress } from "../sweep/suiTokenSweep.js";
import { getPrices, NATIVE_LLAMA_ID } from "../valuation/prices.js";

const SUI = normalizeStructTag(SUI_TYPE_ARG);
const STAKED = normalizeStructTag("0x3::staking_pool::StakedSui");
const FUNGIBLE = normalizeStructTag("0x3::staking_pool::FungibleStakedSui");
const COIN_PREFIX = normalizeStructTag("0x2::coin::Coin") + "<";
const knownTypes = new Map<string, readonly [string, string]>([
  ["0x4e37a91331f3ca0aa8ffe06df6caa715b28311cc960d77fbac0b4443bac2088c::liquid::Scallop", ["Scallop", "liquid::Scallop"]],
  ["0xa653f8b58d59c14596011927175185d9f3063aa02293e63e1650a93762446ca2::scallop_box::ScallopBox", ["Scallop", "ScallopBox"]],
  ["0x03eaab9934de0f87eac356394a5e49c55079b6f0c08af8752ce3a1d3600b8c26::ScallopGift::SCALLOPGIFT_TICKET", ["Scallop", "ScallopGift"]],
  ["0xefe8b36d5b2e43728cc323298626b83177803521d195cfb11e15b910e892fddf::obligation::ObligationKey", ["Scallop", "ObligationKey"]],
  ["0xefe8b36d5b2e43728cc323298626b83177803521d195cfb11e15b910e892fddf::obligation::Obligation", ["Scallop", "Obligation"]],
  ["0x8f16cb934fa0c4ad403ac3fddaab8585a642f2073a47a32215a77448c3e353c6::fountain_core::StakeProof", ["Aftermath", "StakeProof"]],
  ["0xf1b901d93cc3652ee26e8d88fff8dc7b9402b2b2e71a59b244f938a140affc5e::af_lp::AF_LP", ["Aftermath", "AF_LP"]],
] as const);

export function classifySuiObject(typeRepr: string) {
  const type = typeRepr.trim();
  const head = type.split("<", 1)[0].trim();
  if (!/^0x[\da-fA-F]{1,64}::\w+::\w+$/.test(head)) return null;
  const outer = normalizeStructTag(head);
  let coinType: string | null = null;
  if (outer + "<" === COIN_PREFIX) {
    if (!type.endsWith(">")) return null;
    try {
      coinType = normalizeStructTag(type.slice(type.indexOf("<") + 1, -1).trim());
    } catch {
      return null;
    }
  }
  if (outer === STAKED || outer === FUNGIBLE) {
    return { protocol: "Sui", kind: outer === STAKED ? "StakedSui" : "FungibleStakedSui", coinType };
  }
  const match = knownTypes.get((coinType ?? outer).split("<", 1)[0]);
  return match ? { protocol: match[0], kind: match[1], coinType } : null;
}

export async function parseSuiPositionAddresses(values: readonly string[], file?: string) {
  const addresses = new Set(values.map(value => parseSuiAddress(value, "address")));
  if (file) {
    let tail = "";
    let line = 0;
    const addLine = (input: string) => {
      line++;
      const address = input.trim();
      if (!address || address.startsWith("#")) return;
      try {
        addresses.add(parseSuiAddress(address));
      } catch {
        throw new Error(`--file 第 ${line} 行需要合法的 Sui 地址`);
      }
    };
    const read = await readOnceStreaming(file, chunk => {
      const lines = (tail + chunk).split("\n");
      tail = lines.pop()!;
      for (const value of lines) addLine(value);
      if (tail.length > 256) throw new Error(`--file 第 ${line + 1} 行过长，请每行填写一个 Sui 地址`);
    }, { maxBytes: Number.POSITIVE_INFINITY, overlapChars: 0 });
    if (read.binary) throw new Error("--file 需要地址清单文本");
    addLine(tail);
  }
  if (!addresses.size) throw new Error("请至少用 --address 或 --file 提供一个 Sui 地址");
  return [...addresses];
}

type PositionError = { query: string; message: string };
type Priced = { usd: number | null; valuationIncomplete?: boolean };
type Coin = Priced & { coinType: string; symbol: string | null; amount: string | null; amountRaw: string; priceSource: string | null };
type Stake = Priced & {
  objectId: string; typeRepr: string; principal: string | null; rewards: string | null;
  poolId: string | null; validator: { address: string; name: string | null } | null;
};
type Receipt = NonNullable<ReturnType<typeof classifySuiObject>> & {
  objectId: string; typeRepr: string; obligationId?: string; underlyingCoinType?: string; stakedAmountRaw?: string;
};
type ScallopPositions = Awaited<ReturnType<typeof listScallopObligations>>["obligations"];

export function summarizeSuiPositions(items: readonly (Priced | null)[], errors: readonly PositionError[]) {
  const known = items.flatMap(item => item?.usd !== null && item?.usd !== undefined ? [item.usd] : []);
  const unknownItems = items.filter(item => item?.usd == null || item.valuationIncomplete).length;
  return {
    knownTotalUsd: known.length || (!unknownItems && !errors.length) ? known.reduce((sum, usd) => sum + usd, 0) : null,
    unknownItems,
    incomplete: unknownItems > 0 || errors.length > 0,
  };
}

type PositionBalance = { coinType: string; balance: string };

async function mapPool<T, R>(items: T[], limit: number, map: (item: T) => Promise<R>): Promise<R[]> {
  const output: R[] = [];
  await runPool(items, limit, async (item, index) => { output[index] = await map(item); });
  return output;
}

async function readPages<T>(next: (cursor: string | null, signal: AbortSignal) => Promise<{
  entries: T[]; hasNextPage: boolean; cursor: string | null;
}>) {
  const entries: T[] = [];
  const seen = new Set<string>();
  const signal = AbortSignal.timeout(15_000);
  let cursor: string | null = null;
  while (true) {
    const page = await next(cursor, signal);
    entries.push(...page.entries);
    if (!page.hasNextPage) return entries;
    cursor = page.cursor;
    if (!cursor || seen.has(cursor)) throw new Error("Sui 分页缺少有效游标");
    seen.add(cursor);
  }
}

const UINT = /^\d+$/;
function rawUint(raw: unknown): bigint {
  if (typeof raw !== "string" && !(typeof raw === "number" && Number.isSafeInteger(raw))) {
    throw new Error("链上数值缺失或无效");
  }
  if (!UINT.test(String(raw))) throw new Error("链上数值不是非负整数");
  return BigInt(raw);
}

function estimate(amount: string | null, price?: number): number | null {
  if (amount === null) return null;
  if (Number(amount) === 0) return 0;
  const usd = Number(amount) * (price ?? NaN);
  return price && price > 0 && Number.isFinite(usd) ? usd : null;
}

// Jupiter quotes the canonical Solana counterparts of these exact Sui types.
const jupiterMints = new Map([
  ["0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC", "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"],
  ["0xa359f15d08566ad15462df17fc0f32a0b5b88cbf11fd6dbc4edb14a244270e15::usdt::USDT", "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB"],
]);

function errorMessage(error: unknown) {
  return error instanceof Error ? error.message : String(error);
}

function describeError(errors: PositionError[], query: string, error: unknown) {
  errors.push({ query, message: errorMessage(error) });
}

async function readPrices(coinTypes: string[], errors: PositionError[]) {
  const mints = [...new Set(coinTypes.flatMap(type => jupiterMints.get(type) ?? []))];
  const lookup = (ids: string[]) => getPrices(ids, 8000)
    .catch(error => { describeError(errors, "DefiLlama 价格", error); return new Map<string, number>(); });
  const ids = [NATIVE_LLAMA_ID.SUI, ...coinTypes.map(type => `sui:${type}`)];
  const batches: string[][] = [];
  for (let i = 0; i < ids.length; i += 20) batches.push(ids.slice(i, i + 20));
  const [jupiter, quotes] = await Promise.all([
    mints.length ? httpJson<Record<string, { usdPrice?: number }>>(`https://api.jup.ag/price/v3?ids=${mints.join(",")}`, 8000)
      .catch(error => { describeError(errors, "Jupiter Price v3", error); return {}; }) : {},
    mapPool(batches, 4, lookup),
  ]);
  const llama = new Map(quotes.flatMap(batch => [...batch]));
  const jupiterPrices: Record<string, { usdPrice?: number }> = jupiter;
  return {
    sui: llama.get(NATIVE_LLAMA_ID.SUI),
    token(coinType: string) {
      const mint = jupiterMints.get(coinType);
      const jupiterPrice = mint ? jupiterPrices[mint]?.usdPrice : undefined;
      if (typeof jupiterPrice === "number" && Number.isFinite(jupiterPrice) && jupiterPrice > 0) {
        return { price: jupiterPrice, source: "Jupiter Price v3（Solana 对应币）" };
      }
      return { price: llama.get(`sui:${coinType}`), source: "DefiLlama（Sui）" };
    },
  };
}

const exchangeRate = bcs.struct("PoolTokenExchangeRate", { sui: bcs.u64(), poolTokens: bcs.u64() });

async function readStakingState(client: SuiGrpcClient) {
  const { response } = await client.ledgerService.getEpoch({
    readMask: { paths: ["epoch", "system_state.validators.active_validators", "system_state.validators.inactive_validators"] },
  }, { abort: AbortSignal.timeout(10_000) });
  if (response.epoch?.epoch === undefined || !response.epoch.systemState?.validators) {
    throw new Error("无法读取 Sui 纪元验证者列表");
  }
  const validators = response.epoch.systemState.validators;
  return { epoch: response.epoch.epoch, active: validators.activeValidators, inactiveTable: validators.inactiveValidators?.id };
}

async function stakingRate(client: SuiGrpcClient, tableId: string, epoch: bigint) {
  const { dynamicField } = await client.core.getDynamicField({
    parentId: tableId, name: { type: "u64", bcs: bcs.u64().serialize(epoch).toBytes() },
    signal: AbortSignal.timeout(8000),
  });
  const { sui, poolTokens } = exchangeRate.parse(dynamicField.value.bcs);
  return { sui: BigInt(sui), poolTokens: BigInt(poolTokens) };
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

const validatorWrapper = bcs.struct("ValidatorWrapper", { id: bcs.Address, version: bcs.u64() });

async function readValidator(client: SuiGrpcClient, state: Awaited<ReturnType<typeof readStakingState>>, poolId: string) {
  const active = state.active.find(row => row.stakingPool?.id && normalizeSuiAddress(row.stakingPool.id) === poolId);
  if (active?.address) {
    return {
      address: active.address, name: active.name ?? null, rateTable: active.stakingPool?.exchangeRates?.id,
      rewardsPool: active.stakingPool?.rewardsPool, epoch: state.epoch,
    };
  }
  if (!state.inactiveTable) throw new Error("找不到该质押池的验证者");
  const signal = AbortSignal.timeout(8000);
  const { dynamicField } = await client.core.getDynamicField({
    parentId: state.inactiveTable, name: { type: "0x2::object::ID", bcs: bcs.Address.serialize(poolId).toBytes() }, signal,
  });
  const wrapper = validatorWrapper.parse(dynamicField.value.bcs);
  const fieldId = deriveDynamicFieldID(wrapper.id, "u64", bcs.u64().serialize(wrapper.version).toBytes());
  const { object } = await client.core.getObject({ objectId: fieldId, include: { json: true }, signal });
  const validator = record(object.json?.value);
  const metadata = record(validator?.metadata);
  const pool = record(validator?.staking_pool);
  const rates = record(pool?.exchange_rates);
  if (typeof metadata?.sui_address !== "string") throw new Error("无法读取已退出验证者的地址");
  const ended = rawUint(pool?.deactivation_epoch);
  return {
    address: metadata.sui_address, name: typeof metadata.name === "string" ? metadata.name : null,
    rateTable: typeof rates?.id === "string" ? rates.id : undefined,
    rewardsPool: rawUint(pool?.rewards_pool), epoch: ended < state.epoch ? ended : state.epoch,
  };
}

type OwnedObject = { objectId: string; type: string; json: Record<string, unknown> | null };

async function readStake(
  client: SuiGrpcClient, object: OwnedObject, state: Awaited<ReturnType<typeof readStakingState>> | null,
  suiPrice: number | undefined, errors: PositionError[],
): Promise<Stake> {
  const { objectId, type: typeRepr, json } = object;
  const poolId = typeof json?.pool_id === "string" ? normalizeSuiAddress(json.pool_id) : null;
  let validator: Stake["validator"] = null;
  let principal: string | null = null;
  let rewards: string | null = null;
  try {
    const mist = rawUint(json?.principal);
    principal = formatUnits(mist, 9);
    const activation = rawUint(json?.stake_activation_epoch);
    if (!state || !poolId) throw new Error("无法读取该质押池或纪元状态");
    const pool = await readValidator(client, state, poolId);
    validator = { address: pool.address, name: pool.name };
    if (activation >= pool.epoch) {
      rewards = "0";
    } else {
      if (!pool.rateTable || pool.rewardsPool === undefined) throw new Error("质押池缺少汇率表或奖励池");
      const [start, current] = await Promise.all([
        stakingRate(client, pool.rateTable, activation), stakingRate(client, pool.rateTable, pool.epoch),
      ]);
      const tokens = start.sui && start.poolTokens ? mist * start.poolTokens / start.sui : mist;
      const value = current.sui && current.poolTokens ? tokens * current.sui / current.poolTokens : tokens;
      const earned = value > mist ? value - mist : 0n;
      rewards = formatUnits(earned > pool.rewardsPool ? pool.rewardsPool : earned, 9);
    }
  } catch (error) {
    describeError(errors, `StakedSui ${objectId}`, error);
  }
  const principalUsd = estimate(principal, suiPrice);
  return {
    objectId, typeRepr, poolId, validator, principal, rewards,
    usd: principalUsd === null ? null : principalUsd + (estimate(rewards, suiPrice) ?? 0),
    valuationIncomplete: rewards === null,
  };
}

function obligationValue(obligation: ScallopPositions[number]) {
  const { supply, borrow } = obligation;
  if ([...supply, ...borrow].some(row => row.usd === null) || borrow.some(row => !row.includesInterest)) return null;
  return supply.reduce((sum, row) => sum + row.usd!, 0) - borrow.reduce((sum, row) => sum + row.usd!, 0);
}

async function queryOrNull<T>(errors: PositionError[], query: string, read: () => Promise<T>): Promise<T | null> {
  try {
    return await read();
  } catch (error) {
    describeError(errors, query, error);
    return null;
  }
}

function scanWallet(client: SuiGrpcClient, owner: string) {
  const errors: PositionError[] = [];
  const balances = queryOrNull(errors, "自由余额", () => readPages<PositionBalance>(async (cursor, signal) => {
    const page = await client.core.listBalances({ owner, cursor, signal });
    for (const entry of page.balances) rawUint(entry.balance);
    return { ...page, entries: page.balances };
  }));
  const objects = queryOrNull(errors, "自有对象", () => readPages<OwnedObject>(async (cursor, signal) => {
    const page = await client.core.listOwnedObjects({ owner, cursor, signal, include: { json: true } });
    return { ...page, entries: page.objects };
  }));
  const obligations = queryOrNull(errors, "Scallop obligation", async () => {
    const result = await listScallopObligations(owner, client);
    return result.obligations;
  });
  return Promise.all([balances, objects, obligations]).then(([balances, objects, obligations]) =>
    ({ address: owner, balances, objects, obligations, errors }));
}

export async function scanSuiPositions(client: SuiGrpcClient, addresses: string[]) {
  const wallets = await mapPool(addresses, 4, address => scanWallet(client, address));
  const coinTypes = [...new Set(wallets.flatMap(row => row.balances?.map(coin => normalizeStructTag(coin.coinType)) ?? []))]
    .filter(coinType => coinType !== SUI);
  const metadata = new Map<string, { coinMetadata?: SuiClientTypes.CoinMetadata; error?: string }>(
    await mapPool(coinTypes, 8, async coinType => {
      try {
        const { coinMetadata } = await client.core.getCoinMetadata({ coinType, signal: AbortSignal.timeout(8000) });
        if (!coinMetadata) throw new Error("找不到代币精度");
        return [coinType, { coinMetadata }] as const;
      } catch (error) {
        return [coinType, { error: errorMessage(error) }] as const;
      }
    }));
  const priceErrors: PositionError[] = [];
  const prices = await readPrices(coinTypes, priceErrors);
  const needsStakingState = wallets.some(row => row.objects?.some(object => normalizeStructTag(object.type) === STAKED));
  const stakingErrors: PositionError[] = [];
  const state = needsStakingState ? await queryOrNull(stakingErrors, "Sui 验证者列表", () => readStakingState(client)) : null;

  return mapPool(wallets, 4, async ({ address, balances, objects, obligations, errors }) => {
    const failed = balances === null && objects === null && !obligations?.length;
    if (!failed) errors.push(...priceErrors);
    const suiRaw = balances?.find(coin => normalizeStructTag(coin.coinType) === SUI)?.balance ?? "0";
    const suiAmount = balances === null ? null : formatUnits(BigInt(suiRaw), 9);
    const sui = suiAmount === null ? null : {
      amount: suiAmount, amountRaw: suiRaw, usd: estimate(suiAmount, prices.sui),
      priceSource: prices.sui ? "DefiLlama" : null,
    };
    const tokens: Coin[] | null = balances?.flatMap(({ coinType: repr, balance }) => {
      const coinType = normalizeStructTag(repr);
      if (coinType === SUI || BigInt(balance) === 0n) return [];
      const metaResult = metadata.get(coinType);
      const meta = metaResult?.coinMetadata;
      const amount = meta ? formatUnits(BigInt(balance), meta.decimals) : null;
      if (!meta) errors.push({ query: `代币元数据 ${coinType}`, message: metaResult?.error ?? "找不到代币精度" });
      const quote = prices.token(coinType);
      const usd = estimate(amount, quote.price);
      return [{ coinType, symbol: meta?.symbol ?? null, amount, amountRaw: balance, usd, priceSource: usd === null ? null : quote.source }];
    }) ?? null;

    const receipts: Receipt[] = [];
    const stakeObjects: OwnedObject[] = [];
    const fungibleStakes: { objectId: string; typeRepr: string; poolId: string | null; shares: string | null; usd: null }[] = [];
    let unclassifiedObjects = 0;
    for (const object of objects ?? []) {
      const { type: typeRepr, objectId, json } = object;
      const classification = classifySuiObject(typeRepr);
      if (classification?.kind === "StakedSui") {
        stakeObjects.push(object);
      } else if (classification?.kind === "FungibleStakedSui") {
        let shares: string | null = null;
        try {
          shares = String(rawUint(json?.value));
        } catch (error) {
          describeError(errors, `FungibleStakedSui ${objectId}`, error);
        }
        const poolId = typeof json?.pool_id === "string" ? json.pool_id : null;
        fungibleStakes.push({ objectId, typeRepr, poolId, shares, usd: null });
      } else if (classification) {
        const receipt: Receipt = { objectId, typeRepr, ...classification };
        if (classification.kind === "ObligationKey") {
          const of = record(json?.ownership)?.of;
          if (typeof of === "string") receipt.obligationId = normalizeSuiAddress(of);
        }
        if (classification.kind === "Obligation") receipt.obligationId = objectId;
        if (classification.kind === "StakeProof") {
          const underlying = parseStructTag(typeRepr).typeParams[0];
          if (underlying && typeof underlying !== "string") receipt.underlyingCoinType = normalizeStructTag(underlying);
          const amount = json?.stake_amount;
          if (typeof amount === "string" && UINT.test(amount)) receipt.stakedAmountRaw = amount;
        }
        receipts.push(receipt);
      } else if (!typeRepr.startsWith(COIN_PREFIX)) {
        unclassifiedObjects++;
      }
    }
    if (stakeObjects.length) errors.push(...stakingErrors);
    const stakes = await mapPool(stakeObjects, 4, object => readStake(client, object, state, prices.sui, errors));
    const scallopObligations = obligations?.map(row => ({ ...row, usd: obligationValue(row) })) ?? null;
    // Coin receipts already appear in the balance list. Obligation keys are
    // valued through the corresponding positions when the SDK returns them.
    const obligationIds = new Set(scallopObligations?.map(row => row.id));
    const tokenTypes = new Set(tokens?.map(row => row.coinType));
    const unpricedReceipts = receipts.filter(receipt =>
      !(receipt.coinType && tokenTypes.has(receipt.coinType)) && !(receipt.obligationId && obligationIds.has(receipt.obligationId)));
    const summary = summarizeSuiPositions([
      sui, ...(tokens ?? []), ...stakes, ...fungibleStakes, ...(scallopObligations ?? []),
      ...unpricedReceipts.map(() => null),
    ], errors);
    return {
      address, failed, sui, tokens, stakes: objects ? stakes : null, fungibleStakes: objects ? fungibleStakes : null,
      receipts: objects ? receipts : null, unclassifiedObjects: objects ? unclassifiedObjects : null,
      scallopObligations, summary, errors,
    };
  });
}

export function renderSuiPositions(wallets: Awaited<ReturnType<typeof scanSuiPositions>>) {
  const usd = (value: number | null) => value === null ? "未知" : `$${value.toFixed(4)}`;
  const clean = (value: string) => value.replace(/[\p{Cc}\p{Cf}]/gu, "");
  return wallets.map(wallet => {
    const { sui, summary } = wallet;
    const rows = [
      ["类别", "数量 / 状态", "估值 USD", "类型 / 对象 / 验证者"],
      ["自由 SUI", sui?.amount ?? "查询失败", usd(sui?.usd ?? null), ""],
      ...wallet.tokens?.map(row => [row.symbol ?? "代币", row.amount ?? `精度未知（最小单位 ${row.amountRaw}）`, usd(row.usd), row.coinType]) ?? [],
      ...wallet.stakes?.map(row => ["StakedSui", `本金 ${row.principal ?? "未知"} SUI / 奖励 ${row.rewards ?? "未知"} SUI`,
        usd(row.usd), `${row.objectId} / ${row.validator?.name ?? ""} ${row.validator?.address ?? "验证者未知"}`]) ?? [],
      ...wallet.fungibleStakes?.map(row => ["FungibleStakedSui", `${row.shares ?? "未知"} 池份额`, "未知", `${row.objectId} / ${row.poolId ?? "池未知"}`]) ?? [],
      ...wallet.receipts?.map(row => [`${row.protocol} ${row.kind}`, row.stakedAmountRaw ? `质押最小单位 ${row.stakedAmountRaw}` : "凭证对象",
        row.coinType && wallet.tokens?.some(coin => coin.coinType === row.coinType) ? "见代币余额"
          : row.obligationId && wallet.scallopObligations?.some(position => position.id === row.obligationId) ? "见借贷仓位" : "未知",
        `${row.objectId} ${row.typeRepr}`]) ?? [],
      ...wallet.scallopObligations?.flatMap(row => [
        ["Scallop obligation", row.locked ? "锁定" : "已读取", usd(row.usd), row.id],
        ...row.supply.map(asset => ["  抵押", `${asset.amount ?? asset.amountRaw} ${asset.symbol}`, usd(asset.usd), asset.coinType]),
        ...row.borrow.map(asset => ["  借款", `${asset.amount ?? asset.amountRaw} ${asset.symbol}`, usd(asset.usd), asset.coinType]),
      ]) ?? [],
    ];
    return [
      `Sui 仓位体检 ${wallet.address}`,
      ...rows.map(row => row.map(clean).join("  |  ")),
      `可估值合计 ${usd(summary.knownTotalUsd)}  |  未知项 ${summary.unknownItems}  |  未归类非币对象 ${wallet.unclassifiedObjects ?? "未知"}`,
      ...wallet.errors.map(error => clean(`查询错误 [${error.query}] ${error.message}`)),
    ].join("\n");
  }).join("\n\n");
}
