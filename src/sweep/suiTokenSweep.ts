import { SuiGrpcClient } from "@mysten/sui/grpc";
import { Transaction } from "@mysten/sui/transactions";
import { normalizeSuiAddress, normalizeStructTag, SUI_TYPE_ARG } from "@mysten/sui/utils";
import { isSuiAddress } from "../core/sui.js";
import { parseSweepAmount } from "./solSweep.js";
import { SUI_RPC, type SuiAccount } from "./suiSweep.js";

export function parseSuiAddress(value: string, flag = "to"): string {
  if (!isSuiAddress(value)) throw new Error(`--${flag} 需要合法的 Sui 地址（0x + 64 位十六进制）`);
  return normalizeSuiAddress(value.trim());
}

export function parseSuiCoinType(value: string): string {
  if (!/^0x[0-9a-fA-F]{1,64}::[a-zA-Z_][a-zA-Z0-9_]*::[a-zA-Z_][a-zA-Z0-9_]*$/.test(value)) {
    throw new Error("--coin-type 需要合法的 Sui coinType（0x…::module::COIN）");
  }
  return normalizeStructTag(value);
}

export function parseSuiAmount(value: string, decimals = 255): bigint {
  return parseSweepAmount(value, decimals, "Sui 代币");
}

export function planSuiTokenSweep({ coins, decimals, requestedAmount }: {
  coins: readonly { objectId: string; balance: string | bigint }[];
  decimals: number;
  requestedAmount?: string;
}) {
  const balanceRaw = coins.reduce((total, coin) => total + BigInt(coin.balance), 0n);
  const amountRaw = requestedAmount === undefined ? balanceRaw : parseSuiAmount(requestedAmount, decimals);
  if (amountRaw > balanceRaw) throw new Error(`Sui 代币余额不足（余额 ${balanceRaw}，请求 ${amountRaw}，最小单位）`);
  return { balanceRaw, amountRaw };
}

export function suiTransactionClient(): SuiGrpcClient {
  return new SuiGrpcClient({ network: "mainnet", baseUrl: process.env.SUI_GRPC_URL || SUI_RPC });
}

export async function prepareSuiTransaction(client: SuiGrpcClient, tx: Transaction) {
  const bytes = await tx.build({ client });
  const result = await client.simulateTransaction({ transaction: bytes, include: { effects: true } });
  if (result.$kind === "FailedTransaction") {
    throw new Error(result.FailedTransaction.status.error?.message ?? "Sui 交易模拟失败");
  }
  const gas = result.Transaction.effects.gasUsed;
  return { bytes, gasMist: BigInt(gas.computationCost) + BigInt(gas.storageCost) - BigInt(gas.storageRebate) };
}

export async function executeSuiTransaction(client: SuiGrpcClient, account: SuiAccount, bytes: Uint8Array) {
  const { signature } = await account.keypair.signTransaction(bytes);
  const result = await client.executeTransaction({ transaction: bytes, signatures: [signature] });
  if (result.$kind === "FailedTransaction") {
    throw new Error(result.FailedTransaction.status.error?.message ?? "Sui 交易执行失败");
  }
  return result.Transaction.digest;
}

export async function prepareSuiTokenSweep(client: SuiGrpcClient, opts: {
  address: string; destination: string; coinType: string; requestedAmount?: string;
}) {
  const { address, destination, coinType, requestedAmount } = opts;
  if (coinType === normalizeStructTag(SUI_TYPE_ARG)) throw new Error("原生 SUI 请使用 sweep-sui，以保留 gas");
  if (address === destination) throw new Error("目标地址不能与源地址相同");

  const [coins, { coinMetadata }, { balance }] = await Promise.all([
    listSuiCoins(client, address, coinType),
    client.core.getCoinMetadata({ coinType }),
    client.core.getBalance({ owner: address }),
  ]);
  if (!coinMetadata) throw new Error(`找不到 Sui 代币元数据 ${coinType}`);
  const { decimals, symbol } = coinMetadata;
  const plan = planSuiTokenSweep({ coins, decimals, requestedAmount });
  const summary = { ...plan, decimals, symbol, suiMist: BigInt(balance.balance), coinObjects: coins.length };
  if (!plan.amountRaw) return { ...summary, transaction: null };

  const tx = new Transaction();
  tx.setSender(address);
  const inputs = coins.map(({ objectId, version, digest }) => tx.objectRef({ objectId, version, digest }));
  const [primary, ...rest] = inputs;
  if (rest.length) tx.mergeCoins(primary, rest);
  const coin = plan.amountRaw === plan.balanceRaw ? primary : tx.splitCoins(primary, [plan.amountRaw])[0];
  tx.transferObjects([coin], destination);
  return { ...summary, transaction: await prepareSuiTransaction(client, tx) };
}

async function listSuiCoins(client: SuiGrpcClient, owner: string, coinType: string) {
  const coins = new Map<string, Awaited<ReturnType<typeof client.core.listCoins>>["objects"][number]>();
  let cursor: string | null = null;
  do {
    const page = await client.core.listCoins({ owner, coinType, cursor });
    for (const coin of page.objects) coins.set(coin.objectId, coin);
    if (!page.hasNextPage) break;
    if (!page.cursor || page.cursor === cursor) throw new Error("Sui coin objects 分页缺少有效游标");
    cursor = page.cursor;
  } while (cursor);
  return [...coins.values()];
}
